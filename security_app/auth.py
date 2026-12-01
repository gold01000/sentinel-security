"""Local accounts, sessions, roles and the audit log.

Passwords are stored as scrypt hashes in DATA/users.json (0600). Sessions live in memory only:
a restart signs everyone out. Roles are read from the user store on every request, so role
changes, disabling and password resets take effect immediately.
"""
import datetime
import hashlib
import hmac
import json
import re
import secrets
import threading
import time

from .storage import DATA, LOCK, atomic_json

USERS_FILE = DATA / "users.json"
AUDIT_FILE = DATA / "audit.jsonl"
AUDIT_MAX_BYTES = 5 * 1024 * 1024
ROLES = {"viewer": "열람자", "operator": "점검자", "admin": "관리자"}
ROLE_RANK = {"viewer": 0, "operator": 1, "admin": 2}
USERNAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}")
MIN_PASSWORD = 10
MAX_PASSWORD = 256
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
SESSION_IDLE = 60 * 60
SESSION_ABSOLUTE = 12 * 60 * 60
LOCK_AFTER = 5
LOCK_SECONDS = 15 * 60
IP_WINDOW = 15 * 60
IP_MAX_FAILURES = 20


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT["n"], r=SCRYPT["r"], p=SCRYPT["p"],
                            maxmem=64 * 1024 * 1024, dklen=32)
    return f"scrypt${SCRYPT['n']}${SCRYPT['r']}${SCRYPT['p']}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    try:
        _, n, r, p, salt, digest = stored.split("$")
        candidate = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                                   maxmem=64 * 1024 * 1024, dklen=len(digest) // 2)
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(candidate.hex(), digest)


# Equalises timing for unknown usernames.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def check_password_policy(password, username=""):
    if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise ValueError(f"비밀번호는 {MIN_PASSWORD}~{MAX_PASSWORD}자로 입력하세요.")
    if any(ord(c) < 32 for c in password):
        raise ValueError("비밀번호에 제어 문자는 사용할 수 없습니다.")
    if username and username.lower() in password.lower():
        raise ValueError("비밀번호에 아이디를 포함할 수 없습니다.")
    if len(set(password)) < 4:
        raise ValueError("같은 문자를 반복한 비밀번호는 사용할 수 없습니다.")


def temp_password():
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))


def load_users():
    with LOCK:
        if not USERS_FILE.exists():
            return {"users": []}
        return json.loads(USERS_FILE.read_text(encoding="utf-8"))


def save_users(data):
    with LOCK:
        atomic_json(USERS_FILE, data)


def public_user(u):
    return {k: u.get(k) for k in ("id", "username", "display_name", "role", "disabled", "must_change_password",
                                  "created_at", "last_login", "locked_until", "failed_count")} | {
        "role_label": ROLES.get(u.get("role"), u.get("role")),
        "locked": bool(u.get("locked_until") and u["locked_until"] > time.time())}


def find(data, *, user_id=None, username=None):
    for u in data["users"]:
        if user_id is not None and u["id"] == user_id or username is not None and u["username"] == username:
            return u
    return None


def has_users():
    return bool(load_users()["users"])


def active_admins(data, excluding=None):
    return [u for u in data["users"] if u["role"] == "admin" and not u.get("disabled") and u["id"] != excluding]


def clean_username(value):
    username = str(value or "").strip().lower()
    if not USERNAME_RE.fullmatch(username):
        raise ValueError("아이디는 영문 소문자·숫자·._- 3~32자로 입력하세요.")
    return username


def clean_display(value):
    name = str(value or "").strip()[:60]
    if any(ord(c) < 32 for c in name):
        raise ValueError("이름에 제어 문자는 사용할 수 없습니다.")
    return name


def create_user(username, role, display_name="", password=None, must_change=True):
    """Create a user. Returns (user, password); a temporary password is generated when none is given."""
    username = clean_username(username)
    if role not in ROLES:
        raise ValueError("역할이 올바르지 않습니다.")
    password = password or temp_password()
    check_password_policy(password, username)
    hashed = hash_password(password)
    with LOCK:
        data = load_users()
        if find(data, username=username):
            raise ValueError("이미 사용 중인 아이디입니다.")
        if len(data["users"]) >= 500:
            raise ValueError("사용자는 최대 500명입니다.")
        user = {"id": secrets.token_hex(8), "username": username, "display_name": clean_display(display_name) or username,
                "role": role, "password": hashed, "disabled": False, "must_change_password": must_change,
                "created_at": now(), "last_login": None, "failed_count": 0, "locked_until": None}
        data["users"].append(user)
        save_users(data)
    return user, password


class Sessions:
    """In-memory session store keyed by SHA-256 of the cookie token."""

    def __init__(self):
        self.lock = threading.Lock()
        self.items = {}
        self.ip_failures = {}

    @staticmethod
    def key(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def create(self, user_id, ip):
        token = secrets.token_urlsafe(32)
        t = time.time()
        with self.lock:
            self.items[self.key(token)] = {"user_id": user_id, "csrf": secrets.token_urlsafe(32), "created": t,
                                           "seen": t, "ip": ip}
        return token

    def get(self, token):
        if not token or len(token) > 100:
            return None
        k, t = self.key(token), time.time()
        with self.lock:
            s = self.items.get(k)
            if not s:
                return None
            if t - s["seen"] > SESSION_IDLE or t - s["created"] > SESSION_ABSOLUTE:
                del self.items[k]
                return None
            s["seen"] = t
            return dict(s, key=k)

    def drop(self, token=None, key=None):
        with self.lock:
            self.items.pop(key or self.key(token or ""), None)

    def drop_user(self, user_id, keep_key=None):
        with self.lock:
            for k in [k for k, s in self.items.items() if s["user_id"] == user_id and k != keep_key]:
                del self.items[k]

    def ip_blocked(self, ip):
        t = time.time()
        with self.lock:
            recent = [x for x in self.ip_failures.get(ip, []) if t - x < IP_WINDOW]
            self.ip_failures[ip] = recent
            return len(recent) >= IP_MAX_FAILURES

    def ip_failed(self, ip):
        with self.lock:
            self.ip_failures.setdefault(ip, []).append(time.time())
            if len(self.ip_failures) > 10000:
                self.ip_failures.clear()


GENERIC_LOGIN_ERROR = "아이디 또는 비밀번호가 올바르지 않습니다."


def authenticate(username, password, ip, sessions):
    """Return the user dict on success; raises PermissionError with a generic message otherwise."""
    if sessions.ip_blocked(ip):
        raise PermissionError("로그인 실패가 많아 잠시 후 다시 시도하세요.")
    username = str(username or "").strip().lower()
    password = password if isinstance(password, str) and len(password) <= MAX_PASSWORD else ""
    user = find(load_users(), username=username)
    if not user:
        verify_password(password, _DUMMY_HASH)
        sessions.ip_failed(ip)
        audit(None, ip, "login.failure", username[:40], "unknown_user")
        raise PermissionError(GENERIC_LOGIN_ERROR)
    if user.get("locked_until") and user["locked_until"] > time.time():
        audit(user, ip, "login.failure", username, "locked")
        raise PermissionError("로그인 실패가 반복되어 계정이 잠시 잠겼습니다. 15분 뒤 다시 시도하거나 관리자에게 잠금 해제를 요청하세요.")
    # scrypt runs outside the shared lock so a login does not stall other requests.
    ok = verify_password(password, user["password"])
    with LOCK:
        data = load_users()
        user = find(data, user_id=user["id"])
        if not user:
            raise PermissionError(GENERIC_LOGIN_ERROR)
        if not ok:
            user["failed_count"] = user.get("failed_count", 0) + 1
            if user["failed_count"] >= LOCK_AFTER:
                user["locked_until"] = time.time() + LOCK_SECONDS
                user["failed_count"] = 0
        elif not user.get("disabled"):
            user.update(failed_count=0, locked_until=None, last_login=now())
        save_users(data)
    if not ok or user.get("disabled"):
        sessions.ip_failed(ip)
        audit(user, ip, "login.failure", username, "disabled" if ok else "bad_password")
        raise PermissionError(GENERIC_LOGIN_ERROR)
    audit(user, ip, "login.success", username)
    return user


def change_password(user_id, current, new, sessions, keep_key=None):
    with LOCK:
        data = load_users()
        user = find(data, user_id=user_id)
        if not user or not verify_password(str(current or ""), user["password"]):
            raise ValueError("현재 비밀번호가 올바르지 않습니다.")
        check_password_policy(new, user["username"])
        if verify_password(new, user["password"]):
            raise ValueError("새 비밀번호는 현재 비밀번호와 달라야 합니다.")
        user.update(password=hash_password(new), must_change_password=False)
        save_users(data)
    sessions.drop_user(user_id, keep_key=keep_key)
    return user


def admin_update(actor, user_id, body, sessions):
    """Apply an admin change: role, display_name, disabled, unlock, reset_password. Returns (user, temp_password)."""
    temp = None
    with LOCK:
        data = load_users()
        user = find(data, user_id=str(user_id))
        if not user:
            raise KeyError("사용자를 찾을 수 없습니다.")
        if "role" in body:
            if body["role"] not in ROLES:
                raise ValueError("역할이 올바르지 않습니다.")
            if user["role"] == "admin" and body["role"] != "admin" and not active_admins(data, excluding=user["id"]):
                raise ValueError("활성 관리자가 최소 1명 있어야 합니다.")
            if user["id"] == actor["id"] and body["role"] != "admin":
                raise ValueError("자신의 관리자 권한은 낮출 수 없습니다.")
            user["role"] = body["role"]
        if "display_name" in body:
            user["display_name"] = clean_display(body["display_name"]) or user["username"]
        if "disabled" in body:
            disabled = body["disabled"] is True
            if disabled and user["id"] == actor["id"]:
                raise ValueError("자신의 계정은 비활성화할 수 없습니다.")
            if disabled and user["role"] == "admin" and not active_admins(data, excluding=user["id"]):
                raise ValueError("활성 관리자가 최소 1명 있어야 합니다.")
            user["disabled"] = disabled
        if body.get("unlock") is True:
            user.update(failed_count=0, locked_until=None)
        if body.get("reset_password") is True:
            temp = temp_password()
            user.update(password=hash_password(temp), must_change_password=True, failed_count=0, locked_until=None)
        save_users(data)
    if any(k in body for k in ("role", "disabled", "reset_password")):
        sessions.drop_user(user["id"])
    return user, temp


def delete_user(actor, user_id, sessions):
    with LOCK:
        data = load_users()
        user = find(data, user_id=str(user_id))
        if not user:
            raise KeyError("사용자를 찾을 수 없습니다.")
        if user["id"] == actor["id"]:
            raise ValueError("자신의 계정은 삭제할 수 없습니다.")
        if user["role"] == "admin" and not active_admins(data, excluding=user["id"]):
            raise ValueError("활성 관리자가 최소 1명 있어야 합니다.")
        data["users"] = [u for u in data["users"] if u["id"] != user["id"]]
        save_users(data)
    sessions.drop_user(user["id"])
    return user


def audit(user, ip, action, target="", detail=""):
    """Append one audit record. Never pass secrets or request bodies here."""
    record = {"at": now(), "user": (user or {}).get("username"), "role": (user or {}).get("role"), "ip": ip,
              "action": action, "target": str(target)[:200], "detail": str(detail)[:300]}
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with LOCK:
        DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
        if AUDIT_FILE.exists() and AUDIT_FILE.stat().st_size > AUDIT_MAX_BYTES:
            AUDIT_FILE.replace(AUDIT_FILE.with_suffix(".jsonl.1"))
        new = not AUDIT_FILE.exists()
        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            if new:
                AUDIT_FILE.chmod(0o600)
            f.write(line)


def read_audit(limit=300):
    with LOCK:
        if not AUDIT_FILE.exists():
            return []
        lines = AUDIT_FILE.read_text(encoding="utf-8").splitlines()[-limit:]
    out = []
    for line in reversed(lines):
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
