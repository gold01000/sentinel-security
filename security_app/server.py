import argparse
import http.cookies
import ipaddress
import json
import os
import pathlib
import secrets
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import llm, llm_log
from .dev_rules import parse_hosts
from .discovery import discover
from .catalog import CATALOG, UPSTREAM_COMMIT
from .jobs import Manager
from .network import validate_url
from .scanning import tool_status
from .storage import ROOT, DATA, LOCK, prepare, load_settings, public_settings, atomic_json, upload_zip, upload_folder, resolve_source
from . import advisory_service, assets, auth
from . import advisories as adv, product_catalog
from .advisories import STATUS_LABELS


SESSION_COOKIE = "sentinel_session"
# Minimum role per mutation endpoint. Unlisted endpoints require admin.
ROUTE_ROLES = {"/api/settings": "admin", "/api/models": "admin", "/api/discovery": "operator", "/api/uploads": "operator",
               "/api/jobs": "operator", "/api/advisories": "operator", "/api/advisories/merge": "admin", "/api/assets/collect": "operator",
               "/api/assets": "operator", "/api/assets/import": "operator", "/api/assets/delete": "operator",
               "/api/assets/inventory": "operator", "/api/assets/inventory/delete": "operator",
               "/api/assets/inventory/rename": "operator",
               "/api/users": "admin", "/api/users/update": "admin", "/api/users/delete": "admin"}
API_FORMATS = ("openwebui", "openai")
PREFIX_ROLES = [("/api/advisories/", "operator"), ("/api/jobs/", "operator")]


class AuthRequired(Exception):
    """No valid session (HTTP 401)."""


def merge_settings(body, current):
    result = dict(current)
    for key in ("base_url", "model", "source_path", "site_url", "target_name", "approved_hosts"):
        if key in body:
            if not isinstance(body[key], str) or len(body[key]) > 2048:
                raise ValueError("설정 문자열이 올바르지 않습니다: " + key)
            result[key] = body[key].strip()
    if "api_format" in body:
        if body["api_format"] not in API_FORMATS:
            raise ValueError("API 형식은 Open WebUI 또는 OpenAI 호환 중에서 고르세요.")
        result["api_format"] = body["api_format"]
    parse_hosts(result["approved_hosts"])
    result["base_url"] = validate_url(result["base_url"]).rstrip("/")
    if urllib.parse.urlsplit(result["base_url"]).query:
        raise ValueError("LLM API 기본 URL에는 쿼리를 넣지 마세요.")
    if result["site_url"]:
        result["site_url"] = validate_url(result["site_url"])
    if result["source_path"]:
        result["source_path"] = str(resolve_source(result["source_path"]))
    if "api_key" in body and body["api_key"]:
        key = body["api_key"]
        if not isinstance(key, str) or len(key) > 8192 or any(ord(c) < 32 for c in key):
            raise ValueError("API 키 형식이 올바르지 않습니다.")
        result["api_key"] = key
    if body.get("clear_api_key") is True:
        result["api_key"] = ""
    if "tls_verify" in body:
        if not isinstance(body["tls_verify"], bool):
            raise ValueError("인증서 검증 값이 올바르지 않습니다.")
        result["tls_verify"] = body["tls_verify"]
    if "llm_enabled" in body:
        if not isinstance(body["llm_enabled"], bool):
            raise ValueError("LLM 활성화 값이 올바르지 않습니다.")
        result["llm_enabled"] = body["llm_enabled"]
    for key, lower, upper in [("timeout", 10, 300), ("max_tokens", 256, 8192), ("upload_retention_days", -1, 365)]:
        if key in body:
            if type(body[key]) is not int or not lower <= body[key] <= upper:
                raise ValueError(f"{key} 값은 {lower}~{upper} 정수여야 합니다.")
            result[key] = body[key]
    if result["llm_enabled"] and not result["model"]:
        raise ValueError("사용할 모델을 선택하거나 모델 ID를 입력하세요.")
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "LocalSecurityWorkbench/1.0"

    def log_message(self, fmt, *args):
        # Request query strings can contain source paths. Never log them.
        pass

    def reply(self, status, data, content_type="application/json; charset=utf-8", headers=None):
        raw = json.dumps(data, ensure_ascii=False).encode() if content_type.startswith("application/json") else data
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def client_ip(self):
        return self.client_address[0] if self.client_address else ""

    def check_host(self):
        if not self.server.host_allowed(self.headers.get("Host", "")):
            raise PermissionError("허용되지 않은 Host입니다.")

    def check_origin(self):
        if self.headers.get("Origin") != "http://" + self.headers.get("Host", "") and \
                self.headers.get("Origin") != "https://" + self.headers.get("Host", ""):
            raise PermissionError("동일 출처 요청만 허용합니다.")

    def current(self):
        """Return (user, session) for a valid session cookie, else (None, None)."""
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return None, None
        token = cookie.get(SESSION_COOKIE)
        session = self.server.sessions.get(token.value if token else "")
        if not session:
            return None, None
        user = auth.find(auth.load_users(), user_id=session["user_id"])
        if not user or user.get("disabled") or session["created"] < user.get("revoked_at", 0):
            self.server.sessions.drop(key=session["key"])
            return None, None
        return user, session

    def guard(self, role="viewer", mutation=False, allow_password_change=False):
        self.check_host()
        user, session = self.current()
        if not user:
            raise AuthRequired("로그인이 필요합니다.")
        if mutation:
            self.check_origin()
            if not secrets.compare_digest(self.headers.get("X-CSRF-Token", ""), session["csrf"]):
                raise PermissionError("요청 토큰을 확인할 수 없습니다. 화면을 새로고침하세요.")
        if user.get("must_change_password") and not allow_password_change:
            raise PermissionError("임시 비밀번호입니다. 비밀번호를 먼저 변경하세요.")
        if auth.ROLE_RANK.get(user["role"], -1) < auth.ROLE_RANK[role]:
            raise PermissionError(f"{auth.ROLES[role]} 이상 권한이 필요합니다.")
        self.user, self.session = user, session
        return user

    def audit(self, action, target="", detail=""):
        auth.audit(getattr(self, "user", None), self.client_ip(), action, target, detail)

    def cookie(self, token, max_age=None):
        secure = "; Secure" if self.server.secure_cookie else ""
        age = f"; Max-Age={max_age}" if max_age is not None else ""
        return f"{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/{secure}{age}"

    def redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def login(self, body):
        self.check_origin()
        ip = self.client_ip()
        if not auth.has_users():
            raise PermissionError("사용자 계정이 없습니다. 서버에서 scripts/manage_users.py create-admin 으로 관리자를 만드세요.")
        user = auth.authenticate(body.get("username"), body.get("password"), ip, self.server.sessions)
        token = self.server.sessions.create(user["id"], ip)
        session = self.server.sessions.get(token)
        return self.reply(200, {"user": auth.public_user(user), "csrf": session["csrf"]},
                          headers={"Set-Cookie": self.cookie(token)})

    def users(self, path, body):
        sessions = self.server.sessions
        if path == "/api/users":
            user, password = auth.create_user(body.get("username"), body.get("role"), body.get("display_name", ""))
            self.audit("user.create", user["username"], user["role"])
            return self.reply(201, {"user": auth.public_user(user), "temp_password": password})
        if path == "/api/users/update":
            changes = {k: body[k] for k in ("role", "display_name", "disabled", "unlock", "reset_password") if k in body}
            user, temp = auth.admin_update(self.user, body.get("id"), changes, sessions)
            self.audit("user.update", user["username"], ",".join(f"{k}={v}" for k, v in changes.items()
                                                                if k != "display_name")[:200])
            return self.reply(200, {"user": auth.public_user(user), "temp_password": temp})
        if path == "/api/users/delete":
            user = auth.delete_user(self.user, body.get("id"), sessions)
            self.audit("user.delete", user["username"])
            return self.reply(200, {"deleted": user["id"]})
        raise KeyError("API를 찾을 수 없습니다.")

    def do_GET(self):
        try:
            self.check_host()
            parts = urllib.parse.urlsplit(self.path)
            path = parts.path
            if path == "/api/health":
                return self.reply(200, {"status": "ok"})
            if not path.startswith("/api/"):
                static = {"/": "index.html", "/login": "login.html", "/app.js": "app.js", "/advisory.js": "advisory.js", "/posture.js": "posture.js", "/products.js": "products.js", "/ctxchat.js": "ctxchat.js", "/chat.js": "chat.js",
                          "/users.js": "users.js", "/login.js": "login.js", "/styles.css": "styles.css",
                          "/ministry-logo.jpg": "ministry-logo.jpg"}
                if path not in static:
                    return self.reply(404, {"error": "파일을 찾을 수 없습니다."})
                if path in ("/", "/login"):
                    user, _ = self.current()
                    if path == "/" and (not user or user.get("must_change_password")):
                        return self.redirect("/login")
                    if path == "/login" and user and not user.get("must_change_password") and "logout" not in parts.query:
                        return self.redirect("/")
                f = ROOT / "static" / static[path]
                mime = {".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".jpg": "image/jpeg"}[f.suffix]
                return self.reply(200, f.read_bytes(), mime + ("; charset=utf-8" if f.suffix != ".jpg" else ""))
            if path == "/api/login-state":
                user, session = self.current()
                return self.reply(200, {"has_users": auth.has_users(),
                                        "user": auth.public_user(user) if user else None,
                                        "csrf": session["csrf"] if session else None,
                                        "password_rule": f"{auth.MIN_PASSWORD}자 이상, 아이디 미포함"})
            if path == "/api/me":
                user = self.guard(allow_password_change=True)
                return self.reply(200, {"user": auth.public_user(user), "csrf": self.session["csrf"]})
            if path in ("/api/users", "/api/audit"):
                self.guard("admin")
                if path == "/api/users":
                    return self.reply(200, {"users": [auth.public_user(u) for u in auth.load_users()["users"]],
                                            "roles": auth.ROLES})
                return self.reply(200, {"entries": auth.read_audit()})
            self.guard("operator" if path == "/api/sources" else "viewer")
            if path == "/api/bootstrap":
                return self.reply(200, {"csrf": self.session["csrf"], "user": auth.public_user(self.user), "roles": auth.ROLES,
                                        "settings": public_settings(), "skills": CATALOG,
                                        "tools": tool_status(), "upstream_commit": UPSTREAM_COMMIT, "jobs": self.server.manager.list()})
            if path == "/api/settings":
                return self.reply(200, public_settings())
            if path == "/api/sources":
                query = urllib.parse.parse_qs(parts.query)
                return self.reply(200, browse_source(query.get("path", [""])[0]))
            if path == "/api/jobs":
                return self.reply(200, self.server.manager.list())
            if path == "/api/advisories":
                return self.reply(200, {"advisories": advisory_service.list_all(),
                                        "products": {k: v[0] for k, v in adv.KNOWN_PRODUCTS.items()},
                                        "builtin": list(adv.BUILTIN_PRODUCTS), "custom_products": product_catalog.read(),
                                        "result_labels": STATUS_LABELS, "action_labels": advisory_service.ACTION_STATUSES,
                                        "pdf": advisory_service.pdf_available()})
            if path == "/api/assets":
                return self.reply(200, assets.load())
            if path == "/api/assets/posture":
                return self.reply(200, advisory_service.posture())
            if path == "/api/advisories/duplicates":
                return self.reply(200, {"groups": advisory_service.duplicate_groups()})
            if path.startswith("/api/advisories/"):
                rest = path[len("/api/advisories/"):].split("/")
                if len(rest) == 1:
                    return self.reply(200, advisory_service.detail(rest[0]))
                if len(rest) == 2 and rest[1] == "report.csv":
                    advisory_service.path_for(rest[0])
                    return self.reply(200, advisory_service.report_csv(rest[0]), "text/csv; charset=utf-8",
                                      {"Content-Disposition": f'attachment; filename="advisory-{rest[0]}.csv"'})
            if path.startswith("/api/jobs/"):
                rest = path[len("/api/jobs/"):].split("/")
                job = self.server.manager.get(rest[0])
                if len(rest) == 2 and rest[1] == "report":
                    return self.reply(200, job, headers={"Content-Disposition": f'attachment; filename="security-report-{job["id"]}.json"'})
                if len(rest) == 2 and rest[1] == "llm-log":
                    log = llm_log.load(job["id"])
                    if not log:
                        return self.reply(404, {"error": "이 점검에는 LLM 대화 기록이 없습니다."})
                    self.audit("scan.llm_log", job["id"])
                    return self.reply(200, log, headers={"Content-Disposition": f'attachment; filename="llm-log-{job["id"]}.json"'})
                if len(rest) == 1:
                    return self.reply(200, job)
            self.reply(404, {"error": "API를 찾을 수 없습니다."})
        except AuthRequired as e:
            self.reply(401, {"error": str(e), "login": True})
        except PermissionError as e:
            self.reply(403, {"error": str(e)})
        except KeyError as e:
            self.reply(404, {"error": e.args[0] if e.args and isinstance(e.args[0], str) and "찾을 수 없습니다" in e.args[0]
                             else "점검 작업을 찾을 수 없습니다."})
        except (ValueError, OSError) as e:
            self.reply(400, {"error": str(e)[:500]})
        except Exception:
            self.reply(500, {"error": "요청 처리에 실패했습니다."})

    def do_POST(self):
        try:
            self.check_host()
            path = urllib.parse.urlsplit(self.path).path
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                raise ValueError("application/json 요청만 허용합니다.")
            length = int(self.headers.get("Content-Length", "0"))
            # Package lists may be up to 100 MB of text; JSON escaping of tabs and newlines adds a little.
            limit = 130 * 1024 * 1024 if path == "/api/assets/inventory" else 36 * 1024 * 1024
            if length <= 0 or length > limit:
                return self.reply(413, {"error": "요청 크기가 허용 범위를 초과했습니다."})
            if length > 36 * 1024 * 1024:  # only an authorized user may make the server buffer a large body
                self.guard(ROUTE_ROLES[path], mutation=True)
            self.connection.settimeout(30)
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("요청 본문이 완전하지 않습니다.")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("JSON 객체가 필요합니다.")
            if path == "/api/login":
                return self.login(body)
            if path in ("/api/logout", "/api/me/password"):
                user = self.guard(mutation=True, allow_password_change=True)
                if path == "/api/logout":
                    self.server.sessions.drop(key=self.session["key"])
                    self.audit("logout", user["username"])
                    return self.reply(200, {"ok": True}, headers={"Set-Cookie": self.cookie("", 0)})
                auth.change_password(user["id"], body.get("current"), body.get("new"), self.server.sessions,
                                     keep_key=self.session["key"])
                self.audit("password.change", user["username"])
                return self.reply(200, {"user": auth.public_user(auth.find(auth.load_users(), user_id=user["id"]))})
            role = ROUTE_ROLES.get(path) or next((r for prefix, r in PREFIX_ROLES if path.startswith(prefix)), None)
            if path.startswith("/api/advisories/") and path.endswith("/delete"):
                role = "admin"  # deleting an advisory removes its action history
            if path.endswith("/chat") and path.startswith(("/api/jobs/", "/api/advisories/", "/api/assets/posture/")):
                role = "viewer"  # asking about a report, an advisory or the posture view changes nothing
            self.guard(role or "admin", mutation=True)
            if path.startswith("/api/users"):
                return self.users(path, body)
            if path == "/api/settings":
                self.audit("settings.update", "", ",".join(sorted(k for k in body if k != "api_key")) +
                           (",api_key" if body.get("api_key") else ""))
                with LOCK:
                    settings = merge_settings(body, load_settings())
                    atomic_json(DATA / "settings.json", settings)
                return self.reply(200, public_settings(settings))
            if path == "/api/models":
                current = load_settings()
                # Draft connection test need not enable LLM or choose a model.
                draft = dict(body)
                draft["llm_enabled"] = False
                settings = merge_settings(draft, current)
                return self.reply(200, llm.check_connection(settings))
            if path == "/api/discovery":
                return self.reply(200, discover(body, load_settings()))
            if path == "/api/uploads":
                self.audit("upload", "", str(body.get("type") or "zip")[:20])
                if body.get("type") == "folder":
                    return self.reply(201, upload_folder(body.get("files")))
                return self.reply(201, upload_zip(body.get("data")))
            if path == "/api/jobs":
                job = self.server.manager.create(body, load_settings(), actor=self.user["username"])
                self.audit("scan.start", job["id"], f"{job['kind']} · {job.get('target_name', '')}")
                return self.reply(201, job)
            if path == "/api/advisories":
                record = advisory_service.create(body, actor=self.user["username"])
                if record.get("duplicate"):
                    self.audit("advisory.duplicate", record["id"], record["title"][:100])
                    return self.reply(200, record)
                self.audit("advisory.create", record["id"], record["title"][:100])
                return self.reply(201, record)
            if path == "/api/advisories/merge":
                removed = body.get("remove") if isinstance(body.get("remove"), list) else []
                record = advisory_service.merge(str(body.get("keep", "")), [str(x) for x in removed][:20],
                                                actor=self.user["username"])
                self.audit("advisory.merge", record["id"], ("← " + ", ".join(str(x) for x in removed))[:200])
                return self.reply(200, record)
            if path.startswith("/api/advisories/"):
                rest = path[len("/api/advisories/"):].split("/")
                if len(rest) == 1:
                    self.audit("advisory.update", rest[0], ",".join(sorted(body))[:200])
                    return self.reply(200, advisory_service.update(rest[0], body))
                action = rest[1] if len(rest) == 2 else ""
                if action == "assess":
                    self.audit("advisory.assess", rest[0])
                    return self.reply(200, advisory_service.assess(rest[0], body.get("collect", True) is not False))
                if action == "status":
                    self.audit("advisory.status", rest[0], f"{str(body.get('key', ''))[:80]} → {str(body.get('status', ''))[:20]}")
                    return self.reply(200, advisory_service.set_status(rest[0], body, actor=self.user["username"]))
                if action == "chat":
                    context = advisory_service.chat_context(rest[0])
                    self.audit("advisory.chat", rest[0])
                    return self.reply(200, llm.context_chat(
                        load_settings(), "보안권고문과 판정·조치 현황 JSON", context, body,
                        trace={"job": "adv-" + rest[0], "stage": "advisory-chat", "actor": self.user.get("username")}))
                if action == "delete":
                    self.audit("advisory.delete", rest[0])
                    return self.reply(200, advisory_service.delete(rest[0]))
            if path == "/api/assets/posture/chat":
                host = str(body.get("host") or "")[:200] or None
                advisory_id = str(body.get("advisory") or "") or None
                if advisory_id:
                    advisory_service.path_for(advisory_id)  # rejects malformed ids
                context = advisory_service.posture_context(host, advisory_id)
                self.audit("posture.chat", host or "", advisory_id or "")
                return self.reply(200, llm.context_chat(
                    load_settings(), "보유 시스템별 보안권고 조치 현황 JSON", context, body,
                    trace={"job": "posture", "stage": "posture-chat", "actor": self.user.get("username"),
                           "finding": "|".join(x for x in (host, advisory_id) if x) or None}))
            if path == "/api/assets/collect":
                self.audit("asset.collect")
                return self.reply(200, assets.collect())
            if path == "/api/assets":
                self.audit("asset.add", "", f"{len(body.get('assets') or [])}건")
                return self.reply(201, assets.add_manual(body.get("assets")))
            if path == "/api/assets/import":
                self.audit("asset.import")
                return self.reply(201, assets.import_csv(body.get("csv")))
            if path == "/api/assets/inventory":
                host = str(body.get("host", ""))[:80]
                try:
                    data = assets.import_inventory(body.get("text"), host, str(body.get("name", "")),
                                                   str(body.get("on_conflict", "")))
                except assets.ImportConflict as e:  # the user chooses: replace, import separately or rename
                    return self.reply(409, {"error": str(e), "conflict": e.detail})
                latest = max(data.get("imports") or [{}], key=lambda x: x.get("imported_at", ""))
                self.audit("asset.inventory", str(latest.get("host", host))[:80],
                           str(body.get("name", ""))[:120])
                return self.reply(201, data)
            if path in ("/api/products", "/api/products/delete"):  # administrators only (unlisted route)
                if path == "/api/products":
                    product, products = product_catalog.save(body, self.user["username"])
                    self.audit("product.save", product["key"], product["name"][:60])
                else:
                    products = product_catalog.delete(str(body.get("key", "")))
                    self.audit("product.delete", str(body.get("key", ""))[:80])
                    product = None
                assets.apply_custom()  # every stored list, so the change applies without re-uploading
                return self.reply(200, {"product": product, "custom_products": products,
                                        "products": {k: v[0] for k, v in adv.KNOWN_PRODUCTS.items()}})
            if path == "/api/assets/inventory/rename":
                old, new = str(body.get("host", "")), str(body.get("new_host", ""))
                data = advisory_service.rename_system(old, new)
                self.audit("asset.inventory.rename", old[:80], new[:80])
                return self.reply(200, data)
            if path == "/api/assets/inventory/delete":
                self.audit("asset.inventory.delete", str(body.get("host", ""))[:80])
                return self.reply(200, assets.delete_import(str(body.get("host", ""))))
            if path == "/api/assets/delete":
                self.audit("asset.delete", str(body.get("id", ""))[:120])
                return self.reply(200, assets.delete(str(body.get("id", ""))))
            if path.startswith("/api/jobs/") and path.endswith("/chat"):
                identifier = path.split("/")[3]
                report = self.server.manager.get(identifier)
                self.audit("scan.chat", identifier)
                return self.reply(200, llm.chat(load_settings(), report, body, actor=self.user.get("username")))
            if path.startswith("/api/jobs/") and path.endswith("/cancel"):
                identifier = path.split("/")[3]
                self.audit("scan.cancel", identifier)
                return self.reply(200, self.server.manager.cancel(identifier))
            self.reply(404, {"error": "API를 찾을 수 없습니다."})
        except AuthRequired as e:
            self.reply(401, {"error": str(e), "login": True})
        except PermissionError as e:
            self.reply(403, {"error": str(e)})
        except KeyError as e:
            self.reply(404, {"error": e.args[0] if e.args and isinstance(e.args[0], str) and "찾을 수 없습니다" in e.args[0]
                             else "점검 작업을 찾을 수 없습니다."})
        except (ValueError, OSError) as e:
            self.reply(400, {"error": str(e)[:500]})
        except Exception:
            self.reply(500, {"error": "요청 처리에 실패했습니다."})


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port=8787, host="0.0.0.0", allowed_hosts=None, secure_cookie=False):
        super().__init__((host, port), Handler)
        product_catalog.apply()  # administrator-added advisory products
        self.allowed_hostnames = {"localhost", *(x.lower().rstrip(".") for x in (allowed_hosts or []))}
        self.sessions = auth.Sessions()
        self.secure_cookie = secure_cookie
        self.manager = Manager()

    def host_allowed(self, authority):
        try:
            parsed = urllib.parse.urlsplit("//" + authority)
            hostname = parsed.hostname
            if not hostname or parsed.username or parsed.password:
                return False
            if parsed.port not in (None, self.server_port):
                return False
            try:
                ipaddress.ip_address(hostname)
                return True
            except ValueError:
                return hostname.lower().rstrip(".") in self.allowed_hostnames
        except ValueError:
            return False


def main():
    parser = argparse.ArgumentParser(description="로컬 앱 보안 점검 웹앱")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--host", default="0.0.0.0", help="바인딩 주소 (기본: 모든 IPv4 인터페이스)")
    parser.add_argument("--allowed-host", action="append", default=[], help="IP 외에 허용할 DNS 호스트명 (반복 지정 가능)")
    parser.add_argument("--secure-cookie", action="store_true", help="HTTPS 리버스 프록시 뒤에서 세션 쿠키에 Secure 속성 지정")
    args = parser.parse_args()
    prepare()
    local_bins = [str(DATA / "bin"), str(ROOT / ".venv" / "bin")]
    os.environ["PATH"] = os.pathsep.join(local_bins + [os.environ.get("PATH", "")])
    server = Server(args.port, args.host, args.allowed_host, args.secure_cookie)
    print(f"앱 보안 점검: http://{args.host}:{server.server_port}", flush=True)
    if not auth.has_users():
        print("사용자 계정이 없습니다. 먼저 관리자를 만드세요: python3 scripts/manage_users.py create-admin <아이디>", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n점검 작업을 정리하고 있습니다.", flush=True)
    finally:
        server.manager.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
