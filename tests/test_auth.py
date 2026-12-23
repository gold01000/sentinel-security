"""Accounts, sessions, role enforcement and audit logging."""
import atexit
import http.client
import json
import os
import pathlib
import tempfile
import threading
import time
import unittest

TEST_ROOT = tempfile.TemporaryDirectory(prefix="sentinel-auth-test-")
atexit.register(TEST_ROOT.cleanup)
os.environ.setdefault("SECURITY_DATA_DIR", str(pathlib.Path(TEST_ROOT.name) / "data"))
os.environ.setdefault("SECURITY_SOURCE_ROOTS", TEST_ROOT.name)

from security_app import auth
from security_app.server import Server
from security_app.storage import prepare


class Client:
    def __init__(self, port):
        self.port, self.cookie, self.csrf = port, "", ""

    def call(self, method, path, body=None, origin=True, csrf=True):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        headers = {"Host": f"127.0.0.1:{self.port}"}
        if self.cookie:
            headers["Cookie"] = "sentinel_session=" + self.cookie
        if origin:
            headers["Origin"] = f"http://127.0.0.1:{self.port}"
        if csrf and self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        raw = None
        if body is not None:
            raw, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        conn.request(method, path, raw, headers)
        r = conn.getresponse()
        data, cookie, location = r.read(), r.getheader("Set-Cookie"), r.getheader("Location")
        conn.close()
        try:
            data = json.loads(data)
        except ValueError:
            data = data.decode()
        return r.status, data, cookie, location

    def login(self, username, password):
        status, data, cookie, _ = self.call("POST", "/api/login", {"username": username, "password": password})
        if status == 200:
            self.cookie = cookie.split(";", 1)[0].split("=", 1)[1]
            self.csrf = data["csrf"]
        return status, data, cookie


def make_user(username, role, password, must_change=False):
    if not auth.find(auth.load_users(), username=username):
        auth.create_user(username, role, username, password, must_change=must_change)


class AuthUnitTests(unittest.TestCase):
    def test_hash_and_policy(self):
        h = auth.hash_password("correct horse battery")
        self.assertTrue(h.startswith("scrypt$"))
        self.assertTrue(auth.verify_password("correct horse battery", h))
        self.assertFalse(auth.verify_password("wrong", h))
        self.assertFalse(auth.verify_password("x", "garbage"))
        for bad in ["short", "aaaaaaaaaaaa", "unit-admin-2026x"]:
            with self.assertRaises(ValueError):
                auth.check_password_policy(bad, "unit-admin")
        self.assertRegex(auth.temp_password(), r"^[\w]{4}-[\w]{4}-[\w]{4}-[\w]{4}$")

    def test_lockout_and_generic_errors(self):
        make_user("lock-me", "viewer", "lk-secret-pass-1")
        sessions = auth.Sessions()
        for _ in range(auth.LOCK_AFTER):
            with self.assertRaises(PermissionError) as ctx:
                auth.authenticate("lock-me", "nope-nope-nope", "10.0.0.1", sessions)
            self.assertEqual(str(ctx.exception), auth.GENERIC_LOGIN_ERROR)
        with self.assertRaises(PermissionError) as ctx:
            auth.authenticate("lock-me", "lk-secret-pass-1", "10.0.0.2", sessions)
        self.assertIn("잠시 잠겼습니다", str(ctx.exception))
        with self.assertRaises(PermissionError) as ctx:
            auth.authenticate("no-such-user", "whatever-pass", "10.0.0.3", sessions)
        self.assertEqual(str(ctx.exception), auth.GENERIC_LOGIN_ERROR)

    def test_ip_throttle(self):
        sessions = auth.Sessions()
        for _ in range(auth.IP_MAX_FAILURES):
            sessions.ip_failed("10.9.9.9")
        with self.assertRaises(PermissionError):
            auth.authenticate("anyone", "anything-goes", "10.9.9.9", sessions)

    def test_session_expiry(self):
        sessions = auth.Sessions()
        token = sessions.create("u1", "ip")
        self.assertIsNotNone(sessions.get(token))
        with sessions.lock:
            next(iter(sessions.items.values()))["seen"] -= auth.SESSION_IDLE + 1
        self.assertIsNone(sessions.get(token))
        self.assertIsNone(sessions.get("x" * 200))


class AuthHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        prepare()
        cls.app = Server(0)
        threading.Thread(target=cls.app.serve_forever, daemon=True).start()
        make_user("http-admin", "admin", "adm-secret-pass-1")
        make_user("http-operator", "operator", "op-secret-pass-1")
        make_user("http-viewer", "viewer", "vw-secret-pass-1")

    @classmethod
    def tearDownClass(cls):
        cls.app.shutdown()
        cls.app.manager.shutdown()
        cls.app.server_close()

    def client(self, username=None, password=None):
        c = Client(self.app.server_port)
        if username:
            status, data, _ = c.login(username, password)
            self.assertEqual(status, 200, data)
        return c

    def test_login_cookie_and_redirects(self):
        c = Client(self.app.server_port)
        self.assertEqual(c.call("GET", "/")[0], 302)
        self.assertEqual(c.call("GET", "/api/bootstrap")[0], 401)
        status, data, cookie = c.login("http-admin", "adm-secret-pass-1")
        self.assertEqual(status, 200)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertNotIn("password", data["user"])
        self.assertNotIn("scrypt$", json.dumps(data))
        self.assertEqual(c.call("GET", "/")[0], 200)
        self.assertEqual(c.call("GET", "/login")[0], 302)
        status, boot, _, _ = c.call("GET", "/api/bootstrap")
        self.assertEqual((status, boot["user"]["role"]), (200, "admin"))

    def test_login_requires_same_origin_and_rejects_bad_password(self):
        c = Client(self.app.server_port)
        status, _, _, _ = c.call("POST", "/api/login", {"username": "http-admin", "password": "adm-secret-pass-1"},
                                 origin=False)
        self.assertEqual(status, 403)
        status, data, _ = c.login("http-admin", "wrong-password-xx")
        self.assertEqual((status, data["error"]), (403, auth.GENERIC_LOGIN_ERROR))

    def test_role_enforcement(self):
        viewer = self.client("http-viewer", "vw-secret-pass-1")
        operator = self.client("http-operator", "op-secret-pass-1")
        admin = self.client("http-admin", "adm-secret-pass-1")
        self.assertEqual(viewer.call("GET", "/api/jobs")[0], 200)
        self.assertEqual(viewer.call("GET", "/api/advisories")[0], 200)
        self.assertEqual(viewer.call("POST", "/api/jobs", {"kind": "source"})[0], 403)
        self.assertEqual(viewer.call("POST", "/api/assets/collect", {})[0], 403)
        self.assertEqual(viewer.call("POST", "/api/assets/inventory/rename", {"host": "a", "new_host": "b"})[0], 403)
        self.assertEqual(operator.call("POST", "/api/assets/inventory/rename", {"host": "없는서버", "new_host": "b"})[0], 400)
        listing = "# host: dup-host\n# manager: dpkg\nopenssl\t3.0.13\tii\n"
        self.assertEqual(operator.call("POST", "/api/assets/inventory", {"text": listing, "name": "a.txt"})[0], 201)
        status, body, _, _ = operator.call("POST", "/api/assets/inventory", {"text": listing, "name": "b.txt"})
        self.assertEqual((status, body["conflict"]["kind"]), (409, "same_name"))
        self.assertEqual(operator.call("POST", "/api/assets/inventory", {"text": listing, "on_conflict": "replace"})[0], 201)
        self.assertEqual(operator.call("POST", "/api/assets/inventory/delete", {"host": "dup-host"})[0], 200)
        self.assertEqual(viewer.call("GET", "/api/sources")[0], 403)
        self.assertEqual(operator.call("POST", "/api/settings", {})[0], 403)
        self.assertEqual(operator.call("GET", "/api/users")[0], 403)
        self.assertEqual(operator.call("POST", "/api/advisories/" + "a" * 24 + "/delete", {})[0], 403)
        self.assertEqual(operator.call("POST", "/api/products", {"name": "Zabbix Agent", "aliases": ["Zabbix Agent"]})[0], 403)
        self.assertEqual(operator.call("POST", "/api/products/delete", {"key": "x-zabbix-agent"})[0], 403)
        status, data, _, _ = operator.call("POST", "/api/advisories", {"text": "테스트 권고문 " * 10})
        self.assertEqual(status, 201, data)
        self.assertEqual(data["created_by"], "http-operator")
        self.assertEqual(admin.call("POST", f"/api/advisories/{data['id']}/delete", {})[0], 200)
        self.assertEqual(admin.call("GET", "/api/users")[0], 200)
        # CSRF still required for logged-in mutations.
        self.assertEqual(operator.call("POST", "/api/advisories", {"text": "x" * 40}, csrf=False)[0], 403)

    def test_user_lifecycle_and_audit(self):
        admin = self.client("http-admin", "adm-secret-pass-1")
        status, created, _, _ = admin.call("POST", "/api/users", {"username": "temp-user", "role": "viewer"})
        self.assertEqual(status, 201, created)
        temp = created["temp_password"]
        user = Client(self.app.server_port)
        self.assertEqual(user.login("temp-user", temp)[0], 200)
        status, data, _, _ = user.call("GET", "/api/bootstrap")
        self.assertEqual(status, 403)
        self.assertIn("비밀번호를 먼저 변경", data["error"])
        self.assertEqual(user.call("GET", "/")[0], 302)
        status, data, _, _ = user.call("POST", "/api/me/password", {"current": temp, "new": "temp-user"})
        self.assertEqual(status, 400)
        self.assertEqual(user.call("POST", "/api/me/password", {"current": temp, "new": "fresh-password-77"})[0], 200)
        self.assertEqual(user.call("GET", "/api/bootstrap")[0], 200)
        # Role change ends the user's sessions immediately.
        uid = created["user"]["id"]
        self.assertEqual(admin.call("POST", "/api/users/update", {"id": uid, "role": "operator"})[0], 200)
        self.assertEqual(user.call("GET", "/api/bootstrap")[0], 401)
        self.assertEqual(user.login("temp-user", "fresh-password-77")[0], 200)
        status, boot, _, _ = user.call("GET", "/api/bootstrap")
        self.assertEqual(boot["user"]["role"], "operator")
        # Disable, then delete.
        self.assertEqual(admin.call("POST", "/api/users/update", {"id": uid, "disabled": True})[0], 200)
        self.assertEqual(user.call("GET", "/api/bootstrap")[0], 401)
        self.assertEqual(user.login("temp-user", "fresh-password-77")[0], 403)
        self.assertEqual(admin.call("POST", "/api/users/delete", {"id": uid})[0], 200)
        # Self-protection.
        me = auth.find(auth.load_users(), username="http-admin")["id"]
        self.assertEqual(admin.call("POST", "/api/users/update", {"id": me, "role": "viewer"})[0], 400)
        self.assertEqual(admin.call("POST", "/api/users/delete", {"id": me})[0], 400)
        # Audit trail has the events without secrets.
        status, audit_log, _, _ = admin.call("GET", "/api/audit")
        actions = [e["action"] for e in audit_log["entries"]]
        for action in ("user.create", "password.change", "user.update", "user.delete", "login.success"):
            self.assertIn(action, actions)
        text = json.dumps(audit_log, ensure_ascii=False)
        self.assertNotIn(temp, text)
        self.assertNotIn("fresh-password-77", text)

    def test_logout_and_revocation(self):
        c = self.client("http-viewer", "vw-secret-pass-1")
        status, _, cookie, _ = c.call("POST", "/api/logout", {})
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=0", cookie)
        self.assertEqual(c.call("GET", "/api/bootstrap")[0], 401)
        c = self.client("http-viewer", "vw-secret-pass-1")
        with auth.LOCK:
            data = auth.load_users()
            auth.find(data, username="http-viewer")["revoked_at"] = time.time() + 1
            auth.save_users(data)
        try:
            self.assertEqual(c.call("GET", "/api/bootstrap")[0], 401)
        finally:
            with auth.LOCK:
                data = auth.load_users()
                auth.find(data, username="http-viewer").pop("revoked_at", None)
                auth.save_users(data)


if __name__ == "__main__":
    unittest.main()
