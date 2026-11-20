import argparse
import http.cookies
import ipaddress
import json
import os
import pathlib
import secrets
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import llm
from .discovery import discover
from .catalog import CATALOG, UPSTREAM_COMMIT
from .jobs import Manager
from .network import validate_url
from .scanning import tool_status
from .storage import ROOT, DATA, LOCK, prepare, load_settings, public_settings, atomic_json, upload_zip, upload_folder, resolve_source
from . import advisory_service, assets
from .advisories import KNOWN_PRODUCTS, STATUS_LABELS


def merge_settings(body, current):
    result = dict(current)
    for key in ("base_url", "model", "source_path", "site_url", "target_name"):
        if key in body:
            if not isinstance(body[key], str) or len(body[key]) > 2048:
                raise ValueError("설정 문자열이 올바르지 않습니다: " + key)
            result[key] = body[key].strip()
    result["base_url"] = validate_url(result["base_url"]).rstrip("/")
    if urllib.parse.urlsplit(result["base_url"]).query:
        raise ValueError("Open WebUI 기본 URL에는 쿼리를 넣지 마세요.")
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
    if "llm_enabled" in body:
        if not isinstance(body["llm_enabled"], bool):
            raise ValueError("LLM 활성화 값이 올바르지 않습니다.")
        result["llm_enabled"] = body["llm_enabled"]
    for key, lower, upper in [("timeout", 10, 300), ("max_tokens", 256, 8192)]:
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

    def guard(self, mutation=False):
        host = self.headers.get("Host", "")
        if not self.server.host_allowed(host):
            raise PermissionError("허용되지 않은 Host입니다.")
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            raise PermissionError("세션을 확인할 수 없습니다.")
        token = cookie.get("security_session")
        if not token or not secrets.compare_digest(token.value, self.server.session):
            raise PermissionError("웹 화면을 열어 로컬 세션을 시작하세요.")
        if mutation:
            if self.headers.get("Origin") != "http://" + host:
                raise PermissionError("동일 출처 요청만 허용합니다.")
            if not secrets.compare_digest(self.headers.get("X-CSRF-Token", ""), self.server.csrf):
                raise PermissionError("요청 토큰을 확인할 수 없습니다. 화면을 새로고침하세요.")

    def do_GET(self):
        try:
            if not self.server.host_allowed(self.headers.get("Host", "")):
                raise PermissionError("허용되지 않은 Host입니다.")
            parts = urllib.parse.urlsplit(self.path)
            path = parts.path
            if path == "/api/health":
                return self.reply(200, {"status": "ok"})
            if not path.startswith("/api/"):
                static = {"/": "index.html", "/app.js": "app.js", "/advisory.js": "advisory.js", "/styles.css": "styles.css", "/ministry-logo.jpg": "ministry-logo.jpg"}
                if path not in static:
                    return self.reply(404, {"error": "파일을 찾을 수 없습니다."})
                f = ROOT / "static" / static[path]
                mime = {".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".jpg": "image/jpeg"}[f.suffix]
                headers = {"Set-Cookie": "security_session=" + self.server.session + "; HttpOnly; SameSite=Strict; Path=/"} if path == "/" else {}
                return self.reply(200, f.read_bytes(), mime + ("; charset=utf-8" if f.suffix != ".jpg" else ""), headers)
            self.guard()
            if path == "/api/bootstrap":
                return self.reply(200, {"csrf": self.server.csrf, "settings": public_settings(), "skills": CATALOG,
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
                                        "products": {k: v[0] for k, v in KNOWN_PRODUCTS.items()},
                                        "result_labels": STATUS_LABELS, "action_labels": advisory_service.ACTION_STATUSES,
                                        "pdf": advisory_service.pdf_available()})
            if path == "/api/assets":
                return self.reply(200, assets.load())
            if path.startswith("/api/advisories/"):
                rest = path[len("/api/advisories/"):].split("/")
                if len(rest) == 1:
                    return self.reply(200, advisory_service.load(rest[0]))
                if len(rest) == 2 and rest[1] == "report.csv":
                    advisory_service.path_for(rest[0])
                    return self.reply(200, advisory_service.report_csv(rest[0]), "text/csv; charset=utf-8",
                                      {"Content-Disposition": f'attachment; filename="advisory-{rest[0]}.csv"'})
            if path.startswith("/api/jobs/"):
                rest = path[len("/api/jobs/"):].split("/")
                job = self.server.manager.get(rest[0])
                if len(rest) == 2 and rest[1] == "report":
                    return self.reply(200, job, headers={"Content-Disposition": f'attachment; filename="security-report-{job["id"]}.json"'})
                if len(rest) == 1:
                    return self.reply(200, job)
            self.reply(404, {"error": "API를 찾을 수 없습니다."})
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
            self.guard(mutation=True)
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                raise ValueError("application/json 요청만 허용합니다.")
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 36 * 1024 * 1024:
                return self.reply(413, {"error": "요청 크기가 허용 범위를 초과했습니다."})
            self.connection.settimeout(30)
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("요청 본문이 완전하지 않습니다.")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("JSON 객체가 필요합니다.")
            path = urllib.parse.urlsplit(self.path).path
            if path == "/api/settings":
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
                return self.reply(200, {"models": llm.models(settings)})
            if path == "/api/discovery":
                return self.reply(200, discover(body, load_settings()))
            if path == "/api/uploads":
                if body.get("type") == "folder":
                    return self.reply(201, upload_folder(body.get("files")))
                return self.reply(201, upload_zip(body.get("data")))
            if path == "/api/jobs":
                return self.reply(201, self.server.manager.create(body, load_settings()))
            if path == "/api/advisories":
                return self.reply(201, advisory_service.create(body))
            if path.startswith("/api/advisories/"):
                rest = path[len("/api/advisories/"):].split("/")
                if len(rest) == 1:
                    return self.reply(200, advisory_service.update(rest[0], body))
                action = rest[1] if len(rest) == 2 else ""
                if action == "assess":
                    return self.reply(200, advisory_service.assess(rest[0], body.get("collect", True) is not False))
                if action == "status":
                    return self.reply(200, advisory_service.set_status(rest[0], body))
                if action == "delete":
                    return self.reply(200, advisory_service.delete(rest[0]))
            if path == "/api/assets/collect":
                return self.reply(200, assets.collect())
            if path == "/api/assets":
                return self.reply(201, assets.add_manual(body.get("assets")))
            if path == "/api/assets/import":
                return self.reply(201, assets.import_csv(body.get("csv")))
            if path == "/api/assets/delete":
                return self.reply(200, assets.delete(str(body.get("id", ""))))
            if path.startswith("/api/jobs/") and path.endswith("/cancel"):
                identifier = path.split("/")[3]
                return self.reply(200, self.server.manager.cancel(identifier))
            self.reply(404, {"error": "API를 찾을 수 없습니다."})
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

    def __init__(self, port=8787, host="0.0.0.0", allowed_hosts=None):
        super().__init__((host, port), Handler)
        self.allowed_hostnames = {"localhost", *(x.lower().rstrip(".") for x in (allowed_hosts or []))}
        self.session = secrets.token_urlsafe(32)
        self.csrf = secrets.token_urlsafe(32)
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
    args = parser.parse_args()
    prepare()
    local_bins = [str(DATA / "bin"), str(ROOT / ".venv" / "bin")]
    os.environ["PATH"] = os.pathsep.join(local_bins + [os.environ.get("PATH", "")])
    server = Server(args.port, args.host, args.allowed_host)
    print(f"앱 보안 점검: http://{args.host}:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n점검 작업을 정리하고 있습니다.", flush=True)
    finally:
        server.manager.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
