"""Bounded HTTP requests: no cross-origin redirects or ambient proxy credentials."""
import errno
import json
import http.cookiejar
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser


def validate_url(value):
    if not isinstance(value, str) or len(value) > 2048 or any(ord(c) < 32 for c in value):
        raise ValueError("올바른 HTTP(S) URL을 입력하세요.")
    p = urllib.parse.urlsplit(value.strip())
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password or p.fragment:
        raise ValueError("인증정보·fragment가 없는 HTTP(S) URL을 입력하세요.")
    try:
        _ = p.port
    except ValueError as e:
        raise ValueError("올바르지 않은 포트입니다.") from e
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))


def origin(url):
    p = urllib.parse.urlsplit(url)
    return p.scheme.lower(), p.hostname.lower(), p.port or (443 if p.scheme == "https" else 80)


def scoped_url(base, path):
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or "#" in path:
        raise ValueError("API 경로는 /로 시작하는 동일 사이트의 경로여야 합니다.")
    result = validate_url(urllib.parse.urljoin(base, path))
    if origin(result) != origin(base):
        raise ValueError("선택한 사이트 밖의 URL은 검사할 수 없습니다.")
    return result


class ConnectionFailed(ValueError):
    """No HTTP response at all (as opposed to an HTTP error status)."""


UNREACHABLE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL}


def connection_error(exc, url):
    """Explain why a request never got an HTTP response (DNS, TLS, refused, timeout...)."""
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    p = urllib.parse.urlsplit(url)
    try:
        port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError:
        port = "?"
    where = f"{p.hostname}:{port}"
    if isinstance(reason, socket.gaierror):
        return (f"HTTP 연결 실패: 서버 이름 {p.hostname}의 IP 주소를 찾지 못했습니다(DNS). "
                "주소 오타를 확인하고, 이 서버에서 해당 도메인을 조회할 수 있는지(내부망 전용 도메인인지) 확인하세요.")
    if isinstance(reason, ssl.SSLCertVerificationError):
        detail = getattr(reason, "verify_message", "") or getattr(reason, "reason", "") or ""
        return (f"HTTP 연결 실패: {where} 서버의 인증서를 검증하지 못했습니다({detail}). "
                "사설 인증서라면 이 서버의 신뢰 인증서 목록에 CA를 추가하세요.")
    if isinstance(reason, ssl.SSLError):
        return (f"HTTP 연결 실패: {where} 서버와 TLS 연결을 맺지 못했습니다({getattr(reason, 'reason', '') or reason}). "
                "http/https 구분과 포트를 확인하세요.")
    if isinstance(reason, ConnectionRefusedError):
        return (f"HTTP 연결 실패: {where} 서버가 접속을 거부했습니다. "
                "포트가 맞는지, 서비스가 실행 중인지, 방화벽이 막는지 확인하세요.")
    if isinstance(reason, TimeoutError):
        return (f"HTTP 연결 실패: {where} 서버의 응답 시간이 초과됐습니다. "
                "방화벽이 패킷을 버리거나 서버가 응답하지 않습니다. 망 접근 허용 여부를 확인하세요.")
    if isinstance(reason, ConnectionResetError):
        return f"HTTP 연결 실패: {where} 서버가 연결을 끊었습니다. 프록시·방화벽·서버 로그를 확인하세요."
    if isinstance(reason, OSError) and reason.errno in UNREACHABLE:
        return f"HTTP 연결 실패: {where}로 가는 네트워크 경로가 없습니다. 망 연결·라우팅을 확인하세요."
    detail = reason.strerror if isinstance(reason, OSError) and reason.strerror else str(reason)
    return f"HTTP 연결 실패: {where} ({detail[:200]}). URL·인증서·서비스 상태를 확인하세요."


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _HiddenInputParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.values = {}

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "input":
            return
        item = {str(k).lower(): v for k, v in attrs}
        if item.get("type", "").lower() == "hidden" and item.get("name"):
            self.values[item["name"]] = item.get("value", "")


class AuthenticatedSession:
    """Same-origin cookie/token session used only for an in-memory scan."""
    def __init__(self, base_url):
        self.base_url = validate_url(base_url)
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.jar), NoRedirect())
        self.authorization = ""

    def request(self, url, *, headers=None, body=None, content_type=None, timeout=12, limit=2 * 1024 * 1024):
        url = validate_url(url)
        if origin(url) != origin(self.base_url):
            raise ValueError("선택한 사이트 밖의 URL은 인증 세션으로 요청할 수 없습니다.")
        request_headers = dict(headers or {})
        if self.authorization:
            request_headers["Authorization"] = "Bearer " + self.authorization
        if content_type:
            request_headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=body, headers=request_headers,
                                     method="POST" if body is not None else "GET")
        try:
            response = self.opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            response = e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ConnectionFailed(connection_error(e, url)) from e
        with response:
            data = response.read(limit + 1)
            return {"status": response.status, "headers": dict(response.headers.items()),
                    "cookies": response.headers.get_all("Set-Cookie", []),
                    "text": data[:limit].decode("utf-8", errors="replace"),
                    "truncated": len(data) > limit, "url": url}

    def login(self, config, username, password):
        login_url = scoped_url(self.base_url, config["login_path"])
        fields = {config["username_field"]: username, config["password_field"]: password}
        csrf_field = config.get("csrf_field", "")
        if csrf_field:
            page = self.request(login_url, headers={"Accept": "text/html,*/*"})
            if page["status"] >= 400:
                raise ValueError(f"로그인 페이지 응답 HTTP {page['status']}.")
            parser = _HiddenInputParser()
            parser.feed(page["text"])
            if csrf_field not in parser.values:
                raise ValueError("로그인 페이지에서 지정한 CSRF 필드를 찾지 못했습니다.")
            fields[csrf_field] = parser.values[csrf_field]
        if config["auth_mode"] == "json":
            body = json.dumps(fields).encode()
            content_type = "application/json"
        else:
            body = urllib.parse.urlencode(fields).encode()
            content_type = "application/x-www-form-urlencoded"
        result = self.request(login_url, body=body, content_type=content_type,
                              headers={"Accept": "application/json,text/html,*/*"})
        if result["status"] not in (200, 201, 204, 302, 303):
            raise ValueError(f"로그인 요청이 HTTP {result['status']}로 실패했습니다.")
        token_field = config.get("token_field", "")
        if token_field:
            try:
                value = json.loads(result["text"])
                for part in token_field.split("."):
                    value = value[part]
                if not isinstance(value, str) or not value:
                    raise KeyError(token_field)
                self.authorization = value
            except (ValueError, TypeError, KeyError, json.JSONDecodeError) as e:
                raise ValueError("로그인 응답에서 지정한 토큰 필드를 찾지 못했습니다.") from e
        verify = self.request(scoped_url(self.base_url, config["verify_path"]),
                              headers={"Accept": "application/json,text/html,*/*"})
        if verify["status"] != 200:
            raise ValueError(f"로그인 확인 경로가 HTTP {verify['status']}를 반환했습니다.")
        marker = config.get("success_text", "")
        if marker and marker not in verify["text"]:
            raise ValueError("로그인 확인 응답에서 성공 문구를 찾지 못했습니다.")
        return verify


def insecure_context():
    """TLS without certificate or hostname checks: only for an LLM server the operator chose to trust."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def fetch(url, *, headers=None, body=None, timeout=12, limit=2 * 1024 * 1024, verify=True):
    url = validate_url(url)
    req = urllib.request.Request(url, data=body, headers=headers or {}, method="POST" if body is not None else "GET")
    handlers = [urllib.request.ProxyHandler({}), NoRedirect()]
    if not verify:
        handlers.append(urllib.request.HTTPSHandler(context=insecure_context()))
    opener = urllib.request.build_opener(*handlers)
    try:
        response = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        response = e
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ConnectionFailed(connection_error(e, url)) from e
    with response:
        data = response.read(limit + 1)
        truncated = len(data) > limit
        data = data[:limit]
        return {"status": response.status, "headers": dict(response.headers.items()),
                "cookies": response.headers.get_all("Set-Cookie", []),
                "text": data.decode("utf-8", errors="replace"), "truncated": truncated, "url": url}


def json_request(url, api_key, payload=None, timeout=20, verify=True):
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    result = fetch(url, headers=headers, body=json.dumps(payload).encode() if payload is not None else None,
                   timeout=timeout, limit=4 * 1024 * 1024, verify=verify)
    if result["status"] >= 300:
        detail = ""
        try:
            error = json.loads(result["text"]).get("error")
            message = error.get("message") if isinstance(error, dict) else error
            if isinstance(message, str) and message.strip():
                detail = " (" + message.strip()[:200] + ")"
        except (ValueError, AttributeError):
            pass
        raise ValueError(f"LLM 서버 응답 HTTP {result['status']}{detail}. 주소·API 형식·API 키·권한을 확인하세요.")
    if result["truncated"]:
        raise ValueError("LLM 서버 응답 크기 제한을 초과했습니다.")
    try:
        return json.loads(result["text"])
    except json.JSONDecodeError as e:
        raise ValueError("JSON 응답이 아닙니다. LLM API 기본 URL과 API 형식을 확인하세요.") from e
