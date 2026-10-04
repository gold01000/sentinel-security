"""Bounded static API discovery; candidates are never requested automatically."""
import re
import threading
import time
import urllib.parse
from html.parser import HTMLParser
from .jobs import clean_options
from .catalog import AUTH
from .scanning import Scan, redact

LOCK = threading.BoundedSemaphore(2)

class Scripts(HTMLParser):
    def __init__(self):
        super().__init__(); self.urls = []
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script" and attrs.get("src"):
            self.urls.append(attrs["src"])
        if tag == "link" and attrs.get("rel") == "modulepreload" and attrs.get("href"):
            self.urls.append(attrs["href"])

def discover(body, settings):
    options = clean_options({**body, "kind": "web", "skills": [AUTH], "use_llm": False}, settings)
    if not LOCK.acquire(blocking=False):
        raise ValueError("API 탐색이 실행 중입니다. 잠시 후 다시 시도하세요.")
    try:
        scan = Scan({}, options, settings, lambda _: None, threading.Event())
        base = options["site_url"]
        def local(value, source):
            try:
                url = urllib.parse.urljoin(source, value)
                from .network import origin, scoped_url
                if origin(url) != origin(base): return None
                parsed = urllib.parse.urlsplit(url)
                # Do not retain query strings containing possible credentials.
                path = parsed.path
                scoped_url(base, path)
                return path
            except (ValueError, AttributeError): return None
        pages = [urllib.parse.urlsplit(base).path or "/"] + options.get("page_paths", [])
        queue = [(x, "html") for x in dict.fromkeys(pages)][:5]
        seen = set(); candidates = {}; warnings = []; fetched = 0; js_count = 0
        if len(set(pages)) > 5: warnings.append("페이지 제한으로 첫 5개 페이지만 분석합니다.")
        deadline = time.monotonic() + 45
        while queue and fetched < 25 and time.monotonic() < deadline:
            path, kind = queue.pop(0)
            if path in seen: continue
            seen.add(path)
            try:
                response = scan.get(path, role="a" if scan.has_role("a") else None)
            except ValueError:
                warnings.append("리소스를 읽지 못했습니다: " + redact(path, scan.secrets)); continue
            fetched += 1
            if response["status"] != 200:
                warnings.append(f"HTTP {response['status']}: " + redact(path, scan.secrets)); continue
            if response["truncated"]: warnings.append("응답 일부만 분석했습니다: " + redact(path, scan.secrets))
            text = response["text"].replace("\\/", "/")
            source = urllib.parse.urljoin(base, path)
            # Static literals only. Templates and object IDs require user review.
            for match in re.finditer(r"[\"'`]([^\"'`\s<>]{1,2048})[\"'`]", text):
                value = match.group(1)
                if not re.search(r"(?:^|/)(?:api|rest|graphql)(?:/|$|[?#])", value, re.I): continue
                endpoint = local(value, source)
                if not endpoint or re.search(r"[{}$:]", endpoint) or endpoint.endswith((".js", ".css", ".png", ".svg")): continue
                if len(candidates) >= 200 and endpoint not in candidates: continue
                row = candidates.setdefault(endpoint, {"path": endpoint, "sources": []})
                if path not in row["sources"]: row["sources"].append(redact(path, scan.secrets))
            resources = []
            if kind == "html":
                parser = Scripts(); parser.feed(text); resources = parser.urls
            else:
                resources = re.findall(r"(?:from\s*|import\s*\(|import\s*)[\"']([^\"']+\.m?js(?:[?][^\"']*)?)[\"']", text)
            for resource in resources:
                target = local(resource, source)
                if target and target not in seen and js_count < 20:
                    queue.append((target, "js")); js_count += 1
        if queue: warnings.append("리소스·시간 제한으로 일부 파일은 분석하지 않았습니다.")
        return {"candidates": list(candidates.values()), "resources_scanned": fetched,
                "warnings": warnings, "partial": bool(warnings),
                "message": "경로 후보입니다. 인증 필요 여부·권한·HTTP 메서드는 확인되지 않았습니다."}
    finally:
        LOCK.release()
