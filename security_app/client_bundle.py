"""Static audit of single-file web tools and bundled client JavaScript.

Targets self-contained HTML tools (often AI-generated) that inline libraries, fonts and even
compressed sub-applications. Nothing is executed: embedded payloads are decoded with size
limits, library versions are fingerprinted with retire.js signatures in a child process, and
risky client-side patterns are reported as review candidates.
"""
import base64
import binascii
import functools
import json
import os
import pathlib
import re
import subprocess
import sys
import zlib

from .storage import DATA, ROOT

RETIRE_DIR = ROOT / "rules" / "retire"
OSV_INDEX = DATA / "rules" / "osv" / "npm-index.json"
# retire.js library name -> npm package name when the repository has no ``npmname``.
NPM_ALIASES = {"sheetjs": "xlsx", "ember": "ember-source", "prototypejs": "prototype", "jquery.prettyphoto": "",
               "extjs": "", "pendo": "", "sessvars": "", "flowplayer": "", "dont check": "", "dwr": "", "yui": "yui"}
BANNER_START_RE = re.compile(r"/\*[!*]|@license\b|@preserve\b")
BANNER_RE = re.compile(r"^((?:@[\w.-]+/)?[A-Za-z][\w.-]*(?:\s[A-Z][\w.-]*)?)\s+(?:-\s+)?v?(\d+\.\d+(?:\.\d+)?(?:-[\w.]+)?)\b")
BANNER_STOP = {"version", "v", "copyright", "license", "build", "built", "released", "release", "updated", "rev",
               "revision", "es", "ecmascript", "unicode", "node", "http", "https", "html", "css", "the", "and", "for"}
MAX_BANNERS = 2000
REPOS = [RETIRE_DIR / "jsrepository-v4.json", RETIRE_DIR / "sentinel-extra.json"]
WORKER = pathlib.Path(__file__).with_name("retire_match.py")
EXTENSIONS = {".html", ".htm", ".xhtml", ".js", ".mjs", ".cjs"}
MAX_FILE_BYTES = 30 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
MAX_DECODED_BYTES = 200 * 1024 * 1024
MAX_PAYLOAD_BYTES = 40 * 1024 * 1024
MAX_DEPTH = 3
MAX_UNITS = 300
MIN_BASE64 = 4096
MINIFIED_LINE = 3000
MATCH_TIMEOUT = 180
EXAMPLES = 8

SCRIPT_RE = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.I | re.S)
ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{%d,}={0,2}" % MIN_BASE64)
BASE64_BLOCK_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
DATA_URI_RE = re.compile(r"data:(text/html|text/javascript|application/javascript|application/x-javascript)"
                         r"(?:;charset=[\w-]+)?;base64,([A-Za-z0-9+/=]+)", re.I)
TAG_RE = re.compile(r"<(script|link|iframe|img|audio|video|source|embed|object)\b([^>]*)>", re.I)
URL_LITERAL_RE = re.compile(r"""["'`]((?:https?|wss?)://([A-Za-z0-9.-]+)(?::\d+)?[^"'`\s]*)["'`]""")
EGRESS_CALL_RE = re.compile(
    r"""(?:\bfetch|\bimportScripts|\.sendBeacon|new\s+WebSocket|new\s+EventSource|\.open)\s*\(\s*"""
    r"""(?:["'][A-Z]+["']\s*,\s*)?["'`]((?:https?|wss?)://([A-Za-z0-9.-]+)[^"'`\s]*)""")
EGRESS_API_RE = re.compile(r"\bfetch\s*\(|\bXMLHttpRequest\b|\bnew\s+WebSocket\b|\.sendBeacon\s*\(|"
                           r"\bnew\s+EventSource\b|\bRTCPeerConnection\b|\bimportScripts\s*\(")
NAMESPACE_HOSTS = {
    "www.w3.org", "w3.org", "schemas.openxmlformats.org", "schemas.microsoft.com", "purl.org", "purl.oclc.org",
    "ns.adobe.com", "www.xfa.org", "openoffice.org", "docs.oasis-open.org", "schemas.xmlsoap.org",
    "www.apache.org", "www.opensource.org", "opensource.org", "xmlns.com", "macvmlschemauri",
    "example.com", "www.example.com", "localhost", "127.0.0.1",
}
DYNAMIC_CODE_RE = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*[\"'`]")
HTML_SINK_RE = re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=\s*`|\.insertAdjacentHTML\s*\([^,]+,\s*`")
DOC_WRITE_RE = re.compile(r"\bdocument\.write(?:ln)?\s*\(")
SAFE_EXPR_RE = re.compile(r"esc|escape|encode|sanitiz|DOMPurify|JSON\.stringify|Number\(|parseInt|parseFloat|"
                          r"toFixed|toLocaleString|\.length\b|\.size\b|fmt|format|\bMath\.|Date\b|today\(|count|total|idx|index", re.I)
LITERAL_TERNARY_RE = re.compile(r"""^[^?]+\?\s*(?:'[^']*'|"[^"]*"|[\w.]+)\s*:\s*(?:'[^']*'|"[^"]*"|[\w.]+)\s*$""")
STORAGE_SET_RE = re.compile(r"""\b(?:localStorage|sessionStorage)\.setItem\(\s*["'`]([^"'`]+)["'`]""")
SENSITIVE_KEY_RE = re.compile(r"(?i)pw|pass|secret|token|auth|sess|sign|cred|key|pin")
HARDCODED_PW_RE = re.compile(r"""(?i)\b(?:default(?:_?(?:pw|pass(?:word)?|pin))?|pass(?:word|wd)?|pin(?:code)?|pw)\s*[:=]\s*["']([^"'\s]{3,32})["']""")
PBKDF2_ITER_RE = re.compile(r"PBKDF2[\s\S]{0,200}?iterations\s*:\s*([\d_]+)|iterations\s*:\s*([\d_]+)[\s\S]{0,200}?PBKDF2")
STATIC_IV_RE = re.compile(r"\biv\s*:\s*(?:new\s+Uint8Array\(\s*(?:\d+|\[[\d,\s]+\])\s*\)|\[[\d,\s]+\])")
WEAK_HASH_RE = re.compile(r"""(?i)name\s*:\s*["']SHA-1["']|\bmd5\s*\(""")
RANDOM_RE = re.compile(r"Math\.random\s*\(")
CRYPTO_WORD_RE = re.compile(r"(?i)password|passwd|\bpw\b|secret|token|salt|\biv\b|\bkey\b|nonce|비밀번호|암호")
GETDOC_RE = re.compile(r"\.getDocument\(\s*\{")
EVAL_OFF_RE = re.compile(r"isEvalSupported\s*:\s*(?:false|!1)\b")


class Unit:
    __slots__ = ("id", "file", "location", "kind", "text", "uris", "depth")

    def __init__(self, uid, file, location, kind, text, uris=(), depth=0):
        self.id, self.file, self.location, self.kind = uid, file, location, kind
        self.text, self.uris, self.depth = text, list(uris), depth


def placeholder_host(host):
    labels = host.split(".")
    return "example" in labels or labels[-1] in ("example", "invalid", "test", "localhost")


def attrs(raw):
    return {m.group(1).lower(): next(g for g in m.groups()[1:] if g is not None) for m in ATTR_RE.finditer(raw)}


def line_of(text, offset):
    return text.count("\n", 0, offset) + 1


def decode_payload(blob):
    """Return decoded text if ``blob`` is an embedded HTML/JS payload, else None."""
    try:
        raw = base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        return None, None
    method = "base64"
    is_gzip = raw[:2] == b"\x1f\x8b"
    if is_gzip or raw[:1] == b"\x78":
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS if is_gzip else zlib.MAX_WBITS)
            out = d.decompress(raw, MAX_PAYLOAD_BYTES + 1)
        except zlib.error:
            out = None
        if out is not None:
            if len(out) > MAX_PAYLOAD_BYTES:
                return None, "too-large"
            raw, method = out, "base64+gzip" if is_gzip else "base64+zlib"
        elif is_gzip:
            return None, None
    if b"\x00" in raw[:4096]:
        return None, None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, None
    head = text[:4096].lower()
    if not re.search(r"<!doctype html|<html|<script|<body|function\s*\(|=>|\bvar\s|\bconst\s|\blet\s", head):
        return None, None
    return text, method


def extract(file_label, text):
    """Split one HTML/JS file into analysable units, decoding embedded payloads recursively."""
    units, notes = [], {"decoded": 0, "too_large": 0, "limit": False}
    decoded_total = 0
    queue = [(file_label, text, 0)]
    while queue:
        location, body, depth = queue.pop(0)
        if len(units) >= MAX_UNITS:
            notes["limit"] = True
            break
        is_html = bool(re.search(r"<(?:!doctype html|html|script|body)\b", body[:65536], re.I))
        uris = []
        if is_html:
            for m in SCRIPT_RE.finditer(body):
                a = attrs(m.group(1))
                if a.get("src"):
                    uris.append(a["src"])
        units.append(Unit(len(units), file_label, location, "html" if is_html else "js", body, uris, depth))
        if depth >= MAX_DEPTH:
            continue
        candidates = [(m.start(), m.group(0)) for m in BASE64_RE.finditer(body)]
        candidates += [(m.start(2), m.group(2)) for m in DATA_URI_RE.finditer(body)]
        if is_html:
            # Data blocks such as <script type="text/plain"> are a common hiding spot; try any size.
            for m in SCRIPT_RE.finditer(body):
                kind = attrs(m.group(1)).get("type", "").lower()
                blob = re.sub(r"\s+", "", m.group(2))
                if kind not in ("", "text/javascript", "module", "application/javascript") and \
                        len(blob) >= 64 and BASE64_BLOCK_RE.fullmatch(blob):
                    candidates.append((m.start(2), blob))
        seen = set()
        for start, blob in candidates:
            if start in seen:
                continue
            seen.add(start)
            decoded, method = decode_payload(blob)
            if method == "too-large":
                notes["too_large"] += 1
                continue
            if decoded is None:
                continue
            if decoded_total + len(decoded) > MAX_DECODED_BYTES:
                notes["limit"] = True
                continue
            decoded_total += len(decoded)
            notes["decoded"] += 1
            queue.append((f"{location} › 내장 코드@{line_of(body, start)}행 ({method})", decoded, depth + 1))
    return units, notes


def app_code(unit):
    """Yield (line_no, line) for lines that look hand-written rather than minified libraries."""
    text = unit.text
    if unit.kind == "html":
        for m in SCRIPT_RE.finditer(text):
            a = attrs(m.group(1))
            kind = a.get("type", "text/javascript").lower()
            if kind not in ("", "text/javascript", "module", "application/javascript"):
                continue
            base = line_of(text, m.start(2))
            for i, line in enumerate(m.group(2).split("\n")):
                if len(line) <= MINIFIED_LINE:
                    yield base + i, line
        # Inline event handlers live outside <script>; include them too.
        for m in re.finditer(r"""\son\w+\s*=\s*["']([^"']{1,500})["']""", text):
            yield line_of(text, m.start()), m.group(1)
    else:
        for i, line in enumerate(text.split("\n")):
            if len(line) <= MINIFIED_LINE:
                yield i + 1, line


def parse_version(value):
    main, _, pre = value.partition("-")
    nums = []
    for part in main.split("."):
        digits = re.match(r"\d+", part)
        nums.append(int(digits.group()) if digits else 0)
    return nums, pre


def version_lt(a, b):
    (an, ap), (bn, bp) = parse_version(a), parse_version(b)
    width = max(len(an), len(bn))
    an, bn = an + [0] * (width - len(an)), bn + [0] * (width - len(bn))
    if an != bn:
        return an < bn
    if ap and not bp:
        return True
    if bp and not ap:
        return False
    return ap < bp


def vulnerable(entry_vulns, version):
    hits = []
    for v in entry_vulns:
        below, at = v.get("below"), v.get("atOrAbove")
        if below and not version_lt(version, below):
            continue
        if at and version_lt(version, at):
            continue
        if not below and not at:
            continue
        hits.append(v)
    return hits


def load_repos():
    """Return ({library: [vulnerabilities]}, {library: npm package name})."""
    merged, npm = {}, {}
    for path in REPOS:
        for name, entry in json.loads(path.read_text(encoding="utf-8")).items():
            merged.setdefault(name, []).extend(entry.get("vulnerabilities") or [])
            alias = NPM_ALIASES.get(name.lower(), entry.get("npmname") or name.lower())
            if alias:
                npm.setdefault(name, alias.lower())
    return merged, npm


def load_osv():
    """Load the offline OSV npm index installed by scripts/install_rules.py, or None."""
    try:
        data = json.loads(OSV_INDEX.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data.get("packages"), dict) and isinstance(data.get("vulns"), dict) else None


def _cmp(a, b):
    return -1 if version_lt(a, b) else 1 if version_lt(b, a) else 0


def in_range(events, version):
    """Evaluate an OSV SEMVER/ECOSYSTEM event list for ``version``."""
    def key(event):
        return "0" if event[1] == "0" else event[1]
    affected = False
    for kind, value in sorted(events, key=functools.cmp_to_key(lambda x, y: _cmp(key(x), key(y)))):
        if kind == "introduced" and (value == "0" or not version_lt(version, value)):
            affected = True
        elif kind == "fixed" and not version_lt(version, value):
            affected = False
        elif kind == "last_affected" and version_lt(value, version):
            affected = False
    return affected


def osv_matches(osv, package, version):
    """Return [{id, aliases, summary, severity, fixed}] OSV advisories affecting ``package@version``."""
    if not osv or not package or not re.match(r"\d", version or ""):
        return []
    hits = {}
    for entry in osv["packages"].get(package.lower(), []):
        ranges = [r for r in entry.get("ranges", []) if in_range(r, version)]
        if version in entry.get("versions", []) or ranges:
            fixes = [v for r in entry.get("ranges", []) for k, v in r if k == "fixed" and version_lt(version, v)]
            fixed = functools.reduce(lambda a, b: a if version_lt(a, b) else b, fixes) if fixes else ""
            info = osv["vulns"].get(entry["id"], {})
            hit = hits.setdefault(entry["id"], {"id": entry["id"], "aliases": info.get("aliases", []),
                                                "summary": info.get("summary", ""),
                                                "severity": info.get("severity", "medium"), "fixed": fixed,
                                                "open_ended": bool(ranges) and all(
                                                    all(k == "introduced" for k, _ in r) for r in ranges)})
            if fixed and (not hit["fixed"] or version_lt(fixed, hit["fixed"])):
                hit["fixed"] = fixed
    return list(hits.values())


def banner_candidates(name):
    base = name.lower().replace(" ", "-")
    out = [base]
    if base.endswith(".js"):
        out.append(base[:-3])
    elif base.endswith("js") and len(base) > 4:
        out.append(base[:-2].rstrip(".-"))
    out.append(base + ".js")
    return out


def banners(text, known):
    """Find ``/*! name v1.2.3`` style license banners whose name is a known npm package."""
    found = {}
    for n, m in enumerate(BANNER_START_RE.finditer(text)):
        if n >= MAX_BANNERS:
            break
        head = text[m.end():m.end() + 200]
        head = re.sub(r"^(?:[\s*!]|@license\b|@preserve\b)+", "", head)
        b = BANNER_RE.match(head)
        if not b or b.group(1).lower() in BANNER_STOP:
            continue
        package = next((c for c in banner_candidates(b.group(1)) if c in known), None)
        if package:
            found.setdefault(package, b.group(2))
    return found


def fingerprint(units, cancel_check=None):
    """Run retire.js signatures in a child process. Returns (matches, skipped_patterns)."""
    payload = json.dumps({"repos": [str(p) for p in REPOS],
                          "units": [{"id": u.id, "name": u.location, "text": u.text, "uris": u.uris} for u in units]})
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}
    try:
        proc = subprocess.run([sys.executable, "-E", "-s", str(WORKER)], input=payload, capture_output=True,
                              text=True, timeout=MATCH_TIMEOUT, env=env, cwd=str(RETIRE_DIR))
    except subprocess.TimeoutExpired as e:
        raise TimeoutError(f"라이브러리 시그니처 매칭이 {MATCH_TIMEOUT}초 제한을 초과했습니다.") from e
    if proc.returncode != 0:
        raise RuntimeError("라이브러리 시그니처 매칭 실패: " + proc.stderr.strip().splitlines()[-1][:300]
                           if proc.stderr.strip() else "라이브러리 시그니처 매칭 실패")
    result = json.loads(proc.stdout)
    return result["matches"], result["skipped_patterns"]


def severity_of(vulns):
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    best = min((order.get(str(v.get("severity", "medium")).lower(), 2) for v in vulns), default=2)
    return {0: "critical", 1: "high", 2: "medium", 3: "low"}[best]


def fixed_version(vulns):
    belows = [v["below"] for v in vulns if v.get("below")]
    best = belows[0] if belows else ""
    for b in belows[1:]:
        if version_lt(best, b):
            best = b
    return best


def vuln_ids(vulns):
    return {c for v in vulns for c in ((v.get("identifiers", {}).get("CVE") or [])
                                       + [v.get("identifiers", {}).get("githubID", "")]) if c}


def report_library(unit, emit, library, version, via, retire_vulns, osv_hits, retire_known=()):
    """Emit one finding for an identified library, merging retire.js and OSV advisories.

    OSV advisories that retire.js already tracks for this library are judged by retire.js ranges,
    which also cover builds published outside npm (e.g. SheetJS CDN releases).
    """
    known_ids = vuln_ids(retire_known) | vuln_ids(retire_vulns)
    extras = [h for h in osv_hits or [] if not ({h["id"], *h["aliases"]} & known_ids)]
    if not retire_vulns and not extras:
        checked = "retire.js" + (" · OSV" if osv_hits is not None else "")
        emit(title=f"내장 라이브러리 {library} {version}", severity="info", location=unit.location, line=None,
             rule=f"library:{library}",
             evidence=f"식별 방식: {via} · {checked} 기준 알려진 취약 버전 범위에 해당하지 않음",
             recommendation="최신 보안 공지를 주기적으로 확인하고, 라이브러리 출처와 버전을 기록해 두세요.")
        return 0
    ids = sorted({c for v in retire_vulns for c in (v.get("identifiers", {}).get("CVE") or
                                                    [v.get("identifiers", {}).get("githubID", "")]) if c})
    ids += sorted({next((a for a in h["aliases"] if a.startswith("CVE-")), h["id"]) for h in extras} - set(ids))
    summaries = list(dict.fromkeys([v.get("identifiers", {}).get("summary", "") for v in retire_vulns]
                                   + [h["summary"] for h in extras]))
    summaries = [x for x in summaries if x]
    summary_text = "; ".join(summaries[:6]) + (f" 외 {len(summaries) - 6}건" if len(summaries) > 6 else "")
    links = " ".join(dict.fromkeys(i for v in retire_vulns for i in (v.get("info") or [])[:1]))
    if not links and extras:
        links = " ".join(f"https://osv.dev/vulnerability/{h['id']}" for h in extras[:3])
    fixes = [f for f in [fixed_version(retire_vulns)] + [h["fixed"] for h in extras] if f]
    fix = functools.reduce(lambda x, y: y if version_lt(x, y) else x, fixes) if fixes else ""
    sev = severity_of(list(retire_vulns) + [{"severity": h["severity"]} for h in extras])
    sources = ([f"retire.js {len(retire_vulns)}건"] if retire_vulns else []) + ([f"OSV 추가 {len(extras)}건"] if extras else [])
    open_ended = [h["id"] for h in extras if h.get("open_ended")]
    if open_ended:
        sources.append(f"이 중 {len(open_ended)}건은 OSV에 수정 버전이 없어 모든 버전으로 표기됨 — 배포처 공지로 수정 여부 확인")
    title = f"취약한 내장 라이브러리 {library} {version}"
    rec = (f"{library}을(를) {fix} 이상으로 교체하세요. " if fix else f"{library}의 수정 버전으로 교체하세요. ")
    mitigation = ""
    if library == "pdf.js" and "CVE-2024-4367" in ids:
        calls, offs = len(GETDOC_RE.findall(unit.text)), len(EVAL_OFF_RE.findall(unit.text))
        if calls and offs >= calls:
            sev, title = "low", title + " (완화 설정 확인됨)"
            mitigation = f" · getDocument 호출 {calls}곳 모두 isEvalSupported:false 확인"
        elif offs:
            mitigation = f" · getDocument 호출 {calls}곳 중 isEvalSupported:false {offs}곳만 확인"
        rec += ("교체 전 임시 완화: 모든 pdfjsLib.getDocument({...}) 호출에 isEvalSupported: false를 지정하세요. "
                "그 전까지 출처를 모르는 PDF를 열지 마세요.")
    else:
        rec += "교체 전까지 출처를 모르는 파일·데이터를 이 도구로 처리하지 마세요."
    rule = f"retire:{library}" if retire_vulns else f"osv:{library}"
    emit(title=title, severity=sev, location=unit.location, line=None, rule=rule,
         evidence=f"{', '.join(ids[:20])}{f' 외 {len(ids) - 20}건' if len(ids) > 20 else ''} · {summary_text} · "
                  f"근거: {' + '.join(sources)} · 식별: {via}{mitigation}" + (f" · 참고: {links}" if links else ""),
         recommendation=rec + " 교체 후 주요 기능을 다시 시험하세요.")
    return len(extras)


def audit(files, emit, checkpoint=lambda: None):
    """Audit ``files`` [(label, text)] and call ``emit(**finding)`` per candidate. Returns stats."""
    stats = {"files": 0, "units": 0, "decoded": 0, "libraries": 0, "banners": 0, "osv_extra": 0,
             "skipped_patterns": 0, "limits": [], "osv": None}
    repo, npm_names = load_repos()
    osv = load_osv()
    if osv:
        stats["osv"] = osv.get("source", {}).get("built_at", "")[:10] or "?"
    known = set(osv["packages"]) if osv else set()
    known |= set(npm_names.values())
    npm_to_library = {v: k for k, v in npm_names.items()}
    for label, text in files:
        checkpoint()
        stats["files"] += 1
        units, notes = extract(label, text)
        stats["units"] += len(units)
        stats["decoded"] += notes["decoded"]
        if notes["limit"]:
            stats["limits"].append(f"{label}: 내장 코드 해제 개수·용량 제한 도달")
        if notes["too_large"]:
            stats["limits"].append(f"{label}: {MAX_PAYLOAD_BYTES // 1024 // 1024} MB 초과 내장 코드 {notes['too_large']}개 미해제")
        for unit in units[1:]:
            emit(title="압축·인코딩된 내장 코드 발견", severity="info", location=unit.location, line=None,
                 rule="embedded-encoded-code",
                 evidence=f"base64/압축 데이터에 HTML·JavaScript {len(unit.text):,}자가 숨겨져 있습니다. "
                          "Sentinel은 이를 풀어 아래 검사를 함께 적용했습니다.",
                 recommendation="육안 검토에서 놓치기 쉬운 코드입니다. 배포자가 원본 소스를 별도로 제공하는지 확인하고, "
                                "숨겨진 코드도 외부 통신·라이브러리 버전 검토 대상에 포함하세요.")
        checkpoint()
        try:
            matches, skipped = fingerprint(units)
            stats["skipped_patterns"] = skipped
        except (TimeoutError, RuntimeError, ValueError) as e:
            matches = []
            stats["limits"].append(f"{label}: 라이브러리 식별 실패 — {e}")
        by_unit = {}
        for m in matches:
            by_unit.setdefault(m["unit"], []).append(m)
        for unit in units:
            checkpoint()
            seen = set()
            for m in by_unit.get(unit.id, []):
                stats["libraries"] += 1
                package = npm_names.get(m["library"], "")
                seen.add(package or m["library"].lower())
                hits = osv_matches(osv, package, m["version"]) if osv else None
                stats["osv_extra"] += report_library(unit, emit, m["library"], m["version"],
                                                     f"retire.js {m['via']} 시그니처",
                                                     vulnerable(repo.get(m["library"], []), m["version"]), hits,
                                                     repo.get(m["library"], []))
            for package, version in banners(unit.text, known).items():
                if package in seen:
                    continue
                seen.add(package)
                stats["libraries"] += 1
                stats["banners"] += 1
                library = npm_to_library.get(package)
                retire_vulns = vulnerable(repo.get(library, []), version) if library else []
                hits = osv_matches(osv, package, version) if osv else None
                stats["osv_extra"] += report_library(unit, emit, package, version,
                                                     "라이선스 배너 주석 (이름·버전 표기 기준, 신뢰도 중간)",
                                                     retire_vulns, hits, repo.get(library, []) if library else [])
        checkpoint()
        for unit in units:
            inspect_unit(unit, emit)
    return stats


def _examples(items):
    shown = ", ".join(f"{ln}행" for ln, _ in items[:EXAMPLES])
    return shown + (f" 외 {len(items) - EXAMPLES}곳" if len(items) > EXAMPLES else "")


def inspect_unit(unit, emit):
    text, loc = unit.text, unit.location
    # 1. External resources referenced by tags (supply chain / privacy egress).
    if unit.kind == "html":
        for m in TAG_RE.finditer(text):
            tag, a = m.group(1).lower(), attrs(m.group(2))
            url = a.get("src") or (a.get("href") if tag == "link" else None) or a.get("data")
            if url and re.match(r"(?i)(?:https?:)?//", url):
                is_code = tag == "script" or tag == "link" and "stylesheet" in a.get("rel", "").lower()
                missing_sri = is_code and not a.get("integrity")
                emit(title=f"외부 리소스 로드: <{tag}>" + (" (무결성 검증 없음)" if missing_sri else ""),
                     severity="medium" if is_code else "low", location=loc, line=line_of(text, m.start()),
                     rule="external-resource",
                     evidence=f"{tag} → {url[:200]}",
                     recommendation="업무용 오프라인 도구는 외부 리소스를 파일에 내장하세요. 외부 로드가 필요하면 "
                                    "integrity(SRI)와 crossorigin을 지정하고, 폐쇄망 동작과 접속 기록 노출을 검토하세요.")
            if tag == "iframe" and "sandbox" not in a:
                emit(title="sandbox 없는 iframe", severity="low", location=loc, line=line_of(text, m.start()),
                     rule="iframe-no-sandbox", evidence=m.group(0)[:200],
                     recommendation="iframe에 blob·srcdoc으로 내장 화면을 띄우면 상위 페이지와 같은 권한을 가집니다. "
                                    "필요한 권한만 허용하는 sandbox 속성(예: allow-scripts)을 지정하세요.")
    # 2. Egress calls with literal external URLs anywhere (minified code included).
    hosts = {}
    for m in EGRESS_CALL_RE.finditer(text):
        host = m.group(2).lower()
        if host not in NAMESPACE_HOSTS and not placeholder_host(host):
            hosts.setdefault(host, []).append((line_of(text, m.start()), m.group(1)[:160]))
    for host, items in sorted(hosts.items()):
        emit(title=f"외부 서버 통신 코드: {host}", severity="medium", location=loc, line=items[0][0],
             rule="egress-call", evidence=f"{len(items)}곳 · 예: {items[0][1]} · 위치: {_examples(items)}",
             recommendation="어떤 데이터가 전송되는지 확인하세요. 업무 자료를 다루는 도구는 외부 통신이 없어야 하며, "
                            "필요한 경우 전송 대상·내용을 문서화하고 승인받으세요.")
    # Hand-written code checks.
    lines = list(app_code(unit))
    if not lines:
        return
    literal_hosts, api_uses, dynamic, sinks, writes, storage, pw, weak_rand, weak_hash = {}, [], [], [], [], [], [], [], []
    for ln, line in lines:
        for m in URL_LITERAL_RE.finditer(line):
            host = m.group(2).lower()
            if host not in NAMESPACE_HOSTS and host not in hosts and not placeholder_host(host):
                literal_hosts.setdefault(host, []).append((ln, m.group(1)[:160]))
        if EGRESS_API_RE.search(line):
            api_uses.append((ln, line.strip()[:160]))
        if DYNAMIC_CODE_RE.search(line):
            dynamic.append((ln, line.strip()[:160]))
        if DOC_WRITE_RE.search(line):
            writes.append((ln, line.strip()[:160]))
        for m in HTML_SINK_RE.finditer(line):
            tail = line[m.end():]
            exprs = re.findall(r"\$\{([^}]*)\}", tail.split("`", 1)[0] if "`" in tail else tail)
            risky = [e for e in exprs if e.strip() and not SAFE_EXPR_RE.search(e) and not LITERAL_TERNARY_RE.match(e.strip())]
            if risky:
                sinks.append((ln, "${" + risky[0].strip()[:80] + "}"))
        for m in STORAGE_SET_RE.finditer(line):
            if SENSITIVE_KEY_RE.search(m.group(1)):
                storage.append((ln, m.group(1)))
        for m in HARDCODED_PW_RE.finditer(line):
            if not re.search(r"(?i)type\s*=|autocomplete|placeholder|new-password|current-password", line[max(0, m.start() - 40):m.end() + 10]):
                pw.append((ln, m.group(0)[:80]))
        if RANDOM_RE.search(line) and CRYPTO_WORD_RE.search(line):
            weak_rand.append((ln, line.strip()[:160]))
        if WEAK_HASH_RE.search(line):
            weak_hash.append((ln, line.strip()[:160]))
    code = "\n".join(line for _, line in lines)
    for host, items in sorted(literal_hosts.items()):
        emit(title=f"외부 주소 참조: {host}", severity="low", location=loc, line=items[0][0], rule="external-url",
             evidence=f"{len(items)}곳 · 예: {items[0][1]} · 위치: {_examples(items)}",
             recommendation="이 주소로 실제 요청이 발생하는지(라이브러리 설정값·링크·도움말 등) 확인하세요. "
                            "자동 요청이면 폐쇄망 동작과 접속 기록 노출을 검토하고, 가능하면 자원을 파일에 내장하세요.")
    if api_uses:
        emit(title="외부 통신 가능 API 사용", severity="low", location=loc, line=api_uses[0][0], rule="egress-api",
             evidence=f"fetch·XHR·WebSocket·sendBeacon 등 {len(api_uses)}곳 · 위치: {_examples(api_uses)} · 예: {api_uses[0][1]}",
             recommendation="요청 대상이 같은 파일 안의 blob·data URL인지 외부 서버인지 확인하세요. 브라우저 개발자 도구 "
                            "네트워크 탭이나 네트워크 차단 환경에서 실제 요청 여부를 시험하세요.")
    if dynamic:
        emit(title="문자열을 코드로 실행 (eval·new Function)", severity="medium", location=loc, line=dynamic[0][0],
             rule="dynamic-code", evidence=f"{len(dynamic)}곳 · 위치: {_examples(dynamic)} · 예: {dynamic[0][1]}",
             recommendation="외부 파일·사용자 입력이 실행 문자열에 들어갈 수 있는지 확인하세요. 가능하면 제거하고, "
                            "CSP에서 unsafe-eval을 허용하지 않도록 하세요.")
    if sinks:
        emit(title="이스케이프 확인이 필요한 HTML 삽입", severity="low", location=loc, line=sinks[0][0],
             rule="html-injection-sink", evidence=f"{len(sinks)}곳 · 위치: {_examples(sinks)} · 예: {sinks[0][1]}",
             recommendation="innerHTML 템플릿에 파일 이름·셀 값·입력값이 들어가면 HTML 이스케이프가 필요합니다. "
                            "textContent를 쓰거나 이스케이프 함수를 적용하세요. 숫자·고정 문구이면 무시해도 됩니다.")
    if writes:
        emit(title="document.write 사용", severity="low", location=loc, line=writes[0][0], rule="document-write",
             evidence=f"{len(writes)}곳 · 위치: {_examples(writes)}",
             recommendation="입력값이 포함되는지 확인하고 DOM API로 바꾸세요.")
    if storage:
        keys = ", ".join(dict.fromkeys(k for _, k in storage))
        emit(title="브라우저 저장소에 민감 데이터 저장 가능성", severity="low", location=loc, line=storage[0][0],
             rule="sensitive-storage", evidence=f"localStorage 키: {keys[:200]} · 위치: {_examples(storage)}",
             recommendation="localStorage는 암호화되지 않고 같은 PC 사용자·같은 출처의 스크립트가 읽을 수 있습니다. "
                            "서명·비밀번호·토큰은 저장하지 않거나 사용자가 지울 수 있게 안내하세요.")
    if pw and re.search(r"localStorage|sessionStorage", code) and re.search(r"(?i)password|passwd|\bpw\b|비밀번호", code):
        emit(title="클라이언트 측 비밀번호 잠금 (보안 통제 아님)", severity="medium", location=loc, line=pw[0][0],
             rule="client-side-lock",
             evidence=f"코드에 고정된 비밀번호 후보 {len(pw)}곳 · 위치: {_examples(pw)} · 값은 마스킹",
             recommendation="브라우저 안에서만 확인하는 잠금 화면은 파일을 열어 코드를 보거나 저장소를 지우면 우회됩니다. "
                            "문서 보호 수단으로 안내하지 말고, 보호가 필요하면 파일 자체를 암호화하거나 기관 문서보안을 사용하세요.")
    for m in PBKDF2_ITER_RE.finditer(code):
        count = int((m.group(1) or m.group(2)).replace("_", ""))
        if count < 600000:
            emit(title=f"PBKDF2 반복 횟수 {count:,}회", severity="medium" if count < 100000 else "low", location=loc,
                 line=None, rule="pbkdf2-iterations",
                 evidence=f"iterations: {count:,} · OWASP 권장(PBKDF2-HMAC-SHA256) 600,000회",
                 recommendation="반복 횟수를 600,000회 이상으로 올리거나 비밀번호 길이 정책을 강화하세요. "
                                "기존 암호화 파일과의 호환을 위해 반복 횟수를 파일 헤더에 기록하는 방식을 권장합니다.")
        break
    for m in STATIC_IV_RE.finditer(code):
        emit(title="고정 IV 사용 의심", severity="high", location=loc, line=None, rule="static-iv",
             evidence=m.group(0)[:120],
             recommendation="AES-GCM 등에서 IV를 재사용하면 암호가 깨집니다. 매번 crypto.getRandomValues로 새 IV를 만드세요.")
        break
    if weak_rand:
        emit(title="보안 용도에 Math.random 사용 의심", severity="medium", location=loc, line=weak_rand[0][0],
             rule="weak-random", evidence=f"{len(weak_rand)}곳 · 위치: {_examples(weak_rand)} · 예: {weak_rand[0][1]}",
             recommendation="비밀번호·키·토큰 생성에는 crypto.getRandomValues를 사용하세요.")
    if weak_hash:
        emit(title="약한 해시(SHA-1·MD5) 사용", severity="low", location=loc, line=weak_hash[0][0], rule="weak-hash",
             evidence=f"{len(weak_hash)}곳 · 위치: {_examples(weak_hash)}",
             recommendation="무결성·비밀번호 용도라면 SHA-256 이상 또는 PBKDF2·Argon2 같은 키 유도 함수를 사용하세요.")
