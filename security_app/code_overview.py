"""Bounded code-structure summary for the LLM review (안내서 1단계 탐색의 입력 자료).

Lists file composition, dependency manifests, entry points (routes, CLI, jobs), sensitive operations and
security controls found by regular expressions. It is a map for the reviewer, not a verdict: matches can
miss framework-specific code, and the summary says so.
"""
import os
import pathlib
import re

from .scanning import EXCLUDED_DIRS, SOURCE_LANGUAGES

MAX_FILES = 5000
MAX_READ_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 50 * 1024 * 1024
MAX_ENTRYPOINTS = 60
MAX_LOCATIONS = 8
MANIFESTS = {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt", "pyproject.toml",
             "Pipfile", "poetry.lock", "uv.lock", "pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "Cargo.toml",
             "Gemfile", "composer.json", "packages.config", "Dockerfile", "docker-compose.yml", "docker-compose.yaml"}
PAGE_SUFFIXES = {".jsp", ".php", ".asp", ".aspx", ".html", ".htm"}
TEXT_SUFFIXES = set(SOURCE_LANGUAGES) | PAGE_SUFFIXES | {".kt", ".scala", ".cs", ".rs", ".vue", ".xml", ".yml", ".yaml"}

ROUTES = [
    ("route", re.compile(r"@\w+\.(route|get|post|put|delete|patch|websocket)\(\s*[rf]?[\"']([^\"']*)")),
    ("route", re.compile(r"\b(?:app|router|server|api)\.(get|post|put|delete|patch|all|use)\(\s*[\"'`]([^\"'`]+)")),
    ("route", re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*\"([^\"]*)")),
    ("route", re.compile(r"@(WebServlet)\(\s*(?:(?:value|urlPatterns)\s*=\s*)?\{?\s*\"([^\"]*)")),
    ("route", re.compile(r"\b(?:re_)?(path)\(\s*r?[\"']([^\"']*)[\"']\s*,")),
    ("route", re.compile(r"\b(?:http\.)?(HandleFunc|Handle)\(\s*\"([^\"]+)")),
    ("route", re.compile(r"\.(GET|POST|PUT|DELETE|PATCH)\(\s*\"([^\"]+)")),
]
OTHER_ENTRIES = [
    ("cli", re.compile(r"if __name__ == [\"']__main__[\"']|\bargparse\.ArgumentParser\(|@click\.command|\bfunc main\(\)|"
                       r"public static void main\(")),
    ("job", re.compile(r"@(?:Scheduled|shared_task|periodic_task)\b|@\w+\.task\b|\bschedule\.every\(|\bcron\.schedule\(|"
                       r"\bnew CronJob\(")),
    ("webhook", re.compile(r"[\"'`/](?:webhook|callback|hook)s?\b", re.I)),
]
SENSITIVE = {
    "DB 조회·저장": re.compile(r"\.execute(?:many)?\(|\bexecuteQuery\(|\bexecuteUpdate\(|\bprepareStatement\(|\bcreateQuery\(|"
                           r"\bcreateNativeQuery\(|\.raw\(|\bquery\(\s*[\"'`]|\bmysqli_query\(|\$wpdb->"),
    "명령 실행": re.compile(r"\bsubprocess\.|\bos\.system\(|\bos\.popen\(|Runtime\.getRuntime\(\)\.exec|\bProcessBuilder\(|"
                        r"\bchild_process\b|\bexecSync\(|\bshell_exec\(|\bexec\.Command\("),
    "파일 읽기·쓰기·삭제": re.compile(r"\bopen\([^)]*[\"'](?:w|a|wb|ab|r\+)[\"']|\bFileOutputStream\(|\bFileInputStream\(|"
                              r"\bfs\.(?:readFile|writeFile|createReadStream|createWriteStream|unlink|rm)\w*\(|"
                              r"\bFiles\.(?:read|write|delete|copy|move)\w*\(|\bos\.remove\(|\bshutil\.(?:rmtree|copy|move)\(|"
                              r"\bsend_file\(|\bsendFile\("),
    "파일 업로드": re.compile(r"\bMultipartFile\b|\brequest\.files\b|\bmulter\(|\bFormFile\(|\$_FILES\b|\bUploadFile\b|"
                         r"type=[\"']file[\"']"),
    "역직렬화": re.compile(r"\bpickle\.loads?\(|\byaml\.load\((?![^)]*SafeLoader)|\bObjectInputStream\(|\.readObject\(|"
                       r"\bunserialize\(|\bmarshal\.loads\(|\bjsonpickle\.decode\("),
    "템플릿·HTML 출력": re.compile(r"\brender_template_string\(|\bmark_safe\(|\|\s*safe\b|\.innerHTML\s*=|"
                              r"\bdangerouslySetInnerHTML\b|th:utext|<%=|\{\{\{|\bv-html\b"),
    "리다이렉트": re.compile(r"\bredirect\(|\bsendRedirect\(|\bres\.redirect\(|\bHttpResponseRedirect\(|\bheader\(\s*[\"']Location:"),
    "외부 호출": re.compile(r"\brequests\.(?:get|post|put|delete|request)\(|\burllib\.request\.|\bhttpx\.|\bfetch\(|\baxios\b|"
                        r"\bRestTemplate\b|\bWebClient\b|\bHttpClient\b|\bhttp\.(?:Get|Post)\(|\bcurl_exec\("),
    "암호화·해시": re.compile(r"\bhashlib\.|\bCipher\.getInstance\(|\bMessageDigest\.getInstance\(|\bcrypto\.(?:create|subtle)|"
                          r"\bbcrypt\b|\bpbkdf2\w*|\bAES\b", re.I),
    "로깅": re.compile(r"\blogger\.(?:info|debug|warn|warning|error)\(|\blogging\.(?:info|debug|warning|error)\(|"
                     r"\bconsole\.log\(|\blog\.(?:info|debug|warn|error)\("),
}
CONTROLS = {
    "인증·인가 검사": re.compile(r"@login_required|@permission_required|@PreAuthorize|@Secured|@RolesAllowed|\bisAuthenticated\b|"
                            r"\bpassport\.authenticate\(|\bDepends\(\s*\w*(?:auth|user)\w*|\brequire_?(?:role|admin|auth)\w*\(|"
                            r"\bhas_?(?:role|permission)\w*\(", re.I),
    "입력 검증": re.compile(r"\bvalidator\b|\bvalidate\w*\(|@Valid\b|\bpydantic\b|\bJoi\.|\bzod\b|\bsanitize\w*\(|"
                        r"\bescape(?:HTML)?\(|\bbleach\.|\bDOMPurify\b", re.I),
    "CSRF 보호": re.compile(r"\bcsrf\w*|\bcsurf\b|\bCsrfViewMiddleware\b|X-CSRF", re.I),
    "요청 제한": re.compile(r"\brate_?limit\w*|\bthrottl\w*|\bLimiter\(", re.I),
}


def _walk(source, checkpoint, limits, exclude=None):
    count = 0
    for parent, dirs, files in os.walk(source, followlinks=False):
        checkpoint()
        if exclude:
            dirs[:] = [d for d in dirs if not exclude.under(source, pathlib.Path(parent) / d)]
            files[:] = [f for f in files if not exclude.under(source, pathlib.Path(parent) / f)]
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS and not d.startswith(".")
                         and not (pathlib.Path(parent) / d).is_symlink())
        for name in sorted(files):
            path = pathlib.Path(parent) / name
            if path.is_symlink() or not path.is_file():
                continue
            count += 1
            if count > MAX_FILES:
                limits.append(f"파일 {MAX_FILES:,}개까지만 요약")
                return
            yield path


def _add(bucket, key, location):
    entry = bucket.setdefault(key, {"count": 0, "locations": []})
    entry["count"] += 1
    if len(entry["locations"]) < MAX_LOCATIONS:
        entry["locations"].append(location)


def build(source, checkpoint=lambda: None, exclude=None):
    """Summarize ``source`` for the reviewer. All paths are relative to ``source``."""
    source = pathlib.Path(source)
    limits, languages, dirs, manifests, pages = [], {}, {}, [], []
    entrypoints, sensitive, controls = [], {}, {}
    files, total = 0, 0
    for path in _walk(source, checkpoint, limits, exclude):
        relative = path.relative_to(source).as_posix()
        files += 1
        top = relative.split("/", 1)[0] if "/" in relative else "."
        dirs[top] = dirs.get(top, 0) + 1
        suffix = path.suffix.lower()
        language = SOURCE_LANGUAGES.get(suffix)
        if language:
            languages[language] = languages.get(language, 0) + 1
        if path.name in MANIFESTS:
            manifests.append(relative)
        if suffix in PAGE_SUFFIXES:
            pages.append(relative)
        if suffix not in TEXT_SUFFIXES:
            continue
        try:
            size = path.stat().st_size
            if size > MAX_READ_BYTES or total + size > MAX_TOTAL_BYTES:
                if "읽기 크기 제한으로 일부 파일 미요약" not in limits:
                    limits.append("읽기 크기 제한으로 일부 파일 미요약")
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        total += size
        for number, line in enumerate(text.splitlines(), 1):
            if len(line) > 2000:
                continue
            location = f"{relative}:{number}"
            for kind, pattern in ROUTES:
                match = pattern.search(line)
                if match and len(entrypoints) < MAX_ENTRYPOINTS:
                    entrypoints.append({"kind": kind, "location": location,
                                        "detail": f"{match.group(1).upper()} {match.group(2)}"[:160]})
                    break
            else:
                for kind, pattern in OTHER_ENTRIES:
                    if pattern.search(line) and len(entrypoints) < MAX_ENTRYPOINTS:
                        entrypoints.append({"kind": kind, "location": location, "detail": line.strip()[:160]})
                        break
            for name, pattern in SENSITIVE.items():
                if pattern.search(line):
                    _add(sensitive, name, location)
            for name, pattern in CONTROLS.items():
                if pattern.search(line):
                    _add(controls, name, location)
    if len(entrypoints) >= MAX_ENTRYPOINTS:
        limits.append(f"진입점은 {MAX_ENTRYPOINTS}개까지만 기록")
    return {"files": files, "bytes_read": total, "languages": dict(sorted(languages.items(), key=lambda x: -x[1])),
            "top_dirs": [{"path": k, "files": v} for k, v in sorted(dirs.items(), key=lambda x: -x[1])[:30]],
            "manifests": manifests[:30], "pages": {"count": len(pages), "examples": pages[:15]},
            "entrypoints": entrypoints, "sensitive_operations": sensitive, "security_controls": controls,
            "limits": limits,
            "note": "정규식으로 찾은 목록입니다. 프레임워크별 라우팅·미들웨어·설정 기반 인가는 누락될 수 있습니다."}
