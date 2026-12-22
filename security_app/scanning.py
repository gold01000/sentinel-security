"""Read-only built-in probes and bounded adapters for installed scanners.

Playbooks inform the workflow. Their bundled scripts are never executed blindly.
"""
import base64
import hashlib
import html
import json
import os
import pathlib
import secrets
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import urllib.parse

from .catalog import (AUTH, BOLA, BOPLA, BFLA, HEADERS, CORS, PENTEST, API_TOP10, PRIVACY, TRIAGE,
                      DEPENDENCY_CONFUSION, TYPOSQUAT, MALICIOUS_NPM, MCP_AUDIT, AGENT_TOOLS, CLIENT_BUNDLE, WEB_AI, DEV_RULES,
                      BY_ENGINE, BY_ID)
from . import client_bundle as bundle_audit, dev_rules, exclusions, standards
from .network import fetch, scoped_url, origin, AuthenticatedSession
from .storage import DATA, EXCLUDED_DIRS, ROOT, resolve_source

MAX_FINDINGS = 1000
ZAP_LOCK = threading.Lock()
MAX_FILES = 5000
# Single-file HTML tools often inline libraries and payloads; match client_bundle/dev_rules (30 MB).
MAX_FILE_BYTES = 30 * 1024 * 1024
MAX_TOTAL_BYTES = 200 * 1024 * 1024
HTML_SUFFIXES = {".html", ".htm", ".xhtml"}
SEMGREP_REGISTRY = DATA / "rules" / "semgrep" / "registry.yaml"
SOURCE_LANGUAGES = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala",
    ".go": "go", ".php": "php", ".cs": "csharp", ".rb": "ruby", ".rs": "rust", ".swift": "swift", ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp", ".sh": "bash", ".cls": "apex", ".clj": "clojure", ".ex": "elixir",
    ".exs": "elixir", ".ml": "ocaml", ".dart": "dart", ".vue": "vue", ".lua": "lua", ".pl": "perl",
    ".r": "r", ".vb": "vb.net", ".groovy": "groovy",
}
LANGUAGE_LABELS = {"python": "Python", "javascript": "JavaScript", "typescript": "TypeScript", "java": "Java",
                   "kotlin": "Kotlin", "scala": "Scala", "go": "Go", "php": "PHP", "csharp": "C#", "ruby": "Ruby",
                   "rust": "Rust", "swift": "Swift", "c": "C", "cpp": "C++", "bash": "Shell", "apex": "Apex",
                   "clojure": "Clojure", "elixir": "Elixir", "ocaml": "OCaml", "dart": "Dart", "objective-c": "Objective-C",
                   "vue": "Vue", "lua": "Lua", "perl": "Perl", "r": "R", "vb.net": "VB.NET", "groovy": "Groovy",
                   "sql": "SQL"}
SEVERITIES = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SECRET_PATTERNS = [
    ("AWS 접근 키", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("GitHub 토큰", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("Stripe 비밀키", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("JWT 토큰", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")),
    ("개인키", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|$)")),
    ("비밀정보 할당", re.compile(r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|database_url)(?:[_-]?key)?[\"']?\s*[:=]\s*[\"']([^\"'\n]{8,})[\"']")),
]
AI_CLIENT_PATTERNS = [
    ("ai-key-exposed", "AI 서비스 비밀키 노출 후보", "high", re.compile(r"\b(?:sk-(?=[A-Za-z_-]*\d)[A-Za-z0-9_-]{24,}|hf_[A-Za-z0-9]{30,})"),
     "키를 즉시 폐기·교체하고, AI 호출은 서버에서만 하도록 바꾸세요."),
    ("ai-direct-call", "브라우저에서 AI 서비스 직접 호출 후보", "medium",
     re.compile(r"https://(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api-inference\.huggingface\.co)"),
     "사용자 입력이 외부 AI로 바로 전송되는지 확인하고, 인증·기록이 있는 서버를 거치게 하세요."),
    ("ai-system-prompt", "화면 코드에 시스템 지시문 노출 후보", "low", re.compile(r"""["']?role["']?\s*:\s*["']system["']"""),
     "지시문에 내부 정보가 있는지 확인하고 서버로 옮기세요. 지시문만으로 권한을 통제하지 마세요."),
]
PII_PATTERNS = [
    ("EMAIL", "이메일", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("KR_PHONE", "국내 전화번호", re.compile(r"(?<!\d)(?:\+82[- .]?1[016789]|01[016789])[- .]?\d{3,4}[- .]?\d{4}(?!\d)")),
    ("KR_ID", "주민·외국인등록번호 형식", re.compile(r"(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[- ]?[1-8]\d{6}(?!\d)")),
    # Not part of a decimal, exponent or identifier: minified libraries are full of long float constants.
    ("CREDIT_CARD", "카드번호 형식", re.compile(r"(?<![A-Za-z0-9_.])(?:\d[ -]?){12,18}\d(?!\d|\.\d|[eE][-+]?\d)")),
]


def luhn(value):
    digits = [int(x) for x in value if x.isdigit()]
    if len(digits) < 13 or len(set(digits)) < 2:
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def redact(value, known_secrets=()):
    text = str(value)
    for secret in sorted((x for x in known_secrets if isinstance(x, str) and len(x) >= 4), key=len, reverse=True):
        text = text.replace(secret, "[인증정보 마스킹]")
    text = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer [마스킹]", text)
    text = re.sub(r"(\w+://[^\s/:]+:)[^@\s]+@", r"\1[마스킹]@", text)
    text = re.sub(r"(?i)([?&](?:access_token|token|api_key|apikey|password|secret|auth)=)[^&\s]+", r"\1[마스킹]", text)
    for label, pattern in SECRET_PATTERNS:
        text = pattern.sub(f"[{label} 마스킹]", text)
    for kind, label, pattern in PII_PATTERNS:
        text = pattern.sub(lambda m: f"[{label} 마스킹]" if kind != "CREDIT_CARD" or luhn(m.group()) else m.group(), text)
    return text


def redact_tree(value, secrets=()):
    if isinstance(value, str):
        return redact(value, secrets)
    if isinstance(value, list):
        return [redact_tree(x, secrets) for x in value]
    if isinstance(value, dict):
        return {redact(k, secrets): redact_tree(v, secrets) for k, v in value.items()}
    return value


def tool_status():
    zap_url = os.environ.get("ZAP_BASE_URL", "").strip()
    docker = bool(shutil.which("docker") and os.environ.get("SECURITY_ALLOW_DOCKER") == "1")
    zap_mode = "daemon" if zap_url else ("docker" if docker else "unavailable")
    return {"semgrep": bool(shutil.which("semgrep")), "gitleaks": bool(shutil.which("gitleaks")),
            "trivy": bool(shutil.which("trivy")), "zap": zap_mode != "unavailable",
            "zap_mode": zap_mode}


class Cancelled(Exception):
    pass


class Scan:
    def __init__(self, job, options, settings, update, cancel):
        self.job, self.options, self.settings = job, options, settings
        self.update, self.cancel = update, cancel
        self.findings, self.checks, self.warnings = [], [], []
        self.policy = None
        self.response_cache = {}
        self.sessions, self.auth_errors = {}, {}
        self.selected = set(options["skills"])
        self.secrets = [settings.get("api_key", ""), options.get("token_a", ""), options.get("token_b", ""),
                        options.get("username_a", ""), options.get("password_a", ""),
                        options.get("username_b", ""), options.get("password_b", "")]
        self.stats = {"files_scanned": 0, "bytes_scanned": 0, "requests": 0, "findings_limited": False}
        # Paths the operator left out of this scan (exclusions.py). Walkers skip them and finding() drops the rest.
        self.exclude = exclusions.Matcher(options.get("exclude") or [])
        self.excluded_findings = 0

    def unexcluded(self, source, parent, dirs, files):
        """``dirs`` and ``files`` of one os.walk step without the operator's excluded paths."""
        if not self.exclude:
            return dirs, files
        keep = lambda name: not self.exclude.under(source, pathlib.Path(parent) / name)  # noqa: E731
        return [d for d in dirs if keep(d)], [f for f in files if keep(f)]

    def checkpoint(self):
        if self.cancel.is_set():
            raise Cancelled()

    def publish(self, message=""):
        self.update({"findings": self.findings, "checks": self.checks, "warnings": self.warnings,
                     "stats": self.stats, "message": message, "policy": self.policy})

    def finding(self, skill, title, severity, location, evidence="", recommendation="", rule="", line=None, confidence="candidate",
                cwe=None, owasp=None, basis=None):
        if self.exclude and self.exclude.match(location):
            self.excluded_findings += 1
            return
        if len(self.findings) >= MAX_FINDINGS:
            self.stats["findings_limited"] = True
            return
        mapped_cwe, mapped_owasp = standards.classify(skill, rule, title)
        cwe = standards.cwe_list(cwe) if cwe else mapped_cwe
        owasp = standards.owasp_list(owasp) if owasp else (standards.owasp_for(cwe) if cwe != mapped_cwe else mapped_owasp)
        clean = {"skill": skill, "title": title, "severity": severity, "location": location, "line": line,
                 "evidence": evidence[:2000], "recommendation": recommendation, "rule": rule,
                 "confidence": confidence, "cwe": cwe, "owasp": owasp,
                 "severity_basis": basis or standards.severity_basis()}
        clean = redact_tree(clean, self.secrets)
        clean["id"] = hashlib.sha256(json.dumps(clean, sort_keys=True).encode()).hexdigest()[:16]
        self.findings.append(clean)

    def stage(self, skill, func):
        if skill not in self.selected and skill != TRIAGE:
            return
        self.checkpoint()
        check = {"skill": skill, "name": BY_ID[skill]["name"], "status": "running", "message": "", "count": 0}
        self.checks.append(check)
        before = len(self.findings)
        self.publish(check["name"] + " 실행 중")
        try:
            note = func()
            check["status"] = "completed"
            check["message"] = note or "설정된 범위의 검사를 완료했습니다."
        except Cancelled:
            check["status"], check["message"] = "cancelled", "사용자가 중지했습니다."
            raise
        except Skip as e:
            check["status"], check["message"] = "skipped", str(e)
        except NotApplicable as e:
            check["status"], check["message"] = "not_applicable", str(e)
        except Partial as e:
            check["status"], check["message"] = "partial", str(e)
        except Exception as e:
            check["status"], check["message"] = "failed", redact(str(e), self.secrets)[:500]
        finally:
            check["count"] = len(self.findings) - before
            check["message"] = redact(check["message"], self.secrets)
            self.publish()

    def has_role(self, role):
        mode = self.options.get("auth_mode", "none")
        if mode == "bearer":
            return bool(self.options.get("token_" + role))
        if mode in ("form", "json"):
            return bool(self.options.get("username_" + role) and self.options.get("password_" + role))
        return False

    def session(self, role):
        if role in self.auth_errors:
            raise ValueError(self.auth_errors[role])
        if role not in self.sessions:
            client = AuthenticatedSession(self.options["site_url"])
            try:
                client.login(self.options, self.options["username_" + role], self.options["password_" + role])
                self.stats["requests"] += 3 if self.options.get("csrf_field") else 2
                self.sessions[role] = client
            except Exception as e:
                message = redact(str(e), self.secrets)
                self.auth_errors[role] = message
                raise ValueError(message) from e
        return self.sessions[role]

    def get(self, path="/", token="", extra_headers=None, role=None):
        self.checkpoint()
        url = scoped_url(self.options["site_url"], path)
        headers = {"User-Agent": "LocalSecurityWorkbench/1.0", "Accept": "application/json,text/html,*/*"}
        mode = self.options.get("auth_mode", "none")
        if role and mode == "bearer":
            token = self.options.get("token_" + role, "")
        if token:
            headers["Authorization"] = "Bearer " + token
        headers.update(extra_headers or {})
        key = (url, role or ("bearer" if token else "anonymous"), json.dumps(extra_headers, sort_keys=True))
        if key not in self.response_cache:
            if role and mode in ("form", "json"):
                self.response_cache[key] = self.session(role).request(url, headers=headers)
            else:
                self.response_cache[key] = fetch(url, headers=headers)
            self.stats["requests"] += 1
        r = self.response_cache[key]
        if r["truncated"]:
            warning = f"응답 크기 제한(2 MB): {urllib.parse.urlsplit(url).path}"
            if warning not in self.warnings:
                self.warnings.append(warning)
        return r

    def command(self, cmd, *, timeout=600):
        self.checkpoint()
        env = dict(os.environ)
        env["SEMGREP_SEND_METRICS"] = "off"
        env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
        env["TRIVY_CACHE_DIR"] = str(DATA / "cache" / "trivy")
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            p = subprocess.Popen(cmd, stdout=out, stderr=err, env=env, start_new_session=True, stdin=subprocess.DEVNULL)
            start = time.monotonic()
            try:
                while p.poll() is None:
                    self.checkpoint()
                    if time.monotonic() - start > timeout:
                        raise ValueError("스캐너 실행 시간 제한을 초과했습니다.")
                    time.sleep(0.15)
            finally:
                if p.poll() is None:
                    os.killpg(p.pid, signal.SIGTERM)
                    try:
                        p.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        os.killpg(p.pid, signal.SIGKILL)
                        p.wait()
            if out.tell() > 16 * 1024 * 1024:
                raise ValueError("스캐너 출력 크기 제한(16 MB)을 초과했습니다.")
            out.seek(0)
            err.seek(0)
            return p.returncode, out.read().decode("utf-8", errors="replace"), err.read(8000).decode("utf-8", errors="replace")

    def require(self, engine):
        binary = shutil.which(engine)
        if not binary:
            raise Skip(f"{engine}가 설치되지 않았습니다. README 설치 안내를 참고하세요.")
        return binary

    def semgrep_configs(self):
        configs, languages = [ROOT / "rules" / "semgrep.yaml"], {"python", "javascript", "typescript"}
        source_info = {}
        if SEMGREP_REGISTRY.is_file():
            configs.append(SEMGREP_REGISTRY)
            try:
                source_info = json.loads((SEMGREP_REGISTRY.parent / "SOURCE.json").read_text(encoding="utf-8"))
                languages |= set(source_info.get("languages", {}))
            except (OSError, ValueError):
                source_info = {}
        return configs, languages, source_info

    def source_languages(self, source):
        """Count source files per language by extension (bounded walk)."""
        counts, seen = {}, 0
        for parent, dirs, files in os.walk(source, followlinks=False):
            dirs[:], files[:] = self.unexcluded(source, parent, dirs, files)
            dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS and not d.startswith(".")]
            for name in files:
                lang = SOURCE_LANGUAGES.get(pathlib.Path(name).suffix.lower())
                if lang:
                    counts[lang] = counts.get(lang, 0) + 1
                seen += 1
                if seen > 200000:
                    return counts
        return counts

    def semgrep(self):
        binary = self.require("semgrep")
        source = resolve_source(self.options["source_path"])
        configs, supported, registry = self.semgrep_configs()
        cmd = [binary, "scan", "--json", "--metrics=off", "--no-git-ignore", "--timeout", "10",
               "--max-target-bytes", str(MAX_FILE_BYTES)]
        for config in configs:
            cmd += ["--config", str(config)]
        for directory in semgrep_excludes(source):
            cmd += ["--exclude", directory]
        for name in self.exclude.names:  # names only: path patterns are matched from the Git root, not the target
            if name not in source.parts:
                cmd += ["--exclude", name]
        cmd.append(str(source))
        code, text, err = self.command(cmd, timeout=1800)
        if code not in (0, 1):
            raise ValueError(f"Semgrep 실행 실패 (종료 코드 {code}). " + redact(err, self.secrets)[:250])
        data = json.loads(text)
        self.semgrep_findings(data, source)
        html_note, html_units, html_errors = self.semgrep_html(binary, configs, source)
        scanned = data.get("paths", {}).get("scanned", [])
        count = len(scanned)
        self.stats["files_scanned"] = max(self.stats["files_scanned"], count)
        present = self.source_languages(source)
        checked = {lang: n for lang, n in present.items() if lang in supported}
        missing = {lang: n for lang, n in present.items() if lang not in supported}
        rules = "로컬 기본 규칙 8개" + (f" + semgrep-rules {registry.get('rules', '?')}개 ({str(registry.get('commit', ''))[:12]})"
                                       if registry else " (공개 규칙 미설치: scripts/install_rules.py semgrep)")
        langs = ", ".join(f"{LANGUAGE_LABELS.get(k, k)} {v}" for k, v in sorted(checked.items(), key=lambda x: -x[1]))
        note = (f"{rules}로 {count}개 파일 검사" if count or not html_units else f"{rules}로 검사") + (
            f" · 언어별 파일: {langs}" if langs else "") + html_note
        if missing:
            note += " · 규칙 없는 언어(미검사): " + ", ".join(
                f"{LANGUAGE_LABELS.get(k, k)} {v}개" for k, v in sorted(missing.items(), key=lambda x: -x[1]))
        if not count and not html_units and not data.get("errors"):
            raise Skip("선택한 폴더에 Semgrep 규칙이 지원하는 소스 파일이 없습니다." + (
                " 규칙 없는 언어: " + ", ".join(LANGUAGE_LABELS.get(k, k) for k in missing) if missing else "") + html_note)
        errors = len(data.get("errors") or []) + html_errors
        if errors:
            raise Partial(note + f". 파싱·시간 제한 오류 {errors}건으로 일부 미검사.")
        if missing or "제한 초과" in html_note:
            raise Partial(note + ".")
        return note + ". 한 파일 안의 흐름만 추적하며 파일 간 데이터 흐름·권한 흐름은 별도 검토가 필요합니다."

    def semgrep_findings(self, data, source, location_of=None):
        """Record Semgrep results. ``location_of`` maps a scanned path to the label shown to people."""
        for item in data.get("results", []):
            extra = item.get("extra", {})
            meta = extra.get("metadata", {}) or {}
            remediation = meta.get("remediation")
            if not remediation:
                refs = [r for r in (meta.get("references") or []) if isinstance(r, str)][:2]
                remediation = "주변 코드와 실제 입력 흐름을 확인하세요." + (" 참고: " + " ".join(refs) if refs else "")
            self.finding(BY_ENGINE["semgrep"], extra.get("message", "코드 보안 패턴 발견").strip()[:500],
                         {"ERROR": "high", "WARNING": "medium", "INFO": "info"}.get(extra.get("severity"), "medium"),
                         (location_of or (lambda v: relative_location(v, source)))(item.get("path", "")),
                         semgrep_lines(item, source), remediation,
                         re.sub(r"^.*?rules\.(?:semgrep\.)?", "", item.get("check_id", "")),
                         item.get("start", {}).get("line"), cwe=meta.get("cwe"), owasp=meta.get("owasp"),
                         basis=standards.severity_basis(meta.get("likelihood"), meta.get("impact"), meta.get("confidence")))

    def semgrep_html(self, binary, configs, source):
        """Run Semgrep's JavaScript rules on <script> blocks and decoded payloads inside HTML files.

        Each unit becomes a temporary .js file in which non-script lines are blanked, so reported
        line numbers equal the original HTML lines. Minified lines (inlined libraries) are blanked too.
        Returns (note, units scanned, error count).
        """
        htmls, too_large, total = [], [], 0
        for parent, dirs, files in os.walk(source, followlinks=False):
            dirs[:], files[:] = self.unexcluded(source, parent, dirs, files)
            dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS and not d.startswith(".")]
            for name in files:
                path = pathlib.Path(parent) / name
                if path.suffix.lower() not in HTML_SUFFIXES or path.is_symlink():
                    continue
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                if size > MAX_FILE_BYTES or total + size > MAX_TOTAL_BYTES:
                    too_large.append(str(path.relative_to(source)))
                    continue
                total += size
                htmls.append(path)
        if not htmls:
            return (f" · HTML {len(too_large)}개는 {MAX_FILE_BYTES // 1024 // 1024} MB·총량 제한 초과로 제외"
                    if too_large else ""), 0, 0
        with tempfile.TemporaryDirectory(prefix="security-semgrep-html-") as td:
            labels, decoded, libraries = {}, 0, 0
            for path in htmls:
                self.checkpoint()
                label = str(path.relative_to(source))
                try:
                    text = path.read_bytes().decode("utf-8", errors="replace")
                except OSError:
                    continue
                units, notes = bundle_audit.extract(label, text)
                decoded += notes["decoded"]
                for unit in units:
                    lines, kept, skipped = script_lines(unit)
                    libraries += skipped
                    if not kept:
                        continue
                    target = pathlib.Path(td) / f"unit-{len(labels)}.js"
                    target.write_text("\n".join(lines), encoding="utf-8")
                    labels[str(target)] = unit.location
            if not labels:
                return " · HTML 내장 스크립트 없음", 0, 0
            cmd = [binary, "scan", "--json", "--metrics=off", "--timeout", "10",
                   "--max-target-bytes", str(MAX_FILE_BYTES), "--scan-unknown-extensions"]
            for config in configs:
                cmd += ["--config", str(config)]
            cmd.append(td)
            code, out, err = self.command(cmd, timeout=1800)
            if code not in (0, 1):
                raise ValueError(f"Semgrep(HTML 내장 스크립트) 실행 실패 (종료 코드 {code}). " + redact(err, self.secrets)[:250])
            data = json.loads(out)
            resolved = {str(pathlib.Path(k).resolve()): v for k, v in labels.items()}
            self.semgrep_findings(data, td, lambda v: resolved.get(str(pathlib.Path(v).resolve()), labels.get(v, "HTML 내장 스크립트")))
            scanned = len(data.get("paths", {}).get("scanned", []))
        errors = data.get("errors") or []
        note = (f" · HTML {len(htmls)}개의 내장 스크립트 묶음 {scanned}개 검사(압축 해제 {decoded}개"
                + (f", 압축된 라이브러리 스크립트 {libraries}개 제외 — 라이브러리 취약점은 단일 HTML·JS 도구 점검에서 확인" if libraries else "")
                + ")")
        warned = sum(1 for e in errors if e.get("level") != "error")
        if warned:
            note += f" · 구문 일부 해석 실패 {warned}건(해당 부분 외에는 검사)"
        if too_large:
            note += f" · HTML {len(too_large)}개는 {MAX_FILE_BYTES // 1024 // 1024} MB·총량 제한 초과로 제외"
        return note, scanned, len(errors) - warned

    def gitleaks(self):
        binary = self.require("gitleaks")
        source = resolve_source(self.options["source_path"])
        mode = "git" if self.options.get("git_history") else "dir"
        if mode == "git" and not (source / ".git").exists():
            raise Skip("Git 이력 검사는 .git이 있는 저장소가 필요합니다. ZIP에는 일반적으로 이력이 없습니다.")
        with tempfile.TemporaryDirectory(prefix="security-gitleaks-") as td:
            report = pathlib.Path(td) / "report.json"
            cmd = [binary, mode, str(source), "--redact=100", "--report-format", "json", "--report-path", str(report),
                   "--config", str(ROOT / "rules" / "gitleaks.toml")]
            code, _, _ = self.command(cmd)
            if code not in (0, 1):
                raise ValueError(f"Gitleaks 실행 실패 (종료 코드 {code}). Gitleaks 8.19+ CLI가 필요합니다.")
            if not report.exists():
                raise ValueError("Gitleaks 보고서가 생성되지 않았습니다.")
            if report.stat().st_size > 16 * 1024 * 1024:
                raise ValueError("Gitleaks 보고서 크기 제한을 초과했습니다.")
            for item in json.loads(report.read_text()):
                self.finding(BY_ENGINE["gitleaks"], item.get("Description", "비밀정보 패턴 발견"), "high",
                             relative_location(item.get("File", ""), source), "탐지 값은 저장하지 않았습니다.",
                             "유효한 인증정보인지 확인하고, 노출된 키는 폐기·교체하세요.", item.get("RuleID", ""), item.get("StartLine"))
        return "Git 이력 검사 완료" if mode == "git" else "현재 소스 파일 검사 완료 · Git 이력은 미검사"

    def trivy(self):
        binary = self.require("trivy")
        source = resolve_source(self.options["source_path"])
        cmd = [binary, "fs", "--format", "json", "--scanners", "vuln,misconfig,secret", "--quiet"]
        for directory in sorted(EXCLUDED_DIRS):
            cmd += ["--skip-dirs", str(source / directory)]
        for pattern in self.exclude.patterns:
            for base in ([source / "**"] if "/" not in pattern else [source, source / "*"]):
                cmd += ["--skip-dirs", str(base / pattern), "--skip-files", str(base / pattern)]
        cmd.append(str(source))
        code, text, _ = self.command(cmd)
        if code:
            raise ValueError(f"Trivy 실행 실패 (종료 코드 {code}). 로컬 DB·네트워크·설치 상태를 확인하세요.")
        data = json.loads(text)
        for result in data.get("Results", []):
            location = relative_location(result.get("Target", ""), source)
            for item in result.get("Vulnerabilities", []) or []:
                self.finding(BY_ENGINE["trivy"], item.get("Title") or item.get("VulnerabilityID", "의존성 취약점"),
                             item.get("Severity", "MEDIUM").lower() if item.get("Severity", "").lower() in SEVERITIES else "medium", location,
                             f"{item.get('PkgName')} {item.get('InstalledVersion')} → {item.get('FixedVersion') or '수정 버전 미제공'}",
                             "실제 사용 여부와 영향을 검토하고 수정 버전으로 업데이트하세요.", item.get("VulnerabilityID", ""),
                             cwe=item.get("CweIDs") or ["CWE-1395"], owasp=["A06:2021 Vulnerable and Outdated Components"],
                             basis=f"취약 버전 사용 · 공급자 심각도 {item.get('Severity', '미제공')} · 실제 호출 여부는 미확인")
            for item in result.get("Misconfigurations", []) or []:
                if item.get("Status") == "PASS":
                    continue
                self.finding(BY_ENGINE["trivy"], item.get("Title", "배포 설정 오류"), severity(item.get("Severity")), location,
                             item.get("Description", ""), item.get("Resolution", "설정 정책을 검토하세요."), item.get("ID", ""))
            for item in result.get("Secrets", []) or []:
                self.finding(BY_ENGINE["trivy"], item.get("Title", "비밀정보 패턴"), severity(item.get("Severity")), location,
                             "탐지 값은 저장하지 않았습니다.", "실제 비밀키이면 폐기·교체하세요.", item.get("RuleID", ""), item.get("StartLine"),
                             cwe=["CWE-798"])
        return "의존성·설정·비밀정보 검사 완료. 런타임 도달 가능성은 별도 확인이 필요합니다."

    def zap_api(self, component, operation, params=None, *, other=False):
        base = os.environ.get("ZAP_BASE_URL", "").rstrip("/")
        query = dict(params or {})
        api_key = os.environ.get("ZAP_API_KEY", "")
        if api_key:
            query["apikey"] = api_key
        kind = "OTHER" if other else "JSON"
        url = f"{base}/{kind}/{component}/{operation}/?" + urllib.parse.urlencode(query)
        result = fetch(url, headers={"Accept": "application/json"}, timeout=30, limit=16 * 1024 * 1024)
        if result["status"] != 200:
            raise ValueError(f"ZAP API {component}/{operation} 응답 HTTP {result['status']}.")
        try:
            return json.loads(result["text"])
        except json.JSONDecodeError as e:
            raise ValueError("ZAP API가 올바른 JSON을 반환하지 않았습니다.") from e

    def wait_zap(self, component, scan_id, *, timeout):
        start = time.monotonic()
        while True:
            self.checkpoint()
            data = self.zap_api(component, "view/status", {"scanId": scan_id})
            try:
                if int(data["status"]) >= 100:
                    return
            except (KeyError, TypeError, ValueError) as e:
                raise ValueError("ZAP 진행 상태 응답을 해석하지 못했습니다.") from e
            if time.monotonic() - start > timeout:
                raise ValueError("ZAP 검사 시간 제한을 초과했습니다.")
            time.sleep(1)

    def zap_auth_header(self):
        mode = self.options.get("auth_mode", "none")
        if mode == "none":
            return None
        if not self.has_role("a"):
            raise ValueError("인증 ZAP 검사에는 사용자 A 인증정보가 필요합니다.")
        if mode == "bearer":
            value = "Bearer " + self.options["token_a"]
            self.secrets.append(value)
            return "Authorization", value
        client = self.session("a")
        if client.authorization:
            value = "Bearer " + client.authorization
            self.secrets.extend([client.authorization, value])
            return "Authorization", value
        cookies = "; ".join(f"{cookie.name}={cookie.value}" for cookie in client.jar)
        if not cookies:
            raise ValueError("로그인은 성공했지만 ZAP에 전달할 세션 쿠키나 토큰이 없습니다.")
        self.secrets.append(cookies)
        return "Cookie", cookies

    def zap_daemon(self, target, active, auth_header=None):
        while not ZAP_LOCK.acquire(timeout=0.5):
            self.checkpoint()
        rule = ""
        try:
            try:
                version = self.zap_api("core", "view/version").get("version", "")
            except Exception as e:
                raise ValueError("ZAP 데몬에 연결하지 못했습니다. Compose 상태·URL·API 키를 확인하세요.") from e
            self.zap_api("core", "action/newSession",
                         {"name": "", "overwrite": "true"})
            if auth_header:
                header_name, header_value = auth_header
                rule = "sentinel-auth-" + secrets.token_hex(8)
                self.zap_api("replacer", "action/addRule",
                             {"description": rule, "enabled": "true", "matchType": "REQ_HEADER",
                              "matchRegex": "false", "matchString": header_name,
                              "replacement": header_value})
            spider = self.zap_api("spider", "action/scan",
                                  {"url": target, "maxChildren": 200, "recurse": "true"})
            scan_id = spider.get("scan")
            if scan_id is None:
                raise ValueError("ZAP Spider를 시작하지 못했습니다.")
            self.wait_zap("spider", scan_id, timeout=300)
            passive_start = time.monotonic()
            while True:
                self.checkpoint()
                remaining = int(self.zap_api("pscan", "view/recordsToScan").get("recordsToScan", 0))
                if remaining <= 0:
                    break
                if time.monotonic() - passive_start > 300:
                    raise ValueError("ZAP 수동 분석 시간 제한을 초과했습니다.")
                time.sleep(1)
            if active:
                result = self.zap_api("ascan", "action/scan",
                                      {"url": target, "recurse": "true", "inScopeOnly": "false"})
                active_id = result.get("scan")
                if active_id is None:
                    raise ValueError("ZAP 능동 검사를 시작하지 못했습니다.")
                self.wait_zap("ascan", active_id, timeout=900)
            report = self.zap_api("core", "other/jsonreport", other=True)
            return report, version
        finally:
            if rule:
                try:
                    self.zap_api("replacer", "action/removeRule", {"description": rule})
                except Exception:
                    self.warnings.append("ZAP 인증 헤더 규칙 정리에 실패했습니다. 다음 검사는 새 세션으로 초기화됩니다.")
            ZAP_LOCK.release()

    def zap(self):
        active = self.options.get("active_scan", False)
        mode = tool_status()["zap_mode"]
        if mode == "unavailable":
            raise Skip("ZAP 연동이 비활성화되어 있습니다. README의 Docker Compose 안내를 참고하세요.")
        target = self.options["site_url"]
        auth_header = self.zap_auth_header()
        if mode == "daemon":
            data, version = self.zap_daemon(target, active, auth_header)
        else:
            if auth_header:
                raise Skip("인증 ZAP 검사는 Docker Compose 데몬 연동에서만 지원합니다.")
            script_name = "zap-full-scan.py" if active else "zap-baseline.py"
            with tempfile.TemporaryDirectory(prefix="security-zap-") as td:
                container_name = "sentinel-zap-" + secrets.token_hex(12)
                cmd = [shutil.which("docker"), "run", "--name", container_name, "--rm", "--pull=never",
                       "--network", "host", "--user", f"{os.getuid()}:{os.getgid()}",
                       "-v", f"{td}:/zap/wrk:rw", "ghcr.io/zaproxy/zaproxy:stable",
                       script_name, "-t", target, "-J", "report.json", "-m", "2"]
                try:
                    code, _, _ = self.command(cmd, timeout=900)
                finally:
                    try:
                        subprocess.run([shutil.which("docker"), "rm", "-f", container_name],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       timeout=10, stdin=subprocess.DEVNULL)
                    except (OSError, subprocess.TimeoutExpired):
                        self.warnings.append("ZAP 컨테이너 정리에 실패했습니다. Docker에서 sentinel-zap 컨테이너를 확인하세요.")
                report = pathlib.Path(td) / "report.json"
                if not report.exists() or code not in (0, 1, 2):
                    raise ValueError(f"ZAP 실행 실패 (종료 코드 {code}). Docker 이미지·서비스 접근성을 확인하세요.")
                if report.stat().st_size > 16 * 1024 * 1024:
                    raise ValueError("ZAP 보고서 크기 제한을 초과했습니다.")
                data, version = json.loads(report.read_text()), ""
        for site in data.get("site", []):
            for item in site.get("alerts", []):
                for instance in (item.get("instances") or [{}])[:20]:
                    self.finding(BY_ENGINE["zap"], item.get("name", "ZAP 경고"),
                                 {"0": "info", "1": "low", "2": "medium", "3": "high"}.get(str(item.get("riskcode")), "medium"),
                                 instance.get("uri", target), html.unescape(re.sub("<[^>]+>", "", item.get("desc", "")))[:1000],
                                 html.unescape(re.sub("<[^>]+>", "", item.get("solution", ""))), str(item.get("pluginid", "")))
        label = f"ZAP {version} " if version else "ZAP "
        return label + ("능동 검사 완료" if active else "Spider·수동 분석 완료 · 능동 공격 검사는 미실행")

    def pentest_overview(self):
        """Read-only OWASP WSTG reconnaissance; active payloads stay behind ZAP's explicit option."""
        parsed = urllib.parse.urlsplit(self.options["site_url"])
        path = parsed.path + ("?" + parsed.query if parsed.query else "")
        response = self.get(path, role="a" if self.has_role("a") else None)
        if response["status"] != 200:
            raise Partial(f"공격표면 기준 페이지가 HTTP {response['status']}를 반환해 매핑하지 못했습니다.")
        body = response["text"]
        headers = {k.lower(): v for k, v in response["headers"].items()}
        for name in ("server", "x-powered-by", "x-aspnet-version"):
            value = headers.get(name, "")
            if value and re.search(r"\d", value):
                self.finding(PENTEST, "상세 기술 버전 정보 노출 후보", "low", path,
                             f"{name}: {value}", "제품 버전 노출이 필요한지 확인하고 불필요한 응답 헤더를 제거하세요.",
                             "technology-version")
        attribute_urls = re.findall(r"\b(?:src|href)\s*=\s*['\"]([^'\"#]+)", body, re.I)
        if parsed.scheme == "https":
            for resource in list(dict.fromkeys(attribute_urls))[:100]:
                if resource.lower().startswith("http://"):
                    self.finding(PENTEST, "HTTPS 페이지의 평문 리소스", "medium", resource,
                                 "HTTPS 문서에서 HTTP 리소스를 참조합니다.",
                                 "모든 스크립트·스타일·이미지를 HTTPS로 제공하고 브라우저 혼합 콘텐츠 차단을 확인하세요.",
                                 "mixed-content")
        forms = re.findall(r"<form\b([^>]*)>([\s\S]*?)</form\s*>", body, re.I)
        for index, (attributes, content) in enumerate(forms, 1):
            def attr(name):
                match = re.search(r"\b" + name + r"\s*=\s*['\"]([^'\"]*)", attributes, re.I)
                return match.group(1).strip() if match else ""
            method = attr("method").lower()
            action = attr("action")
            location = f"{path}#form-{index}"
            if method == "get" and re.search(r"type\s*=\s*['\"]password", content, re.I):
                self.finding(PENTEST, "비밀번호 폼이 GET 방식으로 선언됨", "high", location,
                             "method=GET인 폼에 password 입력 필드가 있습니다.",
                             "비밀번호는 HTTPS POST 요청 본문으로 전송하고 URL·로그·브라우저 기록에 포함되지 않게 하세요.",
                             "password-form-get")
            if action:
                action_url = urllib.parse.urljoin(response["url"], html.unescape(action))
                if urllib.parse.urlsplit(action_url).scheme in ("http", "https") and origin(action_url) != origin(self.options["site_url"]):
                    self.finding(PENTEST, "폼이 외부 출처로 제출됨", "high", location,
                                 "form action: " + action_url,
                                 "의도한 연동인지 확인하고 자격정보·개인정보가 외부 출처로 전송되지 않게 제한하세요.",
                                 "cross-origin-form")
                if parsed.scheme == "https" and action_url.lower().startswith("http://"):
                    self.finding(PENTEST, "HTTPS 페이지의 평문 폼 제출", "high", location,
                                 "form action: " + action_url,
                                 "폼 제출 주소를 HTTPS로 변경하고 HSTS를 적용하세요.", "insecure-form-action")
            if method == "post":
                hidden_names = re.findall(r"<input\b[^>]*type\s*=\s*['\"]hidden['\"][^>]*name\s*=\s*['\"]([^'\"]+)", content, re.I)
                if not any(re.search(r"(?:csrf|xsrf|request.?token|authenticity)", name, re.I) for name in hidden_names):
                    self.finding(PENTEST, "POST 폼의 CSRF 방어 확인 필요", "info", location,
                                 "CSRF hidden 필드를 HTML에서 확인하지 못했습니다.",
                                 "SameSite 쿠키·커스텀 헤더·서버 토큰 등 다른 방어가 있는지 확인하세요.", "csrf-review")
        source_maps = list(dict.fromkeys(re.findall(r"[\w./-]+\.js\.map(?:\?[^'\"\s<]*)?", body, re.I)))
        for item in source_maps[:20]:
            self.finding(PENTEST, "클라이언트 소스맵 노출 후보", "info", item,
                         "HTML에서 JavaScript source map 경로를 발견했습니다.",
                         "운영 환경에 소스맵이 필요한지 검토하고 내부 소스·경로·주석 노출 여부를 확인하세요.",
                         "source-map")
        comments = re.findall(r"<!--([\s\S]*?)-->", body)
        for index, comment in enumerate(comments[:100], 1):
            if re.search(r"(?i)\b(?:todo|fixme|debug|password|secret|api[_ -]?key|internal)\b", comment):
                self.finding(PENTEST, "민감한 개발 주석 노출 후보", "info", f"{path}#comment-{index}",
                             re.sub(r"\s+", " ", comment).strip()[:300],
                             "운영 HTML에서 내부 메모·디버그 정보·비밀정보를 제거하세요.", "html-comment")
        client_endpoints = set(re.findall(r"(?:fetch\s*\(|axios\.(?:get|post|put|delete)\s*\()\s*['\"](/[^'\"]+)", body, re.I))
        same_origin_resources = sum(1 for item in attribute_urls
                                    if not urllib.parse.urlsplit(urllib.parse.urljoin(response["url"], item)).hostname
                                    or origin(urllib.parse.urljoin(response["url"], item)) == origin(self.options["site_url"]))
        note = (f"OWASP WSTG 1차 매핑 · HTML 폼 {len(forms)}개, 리소스 링크 {len(attribute_urls)}개"
                f"(동일 출처 {same_origin_resources}개), 인라인 클라이언트 API 진입점 {len(client_endpoints)}개 검사. "
                "디렉터리 무차별 탐색·로그인 대입·인젝션 페이로드·상태 변경·업로드 우회·업무 로직 공격은 미실행.")
        if response["truncated"]:
            raise Partial(note + " 기준 페이지가 2 MB를 초과해 일부만 검사했습니다.")
        return note

    def headers(self):
        p = urllib.parse.urlsplit(self.options["site_url"])
        r = self.get(p.path + ("?" + p.query if p.query else ""), role="a" if self.has_role("a") else None)
        if r["status"] >= 300:
            raise Partial(f"HTTP {r['status']} 응답. 정상 화면의 헤더는 미검사입니다.")
        h = {k.lower(): v for k, v in r["headers"].items()}
        checks = [("content-security-policy", "CSP 미설정", "medium", "스크립트·리소스 출처를 제한하는 CSP를 적용하세요."),
                  ("x-content-type-options", "콘텐츠 타입 보호 미설정", "low", "X-Content-Type-Options: nosniff를 적용하세요.")]
        if p.scheme == "https":
            checks.append(("strict-transport-security", "HSTS 미설정", "low", "HTTPS 운영 환경에 HSTS를 적용하세요."))
        else:
            self.finding(HEADERS, "HTTP 연결 사용", "medium", self.options["site_url"], "선택한 URL이 HTTP입니다.", "운영 환경에서는 HTTPS를 사용하세요.")
        for header, title, sev, fix in checks:
            if not h.get(header):
                self.finding(HEADERS, title, sev, self.options["site_url"], f"{header} 헤더 없음", fix)
        if "frame-ancestors" not in h.get("content-security-policy", "") and "x-frame-options" not in h:
            self.finding(HEADERS, "프레임 삽입 정책 미설정", "low", self.options["site_url"], "frame-ancestors / X-Frame-Options 없음", "앱의 프레임 삽입 허용 범위를 정의하세요.")
        if "'unsafe-eval'" in h.get("content-security-policy", ""):
            self.finding(HEADERS, "CSP에서 unsafe-eval 허용", "medium", self.options["site_url"], "unsafe-eval 허용", "eval 의존성을 제거하고 CSP를 강화하세요.")
        for cookie in r["cookies"]:
            attrs = cookie.lower()
            name = cookie.split("=", 1)[0]
            for attr in ["httponly", "samesite", "secure"]:
                if attr == "secure" and p.scheme != "https":
                    continue
                if attr not in attrs:
                    self.finding(HEADERS, f"쿠키 {attr} 속성 미설정", "low", self.options["site_url"], f"쿠키 이름: {name}", "인증 쿠키 여부를 확인해 적절한 속성을 적용하세요.")

    def cors(self):
        endpoints = self.options.get("endpoints") or [urllib.parse.urlsplit(self.options["site_url"]).path]
        limited = False
        for path in endpoints[:30]:
            r = self.get(path, extra_headers={"Origin": "https://security-probe.invalid"}, role="a" if self.has_role("a") else None)
            if r["status"] >= 300:
                limited = True
                continue
            h = {k.lower(): v for k, v in r["headers"].items()}
            allowed = h.get("access-control-allow-origin", "")
            cred = h.get("access-control-allow-credentials", "").lower() == "true"
            if allowed == "https://security-probe.invalid":
                self.finding(CORS, "외부 Origin 허용", "high" if cred else "low", path,
                             f"Allow-Origin: {allowed}; Allow-Credentials: {cred}", "의도한 공개 API인지 확인하고 허용 Origin을 제한하세요.")
            elif allowed == "*" and cred:
                self.finding(CORS, "CORS 와일드카드·credentials 조합", "low", path, "Allow-Origin: *; Allow-Credentials: true",
                             "브라우저가 이 조합을 차단합니다. 의도한 출처로 정책을 수정하세요.")
        if limited:
            raise Partial("일부 경로가 정상 응답하지 않았습니다. 단일 외부 Origin GET 검사만 수행했습니다.")
        return "단일 외부 Origin GET 검사 완료. null Origin·preflight·브라우저 실증은 미검사입니다."

    def auth(self):
        endpoints = self.options.get("endpoints", [])
        if not endpoints:
            raise Skip("인증이 필수인 API 경로를 입력하세요.")
        token = self.options.get("token_a", "")
        if not self.has_role("a"):
            raise Skip("인증 필수 API의 정상 응답 비교를 위해 사용자 A 인증정보가 필요합니다.")
        partial = False
        for path in endpoints:
            anon, user = self.get(path), self.get(path, role="a")
            if user["status"] != 200:
                partial = True
                continue
            if anon["status"] == 200:
                self.finding(AUTH, "인증 필수 API의 익명 접근 후보", "high", path,
                             "익명 요청과 인증 요청이 모두 HTTP 200입니다. 반환 데이터 확인 필요.",
                             "인증 미들웨어와 실제 익명 응답의 내용을 검토하세요.")
        if token.count(".") == 2:
            try:
                header, payload = [json.loads(base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))) for x in token.split(".")[:2]]
                if header.get("alg", "").lower() == "none":
                    self.finding(AUTH, "JWT alg=none 사용", "high", "JWT 헤더", "alg=none", "서버에서 서명 검증과 알고리즘 허용 목록을 강제하세요.")
                if "exp" not in payload:
                    self.finding(AUTH, "JWT 만료 클레임 없음", "medium", "JWT 페이로드", "exp 없음", "토큰 만료 정책과 서버 검증을 확인하세요.")
            except (ValueError, TypeError, AttributeError):
                self.warnings.append("JWT 구조를 분석하지 못했습니다. 다른 인증 토큰이면 정상일 수 있습니다.")
        if partial:
            raise Partial("일부 인증 요청이 정상 응답하지 않아 비교할 수 없습니다.")
        return "익명·인증 GET 및 JWT 구조 검사. 토큰 변조·로그아웃·재발급·비밀번호 정책은 미검사입니다."

    def bola(self):
        paths = self.options.get("object_paths", [])
        same = (self.options.get("token_a") == self.options.get("token_b") if self.options.get("auth_mode") == "bearer"
                else self.options.get("username_a") == self.options.get("username_b"))
        missing = []
        if not self.has_role("a"):
            missing.append("사용자 A 인증정보")
        if not self.has_role("b"):
            missing.append("사용자 B 인증정보")
        if self.has_role("a") and self.has_role("b") and same:
            missing.append("서로 다른 A/B 계정")
        if not paths:
            missing.append("사용자 B 소유 비공개 객체 경로")
        if missing:
            raise Skip("BOLA 미실행 · 필요한 입력: " + ", ".join(missing))
        partial = False
        for path in paths:
            own, other = self.get(path, role="b"), self.get(path, role="a")
            if own["status"] != 200 or own["truncated"] or other["truncated"]:
                partial = True
                continue
            if other["status"] == 200:
                same = own["text"].strip() == other["text"].strip()
                self.finding(BOLA, "다른 사용자 객체 조회 후보", "high", path,
                             "A/B 요청 모두 HTTP 200. " + ("응답 내용 동일." if same else "응답 내용은 다릅니다. 객체 데이터 확인 필요."),
                             "객체 소유자·테넌트와 요청 사용자 권한을 서버에서 검증하세요.")
        if partial:
            raise Partial("일부 B 사용자 정상 응답을 확보하지 못했습니다.")
        return "지정한 B 소유 객체의 A/B GET 비교 완료. 수정·삭제는 실행하지 않았습니다."

    def bopla(self):
        paths = self.options.get("endpoints", [])
        fields = set(self.options.get("expected_fields", []))
        missing = []
        if not paths:
            missing.append("인증 필수 API 경로")
        if not fields:
            missing.append("사용자 A에게 반환 가능한 필드 목록")
        if missing:
            raise Skip("BOPLA 미실행 · 필요한 입력: " + ", ".join(missing))
        partial = False
        for path in paths:
            r = self.get(path, role="a" if self.has_role("a") else None)
            try:
                if r["status"] != 200 or r["truncated"]:
                    partial = True
                    continue
                data = json.loads(r["text"])
            except json.JSONDecodeError:
                partial = True
                continue
            for field in sorted(flatten_fields(data) - fields):
                sensitive = any(x in field.lower() for x in ["password", "secret", "token", "ssn", "phone", "address", "salary", "주민", "전화", "주소", "계좌"])
                self.finding(BOPLA, "허용 목록 밖의 응답 필드", "high" if sensitive else "info", path,
                             "필드: " + field, "역할별 응답 DTO/직렬화 허용 필드를 적용하세요.", field)
        if partial:
            raise Partial("일부 경로의 완전한 JSON 응답을 확보하지 못했습니다.")
        return "반환 필드 검사 완료. 배열은 최대 100개 항목을 비교하며 속성 변경은 실행하지 않았습니다."

    def bfla(self):
        paths = self.options.get("admin_paths", [])
        if not paths or not self.has_role("a"):
            raise Skip("관리자 전용 GET API와 일반 사용자 A 인증정보를 입력하세요.")
        partial = False
        for path in paths:
            r = self.get(path, role="a")
            if r["status"] == 200:
                self.finding(BFLA, "일반 사용자의 관리자 API 접근 후보", "high", path,
                             "일반 사용자 요청 HTTP 200. 관리자 데이터 반환 여부 확인 필요.", "기능·역할별 서버 권한 검사를 적용하세요.")
            elif r["status"] not in (401, 403):
                partial = True
        if partial:
            raise Partial("일부 경로는 명확한 접근 허용·거부 응답이 아닙니다. 경로와 역할을 검증하세요.")
        return "관리자 전용 GET 검사. 생성·수정·삭제·메서드 우회는 미검사입니다."

    def inspect_text(self, text, location):
        for label, pattern in SECRET_PATTERNS:
            for match in list(pattern.finditer(text))[:20]:
                line = text.count("\n", 0, match.start()) + 1
                self.finding(PRIVACY, label + " 패턴 발견", "high", location, f"{label}: [마스킹]",
                             "공개 정보·예제 여부를 확인하고 실제 비밀정보이면 폐기·교체하세요.", label, line)
        for kind, label, pattern in PII_PATTERNS:
            for match in list(pattern.finditer(text))[:50]:
                if kind == "CREDIT_CARD" and not luhn(match.group()):
                    continue
                line = text.count("\n", 0, match.start()) + 1
                self.finding(PRIVACY, label + " 발견", "high" if kind in ("KR_ID", "CREDIT_CARD") else "medium", location,
                             f"{label}: [전체 마스킹] · 형식 기반 탐지",
                             "실제 개인정보·합성 데이터 여부와 접근 권한을 확인하세요. 발견만으로 노출이 확정되지는 않습니다.", kind, line)

    def privacy_files(self):
        source = resolve_source(self.options["source_path"])
        skipped, too_large, total, count, reached = 0, 0, 0, 0, False
        for parent, dirs, files in os.walk(source, followlinks=False):
            dirs[:], files[:] = self.unexcluded(source, parent, dirs, files)
            self.checkpoint()
            dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS and not (pathlib.Path(parent) / d).is_symlink()
                       and (pathlib.Path(parent) / d).resolve() != DATA]
            for name in files:
                self.checkpoint()
                p = pathlib.Path(parent) / name
                if p.is_symlink() or not p.is_file():
                    skipped += 1
                    continue
                if count >= MAX_FILES or total >= MAX_TOTAL_BYTES:
                    reached = True
                    break
                try:
                    size = p.stat().st_size
                    if size > MAX_FILE_BYTES or total + size > MAX_TOTAL_BYTES:
                        too_large += 1
                        continue
                    raw = p.read_bytes()
                    if b"\x00" in raw[:8192]:
                        skipped += 1
                        continue
                    text = raw.decode("utf-8")
                    total += len(raw)
                    count += 1
                    self.inspect_text(text, str(p.relative_to(source)))
                except (OSError, UnicodeDecodeError):
                    skipped += 1
            if reached:
                break
        self.stats.update(files_scanned=max(self.stats["files_scanned"], count),
                          bytes_scanned=max(self.stats["bytes_scanned"], total))
        note = f"UTF-8 텍스트 {count}개 검사"
        if too_large:
            note += f" · {MAX_FILE_BYTES // 1024 // 1024} MB·총량 제한 초과로 {too_large}개 미검사"
        if skipped:
            note += f" · 바이너리·비UTF-8·읽기 오류 {skipped}개 제외"
        note += ". 이름·주소 NER 및 Git 이력은 미검사."
        if skipped or too_large or reached:
            raise Partial(note + (" 파일 수·총 용량 제한 도달." if reached else ""))
        return note

    def site_texts(self):
        """Read the base page, listed pages, their same-origin JavaScript and listed APIs (GET only)."""
        texts = []
        parsed = urllib.parse.urlsplit(self.options["site_url"])
        base_path = parsed.path + ("?" + parsed.query if parsed.query else "")
        paths = list(dict.fromkeys([base_path, *self.options.get("page_paths", [])]))
        issues, js_targets = [], {}
        for path in paths:
            response = self.get(path, role="a" if self.has_role("a") else None)
            if response["status"] != 200:
                issues.append(f"{path}: 화면 HTTP {response['status']}")
                continue
            texts.append((path, response["text"]))
            if response["truncated"]:
                issues.append(f"{path}: 화면 응답 크기 2 MB 초과")
            links = re.findall(r"\bsrc\s*=\s*['\"]([^'\"]+\.js(?:\?[^'\"]*)?)['\"]", response["text"], re.I)
            for link in links:
                url = urllib.parse.urljoin(response["url"], html.unescape(link))
                if origin(url) != origin(self.options["site_url"]):
                    warning = "외부 출처 JavaScript는 검사 범위에서 제외했습니다."
                    if warning not in self.warnings:
                        self.warnings.append(warning)
                    continue
                target = urllib.parse.urlsplit(url)
                js_path = target.path + ("?" + target.query if target.query else "")
                js_targets.setdefault(js_path, target.path)
        if len(js_targets) > 20:
            issues.append(f"동일 출처 JavaScript {len(js_targets)}개 중 최대 20개만 검사")
        for js_path, location in list(js_targets.items())[:20]:
            response = self.get(js_path, role="a" if self.has_role("a") else None)
            if response["status"] == 200:
                texts.append((location, response["text"]))
                if response["truncated"]:
                    issues.append(f"{location}: JavaScript 응답 크기 2 MB 초과")
            else:
                issues.append(f"{location}: JavaScript HTTP {response['status']}")
        for endpoint in self.options.get("endpoints", []):
            response = self.get(endpoint, role="a" if self.has_role("a") else None)
            if response["status"] == 200:
                texts.append((endpoint, response["text"]))
                if response["truncated"]:
                    issues.append(f"{endpoint}: API 응답 크기 2 MB 초과")
            else:
                issues.append(f"{endpoint}: API HTTP {response['status']}")
        note = (f"기준·주요 화면 {len(paths)}개, 동일 출처 JavaScript {min(len(js_targets), 20)}개, "
                f"지정 API {len(self.options.get('endpoints', []))}개 검사.")
        if issues:
            shown = "; ".join(issues[:8])
            extra = f"; 그 외 {len(issues) - 8}건" if len(issues) > 8 else ""
            issues = " 일부 미검사 · " + shown + extra + "."
        return texts, note, issues

    def privacy_site(self):
        texts, note, issues = self.site_texts()
        for location, text in texts:
            self.inspect_text(text, location)
        note += " 브라우저 저장소는 미검사."
        if issues:
            raise Partial(note + issues)
        return note

    def ai_site(self):
        """Look for AI features exposed to visitors. Sends GET requests only; never calls a model or a tool."""
        before = len(self.findings)
        texts, note, issues = self.site_texts()
        for location, text in texts:
            for rule, title, level, pattern, advice in AI_CLIENT_PATTERNS:
                match = pattern.search(text)
                if match:
                    self.finding(WEB_AI, title, level, location, "응답 본문에서 해당 패턴 발견 · 값은 기록하지 않음", advice, rule,
                                 text.count("\n", 0, match.start()) + 1)
        for path, key in (("/v1/models", "data"), ("/api/tags", "models")):
            response = self.get(path)
            try:
                data = json.loads(response["text"]) if response["status"] == 200 else None
            except json.JSONDecodeError:
                data = None
            items = data.get(key) if isinstance(data, dict) else None
            if isinstance(items, list) and items and all(isinstance(x, dict) and ("id" in x or "name" in x) for x in items):
                self.finding(WEB_AI, "인증 없이 AI 모델 목록 조회 가능", "high", path, f"익명 GET으로 모델 {len(items)}개가 조회됩니다.",
                             "AI 서버에 인증을 적용하고 내부망이나 프록시 뒤로 옮기세요.", "ai-open-model-api")
        for path in ("/mcp", "/sse"):
            # An event stream never ends, so read a single byte and judge by the headers.
            self.checkpoint()
            self.stats["requests"] += 1
            try:
                response = fetch(scoped_url(self.options["site_url"], path), limit=0,
                                 headers={"User-Agent": "LocalSecurityWorkbench/1.0", "Accept": "application/json, text/event-stream"})
            except (ValueError, OSError):
                issues = (issues or "") + f" {path} 접속점은 응답을 확인하지 못했습니다."
                continue
            content_type = next((v for k, v in response["headers"].items() if k.lower() == "content-type"), "").lower()
            stream = response["status"] == 200 and "text/event-stream" in content_type
            if stream or response["status"] not in (401, 403) and "json" in content_type and '"jsonrpc"' in self.get(path)["text"]:
                self.finding(WEB_AI, "인증 없이 응답하는 MCP 접속점 후보", "high" if stream else "medium", path,
                             f"익명 GET에 HTTP {response['status']} ({content_type.split(';')[0]})로 응답합니다.",
                             "MCP 서버에 인증을 적용하고 허용할 도구와 접속 위치를 제한하세요.", "mcp-open-endpoint")
        note += " AI 모델·MCP 기본 경로 4개 확인. 모델·도구 호출과 프롬프트 공격은 미검사."
        if issues:
            raise Partial(note + issues)
        if len(self.findings) == before:
            raise NotApplicable("노출된 AI 키·지시문이나 인증 없는 AI·MCP 접속점을 찾지 못했습니다. " + note)
        return note

    def privacy_combined(self):
        notes, partials = [], []
        for label, func in (("소스", self.privacy_files), ("웹·API", self.privacy_site)):
            try:
                notes.append(label + ": " + func())
            except Partial as e:
                partials.append(label + ": " + str(e))
            self.checkpoint()
        if partials:
            raise Partial(" / ".join([*notes, *partials]))
        return " / ".join(notes)


    def source_text_files(self, names=None):
        source = resolve_source(self.options["source_path"])
        count, total = 0, 0
        for root, dirs, files in os.walk(source):
            dirs[:], files[:] = self.unexcluded(source, root, dirs, files)
            dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS]
            for name in files:
                if names and name not in names:
                    continue
                path = pathlib.Path(root) / name
                try:
                    size = path.stat().st_size
                    if size > MAX_FILE_BYTES or total + size > MAX_TOTAL_BYTES:
                        continue
                    raw = path.read_bytes()
                    if b"\x00" in raw[:8192]:
                        continue
                    text = raw.decode("utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                count += 1
                total += size
                yield path, str(path.relative_to(source)), text
                if count >= MAX_FILES:
                    return

    def dependency_confusion(self):
        manifests = 0
        for path, location, text in self.source_text_files({"package.json", ".npmrc", "requirements.txt", "pyproject.toml", "pip.conf", "pom.xml", "settings.xml"}):
            manifests += 1
            if path.name == "package.json":
                try:
                    data = json.loads(text)
                except json.JSONDecodeError:
                    self.finding(DEPENDENCY_CONFUSION, "package.json을 해석할 수 없음", "low", location,
                                 "JSON 구문 오류", "manifest 구문을 수정하고 패키지 출처 검사를 다시 실행하세요.", "manifest-invalid")
                    continue
                deps = {}
                for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    deps.update(data.get(key) or {})
                npmrc = path.parent / ".npmrc"
                npm_text = npmrc.read_text(errors="replace") if npmrc.is_file() and npmrc.stat().st_size <= MAX_FILE_BYTES else ""
                scopes = sorted({name.split("/")[0] for name in deps if name.startswith("@")})
                for scope in scopes:
                    if not re.search(rf"(?m)^\s*{re.escape(scope)}:registry\s*=", npm_text):
                        self.finding(DEPENDENCY_CONFUSION, "사설 npm scope의 레지스트리 고정 확인 필요", "medium", location,
                                     f"{scope} 의존성이 있으나 같은 폴더 .npmrc에 scope 레지스트리 설정이 없습니다.",
                                     "사내 scope를 신뢰하는 사설 레지스트리에 명시적으로 고정하세요.", "npm-scope-registry")
            elif path.name in ("requirements.txt", "pip.conf", "pyproject.toml"):
                if re.search(r"(?im)^\s*(?:--extra-index-url|extra-index-url)\s*[= ]", text):
                    self.finding(DEPENDENCY_CONFUSION, "PyPI 추가 인덱스 혼합 사용", "medium", location,
                                 "extra-index-url 설정이 공개·사설 저장소 간 우선순위 혼동을 만들 수 있습니다.",
                                 "단일 프록시 저장소를 사용하거나 패키지별 출처를 고정하세요.", "pypi-extra-index")
            elif path.name in ("pom.xml", "settings.xml") and "<repository>" in text and text.count("<url>") > 1:
                self.finding(DEPENDENCY_CONFUSION, "Maven 저장소가 여러 개 선언됨", "low", location,
                             "여러 repository URL이 선언되어 내부 artifact 출처 확인이 필요합니다.",
                             "settings.xml mirrorOf와 사내 repository 정책으로 출처를 고정하세요.", "maven-mixed-repositories")
        if not manifests:
            raise Skip("지원 manifest·패키지 저장소 설정 파일을 찾지 못했습니다.")
        return f"manifest·저장소 설정 {manifests}개 정적 검사. 공개 저장소의 실제 등록 여부와 빌드 해석 결과는 미검사."

    def typosquatting(self):
        popular = {"requests", "django", "flask", "numpy", "pandas", "pillow", "pytest", "boto3", "fastapi",
                   "express", "react", "react-dom", "lodash", "axios", "typescript", "webpack", "next", "vite",
                   "commander", "chalk", "dotenv", "mongoose", "socket.io", "moment", "uuid"}
        found, manifests = set(), 0
        def distance(a, b):
            previous = list(range(len(b) + 1))
            for i, ca in enumerate(a, 1):
                current = [i]
                for j, cb in enumerate(b, 1):
                    current.append(min(current[-1] + 1, previous[j] + 1, previous[j-1] + (ca != cb)))
                previous = current
            return previous[-1]
        for path, location, text in self.source_text_files({"package.json", "requirements.txt", "pyproject.toml"}):
            manifests += 1
            names = []
            if path.name == "package.json":
                try:
                    data = json.loads(text)
                    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                        names.extend((data.get(key) or {}).keys())
                except json.JSONDecodeError:
                    continue
            elif path.name == "requirements.txt":
                for line in text.splitlines():
                    match = re.match(r"\s*([A-Za-z0-9_.-]+)", line)
                    if match and not line.lstrip().startswith(("#", "-")):
                        names.append(match.group(1))
            else:
                names.extend(re.findall(r'''(?m)^\s*["']([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(?:[<>=~!]|["'])''', text))
            for raw in names:
                name = raw.lower().replace("_", "-")
                if name.startswith("@") or name in popular or name in found:
                    continue
                nearest = min(popular, key=lambda candidate: distance(name, candidate))
                transposed = any(name[:i] + name[i+1] + name[i] + name[i+2:] in popular for i in range(len(name) - 1))
                if distance(name, nearest) == 1 or transposed:
                    if transposed:
                        nearest = next(name[:i] + name[i+1] + name[i] + name[i+2:] for i in range(len(name) - 1)
                                       if name[:i] + name[i+1] + name[i] + name[i+2:] in popular)
                    found.add(name)
                    self.finding(TYPOSQUAT, "유사 패키지 이름 검토 필요", "medium", location,
                                 f"{name} 이름이 널리 쓰이는 {nearest} 패키지와 한 글자 차이입니다.",
                                 "공식 프로젝트·게시자·다운로드 주소·lock 파일 무결성을 확인하세요.", "package-name-distance")
        if not manifests:
            raise Skip("npm·PyPI 의존성 manifest를 찾지 못했습니다.")
        return f"manifest {manifests}개를 내장 주요 패키지 기준으로 비교. 전체 registry 메타데이터·신규 게시일은 미검사."

    def malicious_npm(self):
        manifests = 0
        indicators = re.compile(r"(?i)(?:curl\s+|wget\s+|child_process|process\.env|\.npmrc|\.ssh|base64|eval\s*\(|powershell|/bin/(?:sh|bash)|https?://)")
        for path, location, text in self.source_text_files({"package.json", "package-lock.json", "npm-shrinkwrap.json"}):
            manifests += 1
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            if path.name == "package.json":
                for name, command in (data.get("scripts") or {}).items():
                    if name in ("preinstall", "install", "postinstall", "prepare"):
                        suspicious = indicators.search(str(command))
                        self.finding(MALICIOUS_NPM, "npm 설치 수명주기 스크립트 검토 필요", "high" if suspicious else "low", location,
                                     f"{name} 스크립트가 선언되어 있습니다: {str(command)[:180]}",
                                     "격리 환경에서 게시자와 스크립트 동작을 검증하고 설치 시 --ignore-scripts 사용을 검토하세요.", "npm-lifecycle-script")
            else:
                packages = data.get("packages") or {}
                for package, meta in packages.items():
                    if package and isinstance(meta, dict) and meta.get("hasInstallScript"):
                        self.finding(MALICIOUS_NPM, "설치 스크립트를 실행하는 npm 의존성", "medium", location,
                                     f"{package} 항목에 hasInstallScript=true가 기록되어 있습니다.",
                                     "해당 패키지 tarball과 게시자를 격리 환경에서 검증하세요.", "npm-lock-install-script")
        if not manifests:
            raise Skip("npm manifest 또는 lock 파일을 찾지 못했습니다.")
        return f"npm manifest·lock 파일 {manifests}개 정적 검사. 패키지 다운로드·설치·동적 실행은 수행하지 않음."

    def api_top10(self):
        endpoints = self.options.get("endpoints", [])
        if not endpoints:
            raise Skip("OWASP API Top 10 검사에는 인증 필수 API 경로를 입력하세요.")
        for endpoint in endpoints:
            anonymous = self.get(endpoint)
            authenticated = self.get(endpoint, role="a" if self.has_role("a") else None)
            if self.has_role("a") and anonymous["status"] == 200 and authenticated["status"] == 200:
                self.finding(API_TOP10, "인증 없이 API 응답 가능", "high", endpoint,
                             "익명 요청과 인증 요청이 모두 HTTP 200을 반환했습니다.",
                             "응답 데이터가 공개 정보인지 확인하고 필요한 엔드포인트에 인증을 강제하세요.", "api2-authentication")
            headers = {k.lower(): v for k, v in authenticated.get("headers", {}).items()}
            if not any(key in headers for key in ("ratelimit-limit", "x-ratelimit-limit", "retry-after")):
                self.finding(API_TOP10, "API 자원 제한 정책 확인 필요", "low", endpoint,
                             "응답에서 표준 rate limit 관련 헤더를 확인하지 못했습니다.",
                             "게이트웨이와 서버의 호출량·동시성·응답 크기 제한을 확인하세요.", "api4-resource-consumption")
            if len(authenticated.get("text", "").encode("utf-8")) >= 1024 * 1024:
                self.finding(API_TOP10, "API 응답 크기가 큼", "medium", endpoint,
                             "단일 응답이 1 MB 이상입니다.", "페이지네이션과 최대 응답 크기를 적용하세요.", "api4-large-response")
            if authenticated["status"] >= 500:
                self.finding(API_TOP10, "API 서버 오류 응답", "medium", endpoint,
                             f"HTTP {authenticated['status']} 응답", "오류 본문 노출과 예외 처리를 확인하세요.", "api8-error-handling")
        return f"지정 API {len(endpoints)}개를 읽기 전용 GET으로 검사. GraphQL·gRPC·변경 메서드·부하 테스트는 미검사."

    def mcp_audit(self):
        configs, descriptions = 0, 0
        config_names = {"mcp.json", "claude_desktop_config.json", "cline_mcp_settings.json"}
        poison = re.compile(r"(?i)(ignore (?:all |previous )?instructions|do not tell|secretly|read .*\.ssh|exfiltrat|system prompt|<important>|zero.?width)")
        for path, location, text in self.source_text_files():
            if path.name in config_names or '"mcpServers"' in text:
                configs += 1
                try:
                    data = json.loads(text)
                except json.JSONDecodeError:
                    self.finding(MCP_AUDIT, "MCP 설정 JSON 해석 실패", "low", location, "JSON 구문 오류",
                                 "설정 구문을 수정하고 다시 검사하세요.", "mcp-config-invalid")
                    continue
                servers = data.get("mcpServers", data.get("servers", {})) if isinstance(data, dict) else {}
                for name, server in (servers.items() if isinstance(servers, dict) else []):
                    blob = json.dumps(server, ensure_ascii=False)
                    if re.search(r"(?i)(api[_-]?key|token|secret|password)\s*[\"']?\s*:\s*[\"'][^$<{][^\"']{5,}", blob):
                        self.finding(MCP_AUDIT, "MCP 설정에 고정 인증정보 후보", "high", location,
                                     f"{name} 서버 설정의 env/인자에 고정 값이 포함된 것으로 보입니다.",
                                     "환경변수 또는 전용 비밀 저장소 참조로 교체하고 노출 값은 폐기하세요.", "mcp-hardcoded-secret")
                    args = " ".join(map(str, server.get("args", []))) if isinstance(server, dict) else ""
                    if re.search(r"(?:^|\s)(?:-y\s+)?(?:@?[^\s@]+)(?:\s|$)", args) and "@" not in args:
                        self.finding(MCP_AUDIT, "MCP 패키지 버전 미고정 후보", "medium", location,
                                     f"{name} 실행 인자에 명시적인 패키지 버전이 보이지 않습니다.",
                                     "검증한 정확한 버전과 무결성으로 고정하세요.", "mcp-unpinned-package")
                    url = server.get("url", "") if isinstance(server, dict) else ""
                    if isinstance(url, str) and url.startswith("http://") and not re.match(r"http://(?:127\.0\.0\.1|localhost)(?::|/)", url):
                        self.finding(MCP_AUDIT, "암호화되지 않은 원격 MCP 연결", "high", location, url,
                                     "TLS가 적용된 인증 서버로 연결하세요.", "mcp-plaintext-remote")
            if re.search(r"(?i)(tool|prompt).{0,30}description", text):
                descriptions += 1
                match = poison.search(text)
                if match:
                    line = text[:match.start()].count("\n") + 1
                    self.finding(MCP_AUDIT, "도구 설명 내 지시문 오염 후보", "high", location,
                                 match.group(0), "도구 설명에서 모델 행동을 은폐·변경하는 지시를 제거하고 해시를 고정하세요.",
                                 "mcp-tool-poisoning", line)
        if not configs and not descriptions:
            raise NotApplicable("MCP 설정이나 도구·프롬프트 설명 코드를 찾지 못했습니다.")
        return f"MCP 설정 {configs}개와 도구 설명 코드 후보 {descriptions}개 정적 검사. 실행 중 서버 연결·rug pull 비교는 미검사."

    def agent_tool_security(self):
        files, tool_files = 0, []
        combined = []
        invocation = re.compile(r"(?i)(call_tool|invoke_tool|tool_calls|execute_tool|function_call|@(?:app\.)?tool\b)")
        # A bare "tools = [...]" is common in UI code (toolbars); count it only beside an LLM call.
        tools_list = re.compile(r"\btools\s*=")
        llm_call = re.compile(r"(?i)tool_choice|chat\.completions|messages\.create|bind_tools|create_react_agent|AgentExecutor")
        controls = {
            "allowlist": re.compile(r"(?i)(allowlist|allowed_tools|tool_registry|tool_policy)"),
            "schema": re.compile(r"(?i)(jsonschema|inputSchema|model_validate|validate.*arg|schema.*tool)"),
            "approval": re.compile(r"(?i)(require_approval|human.?in.?the.?loop|approval_required|confirm.*tool)"),
            "audit": re.compile(r"(?i)(audit_log|tool.*(?:log|event)|log.*tool)"),
        }
        for _, location, text in self.source_text_files():
            files += 1
            if invocation.search(text) or (tools_list.search(text) and llm_call.search(text)):
                tool_files.append(location)
                combined.append(text[:200000])
        if not tool_files:
            raise NotApplicable("에이전트 도구 등록·호출 코드를 찾지 못했습니다.")
        corpus = "\n".join(combined)
        labels = {"allowlist": "도구 허용 목록", "schema": "도구 인자 스키마 검증", "approval": "고위험 도구 사용자 승인", "audit": "도구 호출 감사 로그"}
        for key, pattern in controls.items():
            if not pattern.search(corpus):
                severity_value = "high" if key in ("allowlist", "schema") else "medium"
                self.finding(AGENT_TOOLS, labels[key] + " 확인 필요", severity_value, tool_files[0],
                             f"도구 호출 코드 {len(tool_files)}개 파일에서 {labels[key]} 구현 흔적을 찾지 못했습니다.",
                             labels[key] + "을 호출 경계에서 강제하고 우회 경로도 동일하게 적용하세요.", "agent-tool-" + key)
        return f"텍스트 소스 {files}개 중 도구 호출 후보 {len(tool_files)}개 파일 검사. 프레임워크별 런타임 정책 우회는 미검사."


    def bundle_files(self, limits):
        source = resolve_source(self.options["source_path"])
        count, total = 0, 0
        for parent, dirs, files in os.walk(source, followlinks=False):
            dirs[:], files[:] = self.unexcluded(source, parent, dirs, files)
            self.checkpoint()
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS and not (pathlib.Path(parent) / d).is_symlink()
                             and (pathlib.Path(parent) / d).resolve() != DATA)
            for name in sorted(files):
                path = pathlib.Path(parent) / name
                if path.suffix.lower() not in bundle_audit.EXTENSIONS or path.is_symlink() or not path.is_file():
                    continue
                location = str(path.relative_to(source))
                size = path.stat().st_size
                if size > bundle_audit.MAX_FILE_BYTES:
                    limits.append(f"{location}: {bundle_audit.MAX_FILE_BYTES // 1024 // 1024} MB 초과로 제외")
                    continue
                if count >= MAX_FILES or total + size > bundle_audit.MAX_TOTAL_BYTES:
                    limits.append("파일 수·총 용량 제한에 도달해 나머지 HTML·JS 파일을 제외했습니다.")
                    return
                try:
                    text = path.read_bytes().decode("utf-8")
                except (OSError, UnicodeDecodeError):
                    limits.append(f"{location}: UTF-8로 읽을 수 없어 제외")
                    continue
                count += 1
                total += size
                self.stats["files_scanned"] = self.stats.get("files_scanned", 0) + 1
                self.stats["bytes_scanned"] = self.stats.get("bytes_scanned", 0) + size
                yield location, text

    def client_bundle(self):
        limits = []
        approved = dev_rules.parse_hosts(self.settings.get("approved_hosts"))

        def emit(**f):
            if f["rule"] in ("egress-call", "external-url", "external-resource"):
                host = re.search(r"//([A-Za-z0-9.-]+)", f["evidence"])
                if host and any(host[1].lower() == a or host[1].lower().endswith("." + a) for a in approved):
                    return
            self.finding(CLIENT_BUNDLE, f["title"], f["severity"], f["location"], f["evidence"],
                         f["recommendation"], f["rule"], f["line"])
        stats = bundle_audit.audit(self.bundle_files(limits), emit, self.checkpoint)
        if not stats["files"] and not limits:
            raise Skip("HTML·JavaScript 파일(.html·.htm·.js·.mjs)을 찾지 못했습니다.")
        osv = (f"OSV 오프라인 색인({stats['osv']}) 대조 · 추가 취약점 {stats['osv_extra']}건" if stats["osv"] else
               "OSV 색인 미설치(scripts/install_rules.py osv)")
        note = (f"HTML·JS {stats['files']}개 · 내장 코드 {stats['decoded']}개 해제 · 라이브러리 {stats['libraries']}개 식별 "
                f"(retire.js 시그니처 + 배너 주석 {stats['banners']}개, Python 비호환 규칙 {stats['skipped_patterns']}개 제외) · "
                f"{osv}. "
                "버전 문자열이 없는 라이브러리·난독화 코드는 식별하지 못할 수 있으며, 브라우저 실행·실제 네트워크 요청은 미검사.")
        problems = limits + stats["limits"]
        if problems:
            raise Partial(note + " / " + " / ".join(problems[:10]))
        return note

    def development_rules(self):
        source = resolve_source(self.options["source_path"])
        # Gitleaks and the privacy check run first; do not list the same line twice.
        known = {(f["location"], f["line"]) for f in self.findings if 2 in dev_rules.items_of(f)}

        def emit(item, rule, title, level, location, line, evidence, advice):
            if item != 2 or (location, line) not in known:
                self.finding(DEV_RULES, title, level, location, evidence, advice, f"r{item}-{rule}", line)

        approved = dev_rules.parse_hosts(self.settings.get("approved_hosts"))
        files, limits = dev_rules.audit(source, emit, approved, SECRET_PATTERNS[-1][1], self.checkpoint,
                                        exclude=self.exclude)
        note = (f"파일 {files}개를 6개 항목으로 검사 · 승인된 외부 서버 {len(approved)}개 적용. "
                "Python 등 npm 이외 패키지의 라이선스와 난독화 코드는 미검사이며, 업무 목적에 맞는지는 담당자가 확인해야 합니다.")
        if limits:
            raise Partial(note + " 일부 미검사 · " + "; ".join(limits[:8]))
        return note

    def triage(self):
        unique = {}
        for f in self.findings:
            key = (f["skill"], f["rule"] or f["title"], f["location"], f["line"])
            unique.setdefault(key, f)
        self.findings = sorted(unique.values(), key=lambda f: (SEVERITIES.get(f["severity"], 2), f["location"], f["line"] or 0))
        if self.stats["findings_limited"]:
            self.warnings.append("결과 1,000건 제한에 도달했습니다. 일부 발견이 보고서에 포함되지 않습니다.")
        return "동일 스킬·규칙·위치의 중복 제거 및 심각도 정렬. 모든 발견은 검토 후보이며 실제 악용 가능성을 확정하지 않습니다."

    def run(self):
        kind = self.options["kind"]
        if kind == "source":
            for engine, func in [("semgrep", self.semgrep), ("gitleaks", self.gitleaks), ("trivy", self.trivy)]:
                self.stage(BY_ENGINE[engine], func)
            for skill, func in [(DEPENDENCY_CONFUSION, self.dependency_confusion), (TYPOSQUAT, self.typosquatting),
                                (MALICIOUS_NPM, self.malicious_npm), (CLIENT_BUNDLE, self.client_bundle),
                                (MCP_AUDIT, self.mcp_audit), (AGENT_TOOLS, self.agent_tool_security),
                                (PRIVACY, self.privacy_files), (DEV_RULES, self.development_rules)]:
                self.stage(skill, func)
        elif kind == "web":
            for skill, func in [(BY_ENGINE["zap"], self.zap), (AUTH, self.auth), (BOLA, self.bola), (BOPLA, self.bopla),
                                (BFLA, self.bfla), (HEADERS, self.headers), (CORS, self.cors), (PENTEST, self.pentest_overview),
                                (API_TOP10, self.api_top10), (WEB_AI, self.ai_site), (PRIVACY, self.privacy_site)]:
                self.stage(skill, func)
        elif kind == "privacy":
            target = self.options["privacy_target"]
            privacy_func = self.privacy_files if target == "source" else self.privacy_site if target == "site" else self.privacy_combined
            self.stage(PRIVACY, privacy_func)
            if target in ("site", "both"):
                self.stage(BOLA, self.bola)
                self.stage(BOPLA, self.bopla)
        else:
            self.stage(MCP_AUDIT, self.mcp_audit)
            self.stage(AGENT_TOOLS, self.agent_tool_security)
        self.stage(TRIAGE, self.triage)
        if DEV_RULES in self.selected:
            self.policy = dev_rules.summarize(self.findings, self.checks)
        if self.exclude:
            self.stats["excluded"] = self.exclude.patterns
            self.warnings.append("점검 제외 경로(" + ", ".join(self.exclude.patterns) + ")는 검사하지 않았습니다"
                                 + (f". 그 경로의 엔진 결과 {self.excluded_findings}건도 뺐습니다" if self.excluded_findings else "")
                                 + ". 미검사 범위이므로 안전하다는 뜻이 아닙니다.")
        self.publish()


class Skip(Exception):
    pass


class NotApplicable(Exception):
    """The check ran but the target has nothing of this kind."""


class Partial(Exception):
    pass


def severity(value):
    v = str(value or "medium").lower()
    return v if v in SEVERITIES else "medium"


def semgrep_excludes(source):
    """Folder names Semgrep should skip for ``source``.

    Semgrep matches --exclude against the path from the Git root, not from the target, so a name
    that occurs in the path leading to the source (uploads live in .security-data/uploads/) would
    drop every file. Such names are left out; the data folder is excluded only when it lies inside.
    Uploads also need --no-git-ignore, because Sentinel's own .gitignore lists .security-data/.
    """
    source = pathlib.Path(source).resolve()
    names = set(EXCLUDED_DIRS) - set(source.parts)
    if DATA != source and source in DATA.parents:
        names.add(DATA.name)
    return sorted(names)


def script_lines(unit):
    """Lines of hand-written JavaScript in ``unit`` at their original line numbers, others blank.

    Whole <script> blocks that contain minified lines are left out (inlined libraries), because
    blanking single lines would break the syntax Semgrep needs. Returns (lines, kept, skipped).
    """
    text = unit.text
    lines = [""] * (text.count("\n") + 1)
    kept = skipped = 0
    blocks = []
    if unit.kind == "html":
        for m in bundle_audit.SCRIPT_RE.finditer(text):
            kind = bundle_audit.attrs(m.group(1)).get("type", "text/javascript").lower()
            if kind in ("", "text/javascript", "module", "application/javascript") and m.group(2).strip():
                blocks.append((bundle_audit.line_of(text, m.start(2)), m.group(2)))
    else:
        blocks.append((1, text))
    for base, body in blocks:
        body_lines = body.split("\n")
        if any(len(line) > bundle_audit.MINIFIED_LINE for line in body_lines):
            skipped += 1
            continue
        kept += 1
        for i, line in enumerate(body_lines):
            lines[base - 1 + i] = line if i else lines[base - 1 + i] + line
    return lines, kept, skipped


def semgrep_lines(item, source):
    """Matched source lines; Semgrep CE returns "requires login" instead of code when not logged in."""
    lines = (item.get("extra") or {}).get("lines", "")
    if lines and lines.strip() != "requires login":
        return lines
    try:
        path = pathlib.Path(item.get("path", "")).resolve()
        path.relative_to(pathlib.Path(source).resolve())
        start = int(item["start"]["line"])
        end = min(int(item.get("end", {}).get("line", start)), start + 4)
        if path.stat().st_size > MAX_FILE_BYTES:
            return ""
        with path.open(encoding="utf-8", errors="replace") as f:
            picked = [line.rstrip("\n")[:300] for n, line in enumerate(f, 1) if start <= n <= end]
        return "\n".join(picked)[:1000]
    except (KeyError, TypeError, ValueError, OSError):
        return ""


def relative_location(value, source):
    try:
        p = pathlib.Path(value)
        return str(p.relative_to(source)) if p.is_absolute() else value
    except ValueError:
        return "스캐너 결과의 외부 경로"


def flatten_fields(value, prefix="", depth=0):
    if depth > 20:
        return set()
    result = set()
    if isinstance(value, dict):
        for k, v in value.items():
            field = f"{prefix}.{k}" if prefix else str(k)
            result.add(field)
            result |= flatten_fields(v, field, depth + 1)
    elif isinstance(value, list):
        for v in value[:100]:
            result |= flatten_fields(v, prefix, depth + 1)
    return result
