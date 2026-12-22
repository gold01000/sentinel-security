"""개발 보안수칙 6개 항목 점검 (정적 검사, 코드를 실행하지 않음).

패턴으로 찾은 검토 후보만 낸다. "승인되지 않은" 서버인지는 설정의 승인 목록으로 가리고,
"프로그램 목적과 관계없는" 기능인지는 담당자가 판단한다.
"""
import ipaddress
import json
import os
import pathlib
import re

from .catalog import BY_ENGINE, CLIENT_BUNDLE, DEPENDENCY_CONFUSION, DEV_RULES, MALICIOUS_NPM, PRIVACY, TYPOSQUAT
from .client_bundle import NAMESPACE_HOSTS, placeholder_host

ITEMS = {1: "출처·라이선스·안전성 확인", 2: "중요정보 직접 저장 금지", 3: "승인되지 않은 외부 접속·전송 금지",
         4: "외부 통신·정보 수집·저장 확인", 5: "목적 외 파일 접근·시스템 설정 변경 금지", 6: "보안프로그램 우회·해제 금지"}
# 항목별로 끝까지 실행되어야 "발견 없음"이라고 말할 수 있는 점검
NEEDS = {1: [BY_ENGINE["trivy"], CLIENT_BUNDLE, DEV_RULES], 2: [BY_ENGINE["gitleaks"], DEV_RULES],
         3: [CLIENT_BUNDLE, DEV_RULES], 4: [CLIENT_BUNDLE, DEV_RULES], 5: [DEV_RULES], 6: [DEV_RULES]}

MAX_FILES = 5000
MAX_FILE_BYTES = 30 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
WEB = {".html", ".htm", ".js", ".mjs"}  # 외부 통신은 단일 HTML·JS 도구 점검이 맡는다
SHELL = {".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd", ".vbs"}
CODE = WEB | SHELL | {".py", ".pyw", ".ipynb", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".java", ".kt", ".scala", ".cs", ".vb",
                      ".go", ".rb", ".php", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".swift", ".dart", ".lua", ".pl", ".r", ".au3", ".ahk"}
CONFIG = {".env", ".properties", ".ini", ".cfg", ".conf", ".toml", ".yml", ".yaml"}
OTHER = {".json", ".xml", ".txt"}
PICKLE_MODELS = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib"}
MODELS = PICKLE_MODELS | {".onnx", ".safetensors", ".gguf", ".h5", ".keras", ".tflite"}

SECURITY_PRODUCTS = (r"(?:WinDefend|MsMpEng|MpsSvc|SecurityHealth|Defender|V3\w*|ASDSvc|AhnLab\w*|AYAgent|AYRTSrv|ALYac\w*|nProtect\w*|"
                     r"clamav\w*|clamd|falcon-sensor|CrowdStrike|SentinelAgent|Symantec\w*|McAfee\w*|ESET\w*|ekrn|Kaspersky|avp\.exe)")


def rx(pattern):
    return re.compile(pattern, re.I)


# (항목, 규칙, 제목, 심각도, 패턴, 확인 방향). 따옴표·쉼표·괄호를 공백으로 바꾼 글에 적용해 인자 목록 형태의 명령도 찾는다.
COMMANDS = [
    (1, "download-run", "내려받은 스크립트를 바로 실행", "high",
     rx(r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo )?(?:ba|z)?sh\b|\b(?:iex|Invoke-Expression)\b[^\n]{0,300}\b(?:DownloadString|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b"
        r"|\b(?:DownloadString|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]{0,300}\|\s*(?:iex|Invoke-Expression)\b"),
     "출처와 내용을 확인한 파일을 저장소에 보관하고 해시를 검증한 뒤 실행하세요."),
    (5, "autostart", "자동 실행 등록", "high",
     rx(r"CurrentVersion\\{1,2}Run\b|Start Menu\\{1,2}Programs\\{1,2}Startup|\bschtasks(?:\.exe)? /create\b|\bRegister-ScheduledTask\b|\bcrontab -(?!l\b)|\bsystemctl enable\b"),
     "프로그램 목적에 필요한지 확인하고, 필요하면 사용자 동의와 해제 방법을 두세요."),
    (5, "firewall", "방화벽 설정 변경", "high",
     rx(r"\bnetsh (?:advfirewall|firewall)\b|\b(?:Set-NetFirewallProfile|New-NetFirewallRule|Disable-NetFirewallRule)\b|\bufw disable\b|\biptables -[FPAI]\b"),
     "프로그램에서 방화벽을 바꾸지 말고, 필요한 정책은 보안 담당자에게 신청하세요."),
    (5, "system-account", "사용자 계정·실행 정책 변경", "high",
     rx(r"\bnet user \S+ [^\n]{0,60}/add\b|\bnet localgroup administrators\b|\bSet-ExecutionPolicy\b|\b(?:useradd|usermod)\b -|\bsc(?:\.exe)? (?:create|config)\b"),
     "업무 프로그램에서 계정·권한·서비스 설정을 바꾸는 기능을 제거하세요."),
    (5, "registry-command", "레지스트리 변경", "medium",
     rx(r"\breg(?:\.exe)? (?:add|delete|import)\b|\b(?:Set|New|Remove)-ItemProperty\b[^\n]{0,80}\b(?:HKLM|HKCU|Registry)\b"),
     "변경하는 키와 이유를 확인하고, 프로그램 설정은 자체 설정 파일에 저장하세요."),
    (6, "defender-off", "백신 실시간 감시 해제·예외 등록", "critical",
     rx(r"\bSet-MpPreference\b[^\n]{0,80}-(?:Disable\w+|Exclusion\w+)|\bAdd-MpPreference\b[^\n]{0,80}-Exclusion\w+|\bDisableAntiSpyware\b|\bDisableRealtimeMonitoring\b|\bUninstall-WindowsFeature\b[^\n]{0,60}Defender"),
     "기능을 제거하세요. 오탐 때문이면 보안 담당자에게 예외를 신청하세요."),
    (6, "security-stop", "보안프로그램 종료·중지·삭제", "critical",
     rx(r"\b(?:taskkill|Stop-Process|pkill|killall|net stop|sc(?:\.exe)? (?:stop|delete|config)|Stop-Service|Set-Service|systemctl (?:stop|disable|mask)|"
        r"wmic product|apt(?:-get)? (?:remove|purge))\b[^\n]{0,120}\b" + SECURITY_PRODUCTS + r"\b"),
     "기능을 제거하세요. 보안프로그램과 충돌하면 보안 담당자와 해결하세요."),
    (6, "amsi-bypass", "백신 검사 우회(AMSI)", "critical", rx(r"\bamsiInitFailed\b|\bAmsiScanBuffer\b|\bamsi\.dll\b"),
     "기능을 제거하고 코드 출처를 확인하세요."),
]
# 원문에 그대로 적용하는 패턴
PATTERNS = [
    (1, "remote-model-code", "외부 모델의 코드를 신뢰하고 실행", "high", rx(r"\btrust_remote_code\s*=\s*True\b"),
     "모델 저장소의 코드를 검토하고 버전(revision)을 고정하거나 이 옵션을 끄세요."),
    (1, "unsafe-model-load", "코드가 실행될 수 있는 방식으로 모델·데이터 읽기", "medium",
     rx(r"\b(?:pickle|cPickle|dill|cloudpickle|joblib)\.loads?\s*\(|\btorch\.load\s*\((?![^\n]{0,200}weights_only\s*=\s*True)"),
     "파일 출처를 확인하고 safetensors 또는 weights_only=True를 사용하세요."),
    (1, "external-model", "외부에서 AI 모델 내려받기", "low",
     rx(r"""\.from_pretrained\s*\(\s*["'][\w.-]+/[\w.-]+["']|\b(?:hf_hub_download|snapshot_download)\s*\(|\btorch\.hub\.load\s*\("""),
     "모델 제공자·라이선스·이용 제한을 확인하고 기록하세요."),
    (4, "keylogging", "키 입력 감시", "high",
     rx(r"\bpynput\b|\bkeyboard\.(?:on_press|hook|record)\s*\(|\bGetAsyncKeyState\b|\bSetWindowsHookEx\w?\b"),
     "프로그램 목적에 필요한지 확인하세요. 단축키 용도라면 해당 키만 등록하고 입력 내용을 저장하지 마세요."),
    (4, "screen-capture", "화면 캡처", "medium",
     rx(r"\bImageGrab\.grab\s*\(|\bpyautogui\.screenshot\s*\(|\bmss\.mss\s*\(|\bgetDisplayMedia\s*\(|\bCopyFromScreen\s*\("),
     "캡처 범위·저장 위치·사용자 고지 여부를 확인하세요."),
    (4, "device-sensor", "카메라·마이크·위치 수집", "medium",
     rx(r"\bgetUserMedia\s*\(|\bgeolocation\.(?:getCurrentPosition|watchPosition)\s*\(|\bcv2\.VideoCapture\s*\(\s*\d|\bsounddevice\.rec\s*\("),
     "수집 목적과 사용자 동의, 보관 기간을 확인하세요."),
    (4, "clipboard-read", "클립보드 읽기", "medium",
     rx(r"\bclipboard\.read(?:Text)?\s*\(|\bpyperclip\.paste\s*\(|\bGet-Clipboard\b|\bGetClipboardData\s*\("),
     "사용자가 붙여넣기를 요청했을 때만 읽는지 확인하세요."),
    (4, "device-identity", "사용자·PC 식별정보 수집", "low",
     rx(r"\buuid\.getnode\s*\(|\bgetpass\.getuser\s*\(|\bos\.getlogin\s*\(|\bplatform\.node\s*\("),
     "수집한 값을 저장하거나 전송하는지 확인하고 필요 없으면 제거하세요."),
    (4, "browser-data", "브라우저 저장 계정·쿠키 접근", "critical",
     rx(r"\\{1,2}Login Data\b|\blogins\.json\b|\bcookies\.sqlite\b|\bbrowser_cookie3\b"),
     "기능을 제거하세요. 다른 프로그램의 로그인 정보를 읽어서는 안 됩니다."),
    (5, "broad-file-access", "사용자 폴더·드라이브 전체 탐색", "medium",
     rx(r"""\b(?:os\.walk|os\.listdir|os\.scandir|glob\.i?glob)\s*\([^\n]{0,60}(?:expanduser|Path\.home|r?["'][A-Z]:\\{1,2}["']|["']/["'])|\bPath\.home\(\)[^\n]{0,40}\.(?:rglob|glob|iterdir)\s*\("""),
     "사용자가 고른 폴더만 읽도록 범위를 줄이세요."),
    (5, "registry-write", "레지스트리 변경", "medium", rx(r"\bwinreg\.(?:SetValueEx|SetValue|CreateKey\w*|DeleteKey\w*|DeleteValue)\s*\(|\bRegSetValueEx\w?\s*\(|\bRegistry\.SetValue\s*\("),
     "변경하는 키와 이유를 확인하고, 프로그램 설정은 자체 설정 파일에 저장하세요."),
    (5, "hosts-file", "hosts 파일 접근", "high", rx(r"drivers\\{1,2}etc\\{1,2}hosts\b|(?:open|write\w*)\s*\(\s*[\"']/etc/hosts"),
     "접속 주소를 바꾸는 기능을 제거하세요."),
    (5, "admin-elevation", "관리자 권한 실행 요청", "medium", rx(r"""ShellExecute\w*\s*\([^\n]{0,60}["']runas["']|-Verb\s+RunAs\b|requireAdministrator"""),
     "관리자 권한이 꼭 필요한지 확인하고 일반 권한으로 동작하게 하세요."),
]
URL_CREDENTIAL = rx(r"""\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@"']{1,64}:(?!pass(?:word)?@|your|\*)[^\s@/"'{}<>$%]{4,128}@""")
CONFIG_SECRET = re.compile(r"""(?im)^[ \t]*(?:export[ \t]+)?[\w.-]{0,60}(?:password|passwd|secret|api[_-]?key|access[_-]?key|token)(?:[_-]?key)?[ \t]*[=:][ \t]*"""
                           r"""(?!["'$<{%*]|your|change|example)(?=\S*\d)(?=\S*[a-z])([^\s#"']{8,})[ \t]*$""")

NETWORK = rx(r"\b(?:requests|httpx|aiohttp|session|client|axios)\.(?:get|post|put|patch|delete|request|stream)\s*\(|\burl(?:open|retrieve)\s*\(|"
             r"\bInvoke-(?:WebRequest|RestMethod)\b|\bStart-BitsTransfer\b|\b(?:curl|wget)(?:\.exe)?\s|\b(?:HttpClient|WebClient|HttpURLConnection|HttpRequest)\b|"
             r"\bhttp\.(?:Get|Post|NewRequest)\s*\(|\bcurl_init\s*\(|\bfetch\s*\(")
SEND = rx(r"\.(?:post|put|patch)\s*\(|\bhttp\.Post\s*\(|-Method\s+[\"']?(?:Post|Put)\b|\b(?:UploadFile|UploadString|UploadData)\w*\s*\(|\bcurl\b[^\n]{0,200}\s(?:-d|-F|-T|--data\S*|--upload-file)\s|"
          r"method\s*:\s*[\"'](?:POST|PUT)")
QUOTED_URL = rx(r"""["'`]\s*(?:https?|wss?|ftp)://([a-z0-9-]+(?:\.[a-z0-9-]+)+)""")  # 설명글 속 주소는 제외
URL = rx(r"\b(?:https?|wss?|ftp)://([a-z0-9-]+(?:\.[a-z0-9-]+)+)")
CHANNEL = rx(r"""\b(?:create_connection\s*\(\s*\(|connect\s*\(\s*\(|SMTP(?:_SSL)?\s*\(|FTP(?:_TLS)?\s*\()\s*(?:["']([a-z0-9-]+(?:\.[a-z0-9-]+)+)["'])?""")
COMMENT = ("#", "//", "* ", "rem ", "::", "<!--", "--")
COPYLEFT = re.compile(r"\b(?:A?GPL|SSPL|BUSL|CC-BY-NC)", re.I)
PERMISSIVE = re.compile(r"\b(?:MIT|Apache|BSD|ISC)", re.I)


def parse_hosts(text):
    """설정의 승인된 서버 목록(줄바꿈·쉼표·공백 구분)을 읽는다. 하위 도메인도 승인된 것으로 본다."""
    hosts = [h.lower() for h in re.split(r"[\s,]+", text or "") if h]
    for host in hosts:
        if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host):
            raise ValueError(f"승인된 서버는 도메인이나 IP만 입력하세요(https://와 경로 제외): {host[:80]}")
    return hosts


def allowed(host, approved):
    """외부 전송 대상으로 표시하지 않을 주소: 승인 목록, 내부망, 이름공간·예시 주소."""
    host = host.lower().rstrip(".")
    try:
        address = ipaddress.ip_address(host)
        return address.is_private or address.is_loopback or host in approved
    except ValueError:
        pass
    return (host in NAMESPACE_HOSTS or placeholder_host(host) or host.endswith((".local", ".internal", ".lan"))
            or any(host == a or host.endswith("." + a) for a in approved))


def source_files(source, checkpoint, limits, exclude=None):
    count = total = 0
    for parent, dirs, files in os.walk(source, followlinks=False):
        checkpoint()
        if exclude:
            dirs[:] = [d for d in dirs if not exclude.under(source, pathlib.Path(parent) / d)]
            files[:] = [f for f in files if not exclude.under(source, pathlib.Path(parent) / f)]
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED)
        for name in sorted(files):
            path = pathlib.Path(parent) / name
            suffix = ".env" if name.startswith(".env") else path.suffix.lower()
            text = None
            if path.is_symlink():
                continue
            if suffix in CODE | CONFIG | OTHER or re.match(r"(?i)(?:licen[sc]e|copying|dockerfile)", name):
                location = str(path.relative_to(source))
                try:
                    size = path.stat().st_size
                    if size > MAX_FILE_BYTES:
                        limits.append(f"{location}: {MAX_FILE_BYTES // 1024 // 1024} MB 초과")
                        continue
                    if count >= MAX_FILES or total + size > MAX_TOTAL_BYTES:
                        limits.append("파일 수·총 용량 제한에 도달해 나머지 파일 제외")
                        return
                    text = path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    try:
                        text = path.read_text(encoding="cp949")  # 한글 윈도우에서 만든 배치 파일 등
                    except (OSError, UnicodeDecodeError):
                        limits.append(f"{location}: 글자 형식을 읽을 수 없음")
                        continue
                except OSError:
                    limits.append(f"{location}: 읽기 오류")
                    continue
                count += 1
                total += size
            elif suffix not in MODELS:
                continue
            yield path, str(path.relative_to(source)), suffix, text


EXCLUDED = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".security-data", "dist", "build"}


def matches(pattern, text):
    """주석 줄을 뺀 일치 항목의 (줄 번호, 줄 내용, match)."""
    for m in pattern.finditer(text):
        start = text.rfind("\n", 0, m.start()) + 1
        if text[start:start + 200].lstrip().lower().startswith(COMMENT):
            continue
        end = text.find("\n", m.end())
        line = text[max(start, m.start() - 60):min(end if end >= 0 else len(text), m.end() + 80)]
        yield text.count("\n", 0, m.start()) + 1, line.strip(), m


def audit(source, emit, approved=(), assigned_secret=None, checkpoint=lambda: None, exclude=None):
    """source 폴더를 검사해 발견마다 emit(item, rule, title, severity, location, line, evidence, advice)을 부른다."""
    limits, files = [], 0
    for path, location, suffix, text in source_files(source, checkpoint, limits, exclude):
        checkpoint()
        if text is None:
            unsafe = suffix in PICKLE_MODELS
            emit(1, "model-file", "모델 파일 포함" + (" (열 때 코드가 실행될 수 있는 형식)" if unsafe else ""), "medium" if unsafe else "low", location, None,
                 f"{suffix} 파일", "모델의 출처·라이선스를 확인해 기록하세요." + (" 가능하면 safetensors 형식으로 바꾸세요." if unsafe else ""))
            continue
        files += 1
        packages(path, location, text, emit)
        if suffix in CODE | CONFIG | OTHER:
            for ln, _, m in matches(URL_CREDENTIAL, text):
                emit(2, "url-credential", "접속 주소에 비밀번호 포함", "high", location, ln, "값은 기록하지 않음",
                     "비밀번호를 폐기·교체하고 환경변수나 비밀 저장소에서 읽으세요.")
            for ln, _, m in matches(assigned_secret, text) if assigned_secret else ():
                if re.search(r"\d", m.group(1)) and " " not in m.group(1):
                    emit(2, "assigned-secret", "코드에 중요정보 직접 저장", "high", location, ln, "값은 기록하지 않음",
                         "실제 값이면 폐기·교체하고 환경변수나 비밀 저장소에서 읽으세요.")
        if suffix in CONFIG:
            for ln, _, m in matches(CONFIG_SECRET, text):
                emit(2, "config-secret", "설정 파일에 중요정보 저장", "medium" if suffix == ".env" else "high", location, ln, "값은 기록하지 않음",
                     "이 파일이 저장소·배포본·공유 자료에 들어갔는지 확인하고, 들어갔다면 값을 교체하세요.")
        docker = path.name.lower().startswith("dockerfile")
        if suffix not in CODE and not docker:
            continue
        plain = re.sub(r"""["'`,()\[\] \t]+""", " ", text)
        for rules, body in ((COMMANDS, plain), (PATTERNS, text)):
            for item, rule, title, severity, pattern, advice in rules:
                if docker and item == 5:
                    continue  # 컨테이너 안의 설정이다
                found = list(matches(pattern, body))
                if found:
                    more = f" 외 {len(found) - 1}곳" if len(found) > 1 else ""
                    emit(item, rule, title, severity, location, found[0][0], found[0][1][:200] + more, advice)
        if suffix not in WEB:
            network(location, text, emit, approved, URL if suffix in SHELL else QUOTED_URL)
    return files, limits


def network(location, text, emit, approved, url):
    calls = list(matches(NETWORK, text))
    channels = list(matches(CHANNEL, text))
    hosts = {}
    if calls:
        for ln, line, m in matches(url, text):
            hosts.setdefault(m.group(1).lower(), (ln, line))
    sending = bool(channels) or any(True for _ in matches(SEND, text))
    for ln, line, m in channels:
        if m.group(1):
            hosts.setdefault(m.group(1).lower(), (ln, line))
    for host, (ln, line) in hosts.items():
        if not allowed(host, approved):
            emit(3, "external-send" if sending else "external-connect",
                 ("외부 서버로 데이터 전송 가능: " if sending else "외부 서버 접속: ") + host, "high" if sending else "medium", location, ln, line[:200],
                 "승인된 서버인지, 무엇을 보내는지 확인하세요. 승인된 서버는 설정의 승인 목록에 등록하세요.")
    unknown = [c for c in channels if not c[2].group(1)]
    if unknown:
        emit(3, "send-channel", "메일·FTP·소켓 전송 기능", "medium", location, unknown[0][0], unknown[0][1][:200],
             "코드에서 접속 대상을 알 수 없습니다. 전송 대상과 내용을 확인하세요.")


def packages(path, location, text, emit):
    """패키지 출처와 라이선스. 라이선스는 npm lock 파일과 라이선스 파일에서만 확인할 수 있다."""
    if path.name in ("package.json", "package-lock.json", "npm-shrinkwrap.json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return
        if not isinstance(data, dict):
            return
        if path.name == "package.json":
            for key in ("dependencies", "devDependencies", "optionalDependencies"):
                for name, version in (data.get(key) or {}).items():
                    if re.match(r"(?:git|https?:|github:|[\w.-]+/[\w.-]+(?:#|$))", str(version)):
                        emit(1, "direct-source", f"공식 저장소가 아닌 주소에서 받는 패키지: {name}", "medium", location, None, str(version)[:200],
                             "출처와 라이선스를 확인하고 공식 저장소의 고정 버전으로 바꾸세요.")
            return
        items = {k.rsplit("node_modules/", 1)[-1]: v for k, v in (data.get("packages") or {}).items() if k and isinstance(v, dict) and not v.get("link")}
        groups = {}
        known = any(v.get("license") for v in items.values())
        for name, meta in items.items():
            value = str(meta.get("license") or "")
            if not value and known or value.upper() in ("UNLICENSED", "UNKNOWN") or COPYLEFT.search(value) and not (" OR " in value and PERMISSIVE.search(value)):
                groups.setdefault(value or "정보 없음", []).append(name)
        for value, names in groups.items():
            emit(1, "license", f"라이선스 확인 필요: {value[:60]}", "medium", location, None, f"{len(names)}개: " + ", ".join(names[:15]),
                 "배포·수정 방식에 적용되는 의무를 확인하고, 사용할 수 없으면 다른 패키지로 바꾸세요.")
    elif re.match(r"requirements.*\.txt$|pyproject\.toml$", path.name):
        for ln, line, _ in matches(rx(r"\bgit\+\w+://|@\s*https?://|^\s*https?://"), text):
            emit(1, "direct-source", "공식 저장소가 아닌 주소에서 받는 패키지", "medium", location, ln, line[:200],
                 "출처와 라이선스를 확인하고 공식 저장소의 고정 버전으로 바꾸세요.")
    elif re.match(r"(?i)(?:licen[sc]e|copying)", path.name):
        head = text[:3000]
        if re.search(r"(?i)GNU (?:AFFERO )?GENERAL PUBLIC LICENSE", head) and "LESSER" not in head.upper():
            emit(1, "license", "GPL 계열 라이선스 파일", "medium", location, None, "GNU General Public License",
                 "배포할 때 소스 공개 의무가 있는지 확인하세요.")


def items_of(finding):
    """발견 항목이 해당하는 보안수칙 번호."""
    skill, rule = finding["skill"], finding.get("rule") or ""
    if skill == DEV_RULES:
        item = int(rule[1])
        return [3, 4] if item == 3 else [item]
    if skill == BY_ENGINE["gitleaks"] or rule == "client-side-lock":
        return [2]
    if skill == BY_ENGINE["trivy"]:
        return [1] if re.match(r"(?:CVE|GHSA|PYSEC|RUSTSEC)-", rule) else [2] if rule[:1].islower() else []
    if skill in (DEPENDENCY_CONFUSION, TYPOSQUAT, MALICIOUS_NPM) or skill == CLIENT_BUNDLE and rule.startswith(("retire:", "osv:")):
        return [1]
    if skill == CLIENT_BUNDLE:
        return {"egress-call": [3, 4], "egress-api": [4], "external-url": [3, 4], "external-resource": [3, 4], "sensitive-storage": [4]}.get(rule, [])
    if skill == PRIVACY:
        return [] if rule in ("EMAIL", "KR_PHONE", "KR_ID", "CREDIT_CARD") else [2]
    return []


def summarize(findings, checks):
    """발견마다 policy(수칙 번호)를 달고 6개 항목별 결과를 만든다."""
    status = {c["skill"]: c for c in checks}
    for finding in findings:
        finding["policy"] = items_of(finding)
    result = []
    for number, name in ITEMS.items():
        incomplete = 0
        for skill in NEEDS[number]:
            state = status.get(skill, {}).get("status", "missing")
            # HTML·JS 파일이 없어 건너뛴 것은 미검사가 아니다
            incomplete += state not in ("completed", "not_applicable") and not (skill == CLIENT_BUNDLE and state == "skipped")
        result.append({"item": number, "name": name, "count": sum(number in f["policy"] for f in findings), "incomplete": incomplete})
    return result
