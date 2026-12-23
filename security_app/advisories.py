"""Security advisory intake, parsing, consistency checks, matching and action plans.

Advisories (typically KISA/NCSC PDF bulletins converted from HWP) are parsed with deterministic
rules into products and version rows. A person must review and confirm the extraction before
it is used for matching. Nothing here modifies systems: action plans are suggestions only.
"""
import datetime
import re

BUILTIN_PRODUCTS = {
    # key: (display name, alias regex, typo-check words)
    "gitlab": ("GitLab", r"git\s*lab", ["gitlab"]),
    "git": ("Git", r"(?<![\w-])git(?!\s*lab|hub|\w)", ["git"]),
    "cisco-asa": ("Cisco ASA", r"\bASA\b", []),
    "cisco-ftd": ("Cisco FTD", r"\bFTD\b", []),
    "linux-kernel": ("Linux 커널", r"linux\s*(?:kernel|커널)|리눅스\s*커널", ["linux"]),
    "php": ("PHP", r"\bPHP\b", ["php"]),
    "postgresql": ("PostgreSQL", r"postgre(?:s|sql)", ["postgresql"]),
    "openssl": ("OpenSSL", r"openssl", ["openssl"]),
    "openssh": ("OpenSSH", r"openssh", ["openssh"]),
    "nginx": ("nginx", r"\bnginx\b", ["nginx"]),
    "apache-httpd": ("Apache HTTP Server", r"apache\s*(?:http|httpd)|\bhttpd\b", []),
    "tomcat": ("Apache Tomcat", r"tomcat", ["tomcat"]),
    "mysql": ("MySQL", r"\bmysql\b", ["mysql"]),
    "mariadb": ("MariaDB", r"mariadb", ["mariadb"]),
    "redis": ("Redis", r"\bredis\b", ["redis"]),
    "nodejs": ("Node.js", r"node\.?js", ["nodejs"]),
    "python": ("Python", r"\bpython\b", ["python"]),
    "docker": ("Docker Engine", r"\bdocker\b", ["docker"]),
    "jenkins": ("Jenkins", r"jenkins", ["jenkins"]),
    "sudo": ("sudo", r"\bsudo\b", []),
    # ASP.NET on IIS: advisories give System.Web.dll file versions per Windows Server and installed .NET line.
    "dotnet-aspnet": (".NET Framework (ASP.NET)", r"ASP\.NET|\.NET\s*Framework", []),
    # Windows itself, judged by build and update revision (10.0.26100.10248). Last so product names win.
    "windows": ("Windows 운영체제", r"\bWindows\s*(?:10|11|Server\s*20\d\d)\b|윈도우\s*(?:10|11)\b", []),
    # NVIDIA advisories list Linux and Windows drivers in separate tables with different version lines.
    "nvidia-vgpu": ("NVIDIA vGPU 소프트웨어", r"\bvGPU\b|Virtual\s*GPU", []),
    "nvidia-driver-linux": ("NVIDIA GPU 드라이버 (Linux)", r"GPU\s*Display\s*Driver\s*\(\s*Linux\s*\)", []),
    "nvidia-driver-windows": ("NVIDIA GPU 드라이버 (Windows)", r"GPU\s*Display\s*Driver\s*\(\s*Windows\s*\)", []),
}
# The catalog in use: built-ins plus administrator-added products (product_catalog.apply reassigns both).
KNOWN_PRODUCTS = dict(BUILTIN_PRODUCTS)
CUSTOM_RULES = {"dpkg": [], "rpm": [], "windows": []}
# Products judged only by a person: the version in the table does not identify what is installed.
# Distribution builds may backport fixes without changing the upstream version number.
DISTRO_RE = re.compile(r"ubuntu|debian|deb\d|\+deb|\.el\d|\.fc\d|amzn|suse|\.sles", re.I)
REVIEW_ONLY = {"nvidia-vgpu": "vGPU는 가상화 환경(Guest Driver·Virtual GPU Manager)별로 버전이 달라 자동 판정하지 않습니다."}
# NVIDIA GPU product lines named in advisory rows, and how to recognize them in a GPU name.
GPU_LINES = {"geforce": r"GeForce", "rtx": r"Quadro|\bNVS\b|\bRTX\b(?!.*GeForce)", "tesla": r"Tesla"}
DATACENTER_GPU_RE = re.compile(r"Tesla|\b(?:[ABHLT]\d{1,3}S?|GB\d{2,3}|GH\d{2,3}|B\d{3})\b")
OPS = {"이상": ">=", "초과": ">", "미만": "<", "이하": "<="}
# OpenSSL-style letter suffixes (1.1.1zj, 1.0.2zs) and pre/post tags (9.8p1, 2.0rc1) are kept.
VERSION_TOKEN = r"\d+(?:\.\d+)*(?:[a-z]{1,3}\d*(?![a-z]))?"
PRERELEASE_RE = re.compile(r"^(?:alpha|beta|rc|dev|pre|a(?=\d)|b(?=\d))")
VER_EXPR_RE = re.compile(rf"({VERSION_TOKEN})\s*(이상|초과|미만|이하)?")
VERSION_CELL_RE = re.compile(rf"^(?:{VERSION_TOKEN})(?:\s*(?:이상|초과|미만|이하))?(?:\s*,?\s*(?:{VERSION_TOKEN})\s*(?:이상|초과|미만|이하))?$")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
WATERMARK_RE = re.compile(r"xxx\.xxx\.\d{1,3}\.\d{1,3}|ncti-\d+|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\.\s+\S+\.\s+\d{4}\.\d{2}\.\d{2}"
                          # Downloader stamp at the page edge: "이름 / 20261208154658401 /"
                          r"|^\s*[^\s/]{1,20}\s*/\s*\d{14,20}\s*/?\s*$")
DATE_RE = re.compile(r"\[\s*(\d{4})\.\s*(\d{1,2})\.\s*(\d{1,2})\s*\]")
SEVERITY_RE = re.compile(r"(Critical|High|Medium|Low|긴급|높음|중간|낮음)\s*,?\s*(CVSS\s*v?\d(?:\.\d)?\s*\d+(?:\.\d)?)?", re.I)
SECTION2_RE = re.compile(r"[❷➋②]")
SECTION_ANY_RE = re.compile(r"^\s*[❶-❿➊-➓①-⑩]")
TABLE_HEADER_RE = re.compile(r"영향\s?받는\s*버전")
# Government trend reports (보안동향, HWPX) title the columns "영향 버전"/"취약 버전" and "해결 버전".
LOOSE_HEADER_RE = re.compile(r"(?:영향|취약)\s*버전")
# Their sections start with □ (or a ■ that some HWPX fonts map to U+1A1C) instead of ❶.
HWP_SECTION_RE = re.compile(r"^\s*[□■◼▣\u1a1c]")
SHORT_DATE_RE = re.compile(r"['‘’]\s?(\d{2})\.\s*(\d{1,2})\.\s*(\d{1,2})\b")
FIXED_HEADER_RE = re.compile(r"(?:패치|수정|해결)\s*버전")
# "R580 580.178.04 미만": NVIDIA driver branch before the version.
BRANCH_CELL_RE = re.compile(r"^R(\d{3})\s+(.+)$")
# "19.5 (580.159.03) 이하": product release with the driver version in parentheses.
PAREN_CELL_RE = re.compile(rf"^{VERSION_TOKEN}\s*\(\s*({VERSION_TOKEN})\s*\)\s*(.*)$")
SECTION3_RE = re.compile(r"[❸➌③]")
SUBSECTION_RE = re.compile(r"^\s*([가나다라마바사아자차카타파하])\.\s*(.*)$")
STATUS_LABELS = {"affected": "해당", "patched": "패치됨", "not_affected": "해당 없음", "review": "확인 필요"}


# ---------------------------------------------------------------- versions

def vparts(value):
    """Split a version into comparable parts: numbers compare numerically, text after."""
    value = str(value).strip().lstrip("vV")
    parts = []
    for m in re.finditer(r"\d+|[a-z]+", value.lower()):
        token = m.group(0)
        if token.isdigit():
            parts.append((0, int(token)))
        elif PRERELEASE_RE.match(value.lower()[m.start():]):
            parts.append((-1, token))  # 2.0rc1 < 2.0
        else:
            parts.append((1, token))  # OpenSSL 1.1.1zk > 1.1.1zj > 1.1.1, OpenSSH 9.8p1 > 9.8
    return parts


def vcmp(a, b):
    pa, pb = vparts(a), vparts(b)
    width = max(len(pa), len(pb))
    pa += [(0, 0)] * (width - len(pa))
    pb += [(0, 0)] * (width - len(pb))
    return (pa > pb) - (pa < pb)


def ncomponents(value):
    return len(re.findall(r"\d+", str(value)))


def prefix(value, n):
    return ".".join(re.findall(r"\d+", str(value))[:n])


def bump(value):
    nums = re.findall(r"\d+", str(value))
    nums[-1] = str(int(nums[-1]) + 1)
    return ".".join(nums)


def upstream_version(raw):
    """Extract an upstream-looking version from package or banner strings."""
    text = str(raw or "").strip()
    text = re.sub(r"^\d+:", "", text)  # dpkg epoch
    m = re.search(r"\d+(?:\.\d+)+(?:[a-z]{1,3}\d*(?![a-z]))?|\d+", text)
    return m.group(0) if m else ""


def parse_scope(affected, fixed, label=""):
    """Turn an affected-version cell into a scope dict. Returns (scope, notes)."""
    tokens = [(v, o or "") for v, o in VER_EXPR_RE.findall(affected or "")]
    scope = {"lo": None, "lo_inc": True, "hi": None, "hi_inc": False}
    notes = []
    fixed = [f for f in fixed if f]
    if not tokens:
        if fixed:
            f = min(fixed, key=vparts)
            n = max(2, ncomponents(f) - 1)
            scope.update(lo=prefix(f, n), hi=bump(prefix(f, n)))
            notes.append("영향 버전이 명시되지 않아 수정 버전의 계열로 범위를 추정")
        return scope, notes
    for v, o in tokens:
        if o in ("이상", "초과"):
            scope.update(lo=v, lo_inc=o == "이상")
        elif o == "미만":
            scope.update(hi=v, hi_inc=False)
        elif o == "이하":
            if fixed and ncomponents(v) < ncomponents(fixed[0]) and prefix(fixed[0], ncomponents(v)) == prefix(v, 99):
                scope.update(hi=bump(v), hi_inc=False)  # "9.16 이하" means the whole 9.16 line and older
            else:
                scope.update(hi=v, hi_inc=True)
        else:  # bare branch, e.g. "9.18"
            scope.update(lo=v, lo_inc=True, hi=bump(v), hi_inc=False)
    if scope["lo"] is None and scope["hi"] and not scope["hi_inc"] and "이하" not in label and len(tokens) == 1 \
            and tokens[0][1] == "미만" and ncomponents(scope["hi"]) >= 2:
        scope["lo"] = prefix(scope["hi"], ncomponents(scope["hi"]) - 1)
        notes.append(f"하한이 없어 {scope['lo']} 계열로 범위를 해석")
    return scope, notes


def in_scope(version, scope):
    if scope["lo"] is not None:
        c = vcmp(version, scope["lo"])
        if c < 0 or (c == 0 and not scope["lo_inc"]):
            return False
    if scope["hi"] is not None:
        c = vcmp(version, scope["hi"])
        if c > 0 or (c == 0 and not scope["hi_inc"]):
            return False
    return True


def scope_text(scope):
    parts = []
    if scope["lo"]:
        parts.append(f"{scope['lo']} {'이상' if scope['lo_inc'] else '초과'}")
    if scope["hi"]:
        parts.append(f"{scope['hi']} {'이하' if scope['hi_inc'] else '미만'}")
    return " ~ ".join(parts) or "전체"


# ---------------------------------------------------------------- parsing

def product_key(text):
    for key, (_, pattern, _) in KNOWN_PRODUCTS.items():
        if re.search(pattern, text or "", re.I):
            return key
    return ""


def edit_distance(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def typo_hints(text):
    hints = []
    known = {w for _, _, words in KNOWN_PRODUCTS.values() for w in words}
    for word in set(re.findall(r"[A-Za-z][A-Za-z.]{2,}", text or "")):
        low = word.lower()
        if low in known:  # OpenSSL is not a typo of OpenSSH
            continue
        for key, (name, _, words) in KNOWN_PRODUCTS.items():
            for w in words:
                if low != w and len(w) >= 4 and edit_distance(low, w) == 1:
                    hints.append((word, name))
    return sorted(set(hints))


FOOTER_RE = re.compile(r"^\s*(?:\[\s*보안권고문[^\]]*\]\s*\d*|-?\s*\d{1,3}\s*-?)\s*$")


def clean_text(text):
    lines = [line for line in text.replace("\f", "\n").splitlines()
             if not WATERMARK_RE.search(line) and not FOOTER_RE.match(line)]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def is_table_header(line):
    """A version-table header row: '영향받는 버전', or '영향/취약 버전' next to a '해결/패치/수정 버전' column."""
    if re.match(r"^\s*<.*>\s*$", line):  # a caption such as "< 운영체제 영향 버전 >"
        return False
    return bool(TABLE_HEADER_RE.search(line) or (LOOSE_HEADER_RE.search(line) and FIXED_HEADER_RE.search(line)))


def split_columns(line):
    cols, pos = [], 0
    for m in re.finditer(r"\S(?:.*?\S)?(?=\s{2,}|$)", line):
        cols.append((m.start(), m.group(0).strip()))
        pos = m.end()
    return cols


def parse_table_lines(lines, default_label=""):
    """Parse '제품 | 영향받는 버전 | 패치 버전' tables in layout text into rows."""
    header_pos = None
    rows, pending, carry = [], None, ""

    def finalize():
        nonlocal pending
        if pending and (pending["affected"] or pending["fixed"]):
            rows.append(pending)
        pending = None

    def attach_label(label):
        """A label line without versions: continue a label ending in ',' or name the rows of a merged cell."""
        nonlocal carry
        last = next((r for r in reversed(rows) if r["label"]), None)
        if last and last["label"].endswith(","):
            old = last["label"]
            for r in rows:
                if r["label"] == old:
                    r["label"] = old + " " + label
            return
        start = len(rows)
        while start > 0 and not rows[start - 1]["label"]:
            start -= 1
        if start < len(rows):  # merged cells are vertically centred: the rows above share the label
            for r in rows[start:]:
                r["label"] = label
        else:
            carry = label

    label_until = -1  # cells starting left of this column are labels even when they look like versions
    for line in lines:
        if is_table_header(line):
            m = TABLE_HEADER_RE.search(line) or LOOSE_HEADER_RE.search(line)
            a = m.start()
            fm = FIXED_HEADER_RE.search(line)
            f = fm.start() if fm else -1
            header_pos = (a, f if f > 0 else a + 25)
            before = split_columns(line[:a])
            # A version-named column before the affected one ("NET 버전") holds labels such as "3.5 + 4.8.1".
            label_until = a if any("버전" in c[1] for c in before) else -1
            label_cols = [c for c in before if c[1] not in ("제품", "제품명")
                          and not re.search(r"CVE|번호|구분|취약점|운영체제|버전|^No\.?$", c[1], re.I)]
            if label_cols:
                default_label = " ".join(c[1] for c in label_cols)
            continue
        if header_pos is None:
            continue
        cols = split_columns(line)
        if not cols:
            continue
        label, versions = "", []
        for start, text in cols:
            if start < label_until - 1 and not CVE_RE.search(text):
                label = (label + " " + text).strip()
                continue
            text = version_cell(text)
            if VERSION_CELL_RE.match(text) and ("." in text or re.search("이상|초과|미만|이하", text)):
                versions.append((start, text))
            elif re.search(r"[A-Za-z가-힣]", text) and not CVE_RE.search(text):
                label = (label + " " + text).strip()
        if not versions:
            if label and pending is not None and not pending["label"]:
                pending["label"] = label
            elif label and not re.search(r"\d+\.\d|이상|이하|미만|초과|버전", label):  # notes, not product names
                attach_label(label)
            continue
        if not label and carry:
            label = carry
        carry = ""
        affected, fixed = "", []
        mid = (header_pos[0] + header_pos[1]) / 2 + 4
        for start, text in versions:
            if start + len(text) / 2 >= mid or (len(versions) == 2 and (start, text) == versions[-1]):
                fixed.append(VER_EXPR_RE.match(text).group(1))
            else:
                affected = text
        if affected and fixed:
            finalize()
            rows.append({"label": label, "affected": affected, "fixed": fixed})
        elif fixed and not affected:
            if pending is None:
                pending = {"label": label, "affected": "", "fixed": []}
            pending["fixed"].extend(fixed)
            if label and not pending["label"]:
                pending["label"] = label
        else:  # affected only
            if pending is not None and pending["affected"]:
                finalize()
            if pending is None:
                pending = {"label": label, "affected": "", "fixed": []}
            pending["affected"] = affected
            if label and not pending["label"]:
                pending["label"] = label
    finalize()
    # Assign labels to unlabeled rows: blocks split by a new label or a version that drops.
    blocks, current = [], []
    last_version = None
    for row in rows:
        first = (VER_EXPR_RE.findall(row["affected"]) or [(row["fixed"][0] if row["fixed"] else "0", "")])[0][0]
        if current and ((row["label"] and any(r["label"] and r["label"] != row["label"] for r in current))
                        or (last_version and vcmp(first, last_version) < 0)):
            blocks.append(current)
            current = []
        current.append(row)
        last_version = first
    if current:
        blocks.append(current)
    for block in blocks:
        name = next((r["label"] for r in block if r["label"]), default_label)
        for r in block:
            r["label"] = (r["label"] or name).rstrip(", ")
    return rows, default_label


def version_cell(text):
    """Rewrite NVIDIA-style cells to plain version expressions; other text is returned unchanged.

    'R580 580.178.04 미만' → '580 이상 580.178.04 미만' (the branch is the lower bound),
    '19.5 (580.159.03) 이하' → '580.159.03 이하', '19.6 (580.178.04)' → '580.178.04'.
    """
    m = PAREN_CELL_RE.match(text)
    if m:
        text = (m.group(1) + " " + m.group(2)).strip()
    m = BRANCH_CELL_RE.match(text)
    if m and VERSION_CELL_RE.match(m.group(2)):
        rest = m.group(2)
        return rest if re.search(r"이상|초과", rest) or not re.search(r"미만|이하", rest) else f"{m.group(1)} 이상 {rest}"
    return text


def tidy_rows(rows, product_label):
    """Collapse rows repeated per CVE and drop fixed-only rows already covered by complete rows."""
    covered = {f for r in rows if r["affected"] for f in r["fixed"]}
    out, seen = [], set()
    for r in rows:
        if not r["affected"] and len(r["fixed"]) > 1 and set(r["fixed"]) <= covered:
            continue  # e.g. a merged note cell beside "3.5.10 이상 / 4.0.4 이상 / 4.1.1 이상"
        label = r["label"] or product_label
        if label.lower() == (product_label or "").lower():
            label = product_label
        ident = (label, re.sub(r"\s+", " ", r["affected"]).strip(), tuple(r["fixed"]))
        if ident in seen:
            continue
        seen.add(ident)
        out.append({"label": label, "affected": r["affected"], "fixed": ", ".join(r["fixed"])})
    return out


def parse_advisory(text, source_name=""):
    """Parse cleaned advisory text into a structured, reviewable record."""
    text = clean_text(text)
    lines = text.splitlines()
    record = {"title": "", "date": "", "source_name": source_name, "cves": [], "severity": {}, "references": [],
              "products": [], "actions": [], "warnings": [], "text": text}
    date_idx = next((i for i, l in enumerate(lines) if DATE_RE.search(l)), None)
    if date_idx is not None:
        y, m, d = DATE_RE.search(lines[date_idx]).groups()
        record["date"] = f"{int(y):04d}-{int(m):02d}-{int(d):02d}"
        record["title"] = re.sub(r"\s+", " ", " ".join(l.strip() for l in lines[:date_idx] if l.strip()))
    else:
        record["title"] = next((l.strip() for l in lines if l.strip()), source_name)
        short = next((m for l in lines[:40] if (m := SHORT_DATE_RE.search(l))), None)
        if short:
            y, m, d = short.groups()
            record["date"] = f"{2000 + int(y):04d}-{int(m):02d}-{int(d):02d}"
    record["cves"] = list(dict.fromkeys(CVE_RE.findall(text)))
    # The version table lives in the numbered section that holds the "영향받는 버전" header. Advisories number
    # sections differently (➋ in most, ❶ when the summary is a box), so find the header first.
    header = next((i for i, l in enumerate(lines) if is_table_header(l)), None)
    section_re = SECTION_ANY_RE if any(SECTION_ANY_RE.match(l) for l in lines) else HWP_SECTION_RE
    if header is not None:
        s2 = next((i for i in range(header, -1, -1) if section_re.match(lines[i])), header - 1)
        s3 = next((i for i in range(header + 1, len(lines)) if section_re.match(lines[i])), len(lines))
    else:
        s2 = next((i for i, l in enumerate(lines) if SECTION2_RE.search(l)), len(lines))
        s3 = next((i for i, l in enumerate(lines) if SECTION3_RE.search(l) and i > s2), len(lines))
    summary = lines[:s2]
    # Severity per CVE from the summary table.
    sev_found = []
    for i, line in enumerate(summary):
        m = next((m for m in SEVERITY_RE.finditer(line) if m.group(2)), None)
        if not m:
            continue
        label = re.sub(r"\s+", " ", m.group(0)).strip()
        near = CVE_RE.findall(line) or CVE_RE.findall(" ".join(summary[max(0, i - 2):i + 3]))
        sev_found.append(label)
        for cve in near:
            record["severity"].setdefault(cve, label)
    if len(set(sev_found)) == 1:
        for cve in record["cves"]:
            record["severity"].setdefault(cve, sev_found[0])
    # Subsections in section 2.
    body = lines[s2 + 1:s3]
    sections, current = [], None
    for line in body:
        m = SUBSECTION_RE.match(line)
        if m and (CVE_RE.search(m.group(2)) or product_key(m.group(2))):
            current = {"heading": m.group(2).strip(), "lines": []}
            sections.append(current)
        elif current is not None:
            current["lines"].append(line)
    if not sections:
        sections = [{"heading": "", "lines": body}]
    covered = set()
    for sec in sections:
        cves = CVE_RE.findall(sec["heading"])
        if not cves and not CVE_RE.search(sec["heading"]) and len(sections) > 1:
            cves = list(dict.fromkeys(CVE_RE.findall(" ".join(sec["lines"])))) or record["cves"]
        if len(sections) == 1 and (not cves or "등" in sec["heading"]):
            cves = record["cves"]
        covered.update(cves)
        rows, default_label = parse_table_lines(sec["lines"])
        summary_text = " ".join(l for l in summary if any(c in l for c in cves))
        fallback_key = (product_key(sec["heading"]) or product_key(default_label) or product_key(summary_text)
                        or product_key(" ".join(sec["lines"])))
        by_key = {}
        for r in rows:
            key = (product_key(sec["heading"]) if product_key(sec["heading"]).startswith("nvidia-") else "") \
                or product_key(r["label"]) or fallback_key
            by_key.setdefault(key, []).append(r)
        for key, krows in by_key.items():
            plabel = KNOWN_PRODUCTS[key][0] if key in KNOWN_PRODUCTS else krows[0]["label"]
            record["products"].append({"key": key, "label": plabel, "cves": cves, "rows": tidy_rows(krows, plabel)})
        if not rows:
            # Fixed-version lists without a table (e.g. "업스트림 수정 버전 2.50.2, 2.51.3 ...").
            source = summary_text or " ".join(summary)
            fixed = []
            for i, line in enumerate(summary):
                if re.search(r"수정\s*버전", line):
                    window = " ".join(summary[i:i + 6])
                    window = re.sub(r"CVSS\s*v?\d(?:\.\d)?\s*\d+(?:\.\d)?", " ", window)
                    fixed += re.findall(r"(?<![\d.-])\d+\.\d+\.\d+(?:\.\d+)?(?![\d.])", window)
            fixed = list(dict.fromkeys(fixed))
            key = fallback_key or product_key(source)
            if fixed or key:
                record["products"].append({"key": key, "label": KNOWN_PRODUCTS.get(key, ("",))[0], "cves": cves,
                                           "rows": [{"label": "", "affected": "", "fixed": f} for f in fixed]})
    # References: URLs may wrap and table cells are vertically centred, so pair each URL with the
    # nearest line that names a CVE (same line first, then up to two lines away).
    ref_lines = lines[s3:] if s3 < len(lines) else lines
    urls, cve_lines = [], []
    for i, line in enumerate(ref_lines):
        for url in re.findall(r"https?://[^\s<>\"']+", line):
            urls.append([i, url.rstrip(".,)")])
        if CVE_RE.search(line):
            cve_lines.append((i, list(dict.fromkeys(CVE_RE.findall(re.sub(r"https?://\S+", " ", line)) or CVE_RE.findall(line))),
                              "://" in line))
        tail = split_columns(line)[-1][1] if split_columns(line) else ""
        if urls and urls[-1][1].endswith(("/", "&", "?", "=")) and urls[-1][0] < i <= urls[-1][0] + 2 \
                and re.fullmatch(r"[\w.\-?=&%#]+(?:/[\w.\-?=&%#]*)*", tail) and not CVE_RE.search(tail) and not tail.isdigit():
            urls[-1][1] += tail
    for i, url in urls:
        # Same line wins; otherwise prefer CVE rows that do not already carry their own URL.
        near = sorted(((abs(j - i), has_url and j != i, c) for j, c, has_url in cve_lines if abs(j - i) <= 2),
                      key=lambda x: (x[0] != 0, x[1], x[0]))
        near = [(d, c) for d, _, c in near]
        record["references"].append({"cves": near[0][1] if near else [], "url": url})
    # Action items: "조치 방안" bullets and administrative "조치사항".
    for i, line in enumerate(lines):
        s = re.sub(r"\s+", " ", line).strip(" •·-")
        if re.search(r"조치\s*방안\s*[:：]", s) or re.search(r"(통보|신고|보고)\s*바랍니다", s):
            item = re.sub(r"^.*?조치\s*방안\s*[:：]\s*", "", s)
            nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
            if nxt and not nxt.startswith(("•", "❸", "➌")) and not item.endswith(("다.", "다", "요.")):
                item += " " + re.sub(r"\s+", " ", nxt)
            record["actions"].append({"text": item, "done": False})
    # Trend reports: "○" items in the response section addressed to system operators.
    section = ""
    for line in lines:
        if HWP_SECTION_RE.match(line):
            section = line
        elif re.search(r"운영|운용", section) and re.search(r"대응|조치", section) and re.match(r"^\s*○", line):
            record["actions"].append({"text": re.sub(r"\s+", " ", line).strip(" ○"), "done": False})
    for p in record["products"]:
        if not p["key"]:
            p["search"] = default_search(p["label"])
    record["warnings"] = check_consistency(record)
    return record


def check_consistency(record):
    warnings = []
    title_count = re.search(r"(\d+)\s*건", record.get("title", ""))
    file_count = re.search(r"(\d+)\s*건", record.get("source_name", ""))
    cves = len(record.get("cves", []))
    if title_count and int(title_count.group(1)) != cves:
        warnings.append({"level": "warning", "message": f"제목은 {title_count.group(1)}건이지만 CVE는 {cves}개입니다."})
    if file_count and title_count and file_count.group(1) != title_count.group(1):
        warnings.append({"level": "warning",
                         "message": f"파일명은 {file_count.group(1)}건, 본문 제목은 {title_count.group(1)}건으로 다릅니다."})
    for word, name in typo_hints(record.get("text", "")):
        warnings.append({"level": "warning", "message": f"제품명 오타 의심: '{word}' → '{name}'인지 확인하세요."})
    covered = {c for p in record.get("products", []) for c in p.get("cves", [])}
    missing = [c for c in record.get("cves", []) if c not in covered]
    if missing:
        warnings.append({"level": "warning", "message": "제품·버전 정보를 찾지 못한 CVE: " + ", ".join(missing)})
    for p in record.get("products", []):
        if not p.get("key"):
            search = (str(p.get("search") or "").strip() or default_search(p.get("label", ""))) if search_terms(p) else ""
            warnings.append({"level": "warning", "message": (
                f"Sentinel 제품 목록에 없는 제품입니다: '{p.get('label') or '이름 없음'}' — 설치 정보에서 이름 '{search}'(으)로 찾습니다. "
                "패키지·프로그램 이름이 다르면 검색 이름을 고치세요." if search else
                f"제품을 식별하지 못했습니다: '{p.get('label') or '이름 없음'}' — 제품을 지정하거나 검색 이름을 입력하세요.")})
        for r in p.get("rows", []):
            for issue in row_issues(r):
                warnings.append({"level": "warning", "message": f"{p.get('label') or p.get('key')} {r.get('affected') or ''}: {issue}"})
        if p.get("rows") and all(not r.get("affected") for r in p["rows"]):
            warnings.append({"level": "info", "message": f"{p.get('label') or p.get('key')}: 영향 버전 없이 수정 버전만 있습니다. 이전 계열은 영향받는 것으로 추정합니다."})
    return warnings


def row_fixed(row):
    return [v for v in re.findall(VERSION_TOKEN, str(row.get("fixed", "")))]


def row_issues(row):
    issues = []
    fixed = row_fixed(row)
    if len(fixed) > 1 and row.get("affected"):
        issues.append(f"패치 버전이 여러 개입니다({', '.join(fixed)}). 사용하는 하위 계열에 맞는 버전을 확인하세요.")
    if not fixed:
        issues.append("패치 버전이 없습니다.")
        return issues
    scope, _ = parse_scope(row.get("affected", ""), fixed, row.get("label", ""))
    f = min(fixed, key=vparts)
    le_tokens = [v for v, o in VER_EXPR_RE.findall(row.get("affected", "")) if o == "이하"]
    branch_le = bool(le_tokens) and scope["hi"] not in le_tokens  # "9.16 이하" = whole 9.16 line
    explicit_hi = "미만" in row.get("affected", "") or (bool(le_tokens) and not branch_le)
    if explicit_hi and scope["hi"] and in_scope(f, scope) and (scope["lo"] is None or vcmp(f, scope["lo"]) > 0):
        issues.append(f"패치 버전 {f}이(가) 영향 범위({scope_text(scope)}) 안에 있습니다. 권고문 표 오류 가능성이 있습니다.")
    elif scope["hi"] and not scope["hi_inc"] and re.search(r"미만", row.get("affected", "")) and vcmp(f, scope["hi"]) > 0:
        issues.append(f"영향 상한({scope['hi']} 미만)과 패치 버전({f})이 맞지 않습니다. 원문을 확인하세요.")
    return issues


# ---------------------------------------------------------------- matching

def gpu_line(name):
    """NVIDIA product line of a GPU name: 'geforce', 'rtx' (RTX/Quadro/NVS), 'tesla' (data centre) or ''."""
    name = name or ""
    if re.search(GPU_LINES["geforce"], name, re.I):
        return "geforce"
    if DATACENTER_GPU_RE.search(name):
        return "tesla"
    if re.search(GPU_LINES["rtx"], name, re.I):
        return "rtx"
    return ""


def row_lines(label):
    return {line for line, pattern in GPU_LINES.items() if re.search(pattern, label or "", re.I)}


def gpu_rows(rows, asset, version):
    """Rows that apply to this GPU driver asset, and a note when the GPU line decides the target.

    With a known GPU line only rows naming that line (or no line) apply. With an unknown line, rows of the
    same driver branch that disagree on the fixed version make the result a person's call.
    """
    line = (asset.get("detail") or {}).get("gpu_line", "")
    if line and any(line in row_lines(x["row"].get("label")) for x in rows):
        return [x for x in rows if line in row_lines(x["row"].get("label")) or not row_lines(x["row"].get("label"))], ""
    inside = [x for x in rows if in_scope(version, x["scope"])]
    if not inside:
        return rows, ""
    branch = inside[0]["scope"]["lo"]
    targets = {}
    for x in rows:
        if x["scope"]["lo"] == branch:
            targets.setdefault(", ".join(x["fixed"]), []).append(x["row"].get("label") or "전체")
    if len(targets) > 1:
        text = " · ".join(f"{'/'.join(dict.fromkeys(labels))} {fixed}" for fixed, labels in targets.items())
        return rows, f"GPU 제품군에 따라 해결 버전이 다릅니다({text}). GPU 모델을 확인하세요."
    return rows, ""


def netfx_matches(label, netfx):
    """Does a row's .NET column ('3.5 + 4.8.1', '4.8', '3.5 + 4.6.2~4.7.2') include this 4.x release?"""
    part = re.sub(r"^.*?Server\s*[\d/]+(?:\s*R2)?", "", label or "", flags=re.I)
    for item in re.split(r"\+", part):
        bounds = re.findall(r"\d+(?:\.\d+)+", item)
        if len(bounds) == 1 and vcmp(bounds[0], netfx) == 0 and ncomponents(bounds[0]) == ncomponents(netfx):
            return True
        if len(bounds) == 2 and "~" in item and vcmp(bounds[0], netfx) <= 0 <= vcmp(bounds[1], netfx):
            return True
    return False


def dotnet_judge(rows, asset, version):
    """Judge an ASP.NET System.Web.dll version. Rows name a Windows Server release and the installed .NET lines;
    the fixed version is compared directly because these tables are typed by hand (e.g. '4.8.48.13.0 미만')."""
    d = asset.get("detail") or {}
    os_name, netfx, line = d.get("os", ""), d.get("netfx", ""), d.get("line") or version.split(".")[0]
    m = re.search(r"Server\s*(\d{4})", os_name, re.I)
    if not os_name:
        return "review", "", "운영체제를 알 수 없어 권고 표의 행을 고를 수 없습니다. Windows 수집 명령으로 목록을 가져오세요."
    if not m:
        if d.get("iis"):
            return "review", "", f"권고 표는 Windows Server만 다룹니다. 이 시스템({os_name})에 IIS가 설치되어 있으니 Windows 업데이트 적용 여부를 확인하세요."
        return "not_affected", "", f"권고 표는 Windows Server만 다루며 이 시스템({os_name})에는 IIS가 없습니다."
    year = m.group(1)
    if int(year) <= 2012:
        return "affected", "지원 OS로 업그레이드", f"Windows Server {year}은(는) 패치가 제공되지 않습니다. 운영체제 업그레이드가 필요합니다."
    if "iis" in d and not d.get("iis"):
        return "not_affected", "", ("IIS(W3SVC)가 설치되어 있지 않아 이 취약점의 공격 경로가 없습니다. "
                                    "다음 정기 업데이트 때 함께 적용하세요.")
    feature = d.get("aspnet45" if line == "4" else "aspnet35")
    if feature == "0":
        name = "ASP.NET 4.x" if line == "4" else "ASP.NET 3.5"
        return "not_affected", "", (f"IIS{(' ' + d['iis_version']) if d.get('iis_version') else ''}에 {name} 기능이 설치되어 있지 않아 "
                                    "이 System.Web.dll이 웹 요청을 처리하지 않습니다. 다음 정기 업데이트 때 함께 적용하세요.")
    os_rows = [x for x in rows if re.search(rf"Server\s*(?:\d{{4}}/)*{year}\b", x["row"].get("label", ""))]
    same_line = [x for x in os_rows if x["fixed"] and x["fixed"][0].split(".")[0] == line]
    picked = [x for x in same_line if netfx and netfx_matches(x["row"].get("label"), netfx)] or (same_line if not netfx else [])
    if not picked:
        combo = f"Server {year} · .NET {netfx or '버전 미확인'}"
        return "review", "", f"권고 표에 {combo} 조합의 System.Web.dll {line}.x 행이 없습니다. 원문을 확인하세요."
    verdicts = {}
    for x in picked:
        f = min(x["fixed"], key=vparts)
        verdicts.setdefault("affected" if vcmp(version, f) < 0 else "patched", []).append((f, x))
    targets = ", ".join(dict.fromkeys(f for v in verdicts.values() for f, _ in v))
    if len(verdicts) > 1:
        return "review", targets, f".NET 4.x 계열을 알 수 없어 해결 버전이 둘 이상입니다({targets}). 설치된 .NET 버전을 확인하세요."
    status, items = next(iter(verdicts.items()))
    f, x = items[0]
    where = f"Server {year} · {x['row'].get('label', '').split(year, 1)[-1].strip() or '.NET'}"
    note = " (권고 표의 영향 버전 표기는 원문 오류로 보여 해결 버전으로 판정했습니다.)" if x["issues"] else ""
    if status == "affected":
        reason = f"{version}은(는) {where} 행의 해결 버전 {f} 미만입니다." + note
        if d.get("iis") and d.get("iis") != "Running":
            reason += f" IIS 서비스 상태: {d['iis']}."
        return "affected", f, reason
    return "patched", f, f"{version} ≥ {where} 행의 해결 버전 {f}" + note


def windows_judge(rows, asset, version):
    """Judge a Windows build. Rows are per release ('Windows 11 24H2 | 10.0.26100.10248 미만'); the build number
    (third part) picks the row and the update revision (UBR, fourth part) decides."""
    d = asset.get("detail") or {}
    name = d.get("os") or "Windows"
    parts = re.findall(r"\d+", version)
    if len(parts) < 4:
        return "review", "", f"업데이트 수준(UBR)을 알 수 없습니다({version}). 바뀐 Windows 수집 명령으로 목록을 다시 가져오세요."
    build = ".".join(parts[:3])
    picked = [x for x in rows if any(prefix(f, 3) == build for f in x["fixed"])]
    if not picked:
        server = "server" in (d.get("installation", "") + name).lower()
        listed = ", ".join(dict.fromkeys(x["row"].get("label", "") for x in rows if x["row"].get("label")))
        hint = ("권고 표에 Windows Server 빌드가 명시되지 않았습니다." if server else
                f"권고 표에 이 빌드({build})가 없습니다. 지원이 끝난 버전이거나 표에 없는 에디션일 수 있습니다.")
        return "review", "", f"{name} {build}: {hint} Microsoft 보안 업데이트 가이드에서 해당 CVE의 KB를 확인하세요. (표: {listed})"
    x = picked[0]
    f = next(f for f in x["fixed"] if prefix(f, 3) == build)
    label = x["row"].get("label") or build
    note = ""
    if "server" in (d.get("installation", "") + name).lower() and "server" not in label.lower():
        note = f" ({name}은(는) {label}와 빌드가 같아 같은 누적 업데이트로 판정했습니다. MS 가이드에서 KB를 확인하세요.)"
    if vcmp(version, f) < 0:
        return "affected", f, f"{version}은(는) {label} 행의 해결 빌드 {f} 미만입니다." + note
    return "patched", f, f"{version} ≥ {label} 행의 해결 빌드 {f}" + note


# ---------------------------------------------------------------- products outside KNOWN_PRODUCTS
# A product Sentinel has no rules for is looked up by name in every stored installation list (full package
# lists, Windows programs, manually registered assets). A name is weak evidence, so only a name that is the
# package itself (zabbix-agent2 for "Zabbix Agent") is judged by version; a partial match stays "확인 필요".
VENDOR_WORDS = {"apache", "microsoft", "oracle", "the", "gnu", "project", "foundation", "inc", "corp", "corporation",
                "software", "ltd", "co", "llc", "and", "for", "by"}
MAX_NAME_MATCHES = 300


def compact(text):
    """Lower-case letters and digits only: 'Zabbix Agent 2 (64-bit)' → 'zabbixagent264bit'."""
    return re.sub(r"[^0-9a-z가-힣]", "", str(text or "").lower())


def default_search(label):
    """Readable search name for a product label: 'Apache Log4j 2.x' → 'Log4j'."""
    text = re.sub(r"\([^)]*\)|(?<![\w])v?\d[\w.]*", " ", str(label or ""))  # (Linux), 2.x, v7.0
    words = [w for w in re.findall(r"[A-Za-z][\w+#.-]*|[가-힣]+", text)
             if w.lower() not in VENDOR_WORDS and not re.fullmatch(r"v?\d[\d.x]*", w, re.I)]
    words = [w.rstrip(".-") for w in words if w.rstrip(".-")]
    return " ".join(words)[:120] if len("".join(words)) >= 3 else str(label or "").strip()[:120]


def search_terms(product):
    """Compact search terms of a product without a key: its search names (comma separated) or label."""
    text = str(product.get("search") or "").strip() or default_search(product.get("label", ""))
    return list(dict.fromkeys(t for t in (compact(x) for x in re.split(r"[,;/]", text)) if len(t) >= 3))


def name_match(terms, name):
    """'exact' when the name is the product (optionally lib- prefixed or with a series digit), 'partial' when it
    only contains it, else ''."""
    c = compact(name)
    best = ""
    for t in terms:
        if re.fullmatch(rf"(?:lib)?{re.escape(t)}\d*", c):
            return "exact"
        if t in c:
            best = "partial"
    return best


def name_candidates(terms, assets, packages):
    """Assets whose package, program or registered name matches ``terms``."""
    found = []
    for listing in packages or []:
        host, local = listing.get("host", ""), listing.get("local", False)
        manager = listing.get("manager", "")
        for item in listing.get("items", []):
            name, version = item[0], item[1] if len(item) > 1 else ""
            kind = name_match(terms, name)
            if not kind:
                continue
            windows = manager == "windows"
            where = "이 서버" if local else host
            detail = {"package": name, "manager": item[2] if len(item) > 2 and item[2] else manager}
            if not local:
                detail["host"] = host
            if windows:
                detail.update(kind="app", display_name=name)
            found.append({"id": "pkg-" + re.sub(r"[^\w.-]", "_", f"{'local' if local else host}-{name}")[:140],
                          "key": "", "name": name, "version": version, "source": "local" if local else "import",
                          "location": f"{where} · {'프로그램' if windows else '패키지'} {name}",
                          "distro": bool(DISTRO_RE.search(version)), "detail": detail, "match": kind})
    for a in assets:
        if a.get("source") == "manual" and a.get("key") not in KNOWN_PRODUCTS:
            kind = name_match(terms, a.get("key", "")) or name_match(terms, a.get("name", ""))
            if kind:
                found.append({**a, "match": kind})
    order = {"exact": 0, "partial": 1}
    return sorted(found, key=lambda a: (order[a["match"]], a["location"]))


def name_review_row(product, key, label, asset, location, reason):
    return {"asset_id": f"name-{asset}-" + re.sub(r"[^\w.-]", "_", key)[:80], "asset": label, "location": location,
            "product": key, "product_label": label, "cves": product.get("cves", []), "version": "", "source": "advisory",
            "distro": False, "target": "", "status": "review", "reason": reason,
            "plan": ["해당 제품을 운영하는지 확인하고, 운영 중이면 버전을 권고 표의 패치 버전과 대조",
                     "설치 정보의 이름이 다르면 추출 결과의 '검색 이름'을 고친 뒤 [확인 완료]를 다시 저장하고 판정",
                     "운영하지 않으면 조치 상태를 '예외'로 두고 사유(미운영)를 기록"]}


def assess(advisory, assets, packages=None):
    """Compare confirmed advisory products with assets. Returns result rows.

    ``packages`` are the stored full installation lists ({host, local, manager, items}) used to find products
    outside KNOWN_PRODUCTS by name.
    """
    results = []
    for index, product in enumerate(advisory.get("products", [])):
        key = product.get("key")
        # A key no longer in the catalog (a deleted custom product) falls back to a name search, never to silence.
        by_name = not key or key not in KNOWN_PRODUCTS
        if by_name:
            terms = search_terms(product)
            label = product.get("label") or product.get("search") or "이름 없는 제품"
            key = "name:" + ",".join(terms)[:60]
            if not terms:
                results.append(name_review_row(product, key, label, "unnamed", "제품 이름 없음",
                                               "제품 이름이나 검색 이름이 없어 설치 정보를 검색하지 못했습니다. 추출 결과에서 제품을 지정하세요."))
                continue
            candidates = name_candidates(terms, assets, packages)
            lists = len(packages or [])
            items = sum(len(p.get("items", [])) for p in packages or [])
            shown = ", ".join(terms)
            if not candidates:
                scope = (f"저장된 설치 목록(서버 {lists}대 · 패키지·프로그램 {items:,}개)과 수동 등록 자산" if lists else
                         "수동 등록 자산 (전체 설치 목록이 저장된 서버가 없습니다. [이 서버·Docker 수집]을 다시 하거나 패키지 목록을 다시 올리세요)")
                results.append(name_review_row(product, key, label, "notfound", "설치 정보에서 찾지 못함",
                                               f"Sentinel 제품 목록에 없는 제품이라 이름 '{shown}'(으)로 {scope}에서 찾았지만 없습니다. "
                                               "수집하지 않은 서버, 앱 안에 포함된 라이브러리(JAR 등), 패키지 관리자 없이 설치한 프로그램은 "
                                               "찾지 못하므로 사용 환경을 직접 확인하세요."))
                continue
            if len(candidates) > MAX_NAME_MATCHES:
                results.append(name_review_row(product, key, label, "toomany", f"일치 {len(candidates)}개 중 {MAX_NAME_MATCHES}개만 판정",
                                               f"이름 '{shown}'과(와) 일치하는 설치 항목이 너무 많습니다. 검색 이름을 더 구체적으로 고치세요."))
                candidates = candidates[:MAX_NAME_MATCHES]
        else:
            candidates = [a for a in assets if a.get("key") == key]
        if key in REVIEW_ONLY:
            label = product.get("label") or KNOWN_PRODUCTS.get(key, (key,))[0]
            rows_text = "; ".join(f"{r.get('label') or ''} {r.get('affected') or ''} → {r.get('fixed') or ''}".strip()
                                  for r in product.get("rows", [])[:8])
            results.append({"asset_id": "review-only-" + key, "asset": label, "location": "사용 환경 직접 확인",
                            "product": key, "product_label": label, "cves": product.get("cves", []), "version": "",
                            "source": "advisory", "distro": False, "target": "", "status": "review",
                            "reason": REVIEW_ONLY[key] + (" 권고 표: " + rows_text if rows_text else ""),
                            "plan": ["해당 제품을 운영하는지 확인하고, 운영 중이면 환경별 버전을 권고 표의 해결 버전과 대조",
                                     "해당하지 않으면 조치 상태를 '예외'로 두고 사유(미운영)를 기록"]})
            continue
        rows = []
        for r in product.get("rows", []):
            fixed = row_fixed(r)
            scope, notes = parse_scope(r.get("affected", ""), fixed, r.get("label", ""))
            rows.append({"row": r, "fixed": fixed, "scope": scope, "notes": notes, "issues": row_issues(r)})
        for asset in candidates:
            version = upstream_version(asset.get("version"))
            res = {"asset_id": asset["id"], "asset": asset.get("name", ""), "location": asset.get("location", ""),
                   "product": key, "product_label": product.get("label") or KNOWN_PRODUCTS.get(key, (key,))[0],
                   "cves": product.get("cves", []), "version": asset.get("version", ""), "source": asset.get("source"),
                   "distro": bool(asset.get("distro")), "target": "", "status": "review", "reason": ""}
            if not version:
                res["reason"] = "자산 버전을 알 수 없습니다."
                results.append(res)
                continue
            if key in ("dotnet-aspnet", "windows"):
                judge = dotnet_judge if key == "dotnet-aspnet" else windows_judge
                res["status"], res["target"], res["reason"] = judge(rows, asset, asset.get("version", "") or version)
                res["plan"] = action_plan(res, asset, advisory)
                results.append(res)
                continue
            arows, gpu_note = gpu_rows(rows, asset, version) if key.startswith("nvidia-driver") else (rows, "")
            candidates = [x for x in arows if in_scope(version, x["scope"])]
            match = candidates[0] if candidates else None
            if match:
                fx = match["fixed"]
                res["target"] = ", ".join(fx)
                if gpu_note:
                    res["target"] = ", ".join(dict.fromkeys(f for x in arows if x["scope"]["lo"] == match["scope"]["lo"]
                                                            for f in x["fixed"]))
                    res["status"], res["reason"] = "review", gpu_note
                elif match["issues"]:
                    res["status"], res["reason"] = "review", "권고문 표에 모순이 있어 자동 판정하지 않습니다: " + match["issues"][0]
                elif not fx:
                    res["status"], res["reason"] = "affected", f"영향 범위({scope_text(match['scope'])})에 해당하며 패치 버전 정보가 없습니다."
                elif vcmp(version, min(fx, key=vparts)) < 0:
                    res["status"], res["reason"] = "affected", f"{version}은(는) 영향 범위({scope_text(match['scope'])})이며 패치 버전 {res['target']} 미만입니다."
                elif vcmp(version, max(fx, key=vparts)) >= 0:
                    res["status"], res["reason"] = "patched", f"{version} ≥ 패치 버전 {res['target']}"
                else:
                    res["status"], res["reason"] = "review", f"패치 버전이 여러 개({res['target']})여서 하위 계열 확인이 필요합니다."
            else:
                all_fixed = [f for x in arows for f in x["fixed"]]
                his = [x["scope"]["hi"] for x in arows if x["scope"]["hi"]] + all_fixed
                los = [x["scope"]["lo"] for x in arows if x["scope"]["lo"]]
                same_line = [f for x in arows for f in x["fixed"] if ncomponents(f) >= 2
                             and prefix(version, ncomponents(f) - 1) == prefix(f, ncomponents(f) - 1)]
                # NVIDIA rows start at their driver branch (R580 → 580): the highest branch at or below the
                # version is the one it belongs to.
                # On Linux the version starts with its branch (580.173.02); Windows numbers run past it (R580 → 582.78).
                branch = max((x["scope"]["lo"] for x in arows if x["scope"]["lo"] and vcmp(version, x["scope"]["lo"]) >= 0),
                             key=vparts, default=None) if key.startswith("nvidia-driver") else None
                if branch and key == "nvidia-driver-linux" and version.split(".")[0] != branch:
                    branch = None
                branch_fixed = [f for x in arows if branch and x["scope"]["lo"] == branch for f in x["fixed"]]
                if branch_fixed and all(vcmp(version, f) >= 0 for f in branch_fixed):
                    res["status"], res["target"] = "patched", ", ".join(dict.fromkeys(branch_fixed))
                    res["reason"] = f"{version} ≥ R{branch} 계열 해결 버전 {res['target']}"
                elif same_line and all(vcmp(version, f) >= 0 for f in same_line):
                    res["status"], res["target"] = "patched", ", ".join(same_line)
                    res["reason"] = f"{version} ≥ 같은 계열 패치 버전 {res['target']}"
                elif his and all(vcmp(version, h) >= 0 for h in his):
                    res["status"], res["reason"] = "not_affected", f"{version}은(는) 권고문의 모든 영향 범위·패치 버전보다 높습니다."
                elif los and all(vcmp(version, lo) < 0 for lo in los) and not any(x["scope"]["lo"] is None for x in arows):
                    res["status"] = "affected"
                    res["target"] = max(all_fixed, key=vparts) if all_fixed else ""
                    res["reason"] = (f"{version}은(는) 권고문에 수정 버전이 없는 이전 계열입니다. 지원 종료 계열일 수 있으므로 "
                                     f"지원 계열의 최신 버전({res['target'] or '공급사 확인'})으로 업데이트가 필요합니다.")
                else:
                    res["status"], res["reason"] = "review", f"{version}이(가) 권고문 표의 어느 계열에도 해당하지 않습니다."
            if by_name:
                res["product_label"] = product.get("label") or asset.get("name", "")
                res["match"] = asset["match"]
                res["product_index"] = index
                res["manager"] = (asset.get("detail") or {}).get("manager", "")
                res["reason"] = f"[이름 일치: {asset.get('name', '')}] " + res["reason"]
                if asset["match"] == "partial" and res["status"] != "review":
                    res["reason"] += (f" 버전 기준으로는 '{STATUS_LABELS[res['status']]}'이지만 이름이 일부만 일치해 "
                                      "같은 제품인지(예: 다른 제품의 연동 라이브러리) 확인이 필요합니다.")
                    res["status"] = "review"
            if res["distro"] and res["status"] == "affected":
                res["status"] = "review"
                res["reason"] += (" 단, Windows에 포함된 OpenSSH는 Windows 업데이트로 수정이 반영되어도 버전 번호가 그대로일 수 있어 "
                                  "Microsoft 보안 공지 확인이 필요합니다." if (asset.get("detail") or {}).get("manager") == "windows" else
                                  " 단, 배포판 패키지는 버전 번호를 올리지 않고 보안 수정을 반영(backport)할 수 있어 배포판 보안 공지 확인이 필요합니다.")
            res["plan"] = action_plan(res, asset, advisory)
            results.append(res)
    results += missing_windows_data(advisory, assets, results)
    order = {"affected": 0, "review": 1, "patched": 2, "not_affected": 3}
    return sorted(results, key=lambda r: (order[r["status"]], r["product"], r["asset"]))


# Products judged from data only the newer Windows collection command records.
WINDOWS_DATA = {"dotnet-aspnet": ".NET Framework·IIS(netfx 줄)", "windows": "Windows 빌드(winos 줄)"}


def missing_windows_data(advisory, assets, results):
    """Imported Windows systems without the data a Windows-only product needs. Without these rows an old list
    would make the advisory read '해당 0건', as if the system were safe."""
    hosts = {}
    for a in assets:
        d = a.get("detail") or {}
        if a.get("source") == "import" and d.get("manager") == "windows" and d.get("host"):
            hosts.setdefault(d["host"], set()).add(a.get("key"))
    out = []
    for product in advisory.get("products", []):
        key = product.get("key")
        if key not in WINDOWS_DATA:
            continue
        label = product.get("label") or KNOWN_PRODUCTS[key][0]
        for host, keys in sorted(hosts.items()):
            if key in keys:
                continue
            out.append({"asset_id": f"import-missing-{key}-{host}", "asset": "", "location": f"{host} · 수집 정보 없음",
                        "product": key, "product_label": label, "cves": product.get("cves", []), "version": "",
                        "source": "import", "distro": False, "target": "", "status": "review",
                        "reason": f"이 시스템의 목록에 {WINDOWS_DATA[key]} 정보가 없어 판정하지 못했습니다. "
                                  "이전 수집 명령으로 만든 목록입니다.",
                        "plan": [f"[{host}] 보안권고 대응 화면을 새로고침한 뒤 Windows Server 수집 명령을 다시 복사해 실행",
                                 "새 목록을 올리고 [등록 자산으로만 판정]"]})
    return out


def action_plan(res, asset, advisory):
    """Suggested, human-executed steps. Sentinel never runs them."""
    if res["status"] in ("patched", "not_affected"):
        return []
    target = res["target"] or "공급사가 안내하는 최신 보안 버전"
    detail = asset.get("detail") or {}
    cves = res["cves"][:3]
    steps = []
    if asset.get("source") == "docker":
        image, container = detail.get("image", ""), detail.get("container", "")
        steps += [f"새 이미지 받기: docker pull {image}",
                  f"이미지 버전이 {target} 이상인지 확인: docker image inspect {image} --format '{{{{range .Config.Env}}}}{{{{println .}}}}{{{{end}}}}'",
                  "데이터 백업" + (f": docker exec {container} pg_dumpall -U <DB 사용자> | gzip > backup.sql.gz"
                                  if res["product"] == "postgresql" else ": 컨테이너 볼륨과 설정을 백업"),
                  (f"컨테이너 교체: cd {detail['compose_dir']} && docker compose up -d --no-deps {detail['compose_service']}"
                   if detail.get("compose_dir") and detail.get("compose_service") else
                   f"컨테이너를 새 이미지로 다시 생성: {container}"),
                  "이미지 태그가 특정 이전 버전으로 고정되어 있으면 compose 파일의 태그를 패치 버전으로 바꾸세요.",
                  "교체 후 Sentinel에서 [다시 판정]으로 버전을 재확인"]
    elif res["product"].startswith("nvidia-driver"):
        steps += nvidia_plan(res, asset, detail, target)
    elif asset.get("source") == "import" and detail.get("manager") == "windows":
        steps += windows_plan(res, detail, target, cves)
    elif asset.get("source") in ("local", "import") and asset.get("distro"):
        pkg = detail.get("package", "")
        rpm = detail.get("manager") == "rpm"
        where = f"[{detail['host']}] " if asset.get("source") == "import" and detail.get("host") else ""
        links = (" · ".join(f"https://access.redhat.com/security/cve/{c}" for c in cves) if rpm else
                 " · ".join(f"https://ubuntu.com/security/{c} / https://security-tracker.debian.org/tracker/{c}" for c in cves))
        steps += ["배포판 보안 공지에서 이 CVE의 수정 패키지 버전 확인: " + links]
        if res["product"] == "linux-kernel":
            steps += [where + ("커널 업데이트: sudo dnf update kernel" if rpm else
                               "커널 업데이트: sudo apt-get update && sudo apt-get install --only-upgrade 'linux-image-*' 'linux-modules-*'"),
                      where + "재부팅 일정 수립 후 sudo reboot (재부팅 전에는 이전 커널이 계속 사용됩니다)",
                      where + "재부팅 후 uname -r로 커널 버전 확인"]
        elif pkg:
            steps += [where + (f"패키지 업데이트: sudo dnf update {pkg}" if rpm else
                               f"패키지 업데이트: sudo apt-get update && sudo apt-get install --only-upgrade {pkg}"),
                      where + (f"설치 버전 확인: rpm -q {pkg}" if rpm else f"설치 버전 확인: dpkg-query -W {pkg}")]
        steps.append("업데이트 후 패키지 목록을 다시 받아 업로드하고 [등록 자산으로만 판정]" if where else
                     "업데이트 후 Sentinel에서 [다시 판정]")
    elif asset.get("source") == "local":
        steps += [f"공식 배포처에서 {target} 이상 설치", "설치 후 Sentinel에서 [다시 판정]"]
    elif asset.get("source") == "import":
        pkg = f"{detail['package']}을(를) " if detail.get("package") else ""
        steps += [f"[{detail.get('host', '')}] {pkg}{target} 이상으로 업데이트",
                  "업데이트 후 패키지 목록을 다시 받아 업로드하고 [등록 자산으로만 판정]"]
    else:
        steps += [f"공급사 보안 업데이트 적용: {target} 이상",
                  "업데이트 전 설정 백업과 점검 시간(서비스 중단) 확보",
                  "적용 후 자산 목록의 버전을 갱신하고 [다시 판정]"]
    refs = [r["url"] for r in advisory.get("references", []) if not r["cves"] or set(r["cves"]) & set(res["cves"])]
    if refs:
        steps.append("참고: " + " ".join(refs[:3]))
    return steps


def nvidia_plan(res, asset, detail, target):
    """GPU driver update steps. The driver replaces a kernel module, so a reboot is part of the plan."""
    where = f"[{detail['host']}] " if detail.get("host") else ""
    again = ("업데이트 후 수집 명령으로 목록을 다시 받아 업로드하고 [등록 자산으로만 판정]" if asset.get("source") == "import"
             else "업데이트 후 Sentinel에서 [다시 판정]")
    gpu = f" ({detail['gpu']})" if detail.get("gpu") else ""
    if res["product"] == "nvidia-driver-windows":
        return [where + f"NVIDIA 드라이버{gpu}를 {target} 이상으로 설치 (https://www.nvidia.com/Download/index.aspx "
                        "또는 서버 제조사 제공 드라이버)",
                "GPU를 쓰는 서비스의 점검 시간을 잡고, 설치 후 재부팅",
                where + "재부팅 후 버전 확인: nvidia-smi", again]
    pkg = detail.get("package", "")
    rpm = detail.get("manager") == "rpm"
    steps = ["GPU를 쓰는 서비스(컨테이너 포함)의 점검 시간 확보: 드라이버 교체 중에는 GPU를 쓸 수 없습니다"]
    if pkg:
        steps += [where + (f"드라이버 업데이트: sudo dnf update {pkg}" if rpm else
                           f"드라이버 업데이트: sudo apt-get update && sudo apt-get install --only-upgrade {pkg}"),
                  f"저장소에 {target} 이상이 아직 없으면 배포판·NVIDIA(CUDA) 저장소의 공지를 확인하세요."]
    else:
        steps.append(where + f"NVIDIA 드라이버{gpu}를 {target} 이상으로 업데이트 (설치한 방식: 배포판 패키지·NVIDIA 설치 파일·CUDA 저장소)")
    return steps + [where + "재부팅 (재부팅 전에는 이전 드라이버 모듈이 계속 사용됩니다)",
                    where + "재부팅 후 버전 확인: nvidia-smi --query-gpu=name,driver_version --format=csv", again]


def windows_plan(res, detail, target, cves):
    """Steps for a Windows server asset: the program that ships the component is what gets updated."""
    where = f"[{detail.get('host', '')}] "
    kind = detail.get("kind")
    if kind == "winos":
        msrc = " · ".join(f"https://msrc.microsoft.com/update-guide/vulnerability/{c}" for c in cves)
        return [where + f"Windows 업데이트(또는 WSUS)로 누적 업데이트를 적용해 빌드를 {target} 이상으로 올리기",
                "Microsoft 보안 업데이트 가이드에서 버전별 KB 확인: " + msrc,
                where + "적용 후 재부팅 (재부팅 전에는 이전 빌드가 실행됩니다)",
                where + "빌드 확인: winver 또는 (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').UBR",
                "업데이트 후 PowerShell 수집 명령으로 목록을 다시 받아 업로드하고 [등록 자산으로만 판정]"]
    if kind == "netfx":
        msrc = " · ".join(f"https://msrc.microsoft.com/update-guide/vulnerability/{c}" for c in cves)
        if res["target"] == "지원 OS로 업그레이드":
            return [where + f"{detail.get('os', 'Windows Server')}은(는) 보안 업데이트가 제공되지 않습니다. 지원되는 Windows Server로 이전 계획 수립",
                    "이전 전까지 웹 방화벽(WAF) 차단정책을 적용하고 IIS의 외부 노출을 최소화",
                    "참고: " + msrc]
        fw = "$env:windir\\Microsoft.NET\\Framework64\\" + detail.get("file", "v4.0.30319\\System.Web.dll")
        return [where + f"Windows 업데이트(또는 WSUS)로 .NET Framework 보안 업데이트를 적용해 System.Web.dll을 {target} 이상으로 올리기",
                "Microsoft 보안 업데이트 가이드에서 OS·.NET 조합별 KB 확인: " + msrc,
                where + "적용 후 재부팅 (최소한 iisreset으로 IIS 재시작)",
                where + f"파일 버전 확인: (Get-Item \"{fw}\").VersionInfo.FileVersion",
                "업데이트 후 PowerShell 수집 명령으로 목록을 다시 받아 업로드하고 [등록 자산으로만 판정]"]
    if kind == "dll":
        path = detail.get("path", "").replace("'", "''")
        steps = [where + f"OpenSSL을 포함한 프로그램 '{detail.get('program', '')}'의 공급사에 OpenSSL {target} 이상이 들어간 "
                         "업데이트가 있는지 확인하고 적용",
                 "DLL 파일만 직접 바꾸지 마세요. 프로그램이 다른 버전을 기대하면 동작이 멈출 수 있습니다. "
                 "공급사 업데이트가 없으면 공급사에 문의하고, 그동안 해당 기능의 외부 노출을 줄이세요.",
                 where + f"업데이트 후 파일 버전 확인: (Get-Item '{path}').VersionInfo.ProductVersion"]
    elif kind == "ssh":
        if detail.get("inbox"):
            steps = ["Microsoft 보안 업데이트 가이드에서 CVE 확인: "
                     + " · ".join(f"https://msrc.microsoft.com/update-guide/vulnerability/{c}" for c in cves),
                     where + "Windows 업데이트(누적 업데이트)를 적용하고 재부팅"]
        else:
            steps = [where + f"Win32-OpenSSH를 {target} 이상으로 업데이트 (https://github.com/PowerShell/Win32-OpenSSH/releases)"]
        steps.append(where + "업데이트 후 버전 확인: ssh -V")
    else:
        name = detail.get("display_name", res["product_label"])
        steps = [where + f"'{name}'을(를) 공급사 설치 파일로 {target} 이상 업데이트",
                 where + "업데이트 후 '설정 → 앱' 또는 PowerShell 수집 명령으로 버전 확인"]
    return steps + ["업데이트 후 PowerShell 수집 명령으로 목록을 다시 받아 업로드하고 [등록 자산으로만 판정]"]


def summarize(results, statuses):
    counts = {k: 0 for k in STATUS_LABELS}
    for r in results:
        counts[r["status"]] += 1
    done = sum(1 for r in results if r["status"] in ("affected", "review")
               and (statuses.get(result_key(r)) or {}).get("status") in ("done", "exception"))
    open_items = counts["affected"] + counts["review"] - done
    return {**counts, "done": done, "open": max(open_items, 0)}


def result_key(r):
    return f"{r['asset_id']}|{r['product']}"


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()
