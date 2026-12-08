"""CWE·OWASP Top 10 mapping for findings (보안점검 안내서 [표준 매핑 규칙]).

Only mappings with a clear basis are given. Anything else stays empty and is shown as
'매핑 불확실' instead of an invented ID.
"""
import re

from .catalog import WEB_AI, BY_ENGINE, CLIENT_BUNDLE, DEPENDENCY_CONFUSION, DEV_RULES, MALICIOUS_NPM, MCP_AUDIT, PRIVACY, TYPOSQUAT

OWASP_2021 = {"A01": "Broken Access Control", "A02": "Cryptographic Failures", "A03": "Injection",
              "A04": "Insecure Design", "A05": "Security Misconfiguration", "A06": "Vulnerable and Outdated Components",
              "A07": "Identification and Authentication Failures", "A08": "Software and Data Integrity Failures",
              "A09": "Security Logging and Monitoring Failures", "A10": "Server-Side Request Forgery"}
# CWE → OWASP Top 10:2021 category, from the CWE lists OWASP publishes for each category.
CWE_OWASP = {
    **dict.fromkeys([22, 23, 35, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538, 540,
                     548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275], "A01"),
    **dict.fromkeys([261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340,
                     347, 523, 720, 757, 759, 760, 780, 818, 916, 1204], "A02"),
    **dict.fromkeys([20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 113, 116, 138, 184,
                     470, 471, 564, 610, 643, 644, 652, 917], "A03"),
    **dict.fromkeys([73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444, 451, 472,
                     501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807, 840, 841, 927, 1021,
                     1173], "A04"),
    **dict.fromkeys([2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174],
                    "A05"),
    **dict.fromkeys([937, 1035, 1104, 1395], "A06"),
    **dict.fromkeys([255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640, 798,
                     940, 1216], "A07"),
    **dict.fromkeys([345, 353, 426, 494, 502, 565, 784, 829, 830, 915], "A08"),
    **dict.fromkeys([117, 223, 532, 778], "A09"),
    918: "A10",
}
SECRET = (["CWE-798"], [])
VULNERABLE_COMPONENT = (["CWE-1395"], [])
SUPPLY_CHAIN = ([], ["A08"])
# (skill, rule or rule prefix ending in ':') → (CWE list, explicit OWASP list when the CWE has none)
RULES = {
    (BY_ENGINE["gitleaks"], "*"): SECRET,
    (PRIVACY, "EMAIL"): (["CWE-359"], []), (PRIVACY, "KR_PHONE"): (["CWE-359"], []),
    (PRIVACY, "KR_ID"): (["CWE-359"], []), (PRIVACY, "CREDIT_CARD"): (["CWE-359"], []),
    (DEPENDENCY_CONFUSION, "*"): ([], ["A08"]), (TYPOSQUAT, "*"): SUPPLY_CHAIN,
    (MALICIOUS_NPM, "*"): (["CWE-506"], ["A08"]),
    (MCP_AUDIT, "mcp-hardcoded-secret"): SECRET, (MCP_AUDIT, "mcp-plaintext-remote"): (["CWE-319"], []),
    (MCP_AUDIT, "mcp-tool-poisoning"): (["CWE-1427"], []), (MCP_AUDIT, "mcp-unpinned-package"): SUPPLY_CHAIN,
    (CLIENT_BUNDLE, "retire:"): VULNERABLE_COMPONENT, (CLIENT_BUNDLE, "osv:"): VULNERABLE_COMPONENT,
    (CLIENT_BUNDLE, "external-resource"): (["CWE-829"], []), (CLIENT_BUNDLE, "dynamic-code"): (["CWE-95"], []),
    (CLIENT_BUNDLE, "html-injection-sink"): (["CWE-79"], []), (CLIENT_BUNDLE, "document-write"): (["CWE-79"], []),
    (CLIENT_BUNDLE, "sensitive-storage"): (["CWE-922"], []), (CLIENT_BUNDLE, "client-side-lock"): (["CWE-602"], []),
    (CLIENT_BUNDLE, "pbkdf2-iterations"): (["CWE-916"], []), (CLIENT_BUNDLE, "static-iv"): (["CWE-329"], []),
    (CLIENT_BUNDLE, "weak-random"): (["CWE-338"], []), (CLIENT_BUNDLE, "weak-hash"): (["CWE-328"], []),
    (CLIENT_BUNDLE, "iframe-no-sandbox"): (["CWE-1021"], []),
    (WEB_AI, "ai-key-exposed"): SECRET,
    (DEV_RULES, "r1-download-run"): (["CWE-494"], []), (DEV_RULES, "r1-remote-model-code"): (["CWE-494"], []),
    (DEV_RULES, "r1-unsafe-model-load"): (["CWE-502"], []),
    (DEV_RULES, "r2-url-credential"): SECRET, (DEV_RULES, "r2-assigned-secret"): SECRET,
    (DEV_RULES, "r2-config-secret"): (["CWE-260"], []),
}
# The privacy check reports secret patterns by their Korean label; all are hard-coded credentials.
PRIVACY_SECRET_LABELS = {"AWS 접근 키", "GitHub 토큰", "Stripe 비밀키", "JWT 토큰", "개인키", "비밀정보 할당"}
CWE_RE = re.compile(r"CWE-(\d{1,5})", re.I)
OWASP_RE = re.compile(r"\b(A(?:0[1-9]|10)):(20\d\d)\b(?:\s*-\s*([^,;\]]+))?")
LEVELS = {"LOW": "낮음", "MEDIUM": "중간", "HIGH": "높음"}


def cwe_list(value):
    """Normalize a CWE value (string, list, 'CWE-89: name') to ['CWE-89', ...]."""
    items = value if isinstance(value, list) else [value]
    found = []
    for item in items:
        for match in CWE_RE.finditer(str(item or "")):
            cwe = "CWE-" + str(int(match.group(1)))
            if cwe not in found:
                found.append(cwe)
    return found[:5]


def owasp_list(value):
    """Normalize OWASP values to ['A03:2021 Injection', ...], keeping each year that is given."""
    items = value if isinstance(value, list) else [value]
    found = []
    for item in items:
        for code, year, name in OWASP_RE.findall(str(item or "")):
            label = f"{code}:{year} " + (name.strip() if name else OWASP_2021.get(code, "") if year == "2021" else "")
            if label.strip() not in found:
                found.append(label.strip())
    return found[:4]


def owasp_for(cwes):
    codes = []
    for cwe in cwes:
        code = CWE_OWASP.get(int(cwe.split("-")[1]))
        if code and code not in codes:
            codes.append(code)
    return [f"{code}:2021 {OWASP_2021[code]}" for code in codes]


def classify(skill, rule, title=""):
    """Return (cwe, owasp) for a built-in finding, or empty lists when no mapping is established."""
    rule = rule or ""
    entry = RULES.get((skill, rule)) or RULES.get((skill, "*"))
    if not entry and ":" in rule:
        entry = RULES.get((skill, rule.split(":", 1)[0] + ":"))
    if not entry and skill == PRIVACY and rule in PRIVACY_SECRET_LABELS:
        entry = SECRET
    if not entry:
        return [], []
    cwes, explicit = entry
    owasp = owasp_for(cwes) or [f"{code}:2021 {OWASP_2021[code]}" for code in explicit]
    return list(cwes), owasp


def severity_basis(likelihood=None, impact=None, confidence=None):
    """One-line basis for a scanner severity from rule metadata (Semgrep likelihood/impact/confidence)."""
    parts = [f"{name} {LEVELS.get(str(v).upper(), v)}" for name, v in
             (("악용 가능성", likelihood), ("영향", impact), ("규칙 신뢰도", confidence)) if v]
    if parts:
        return " · ".join(parts) + " (규칙 메타데이터)"
    return "스캐너 규칙 기본 심각도 · 공격 난이도·인증 필요 여부·영향 범위는 미확인"
