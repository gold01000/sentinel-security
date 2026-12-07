"""Reviewed playbooks and their deterministic, bounded executors."""

UPSTREAM_COMMIT = "54a798831d2266a3ca61ce68a7acb80b81160d57"
SPECS = [
    ("implementing-semgrep-for-custom-sast-rules", "Semgrep SAST", "source", "semgrep", "코드 패턴과 데이터 흐름 검사"),
    ("implementing-secret-scanning-with-gitleaks", "Gitleaks 비밀정보", "source", "gitleaks", "현재 파일과 Git 이력의 인증정보 검사"),
    ("scanning-iac-and-images-with-trivy", "Trivy 의존성·설정", "source", "trivy", "패키지 취약점·배포 설정·비밀정보 검사"),
    ("detecting-dependency-confusion", "의존성 혼동", "source", "builtin", "공개·사설 패키지 출처와 네임스페이스 설정 검사"),
    ("detecting-typosquatting-packages", "타이포스쿼팅 패키지", "source", "builtin", "npm·PyPI 의존성 이름의 오타·유사 패키지 후보 검사"),
    ("detecting-malicious-npm-packages", "악성 npm 패키지 후보", "source", "builtin", "npm 설치 스크립트·난독화·정보 유출 패턴 검사"),
    ("integrating-dast-with-owasp-zap-in-pipeline", "ZAP 웹 스캔", "web", "zap", "기본 수동 분석 또는 선택한 능동 검사"),
    ("testing-api-authentication-weaknesses", "API 인증", "web", "builtin", "인증 필수 API와 JWT 구성 검사"),
    ("testing-api-for-broken-object-level-authorization", "객체 권한 · BOLA", "web", "builtin", "테스트 사용자 간 객체 조회 권한 비교"),
    ("detecting-broken-object-property-level-authorization", "필드 권한 · BOPLA", "web", "builtin", "허용 필드와 실제 API 응답 비교"),
    ("exploiting-broken-function-level-authorization", "기능 권한 · BFLA", "web", "builtin", "관리자 전용 API의 일반 사용자 접근 검사"),
    ("performing-security-headers-audit", "보안 헤더·쿠키", "web", "builtin", "CSP·HSTS·프레임 보호·쿠키 속성 검사"),
    ("testing-cors-misconfiguration", "CORS", "web", "builtin", "외부 Origin과 인증 응답의 접근 정책 검사"),
    ("performing-web-application-penetration-test", "웹 침투테스트 종합", "web", "builtin", "OWASP WSTG 기반 공격표면·폼·기술정보·클라이언트 진입점 검사"),
    ("testing-api-security-with-owasp-top-10", "OWASP API Top 10", "web", "builtin", "지정 API의 인증·자원 제한·오류 노출·응답 크기 검사"),
    ("testing-for-sensitive-data-exposure", "민감정보 노출", "privacy", "builtin", "파일·JS·API 응답의 개인정보와 비밀정보 검사"),
    ("auditing-mcp-servers-for-tool-poisoning", "MCP 서버·도구 오염", "ai", "builtin", "MCP 설정·도구 설명·명령 고정·비밀정보 전달 검사"),
    ("securing-agentic-ai-tool-invocation", "에이전트 도구 호출 통제", "ai", "builtin", "도구 허용 목록·인자 검증·승인·감사 로그 검사"),
    ("performing-web-application-vulnerability-triage", "결과 검토·우선순위", "shared", "builtin", "중복 제거·우선순위 정리·LLM 검토"),
    ("auditing-single-file-web-tools", "단일 HTML·JS 도구 점검", "source", "builtin",
     "내장 라이브러리 취약 버전·숨겨진 코드·외부 통신·클라이언트 잠금·암호화 구현 검사",
     "https://github.com/RetireJS/retire.js"),
    ("auditing-exposed-ai-endpoints", "AI·MCP 노출", "ai", "builtin", "화면에 노출된 AI 키·시스템 지시문과 인증 없는 AI·MCP 접속점 검사",
     "https://modelcontextprotocol.io/specification"),
    ("checking-development-security-rules", "개발 보안수칙", "policy", "builtin",
     "출처·라이선스, 중요정보 저장, 외부 전송, 정보 수집, 시스템 설정 변경, 보안프로그램 해제 검사", "#"),
]
WEB_AI, DEV_RULES = SPECS[20][0], SPECS[21][0]


def kinds(identifier, category):
    """Scan kinds that offer this check. Privacy and AI checks are part of the source and web scans."""
    if identifier == WEB_AI:
        return ["web"]
    return {"privacy": ["source", "web", "privacy"], "ai": ["source", "ai"], "policy": ["source"]}.get(category, [category])


# Specs with a sixth element are Sentinel-authored; the URL points at their signature data source.
CATALOG = [{"id": s[0], "name": s[1], "category": s[2], "engine": s[3], "description": s[4],
            "kinds": kinds(s[0], s[2]),
            "url": s[5] if len(s) > 5 else
            f"https://github.com/mukul975/Anthropic-Cybersecurity-Skills/tree/{UPSTREAM_COMMIT}/skills/{s[0]}"} for s in SPECS]
BY_ID = {s["id"]: s for s in CATALOG}
BY_ENGINE = {s["engine"]: s["id"] for s in CATALOG if s["engine"] != "builtin"}
DEPENDENCY_CONFUSION, TYPOSQUAT, MALICIOUS_NPM = [s["id"] for s in CATALOG[3:6]]
AUTH, BOLA, BOPLA, BFLA, HEADERS, CORS = [s["id"] for s in CATALOG[7:13]]
PENTEST, API_TOP10 = [s["id"] for s in CATALOG[13:15]]
PRIVACY = CATALOG[15]["id"]
MCP_AUDIT, AGENT_TOOLS = [s["id"] for s in CATALOG[16:18]]
TRIAGE = CATALOG[18]["id"]
CLIENT_BUNDLE = CATALOG[19]["id"]
