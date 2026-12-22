# Sentinel · 로컬 앱 보안 점검

소스코드 점검, 웹 점검, 보안권고 대응 세 메뉴로 구성된 한국어 웹앱입니다.
개인정보 노출과 AI·MCP 점검은 소스코드 점검과 웹 점검에 각각 포함됩니다.
Open WebUI를 통해 로컬 LLM의 검토 의견을 추가할 수 있습니다.
앱 실행에는 **Python 3.10 이상만 필요**하며, 웹 화면 빌드나 npm 설치는 필요하지 않습니다.

## 실행

다른 서버에 처음 설치할 때의 순서(관리자 생성, 서비스 등록, 스캐너 설치, LLM 설정)는 [INSTALL.md](INSTALL.md)에 정리했습니다.

```bash
cd sentinel-security   # 저장소를 받은 폴더
python3 run.py
```

서버는 기본적으로 `0.0.0.0:8787`에 바인딩됩니다. 같은 네트워크의 다른 PC에서는
`http://서버-IP:8787`로 접속하세요. 포트 변경: `python3 run.py --port 8790`.

로컬 접속만 허용하려면 `python3 run.py --host 127.0.0.1`로 실행합니다.
DNS 이름으로 접속할 때는 Host 검증을 위해 이름을 명시합니다.

### systemd 서비스

로그아웃과 터미널 종료 후에도 실행하고 부팅 시 자동 시작하려면 다음 설치 스크립트를 실행합니다.

```bash
chmod +x scripts/install_systemd_service.sh
./scripts/install_systemd_service.sh
```

서비스는 스크립트를 실행한 계정과 저장소 위치로 설치됩니다(`systemd/sentinel-security.service`는 틀이며
스크립트가 계정·경로를 채웁니다). 다른 계정으로 실행하려면 `SENTINEL_USER=<계정> ./scripts/install_systemd_service.sh`.

상태와 로그는 다음 명령으로 확인합니다.

```bash
sudo systemctl status sentinel-security
sudo journalctl -u sentinel-security -f
```

```bash
python3 run.py --allowed-host security.example.internal
```

### 로그인과 사용자 관리

모든 화면과 API는 로그인이 필요합니다. 처음 실행할 때는 서버에서 첫 관리자를 만드세요(서비스 실행 계정으로).

```bash
python3 scripts/manage_users.py create-admin admin --name "보안 관리자"   # 비밀번호를 화면에 표시하지 않고 입력
python3 scripts/manage_users.py list
python3 scripts/manage_users.py unlock admin              # 로그인 잠금 해제
python3 scripts/manage_users.py reset-password admin      # 비밀번호 분실 시(기존 로그인 즉시 종료)
```

그 뒤 사용자 추가·역할 변경·비활성화·임시 비밀번호 발급은 화면의 **사용자 관리**(관리자)에서 합니다.
임시 비밀번호로 로그인하면 먼저 비밀번호를 바꿔야 합니다.

| 역할 | 권한 |
|---|---|
| 열람자 | 점검 결과·보안권고·자산 조회, 점검 결과 질문, 보고서 내려받기 |
| 점검자 | 열람자 + 점검 실행·중지, 소스 업로드, 권고 등록·판정·조치 상태 기록, 자산 수집·등록 |
| 관리자 | 점검자 + 설정(LLM 연결), 사용자 관리, 감사 기록, 권고 삭제 |

- 비밀번호: scrypt 해시로 `.security-data/users.json`(0600)에 저장, 10자 이상·아이디 미포함.
- 로그인 보호: 같은 계정 5회 실패 시 15분 잠금, 같은 IP 15분 내 20회 실패 시 차단, 없는 아이디와 틀린 비밀번호는 같은 메시지.
- 세션: 메모리에만 보관(서버 재시작 시 다시 로그인), 60분 미사용 또는 12시간 경과 시 종료,
  `HttpOnly; SameSite=Strict` 쿠키와 세션별 CSRF 토큰. 역할 변경·비활성화·비밀번호 재설정 시 해당 사용자의 로그인 즉시 종료.
- 감사 기록: 로그인 성공·실패, 로그아웃, 비밀번호 변경, 사용자·설정 변경, 점검 시작·중지, 업로드, 권고·자산 변경을
  `.security-data/audit.jsonl`(0600, 5 MB마다 교체)에 남깁니다. 비밀번호·API 키·요청 본문은 기록하지 않습니다.
- 점검 작업과 권고문에는 실행·등록한 사용자가, 조치 상태에는 변경자가 기록되며 보고서 CSV에도 나옵니다.

**HTTPS 권장**: 이 앱은 HTTP로 동작하므로 비밀번호가 네트워크에 평문으로 지나갑니다. 같은 서버만 쓰는 경우가 아니면
HTTPS 리버스 프록시(nginx 등) 뒤에 두고 `python3 run.py --host 127.0.0.1 --secure-cookie`로 실행하세요.
인터넷 전체에 직접 공개하지 말고 방화벽·VPN으로 접근 가능한 네트워크를 제한하세요.

## 스캐너 설치

내장 API 권한·헤더·CORS·개인정보·공급망·AI/MCP 정적 검사는 바로 실행됩니다.
외부 스캐너가 없거나 실패하면 **미검사·실패**로 기록하며 안전하다고 판정하지 않습니다.

### Semgrep, Gitleaks, Trivy

```bash
python3 -m venv .venv
.venv/bin/pip install semgrep==1.177.0
python3 scripts/install_scanners.py
python3 run.py
```

설치 도우미는 Linux ARM64/x64용 Gitleaks 8.30.1, Trivy 0.73.0을
공식 GitHub 릴리스에서 받아 공개 SHA-256 체크섬을 검증한 뒤 `.security-data/bin`에 설치합니다.
전역 설치·sudo·원격 셸 스크립트 실행은 하지 않습니다.
앱은 `.security-data/bin`, `.venv/bin`, 시스템 PATH 순서로 도구를 찾습니다.

Semgrep은 `rules/semgrep.yaml`의 로컬 기본 규칙 8개(Python·JavaScript/TypeScript)에 더해,
설치된 경우 공개 규칙 [semgrep-rules](https://github.com/semgrep/semgrep-rules)의 보안 규칙을 함께 사용합니다.
점검 결과에는 언어별 검사 파일 수와 **규칙 없는 언어(미검사)**가 표시되며, 미검사 언어가 있으면 "일부 완료"로 기록합니다.
HTML 파일(`.html`·`.htm`·`.xhtml`, 최대 30 MB)은 `<script>` 블록과 Base64·gzip으로 내장된 코드를 꺼내 JavaScript 규칙으로 검사하고,
결과는 원본 HTML의 줄 번호로 표시합니다. 한 줄이 3,000자를 넘는 압축된 스크립트(내장 라이브러리)는 블록째 제외하며,
라이브러리 취약점은 단일 HTML·JS 도구 점검(retire.js·OSV)에서 확인합니다.
오픈소스 Semgrep은 한 파일 안의 데이터 흐름만 추적합니다.

### 점검 제외 경로 (소스코드 점검)

점검 대상 아래 **점검 제외 경로**에 줄마다 하나씩 입력하면 그 경로를 모든 검사(Semgrep·Gitleaks·Trivy·내장 검사·LLM 코드 구조 요약)에서 뺍니다.
시험 코드·예시 문서처럼 일부러 위험 패턴을 담은 폴더를 빼고 볼 때 씁니다(예: Sentinel 자체 점검은 `tests/`, `playbooks/`, `rules/`).

- 슬래시가 없는 이름(`tests/`, `*.min.js`)은 어느 깊이에서든 그 이름의 폴더·파일을, 슬래시가 있는 경로(`src/legacy`)는 프로젝트 최상위부터의
  경로를 뺍니다. 업로드한 폴더의 최상위 폴더 이름(`security/`)은 붙여도 되고 빼도 됩니다. 최대 50개, `..`·`*` 단독은 거부합니다.
- 각 검사는 제외 경로를 읽지 않고, 그래도 그 경로에서 나온 엔진 결과는 기록하지 않습니다. 제외한 경로와 뺀 결과 수는
  보고서 경고와 작업의 `exclude` 항목에 **미검사 범위**로 남습니다.
- 목록은 점검하는 사람이 정하며 이 브라우저에 기억합니다. 점검 대상 프로젝트 안의 파일(예: 무시 목록 파일)은 읽지 않습니다.
  점검받는 코드가 스스로 검사 범위를 줄일 수 없게 하기 위해서입니다.

### LLM 건별 판정 (소스코드 점검)

소스코드 점검에서 **로컬 LLM 분석 추가**를 선택하면, 전체 요약 전에 Semgrep 결과와 HTML·JS 코드 패턴 결과
(줄 번호가 있고 정보 등급이 아닌 것, 심각도 순 최대 40건)를 한 건씩 판정합니다.

- Sentinel이 점검 폴더 안의 해당 파일에서 지목된 행 ±25줄을 잘라 마스킹한 뒤(인증정보 형식·비밀번호 대입값·개인정보) 모델에 보냅니다.
  모델에는 도구를 주지 않으며, 점검 폴더 밖 경로·심볼릭 링크·내장 코드는 발췌하지 않습니다.
- 비밀정보(Gitleaks)·개인정보·의존성 결과는 원문 노출 위험이나 코드 맥락 부재 때문에 판정 대상에서 제외합니다.
- 판정은 보안점검 안내서의 다섯 가지 **확정 · 유력 · 정보 부족 · 취약점 아님 · 참고** 중 하나입니다.
  근거 행, 확인할 사실, 최소 수정 방향을 함께 표시하고, 확정·유력에는 심각도 근거(공격 난이도·인증 필요 여부·영향 범위)와
  확실한 경우에만 CWE를 붙입니다.
  판정 기준은 [Cloudflare security-audit skill](https://github.com/cloudflare/security-audit-skill)(MIT)의 원칙을 따릅니다:
  낮은 신뢰 입력 → 위험 지점 → 빠진 통제 → 구체적 피해를 코드에서 짚을 수 있어야 확정, 발췌 밖 사실에 달린 결론은 정보 부족.
- 판정받지 못한 발견은 결과 화면에 **판정 없음 N건**과 사유(판정 대상이 아닌 점검, 행 번호 없음, 한도 초과, 응답 오류 등)로 표시합니다.
- 모델 답변에서는 `verdict`가 있는 첫 JSON 객체를 읽습니다. 판정 JSON 앞뒤에 설명이나 다른 JSON이 붙어도 판정합니다.
- 판정은 참고 의견입니다. 스캐너 심각도를 바꾸거나 결과를 숨기지 않습니다. '취약점 아님'도 사람이 확인한 뒤 제외하세요.

### 표준 매핑과 심각도 근거

모든 발견에 `cwe`·`owasp`(OWASP Top 10) 필드와 `severity_basis`(심각도 근거 한 줄)가 붙습니다.

- Semgrep은 규칙 메타데이터의 CWE·OWASP와 악용 가능성·영향·규칙 신뢰도를 그대로 씁니다.
- Trivy 취약점은 제공된 CWE(없으면 CWE-1395)와 A06, 비밀정보 계열은 CWE-798처럼 근거가 분명한 것만 매핑합니다
  (`security_app/standards.py`).
- 근거가 없는 항목(개발 보안수칙의 정책 항목 등)은 **매핑 불확실**로 표시하고 번호를 만들지 않습니다.

### 전체 검토에 전달하는 코드 구조 요약

LLM 분석을 켜고 소스를 점검하면, 전체 검토 전에 정규식으로 만든 코드 구조 요약(`overview`)을 보고서에 저장하고 모델에 함께 보냅니다:
파일 구성·언어, 의존성 매니페스트, 진입점(라우트·CLI·예약 작업·웹훅), 민감 처리 위치(DB·명령 실행·파일·업로드·역직렬화·
템플릿·리다이렉트·외부 호출·암호화·로깅), 보안장치 위치(인증·인가, 입력 검증, CSRF, 요청 제한).
소스 원문은 보내지 않습니다. 요약에 없는 구조는 '미확인'으로 쓰도록 지시합니다.
프레임워크별 라우팅·미들웨어·설정 기반 인가는 누락될 수 있습니다.

### 점검 이력 보존과 업로드 소스 정리

- LLM에 보낸 모든 요청(건별 판정·전체 검토·결과 질문)의 마스킹된 메시지와 응답(추론 내용 포함), 오류를
  `.security-data/llm-logs/<작업 ID>.json`에 남깁니다. 결과 화면의 **LLM 대화 기록**으로 내려받을 수 있습니다.
- **설정 → 업로드 소스 보관 기간**(기본 7일)이 지난 ZIP·폴더 업로드를 서버 시작 시와 점검 종료 시 삭제합니다.
  0이면 점검이 끝나는 즉시, -1이면 자동 삭제하지 않습니다. 점검 결과와 LLM 대화 기록은 남습니다.
- Open WebUI 쪽 기록은 Sentinel이 지우지 않습니다. Open WebUI 설정에서 별도로 관리하세요.

### 개발 보안수칙 (소스코드 점검)

소스코드 점검 결과 위에 6개 항목(출처·라이선스·안전성, 중요정보 직접 저장, 승인되지 않은 외부 접속·전송, 정보 수집·저장,
파일 접근·시스템 설정 변경, 보안프로그램 우회·해제)별 결과가 나옵니다. 항목을 누르면 해당 발견만 보입니다.
Gitleaks·Trivy 등 다른 점검의 발견도 해당 항목에 합산합니다.

- 승인된 외부 서버는 **설정 → 승인된 외부 서버**에 등록하세요. 등록한 도메인과 하위 도메인은 표시하지 않습니다.
- "발견 없음"은 준수 확정이 아닙니다. 업무 목적에 맞는 기능인지는 담당자가 확인해야 합니다.
- npm 이외 패키지의 라이선스, 난독화 코드, 변수로 조립한 명령·주소는 찾지 못합니다.

### 점검 결과 질문

점검이 끝나면 점검 결과의 **결과에 대해 질문** 또는 발견 항목 상세의 **이 항목 질문하기**로 로컬 LLM에 물을 수 있습니다.
모델에는 마스킹한 점검 결과(발견 최대 60건)와 질문만 보내며 도구는 주지 않습니다. 대화 내용은 서버에 저장하지 않고,
감사 기록에는 질문한 사용자와 점검 번호만 남깁니다.

### 규칙 데이터 설치 (Semgrep 공개 규칙 · OSV 색인)

```bash
.venv/bin/python scripts/install_rules.py          # 둘 다
.venv/bin/python scripts/install_rules.py osv      # OSV만 갱신 (주기적 실행 권장)
```

- **Semgrep 공개 규칙**: 고정 커밋에서 내려받아 보안 범주·신뢰도 HIGH/MEDIUM 규칙만 골라
  `.security-data/rules/semgrep/`에 설치합니다(현재 약 500개: Python, JS/TS, Java, Go, Ruby, C#, PHP, Scala, Kotlin, Rust 등).
  Semgrep Rules License v1.0은 **내부 업무 목적 사용만 허용하고 재배포를 금지**하므로 Git 저장소에 넣지 않습니다.
  설정 파일(Terraform·YAML·Dockerfile)은 Trivy가, 비밀정보는 Gitleaks가 담당하므로 제외합니다.
  Semgrep Pro 전용 언어(Apex)와 AI API 사용 권장사항(`ai-best-practices`)도 제외합니다.
  `--include-low`를 주면 LOW 신뢰도 규칙도 넣습니다(오탐 증가).
- **OSV 색인**: OSV.dev npm 취약점 데이터(약 200 MB)를 내려받아 악성 패키지(MAL-)·철회 항목을 뺀
  압축 색인(약 2 MB)을 `.security-data/rules/osv/npm-index.json`에 만듭니다. 점검 중에는 외부 통신을 하지 않습니다.
  폐쇄망은 외부에서 받은 `all.zip`을 반입해 `--osv-zip 경로`로 색인을 만드세요.
  매일 갱신 예시(crontab, 실패 시 기존 색인 유지):
  `30 4 * * * cd /path/to/security && flock -n .security-data/logs/osv.lock .venv/bin/python scripts/install_rules.py osv > .security-data/logs/osv-update.log 2>&1`
Gitleaks 기본 규칙은 `rules/gitleaks.toml`에서 확장합니다. Trivy는 취약점·설정·비밀정보 검사를 모두 실행합니다.
Trivy의 첫 실행은 취약점 DB와 정책 번들을 내려받을 수 있습니다. 폐쇄망에서는 공식 절차에 따라 캐시를 준비하세요.

### ZAP

Docker Compose로 ZAP 데몬을 실행하고 앱이 로컬 API로 연동합니다. API는 기본적으로 호스트의 127.0.0.1:8090에만 열리며 API 키가 필요합니다.

1. 환경 파일을 만들고 ZAP_API_KEY를 충분히 긴 임의 값으로 바꿉니다.
2. ZAP 컨테이너를 시작하고 health 상태를 확인합니다.
3. 같은 API 키와 URL을 환경변수로 지정해 Sentinel을 시작합니다.

    cp .env.zap.example .env
    docker compose up -d zap
    docker compose ps
    python3 run.py --port 8787

`run.py`는 프로젝트의 `.env`에서 `ZAP_API_KEY`, `ZAP_PORT`, `ZAP_BASE_URL`을 자동으로 읽습니다.
`ZAP_BASE_URL`이 없으면 `http://127.0.0.1:${ZAP_PORT}`를 사용하므로 별도 export가 필요하지 않습니다.

종료할 때는 docker compose down을 사용합니다. ZAP 데이터를 함께 초기화하려면 docker compose down -v를 실행합니다.

기본 검사는 Spider와 수동 분석을 실행합니다. 웹 화면에서 **ZAP 능동 검사 실행**을 선택하면 실제 공격 페이로드를 보내는 능동 검사를 추가하므로 권한 있는 테스트 환경에서만 사용하세요. 사이트 인증을 설정하면 사용자 A로 먼저 로그인하고 세션 쿠키 또는 Bearer 토큰을 ZAP 요청에 적용해 인증 후 화면을 검사합니다. 여러 작업의 인증정보가 섞이지 않도록 인증 ZAP 검사는 한 번에 하나씩 실행하고 매번 새 ZAP 세션을 사용합니다.

ZAP 컨테이너에서 대상 사이트로 접근할 수 있어야 합니다. 대상이 이 Docker 호스트에서 실행 중이면 127.0.0.1 대신 호스트의 LAN 주소를 사용하는 것이 가장 단순합니다. Compose에는 Linux용 host.docker.internal 매핑도 포함되어 있습니다.

## 사용 순서

1. **설정**에서 API 형식(Open WebUI 또는 OpenAI 호환)을 고르고 기본 URL과 API 키를 입력합니다.
2. **연결 확인·모델 불러오기**로 `/api/models`를 조회하고 모델을 선택합니다. 모델 ID 직접 입력도 가능합니다.
3. LLM 분석을 활성화하고 기본 프로젝트 이름과 사이트 URL을 저장합니다.
4. 소스코드 점검이나 웹 점검에서 대상과 검사 항목을 선택해 점검합니다. 각 화면에서 대상을 변경할 수도 있습니다.
5. 발견 항목의 근거·수정 방향과 미검사 범위를 확인하고 JSON 보고서를 내려받습니다.

Open WebUI 주소는 `http://localhost:3000`처럼 입력하세요.
LLM 분석은 `/api/chat/completions`를 비스트리밍 방식으로 호출합니다.
Open WebUI API 키 활성화·모델 접근 권한이 필요합니다. API 키 빈칸은 기존 값을 유지하며 삭제는 별도 체크박스로 지정합니다.
모델에 입력하는 결과는 최대 60건이며 보고서에는 실제 전달 개수를 표시합니다.
설정이 로컬 주소여도 Open WebUI의 선택 모델이 외부 제공자에 연결되어 있으면 해당 제공자로 전송될 수 있습니다.

**OpenAI 호환 API**(Clova Studio Gov, vLLM 직접 연결 등)를 고르면 기본 URL에 버전 경로까지 넣습니다
(OpenAI SDK의 `base_url`과 같음, 예: `https://api.clovastudio.go.kr/api/v1`). Sentinel은 그 뒤에
`/chat/completions`와 `/models`를 붙여 `Authorization: Bearer <API 키>`로 호출합니다.

- 모델 목록 API가 없는 서비스는 모델 ID를 직접 입력하세요.
- 응답의 `reasoning`(Clova·vLLM) 또는 `reasoning_content` 필드는 LLM 대화 기록에만 남깁니다.
- 오류 응답의 `error.message`는 화면 오류 문구에 덧붙여 보여 줍니다.
- Sentinel은 시스템 프록시 설정을 쓰지 않고 직접 접속합니다. 외부 서비스라면 이 서버에서 해당 주소의 DNS와 HTTPS 접속이 되어야 합니다.
- 외부 서비스로 바꾸면 마스킹한 점검 결과와 보안권고 판정·조치 현황(시스템 이름·버전 포함)이 그 서비스로 전송됩니다.

## 대상 선택과 API 권한 검사

소스코드는 브라우저에서 로컬 PC의 프로젝트 폴더 또는 ZIP 파일을 선택합니다. 운영 서버의 디렉터리와 내부 경로는 화면과 설정 API에 표시하지 않습니다.

폴더 업로드는 최대 5,000개 파일·전체 25 MB·개별 파일 20 MB입니다. ZIP은 최대 25 MB, 해제 크기 최대 100 MB, 항목 최대 5,000개입니다.
점검 엔진이 읽지 않는 폴더(`.git`, `.venv`, `venv`, `node_modules`, `vendor`, `__pycache__`, `.security-data`, `dist`, `build`)는 폴더 업로드(브라우저에서 먼저 거름)와 ZIP 모두 올리지 않으며, 위 개수·크기 제한도 이 폴더를 뺀 나머지로 셉니다. 건너뛴 파일 수는 업로드 상태에 표시합니다.
경로 탈출·중복 경로를 거부하며 ZIP의 심볼릭 링크·특수 파일·암호화 항목도 허용하지 않습니다. 업로드 파일은 점검용 전용 데이터 폴더에 보관합니다.
외부 스캐너는 신뢰하지 않은 소스의 빌드·설치 스크립트를 실행하지 않습니다.

API 권한 검사는 대상 사이트와 동일 출처의 `/`로 시작하는 경로만 받습니다.
리디렉션은 따라가지 않으며 기본 내장 검사는 GET만 사용합니다.

| 설정 | 용도 |
|---|---|
| 사용자 A 토큰 | 일반 사용자의 인증 정상 응답 및 제한된 권한 검사 |
| 사용자 B 토큰 | BOLA에서 지정 객체 소유자의 정상 응답 확보 |
| 인증 필수 API 경로 | 익명·A 요청 비교와 응답 필드 검사 |
| B 소유 비공개 객체 경로 | A/B 조회 결과 비교. 공개 객체는 지정하지 마세요 |
| 관리자 전용 GET API | A가 관리자 데이터에 접근하는지 검사 |
| 반환 가능한 필드 | A 역할의 응답 허용 목록. `data`, `data.id`처럼 부모·중첩 필드 포함 |

HTTP 200만으로 취약점을 확정하지 않으며 모든 결과를 검토 후보로 표시합니다.
내장 BOLA·BOPLA·BFLA는 조회만 검사합니다. 생성·수정·삭제, 토큰 변조, 경쟁 조건은 자동 실행하지 않습니다.
CORS는 단일 외부 Origin GET 검사이며 preflight·브라우저 실증은 미검사입니다.

## API 경로 자동 발견

웹·API 대상의 **사이트 인증·권한 검사 설정 → API 경로 자동 발견**에서 기준 페이지와 동일 출처 JavaScript를 분석합니다. 사이트 점검 권한 확인과 기존 사용자 A 인증 설정을 사용합니다.

발견한 경로와 출처 파일을 확인하고 체크한 뒤 **선택 경로를 인증 검사 목록에 추가**를 누르세요. 인증이 필요한 API인지 직접 확인한 후 기존 점검을 시작합니다. 발견한 API 경로는 탐색 과정에서 자동 호출하지 않습니다.

최대 HTML 5개, JS 20개, 후보 200개를 분석하며 인증 검사 목록에는 최대 30개를 추가합니다. 외부 출처·동적 경로 템플릿은 제외하고 쿼리 문자열은 제거합니다. `/api`, `/rest`, `/graphql` 경로의 정적 문자열이 대상이며 브라우저 실행·전체 사이트 크롤링·동적 URL 조합은 지원하지 않습니다. 리소스 실패와 제한에 따른 미분석 범위를 화면에 표시합니다.

## 개인정보 검사 범위

- 소스 파일: UTF-8 텍스트의 이메일·국내 휴대전화·주민/외국인등록번호 형식·Luhn 카드번호·비밀정보 패턴.
- 웹: 기준 URL과 입력한 주요 화면 최대 50개, 해당 화면에서 참조하는 동일 출처 JS 최대 20개, 지정한 API 응답의 위 패턴. 인증을 설정하면 같은 로그인 세션을 사용합니다.
- 웹 점검에서는 BOLA·BOPLA를 함께 선택해 접근 권한·반환 필드를 비교할 수 있습니다.
- 개인정보 발견과 실제 무단 노출은 구분해야 합니다. 예제·합성 데이터도 후보로 탐지될 수 있습니다.
- 한국어 이름·주소 NER, 전체 사이트 크롤링, 브라우저 저장소, PDF/OCR, 로그 수집 자동화는 현재 미지원입니다.
- 파일 최대 30 MB, 파일 수 최대 5,000개, 총 텍스트 최대 200 MB. 크기 제한 초과·바이너리·읽기 오류는 개수를 나눠 표시하고 부분 검사로 표시합니다.
- 카드번호 형식은 소수·지수 표기·식별자에 붙은 숫자를 제외합니다(압축된 라이브러리의 실수 상수 오탐 방지).
- `.git`, `node_modules`, `vendor`, 가상환경, `dist`, `build`, 앱 내부 데이터 폴더는 기본 제외합니다.
- 주민번호는 형식 기반이며 실제 발급·유효성까지 검증하지 않습니다.

## 보안권고 대응

KISA·NCSC 등에서 받은 보안권고문을 등록하면 영향 제품·버전을 추출하고, 이 서버와 등록 자산에 해당하는지
판정해 조치 계획과 이행 현황을 관리합니다. 왼쪽 메뉴의 **보안권고 대응**에서 사용합니다.

1. **권고문 등록**: 텍스트 PDF(HWP 변환본 포함), HWPX 또는 본문 붙여 넣기. PDF 추출에는 `pdftotext`(poppler-utils)가 필요합니다.
   HWPX는 표준 라이브러리로 읽고, 표를 PDF 레이아웃과 같은 열 정렬 텍스트로 바꿔 같은 규칙으로 추출합니다.
   이전 HWP(바이너리) 형식은 지원하지 않으니 한글에서 HWPX로 저장해 올리세요.
   배포 추적 워터마크(수신자 ID·IP·이름, 쪽 가장자리의 `이름 / 번호 /`)와 쪽 꼬리말은 제거하고 저장하며 원본 파일은 보관하지 않습니다.
2. **추출 결과 확인**: CVE·심각도·참고 URL·`제품 | 영향받는 버전 | 패치(수정·해결) 버전` 표를 규칙 기반으로 추출합니다.
   표는 목차 기호(❶·➋ 등)가 아니라 "영향받는 버전" 머리글이 있는 구역에서 찾습니다.
   보안동향(동향보고) 양식도 읽습니다: `□` 절, `'26. 12. 8.` 날짜, `영향/취약 버전 | 해결 버전` 머리글, 운영부서 대응방안의
   `○` 항목(권고문 조치사항). 제품명 소제목("가. GPU Display Driver
   (Linux)")은 CVE 번호가 없어도 구역으로 나눕니다.
   권고문 자체의 오류(제목·파일명 건수 불일치, 제품명 오타, 패치 버전이 영향 범위 안에 있는 표, 상한·패치 버전 불일치,
   한 칸의 복수 패치 버전)를 경고합니다. **사람이 원문과 대조해 확인 완료를 저장해야 판정할 수 있습니다.**
   제품이 하나도 추출·지정되지 않으면 확인 완료와 판정을 막습니다("해당 0건"이 영향 없음으로 오해되지 않도록).
3. **자산**: [이 서버·Docker 수집]은 고정된 조회 명령만 셸 없이 실행합니다
   (`dpkg-query`/`rpm`, `uname -r`, `git --version`, `nvidia-smi --query-gpu=name,driver_version`,
   `docker ps`, `docker inspect`의 이미지 환경변수·라벨).
   다른 서버는 그 서버에서 만든 **패키지 목록 파일**을 올립니다(아래). 네트워크 장비는 직접 등록하거나
   CSV(이름, 제품, 버전, 위치[, 배포판])로 가져옵니다.
4. **판정**: 해당 / 패치됨 / 해당 없음 / 확인 필요. 권고문 표에 모순이 있는 행, 목록에 없는 계열,
   복수 패치 버전, 배포판 패키지(Ubuntu·RHEL 등은 버전 번호를 올리지 않고 보안 수정을 역포팅할 수 있음)는
   자동으로 "해당"이라 단정하지 않고 확인 필요로 분류합니다.
   NVIDIA GPU 드라이버 권고는 아래 [NVIDIA GPU 드라이버](#nvidia-gpu-드라이버)를 참고하세요.
5. **조치**: 자산 종류별 조치 계획(이미지 교체·패키지 업데이트·재부팅·공급사 패치)을 제시합니다.
   **Sentinel은 명령을 실행하지 않습니다.** 조치 상태(조치 중·완료·예외)와 메모를 기록하고,
   다시 판정했을 때 패치가 확인되면 "재판정으로 확인"으로 자동 표시합니다. 이행 현황은 CSV로 내려받습니다.

### 다른 서버의 패키지 목록 가져오기

Sentinel은 다른 서버에 접속하지 않습니다. 점검할 서버에서 아래 명령으로 목록 파일을 만들어
**자산 → 다른 서버 패키지 목록 가져오기**에서 올린 뒤 권고문에서 [등록 자산으로만 판정]을 누릅니다.
명령은 패키지 목록만 읽으며 관리자 권한이 필요 없습니다.

```bash
# Ubuntu·Debian
{ echo "# host: $(hostname)"; echo "# kernel: $(uname -r)"; echo "# os: $(. /etc/os-release; echo "$PRETTY_NAME")"; echo "# manager: dpkg"; echo "# gpu: $(nvidia-smi --query-gpu=name,driver_version --format=csv,noheader 2>/dev/null | head -1)"; dpkg-query -W -f='${Package}\t${Version}\t${db:Status-Abbrev}\n'; } > packages-$(hostname).txt
# RHEL·Rocky·CentOS·Amazon Linux
{ echo "# host: $(hostname)"; echo "# kernel: $(uname -r)"; echo "# os: $(. /etc/os-release; echo "$PRETTY_NAME")"; echo "# manager: rpm"; echo "# gpu: $(nvidia-smi --query-gpu=name,driver_version --format=csv,noheader 2>/dev/null | head -1)"; rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\tii\n'; } > packages-$(hostname).txt
```

- `dpkg -l`, `rpm -qa` 기본 출력도 읽습니다(이 경우 커널은 판정하지 않음). 최대 8 MB, 서버 500대.
- dpkg 상태가 `ii`인 패키지만 설치된 것으로 봅니다(`rc` 등 제거된 패키지 제외).
- Sentinel이 아는 제품의 패키지만 자산이 됩니다. OpenSSL은 `openssl` 외에 `libssl3`·`libssl3t64`·`openssl-libs`도 인식합니다.
- 서버 이름은 입력값, 없으면 파일의 `# host:` 값을 씁니다. 같은 이름으로 다시 올리면 그 서버 목록을 교체하며
  자산 ID가 유지되어 조치 상태가 이어집니다. [이 서버·Docker 수집]은 가져온 서버를 건드리지 않습니다.
- 조치 계획에는 서버 이름을 붙이고 RHEL 계열이면 `dnf`와 Red Hat CVE 페이지를 안내합니다.
- 목록은 만든 시점 기준입니다. 업데이트 후에는 목록을 다시 받아 올리세요.

#### NVIDIA GPU 드라이버

- `R580 580.178.04 미만`은 "580 이상 580.178.04 미만"으로, vGPU 표의 `19.5 (580.159.03) 이하`는 괄호 안 드라이버 버전으로 읽습니다.
- 드라이버는 Linux·Windows를 다른 제품으로 판정합니다. 이 서버는 `nvidia-smi`로 실제 로드된 드라이버를,
  다른 Linux 서버는 목록 파일의 `# gpu:` 줄(없으면 `nvidia-driver-*` 패키지)을, Windows는 PowerShell 수집의 GPU 줄을 씁니다.
  Windows가 표시하는 `32.0.15.8278`은 NVIDIA 버전 `582.78`로 바꿉니다.
- 같은 계열(R580)이라도 제품군(GeForce / RTX·Quadro·NVS / Tesla)마다 해결 버전이 다르면 GPU 이름으로 제품군을 가립니다.
  GPU 이름을 모르면 "확인 필요"로 두고 제품군별 해결 버전을 보여 줍니다. Linux는 버전 앞자리가 계열 번호와 같아야 해당 계열로 봅니다.
- vGPU(Guest Driver·Virtual GPU Manager)는 가상화 환경별로 버전이 달라 자동 판정하지 않고 "확인 필요" 한 건으로 표시합니다.

#### Windows Server

Windows에는 통합 패키지 관리자가 없어서, 화면의 **Windows Server** PowerShell 명령을 붙여 넣어 실행하면
`packages-<컴퓨터 이름>.txt`에 다음 내용을 저장합니다. 관리자 권한은 필요 없으며, 권한이 없는 폴더는
오류 없이 건너뛰고 마지막 줄에 그 개수를 알려 줍니다. 관리자 PowerShell로 실행하면 더 많은 폴더를 확인합니다.

- 설치 프로그램 목록(레지스트리 Uninstall 키): Git, OpenSSL, PostgreSQL, MySQL, MariaDB, Tomcat, Node.js,
  Python, Jenkins, Redis를 표시 이름으로 인식합니다. Python은 표시 이름의 버전을 씁니다.
- Program Files 안의 OpenSSL DLL(`libssl*`, `libcrypto*`, `ssleay32`, `libeay32`) 파일 버전:
  프로그램에 포함된 OpenSSL을 폴더별 자산으로 등록하고 위치에 프로그램 이름을 적습니다.
  조치 계획은 DLL을 직접 바꾸지 말고 프로그램 공급사의 업데이트를 적용하도록 안내합니다.
  OpenSSL 1.x DLL의 파일 버전(`1.1.1.23`)은 문자 버전(`1.1.1w`)으로 바꿉니다.
  제품 버전과 파일 버전을 모두 받아 DLL 이름이 가리키는 계열(`libssl-1_1` → 1.1, `libssl-3` → 3,
  `ssleay32` → 1.0 이하)과 맞는 값을 씁니다. 둘 다 맞지 않으면(공급사가 자기 제품 버전을 적은 경우)
  판정에서 빼고 가져오기 결과에 'OpenSSL 버전을 확인할 수 없는 DLL'로 표시합니다.
- Windows 빌드: `CurrentVersion` 레지스트리의 빌드와 업데이트 수준(UBR, 예: `10.0.26100.10248`), 기능 업데이트(24H2),
  서버·클라이언트 구분. 'Windows 운영체제' 권고(`Windows 11 24H2 | 10.0.26100.10248 미만`)는 빌드 번호(세 번째 자리)가 같은
  행을 골라 UBR로 판정합니다. 표에 없는 빌드(Windows Server 빌드 미확인, 지원 종료 버전)는 '확인 필요'입니다.
  Server 2019·2025는 Windows 10 1809·11 24H2와 빌드가 같아 그 행으로 판정하고 근거에 밝힙니다.
  UBR이 없는 이전 목록은 판정하지 않으니 명령을 다시 실행하세요.
- .NET Framework: 4.x 릴리스(레지스트리 `NDP\v4\Full` Release → 4.8.1 등), ASP.NET `System.Web.dll` 파일 버전
  (`v2.0.50727` = .NET 3.5, `v4.0.30319` = 4.x), IIS(W3SVC) 서비스 상태,
  IIS 버전(`InetStp` MajorVersion·MinorVersion)과 ASP.NET 기능 설치 여부(`InetStp\Components`의 `ASPNET45`·`ASPNET`). '.NET Framework (ASP.NET)' 권고(예: IIS 원격 명령
  취약점 보안동향)는 OS(Server 연도)와 설치된 .NET 4.x 계열로 표의 행을 고르고 `System.Web.dll` 버전을 해결 버전과 비교합니다.
  같은 Server 2022라도 4.8.1이면 3.5의 해결 버전이 다릅니다. Server 2008/2012는 패치 미제공으로 '해당', IIS가 없거나
  IIS에 그 계열의 ASP.NET 기능이 없으면 '해당 없음'(공격 경로 없음), 표에 없는 클라이언트 Windows는 IIS가 있을 때만 '확인 필요'입니다.
  영향 버전 칸의 손 입력 오류(`4.8.48.13.0 미만`)는 경고하고 해결 버전으로 판정합니다.
- `ssh -V` 결과와 sshd 서비스 상태: Windows에 포함된 OpenSSH(`System32\OpenSSH`)는 Windows 업데이트로
  수정되어도 버전이 그대로일 수 있어, 영향 범위여도 '확인 필요'로 판정하고 Microsoft 보안 공지를 안내합니다.
- 다른 드라이브에 설치한 프로그램은 명령 첫 줄 `$dirs`에 폴더를 추가하세요.
- Windows 자체 보안 업데이트(KB), Docker Desktop, 압축 파일로 설치한 nginx·Apache·PHP는 판정하지 않습니다.
  이런 제품은 **자산 직접 등록**이나 CSV로 넣으세요.
- `>`로 저장해 UTF-16이 된 파일도 읽습니다.

영향 버전 표기: `19.2.0 이상, 19.2.8 미만`, `16.16 미만`(16 계열), `9.18`(9.18 계열), `9.16 이하`(9.16 계열과 그 이전).
권고문·자산은 `.security-data/advisories/`, `.security-data/assets.json`에 저장됩니다.
현재 미지원: 스캔 이미지 PDF(OCR), LLM 보조 추출, 배포판 보안 DB 연동, 원격 서버(SSH) 자동 수집.

## 자산보안관리

**자산보안관리** 화면은 보안권고 대응의 '다른 서버 패키지 목록 가져오기'로 추가한 시스템마다
보안권고문별 조치 현황을 모아 보여 줍니다(`GET /api/assets/posture`).

- **보유 시스템**: 가져온 서버 목록과 OS, 대상 제품 수, 미조치 권고 수를 보여 줍니다.
  시스템을 누르면 그 시스템의 권고문별 상태를 표로 봅니다.
- **권고문별 조치 현황**: 권고문 × 시스템 현황표입니다. 칸마다 미조치(조치 중 포함)·조치 완료·패치됨·
  해당 제품 없음·판정 전·추출 확인 필요 중 하나를 표시합니다. 칸을 누르면 판정 근거와 조치 상태를 바로 바꿀 수 있습니다.
- **재판정 필요**: 판정한 뒤에 그 시스템의 목록을 다시 가져온 칸입니다. 이전 목록 기준 결과를 그대로 보여 주므로
  **[전체 재판정]**(확인 완료한 모든 권고문을 등록 자산으로 다시 판정)을 누르세요.
- vGPU처럼 특정 시스템에 묶이지 않는 확인 항목은 '시스템과 무관한 확인 항목'으로 따로 표시합니다.
- 이 서버(Sentinel이 도는 서버)의 자동 수집 자산과 직접 등록한 자산은 시스템 목록에 넣지 않습니다.
  보안권고 대응 화면에서 확인하세요.

### 결과에 대해 LLM에 질문

보안권고 대응의 권고문 화면에서 **[결과에 대해 질문]**을, 자산보안관리 화면에서 **[현황에 대해 질문]**(시스템·칸을
선택했으면 그 대상으로 좁혀 질문)을 누르면 오른쪽에 질문 창이 열립니다. 설정에서 LLM 분석을 켜고 모델을 골라야 합니다.

- 질문 자료는 서버가 저장된 데이터로 만듭니다(`POST /api/advisories/<id>/chat`, `POST /api/assets/posture/chat`).
  권고문 질문에는 추출 결과·경고·조치사항, 시스템별 판정·조치 상태·메모(최대 150건), 원문 앞부분 8,000자가,
  현황 질문에는 보유 시스템, 권고문별 시스템 상태, 남은 조치 항목(최대 150건)과 선택한 대상의 항목이 들어갑니다.
- 열람자도 질문할 수 있습니다. LLM은 도구를 쓰지 않고 조치 상태를 바꾸지 않습니다. 대화는 브라우저에만 있고 새로고침하면 지워집니다.
- 주고받은 내용은 감사 로그(`advisory.chat`, `posture.chat`)와 `.security-data/llm-logs/adv-<id>.json`·`posture.json`에 남습니다.

## 단일 HTML·JS 도구 점검

라이브러리·글꼴·하위 화면까지 파일 하나에 담은 HTML 도구(AI로 만든 업무 도구 등)와 번들 JavaScript를
업무에 쓰기 전에 정적으로 점검합니다. 소스코드 점검 탭에서 폴더·ZIP·HTML 파일로 올리고 **단일 HTML·JS 도구 점검**을 선택하세요.
점검 대상 파일과 숨겨진 코드는 실행하지 않습니다.

| 검사 | 내용 |
|---|---|
| 숨겨진 코드 해제 | `<script type="text/plain">`·data URI·긴 base64 문자열의 base64·gzip·zlib 데이터를 풀어 함께 검사 (깊이 3, 개당 40 MB, 파일당 합계 200 MB) |
| 내장 라이브러리 취약 버전 | retire.js 시그니처와 라이선스 배너 주석(`/*! name v1.2.3`)으로 라이브러리·버전을 식별하고, retire.js DB와 OSV 오프라인 색인을 함께 대조해 CVE·수정 버전·임시 완화 방법 제시. PDF.js CVE-2024-4367은 `isEvalSupported:false` 설정 시 완화로 판정 |
| 외부 통신 | 외부 스크립트·스타일 로드와 SRI 누락, 외부 URL을 직접 넣은 fetch·XHR·WebSocket·sendBeacon 호출, 앱 코드의 외부 주소 |
| 위험 코드 | eval·new Function, 이스케이프 없는 innerHTML 템플릿, document.write, sandbox 없는 iframe |
| 업무 도구 특화 | 코드에 고정된 비밀번호 잠금 화면, localStorage의 서명·토큰 저장, PBKDF2 반복 횟수, 고정 IV, 보안 용도 Math.random, SHA-1·MD5 |

- 대상: `.html`, `.htm`, `.xhtml`, `.js`, `.mjs`, `.cjs` UTF-8 파일, 파일당 최대 30 MB, 합계 100 MB.
- 시그니처 매칭은 시간 제한(180초)이 있는 별도 Python 프로세스에서 실행합니다.
- 앱 코드 패턴 검사는 3,000자를 넘는 minified 줄을 라이브러리로 보고 제외합니다.
  minified 코드에서는 외부 URL을 직접 넣은 통신 호출만 찾습니다.
- 배너 주석 식별은 OSV에 등록된 npm 패키지 이름과 일치할 때만 사용하며, 이름만 같은 다른 라이브러리일 수 있어 신뢰도 중간으로 표시합니다.
- retire.js가 같은 CVE의 버전 범위를 알고 있으면 retire.js 판정을 우선합니다. OSV에 수정 버전이 없는 항목(npm 밖에서 수정본을 배포한 경우 등)은 결과에 따로 표시합니다.
- 버전 문자열을 지운 라이브러리, 직접 수정한 포크, 난독화 코드는 식별하지 못할 수 있습니다.
- 브라우저 실행과 실제 네트워크 요청 확인은 하지 않습니다. 결과는 모두 검토 후보입니다.

### 취약점 시그니처 갱신

`rules/retire/jsrepository-v4.json`은 retire.js 저장소의 특정 커밋을 그대로 넣은 파일입니다(Apache-2.0).
retire.js DB에 없는 SheetJS 등은 같은 형식의 `rules/retire/sentinel-extra.json`에서 보충합니다.
출처·커밋·SHA-256과 폐쇄망 갱신 절차는 `rules/retire/SOURCE.md`를 참고하세요.

## 20개 플레이북

웹 점검에는 OWASP WSTG 공격표면 검사와 OWASP API Top 10 읽기 전용 검사를 포함합니다. 기술정보·폼·리소스·클라이언트 진입점과 지정 API의 인증·자원 제한·오류 응답을 검사하며, 공격 페이로드는 명시적으로 선택한 ZAP 능동 검사에서만 전송합니다.

소스코드 점검의 공급망 검사는 의존성 혼동 설정, npm·PyPI 패키지 이름 유사도, npm 설치 스크립트와 lock 파일을 정적으로 분석합니다. 패키지를 다운로드·설치·실행하거나 공개 저장소의 namespace를 등록하지 않습니다.

단일 HTML·JS 도구 점검은 Sentinel이 직접 작성한 플레이북(`playbooks/auditing-single-file-web-tools`)이며, AI·MCP 노출 점검(`playbooks/auditing-exposed-ai-endpoints`)도 직접 작성했습니다. 나머지 19개는 공개 스킬 저장소의 원문입니다.

웹 점검의 AI·MCP 노출 점검은 화면·JavaScript에 노출된 AI 키와 시스템 지시문, 인증 없이 응답하는 AI 모델 목록(`/v1/models`, `/api/tags`)과 MCP 접속점(`/mcp`, `/sse`)을 GET으로만 확인합니다. 모델·도구 호출과 프롬프트 공격은 하지 않습니다.

소스코드 점검의 AI·MCP 점검은 업로드한 MCP 설정과 에이전트 소스에서 도구 설명 오염, 원격 평문 연결, 인증정보·버전 고정, 도구 허용 목록·인자 검증·사용자 승인·감사 로그 구현 흔적을 검사합니다. MCP 서버나 에이전트 도구를 실행하지 않으며 런타임 rug pull과 정책 우회는 별도 검증이 필요합니다.

원문·Apache-2.0 라이선스와 커밋 정보는 `playbooks/`에 포함했습니다.
설정 화면 아래 **스킬 출처 보기**에서 개별 저장소 링크를 확인할 수 있습니다.
원본의 보조 스크립트는 직접 실행하지 않습니다. 실제 동작은 `security_app/scanning.py`의 제한된 어댑터입니다.
LLM에는 선택 스킬의 역할·절차 제목을 제공하고 결과 해석만 맡깁니다.

### 보안점검 안내서 LLM 프로필

`보안점검 안내서.pdf`에서 소스코드 점검과 블랙박스 점검의 역할·범위·판정·중단·완료 기준을
Sentinel의 증거 기반 LLM 분석에 맞게 적용했습니다. 소스코드 점검에는 화이트박스
프로필을, 웹 점검에는 블랙박스 프로필을 사용합니다. 원본 PDF는 Git 저장소에 포함하지 않습니다.

화이트박스 프로필은 후보 탐색과 검증 판정, CWE·OWASP 매핑, CVSS 판단 근거, 프레임워크 보안장치에
따른 오탐 통제와 최소 수정안을 요구합니다. 블랙박스 프로필은 명시된 동일 출처 범위와 점검 계정만
사용하고, 권한 상승·타 사용자 접근·인증 우회·상태 변경·서비스 불안정 우려를 `[승인 필요]`로
분리하도록 요구합니다. LLM은 스캐너가 수집하고 마스킹한 증거만 분석하며 코드 수정이나 추가 요청을
직접 실행하지 않습니다.

## 저장과 보안 경계

설정·보고서·업로드·스캐너는 `.security-data/`에 저장되며 Git에서 제외합니다.
디렉터리 권한은 700, 설정·보고서 파일은 600입니다. Open WebUI API 키는 이 설정 파일에 **평문 저장**됩니다.
대상 API 토큰은 작업 중 메모리에만 보관합니다. 브라우저 localStorage에는 키·토큰을 저장하지 않습니다.
원본 업로드 파일은 원문 그대로 저장되며 보고서·LLM 입력·LLM 출력은 알려진 토큰과 개인정보 패턴을 마스킹합니다.
규칙이 모르는 비밀정보까지 완벽히 가리는 것은 아닙니다. 권한 없는 사용자와 데이터 디렉터리를 공유하지 마세요.
로컬 세션·동일 출처·CSRF·Host 검증, CSP, 크기 제한을 적용했습니다. 멀티 사용자 인증·운영 서버 격리는 별도 구현이 필요합니다.

동시 실행은 2개, 대기 포함 최대 4개이며 작업 중지를 지원합니다.
LLM HTTP 요청은 응답·시간 제한까지 기다린 뒤 중지합니다.
서버 재시작 시 종료되지 않은 작업은 중단 상태로 표시합니다.

## 검증

```bash
python3 -m unittest discover -s tests -v
node --check static/app.js
.venv/bin/semgrep scan --config rules/semgrep.yaml --validate --metrics=off
```

브라우저 검증은 로컬 합성 앱과 Open WebUI 모의 API를 사용합니다.

```bash
.venv/bin/pip install playwright==1.63.0
.venv/bin/python -m playwright install chromium
.venv/bin/python tests/browser_smoke.py
```

결과 화면 캡처는 `test-results/`에 저장됩니다.

공식 참고: [Open WebUI API](https://docs.openwebui.com/reference/api-endpoints/),
[Gitleaks](https://github.com/gitleaks/gitleaks), [Trivy](https://github.com/aquasecurity/trivy),
[ZAP packaged scans](https://www.zaproxy.org/docs/docker/).


## ID/비밀번호 사이트 인증

웹 점검의 **사이트 인증·권한 검사 설정**에서 인증 방식을 선택합니다.

- **폼 로그인**: application/x-www-form-urlencoded 형식으로 로그인합니다.
- **JSON 로그인**: application/json 형식으로 로그인합니다.
- **로그인 요청 경로**에는 /login 같은 POST 경로를, **로그인 확인 GET 경로**에는 /api/me처럼 로그인 성공 시 HTTP 200을 반환하는 경로를 입력합니다.
- 아이디·비밀번호 필드명이 username, password와 다르면 실제 필드명으로 바꿉니다.
- CSRF 토큰이 필요하면 hidden input의 name을 입력합니다. 도구가 로그인 페이지를 먼저 GET하고 그 값을 로그인 요청에 포함합니다.
- JSON 로그인 응답이 액세스 토큰을 반환하면 access_token 또는 data.token 같은 점 표기 경로를 입력합니다. 이후 요청에 Bearer 토큰으로 사용합니다.
- BOLA 검사는 서로 다른 일반 사용자 A/B 테스트 계정과 사용자 B 소유 객체 경로가 필요합니다.

로그인과 점검 요청은 대상 URL과 같은 출처로만 제한되며 리다이렉트를 따라가지 않습니다. 로그인 POST 외의 내장 점검은 GET만 사용합니다. 아이디·비밀번호·토큰은 작업 실행 중 메모리에서만 사용하고 설정과 보고서에 저장하지 않으며, 작업 접수 후 브라우저 입력란에서도 지웁니다. 운영 계정보다 권한을 최소화한 전용 테스트 계정을 사용하세요.
