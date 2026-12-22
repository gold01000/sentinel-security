# Sentinel 설치·실행 안내

다른 서버에서 `git clone`으로 받은 뒤 실행하는 순서입니다. 앱 본체는 Python 3 표준 라이브러리만 쓰므로
`pip install` 없이 바로 실행됩니다. 아래는 받은 폴더(예: `~/sentinel-security`) 기준입니다.

## 1. 첫 관리자 만들기 (처음 한 번)

```bash
cd ~/sentinel-security
python3 scripts/manage_users.py create-admin admin --name "보안 관리자"
```

- 비밀번호는 화면에 표시하지 않고 입력받습니다. 10자 이상이어야 하고 아이디가 들어가면 안 됩니다.
- 서비스를 실행할 계정으로 만드세요. 데이터 폴더 `.security-data/`의 소유자가 그 계정이어야 합니다.
- 잠금 해제: `python3 scripts/manage_users.py unlock admin`
- 비밀번호 분실: `python3 scripts/manage_users.py reset-password admin`

## 2. 실행해 보기

```bash
python3 run.py
```

- 다른 PC에서 `http://서버IP:8787`로 접속해 로그인합니다. 방화벽에서 8787 포트를 열어야 할 수 있습니다.
- 종료는 Ctrl+C입니다.

| 옵션 | 용도 |
|---|---|
| `--port 8790` | 포트 변경 |
| `--host 127.0.0.1` | 그 서버에서만 접속 허용 |
| `--allowed-host 이름` | IP가 아니라 도메인 이름으로 접속할 때(Host 검증) |
| `--secure-cookie` | HTTPS 리버스 프록시 뒤에서 실행할 때 |

## 3. 상시 실행 (부팅 시 자동 시작)

```bash
./scripts/install_systemd_service.sh
```

- 스크립트를 실행한 계정과 폴더로 `sentinel-security` 서비스를 등록합니다. 중간에 sudo 비밀번호를 묻습니다.
- root 계정으로는 설치하지 않습니다. 다른 계정으로 실행하려면 `SENTINEL_USER=<계정> ./scripts/install_systemd_service.sh`.

```bash
sudo systemctl status sentinel-security      # 상태
sudo journalctl -u sentinel-security -f      # 로그
sudo systemctl restart sentinel-security     # 코드 변경(git pull) 후 재시작
```

## 4. 기능별 추가 설치 (선택)

| 기능 | 설치 |
|---|---|
| 소스코드 점검 엔진 (Semgrep, Gitleaks, Trivy) | `python3 -m venv .venv && .venv/bin/pip install semgrep==1.177.0 && python3 scripts/install_scanners.py` |
| Semgrep 공개 규칙과 npm 취약점(OSV) 색인 | `.venv/bin/python scripts/install_rules.py` |
| 보안권고문 PDF 등록 | `sudo apt install poppler-utils` (`pdftotext`). HWPX·TXT 권고문은 설치 없이 됩니다. |
| 웹 점검용 ZAP | `cp .env.zap.example .env`로 만들고 `ZAP_API_KEY`를 긴 임의 값으로 바꾼 뒤 `docker compose up -d zap` |

- 점검 엔진이 없어도 앱은 실행됩니다. 해당 검사만 "미검사"로 표시하고 안전하다고 판정하지 않습니다.
- 설치 도구와 규칙은 인터넷(GitHub, OSV)에서 받습니다. 폐쇄망이면 인터넷이 되는 서버의
  `.security-data/bin`과 `.security-data/rules`를 복사해 가세요. OSV는 `all.zip`을 반입해
  `.venv/bin/python scripts/install_rules.py osv --osv-zip 경로`로 색인을 만들 수도 있습니다.

## 5. 로그인 후 설정

관리자로 로그인해 **설정 → LLM 연결**에서 다음을 입력하고 LLM 분석을 켭니다.

- **API 형식**: Open WebUI 또는 OpenAI 호환 API
- **API 기본 URL**: Open WebUI는 `http://서버:3000`처럼, OpenAI 호환은 버전 경로까지(예: `https://api.clovastudio.go.kr/api/v1`)
- **API 키**, **모델**(목록을 못 불러오면 모델 ID 직접 입력)

그 서버에서 LLM 서버로 접속할 수 있어야 합니다. Sentinel은 시스템 프록시 설정을 쓰지 않습니다.

## 참고

- **데이터는 git에 없습니다.** 사용자, 권고문, 가져온 서버 목록, 설정, 점검 결과는 `.security-data/`에 있어
  새 서버는 빈 상태로 시작합니다. 옮기려면 이 폴더를 복사하면 되지만, API 키와 비밀번호 해시가 들어 있으니
  안전한 경로로 옮기세요.
- **HTTPS 권장**: 앱은 HTTP로 동작해 로그인 비밀번호가 평문으로 지나갑니다. 여러 사람이 쓰면 nginx 같은
  HTTPS 리버스 프록시 뒤에 두고 `python3 run.py --host 127.0.0.1 --secure-cookie`로 실행하세요.
  인터넷에 직접 공개하지 말고 방화벽·VPN으로 접근 범위를 제한하세요.
- **로그인 유지 시간**: 60분 동안 사용하지 않거나 로그인 후 12시간이 지나면 다시 로그인해야 합니다.
  서비스를 재시작해도 다시 로그인해야 합니다.
- 기능과 보안 경계의 자세한 설명은 [README.md](README.md)에 있습니다.
