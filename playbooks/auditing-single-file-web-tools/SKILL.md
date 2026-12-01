---
name: auditing-single-file-web-tools
description: Statically audit self-contained HTML tools and bundled client JavaScript (often AI-generated) before business use. Fingerprints inlined libraries with retire.js signatures, decodes hidden base64/gzip payloads, and flags egress, unsafe sinks, client-side locks and weak crypto. Nothing is executed.
domain: cybersecurity
subdomain: application-security
author: Sentinel (local workbench)
license: Apache-2.0
---
# 단일 HTML·JS 도구 점검

이 플레이북은 외부 공개 스킬 저장소에서 가져온 것이 아니라 Sentinel이 직접 작성했습니다.
라이브러리 취약점 시그니처는 retire.js DB(`rules/retire/`)를 사용하고,
설치된 경우 OSV.dev npm 오프라인 색인(`.security-data/rules/osv/`)을 함께 대조합니다.

## 대상

- 라이브러리·글꼴·하위 화면까지 파일 하나에 담은 HTML 도구
- 번들·minified JavaScript, 저장소에 복사해 둔 vendor 라이브러리
- AI로 생성한 업무용 도구처럼 출처와 의존성 기록이 없는 코드

## 절차

### 1. 숨겨진 코드 해제
- `<script type="text/plain">`, data URI, 긴 base64 문자열을 찾아 gzip·zlib 해제
- HTML·JavaScript로 보이는 결과만 반복 해제(깊이 3, 개당 40 MB, 합계 200 MB 제한)
- 해제한 코드는 실행하지 않고 이후 검사에 포함

### 2. 내장 라이브러리 식별
- retire.js `filecontent`·`filecontentreplace`·`filename`·`uri`·`hashes` 시그니처 적용
- 시간 제한이 있는 별도 프로세스에서 매칭(조작된 입력의 정규식 지연 대비)
- 라이선스 배너 주석(`/*! name v1.2.3`, `@license name 1.2.3`)으로 추가 식별(OSV에 등록된 npm 이름만)
- retire.js 범위와 OSV 범위를 함께 비교해 CVE, 수정 버전, 임시 완화 방법 제시
  (retire.js가 아는 CVE는 retire.js 범위 우선, OSV 수정 버전 미지정 항목은 별도 표시)
- PDF.js CVE-2024-4367은 `isEvalSupported:false` 설정 여부로 완화 상태 판정

### 3. 외부 통신
- 외부 `<script>`·`<link>`·미디어 로드와 SRI(integrity) 누락
- `fetch`·XHR·WebSocket·`sendBeacon`·`importScripts`에 외부 URL을 직접 넣은 호출
- 앱 코드의 외부 주소 문자열과 통신 가능 API 사용 위치

### 4. 위험 코드 패턴
- `eval`, `new Function`, 문자열 `setTimeout`
- 이스케이프 없이 `innerHTML` 템플릿에 값을 넣는 코드
- `document.write`, sandbox 없는 iframe

### 5. 업무 도구 특화 점검
- 코드에 고정된 비밀번호와 브라우저 저장소 기반 잠금 화면(보안 통제가 아님)
- localStorage에 서명·비밀번호·토큰 저장
- WebCrypto PBKDF2 반복 횟수, 고정 IV, 보안 용도의 `Math.random`, SHA-1·MD5

## 판정 원칙

- 모든 결과는 검토 후보이며, 버전 일치만으로 실제 악용 가능성을 확정하지 않는다.
- 앱 코드 검사는 3,000자를 넘는 minified 줄을 라이브러리로 보고 제외한다.
- 버전 문자열을 지운 라이브러리, 직접 수정한 포크, 난독화 코드는 놓칠 수 있다.
- 브라우저 실행과 실제 네트워크 요청 확인은 이 단계에서 하지 않는다.

## 조치 권장

- 취약 라이브러리는 수정 버전으로 교체하고, 교체 전에는 출처를 모르는 파일을 처리하지 않는다.
- 외부 리소스는 파일에 내장하거나 SRI를 지정한다.
- 클라이언트 잠금 화면을 문서 보호 수단으로 안내하지 않는다.
- 교체·수정 후 주요 기능을 다시 시험하고, 배포 파일의 SHA-256을 기록한다.
