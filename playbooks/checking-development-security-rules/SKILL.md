---
name: checking-development-security-rules
description: Statically check source code against six in-house development security rules - provenance and licenses, hardcoded secrets, unapproved network transfer, data collection, system changes, and disabling security software. Nothing is executed.
domain: cybersecurity
subdomain: application-security
author: Sentinel (local workbench)
license: Apache-2.0
---
# 개발 보안수칙 점검

이 플레이북은 외부 공개 스킬 저장소에서 가져온 것이 아니라 Sentinel이 직접 작성했습니다.

## 항목

### 1. 출처·라이선스·안전성이 확인되지 않은 소스코드·라이브러리·모델 사용 금지
### 2. 계정·비밀번호·API 키·인증서를 소스코드나 설정 파일에 직접 저장하지 않기
### 3. 승인되지 않은 외부 서버 접속과 업무자료 외부 전송 금지
### 4. 외부 통신, 불필요한 정보 수집·저장 여부 확인
### 5. 프로그램 목적과 관계없는 정보 수집·파일 접근·시스템 설정 변경 금지
### 6. 백신 등 보안프로그램 우회·해제 금지

## 판정
- 모든 발견은 검토 후보이며 업무 목적과 승인 여부는 담당자가 확인
- 발견 없음을 수칙 준수로 확정하지 않음
