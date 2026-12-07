---
name: auditing-exposed-ai-endpoints
description: Check a running website for AI features exposed to visitors - provider keys and system prompts in client code, direct browser calls to AI services, and AI model or MCP endpoints that answer without authentication. GET requests only.
domain: cybersecurity
subdomain: application-security
author: Sentinel (local workbench)
license: Apache-2.0
---
# AI·MCP 노출 점검

이 플레이북은 외부 공개 스킬 저장소에서 가져온 것이 아니라 Sentinel이 직접 작성했습니다.

## 절차

### 1. 화면 코드
- 기준 화면, 지정한 주요 화면, 동일 출처 JavaScript, 지정 API 응답을 GET으로 읽음
- AI 서비스 비밀키, 외부 AI 서비스 직접 호출, 시스템 지시문 패턴 확인

### 2. 접속점
- `/v1/models`, `/api/tags`: 인증 없이 모델 목록이 조회되는지 확인
- `/mcp`, `/sse`: 인증 없이 MCP 형식으로 응답하는지 확인

### 3. 하지 않는 일
- 모델 호출, MCP 도구 조회·실행, 프롬프트 공격, POST 요청

## 판정
- 모든 발견은 검토 후보이며 공개 의도와 실제 권한을 사람이 확인
- 다른 경로에 있는 AI·MCP 접속점은 찾지 못함
