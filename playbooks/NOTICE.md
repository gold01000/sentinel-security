# 스킬 출처

이 폴더의 12개 `SKILL.md`는 아래 공개 저장소에서 복사한 원문입니다.

- 저장소: https://github.com/mukul975/Anthropic-Cybersecurity-Skills
- 커밋: `54a798831d2266a3ca61ce68a7acb80b81160d57`
- 라이선스: Apache-2.0 (`LICENSE` 참고)
- 원저자와 개별 메타데이터는 각 `SKILL.md`에 보존했습니다.

이 앱은 원본 보조 스크립트를 실행하지 않습니다. 검토한 플레이북을 참고하여
별도의 제한된 스캐너 어댑터와 GET 기반 API 검사기를 구현했습니다.
LLM에는 선택한 스킬의 역할과 원본 절차 제목, 마스킹한 검사 결과를 제공합니다.
원본의 전체 공격 절차·검증 기능을 자동화했다는 의미는 아닙니다.

## Sentinel 자체 플레이북

`auditing-single-file-web-tools/SKILL.md`와 `auditing-exposed-ai-endpoints/SKILL.md`, `checking-development-security-rules/SKILL.md`는 위 저장소의 원문이 아니라 Sentinel이 직접 작성한 문서입니다.
라이브러리 취약점 시그니처는 retire.js DB(Apache-2.0)를 사용하며 출처·커밋·해시는
`rules/retire/SOURCE.md`에 기록했습니다.

## Cloudflare security-audit skill

`security_app/finding_review.py`의 LLM 판정 기준은 https://github.com/cloudflare/security-audit-skill
(commit c1c8a8c1471069fb0e188eeaff69b8e8db6564a8, MIT License, Copyright (c) 2025-2026 Cloudflare, Inc.)의
판정 원칙(경계·결과 요구, confirmed/needs_validation/rejected, 심각도 기준, 안티패턴)을 요약·번역해 사용합니다.
원문 파일과 6단계 다중 에이전트 워크플로는 포함하지 않습니다.
