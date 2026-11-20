# 라이브러리 취약점 시그니처 출처

## retire.js (`jsrepository-v4.json`)

- 저장소: https://github.com/RetireJS/retire.js
- 파일: `repository/jsrepository-v4.json`
- 커밋: `0a997046b9a38c073dea8c864b015e515fc677ec` (2026-11-11)
- SHA-256: `3602c6e405f1a32b62b92fee54b53d741e8eae0831fdcb3e8febb2155dcd3bfe`
- 라이선스: Apache-2.0 (`LICENSE`)

Sentinel은 이 파일의 `filecontent`·`filename`·`uri`·`hashes` 추출 규칙과
취약 버전 범위(`atOrAbove`/`below`)만 사용합니다. retire.js 프로그램이나 `func`·`ast`
규칙(코드 실행·구문 분석 필요)은 사용하지 않습니다.
Python 정규식과 호환되지 않는 규칙은 건너뛰고 점검 결과에 개수를 표시합니다.

## Sentinel 보충 규칙 (`sentinel-extra.json`)

retire.js DB에 없는 라이브러리를 같은 형식으로 보충합니다.
같은 라이브러리 이름이 양쪽에 있으면 두 규칙을 모두 적용합니다.

| 라이브러리 | 근거 |
|---|---|
| SheetJS (`xlsx`) | CVE-2023-30533, CVE-2024-22363 — SheetJS 공식 공지와 GitHub Advisory |

## 갱신 절차

폐쇄망에서는 인터넷이 되는 PC에서 아래 파일을 받아 교체한 뒤 이 문서의 커밋·해시를 갱신합니다.

```bash
curl -fsSLo rules/retire/jsrepository-v4.json \
  https://raw.githubusercontent.com/RetireJS/retire.js/<커밋>/repository/jsrepository-v4.json
sha256sum rules/retire/jsrepository-v4.json
python3 -m unittest tests.test_client_bundle -v
```
