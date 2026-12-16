# 공공 보안 증빙 자체점검 (kr-security-evidence)

지침에 맞는지 자동으로 판정하는 대신, **검토할 항목과 제출할 증빙이 빠졌는지,
증빙 파일이 기록 이후 바뀌었는지**를 로컬에서 확인합니다. Python 3.10+,
외부 패키지·네트워크 연결 불필요. 비공식 프로젝트이며 어느 정부기관도
이 도구를 인증·후원하지 않습니다.

### 1분 실행
```sh
python evidence.py catalog
python evidence.py check examples/manifest.json --evidence-root examples --as-of 2026-12-16
python -m unittest discover -s tests -v
```
Windows에서 필요하면 `python` 대신 `py -3` 사용.
예시는 합성 기록 1개, 제외 검토 1개, 미기록 12개를 보여주므로 정상적으로 종료코드 1입니다.

### 입력과 출력
- JSON `schema_version: 1`, `attestations` 목록. 기록 항목은 `id`, `state: recorded`,
  `recorded_on`, `review_due`, 증빙 루트 기준의 상대 `evidence` 경로, 소문자 SHA-256.
- 적용을 제외하고 싶으면 `state: review_exclusion`과 민감정보를 넣지 않은 `reason_code`.
  자동으로 적용 제외되지 않으며 사람이 확인해야 합니다.
- `evidence_recorded`는 **파일과 해시가 일치하고 재검토일이 지나지 않았다는 뜻**.
  정식 인증·감사 결과나 증빙의 사실성은 아님.
- 종료코드 0: 모든 카탈로그 항목에 유효 증빙 기록. 1: 누락·불일치·만료·제외 검토 등.
  2: 입력 형식 오류. `catalog`는 0.
- 보고서에 증빙 파일 경로·내용·해시·제외 사유 문자열은 출력하지 않습니다.
  증빙의 합법적 보관과 검토 여부는 사용자 책임입니다. 신뢰할 수 있는 로컬
  증빙 폴더에서만 사용하고, 실행 중 외부에서 폴더를 바꾸지 마세요.

[근거와 적용 범위](SOURCES.md) · [MIT 라이선스](LICENSE)
