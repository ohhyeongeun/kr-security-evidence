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

### PNG 화면 캡처 증빙 추가 검사

`python evidence.py check manifest.json --evidence-root . --as-of 2026-12-28 --check-png`

[Seo-Faper의 디지털 포렌식 예제](https://github.com/Seo-Faper/DigitalForensics-Script)에서 PNG 청크 CRC 아이디어를 참고해 독립 구현했습니다. 파일을 복구하거나 변경하지 않습니다. 기본 검사에는 변화가 없습니다.

옵션을 켜면 .png 파일(대소문자 무관)에 대해 SHA-256과 같은 바이트로 서명, 첫 IHDR 및 크기, 청크 경계와 CRC, 비어 있지 않은 IDAT 존재, IEND 및 후행 데이터를 확인합니다. 최대 32 MiB를 메모리에 보관하며 청크 65,536개 초과는 검토 대상입니다. png_check에 결과가 표시됩니다. 상태 우선순위는 hash_mismatch → png_review_needed → review_overdue → evidence_recorded입니다. 검토 필요 시 종료 코드 1입니다. 픽셀 디코딩, 전체 PNG 규격 검증, 진위 판별은 하지 않습니다.

### 신고 메일 검토와 티켓 작성

Python 3.10 이상에서 저장소 루트에서 실행합니다. 기존 증빙 대장과 별도로 동작합니다.

```sh
python mail_review.py examples/demo.eml --ticket
python mail_review.py examples/demo.eml
python mail_review.py examples/demo.eml --preview
python -m unittest discover -s tests -v
```

합성 예제에서는 HTTP(S) 참조 1개, 첨부 1개, distribution과 payment가 표시됩니다.
여러 경로를 공백으로 구분해 입력하면 --ticket에서 고유 원문 수와 여러 입력에 반복된 첨부·리소스 종류 수를 집계합니다. 같은 원문을 두 번 넣어도 반복으로 셉니다.

| 출력 | 용도와 주의점 |
| --- | --- |
| --ticket | 건수, 본문 분류, 경고만 표시합니다. 외부 공유 전 담당자가 검토하세요. |
| 기본 JSON | 입력 순서대로 원문과 디코딩된 첨부·리소스의 SHA-256, 파일 크기, 참조 수, 고유 호스트 수 등을 제공합니다. 해시는 대조에 쓰일 수 있으므로 내부에서 관리하세요. |
| --preview | JSON에 본문 앞부분을 최대 400자 추가합니다. HTML을 실행하지 않습니다. 개인정보와 주소가 남을 수 있으므로 비공개 터미널에서만 사용하세요. |

본문의 배포 제한(distribution), 개인정보(personal_data), 송금·계좌 변경(payment) 표현을 단순 검색합니다.
일치 여부만으로 유출이나 악성을 판정할 수 없습니다. HTML 속성과 본문에 같은 주소가 있으면 각각 셉니다.
파일명이 있는 부분과 비텍스트 리소스도 첨부로 집계합니다. 첨부 문서 내용과 중첩 메일은 분석하지 않습니다.
경고가 있으면 인코딩, MIME 구조, 누락된 부분 또는 URL 형식을 직접 검토하세요.

일반 파일 최대 20개, 각 5 MiB, 순회하는 MIME 부분 128개까지 처리합니다. 오류 시 종료 코드 2이며 부분 보고서를 출력하지 않습니다.
파싱 후에 부분 수를 검사하므로 자원 소모를 완전히 제한하지 못합니다. 의심 메일은 격리된 저권한 환경에서 처리하고 실제 메일과 보고서를 저장소에 커밋하지 마세요.
네트워크 조회, 첨부 저장, 원격 이미지 로딩은 수행하지 않습니다.

신고 메일 미리보기와 티켓 작성 자동화, [Webtopsy](https://github.com/JJutopsy/Webtopsy)의 이메일 검토 아이디어를 참고해 표준 라이브러리로 독립 구현했습니다. 타 프로젝트 코드, 사내 자료, 실메일을 포함하지 않습니다.
