[한국어](README.md) | [English](README.en.md)

# Public-Sector Security Evidence Self-Check (kr-security-evidence)

Instead of automatically deciding whether you comply with the guidelines, this
tool checks locally **whether any items to review or evidence to submit are
missing, and whether evidence files have changed since they were recorded**.
Python 3.10+, no external packages or network connection required. This is an
unofficial project; no government agency certifies or sponsors this tool.

### Run it in 1 minute
```sh
python evidence.py catalog
python evidence.py check examples/manifest.json --evidence-root examples --as-of 2026-12-16
python -m unittest discover -s tests -v
```
On Windows, use `py -3` instead of `python` if needed.
The example shows 1 synthetic record, 1 exclusion review, and 12 unrecorded
items, so it correctly exits with code 1.

### Authoring and reporting CLI commands
- **Create a manifest template (`init`)**:
  ```sh
  python evidence.py init local-evidence/manifest.json
  # Create for a specific category only, or as an empty list: --kind 운영 / --empty / --force
  ```
- **Compute and record an evidence hash (`record`)**:
  ```sh
  python evidence.py record local-evidence/manifest.json \
    --control GOV-01 --evidence demo-evidence.txt \
    --evidence-root examples --review-due 2027-01-01
  ```
  Only regular files inside `--evidence-root` are allowed; the SHA-256 is
  computed and saved atomically (today's date is used if `--recorded-on` is
  not specified).
- **Check and print a report (`check`)**:
  ```sh
  python evidence.py check examples/manifest.json --evidence-root examples \
    --format markdown --kind 운영 --output report.md
  ```
  - `--as-of YYYY-MM-DD`: reference date for the review (today's date if not specified)
  - `--format json|summary|markdown`: output format (default: `json`)
  - `--kind <category>`: check only a specific category (`운영`, `개발`, `검증`, `매체`, `AI`, `망`, `공급망`)
  - `--output <path>`: save the report to a file atomically

### Input and output
- JSON `schema_version: 1` with an `attestations` list (UTF-8 and UTF-8 BOM
  supported). A recorded item has an `id`, `state: recorded`, `recorded_on`,
  `review_due`, a relative `evidence` path based on the evidence root, and a
  lowercase SHA-256.
- To exclude an item from application, use `state: review_exclusion` with a
  `reason_code` that contains no sensitive information. Items are not excluded
  automatically; a person must review them.
- `evidence_recorded` means **the file matches its hash and the re-review date
  has not passed**. It is not a formal certification or audit result, nor does
  it attest to the truthfulness of the evidence.
- Exit code 0: all target items have valid evidence recorded (including
  `catalog`, `init`, and `record`). 1: missing, mismatched, expired, or
  exclusion-review items, etc. 2: input format or file access error.
- Reports and error output do not print evidence file paths, contents, hashes,
  or exclusion-reason strings. Lawful custody and review of the evidence are
  the user's responsibility. Use this only with a trusted local evidence
  folder, and do not modify the folder externally while it is running.

[Sources and scope of application](SOURCES.md) · [MIT License](LICENSE)
