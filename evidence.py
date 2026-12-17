"""Offline evidence register. A matching hash does not prove compliance."""

from __future__ import annotations

import argparse
import collections
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

ROOT = Path(__file__).resolve().parent
LIMIT = 32 * 1024 * 1024
MAX_RECORDS = 100
HEX = re.compile(r"[a-f0-9]{64}\Z")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
DATE_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

STATUS_LABELS: dict[str, str] = {
    "evidence_recorded": "증빙 기록 완료",
    "missing": "미기록",
    "hash_mismatch": "해시 불일치",
    "review_overdue": "재검토 기한 초과",
    "exclusion_review_needed": "제외 검토 필요",
    "evidence_unavailable_or_unsafe": "증빙 접근 불가 또는 비허용 경로",
}


class SafeInputError(ValueError):
    """Static, zero-leak input validation error safe to display on stderr."""


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise SafeInputError("중복 JSON 키가 포함되어 있습니다")
        out[k] = v
    return out


def reject_constant(_: str) -> None:
    raise SafeInputError("JSON에서 NaN·Infinity를 허용하지 않습니다")


def _open_regular_file(
    path: Path,
    error: Exception,
    *,
    follow_symlinks: bool = True,
) -> BinaryIO:
    """Open *path* for reading, rejecting non-regular files without blocking.

    A plain open() of a FIFO with no writer blocks indefinitely before any
    fstat() check can run. Check the type before opening and open
    non-blocking (where supported), then re-validate the descriptor so a
    path swapped between the check and the open is still rejected.
    """
    st = path.stat() if follow_symlinks else path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise error
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    if not follow_symlinks:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise error
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _parse_json(data: bytes, max_bytes: int) -> Any:
    if len(data) > max_bytes:
        raise SafeInputError("JSON 크기 한도를 초과했습니다")
    return json.loads(
        data.decode("utf-8-sig"),
        object_pairs_hook=unique,
        parse_constant=reject_constant,
    )


def read_json(path: Path, max_bytes: int = 1024 * 1024) -> Any:
    with _open_regular_file(path, SafeInputError("일반 JSON 파일만 읽을 수 있습니다")) as f:
        if os.fstat(f.fileno()).st_size > max_bytes:
            raise SafeInputError("JSON 크기 한도를 초과했습니다")
        data = f.read(max_bytes + 1)
    return _parse_json(data, max_bytes)


def load_catalogue() -> dict[str, Any]:
    """Load the packaged controls.json.

    The catalogue ships as package data in ``kr_security_evidence`` so the
    installed console entry point works from a wheel, not only from a
    repository checkout where the file happened to sit next to evidence.py.
    """
    resource = resources.files("kr_security_evidence").joinpath("controls.json")
    with resource.open("rb") as f:
        data = f.read(1024 * 1024 + 1)
    return _parse_json(data, 1024 * 1024)


def write_text_atomic(path: Path, content: str) -> None:
    if path.is_symlink():
        raise SafeInputError("심볼릭 링크 대상에는 저장할 수 없습니다")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as f:
            tmp_path = Path(f.name)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def calendar_date(value: Any) -> dt.date:
    if not isinstance(value, str) or not DATE_PATTERN.fullmatch(value):
        raise SafeInputError("날짜는 YYYY-MM-DD 형식이어야 합니다")
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        raise SafeInputError("유효한 달력 날짜(YYYY-MM-DD)를 입력하세요") from None


def file_digest(root: Path, rel: str) -> str:
    if (
        not isinstance(rel, str)
        or not rel
        or len(rel) > 260
        or "\\" in rel
        or ":" in rel
        or any(ord(c) < 32 for c in rel)
    ):
        raise ValueError("invalid relative path")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError("invalid relative path")
    p = root
    for part in PurePosixPath(rel).parts:
        p = p / part
        if p.is_symlink():
            raise ValueError("symlink")
    real = p.resolve(strict=True)
    if not real.is_relative_to(root):
        raise ValueError("not an in-scope regular file")
    digest = hashlib.sha256()
    count = 0
    with _open_regular_file(
        real,
        ValueError("not an in-scope regular file"),
        follow_symlinks=False,
    ) as f:
        if os.fstat(f.fileno()).st_size > LIMIT:
            raise ValueError("file size limit")
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            count += len(chunk)
            if count > LIMIT:
                raise ValueError("file size limit")
            digest.update(chunk)
    return digest.hexdigest()


def _validate_manifest_container(records: Any) -> list[Any]:
    if (
        type(records) is not dict
        or set(records) != {"schema_version", "attestations"}
        or type(records["schema_version"]) is not int
        or records["schema_version"] != 1
    ):
        raise SafeInputError("schema_version 1과 attestations가 필요합니다")
    entries = records["attestations"]
    if not isinstance(entries, list) or len(entries) > MAX_RECORDS:
        raise SafeInputError("attestations에는 최대 100개만 입력할 수 있습니다")
    return entries


def validate(
    catalogue: dict[str, Any],
    records: Any,
    evidence_root: Path,
    as_of: dt.date,
    kind: str | None = None,
) -> dict[str, Any]:
    entries = _validate_manifest_container(records)
    expected: dict[str, dict[str, Any]] = {c["id"]: c for c in catalogue["controls"]}
    valid_kinds = {c["kind"] for c in catalogue["controls"]}
    if kind is not None and kind not in valid_kinds:
        raise SafeInputError("카탈로그에 없는 점검 분류(--kind)입니다")

    by_id: dict[str, dict[str, Any]] = {}
    parsed_due: dict[str, dt.date] = {}
    for item in entries:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("id"), str)
            or item["id"] not in expected
            or item["id"] in by_id
        ):
            raise SafeInputError("유효한 점검 ID를 중복 없이 입력하세요")
        state = item.get("state")
        if state == "recorded":
            if set(item) != {"id", "state", "recorded_on", "review_due", "evidence", "sha256"}:
                raise SafeInputError("recorded 상태의 필수 필드를 확인하세요")
            if not isinstance(item["evidence"], str):
                raise SafeInputError("evidence는 문자열 상대 경로여야 합니다")
            if not isinstance(item["sha256"], str) or not HEX.fullmatch(item["sha256"]):
                raise SafeInputError("sha256은 소문자 64자리 16진수입니다")
            recorded_date = calendar_date(item["recorded_on"])
            review_due = calendar_date(item["review_due"])
            if recorded_date > review_due or recorded_date > as_of:
                raise SafeInputError("기록일, 검토기준일, 재검토기한 순서를 확인하세요")
            parsed_due[item["id"]] = review_due
        elif state == "review_exclusion":
            if (
                set(item) != {"id", "state", "reason_code"}
                or not isinstance(item["reason_code"], str)
                or not TOKEN.fullmatch(item["reason_code"])
            ):
                raise SafeInputError("제외 요청에는 64자 이하 사유 코드만 허용합니다")
        else:
            raise SafeInputError("state는 recorded 또는 review_exclusion입니다")
        by_id[item["id"]] = item

    report: list[dict[str, Any]] = []
    for key, control in expected.items():
        if kind is not None and control["kind"] != kind:
            continue
        row: dict[str, Any] = {k: control[k] for k in ("id", "title", "scope", "sources", "kind")}
        item = by_id.get(key)
        if item is None:
            row["status"] = "missing"
        elif item["state"] == "review_exclusion":
            row["status"] = "exclusion_review_needed"
        else:
            try:
                actual = file_digest(evidence_root, item["evidence"])
                if actual != item["sha256"]:
                    row["status"] = "hash_mismatch"
                elif parsed_due[key] < as_of:
                    row["status"] = "review_overdue"
                else:
                    row["status"] = "evidence_recorded"
            except (OSError, ValueError, RuntimeError):
                row["status"] = "evidence_unavailable_or_unsafe"
        report.append(row)

    stats = dict(sorted(collections.Counter(r["status"] for r in report).items()))
    result: dict[str, Any] = {
        "catalog_version": catalogue["version"],
        "as_of": as_of.isoformat(),
        "counts": stats,
        "checks": report,
        "notice": (
            "증빙 존재·무결성·재검토 시점만 확인. 인증, 적합성 판단 또는 공식 문서가 아님."
        ),
    }
    if kind is not None:
        result["filter_kind"] = kind
    return result


def scaffold_manifest(
    catalogue: dict[str, Any],
    kind: str | None = None,
    empty: bool = False,
) -> dict[str, Any]:
    controls: list[dict[str, Any]] = catalogue["controls"]
    if kind is not None:
        valid_kinds = {c["kind"] for c in controls}
        if kind not in valid_kinds:
            raise SafeInputError("카탈로그에 없는 점검 분류(--kind)입니다")
        controls = [c for c in controls if c["kind"] == kind]

    if empty:
        attestations: list[dict[str, Any]] = []
    else:
        attestations = [
            {
                "id": control["id"],
                "state": "review_exclusion",
                "reason_code": "PENDING_EVIDENCE",
            }
            for control in controls
        ]
    return {"schema_version": 1, "attestations": attestations}


def record_evidence(
    catalogue: dict[str, Any],
    manifest_path: Path,
    control_id: str,
    evidence_rel: str,
    evidence_root: Path,
    review_due: dt.date,
    recorded_on: dt.date,
) -> dict[str, Any]:
    control_order = [c["id"] for c in catalogue["controls"]]
    order_index = {cid: idx for idx, cid in enumerate(control_order)}
    if control_id not in order_index:
        raise SafeInputError("카탈로그에 없는 점검 ID입니다")
    if recorded_on > review_due:
        raise SafeInputError("기록일은 재검토기한보다 늦을 수 없습니다")

    try:
        digest = file_digest(evidence_root, evidence_rel)
    except ValueError:
        raise SafeInputError(
            "증빙 파일 경로, 심볼릭 링크 여부 또는 파일 크기 한도를 확인하세요"
        ) from None

    if manifest_path.exists():
        existing_doc = read_json(manifest_path)
        entries = _validate_manifest_container(existing_doc)
        by_id: dict[str, dict[str, Any]] = {}
        for item in entries:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("id"), str)
                or item["id"] not in order_index
                or item["id"] in by_id
            ):
                raise SafeInputError("기존 매니페스트의 점검 ID 형식을 확인하세요")
            by_id[item["id"]] = item
    else:
        by_id = {}

    by_id[control_id] = {
        "id": control_id,
        "state": "recorded",
        "recorded_on": recorded_on.isoformat(),
        "review_due": review_due.isoformat(),
        "evidence": evidence_rel,
        "sha256": digest,
    }
    if len(by_id) > MAX_RECORDS:
        raise SafeInputError("attestations에는 최대 100개만 입력할 수 있습니다")

    ordered_attestations = [by_id[cid] for cid in control_order if cid in by_id]
    updated_doc = {"schema_version": 1, "attestations": ordered_attestations}
    write_text_atomic(manifest_path, json.dumps(updated_doc, ensure_ascii=False, indent=2) + "\n")
    return {
        "status": "recorded",
        "id": control_id,
        "recorded_on": recorded_on.isoformat(),
        "review_due": review_due.isoformat(),
    }


def format_report(report: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, ensure_ascii=False, indent=2)

    if fmt == "summary":
        lines = [
            f"카탈로그 버전: {report['catalog_version']} | 기준일: {report['as_of']}",
        ]
        if "filter_kind" in report:
            lines.append(f"분류 필터: {report['filter_kind']}")
        lines.append("상태 집계:")
        for status, count in report["counts"].items():
            label = STATUS_LABELS.get(status, status)
            lines.append(f"  - {status} ({label}): {count}")
        lines.append("항목별 결과:")
        for row in report["checks"]:
            lines.append(f"  [{row['status']}] {row['id']} ({row['kind']}) - {row['title']}")
        lines.append(f"안내: {report['notice']}")
        return "\n".join(lines)

    if fmt == "markdown":
        lines = [
            "# 공공 보안 증빙 자체점검 보고서",
            "",
            f"- 카탈로그 버전: `{report['catalog_version']}`",
            f"- 검토 기준일: `{report['as_of']}`",
        ]
        if "filter_kind" in report:
            lines.append(f"- 분류 필터: `{report['filter_kind']}`")
        lines.extend(
            [
                "",
                "## 상태 집계",
                "",
                "| 상태 | 설명 | 건수 |",
                "| :--- | :--- | ---: |",
            ]
        )
        for status, count in report["counts"].items():
            label = STATUS_LABELS.get(status, status)
            lines.append(f"| `{status}` | {label} | {count} |")
        lines.extend(
            [
                "",
                "## 항목별 점검 결과",
                "",
                "| ID | 분류 | 항목 | 상태 | 근거 |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for row in report["checks"]:
            sources = ", ".join(row["sources"])
            lines.append(
                f"| `{row['id']}` | {row['kind']} | {row['title']} "
                f"| `{row['status']}` | {sources} |"
            )
        lines.extend(["", f"> {report['notice']}"])
        return "\n".join(lines)

    raise SafeInputError("지원하지 않는 출력 형식입니다")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="공공 보안 주제별 오프라인 증빙 자체점검")
    sub = parser.add_subparsers(dest="op", required=True)

    sub.add_parser("catalog", help="점검 카탈로그(controls.json)를 JSON으로 출력")

    init_cmd = sub.add_parser("init", help="카탈로그 기준 템플릿 매니페스트 생성")
    init_cmd.add_argument("output_manifest", type=Path, help="생성할 매니페스트 JSON 경로")
    init_cmd.add_argument("--kind", help="특정 점검 분류만 포함 (예: 운영, AI, 매체)")
    init_cmd.add_argument(
        "--empty",
        action="store_true",
        help="항목 없이 빈 attestations 목록으로 초기화",
    )
    init_cmd.add_argument(
        "--force",
        action="store_true",
        help="이미 존재하는 매니페스트 파일을 덮어쓰기",
    )

    rec_cmd = sub.add_parser("record", help="증빙 파일 SHA-256을 계산해 매니페스트에 기록")
    rec_cmd.add_argument("manifest", type=Path, help="생성하거나 갱신할 매니페스트 JSON 경로")
    rec_cmd.add_argument("--control", required=True, help="점검 ID (예: GOV-01)")
    rec_cmd.add_argument(
        "--evidence",
        required=True,
        help="증빙 루트 기준 상대 경로 (슬래시 / 구분)",
    )
    rec_cmd.add_argument("--evidence-root", type=Path, required=True, help="증빙 루트 폴더")
    rec_cmd.add_argument("--review-due", required=True, help="재검토 기한 (YYYY-MM-DD)")
    rec_cmd.add_argument(
        "--recorded-on",
        default=None,
        help="기록일 (YYYY-MM-DD, 미지정 시 오늘 날짜)",
    )

    check_cmd = sub.add_parser("check", help="매니페스트와 증빙 파일의 무결성·재검토일 점검")
    check_cmd.add_argument("manifest", type=Path, help="점검할 매니페스트 JSON 경로")
    check_cmd.add_argument("--evidence-root", type=Path, required=True, help="증빙 루트 폴더")
    check_cmd.add_argument(
        "--as-of",
        default=None,
        help="검토 기준일 (YYYY-MM-DD, 미지정 시 오늘 날짜)",
    )
    check_cmd.add_argument("--kind", help="특정 점검 분류만 필터링 (예: 운영, AI, 매체)")
    check_cmd.add_argument(
        "--format",
        choices=("json", "summary", "markdown"),
        default="json",
        help="출력 형식 (기본값: json)",
    )
    check_cmd.add_argument("--output", type=Path, help="결과를 파일로 저장할 경로")
    return parser


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError, ValueError):
                reconfigure(encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        catalogue = load_catalogue()

        if args.op == "catalog":
            print(json.dumps(catalogue, ensure_ascii=False, indent=2))
            return 0

        if args.op == "init":
            if args.output_manifest.exists() and not args.force:
                raise SafeInputError(
                    "출력 파일이 이미 존재합니다. 덮어쓰려면 --force를 사용하세요"
                )
            template = scaffold_manifest(catalogue, kind=args.kind, empty=args.empty)
            write_text_atomic(
                args.output_manifest,
                json.dumps(template, ensure_ascii=False, indent=2) + "\n",
            )
            result = {
                "status": "initialized",
                "controls": len(template["attestations"]),
            }
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

        if args.op == "record":
            root = args.evidence_root.resolve(strict=True)
            if not root.is_dir():
                raise SafeInputError("증빙 루트를 폴더로 지정하세요")
            recorded_on = (
                calendar_date(args.recorded_on)
                if args.recorded_on is not None
                else dt.date.today()
            )
            review_due = calendar_date(args.review_due)
            summary = record_evidence(
                catalogue=catalogue,
                manifest_path=args.manifest,
                control_id=args.control,
                evidence_rel=args.evidence,
                evidence_root=root,
                review_due=review_due,
                recorded_on=recorded_on,
            )
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            return 0

        root = args.evidence_root.resolve(strict=True)
        if not root.is_dir():
            raise SafeInputError("증빙 루트를 폴더로 지정하세요")
        as_of = calendar_date(args.as_of) if args.as_of is not None else dt.date.today()
        report = validate(
            catalogue,
            read_json(args.manifest),
            root,
            as_of,
            kind=args.kind,
        )
        rendered = format_report(report, args.format)
        if args.output is not None:
            write_text_atomic(args.output, rendered + "\n")
        else:
            print(rendered)
        return int(any(k != "evidence_recorded" for k in report["counts"]))
    except SafeInputError as exc:
        print(f"입력 오류: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, RuntimeError):
        # JSON decode details or OS errors may contain paths or source content. Never print them.
        print(
            "입력 또는 파일 접근 오류. README의 입력 형식과 경로를 확인하세요.",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
