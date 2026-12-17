from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

import evidence as E


class ReviewTest(unittest.TestCase):
    def setUp(self) -> None:
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.root = Path(self.t.name).resolve()
        (self.root / "doc").write_bytes(b"sample")
        self.cat = E.load_catalogue()
        self.rec: dict[str, Any] = {
            "id": "GOV-01",
            "state": "recorded",
            "recorded_on": "2026-12-01",
            "review_due": "2027-01-01",
            "evidence": "doc",
            "sha256": hashlib.sha256(b"sample").hexdigest(),
        }

    def evaluate(
        self,
        *xs: dict[str, Any],
        now: str = "2026-12-16",
        kind: str | None = None,
    ) -> dict[str, Any]:
        return E.validate(
            self.cat,
            {"schema_version": 1, "attestations": list(xs)},
            self.root,
            E.calendar_date(now),
            kind=kind,
        )

    def status(self, rec: dict[str, Any], **kw: Any) -> str:
        return self.evaluate(rec, **kw)["checks"][0]["status"]

    def run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = E.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_documented_and_unreported(self) -> None:
        self.assertEqual(
            self.evaluate(self.rec)["counts"],
            {"evidence_recorded": 1, "missing": 13},
        )

    def test_file_modified(self) -> None:
        (self.root / "doc").write_bytes(b"modified")
        self.assertEqual(self.status(self.rec), "hash_mismatch")

    def test_due_boundary(self) -> None:
        self.assertEqual(self.status(self.rec, now="2027-01-01"), "evidence_recorded")
        self.assertEqual(self.status(self.rec, now="2027-01-02"), "review_overdue")

    def test_missing_and_traversal(self) -> None:
        for p in ("missing", "../doc", "C:/test", "/etc/hosts", "./doc", "x//y", ""):
            with self.subTest(p=p):
                self.assertEqual(
                    self.status(dict(self.rec, evidence=p)),
                    "evidence_unavailable_or_unsafe",
                )

    def test_symlink(self) -> None:
        link = self.root / "link"
        try:
            link.symlink_to(self.root / "doc")
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows에서 심볼릭 링크 생성 권한(WinError 1314)이 없습니다")
            raise
        self.assertEqual(
            self.status(dict(self.rec, evidence="link")),
            "evidence_unavailable_or_unsafe",
        )

    def test_symlink_rejected_mocked(self) -> None:
        with mock.patch.object(Path, "is_symlink", return_value=True):
            self.assertEqual(
                self.status(self.rec),
                "evidence_unavailable_or_unsafe",
            )

    def test_evidence_must_be_string(self) -> None:
        for bad in (123, None, ["doc"], {"path": "doc"}):
            with self.subTest(bad=bad), self.assertRaises(E.SafeInputError):
                self.evaluate(dict(self.rec, evidence=bad))

    def test_exclusion_human_review_no_echo(self) -> None:
        r = self.evaluate(
            {"id": "GOV-01", "state": "review_exclusion", "reason_code": "A_SECRET_TEXT"}
        )
        self.assertEqual(r["checks"][0]["status"], "exclusion_review_needed")
        self.assertNotIn("A_SECRET_TEXT", str(r))

    def test_file_hash_and_path_not_in_output(self) -> None:
        secret_name = "secret_evidence_file_name.txt"
        (self.root / secret_name).write_bytes(b"sample")
        rec = dict(self.rec, evidence=secret_name)
        report = self.evaluate(rec)
        for fmt in ("json", "summary", "markdown"):
            rendered = E.format_report(report, fmt)
            with self.subTest(fmt=fmt):
                self.assertNotIn(rec["sha256"], rendered)
                self.assertNotIn(secret_name, rendered)

    def test_dates(self) -> None:
        for s in ("2026-02-30", "20261202", "2027-02-01"):
            with self.subTest(s=s), self.assertRaises(E.SafeInputError):
                self.evaluate(dict(self.rec, recorded_on=s))

    def test_hash_validation(self) -> None:
        with self.assertRaises(E.SafeInputError):
            self.evaluate(dict(self.rec, sha256="bad"))

    def test_repeat_and_unknown_control(self) -> None:
        with self.assertRaises(E.SafeInputError):
            self.evaluate(self.rec, self.rec)
        with self.assertRaises(E.SafeInputError):
            self.evaluate(dict(self.rec, id="UNKNOWN"))

    def test_no_duplicate_or_nonfinite_json(self) -> None:
        p = self.root / "data.json"
        for raw in ('{"a":1,"a":2}', '{"a":Infinity}'):
            p.write_text(raw, encoding="utf-8")
            with self.subTest(raw=raw), self.assertRaises(E.SafeInputError):
                E.read_json(p)

    def test_read_json_utf8_bom_and_size_limit(self) -> None:
        bom_file = self.root / "bom.json"
        bom_file.write_bytes(b"\xef\xbb\xbf" + b'{"schema_version": 1, "attestations": []}')
        self.assertEqual(E.read_json(bom_file), {"schema_version": 1, "attestations": []})

        big_file = self.root / "big.json"
        big_file.write_bytes(b"{" + b" " * 200 + b"}")
        with self.assertRaises(E.SafeInputError):
            E.read_json(big_file, max_bytes=100)

    def test_read_json_rejects_non_regular_file(self) -> None:
        p = self.root / "fake_fifo.json"
        p.write_text("{}", encoding="utf-8")
        fake_st = os.stat_result((stat.S_IFIFO | 0o600, 0, 0, 1, 0, 0, 2, 0, 0, 0))
        with (
            mock.patch.object(E.os, "fstat", return_value=fake_st),
            self.assertRaises(E.SafeInputError),
        ):
            E.read_json(p)

    def test_file_digest_size_limit_and_regular_file_check(self) -> None:
        with mock.patch.object(E, "LIMIT", 4):
            with self.assertRaises(ValueError):
                E.file_digest(self.root, "doc")
            self.assertEqual(self.status(self.rec), "evidence_unavailable_or_unsafe")

        fake_st = os.stat_result((stat.S_IFIFO | 0o600, 0, 0, 1, 0, 0, 6, 0, 0, 0))
        with (
            mock.patch.object(E.os, "fstat", return_value=fake_st),
            self.assertRaises(ValueError),
        ):
            E.file_digest(self.root, "doc")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO를 만들 수 없는 플랫폼입니다")
    def test_fifo_rejected_without_blocking(self) -> None:
        # A real FIFO with no writer: a plain open("rb") would hang forever,
        # which the mocked-fstat tests above cannot detect.
        fifo = self.root / "pipe"
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            E.file_digest(self.root, "pipe")
        self.assertEqual(
            self.status(dict(self.rec, evidence="pipe")),
            "evidence_unavailable_or_unsafe",
        )
        with self.assertRaises(E.SafeInputError):
            E.read_json(fifo)

    def test_catalogue_is_packaged_resource(self) -> None:
        # The installed wheel must carry controls.json as package data; the
        # loader must not depend on a file sitting next to evidence.py.
        from importlib import resources

        resource = resources.files("kr_security_evidence").joinpath("controls.json")
        self.assertTrue(resource.is_file())
        self.assertEqual(
            E.load_catalogue(),
            json.loads(resource.read_text(encoding="utf-8")),
        )

    def test_catalog_utf8_under_legacy_stdio_encoding(self) -> None:
        # Simulate a Windows locale code page (cp1252/cp949): the child must
        # still emit UTF-8 instead of failing on Korean catalogue text.
        env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONUTF8="0")
        proc = subprocess.run(
            [sys.executable, str(E.ROOT / "evidence.py"), "catalog"],
            capture_output=True,
            env=env,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        catalogue = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(len(catalogue["controls"]), 14)

    def test_catalog_all_sources_and_unique_ids(self) -> None:
        sources = {x["id"]: x for x in self.cat["sources"]}
        controls = self.cat["controls"]
        self.assertEqual(len(controls), len({y["id"] for y in controls}))
        self.assertEqual({s.split()[0] for y in controls for s in y["sources"]}, set(sources))
        self.assertEqual(sources["MEDIA"]["anchor"], "제5·10\u201316조")

    def test_cli_init_record_and_check_exit_codes(self) -> None:
        manifest_path = self.root / "manifest.json"
        rc, out, err = self.run_cli(["init", str(manifest_path), "--kind", "개발"])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out), {"status": "initialized", "controls": 1})

        # Existing manifest cannot be overwritten without --force.
        rc, _, err = self.run_cli(["init", str(manifest_path)])
        self.assertEqual(rc, 2)
        self.assertIn("--force", err)

        # Overwrite with --empty --force.
        rc, out, _ = self.run_cli(["init", str(manifest_path), "--empty", "--force"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out), {"status": "initialized", "controls": 0})

        # Check returns exit code 1 when missing controls exist.
        rc, out, _ = self.run_cli(
            [
                "check",
                str(manifest_path),
                "--evidence-root",
                str(self.root),
                "--kind",
                "개발",
                "--as-of",
                "2026-12-16",
            ]
        )
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["counts"], {"missing": 1})

        # Record evidence for the only '개발' control (GOV-03).
        rc, out, err = self.run_cli(
            [
                "record",
                str(manifest_path),
                "--control",
                "GOV-03",
                "--evidence",
                "doc",
                "--evidence-root",
                str(self.root),
                "--recorded-on",
                "2026-12-01",
                "--review-due",
                "2027-01-01",
            ]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        rec_out = json.loads(out)
        self.assertEqual(rec_out["id"], "GOV-03")
        self.assertNotIn("sha256", out)
        self.assertNotIn("doc", out)

        # Check filtered by --kind 개발 now passes with exit code 0.
        rc, out, _ = self.run_cli(
            [
                "check",
                str(manifest_path),
                "--evidence-root",
                str(self.root),
                "--kind",
                "개발",
                "--as-of",
                "2026-12-16",
            ]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["counts"], {"evidence_recorded": 1})

    def test_cli_formats_output_and_default_as_of(self) -> None:
        manifest_path = self.root / "m.json"
        today = dt.date.today()
        due = (today + dt.timedelta(days=30)).isoformat()
        rc, _, _ = self.run_cli(
            [
                "record",
                str(manifest_path),
                "--control",
                "GOV-03",
                "--evidence",
                "doc",
                "--evidence-root",
                str(self.root),
                "--review-due",
                due,
            ]
        )
        self.assertEqual(rc, 0)

        out_md = self.root / "report.md"
        rc, stdout_text, stderr_text = self.run_cli(
            [
                "check",
                str(manifest_path),
                "--evidence-root",
                str(self.root),
                "--kind",
                "개발",
                "--format",
                "markdown",
                "--output",
                str(out_md),
            ]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(stdout_text, "")
        self.assertEqual(stderr_text, "")
        md_text = out_md.read_text(encoding="utf-8")
        self.assertIn("# 공공 보안 증빙 자체점검 보고서", md_text)
        self.assertIn("GOV-03", md_text)
        self.assertIn(today.isoformat(), md_text)
        self.assertNotIn(self.rec["sha256"], md_text)

        rc, summary_text, _ = self.run_cli(
            [
                "check",
                str(manifest_path),
                "--evidence-root",
                str(self.root),
                "--kind",
                "개발",
                "--format",
                "summary",
            ]
        )
        self.assertEqual(rc, 0)
        self.assertIn("evidence_recorded", summary_text)
        self.assertIn("GOV-03", summary_text)

    def test_cli_safe_error_vs_redacted_error(self) -> None:
        # SafeInputError prints static message without leaking input value.
        bad_manifest = self.root / "bad_schema.json"
        bad_manifest.write_text(
            json.dumps({"schema_version": 2, "attestations": []}),
            encoding="utf-8",
        )
        rc, _, err = self.run_cli(
            ["check", str(bad_manifest), "--evidence-root", str(self.root)]
        )
        self.assertEqual(rc, 2)
        self.assertIn("schema_version 1", err)
        self.assertNotIn("bad_schema.json", err)

        # JSONDecodeError and OSError are strictly redacted (never echo filename or content).
        secret_file = self.root / "TOP_SECRET_FILE.json"
        secret_file.write_text("{SECRET_TOKEN_12345", encoding="utf-8")
        rc, _, err = self.run_cli(
            ["check", str(secret_file), "--evidence-root", str(self.root)]
        )
        self.assertEqual(rc, 2)
        self.assertIn("입력 또는 파일 접근 오류", err)
        self.assertNotIn("SECRET_TOKEN_12345", err)
        self.assertNotIn("TOP_SECRET_FILE", err)

        missing_path = self.root / "PRIVATE_MISSING_NAME.json"
        rc, _, err = self.run_cli(
            ["check", str(missing_path), "--evidence-root", str(self.root)]
        )
        self.assertEqual(rc, 2)
        self.assertNotIn("PRIVATE_MISSING_NAME", err)

    def test_readme_demo_end_to_end(self) -> None:
        rc, out, err = self.run_cli(["catalog"])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertEqual(len(json.loads(out)["controls"]), 14)

        rc, out, err = self.run_cli(
            [
                "check",
                str(E.ROOT / "examples" / "manifest.json"),
                "--evidence-root",
                str(E.ROOT / "examples"),
                "--as-of",
                "2026-12-16",
            ]
        )
        self.assertEqual(rc, 1)
        self.assertEqual(err, "")
        rep = json.loads(out)
        self.assertEqual(
            rep["counts"],
            {
                "evidence_recorded": 1,
                "exclusion_review_needed": 1,
                "missing": 12,
            },
        )


if __name__ == "__main__":
    unittest.main()
