import contextlib
import hashlib
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import mail_review as m

DEMO = Path(__file__).resolve().parents[1] / "examples/demo.eml"
RAW = DEMO.read_bytes()


class MailReview(unittest.TestCase):
    def test_default(self):
        with patch("socket.socket", side_effect=AssertionError):
            row = m.inspect(RAW)
        self.assertEqual(row["sha256"], hashlib.sha256(RAW).hexdigest())
        self.assertEqual(row["attachments"], [{"bytes": 3, "sha256": hashlib.sha256(b"abc").hexdigest()}])
        self.assertEqual(row["labels"], ["distribution", "payment"])
        self.assertEqual(row["http_references"], 1)
        for value in ["demo", "example.invalid", "계좌", "local_preview"]:
            self.assertNotIn(value, json.dumps(row, ensure_ascii=False))

    def test_ticket(self):
        row = m.inspect(RAW)
        text = m.ticket([row, row])
        self.assertIn("고유 원문 1건", text)
        self.assertIn("공통인 파일 1종", text)
        self.assertNotIn(row["sha256"], text)
        self.assertNotIn(row["attachments"][0]["sha256"], text)

    def test_preview(self):
        row = m.inspect(RAW.replace(b"<p>", b"<script>secret</script><p>"), True)
        self.assertEqual(row["local_preview"], "내부용 계좌 변경 요청 문서")

    def test_korean(self):
        data = b"Content-Type: text/plain; charset=euc-kr\n\n" + "개인정보".encode("euc-kr")
        self.assertEqual(m.inspect(data)["labels"], ["personal_data"])

    def test_urls(self):
        row = m.inspect(b"Subject: X\n\nhttps://a.invalid https://A.invalid/x http://[")
        self.assertEqual(row["unique_hosts"], 1)
        self.assertIn("url_review", row["warnings"])

    def test_defects(self):
        self.assertIn("mime_review", m.inspect(RAW.split(b"--demo-42--")[0])["warnings"])
        self.assertIn("encoding_review", m.inspect(RAW.replace(b"utf-8", b"bad-charset"))["warnings"])

    def test_limits(self):
        for raw in [b"", b"no headers", b"x" * (m.LIMIT + 1),
                    RAW.replace(b"--demo-42--", b"--demo-42\n\nx\n" * 129 + b"--demo-42--")]:
            with self.assertRaises(ValueError):
                m.inspect(raw)

    def test_no_partial_output(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(m.main([str(DEMO), "missing-private.eml"]), 2)
        self.assertFalse(out.getvalue())
        self.assertNotIn("private", err.getvalue())
