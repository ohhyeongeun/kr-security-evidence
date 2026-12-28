import datetime
import hashlib
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

import evidence
from png_check import SIGNATURE, check_chunks


def chunk(name, data=b""):
    return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))


header = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
pixels = chunk(b"IDAT", zlib.compress(b"\0\0"))
end = chunk(b"IEND")
png = SIGNATURE + header + pixels + end
bad = png[:-1] + bytes([png[-1] ^ 1])


class PngTest(unittest.TestCase):
    def test_structure(self):
        self.assertEqual(check_chunks(png), "ok")
        self.assertEqual(check_chunks(bad), "crc_mismatch")
        for sample in [b"", png[:-2], png+b"x", SIGNATURE+header+end,
                       SIGNATURE+header+header+pixels+end, SIGNATURE+b"\xff"*12]:
            with self.subTest(size=len(sample)):
                self.assertNotEqual(check_chunks(sample), "ok")

    def test_register(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            cat = evidence.read_json(evidence.ROOT / "controls.json")
            item = dict(id=cat["controls"][0]["id"], state="recorded", evidence="shot.PNG",
                        recorded_on="2026-12-01", review_due="2027-01-01",
                        sha256=hashlib.sha256(bad).hexdigest())
            def status(**options):
                return evidence.validate(cat, dict(schema_version=1, attestations=[item]),
                                         root, datetime.date(2026, 12, 28), **options)["checks"][0]["status"]
            path = root / item["evidence"]
            path.write_bytes(bad)
            self.assertEqual(status(), "evidence_recorded")
            self.assertEqual(status(check_png=True), "png_review_needed")
            path.write_bytes(png)
            self.assertEqual(status(check_png=True), "hash_mismatch")
            item["sha256"] = hashlib.sha256(png).hexdigest()
            self.assertEqual(status(check_png=True), "evidence_recorded")
