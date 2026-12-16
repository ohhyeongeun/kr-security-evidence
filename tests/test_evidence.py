import hashlib
import tempfile
from pathlib import Path
import unittest
import evidence as E

class ReviewTest(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name).resolve()
        (self.root/"doc").write_bytes(b"sample")
        self.cat=E.read_json(E.ROOT/"controls.json")
        self.rec={"id":"GOV-01","state":"recorded","recorded_on":"2026-12-01",
                  "review_due":"2027-01-01","evidence":"doc",
                  "sha256":hashlib.sha256(b"sample").hexdigest()}

    def evaluate(self, *xs, now="2026-12-16"):
        return E.validate(self.cat,{"schema_version":1,"attestations":list(xs)},self.root,E.calendar_date(now))
    def status(self, rec, **kw):
        return self.evaluate(rec,**kw)["checks"][0]["status"]
    def test_documented_and_unreported(self):
        self.assertEqual(self.evaluate(self.rec)["counts"],{"evidence_recorded":1,"missing":13})
    def test_file_modified(self):
        (self.root/"doc").write_bytes(b"modified")
        self.assertEqual(self.status(self.rec),"hash_mismatch")
    def test_due_boundary(self):
        self.assertEqual(self.status(self.rec,now="2027-01-01"),"evidence_recorded")
        self.assertEqual(self.status(self.rec,now="2027-01-02"),"review_overdue")
    def test_missing_and_traversal(self):
        for p in ("missing","../doc","C:/test","/etc/hosts","./doc","x//y"):
            with self.subTest(p=p):
                self.assertEqual(self.status(dict(self.rec,evidence=p)),"evidence_unavailable_or_unsafe")
    def test_symlink(self):
        (self.root/"link").symlink_to(self.root/"doc")
        self.assertEqual(self.status(dict(self.rec,evidence="link")),"evidence_unavailable_or_unsafe")
    def test_exclusion_human_review_no_echo(self):
        r=self.evaluate({"id":"GOV-01","state":"review_exclusion","reason_code":"A_SECRET_TEXT"})
        self.assertEqual(r["checks"][0]["status"],"exclusion_review_needed")
        self.assertNotIn("A_SECRET_TEXT",str(r))
    def test_file_hash_not_in_output(self):
        self.assertNotIn(self.rec["sha256"],str(self.evaluate(self.rec)))
    def test_dates(self):
        for s in ("2026-02-30","20261202","2027-02-01"):
            with self.assertRaises(ValueError): self.evaluate(dict(self.rec,recorded_on=s))
    def test_hash_validation(self):
        with self.assertRaises(ValueError): self.evaluate(dict(self.rec,sha256="bad"))
    def test_repeat_and_unknown_control(self):
        with self.assertRaises(ValueError): self.evaluate(self.rec,self.rec)
        with self.assertRaises(ValueError): self.evaluate(dict(self.rec,id="UNKNOWN"))
    def test_no_duplicate_or_nonfinite_json(self):
        p=self.root/"data"
        for raw in ('{"a":1,"a":2}','{"a":Infinity}'):
            p.write_text(raw)
            with self.assertRaises(ValueError): E.read_json(p)
    def test_catalog_all_sources_and_unique_ids(self):
        sources={x["id"] for x in self.cat["sources"]}
        controls=self.cat["controls"]
        self.assertEqual(len(controls),len({y["id"] for y in controls}))
        self.assertEqual({s.split()[0] for y in controls for s in y["sources"]},sources)
