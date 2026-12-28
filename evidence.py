"""Offline evidence register. A matching hash does not prove compliance."""
from png_check import check_chunks
import argparse
import collections
import datetime as dt
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys

ROOT = Path(__file__).resolve().parent
LIMIT = 32 * 1024 * 1024
MAX_RECORDS = 100
HEX = re.compile(r"[a-f0-9]{64}\Z")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")

def unique(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("중복 JSON 키")
        out[k] = v
    return out

def reject_constant(_):
    raise ValueError("JSON에서 NaN·Infinity를 허용하지 않습니다")

def read_json(path, max_bytes=1024*1024):
    with path.open("rb") as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("JSON 크기 한도 초과")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)

def calendar_date(v):
    if not isinstance(v,str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",v):
        raise ValueError("날짜는 YYYY-MM-DD 형식이어야 합니다")
    return dt.date.fromisoformat(v)

def file_digest(root, rel, *, png_buffer=None):
    if not isinstance(rel, str) or len(rel) > 260 or "\\" in rel or ":" in rel or any(ord(c)<32 for c in rel):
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
    if not real.is_relative_to(root) or not real.is_file():
        raise ValueError("not an in-scope regular file")
    if real.stat().st_size > LIMIT:
        raise ValueError("file size limit")
    digest=hashlib.sha256()
    count=0
    with real.open("rb") as f:
        for b in iter(lambda: f.read(1024*1024), b""):
            count+=len(b)
            if count>LIMIT:
                raise ValueError("file size limit")
            digest.update(b)
            if png_buffer is not None:
                png_buffer.extend(b)
    return digest.hexdigest()

def validate(catalogue, records, evidence_root, as_of, *, check_png=False):
    if type(records) is not dict or set(records) != {"schema_version","attestations"} or type(records["schema_version"]) is not int or records["schema_version"]!=1:
        raise ValueError("schema_version 1과 attestations가 필요합니다")
    entries=records["attestations"]
    if not isinstance(entries,list) or len(entries)>MAX_RECORDS:
        raise ValueError("attestations에는 최대 100개만 입력할 수 있습니다")
    expected={c["id"]:c for c in catalogue["controls"]}
    byid={}
    for item in entries:
        if not isinstance(item,dict) or not isinstance(item.get("id"),str) or item["id"] not in expected or item["id"] in byid:
            raise ValueError("유효한 점검 ID를 중복 없이 입력하세요")
        state=item.get("state")
        if state == "recorded":
            if set(item)!={"id","state","recorded_on","review_due","evidence","sha256"}:
                raise ValueError("recorded 상태의 필수 필드를 확인하세요")
            if not isinstance(item["sha256"],str) or not HEX.fullmatch(item["sha256"]):
                raise ValueError("sha256은 소문자 64자리 16진수입니다")
            date,due=calendar_date(item["recorded_on"]),calendar_date(item["review_due"])
            if date>due or date>as_of:
                raise ValueError("기록일, 검토기준일, 재검토기한 순서를 확인하세요")
        elif state == "review_exclusion":
            if set(item)!={"id","state","reason_code"} or not isinstance(item["reason_code"],str) or not TOKEN.fullmatch(item["reason_code"]):
                raise ValueError("제외 요청에는 64자 이하 사유 코드만 허용합니다")
        else:
            raise ValueError("state는 recorded 또는 review_exclusion입니다")
        byid[item["id"]]=item
    report=[]
    for key, control in expected.items():
        row={k:control[k] for k in ("id","title","scope","sources","kind")}
        item=byid.get(key)
        if item is None:
            row["status"]="missing"
        elif item["state"]=="review_exclusion":
            row["status"]="exclusion_review_needed"
        else:
            try:
                rel = item["evidence"]
                inspect = check_png and isinstance(rel, str) and rel.lower().endswith(".png")
                buf = bytearray() if inspect else None
                actual = file_digest(evidence_root, rel, png_buffer=buf)
                if inspect:
                    row["png_check"] = check_chunks(buf)
                    del buf
                row["status"]=("hash_mismatch" if actual!=item["sha256"] else
                               "png_review_needed" if inspect and row["png_check"] != "ok" else
                               "review_overdue" if calendar_date(item["review_due"])<as_of else
                               "evidence_recorded")
            except (OSError,ValueError,RuntimeError):
                row["status"]="evidence_unavailable_or_unsafe"
        report.append(row)
    stats=dict(sorted(collections.Counter(r["status"] for r in report).items()))
    return {"catalog_version":catalogue["version"],"as_of":as_of.isoformat(),"counts":stats,"checks":report,
            "notice":"증빙 존재·무결성·재검토 시점만 확인. 인증, 적합성 판단 또는 공식 문서가 아님."}

def main(argv=None):
    p=argparse.ArgumentParser(description="공공 보안 주제별 오프라인 증빙 자체점검")
    sub=p.add_subparsers(dest="op",required=True)
    sub.add_parser("catalog")
    run=sub.add_parser("check")
    run.add_argument("manifest",type=Path)
    run.add_argument("--evidence-root",type=Path,required=True)
    run.add_argument("--check-png", action="store_true", help="PNG 증빙 청크 및 CRC 검사")
    run.add_argument("--as-of",required=True)
    try:
        a=p.parse_args(argv)
        c=read_json(ROOT/"controls.json")
        if a.op=="catalog":
            report=c
        else:
            root=a.evidence_root.resolve(strict=True)
            if not root.is_dir():
                raise ValueError("증빙 루트를 폴더로 지정하세요")
            report=validate(c,read_json(a.manifest),root,calendar_date(a.as_of),check_png=a.check_png)
        print(json.dumps(report,ensure_ascii=False,indent=2))
        if a.op=="catalog":
            return 0
        return int(any(k!="evidence_recorded" for k in report["counts"]))
    except (OSError, ValueError, RuntimeError) as e:
        # JSON decode details may contain paths or source content. Never print them.
        print("입력 또는 파일 접근 오류. README의 입력 형식과 경로를 확인하세요.",file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
