"""Offline EML evidence review. No attachment extraction or remote lookups."""
import argparse
from collections import Counter
from email import policy
from email.parser import BytesParser
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys
import unicodedata
from urllib.parse import urlsplit

LIMIT = 5 * 1024 * 1024
URL = re.compile(r"""https?://[^\s<>"']+""", re.I)
LABELS = {"distribution": ("대외비", "내부용", "confidential"),
          "personal_data": ("개인정보", "주민등록번호"),
          "payment": ("송금", "계좌 변경", "wire transfer")}


class Body(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.words = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script"):
            self.hidden += 1
        for key, value in attrs:
            if key in ("href", "src", "action") and value:
                self.links.append(value.strip())

    def handle_endtag(self, tag):
        if tag in ("style", "script"):
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, data):
        if not self.hidden:
            self.words.append(data)


def inspect(raw, preview=False):
    if not raw or len(raw) > LIMIT:
        raise ValueError
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not msg.keys():
        raise ValueError
    flags, labels, hosts = set(), set(), set()
    attachments, snippets = [], []
    todo = [msg]
    count = links = 0
    while todo:
        part = todo.pop()
        count += 1
        if count > 128:
            raise ValueError
        kind = part.get_content_type()
        file_part = part.is_attachment() or part.get_filename() is not None
        if part.is_multipart():
            if file_part or part.get_content_maintype() != "multipart":
                flags.add("nested_content_skipped")
            else:
                todo.extend(reversed(list(part.iter_parts())))
        else:
            data = part.get_payload(decode=True)
            if data is None:
                flags.add("unreadable_part")
            elif file_part or kind not in ("text/plain", "text/html"):
                attachments.append({"sha256": sha256(data).hexdigest(), "bytes": len(data)})
            else:
                try:
                    body = data.decode(part.get_content_charset() or "utf-8")
                except (LookupError, UnicodeError, ValueError):
                    flags.add("encoding_review")
                    body = data.decode("utf-8", "replace")
                targets = []
                if kind == "text/html":
                    parser = Body()
                    parser.feed(body)
                    parser.close()
                    body = " ".join(parser.words)
                    targets = parser.links
                targets.extend(URL.findall(body))
                for target in targets:
                    if not URL.match(target):
                        continue
                    links += 1
                    try:
                        host = urlsplit(target).hostname
                        if not host:
                            raise ValueError
                        hosts.add(host.encode("idna").decode("ascii").lower())
                    except (ValueError, UnicodeError):
                        flags.add("url_review")
                normalized = unicodedata.normalize("NFKC", body).casefold()
                for label, terms in LABELS.items():
                    if any(term in normalized for term in terms):
                        labels.add(label)
                if preview:
                    excerpt = " ".join(URL.sub("[URL]", body).split())[:400]
                    snippets.append("".join(c for c in excerpt if c.isprintable()))
        if part.defects:
            flags.add("mime_review")
    result = dict(sha256=sha256(raw).hexdigest(), http_references=links,
                  unique_hosts=len(hosts), attachments=attachments,
                  labels=sorted(labels), warnings=sorted(flags))
    if preview:
        result["local_preview"] = " ".join(snippets)[:400]
    return result


def ticket(rows):
    files = Counter(d for row in rows for d in {a["sha256"] for a in row["attachments"]})
    labels = sorted({label for row in rows for label in row["labels"]})
    warnings = sorted({w for row in rows for w in row["warnings"]})
    return (f"[메일 검토] 입력 {len(rows)}건 / 고유 원문 {len({r['sha256'] for r in rows})}건\n"
            f"HTTP(S) 참조 {sum(r['http_references'] for r in rows)}개 / "
            f"첨부·리소스 {sum(len(r['attachments']) for r in rows)}개 / "
            f"여러 입력에 공통인 파일 {sum(n > 1 for n in files.values())}종\n"
            f"본문 키워드 분류 {', '.join(labels) or '없음'}\n"
            f"분석 경고 {', '.join(warnings) or '없음'}\n"
            "담당자 확인 필요 · 악성 여부 미판정")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("files", type=Path, nargs="+")
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--ticket", action="store_true", help="Print counts and labels only")
    modes.add_argument("--preview", action="store_true", help="Include sensitive body excerpt")
    args = p.parse_args(argv)
    if len(args.files) > 20:
        p.error("최대 20건")
    rows = []
    for index, path in enumerate(args.files, 1):
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError
            with path.open("rb") as f:
                rows.append(inspect(f.read(LIMIT + 1), args.preview))
        except Exception:
            # Parser exceptions may contain confidential message content.
            print(f"입력 {index} 처리 실패 · 파일 형식과 크기를 확인하세요.", file=sys.stderr)
            return 2
    print(ticket(rows) if args.ticket else json.dumps(rows, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
