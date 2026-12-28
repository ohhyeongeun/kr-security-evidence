"""Bounded PNG envelope checks only. Never decode pixels or extract metadata."""
from zlib import crc32

SIGNATURE = b"\x89PNG\r\n\x1a\n"


def check_chunks(data):
    if not data.startswith(SIGNATURE):
        return "invalid_signature"
    buf = memoryview(data)
    offset = 8
    seen_data = False
    for index in range(65536):
        if offset + 12 > len(buf):
            return "missing_end_or_truncated"
        length = int.from_bytes(buf[offset:offset+4], "big")
        end = offset + 8 + length
        if end + 4 > len(buf):
            return "truncated_chunk"
        kind = data[offset+4:offset+8]
        if crc32(buf[offset+4:end]) != int.from_bytes(buf[end:end+4], "big"):
            return "crc_mismatch"
        if index == 0:
            if kind != b"IHDR" or length != 13:
                return "invalid_header"
            for pos in (offset+8, offset+12):
                if not 0 < int.from_bytes(buf[pos:pos+4], "big") <= 0x7fffffff:
                    return "invalid_dimensions"
        elif kind == b"IHDR":
            return "duplicate_header"
        elif kind == b"IDAT":
            seen_data |= length > 0
        elif kind == b"IEND":
            if length or not seen_data or end + 4 != len(buf):
                return "invalid_end_or_missing_data"
            return "ok"
        offset = end + 4
    return "chunk_limit"
