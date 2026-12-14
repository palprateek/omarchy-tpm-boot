#!/usr/bin/env python3
"""Segment-aware enumeration of enrollment entries in initrd images.

Mirrors the Rust coordinator parser's canonicalization rules
(src/boot/prospective.rs: normalize_cpio_path + duplicate checks):
strip leading '/' and './' prefixes, trim trailing '/', and the
enrollment files are exactly
etc/omafaze-disk/enrollment/{enrollment.json,signer.pub,sealed.pub,
sealed.priv}. Traverses concatenated segments exactly as the Rust
parser does: plain newc segments, zstd-compressed segments
(decompressed once, recursively parsed as plain segments), and
zero padding between segments. Prints every enrollment occurrence
(segment label, canonical path, raw name, file type, size, SHA-256;
never contents) plus per-file counts. Exit 1 unless each canonical
enrollment path occurs exactly once across ALL input images (pass
.ucode and .initrd extracts together when both exist), the
enrollment directory component is a directory, and no unexpected
file appears under the enrollment directory.
"""
import hashlib
import sys

CPIO_MAGIC = b"070701"
ZSTD_MAGIC = bytes.fromhex("28b52ffd")
ENROLL_PREFIX = "etc/omafaze-disk/enrollment/"
ENROLL_DIR = ENROLL_PREFIX.rstrip("/")
ENROLL_FILES = ("enrollment.json", "signer.pub", "sealed.pub", "sealed.priv")
MAX_DECOMPRESSED = 512 * 1024 * 1024
MAX_ENTRIES = 65536


def canonical(raw):
    p = raw
    while p.startswith("/") or p.startswith("./"):
        p = p[1:] if p.startswith("/") else p[2:]
    return p.rstrip("/")


def parse_cpio(data, start, label, out, counter):
    cursor = start
    while True:
        counter[0] += 1
        if counter[0] > MAX_ENTRIES:
            raise ValueError(f"{label}: cpio entry limit exceeded")
        if cursor + 110 > len(data):
            raise ValueError(f"{label}: truncated cpio header at {cursor}")
        hdr = data[cursor:cursor + 110]
        if hdr[:6] != CPIO_MAGIC:
            raise ValueError(f"{label}: bad cpio magic at {cursor}")

        def field(a, b):
            return int(hdr[a:b].decode("ascii"), 16)

        mode = field(14, 22)
        filesize = field(54, 62)
        namesize = field(94, 102)
        name_bytes = data[cursor + 110:cursor + 110 + namesize]
        if not name_bytes or name_bytes[-1:] != b"\0":
            raise ValueError(f"{label}: unterminated cpio filename at {cursor}")
        raw_name = name_bytes[:namesize - 1].decode("utf-8")
        if "\0" in raw_name:
            raise ValueError(f"{label}: embedded NUL in cpio filename at {cursor}")
        after_name = 110 + namesize
        name_pad = (4 - (after_name % 4)) % 4
        data_start = cursor + after_name + name_pad
        payload = data[data_start:data_start + filesize]
        if len(payload) != filesize:
            raise ValueError(f"{label}: truncated cpio payload at {cursor}")
        data_pad = (4 - (filesize % 4)) % 4
        cursor = data_start + filesize + data_pad
        if raw_name == "TRAILER!!!":
            if filesize != 0:
                raise ValueError(f"{label}: non-empty TRAILER!!!")
            return cursor
        if raw_name == ".":
            continue
        path = canonical(raw_name)
        ftype = mode & 0o170000
        if path == ENROLL_DIR or path.startswith(ENROLL_PREFIX):
            out.append({
                "segment": label,
                "raw_name": raw_name,
                "path": path,
                "file_type": oct(ftype),
                "size": filesize,
                "sha256": (hashlib.sha256(payload).hexdigest()
                           if ftype == 0o100000 else "-"),
            })


def iter_parse(data, label, allow_zstd, out, budget, counter):
    off = 0
    seg = 0
    while True:
        while off < len(data) and data[off] == 0:
            off += 1
        if off >= len(data):
            return
        if data[off:off + 6] == CPIO_MAGIC:
            off = parse_cpio(data, off, f"{label}/plain{seg}", out, counter)
            seg += 1
        elif allow_zstd and data[off:off + 4] == ZSTD_MAGIC:
            from compression import zstd
            d = zstd.ZstdDecompressor()
            flat = data[off:]
            chunks = []
            total = 0
            inp = flat
            while True:
                chunk = d.decompress(inp, max_length=64 * 1024 * 1024)
                chunks.append(chunk)
                total += len(chunk)
                inp = b""
                if total > budget[0]:
                    raise ValueError(f"{label}: decompressed segment exceeds budget")
                if d.eof or d.needs_input:
                    break
            decompressed = b"".join(chunks)
            consumed = len(flat) - len(d.unused_data)
            if consumed <= 0:
                raise ValueError(f"{label}: zstd frame consumed 0 bytes")
            budget[0] -= len(decompressed)
            iter_parse(decompressed, f"{label}/zstd{seg}", False, out, budget, counter)
            off += consumed
            seg += 1
        else:
            raise ValueError(f"{label}: unsupported segment magic at {off}: "
                             f"{data[off:off + 4].hex()}")


def main(argv):
    if len(argv) < 2:
        print("usage: enumerate-enrollment.py <image> [<image>...]", file=sys.stderr)
        return 2
    out = []
    budget = [MAX_DECOMPRESSED]
    counter = [0]
    ok = True
    for path in argv[1:]:
        label = path.rsplit("/", 1)[-1]
        try:
            data = open(path, "rb").read()
            iter_parse(data, label, True, out, budget, counter)
        except Exception as exc:
            print(f"ENUMERATE_ERROR: {path}: {exc}")
            ok = False
    counts = {f: 0 for f in ENROLL_FILES}
    for e in out:
        print(f"seg={e['segment']} path={e['path']} type={e['file_type']} "
              f"size={e['size']} sha256={e['sha256']} raw={e['raw_name']}")
        if e["path"] == ENROLL_DIR:
            if e["file_type"] != "0o40000":
                print(f"UNSAFE enrollment dir component type: {e['file_type']}")
                ok = False
            continue
        rel = e["path"][len(ENROLL_PREFIX):]
        if rel in counts:
            counts[rel] += 1
            if e["file_type"] != "0o100000":
                print(f"UNSAFE enrollment file type for {rel}: {e['file_type']}")
                ok = False
        else:
            print(f"UNEXPECTED enrollment entry: {rel}")
            ok = False
    for f in ENROLL_FILES:
        print(f"count {f}={counts[f]}")
        if counts[f] != 1:
            ok = False
    print("ENROLLMENT_ENUMERATION_OK" if ok else "ENROLLMENT_ENUMERATION_BAD")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
