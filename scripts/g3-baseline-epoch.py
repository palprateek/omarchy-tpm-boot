#!/usr/bin/env python3
"""Select a same-epoch Type #1 baseline event log for candidate verification.

The historical Type #1 baseline log is only comparable to the
current boot when both logs measure the same dbx content.
Comparing predictions across a firmware trust epoch change (e.g.
the pre-M7 absent-dbx log vs the post-M7 populated-dbx baseline)
fails on PCR7 alone and proves nothing about the candidate.

Usage:
  g3-baseline-epoch.py --efivars-dir DIR LOG [LOG...]

Prints the first candidate log (in the given order, newest first
as supplied by the caller) whose dbx variable event payload
hashes identically to the live dbx ESL body. Absence is exact:
live dbx file absent <=> log dbx event with zero-length payload.
Exit 1 (no selection) if no candidate matches; fail-closed.
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

DB_GUID_BYTES = bytes.fromhex("cbb219d73a3d9645a3bcdad00e67656f")
EVENT_TYPE_VARIABLE = 0x80000001


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def live_dbx_hash(efivars_dir):
    p = Path(efivars_dir) / "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
    if not p.exists():
        return sha256_hex(b""), 0
    raw = p.read_bytes()
    if len(raw) < 4:
        raise SystemExit(f"live dbx efivar too short: {p}")
    body = raw[4:]
    return sha256_hex(body), len(body)


def log_dbx_payload(log_path):
    """SHA-256 of the dbx VariableData in the log's PCR7 dbx event, or None."""
    data = Path(log_path).read_bytes()
    off = 0
    found = []
    while off + 12 <= len(data):
        pcr, etype, ndig = struct.unpack_from("<III", data, off)
        off += 12
        for _ in range(ndig):
            if off + 2 > len(data):
                return None
            alg = struct.unpack_from("<H", data, off)[0]
            off += 2
            dlen = {0x0004: 20, 0x000B: 32, 0x000C: 48, 0x000D: 64}.get(alg)
            if dlen is None:
                return None
            off += dlen
        if off + 4 > len(data):
            return None
        esize = struct.unpack_from("<I", data, off)[0]
        off += 4
        event = data[off:off + esize]
        off += esize
        if pcr == 7 and etype == EVENT_TYPE_VARIABLE and len(event) >= 24 and event[:16] == DB_GUID_BYTES:
            namelen = struct.unpack_from("<Q", event, 16)[0]
            voff = 24
            if voff + 8 > len(event):
                return None
            varlen = struct.unpack_from("<Q", event, voff)[0]
            # Layout: guid(16) namelen(u64) varlen(u64) name(utf16) data[varlen]
            name_off = voff + 8
            name = event[name_off:name_off + namelen * 2].decode("utf-16-le", errors="strict")
            if name == "dbx":
                found.append(event[name_off + namelen * 2: name_off + namelen * 2 + varlen])
    if len(found) != 1:
        return None
    return found[0]


def main():
    ap = argparse.ArgumentParser(description="select same-epoch Type #1 baseline log")
    ap.add_argument("--efivars-dir", required=True)
    ap.add_argument("logs", nargs="+")
    args = ap.parse_args()

    want_hash, want_len = live_dbx_hash(args.efivars_dir)
    for log in args.logs:
        try:
            payload = log_dbx_payload(log)
        except Exception as exc:
            print(f"candidate {log}: unparseable ({exc})", file=sys.stderr)
            continue
        if payload is None:
            print(f"candidate {log}: no unique dbx PCR7 event", file=sys.stderr)
            continue
        digest = sha256_hex(payload)
        print(f"candidate {log}: dbx bytes={len(payload)} sha256={digest}", file=sys.stderr)
        if digest == want_hash and len(payload) == want_len:
            print(log)
            return 0
    print(f"FAIL: no same-epoch baseline log matches live dbx sha256={want_hash} bytes={want_len}",
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
