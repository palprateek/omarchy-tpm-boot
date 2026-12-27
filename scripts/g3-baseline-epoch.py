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
import os
import stat
import struct
import sys
from pathlib import Path

DB_GUID_BYTES = bytes.fromhex("cbb219d73a3d9645a3bcdad00e67656f")
EVENT_TYPE_VARIABLE = 0x80000001


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


TRUST_VARS = ["SecureBoot", "PK", "KEK", "db", "dbx"]
GUIDS_FOR = {
    "SecureBoot": ["8be4df61-93ca-11d2-aa0d-00e098032b8c"],
    "PK": ["8be4df61-93ca-11d2-aa0d-00e098032b8c"],
    "KEK": ["8be4df61-93ca-11d2-aa0d-00e098032b8c"],
    "db": ["d719b2cb-3d3a-4596-a3bc-dad00e67656f"],
    "dbx": ["d719b2cb-3d3a-4596-a3bc-dad00e67656f"],
}
VENDOR_GUID_BYTES_SET = VENDOR_GUIDS = {
    bytes.fromhex("61dfe48bca93d211aa0d00e098032b8c"),   # UEFI global variable GUID (LE)
    DB_GUID_BYTES,
}


def _read_efivar_nofollow(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"live efivar is not a regular file: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read()
    finally:
        if fd >= 0:
            os.close(fd)


def live_trust_map(efivars_dir):
    """name -> (sha256, len) from live efivars; case-insensitive GUID scan,
    unknown GUIDs ignored, disagreeing allowlisted copies refused, absent dbx = empty."""
    out = {}
    efivars_dir = Path(efivars_dir)
    try:
        entries = list(efivars_dir.iterdir())
    except OSError as exc:
        raise SystemExit(f"cannot list efivars dir {efivars_dir}: {exc}")
    for name in TRUST_VARS:
        allowed = {g.lower() for g in GUIDS_FOR[name]}
        prefix = f"{name}-"
        found = []
        for q in entries:
            if not q.name.startswith(prefix):
                continue
            guid = q.name[len(prefix):].lower()
            if guid not in allowed:
                continue
            raw = _read_efivar_nofollow(q)
            if len(raw) < 4:
                raise SystemExit(f"live {name} efivar too short")
            found.append(raw[4:])
        if not found:
            if name == "dbx":
                out[name] = (sha256_hex(b""), 0)
                continue
            raise SystemExit(f"live {name} efivar missing")
        if any(b != found[0] for b in found[1:]):
            raise SystemExit(f"live {name} allowlisted GUID disagreement")
        out[name] = (sha256_hex(found[0]), len(found[0]))
    return out


def log_trust_map(log_path):
    """name -> (sha256, len) for PCR7 variable events, or None if the log
    does not contain exactly one event per trust variable."""
    data = Path(log_path).read_bytes()
    off = 0
    # Linux binary_bios_measurements starts with a TCG2 log header pseudo-event:
    # TCG_PCR_EVENT (pcr=0, EV_NO_ACTION=3, 20-byte digest) followed by the
    # uint32 spec-event size and the "Spec ID Event03" event. Skip it when
    # present so both raw headerless fixtures and real logs parse identically.
    if len(data) >= 32 and struct.unpack_from("<II", data, 0) == (0, 3):
        spec_size = struct.unpack_from("<I", data, 28)[0]
        if 0 < spec_size <= len(data) - 32:
            off = 32 + spec_size
    found = {}
    while off + 12 <= len(data):
        pcr, etype, ndig = struct.unpack_from("<III", data, off)
        off += 12
        bad = False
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
        if pcr == 7 and etype == EVENT_TYPE_VARIABLE and len(event) >= 32 and event[:16] in VENDOR_GUID_BYTES_SET:
            namelen = struct.unpack_from("<Q", event, 16)[0]
            varlen = struct.unpack_from("<Q", event, 24)[0]
            name_off = 32
            try:
                name = event[name_off:name_off + namelen * 2].decode("utf-16-le", errors="strict")
            except Exception:
                return None
            payload = event[name_off + namelen * 2: name_off + namelen * 2 + varlen]
            if len(payload) != varlen or name in found:
                return None
            found[name] = (sha256_hex(payload), varlen)
    if set(found) != set(TRUST_VARS):
        return None
    return found


def candidate_boot_id(log_path):
    """boot_id from collector manifest.txt near the log, or None."""
    log_path = Path(log_path)
    for base in (log_path.parent, log_path.parent.parent):
        man = base / "manifest.txt"
        if man.is_file():
            for line in man.read_text(errors="replace").splitlines():
                if line.startswith("boot_id="):
                    return line.split("=", 1)[1].strip().replace("-", "")
    return None


def main():
    ap = argparse.ArgumentParser(description="select same-epoch, different-boot Type #1 baseline log")
    ap.add_argument("--efivars-dir", required=True)
    ap.add_argument("--boot-id-file", required=True,
                    help="current boot id file; same-boot candidates are refused (not independent)")
    ap.add_argument("logs", nargs="+")
    args = ap.parse_args()

    current_boot = Path(args.boot_id_file).read_text().strip().replace("-", "")
    want = live_trust_map(args.efivars_dir)
    for log in args.logs:
        try:
            got = log_trust_map(log)
        except Exception as exc:
            print(f"candidate {log}: unparseable ({exc})", file=sys.stderr)
            continue
        if got is None:
            print(f"candidate {log}: trust variable events incomplete/ambiguous", file=sys.stderr)
            continue
        boot = candidate_boot_id(log)
        if boot is None:
            print(f"candidate {log}: no collector manifest boot_id (provenance unknown; refused)", file=sys.stderr)
            continue
        if boot == current_boot:
            print(f"candidate {log}: boot_id {boot} == current boot (same-boot copy, not independent; refused)",
                  file=sys.stderr)
            continue
        mismatches = [n for n in TRUST_VARS if got[n] != want[n]]
        if mismatches:
            print(f"candidate {log}: trust epoch mismatch on {mismatches} (boot_id={boot})", file=sys.stderr)
            continue
        print(f"candidate {log}: same-epoch different-boot baseline boot_id={boot} "
              f"dbx sha256={got['dbx'][0]} bytes={got['dbx'][1]}", file=sys.stderr)
        print(log)
        return 0
    print("FAIL: no same-epoch different-boot baseline log matches live trust variables "
          f"(SecureBoot/PK/KEK/db/dbx) for current boot {current_boot}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
