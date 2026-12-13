#!/usr/bin/env python3
"""Stage 1 PCR9/PCR12 credential-measurement probe (READ-ONLY, run as root).

Usage (physical host, still in calibration boot preferred):
  sudo python3 scripts/stage1-pcr-probe.py --diag-dir /tmp/opencode/stage1-diag/<ts>

Copies the binary TPM event log and the firmware `db` variable into
the diag dir (0644) for offline PCR7 serialization analysis, and tries
candidate digest constructions for:
  - PCR9 "Linux initrd" EV_EVENT_TAG digest (target d2d1440a...)
  - PCR12 "Global credentials initrd" aggregate digest (target cfe0f538...)
against credential file contents and the candidate initrd payload.
Prints only MATCH lines plus the copied artifacts' hashes. Credential
contents are never printed; only digests of candidate constructions.
Writes nothing outside --diag-dir. No ESP/firmware/TPM mutation.
"""
import argparse
import hashlib
import itertools
import os
import struct
import sys
from pathlib import Path

TARGET12 = "cfe0f53817ae07e0088c7150817885ff66cfab6df76e0f0bb549eb1fba1cd19d"
TARGET9I = "d2d1440a8b4980feef3e4d27928aa0a62f0543706171bd5cbdbd33ab49ff8aee"


def H(b):
    return hashlib.sha256(b).digest()


def ext(p, d):
    return H(p + d)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--diag-dir", required=True)
    ap.add_argument("--creds-dir", default="/boot/loader/credentials")
    ap.add_argument("--candidate", default="/var/lib/omafaze-stage1/candidate.efi")
    args = ap.parse_args()
    diag = Path(args.diag_dir)
    diag.mkdir(parents=True, exist_ok=True)

    for src, dst in [
        ("/sys/kernel/security/tpm0/binary_bios_measurements", diag / "eventlog-post.bin"),
    ]:
        try:
            data = Path(src).read_bytes()
            dst.write_bytes(data)
            os.chmod(dst, 0o644)
            print(f"copied {src} -> {dst} sha256={H(data).hex()}")
        except OSError as e:
            print(f"copy failed {src}: {e}")
    for var in ("db", "dbx", "KEK", "PK"):
        for f in Path("/sys/firmware/efi/efivars").glob(f"{var}-*"):
            try:
                data = f.read_bytes()
                out = diag / f"efivar-{var}.bin"
                out.write_bytes(data)
                os.chmod(out, 0o644)
                print(f"copied {f.name} size={len(data)} sha256={H(data).hex()}")
            except OSError as e:
                print(f"copy failed {f}: {e}")

    creds = []
    for p in sorted(Path(args.creds_dir).glob("*")):
        if p.is_file():
            creds.append((p.name, p.read_bytes()))
    print(f"credentials: {[(n, len(c)) for n, c in creds]}")

    cmd = Path("/var/lib/omafaze-stage1/cmdline.txt").read_bytes().rstrip(b"\n")
    cmd16 = cmd.decode().encode("utf-16-le") + b"\x00\x00"
    target12 = TARGET12
    hits = []

    def trycand(label, blob):
        if H(blob).hex() == target12:
            hits.append(label)
            print("MATCH PCR12:", label)

    names = [n for n, _ in creds]
    for perm in itertools.permutations(range(len(creds))):
        ordered = [creds[i] for i in perm]
        digests = [H(c) for _, c in ordered]
        trycand(f"concat-contents perm={perm}", b"".join(c for _, c in ordered))
        trycand(f"concat-digests perm={perm}", b"".join(digests))
        trycand(f"cmd16+digests perm={perm}", cmd16 + b"".join(digests))
        trycand(f"digests+cmd16 perm={perm}", b"".join(digests) + cmd16)
        acc = bytes(32)
        for d in digests:
            acc = ext(acc, d)
        if acc.hex() == target12:
            hits.append(f"ext-chain perm={perm}")
            print("MATCH PCR12 ext-chain:", perm)
        # name+value digests
        nd = [H(n.encode() + c) for n, c in ordered]
        trycand(f"concat name+content digests perm={perm}", b"".join(nd))
        trycand(f"concat utf16name digests perm={perm}",
                b"".join(H(n.encode("utf-16-le") + c) for n, c in ordered))
    # single-cred and pair subsets (in case only some creds are measured by stub)
    for r in range(1, len(creds) + 1):
        for combo in itertools.permutations(range(len(creds)), r):
            blob = b"".join(H(creds[i][1]) for i in combo)
            if H(blob).hex() == target12:
                hits.append(f"subset digests {combo}")
                print("MATCH PCR12 subset digests:", combo)
    print(f"PCR12 probe done hits={hits}")

    # PCR9 Linux initrd candidates against target
    try:
        data = Path(args.candidate).read_bytes()
    except OSError as e:
        print(f"candidate read failed: {e}")
        return 1
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    coff = pe + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    optsize = struct.unpack_from("<H", data, coff + 16)[0]
    secoff = coff + 20 + optsize
    payload = None
    for i in range(nsec):
        o = secoff + i * 40
        if data[o:o+8].rstrip(b"\0") == b".initrd":
            vs = struct.unpack_from("<I", data, o + 8)[0]
            rp = struct.unpack_from("<I", data, o + 20)[0]
            payload = data[rp:rp + vs]
    if payload is None:
        print("no .initrd section")
        return 1
    tag_id = bytes.fromhex("ec223b8f")
    tag_name = b"Linux initrd\x00"
    found9 = []
    name_variants = {
        "name_ascii": b"Linux initrd",
        "name_utf16": "Linux initrd".encode("utf-16-le"),
        "secname": b".initrd",
        "secname_utf16": ".initrd".encode("utf-16-le"),
    }
    for nname, nv in name_variants.items():
        for dname, dv in [("payload", payload), ("payload_sha", H(payload))]:
            for sname, sz in [("13", struct.pack("<I", 13)), ("21", struct.pack("<I", 21)),
                              ("len", struct.pack("<I", len(dv))), ("none", b"")]:
                for blob, lab in [
                    (tag_id + sz + tag_name + nv + dv, "tag+size+name+namevar+data"),
                    (nv + dv, "namevar+data"),
                    (tag_id + sz + nv + dv, "tag+size+namevar+data"),
                ]:
                    if H(blob).hex() == TARGET9I:
                        found9.append((nname, dname, sname, lab))
                        print("MATCH PCR9 initrd:", found9[-1])
    print(f"PCR9 probe done hits={found9}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
