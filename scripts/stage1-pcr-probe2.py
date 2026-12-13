#!/usr/bin/env python3
"""Stage 1 PCR9/PCR12 construction probe v2 (READ-ONLY, run as root).

Usage:
  sudo python3 scripts/stage1-pcr-probe2.py \
      --candidate /var/lib/omafaze-stage1/candidate.efi \
      --cmdline /var/lib/omafaze-stage1/cmdline.txt

Tries aggregate constructions for:
  - PCR9 "Linux initrd" EV_EVENT_TAG digest (target d2d1440a...)
  - PCR12 "Global credentials initrd" aggregate digest (target cfe0f538...)
using credential plaintexts obtained via `systemd-creds decrypt`
(captured in memory only, never printed or stored) and candidate UKI
sections. Prints only MATCH lines and a final hits summary.
No ESP/firmware/TPM/LUKS mutation; decrypt is read-only w.r.t. TPM.
"""
import hashlib
import itertools
import struct
import subprocess
import sys
from pathlib import Path

TARGET12 = "cfe0f53817ae07e0088c7150817885ff66cfab6df76e0f0bb549eb1fba1cd19d"
TARGET9 = "d2d1440a8b4980feef3e4d27928aa0a62f0543706171bd5cbdbd33ab49ff8aee"


def H(b):
    return hashlib.sha256(b).digest()


def check(label, blob, target, sink):
    if H(blob).hex() == target:
        sink.append(label)
        print("MATCH", label, flush=True)


def main():
    cand_path = "/var/lib/omafaze-stage1/candidate.efi"
    cmd_path = "/var/lib/omafaze-stage1/cmdline.txt"
    for i, a in enumerate(sys.argv):
        if a == "--candidate" and i + 1 < len(sys.argv):
            cand_path = sys.argv[i + 1]
        if a == "--cmdline" and i + 1 < len(sys.argv):
            cmd_path = sys.argv[i + 1]

    uki = Path(cand_path).read_bytes()
    pe = struct.unpack_from("<I", uki, 0x3C)[0]
    coff = pe + 4
    nsec = struct.unpack_from("<H", uki, coff + 2)[0]
    optsize = struct.unpack_from("<H", uki, coff + 16)[0]
    secoff = coff + 20 + optsize
    payload = None
    for i in range(nsec):
        o = secoff + i * 40
        if uki[o:o + 8].rstrip(b"\0") == b".initrd":
            vs = struct.unpack_from("<I", uki, o + 8)[0]
            rp = struct.unpack_from("<I", uki, o + 20)[0]
            payload = uki[rp:rp + vs]
    assert payload is not None
    cmd = Path(cmd_path).read_bytes().rstrip(b"\n")
    cmd16 = cmd.decode().encode("utf-16-le") + b"\x00\x00"

    hits9 = []
    tag_id = bytes.fromhex("ec223b8f")
    name_ascii = b"Linux initrd\x00"
    name_utf16 = "Linux initrd".encode("utf-16-le")
    sec64 = b".initrd\x00"
    datas = {"payload": payload, "psha": H(payload)}
    prefixes = {
        "none": b"",
        "tagid": tag_id,
        "tagid+sz13+name": tag_id + struct.pack("<I", 13) + name_ascii,
        "tagid+sz21+name": tag_id + struct.pack("<I", 21) + name_ascii,
        "name16": name_utf16,
        "secname": b".initrd",
        "secname64": sec64,
        "cmd16": cmd16,
    }
    sizevars = {
        "szPayloadI": struct.pack("<I", len(payload)),
        "szPayloadQ": struct.pack("<Q", len(payload)),
        "szDataI": None,
    }
    for pn, pv in prefixes.items():
        for dn, dv in datas.items():
            check(f"PCR9 {pn}+{dn}", pv + dv, TARGET9, hits9)
            check(f"PCR9 {dn}+{pn}", dv + pv, TARGET9, hits9)
            for sn, sv in sizevars.items():
                if sv is None:
                    sv = struct.pack("<I", len(dv))
                check(f"PCR9 {pn}+{sn}+{dn}", pv + sv + dv, TARGET9, hits9)
                check(f"PCR9 {sn}+{pn}+{dn}", sv + pv + dv, TARGET9, hits9)
    print(f"PCR9 done hits={hits9}")

    creds = []
    for p in sorted(Path("/boot/loader/credentials").glob("*")):
        if not p.is_file():
            continue
        r = subprocess.run(["systemd-creds", "decrypt", str(p)],
                           capture_output=True)
        if r.returncode != 0:
            print(f"decrypt failed {p.name}: rc={r.returncode}")
            continue
        creds.append((p.name, p.read_bytes(), r.stdout))
        print(f"cred {p.name}: ciphertext={len(p.read_bytes())} plaintext={len(r.stdout)}")
    if not creds:
        print("no credentials decrypted; PCR12 probe skipped")
        return 0

    hits12 = []
    def ext(p, d):
        return H(p + d)

    for source_label, idx in [("ciphertext", 1), ("plaintext", 2)]:
        items = [(n, c[idx]) for n, c in [(n, ct, pt) for n, ct, pt in creds]]
        for perm in itertools.permutations(range(len(items))):
            ordered = [items[i] for i in perm]
            digests = [H(v) for _, v in ordered]
            check(f"PCR12 {source_label} concat-contents perm={perm}",
                  b"".join(v for _, v in ordered), TARGET12, hits12)
            check(f"PCR12 {source_label} concat-digests perm={perm}",
                  b"".join(digests), TARGET12, hits12)
            check(f"PCR12 {source_label} cmd16+digests perm={perm}",
                  cmd16 + b"".join(digests), TARGET12, hits12)
            acc = bytes(32)
            for d in digests:
                acc = ext(acc, d)
            if acc.hex() == TARGET12:
                hits12.append(f"ext-chain {source_label} {perm}")
                print(f"MATCH PCR12 ext-chain {source_label} {perm}")
            for nmode in ("name+val", "val+name", "name16+val", "name+valsha"):
                if nmode == "name+val":
                    blob = b"".join(n.encode() + v for n, v in ordered)
                elif nmode == "val+name":
                    blob = b"".join(v + n.encode() for n, v in ordered)
                elif nmode == "name16+val":
                    blob = b"".join(n.encode("utf-16-le") + v for n, v in ordered)
                else:
                    blob = b"".join(H(n.encode() + v) for n, v in ordered)
                check(f"PCR12 {source_label} {nmode} perm={perm}", blob, TARGET12, hits12)
    print(f"PCR12 done hits={hits12}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
