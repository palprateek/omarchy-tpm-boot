#!/usr/bin/env python3
"""Stage 1 PCR9/PCR12 combined-initrd probe (READ-ONLY, run as root).

Usage:
  sudo python3 scripts/stage1-pcr-probe3.py

Reconstructs systemd-stub pack_cpio archives (src/boot/cpio.c, v262)
for loader credentials and the .osrel literal, then tests:
  - PCR12 digest == sha256(global-credentials cpio archive)
  - PCR9 "Linux initrd" digest == sha256(combined final initrd)
    = ALIGN4(base .initrd payload) || ALIGN4(creds cpio)
      [ || ALIGN4(osrel cpio) ]   (each component zero-padded to 4)
Prints only MATCH lines and aggregate hashes. Credential file contents
are read to build archives but never printed or stored. Also reports
whether the boot-secret mixin file exists on the ESP (its presence
means a boot-secret component we cannot reconstruct from the OS may
also be present in the combined buffer). No ESP/TPM mutation.
"""
import hashlib
import struct
import sys
from pathlib import Path

TARGET12 = "cfe0f53817ae07e0088c7150817885ff66cfab6df76e0f0bb549eb1fba1cd19d"
TARGET9 = "d2d1440a8b4980feef3e4d27928aa0a62f0543706171bd5cbdbd33ab49ff8aee"
TRAILER = (b"070701" + b"00000000" * 4 + b"00000001" +
           b"00000000" * 6 + b"0000000B" + b"00000000" + b"TRAILER!!!\x00\x00\x00\x00")
assert len(TRAILER) == 124


def H(b):
    return hashlib.sha256(b).digest()


def word(v):
    return ("%08x" % v).encode()


def pad4(buf, start_len=0):
    while len(buf) % 4:
        buf += b"\x00"
    return buf


def pack_dir(path, mode, inode):
    name = path.encode() + b"\x00"
    hdr = b"070701" + b"".join(word(x) for x in [
        inode, mode | 0o040000, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name), 0])
    return pad4(hdr + name)


def pack_file(fullname, contents, access_mode, inode):
    name = fullname.encode() + b"\x00"
    hdr = b"070701" + b"".join(word(x) for x in [
        inode, access_mode | 0o100000, 0, 0, 1, 0, len(contents), 0, 0, 0, 0, len(name), 0])
    out = pad4(hdr + name)
    out += contents
    while len(out) % 4:
        out += b"\x00"
    return out


def archive(prefix_dirs, files, dir_mode, access_mode):
    """prefix_dirs: list of (path, mode) directory inodes in order."""
    buf = b""
    inode = 1
    for path, mode in prefix_dirs:
        buf += pack_dir(path, mode, inode)
        inode += 1
    for name, contents in files:
        buf += pack_file(name, contents, access_mode, inode)
        inode += 1
    buf += TRAILER
    return buf


def align4(b):
    return b + b"\x00" * ((4 - len(b) % 4) % 4)


def main():
    creds_dir = Path("/boot/loader/credentials")
    cred_files = sorted(
        [p for p in creds_dir.glob("*.cred") if p.is_file()],
        key=lambda p: p.name.encode("utf-16-le"),
    )
    print("creds:", [(p.name, p.stat().st_size) for p in cred_files])
    cred_archive = archive(
        [(".extra", 0o555), (".extra/global_credentials", 0o500)],
        [(f".extra/global_credentials/{p.name}", p.read_bytes()) for p in cred_files],
        0o500, 0o400,
    )
    cred_sha = H(cred_archive).hex()
    print(f"creds_cpio len={len(cred_archive)} sha256={cred_sha} targetPCR12={TARGET12} match={cred_sha == TARGET12}")

    uki = Path("/var/lib/omafaze-stage1/candidate.efi").read_bytes()
    pe = struct.unpack_from("<I", uki, 0x3C)[0]
    coff = pe + 4
    nsec = struct.unpack_from("<H", uki, coff + 2)[0]
    optsize = struct.unpack_from("<H", uki, coff + 16)[0]
    secoff = coff + 20 + optsize
    secs = {}
    for i in range(nsec):
        o = secoff + i * 40
        nm = uki[o:o + 8].rstrip(b"\0").decode()
        vs = struct.unpack_from("<I", uki, o + 8)[0]
        rp = struct.unpack_from("<I", uki, o + 20)[0]
        secs[nm] = uki[rp:rp + vs]
    payload = secs[".initrd"]
    osrel_archive = archive(
        [(".extra", 0o555)],
        [(".extra/os-release", secs[".osrel"])],
        0o555, 0o444,
    )
    print(f"osrel_cpio len={len(osrel_archive)} sha256={H(osrel_archive).hex()}")
    mixin = Path("/boot/loader/boot-secret-mixin")
    print(f"boot-secret mixin exists: {mixin.is_file()} size={mixin.stat().st_size if mixin.is_file() else '-'}")

    combos = {
        "base": align4(payload),
        "base+creds": align4(payload) + align4(cred_archive),
        "base+osrel": align4(payload) + align4(osrel_archive),
        "base+creds+osrel": align4(payload) + align4(cred_archive) + align4(osrel_archive),
        "creds+osrel+base": align4(cred_archive) + align4(osrel_archive) + align4(payload),
        "base+osrel+creds": align4(payload) + align4(osrel_archive) + align4(cred_archive),
    }
    for label, blob in combos.items():
        r = H(blob).hex()
        mark = "MATCH" if r == TARGET9 else "     "
        print(f"{mark} PCR9 {label}: {r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
