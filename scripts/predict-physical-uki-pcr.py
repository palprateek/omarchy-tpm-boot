#!/usr/bin/env python3
"""Predict physical-firmware UKI PCRs (4, 7, 11, 12) for Gate 8 calibration.

Model (hypotheses to be calibrated by one observed one-shot UKI boot):
  PCR 7:  replay value from the captured firmware event log, unchanged
          (assumes Secure Boot variable state unchanged).
  PCR 11: systemd-stub OWN sequence from zero over canonical unified
          sections (name\\0 digest, then payload digest), identical to
          the algorithm in src/boot/prospective.rs uki_pcr11_sequence.
  PCR 4:  two hypotheses -
          A (extend-after-replay): replay PCR4, then extend UKI
             Authenticode SHA-256 (bootloader measures UKI image).
          B (replace-applications): replay PCR4 excluding
             EV_EFI_BOOT_SERVICES_APPLICATION digests, then extend
             UKI Authenticode SHA-256.
  PCR 12: two hypotheses -
          A (zero): stub does not extend PCR12 (OVMF profile behavior).
          B (cmdline): extend zero with SHA256(candidate cmdline).

EV_NO_ACTION digests are not extended (StartupLocality/SpecID are
informational). PCR 0/CRT M locality nuances do not affect PCRs
4, 7, 9, 12, which replay-match live values on this firmware.

Inputs (read-only; no TPM access):
  --eventlog-yaml FILE          tpm2_eventlog YAML output (v1)
  --uki-authenticode-sha256 HEX candidate UKI Authenticode hash
  --uki FILE                    candidate UKI PE (computes PCR 11)
  --uki-pcr11 HEX               precomputed PCR 11 (alternative to --uki)
  --cmdline-file FILE           candidate kernel cmdline (PCR12 hyp. B)
"""
import argparse
import hashlib
import re
import struct
import sys

UNIFIED_SECTIONS = [
    b".linux", b".osrel", b".cmdline", b".initrd", b".ucode", b".splash",
    b".dtb", b".uname", b".sbat", b".pcrpkey", b".profile", b".dtbauto",
    b".hwids", b".efifw",
]


def ext(pcr, digest):
    return hashlib.sha256(pcr + digest).digest()


def parse_yaml_events(text):
    events = []  # (pcr, type, sha256_digest_bytes)
    cur = None
    etype = None
    alg = None
    for line in text.splitlines():
        m = re.match(r"\s*PCRIndex:\s*(\d+)\s*$", line)
        if m:
            cur = int(m.group(1)); etype = None; alg = None; continue
        m = re.match(r"\s*EventType:\s*(\S+)\s*$", line)
        if m:
            etype = m.group(1); continue
        m = re.match(r"\s*-?\s*AlgorithmId:\s*(\S+)\s*$", line)
        if m:
            alg = m.group(1); continue
        m = re.match(r'\s*Digest:\s*"([0-9a-fA-F]*)"\s*$', line)
        if m and alg == "sha256" and cur is not None:
            d = m.group(1)
            if len(d) != 64:
                raise ValueError(f"malformed sha256 digest at PCR {cur}")
            events.append((cur, etype, bytes.fromhex(d)))
            alg = None
    if not events:
        raise ValueError("no sha256 events parsed from eventlog YAML")
    return events


def replay(events, skip_types=()):
    pcrs = {i: (bytes([255]) * 32 if 17 <= i <= 22 else bytes(32)) for i in range(24)}
    for pcr, etype, dig in events:
        if etype in skip_types:
            continue
        if 0 <= pcr < 24:
            pcrs[pcr] = ext(pcrs[pcr], dig)
    return pcrs


def pe_authenticode_sha256(data):
    """Mirror src/boot/prospective.rs PeImage::authenticode_sha256 exactly:
    hash headers with checksum + certificate-entry zeroed (skipped),
    then raw sections in offset order (contiguity enforced), then
    trailing bytes up to the certificate table (or EOF)."""
    if data[:2] != b"MZ":
        raise ValueError("missing MZ header")
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    coff = pe_off + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    if struct.unpack_from("<H", data, opt)[0] != 0x20B:
        raise ValueError("not PE32+")
    (size_headers,) = struct.unpack_from("<I", data, opt + 60)
    (num_dirs,) = struct.unpack_from("<I", data, opt + 108)
    if num_dirs < 5:
        raise ValueError("missing security directory")
    checksum_off = opt + 64
    cert_dir_off = opt + 112 + 4 * 8
    cert_va, cert_size = struct.unpack_from("<II", data, cert_dir_off)
    if cert_va == 0:
        if cert_size != 0:
            raise ValueError("non-zero cert size at zero offset")
    else:
        if cert_size == 0 or cert_va + cert_size != len(data):
            raise ValueError("cert table must terminate at EOF")
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        off = sec_off + i * 40
        (raw_size,) = struct.unpack_from("<I", data, off + 16)
        (raw_ptr,) = struct.unpack_from("<I", data, off + 20)
        if raw_size > 0:
            sections.append((raw_ptr, raw_size))
    h = hashlib.sha256()
    h.update(data[:checksum_off])
    h.update(data[checksum_off + 4:cert_dir_off])
    h.update(data[cert_dir_off + 8:size_headers])
    cursor = size_headers
    for raw_ptr, raw_size in sorted(sections):
        if raw_ptr != cursor:
            raise ValueError("non-contiguous PE sections")
        h.update(data[raw_ptr:raw_ptr + raw_size])
        cursor = raw_ptr + raw_size
    end = cert_va if cert_va else len(data)
    if cursor > end:
        raise ValueError("section overlaps certificate table")
    if end > cursor:
        h.update(data[cursor:end])
    return h.digest()


def uki_pcr11_from_pe(data):
    if data[:2] != b"MZ":
        raise ValueError("missing MZ header")
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    coff = pe_off + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    sec_off = coff + 20 + opt_size
    sections = []
    for i in range(nsec):
        off = sec_off + i * 40
        name = data[off:off + 8].rstrip(b"\0")
        (vsize,) = struct.unpack_from("<I", data, off + 8)
        (raw_size,) = struct.unpack_from("<I", data, off + 16)
        (raw_ptr,) = struct.unpack_from("<I", data, off + 20)
        sections.append((name, vsize, raw_size, raw_ptr))
    names = [s[0] for s in sections]
    if b".pcrsig" in names:
        raise ValueError("signed UKI must not embed .pcrsig")
    if not any(n == b".linux" and vs > 0 for n, vs, _, _ in sections):
        raise ValueError("UKI missing non-empty .linux section")
    seen = set()
    for n, _, _, _ in sections:
        if n in UNIFIED_SECTIONS:
            if n in seen:
                raise ValueError(f"duplicate unified section {n}")
            seen.add(n)
    pcr11 = bytes(32)
    for target in UNIFIED_SECTIONS:
        sec = next((s for s in sections if s[0] == target), None)
        if sec is None:
            continue
        _, vsize, raw_size, raw_ptr = sec
        if vsize == 0:
            continue
        if vsize > raw_size:
            raise ValueError(f"section {target} virtual size exceeds raw size")
        payload = data[raw_ptr:raw_ptr + vsize]
        if len(payload) != vsize:
            raise ValueError(f"truncated section {target}")
        pcr11 = ext(pcr11, hashlib.sha256(target + b"\0").digest())
        pcr11 = ext(pcr11, hashlib.sha256(payload).digest())
    return pcr11


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--eventlog-yaml", required=True)
    ap.add_argument("--uki-authenticode-sha256")
    ap.add_argument("--uki")
    ap.add_argument("--uki-pcr11")
    ap.add_argument("--cmdline-file")
    args = ap.parse_args(argv)

    auth = None
    if args.uki_authenticode_sha256:
        try:
            auth = bytes.fromhex(args.uki_authenticode_sha256)
        except ValueError:
            print("error: --uki-authenticode-sha256 must be hex", file=sys.stderr)
            return 1
        if len(auth) != 32:
            print("error: authenticode digest must be 32 bytes", file=sys.stderr)
            return 1
    if args.uki:
        try:
            computed = pe_authenticode_sha256(open(args.uki, "rb").read())
        except Exception as exc:
            print(f"error: authenticode computation failed: {exc}", file=sys.stderr)
            return 1
        if auth is not None and auth != computed:
            print("error: supplied authenticode does not match computed UKI authenticode", file=sys.stderr)
            return 1
        auth = computed
        print(f"UKI_authenticode_sha256={auth.hex()} source=computed-from-uki")
    if auth is None:
        print("error: supply --uki-authenticode-sha256 or --uki", file=sys.stderr)
        return 1

    try:
        events = parse_yaml_events(open(args.eventlog_yaml).read())
    except Exception as exc:
        print(f"error: eventlog parse failed: {exc}", file=sys.stderr)
        return 1
    full = replay(events, skip_types=("EV_NO_ACTION",))
    noaction = replay(events, skip_types=("EV_NO_ACTION",))
    noapp = replay(events, skip_types=("EV_NO_ACTION", "EV_EFI_BOOT_SERVICES_APPLICATION"))

    print(f"PCR4_replay={full[4].hex()}")
    print(f"PCR7_replay={full[7].hex()}")
    print(f"PCR9_replay={full[9].hex()}")
    print(f"PCR12_replay={full[12].hex()}")
    print(f"PCR4_hypothesis_A_extend_after_replay={ext(full[4], auth).hex()}")
    print(f"PCR4_hypothesis_B_replace_applications={ext(noapp[4], auth).hex()}")
    print(f"PCR7_pred={full[7].hex()}")
    print(f"PCR11_noaction_replay_check={noaction[11].hex()}")

    if args.uki:
        try:
            p11 = uki_pcr11_from_pe(open(args.uki, "rb").read())
            print(f"PCR11_pred={p11.hex()} source=uki-file")
        except Exception as exc:
            print(f"error: UKI PCR11 computation failed: {exc}", file=sys.stderr)
            return 1
    elif args.uki_pcr11:
        try:
            p11 = bytes.fromhex(args.uki_pcr11)
            assert len(p11) == 32
        except Exception:
            print("error: --uki-pcr11 must be 32-byte hex", file=sys.stderr)
            return 1
        print(f"PCR11_pred={p11.hex()} source=supplied")
    else:
        print("PCR11_pred=unavailable (supply --uki or --uki-pcr11)")

    print("PCR12_hypothesis_A_zero=" + "00" * 32)
    if args.cmdline_file:
        cmd = open(args.cmdline_file, "rb").read().rstrip(b"\n")
        p12b = ext(bytes(32), hashlib.sha256(cmd).digest())
        print(f"PCR12_hypothesis_B_cmdline={p12b.hex()}")
    else:
        print("PCR12_hypothesis_B_cmdline=unavailable (supply --cmdline-file)")
    print("MODEL-NOTE hypotheses require calibration by one observed one-shot UKI boot (Gate 8 Stage 1)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
