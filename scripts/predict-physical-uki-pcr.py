#!/usr/bin/env python3
"""Predict physical-firmware UKI PCRs (4, 7, 9, 11, 12) for Gate 8 calibration.

Calibrated model (Stage 1 physical boot, systemd-stub 262.2, Insyde
firmware; validated by replaying pre/post event logs):

  PCR 4:  replay pre-boot firmware/bootloader events, replacing only
          the FINAL EV_EFI_BOOT_SERVICES_APPLICATION digest (the
          loaded OS image measured by systemd-boot) with the
          candidate UKI Authenticode SHA-256.
  PCR 7:  replay pre-boot PCR 7, then (iff the candidate UKI is
          signed) extend with the EV_EFI_VARIABLE_AUTHORITY event
          digest for the candidate's matched signing certificate:
          sha256(GUID_le(d719b2cb-...) || u64(2) || u64(vlen) ||
          "db"UTF16LE || owner_guid || certDER). The matched entry
          (owner GUID + cert) is located in the firmware `db`
          variable bytes (--db-var-file, efivarfs file incl. attrs).
  PCR 9:  stub/bootloader tagged events: LoadOptions digest =
          sha256(cmdline UTF-16LE + NUL), then "Linux initrd" digest =
          sha256(combined final initrd) where combined = ALIGN4(base
          .initrd) || ALIGN4(credentials cpio) || ALIGN4(osrel cpio)
          (extend_initrds order; per-UKI creds/sysext/confext addons
          and ucode are not modelled -- warn). If a boot-secret mixin
          exists on the ESP, a boot-secret cpio component (derived
          from a boot-services-only EFI variable) is also included by
          the stub and PCR 9 is NOT prospectively computable from OS
          data; predictor then reports PCR9_pred_unpredictable and the
          without-secret value for diagnostics.
  PCR 11: stub section sequence from zero (predictor's original
          model, verified exact vs post-boot log replay). This is the
          unlock-time value. Post-userspace live value adds
          systemd-pcrphase extends sha256("sysinit"), sha256("ready")
          (reported as PCR11_live_pred for after-boot observation).
  PCR 12: if loader credentials exist, one extend from zero with
          sha256(packed cpio archive of the credential files per
          systemd pack_cpio: sorted names, .extra/global_credentials
          prefix dirs 0555/0500, files 0400, mtime 0, 124-byte
          trailer). No credentials -> PCR 12 stays zero. (Confext
          archives also measure into PCR 12 in stub; not modelled --
          warn if confext dirs are supplied/present.)
  PCR 13 (sysexts) and PCR 1 (SMBIOS) are not predicted (not in the
  Omafaze tuple).

EV_NO_ACTION digests are never extended. Inputs are read-only; no TPM
access. See docs/PRODUCTION_MIGRATION.md Stage 1.
"""
import argparse
import hashlib
import struct
import sys
import uuid

UNIFIED_SECTIONS = [
    b".linux", b".osrel", b".cmdline", b".initrd", b".ucode", b".splash",
    b".dtb", b".uname", b".sbat", b".pcrsig", b".pcrpkey", b".profile",
    b".dtbauto", b".hwids", b".efifw",
]
# Sections the stub measures into PCR 11 (unified_section_measure()):
# .pcrsig is NOT measured (it is a signature over PCR values).
PCR11_SECTIONS = [s for s in UNIFIED_SECTIONS if s != b".pcrsig"]
DB_VARIABLE_GUID = uuid.UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f")
TRAILER = (b"070701" + b"00000000" * 4 + b"00000001" + b"00000000" * 6 +
           b"0000000B" + b"00000000" + b"TRAILER!!!\x00\x00\x00\x00")
assert len(TRAILER) == 124


def ext(pcr, digest):
    return hashlib.sha256(pcr + digest).digest()


def parse_yaml_events(text):
    import re
    events = []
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


def replay(events, skip_types=("EV_NO_ACTION",)):
    pcrs = {i: (bytes([255]) * 32 if 17 <= i <= 22 else bytes(32)) for i in range(24)}
    for pcr, etype, dig in events:
        if etype in skip_types:
            continue
        if 0 <= pcr < 24:
            pcrs[pcr] = ext(pcrs[pcr], dig)
    return pcrs


def pcr7_replay_excl_final_image(events):
    """PCR 7 fold excluding the final UKI image's associated
    authority event (see main PCR 7 comment). EV_NO_ACTION is never
    included in parse output for PCR 7 replay beyond skip_types.

    Associated-event selection is position-based, matching how
    firmware/bootloader chains measure images: the loader's own
    authority event precedes the first BSA and is always retained.
    The final UKI image's authority event is the last PCR 7
    authority event at/after the first BSA and before the final
    BSA (direct-boot and systemd-boot chains, where the stub's
    BSA precedes the kernel BSA), or the first authority event
    after the final BSA when none exists before it (stub
    self-measurement after start). Authority events on BOTH sides
    of the final BSA, or multiple after it, are ambiguous and
    raise ValueError (fail closed, never guessed)."""
    bsa = [i for i, (pcr, etype, _d) in enumerate(events)
           if pcr == 4 and etype == "EV_EFI_BOOT_SERVICES_APPLICATION"]
    associated = None
    if bsa:
        auths = [i for i, (pcr, etype, _d) in enumerate(events)
                 if pcr == 7 and etype == "EV_EFI_VARIABLE_AUTHORITY"]
        before = [i for i in auths if bsa[0] <= i < bsa[-1]]
        after = [i for i in auths if i > bsa[-1]]
        if before and after:
            raise ValueError("ambiguous PCR7 authority events on both sides of final BSA")
        if len(after) > 1:
            raise ValueError("ambiguous multiple PCR7 authority events after final BSA")
        if before:
            associated = before[-1]
        elif after:
            associated = after[0]
    value = bytes(32)
    for i, (pcr, etype, dig) in enumerate(events):
        if i == associated or etype == "EV_NO_ACTION":
            continue
        if pcr == 7:
            value = ext(value, dig)
    return value


def pcr4_predict(events, candidate_auth):
    seq = [(etype, dig) for pcr, etype, dig in events
           if pcr == 4 and etype != "EV_NO_ACTION"]
    bsa_idx = [i for i, (t, _) in enumerate(seq) if t == "EV_EFI_BOOT_SERVICES_APPLICATION"]
    if not bsa_idx:
        raise ValueError("pre-boot log has no PCR4 BSA event to replace")
    value = bytes(32)
    for i, (_, dig) in enumerate(seq):
        value = ext(value, candidate_auth if i == bsa_idx[-1] else dig)
    return value


def pe_sections(data):
    if data[:2] != b"MZ":
        raise ValueError("missing MZ header")
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    coff = pe_off + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    optsize = struct.unpack_from("<H", data, coff + 16)[0]
    secoff = coff + 20 + optsize
    out = {}
    order = []
    for i in range(nsec):
        off = secoff + i * 40
        name = data[off:off + 8].rstrip(b"\0")
        (vsize,) = struct.unpack_from("<I", data, off + 8)
        (raw_size,) = struct.unpack_from("<I", data, off + 16)
        (raw_ptr,) = struct.unpack_from("<I", data, off + 20)
        out[name] = (vsize, raw_size, raw_ptr)
        order.append(name)
    return out, order


def pe_cert_table(data):
    """(virtual_address, size) of the WIN_CERTIFICATE table (security
    data directory), or (0, 0) when the image is unsigned."""
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    opt = pe_off + 4 + 20
    if struct.unpack_from("<H", data, opt)[0] != 0x20B:
        raise ValueError("not PE32+")
    (num_dirs,) = struct.unpack_from("<I", data, opt + 108)
    if num_dirs < 5:
        return (0, 0)
    return struct.unpack_from("<II", data, opt + 112 + 4 * 8)


def pe_is_signed(data):
    va, size = pe_cert_table(data)
    return va != 0 and size != 0


def pe_authenticode_sha256(data):
    secs, _ = pe_sections(data)
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    coff = pe_off + 4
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
    sections = []
    secoff = opt + struct.unpack_from("<H", data, coff + 16)[0]
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    for i in range(nsec):
        off = secoff + i * 40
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
        cursor += raw_size
    end = cert_va if cert_va else len(data)
    if cursor > end:
        raise ValueError("section overlaps certificate table")
    if end > cursor:
        h.update(data[cursor:end])
    return h.digest()


def uki_pcr11_from_pe(data):
    secs, _ = pe_sections(data)
    if b".pcrsig" in secs:
        raise ValueError("signed UKI must not embed .pcrsig")
    if not (b".linux" in secs and secs[b".linux"][0] > 0):
        raise ValueError("UKI missing non-empty .linux section")
    seen = set()
    for n in secs:
        if n in UNIFIED_SECTIONS:
            if n in seen:
                raise ValueError(f"duplicate unified section {n}")
            seen.add(n)
    pcr11 = bytes(32)
    for target in PCR11_SECTIONS:
        if target not in secs:
            continue
        vsize, raw_size, raw_ptr = secs[target]
        if vsize == 0:
            continue
        if vsize > raw_size:
            raise ValueError(f"section {target} virtual size exceeds raw size")
        payload = data[raw_ptr:raw_ptr + vsize]
        pcr11 = ext(pcr11, hashlib.sha256(target + b"\0").digest())
        pcr11 = ext(pcr11, hashlib.sha256(payload).digest())
    return pcr11


def _word(v):
    return ("%08x" % v).encode()


def _pad4(out):
    while len(out) % 4:
        out += b"\x00"
    return out


def pack_dir(path, mode, inode):
    name = path.encode() + b"\x00"
    hdr = b"070701" + b"".join(_word(x) for x in [
        inode, mode | 0o040000, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name), 0])
    return _pad4(hdr + name)


def pack_file(fullname, contents, access_mode, inode):
    name = fullname.encode() + b"\x00"
    hdr = b"070701" + b"".join(_word(x) for x in [
        inode, access_mode | 0o100000, 0, 0, 1, 0, len(contents), 0, 0, 0, 0, len(name), 0])
    out = _pad4(hdr + name)
    out += contents
    while len(out) % 4:
        out += b"\x00"
    return out


def pack_cpio_archive(prefix_dirs, files, access_mode):
    buf = b""
    inode = 1
    for path, mode in prefix_dirs:
        buf += pack_dir(path, mode, inode)
        inode += 1
    for name, contents in files:
        buf += pack_file(name, contents, access_mode, inode)
        inode += 1
    return buf + TRAILER


def _cred_name_valid(name):
    # Shared supported filename domain (mirrors Rust
    # validate_credential_file): printable ASCII excluding '/' and
    # '\\', not "." or "..", ".cred" suffix, <=255 bytes. ASCII-only
    # makes UTF-16 code-unit order identical in Rust and Python.
    if not name or len(name.encode("utf-8")) > 255:
        return False
    if name in (".", "..") or not name.endswith(".cred"):
        return False
    return all(0x21 <= ord(c) <= 0x7E and c not in "/\\" for c in name)


def credentials_archive(cred_files):
    """pack_cpio for cpio_target_global_credentials from
    (filename, bytes) pairs sorted by UTF-16 code units."""
    seen = set()
    for name, _contents in cred_files:
        if not _cred_name_valid(name):
            raise ValueError(f"invalid credential filename: {name!r}")
        if name in seen:
            raise ValueError(f"duplicate credential filename: {name}")
        seen.add(name)
    # Aggregate raw-payload limit, consistent with the Rust packer
    # and runtime verifier (1 MiB); the serialized staged bundle
    # separately caps framed bytes at the same bound.
    for _n, _c in cred_files:
        if len(_c) > 256 * 1024:
            raise ValueError(f"credential file exceeds maximum size: {_n}")
    if sum(len(c) for _n, c in cred_files) > 1024 * 1024:
        raise ValueError("credential archive exceeds aggregate size limit")
    if len(cred_files) > 64:
        raise ValueError("too many credential files")

    def utf16_units(n):
        b = n.encode("utf-16-le")
        return tuple(struct.unpack("<%dH" % (len(b) // 2), b))

    ordered = sorted(cred_files, key=lambda kv: utf16_units(kv[0]))
    return pack_cpio_archive(
        [(".extra", 0o555), (".extra/global_credentials", 0o500)],
        [(f".extra/global_credentials/{n}", c) for n, c in ordered],
        0o400,
    )


def literal_archive(filename, contents):
    """pack_cpio_literal for cpio_target_meta (.extra, 0444 files)."""
    return pack_cpio_archive([(".extra", 0o555)], [(f".extra/{filename}", contents)], 0o444)


def align4(b):
    return b + b"\x00" * ((4 - len(b) % 4) % 4)


def find_db_entry(db_var_bytes, cert_der):
    """Locate (owner_guid16, cert_der) in an efivarfs `db` variable
    (4-byte attrs + EFI_SIGNATURE_LIST entries) by exact cert DER."""
    data = db_var_bytes[4:] if len(db_var_bytes) > 4 else db_var_bytes
    off = 0
    while off + 28 <= len(data):
        listsize, hdrsize, sigsize = struct.unpack_from("<III", data, off + 16)
        if listsize == 0 or sigsize == 0:
            break
        entry = off + 28 + hdrsize
        end = off + listsize
        while entry + sigsize <= end:
            owner = data[entry:entry + 16]
            cert = data[entry + 16:entry + sigsize]
            if cert == cert_der:
                return owner, cert
            entry += sigsize
        off += listsize
    return None


def authority_event_digest(owner_guid16, cert_der):
    vdata = owner_guid16 + cert_der
    uname = "db".encode("utf-16-le")
    event = (DB_VARIABLE_GUID.bytes_le + struct.pack("<Q", 2) +
             struct.pack("<Q", len(vdata)) + uname + vdata)
    return hashlib.sha256(event).digest()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--eventlog-yaml", required=True)
    ap.add_argument("--uki-authenticode-sha256")
    ap.add_argument("--uki")
    ap.add_argument("--uki-pcr11")
    ap.add_argument("--cmdline-file")
    ap.add_argument("--db-var-file", help="efivarfs db variable file (with 4-byte attrs)")
    ap.add_argument("--signing-cert-der", help="candidate signer cert DER file")
    ap.add_argument("--credentials-dir", help="loader credentials directory (*.cred files)")
    ap.add_argument("--boot-secret-present", action="store_true",
                    help="boot-secret mixin exists on ESP: PCR9 combined buffer includes an OS-invisible boot-secret cpio")
    args = ap.parse_args(argv)

    uki_data = open(args.uki, "rb").read() if args.uki else None
    auth = None
    if args.uki_authenticode_sha256:
        auth = bytes.fromhex(args.uki_authenticode_sha256)
        if len(auth) != 32:
            print("error: authenticode digest must be 32 bytes", file=sys.stderr)
            return 1
    if uki_data is not None:
        try:
            computed = pe_authenticode_sha256(uki_data)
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
    full = replay(events)
    for i in (4, 7, 9, 11, 12):
        print(f"PCR{i}_replay={full[i].hex()}")

    # Mandatory policy PCRs for calibration readiness: the Omafaze
    # tuple (4, 7, 11, 12). PCR 9 is diagnostic only (boot-secret
    # limitation) and never gates readiness.
    mandatory = {4: False, 7: False, 11: False, 12: False}

    try:
        p4 = pcr4_predict(events, auth)
        print(f"PCR4_pred={p4.hex()}")
        mandatory[4] = True
    except Exception as exc:
        print(f"PCR4_pred=unavailable ({exc})")

    # PCR 7: replay + authority event for the candidate signer (if signed).
    # The replay keeps authority events already present in the log
    # (e.g. the loader's own signer event, which precedes the first
    # BSA on the calibration host), excluding only the authority
    # event associated with the final UKI image (see
    # pcr7_replay_excl_final_image for the position rules; none
    # exists in a Type #1 pre-boot log, while a UKI-boot log's
    # final-image event is replaced by the candidate's). Mirrors
    # insyde_pcr7_replay_excl_final_image in src/boot/prospective.rs.
    p7 = None
    p7_error = None
    try:
        p7 = pcr7_replay_excl_final_image(events)
    except Exception as exc:
        p7_error = exc
    cert_der = None
    cert_error = None
    if args.signing_cert_der:
        try:
            cert_der = open(args.signing_cert_der, "rb").read()
        except OSError as exc:
            cert_error = exc
    signed_uki = uki_data is not None and pe_is_signed(uki_data)
    if p7_error is not None:
        print(f"PCR7_pred=unavailable (authority event selection failed: {p7_error})")
    elif cert_error is not None:
        print(f"PCR7_pred=unavailable (signing cert unreadable: {cert_error})")
    elif cert_der is not None:
        if not args.db_var_file:
            print("PCR7_pred=unavailable (signed candidate requires --db-var-file)")
        else:
            try:
                found = find_db_entry(open(args.db_var_file, "rb").read(), cert_der)
            except OSError as exc:
                print(f"PCR7_pred=unavailable (db variable unreadable: {exc})")
                found = "error"
            if found == "error":
                pass
            elif found is None:
                print("PCR7_pred=unavailable (signing cert not found in db variable)")
            else:
                owner, cert = found
                p7 = ext(p7, authority_event_digest(owner, cert))
                print(f"PCR7_pred={p7.hex()}")
                mandatory[7] = True
    elif signed_uki:
        # A signed UKI always produces an authority event at boot;
        # without the matched cert + db variable the PCR 7 prediction
        # is incomplete and must not silently fall back to replay.
        print("PCR7_pred=unavailable (signed candidate requires --signing-cert-der and --db-var-file)")
    else:
        print(f"PCR7_pred={p7.hex()} (unsigned candidate: no authority event)")
        mandatory[7] = True

    # PCR 11: stub sequence (unlock-time) + post-userspace live prediction.
    p11 = None
    if uki_data is not None:
        try:
            p11 = uki_pcr11_from_pe(uki_data)
        except Exception as exc:
            print(f"error: UKI PCR11 computation failed: {exc}", file=sys.stderr)
            return 1
    elif args.uki_pcr11:
        p11 = bytes.fromhex(args.uki_pcr11)
    if p11 is not None:
        print(f"PCR11_pred={p11.hex()} (unlock-time stub value)")
        live11 = ext(ext(p11, hashlib.sha256(b"sysinit").digest()),
                     hashlib.sha256(b"ready").digest())
        print(f"PCR11_live_pred={live11.hex()} (after systemd-pcrphase sysinit+ready)")
        mandatory[11] = True
    else:
        print("PCR11_pred=unavailable (supply --uki or --uki-pcr11)")

    # Credentials archive (shared by PCR 9 combined buffer and PCR 12).
    cred_archive = None
    cred_error = None
    if args.credentials_dir:
        import os
        try:
            files = []
            for name in sorted(os.listdir(args.credentials_dir)):
                if name.endswith(".cred"):
                    if not _cred_name_valid(name):
                        raise ValueError(f"invalid credential filename: {name!r}")
                    files.append((name, open(os.path.join(args.credentials_dir, name), "rb").read()))
            if files:
                cred_archive = credentials_archive(files)
        except (OSError, ValueError) as exc:
            cred_error = exc
    if cred_error is not None:
        print(f"PCR12_pred=unavailable (credentials directory unreadable: {cred_error})")
    elif cred_archive is not None:
        print(f"PCR12_pred={ext(bytes(32), hashlib.sha256(cred_archive).digest()).hex()}")
        mandatory[12] = True
    else:
        print("PCR12_pred=" + "00" * 32 + " (no loader credentials)")
        mandatory[12] = True

    # PCR 9: LoadOptions + combined initrd (base + creds + osrel cpios).
    if uki_data is not None and args.cmdline_file:
        secs, _ = pe_sections(uki_data)
        cmd = open(args.cmdline_file, "rb").read().rstrip(b"\n")
        lo = hashlib.sha256(cmd.decode().encode("utf-16-le") + b"\x00\x00").digest()
        components = []
        if b".initrd" in secs:
            vs, rs, rp = secs[b".initrd"]
            components.append(uki_data[rp:rp + vs])
        if cred_archive is not None:
            components.append(cred_archive)
        if b".osrel" in secs:
            vs, rs, rp = secs[b".osrel"]
            components.append(literal_archive("os-release", uki_data[rp:rp + vs]))
        combined = b"".join(align4(c) for c in components)
        p9 = ext(ext(bytes(32), lo), hashlib.sha256(combined).digest())
        if args.boot_secret_present:
            print(f"PCR9_combined_without_boot_secret={p9.hex()}")
            print("PCR9_pred=unpredictable-boot-secret (combined buffer includes OS-invisible boot-secret cpio)")
        else:
            print(f"PCR9_pred={p9.hex()}")
    else:
        print("PCR9_pred=unavailable (supply --uki and --cmdline-file)")
    print("MODEL-NOTE calibrated Stage 1 model; PCR11 unlock-time vs live distinguished; PCR9 boot-secret caveat applies")
    missing = [f"PCR{i}" for i in (4, 7, 11, 12) if not mandatory[i]]
    if missing:
        print(f"PREDICTION_READY=no missing={','.join(missing)}")
        return 3
    print("PREDICTION_READY=yes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
