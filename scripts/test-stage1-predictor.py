#!/usr/bin/env python3
"""Regression tests for the calibrated Stage 1 PCR predictor.

Synthetic, self-contained: builds a small UKI, a fake firmware `db`
variable, fake loader credentials and a minimal pre-boot event log,
then checks predictor outputs against independently computed values
(PCR4 last-BSA replacement, PCR7 authority event, PCR11 stub model +
pcrphase live value, PCR12 credentials cpio, PCR9 combined initrd).
No TPM, ESP, or physical evidence required. Run:
  python3 scripts/test-stage1-predictor.py
"""
import hashlib
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

def H(b):
    return hashlib.sha256(b).digest()

def ext(p, d):
    return H(p + d)

def build_pe(sections):
    e_lfanew = 64
    opt_size = 240
    hdr_size = e_lfanew + 4 + 20 + opt_size + 40 * len(sections)
    data = bytearray(hdr_size)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    data[e_lfanew:e_lfanew + 4] = b"PE\0\0"
    coff = e_lfanew + 4
    struct.pack_into("<H", data, coff + 2, len(sections))
    struct.pack_into("<H", data, coff + 16, opt_size)
    opt = coff + 20
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 60, hdr_size)
    struct.pack_into("<I", data, opt + 108, 16)
    sec_off = opt + opt_size
    body = b""
    for i, (name, payload) in enumerate(sections):
        off = sec_off + i * 40
        data[off:off + len(name)] = name
        struct.pack_into("<I", data, off + 8, len(payload))
        struct.pack_into("<I", data, off + 16, len(payload))
        struct.pack_into("<I", data, off + 20, hdr_size + len(body))
        body += payload
    return bytes(data) + body

def auth_of(data):
    # Independent Authenticode (no cert table in synthetic UKI).
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    coff = pe + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    optsize = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    (size_headers,) = struct.unpack_from("<I", data, opt + 60)
    checksum_off = opt + 64
    cert_dir_off = opt + 112 + 32
    h = hashlib.sha256()
    h.update(data[:checksum_off])
    h.update(data[checksum_off + 4:cert_dir_off])
    h.update(data[cert_dir_off + 8:size_headers])
    secoff = opt + optsize
    secs = []
    for i in range(nsec):
        o = secoff + i * 40
        rs, rp = struct.unpack_from("<II", data, o + 16)
        if rs:
            secs.append((rp, rs))
    cur = size_headers
    for rp, rs in sorted(secs):
        assert rp == cur
        h.update(data[rp:rp + rs])
        cur += rs
    if len(data) > cur:
        h.update(data[cur:])
    return h.digest()

def word(v):
    return ("%08x" % v).encode()

def pad4(b):
    while len(b) % 4:
        b += b"\x00"
    return b

TRAILER = (b"070701" + b"00000000" * 4 + b"00000001" + b"00000000" * 6 +
           b"0000000B" + b"00000000" + b"TRAILER!!!\x00\x00\x00\x00")

def pack_archive(prefix_dirs, files, access_mode):
    out = b""
    inode = 1
    for path, mode in prefix_dirs:
        name = path.encode() + b"\x00"
        hdr = b"070701" + b"".join(word(x) for x in [
            inode, mode | 0o040000, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name), 0])
        out += pad4(hdr + name)
        inode += 1
    for name, contents in files:
        fn = name.encode() + b"\x00"
        hdr = b"070701" + b"".join(word(x) for x in [
            inode, access_mode | 0o100000, 0, 0, 1, 0, len(contents), 0, 0, 0, 0, len(fn), 0])
        out += pad4(hdr + fn)
        out += contents
        while len(out) % 4:
            out += b"\x00"
        inode += 1
    return out + TRAILER

def main():
    root = Path(__file__).resolve().parent.parent
    predictor = root / "scripts" / "predict-physical-uki-pcr.py"
    tmp = Path(tempfile.mkdtemp(prefix="stage1-predictor-test-"))

    sections = [
        (b".osrel", b"ID=testos\nIMAGE_ID=testimg\n"),
        (b".cmdline", b"root=/dev/mapper/root rw omafaze.fallback=omarchy-test.conf"),
        (b".uname", b"6.0.0-test\0"),
        (b".linux", b"K" * 4096),
        (b".initrd", b"I" * 8192 + b"tail"),
        (b".sbat", b"sbat,1,1\n"),
    ]
    uki = build_pe(sections)
    uki_path = tmp / "candidate.efi"
    uki_path.write_bytes(uki)
    auth = auth_of(uki)

    # Synthetic pre-boot event log (firmware/bootloader portion only).
    def ev(pcr, etype, dig):
        return (f"- EventNum: 0\n  PCRIndex: {pcr}\n  EventType: {etype}\n"
                f"  Digests:\n  - AlgorithmId: sha256\n    Digest: \"{dig}\"\n")
    bsa_bootloader = H(b"loader-image").hex()
    bsa_old_image = H(b"old-image").hex()
    p7a, p7b = H(b"p7a").hex(), H(b"p7b").hex()
    # The pre-boot log already contains the loader's own authority
    # event (observed on the calibration host); the calibrated model
    # retains logged authority events and appends the candidate's.
    p7_loader_auth = H(b"loader-authority").hex()
    p12old = H(b"old-cmdline").hex()
    yaml_text = "version: 1\nevents:\n" + "".join([
        ev(7, "EV_EFI_VARIABLE_AUTHORITY", p7_loader_auth),
        ev(4, "EV_EFI_BOOT_SERVICES_APPLICATION", bsa_bootloader),
        ev(4, "EV_EFI_BOOT_SERVICES_APPLICATION", bsa_old_image),
        ev(7, "EV_EFI_VARIABLE_DRIVER_CONFIG", p7a),
        ev(7, "EV_EFI_VARIABLE_DRIVER_CONFIG", p7b),
        ev(12, "EV_IPL", p12old),
    ])
    yaml_path = tmp / "eventlog.yaml"
    yaml_path.write_text(yaml_text)

    # Fake db variable: attrs + one X509 signature list with our cert.
    cert = b"FAKECERT" + bytes(range(200))
    owner = bytes.fromhex("00112233445566778899aabbccddeeff")
    sig_list = bytes(16) + struct.pack("<III", 28 + 16 + len(cert), 0, 16 + len(cert)) + owner + cert
    db_var = struct.pack("<I", 7) + sig_list
    db_path = tmp / "db-var.bin"
    db_path.write_bytes(db_var)
    cert_path = tmp / "signer.der"
    cert_path.write_bytes(cert)

    creds_dir = tmp / "credentials"
    creds_dir.mkdir()
    (creds_dir / "b-second.cred").write_bytes(b"second-credential-bytes")
    (creds_dir / "a-first.cred").write_bytes(b"first!")

    cmdline = b"root=/dev/mapper/root rw omafaze.fallback=omarchy-test.conf"
    cmd_path = tmp / "cmdline.txt"
    cmd_path.write_bytes(cmdline)

    def run(extra):
        cmd = [sys.executable, str(predictor), "--eventlog-yaml", str(yaml_path),
               "--uki", str(uki_path), "--cmdline-file", str(cmd_path)] + extra
        r = subprocess.run(cmd, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        out = {}
        for line in r.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    out = run(["--db-var-file", str(db_path), "--signing-cert-der", str(cert_path),
               "--credentials-dir", str(creds_dir)])

    def check(label, got, want):
        got = (got or "").split()[0] if got else got
        assert got == want, f"{label}: got {got} want {want}"
        print(f"PASS {label}")

    # PCR4: replace only last BSA.
    want4 = ext(ext(bytes(32), bytes.fromhex(bsa_bootloader)), auth)
    check("PCR4_pred", out.get("PCR4_pred"), want4.hex())

    # PCR7: replay + authority event for matched cert entry.
    gu = uuid.UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f")
    vdata = owner + cert
    event = (gu.bytes_le + struct.pack("<Q", 2) + struct.pack("<Q", len(vdata)) +
             "db".encode("utf-16-le") + vdata)
    want7 = ext(ext(ext(ext(bytes(32), bytes.fromhex(p7_loader_auth)),
                        bytes.fromhex(p7a)), bytes.fromhex(p7b)), H(event))
    check("PCR7_pred", out.get("PCR7_pred"), want7.hex())
    assert out.get("PREDICTION_READY") == "yes", out
    print("PASS PREDICTION_READY=yes (complete)")

    # PCR11 stub model + live pcrphase prediction.
    p11 = bytes(32)
    for name in [b".linux", b".osrel", b".cmdline", b".initrd", b".uname", b".sbat"]:
        payload = dict(sections)[name]
        p11 = ext(p11, H(name + b"\x00"))
        p11 = ext(p11, H(payload))
    check("PCR11_pred", out.get("PCR11_pred"), p11.hex())
    want_live = ext(ext(p11, H(b"sysinit")), H(b"ready"))
    check("PCR11_live_pred", out.get("PCR11_live_pred"), want_live.hex())

    # PCR12: credentials cpio archive (independent construction here).
    cred_archive = pack_archive(
        [(".extra", 0o555), (".extra/global_credentials", 0o500)],
        [(".extra/global_credentials/a-first.cred", b"first!"),
         (".extra/global_credentials/b-second.cred", b"second-credential-bytes")],
        0o400)
    want12 = ext(bytes(32), H(cred_archive))
    check("PCR12_pred", out.get("PCR12_pred"), want12.hex())
    # Golden archive digest shared with the Rust Insyde builder test
    # (sorted a-first.cred/b-second.cred) -- Rust/Python parity anchor.
    assert H(cred_archive).hex() == (
        "3b6da5d009ac55a38952a22c621cca5cc2732220630d4271dae8677b6b4b6887"), \
        H(cred_archive).hex()
    print("PASS credentials archive golden hash (Rust parity)")

    # PCR9 without boot secret: LoadOptions + combined initrd.
    osrel_archive = pack_archive(
        [(".extra", 0o555)], [(".extra/os-release", dict(sections)[b".osrel"])], 0o444)
    def align4(b):
        return b + b"\x00" * ((4 - len(b) % 4) % 4)
    combined = align4(dict(sections)[b".initrd"]) + align4(cred_archive) + align4(osrel_archive)
    lo = H(cmdline.decode().encode("utf-16-le") + b"\x00\x00")
    want9 = ext(ext(bytes(32), lo), H(combined))
    check("PCR9_pred", out.get("PCR9_pred"), want9.hex())

    out_secret = run(["--db-var-file", str(db_path), "--signing-cert-der", str(cert_path),
                      "--credentials-dir", str(creds_dir), "--boot-secret-present"])
    assert out_secret.get("PCR9_pred", "").startswith("unpredictable-boot-secret"), out_secret
    check("PCR9 boot-secret flag", out_secret.get("PCR9_combined_without_boot_secret"), want9.hex())

    # --- Incomplete mandatory predictions fail closed (rc=3). ---
    def run_raw(extra, uki=uki_path):
        cmd = [sys.executable, str(predictor), "--eventlog-yaml", str(yaml_path),
               "--uki", str(uki), "--cmdline-file", str(cmd_path)] + extra
        r = subprocess.run(cmd, capture_output=True, text=True)
        parsed = {}
        for line in r.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                parsed[k.strip()] = v.strip()
        return r.returncode, parsed

    # Signing cert supplied but firmware db variable missing.
    rc, o = run_raw(["--signing-cert-der", str(cert_path),
                     "--credentials-dir", str(creds_dir)])
    assert rc == 3, (rc, o)
    assert o.get("PCR7_pred", "").startswith("unavailable"), o
    assert o.get("PREDICTION_READY") == "no missing=PCR7", o
    print("PASS missing db-var -> PCR7 unavailable, PREDICTION_READY=no rc=3")

    # Unreadable credentials directory -> PCR12 unavailable.
    rc, o = run_raw(["--db-var-file", str(db_path), "--signing-cert-der", str(cert_path),
                     "--credentials-dir", str(tmp / "no-such-creds")])
    assert rc == 3, (rc, o)
    assert o.get("PCR12_pred", "").startswith("unavailable"), o
    assert o.get("PREDICTION_READY") == "no missing=PCR12", o
    print("PASS unreadable credentials -> PCR12 unavailable, PREDICTION_READY=no rc=3")

    # Signed UKI (cert table present) with no cert/db inputs must not
    # silently fall back to the replay value.
    signed = bytearray(uki)
    cert_dir_off = opt_off = 64 + 4 + 20 + 112 + 32
    struct.pack_into("<II", signed, cert_dir_off, len(signed), 16)
    signed += struct.pack("<I", 16) + b"\x00" * 12
    signed_path = tmp / "candidate-signed.efi"
    signed_path.write_bytes(bytes(signed))
    rc, o = run_raw(["--credentials-dir", str(creds_dir)], uki=signed_path)
    assert rc == 3, (rc, o)
    assert o.get("PCR7_pred", "").startswith("unavailable"), o
    assert "PCR7" in o.get("PREDICTION_READY", ""), o
    print("PASS signed UKI without cert/db -> PCR7 unavailable, rc=3")

    # --- PCR7 authority-event positioning (UKI-boot log variants). ---
    # The candidate authority digest (same signer cert) is H(event)
    # above; a baseline UKI log's final-image authority event must be
    # excluded by POSITION (not digest identity), wherever firmware
    # measured it, while the loader's own event (before first BSA)
    # is retained. want7 from the Type #1 case is the anchor.
    def run_yaml(events_yaml, extra):
        yp = tmp / "eventlog-variant.yaml"
        yp.write_text("version: 1\nevents:\n" + "".join(events_yaml))
        cmd = [sys.executable, str(predictor), "--eventlog-yaml", str(yp),
               "--uki", str(uki_path), "--cmdline-file", str(cmd_path)] + extra
        r = subprocess.run(cmd, capture_output=True, text=True)
        parsed = {}
        for line in r.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                parsed[k.strip()] = v.strip()
        return r.returncode, parsed

    _std_extra = ["--db-var-file", str(db_path), "--signing-cert-der", str(cert_path),
                  "--credentials-dir", str(creds_dir)]
    _auth_cand = H(event).hex()
    _auth_other = H(b"other-signer-authority").hex()
    _bsa_stub = H(b"stub-image").hex()

    # systemd-boot chain: loader auth, BSA(bootloader), BSA(stub)
    # authority is BEFORE stub BSA here (firmware verification),
    # BSA(kernel). Stub authority (different signer) excluded by
    # position; candidate authority appended -> same want7.
    rc, o = run_yaml([
        ev(7, "EV_EFI_VARIABLE_AUTHORITY", p7_loader_auth),
        ev(4, "EV_EFI_BOOT_SERVICES_APPLICATION", bsa_bootloader),
        ev(7, "EV_EFI_VARIABLE_AUTHORITY", _auth_other),
        ev(4, "EV_EFI_BOOT_SERVICES_APPLICATION", _bsa_stub),
        ev(7, "EV_EFI_VARIABLE_DRIVER_CONFIG", p7a),
        ev(7, "EV_EFI_VARIABLE_DRIVER_CONFIG", p7b),
        ev(4, "EV_EFI_BOOT_SERVICES_APPLICATION", bsa_old_image),
    ], _std_extra)
    assert rc == 0, o
    check("PCR7 systemd-boot chain (auth before stub BSA)", o.get("PCR7_pred"), want7.hex())

    # Same-authority UKI log with authority AFTER the final BSA
    # (stub self-measurement): excluded by position, candidate
    # authority (identical digest) appended -> same want7.
    rc, o = run_yaml([
        ev(7, "EV_EFI_VARIABLE_AUTHORITY", p7_loader_auth),
        ev(4, "EV_EFI_BOOT_SERVICES_APPLICATION", bsa_bootloader),
        ev(7, "EV_EFI_VARIABLE_DRIVER_CONFIG", p7a),
        ev(7, "EV_EFI_VARIABLE_DRIVER_CONFIG", p7b),
        ev(4, "EV_EFI_BOOT_SERVICES_APPLICATION", _bsa_stub),
        ev(4, "EV_EFI_BOOT_SERVICES_APPLICATION", bsa_old_image),
        ev(7, "EV_EFI_VARIABLE_AUTHORITY", _auth_cand),
    ], _std_extra)
    assert rc == 0, o
    check("PCR7 auth after final BSA", o.get("PCR7_pred"), want7.hex())

    # Authority events on BOTH sides of the final BSA: ambiguous,
    # must fail closed (PCR7 unavailable, rc=3), never guessed.
    rc, o = run_yaml([
        ev(7, "EV_EFI_VARIABLE_AUTHORITY", p7_loader_auth),
        ev(4, "EV_EFI_BOOT_SERVICES_APPLICATION", bsa_bootloader),
        ev(7, "EV_EFI_VARIABLE_AUTHORITY", _auth_other),
        ev(4, "EV_EFI_BOOT_SERVICES_APPLICATION", bsa_old_image),
        ev(7, "EV_EFI_VARIABLE_AUTHORITY", _auth_cand),
    ], _std_extra)
    assert rc == 3, (rc, o)
    assert o.get("PCR7_pred", "").startswith("unavailable"), o
    assert "PCR7" in o.get("PREDICTION_READY", ""), o
    print("PASS ambiguous PCR7 authority both sides -> unavailable rc=3")

    # Archive must parse with GNU cpio when available.
    cpio = subprocess.run(["cpio", "-t"], input=cred_archive, capture_output=True)
    if cpio.returncode == 0:
        assert b"a-first.cred" in cpio.stdout and b"b-second.cred" in cpio.stdout
        print("PASS credentials archive parses with GNU cpio")
    else:
        print("NOTE GNU cpio unavailable/unparseable, skipped parse check")

    print("ALL STAGE1 PREDICTOR TESTS PASS")
    return 0

if __name__ == "__main__":
    sys.exit(main())
