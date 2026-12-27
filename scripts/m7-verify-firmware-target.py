#!/usr/bin/env python3
"""M7 firmware target preflight (read-only with respect to firmware).

Collects fresh physical evidence, verifies the live predecessor
baseline and authenticated dbx payload with the installed -7 binary,
repeats revocation checks for internal and USB boot artifacts
(including the dbxDefault assessment), verifies qualified artifact
hash pins, live anchor/witness, idle rollout and accounting 8/18,
and writes a durable root-private target record consumed by
m7-apply-dbx.py. Performs no firmware writes, no arming, no reboot.

Production invocation pins physical efivarfs/state/boot-id paths and
trusted binaries; every fixture override is honored only under
M7_TEST_MODE=1, which categorically refuses the physical efivars
path. All validation is explicit (no assert statements).
"""
import argparse
import glob
import hashlib
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

# Pinned production constants (overridable only in fixture test mode).
EXPECTED_UPDATE_SHA256 = "524c796ade42db0048b656f6cf3863832174ae7f58cad6986d1ccae1e3d3ecd1"
EXPECTED_PAYLOAD_LEN = 17256
EXPECTED_ESL_SHA256 = "e6c5405fe32e307d3a50029426fca7903426bfb433043db25d835d27a7fc95f7"
EXPECTED_DISK_SHA256 = "d18faa9cff8bdc363468ee5ab5b47240f3ed222fbaf2e21457f6cb2d100442eb"
EXPECTED_PRODUCTION_UKI_SHA256 = "f3b5de9635a2ca5a6d3216a0310c21e850dba3cfb3518bb434126660b90cfea7"
EXPECTED_RECOVERY_UKI_SHA256 = "012891900b7dbec22d79c48c27eb27123229b8880522513c8a2b25ec411c684d"
EXPECTED_LOADER_SHA256 = "88fddf4a5a58759ad84227fb25287af7f9934db08a867acddb8f5a2ebb1edc48"
EXPECTED_LOADER_CONF_SHA256 = "3564c8a5eb7e7cc0d659377a4675223078c9cb127a8ea5b1438570222795afc6"
EXPECTED_USB_PARTUUID = "96af96b3-5e33-4fc8-9505-852f4e71b2f4"
GLOBAL_GUIDS = ["8be4df61-93ca-11d2-aa0d-00e098032b8c"]
DB_GUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
LOADER_GUID = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
SECURE_VAR_ATTR = 0x27
PHYSICAL_EFIVARS = "/sys/firmware/efi/efivars"
PHYSICAL_STATE = "/var/lib/omafaze-disk"
PHYSICAL_BOOT_ID = "/proc/sys/kernel/random/boot_id"
PHYSICAL_DISK_BIN = "/usr/bin/omafaze-disk"
PHYSICAL_ESP = "/boot/EFI/Linux"
PRODUCTION_UKI_NAME = "omafaze-f3b5de9635a2ca5a6d3216a0310c21e850dba3cfb3518bb434126660b90cfea7.efi"
RECOVERY_UKI_NAME = "omafaze-recovery-012891900b7dbec22d79c48c27eb27123229b8880522513c8a2b25ec411c684d.efi"


class Fail(Exception):
    pass


def require(cond, msg):
    if not cond:
        raise Fail(msg)


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def test_mode():
    return os.environ.get("M7_TEST_MODE") == "1"


def expected_uid():
    if test_mode() and os.environ.get("M7_EXPECTED_UID"):
        return int(os.environ["M7_EXPECTED_UID"])
    return 0


def pin(name, production_value, env_name):
    return os.environ.get(env_name, production_value) if test_mode() else production_value


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_write(path, data):
    path = Path(path)
    tmp = path.parent / f".{path.name}.tmp{os.getpid()}"
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    fsync_dir(path.parent)


def read_var(efivars_dir, name, guids, allow_empty=False):
    """(attr, body, guid) or None if absent everywhere; case-insensitive
    GUID scan with O_NOFOLLOW; unknown GUIDs ignored; disagreement = Fail."""
    allowed = {g.lower() for g in guids}
    prefix = f"{name}-"
    try:
        entries = list(Path(efivars_dir).iterdir())
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Fail(f"{name} efivar dir unreadable: {exc}")
    found = []
    for p in entries:
        if not p.name.startswith(prefix):
            continue
        guid = p.name[len(prefix):].lower()
        if guid not in allowed:
            continue
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise Fail(f"{name} efivar is not a regular file: {p}")
                with os.fdopen(fd, "rb") as fh:
                    fd = -1
                    raw = fh.read()
            finally:
                if fd >= 0:
                    os.close(fd)
        except Fail:
            raise
        except OSError as exc:
            raise Fail(f"{name} efivar unreadable ({guid}): {exc}")
        require(len(raw) >= 4 if allow_empty else len(raw) > 4, f"{name} efivar too short: {p}")
        found.append((int.from_bytes(raw[:4], "little"), raw[4:], guid))
    if not found:
        return None
    first = found[0]
    for other in found[1:]:
        require(other[1] == first[1], f"{name} allowlisted EFI variable bodies disagree")
        require(other[0] == first[0], f"{name} allowlisted EFI variable attributes disagree")
    return first


def read_var_present(efivars_dir, name, guids):
    """Like read_var but returns presence distinctly (case-insensitive scan)."""
    allowed = {g.lower() for g in guids}
    prefix = f"{name}-"
    try:
        entries = list(Path(efivars_dir).iterdir())
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        raise Fail(f"{name} efivar dir unreadable: {exc}")
    present = any(
        p.name.startswith(prefix) and p.name[len(prefix):].lower() in allowed
        for p in entries
    )
    return present, (read_var(efivars_dir, name, guids, allow_empty=(name == "dbx")) if present else None)


def assert_isolated(resolved, physical, label):
    """Test-mode isolation: resolved path and filesystem identity must
    differ from the physical path (symlinks resolved, dev+ino compared)."""
    require(Path(resolved) != Path(physical).resolve(), f"{label}: resolved path equals physical path")
    try:
        fst = os.stat(resolved)
    except OSError as exc:
        raise Fail(f"{label}: cannot stat resolved path: {exc}")
    try:
        pst = os.stat(physical)
    except OSError:
        return
    require((fst.st_dev, fst.st_ino) != (pst.st_dev, pst.st_ino),
            f"{label}: filesystem identity equals physical path")


def boot0002_destination_ok(efivars_dir):
    got = read_var(efivars_dir, "Boot0002", GLOBAL_GUIDS)
    require(got is not None, "Boot0002 missing")
    body = got[1]
    require(len(body) >= 6, "Boot0002 too short")
    fplen = struct.unpack("<H", body[4:6])[0]
    rest = body[6:]
    # description is UTF-16LE NUL-terminated; scan code units for the NUL unit
    end = None
    for i in range(0, len(rest) - 1, 2):
        if rest[i:i + 2] == b"\x00\x00":
            end = i
            break
    require(end is not None, "Boot0002 description unterminated")
    devpath = rest[end + 2: end + 2 + fplen] if fplen else rest[end + 2:]
    text = devpath.decode("utf-16-le", errors="ignore")
    require("systemd-bootx64.efi" in text, f"Boot0002 destination is not systemd-boot: {text!r}")
    return text


def discover_payload(explicit, home):
    expected = pin("payload", EXPECTED_UPDATE_SHA256, "M7_EXPECTED_UPDATE_SHA256")
    expected_len = int(pin("plen", EXPECTED_PAYLOAD_LEN, "M7_EXPECTED_PAYLOAD_LEN"))
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    elif not test_mode():
        patterns = [
            str(home / "guest-work" / "m4-resume.*" / "M4-DBXUpdate.bin"),
            str(home / "guest-work" / "**" / "DBXUpdate-20260707.x64.bin"),
            str(home / ".local" / "state" / "**" / "DBXUpdate-20260707.x64.bin"),
            "/root/**/DBXUpdate-20260707.x64.bin",
        ]
        for pat in patterns:
            candidates.extend(Path(p) for p in sorted(glob.glob(pat, recursive=True)))
    for cand in candidates:
        if cand.is_file() and sha256_hex(cand.read_bytes()) == expected:
            data = cand.read_bytes()
            require(len(data) == expected_len, f"payload length {len(data)} != {expected_len}")
            return cand.resolve(), data
    raise Fail(f"exact payload not found (expected sha256 {expected}, len {expected_len}); "
               f"checked {len(candidates)} candidate(s); no substitution permitted")


def run_checked(argv, what):
    proc = subprocess.run(argv, capture_output=True, text=True)
    require(proc.returncode == 0, f"{what} failed rc={proc.returncode}: {proc.stderr.strip()[:400]}")
    return proc


def verify_dmi(dmi_dir):
    def read(f):
        return Path(dmi_dir, f).read_text().strip()
    vendor, product = read("sys_vendor"), read("product_name")
    bios_vendor, bios_version = read("bios_vendor"), read("bios_version")
    require(vendor == "LENOVO", f"DMI sys_vendor unexpected: {vendor}")
    require(product == "83UR", f"DMI product unexpected: {product}")
    require(bios_vendor == "LENOVO", f"DMI bios_vendor unexpected: {bios_vendor}")
    require(bios_version == "TTCN19WW", f"DMI bios_version unexpected: {bios_version}")
    return {"sys_vendor": vendor, "product_name": product,
            "bios_vendor": bios_vendor, "bios_version": bios_version}


def nvread_binary():
    if test_mode():
        return os.environ.get("M7_TPM2_NVREAD", shutil.which("tpm2_nvread") or "tpm2_nvread")
    return "/usr/bin/tpm2_nvread"


def resolve_usb_image(args, out):
    """Return (local_image_path, identity_dict).

    Transport and serial come from the verified PARENT disk; PARTUUID
    from the partition child. The parent is resolved dynamically
    (lsblk PKNAME in production), never hardcoded. The USB UKI is
    copied into root-private storage and hash-verified before
    unmount; the predicate then runs on that exact verified copy.
    """
    expected_partuuid = pin("usbpu", EXPECTED_USB_PARTUUID, "M7_EXPECTED_USB_PARTUUID")
    if args.usb_image:
        f = Path(args.usb_image)
        require(f.is_file(), "USB image missing")
        return f, {"source": str(f), "via": "image-file"}
    require(args.usb_device, "USB check required: pass --usb-device (with --usb-serial) or --usb-image")
    require(args.usb_serial, "--usb-serial required with --usb-device (serial from M6.1 private evidence / lsblk)")

    def check_parent_children(parent_entry, partition_name):
        require(parent_entry.get("tran") == "usb",
                f"parent transport != usb: {parent_entry.get('tran')}")
        require(parent_entry.get("serial") == args.usb_serial, "USB serial mismatch")
        children = parent_entry.get("children") or []
        match = [c for c in children if c.get("name") == partition_name]
        require(len(match) == 1, f"partition {partition_name} not found under parent")
        require(match[0].get("partuuid", "").lower() == expected_partuuid.lower(),
                "USB partition PARTUUID mismatch")
        return match[0]

    if test_mode() and args.usb_lsblk_json:
        ident = json.loads(Path(args.usb_lsblk_json).read_text())
        parent = ident["blockdevices"][0]
        part_name = parent["children"][0]["name"]
        child = check_parent_children(parent, part_name)
        src_root = Path(args.usb_device)
        require(src_root.is_dir(), "fixture USB root missing")
        boot_file = src_root / "EFI" / "BOOT" / "BOOTX64.EFI"
        require(boot_file.is_file(), "fixture USB BOOTX64.EFI missing")
        dst = out / "usb" / "BOOTX64.EFI.copy"
        dst.parent.mkdir(mode=0o700, exist_ok=True)
        shutil.copyfile(boot_file, dst)
        os.chmod(dst, 0o600)
        require(sha256_hex(dst.read_bytes()) == sha256_hex(boot_file.read_bytes()), "USB copy hash mismatch")
        return dst, {"source": str(args.usb_device), "via": "device-fixture",
                     "parent": parent.get("name"), "serial": parent.get("serial"),
                     "partuuid": child.get("partuuid")}

    # Production: partition -> dynamic parent (PKNAME), identity from parent.
    dev = args.usb_device
    st = os.stat(dev)
    require(stat.S_ISBLK(st.st_mode), f"{dev} is not a block device")
    part_name = Path(dev).name
    proc = run_checked(["lsblk", "-ndo", "PKNAME", dev], "lsblk PKNAME")
    parent_name = proc.stdout.strip()
    require(parent_name, "could not resolve parent disk for USB partition")
    proc = run_checked(["lsblk", "-J", "-o", "NAME,TRAN,SERIAL,PARTUUID", f"/dev/{parent_name}"],
                       "lsblk parent identity")
    ident = json.loads(proc.stdout)
    parents = ident.get("blockdevices", [])
    require(len(parents) == 1 and parents[0].get("name") == parent_name, "parent lsblk identity mismatch")
    child = check_parent_children(parents[0], part_name)

    mount = out / "usb-mnt"
    mount.mkdir(mode=0o700)
    dst = out / "usb" / "BOOTX64.EFI.copy"
    try:
        run_checked(["mount", "-o", "ro", dev, str(mount)], "USB mount")
        src = mount / "EFI" / "BOOT" / "BOOTX64.EFI"
        require(src.is_file(), "USB EFI/BOOT/BOOTX64.EFI missing")
        linux_copy = mount / "EFI" / "Linux" / RECOVERY_UKI_NAME
        dst.parent.mkdir(mode=0o700, exist_ok=True)
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o600)
        require(sha256_hex(dst.read_bytes()) == sha256_hex(src.read_bytes()), "USB copy hash mismatch")
        if linux_copy.is_file():
            require(sha256_hex(linux_copy.read_bytes()) == sha256_hex(dst.read_bytes()),
                    "USB Linux-dir copy differs from BOOTX64.EFI")
        identity = {"source": dev, "via": "device", "parent": parent_name,
                    "serial": parents[0].get("serial"), "partuuid": child.get("partuuid"),
                    "copy": str(dst)}
    finally:
        subprocess.run(["umount", str(mount)], capture_output=True)
    return dst, identity


# --- Independent revocation-database membership assessment (M3C.1 mechanism) ---
# The authenticated-update predicate (verify-dbx-update) is bound
# exclusively to the actual absent live dbx as predecessor. dbxDefault
# is assessed independently by digest/certificate membership, never by
# synthetic append: dbxDefault and the Microsoft update overlap almost
# entirely (measured 276/291 digests), so a synthetic-append predicate
# run correctly fails duplicate rejection without implying anything
# about artifact survival.
import base64 as _b64
import importlib.util as _ilu

# UEFI binary byte order, matching the EFI_CERT_*_GUID_LE constants in Rust.
_SHA256_IMAGE_GUID = bytes.fromhex("2616c4c14c509240aca941f936934328")
_X509_GUID = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")
_X509_SHA256_GUID = bytes.fromhex("92a4d23bc0967940b420fcf98ef103ed")
_X509_SHA384_GUID = bytes.fromhex("6e877670c280e64eaad228b349a6865b")
_X509_SHA512_GUID = bytes.fromhex("63bf6d440225da4cbcfa2465d2b0fe9d")


def _load_predict_module():
    path = Path(__file__).resolve().parent / "predict-physical-uki-pcr.py"
    spec = _ilu.spec_from_file_location("m7_predict", path)
    mod = _ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def parse_esl_revocations(body):
    """Extract supported dbx revocations; not a general enrolled-db parser."""
    pe_digests, cert_ders, tbs256, tbs384, tbs512 = set(), set(), set(), set(), set()
    cur = 0
    while cur < len(body):
        require(len(body) - cur >= 28, "ESL truncated header")
        sig_type = body[cur:cur + 16]
        list_size, header_size, sig_size = struct.unpack_from("<III", body, cur + 16)
        require(28 <= list_size <= len(body) - cur, "ESL invalid list size")
        require(sig_size > 16, "ESL invalid signature size")
        off = cur + 28 + header_size
        require(off < cur + list_size, "ESL empty entries")
        span = list_size - 28 - header_size
        require(span % sig_size == 0, "ESL misaligned entries")
        for i in range(span // sig_size):
            payload = body[off + i * sig_size + 16: off + (i + 1) * sig_size]
            if sig_type == _SHA256_IMAGE_GUID:
                require(len(payload) == 32, "SHA256 image entry must be 32 bytes")
                pe_digests.add(payload)
            elif sig_type == _X509_GUID:
                cert_ders.add(payload)
            elif sig_type == _X509_SHA256_GUID:
                require(len(payload) == 48, "X509_SHA256 entry must be 48 bytes")
                tbs256.add(payload[:32])
            elif sig_type == _X509_SHA384_GUID:
                require(len(payload) == 64, "X509_SHA384 entry must be 64 bytes")
                tbs384.add(payload[:48])
            elif sig_type == _X509_SHA512_GUID:
                require(len(payload) == 80, "X509_SHA512 entry must be 80 bytes")
                tbs512.add(payload[:64])
            else:
                raise Fail(f"unsupported ESL signature list type {sig_type.hex()}")
        cur += list_size
    return {"pe_digests": pe_digests, "cert_ders": cert_ders,
            "tbs256": tbs256, "tbs384": tbs384, "tbs512": tbs512}


def _der_first_child_tlv(der):
    # Certificate ::= SEQUENCE { tbsCertificate SEQUENCE, ... }
    def read_len(b, i):
        first = b[i]; i += 1
        if first < 0x80:
            return first, i
        n = first & 0x7F
        return int.from_bytes(b[i:i + n], "big"), i + n
    require(der[0] == 0x30, "certificate is not a SEQUENCE")
    _len, i = read_len(der, 1)
    start = i
    require(der[i] == 0x30, "tbsCertificate is not a SEQUENCE")
    _tlen, j = read_len(der, i + 1)
    end = j + _tlen
    require(end <= len(der), "tbsCertificate overruns certificate")
    return der[start:end]


def extract_signer_certs(data, predict_mod):
    va, size = predict_mod.pe_cert_table(data)
    if va == 0 or size == 0:
        return []
    blob = data[va:va + size]
    require(len(blob) >= 8, "certificate table truncated")
    dw_len = struct.unpack_from("<I", blob, 0)[0]
    pkcs7 = blob[8:dw_len]
    openssl = "/usr/bin/openssl" if not test_mode() else (shutil.which("openssl") or "/usr/bin/openssl")
    proc = subprocess.run([openssl, "pkcs7", "-inform", "DER", "-print_certs", "-outform", "PEM"],
                          input=pkcs7, capture_output=True)
    require(proc.returncode == 0, f"openssl pkcs7 failed: {proc.stderr.decode(errors='replace')[:300]}")
    certs = []
    for block in proc.stdout.split(b"-----BEGIN CERTIFICATE-----")[1:]:
        b64 = block.split(b"-----END CERTIFICATE-----")[0]
        certs.append(_b64.b64decode(b"".join(b64.split())))
    return certs


def assess_revocations(artifacts, db_body, effective_body, predict_mod):
    """return detail dict; Fail if any artifact is revoked in either DB."""
    dbs = {"dbxDefault": parse_esl_revocations(db_body),
           "effective_target": parse_esl_revocations(effective_body)}
    detail = {}
    for label, path in artifacts.items():
        data = Path(path).read_bytes()
        auth = predict_mod.pe_authenticode_sha256(data)
        certs = extract_signer_certs(data, predict_mod)
        tbs = [hashlib.sha256(_der_first_child_tlv(c)).digest() for c in certs]
        tbs384 = [hashlib.sha384(_der_first_child_tlv(c)).digest() for c in certs]
        tbs512 = [hashlib.sha512(_der_first_child_tlv(c)).digest() for c in certs]
        entry = {"authenticode_sha256": auth.hex(), "cert_count": len(certs),
                 "in_effective_target": False, "in_dbx_default": False}
        for db_name, db in dbs.items():
            revoked = (auth in db["pe_digests"]
                       or any(c in db["cert_ders"] for c in certs)
                       or any(t in db["tbs256"] for t in tbs)
                       or any(t in db["tbs384"] for t in tbs384)
                       or any(t in db["tbs512"] for t in tbs512))
            entry["in_effective_target" if db_name == "effective_target" else "in_dbx_default"] = bool(revoked)
            require(not revoked, f"artifact {label} ({path}) is revoked in {db_name}")
        detail[label] = entry
    return detail


def main():
    ap = argparse.ArgumentParser(description="M7 firmware target preflight (read-only)")
    ap.add_argument("--output-dir", required=True, help="fresh root-private persistent dir (not /tmp)")
    ap.add_argument("--payload", help="explicit payload path (otherwise discovered and hash-pinned)")
    ap.add_argument("--evidence-dir", help="pre-collected collector evidence dir (default: run collector)")
    ap.add_argument("--collector", help="collector path (production: repo default only)")
    ap.add_argument("--disk-bin", default=PHYSICAL_DISK_BIN)
    ap.add_argument("--efivars-dir", default=PHYSICAL_EFIVARS)
    ap.add_argument("--state-dir", default=PHYSICAL_STATE)
    ap.add_argument("--esp-dir", default=PHYSICAL_ESP)
    ap.add_argument("--loader", help="bootloader path (default: <esp-dir>/../systemd/systemd-bootx64.efi)")
    ap.add_argument("--loader-conf", help="loader.conf path (default: /boot/loader/loader.conf)")
    ap.add_argument("--production-uki", help="production UKI filename under esp dir")
    ap.add_argument("--recovery-uki", help="recovery UKI filename under esp dir")
    ap.add_argument("--usb-device", help="USB partition e.g. /dev/sdX1 (mounted read-only)")
    ap.add_argument("--usb-serial", help="expected USB serial (required with --usb-device)")
    ap.add_argument("--usb-image", help="USB recovery UKI file (hash-checked, no mount)")
    ap.add_argument("--usb-lsblk-json", help="fixture lsblk JSON (test mode only)")
    ap.add_argument("--boot-id-file", default=PHYSICAL_BOOT_ID)
    ap.add_argument("--dmi-dir", default="/sys/class/dmi/id")
    args = ap.parse_args()

    if os.geteuid() != expected_uid():
        print("FAIL: must run as root (uid 0)", file=sys.stderr)
        return 1
    # Production path pinning / test-mode categorical refusals.
    if not test_mode():
        require(args.efivars_dir == PHYSICAL_EFIVARS, "production efivars dir pinned")
        require(args.state_dir == PHYSICAL_STATE, "production state dir pinned")
        require(args.boot_id_file == PHYSICAL_BOOT_ID, "production boot-id source pinned")
        require(args.disk_bin == PHYSICAL_DISK_BIN, "production disk binary pinned")
        require(args.esp_dir == PHYSICAL_ESP, "production ESP dir pinned")
        require(args.dmi_dir == "/sys/class/dmi/id", "production DMI dir pinned")
        require(not args.usb_lsblk_json, "fixture lsblk override refused in production")
    else:
        assert_isolated(Path(args.efivars_dir).resolve(), PHYSICAL_EFIVARS, "efivars")
        assert_isolated(Path(args.state_dir).resolve(), PHYSICAL_STATE, "state")
        assert_isolated(Path(args.dmi_dir).resolve(), "/sys/class/dmi/id", "dmi")

    repo_root = Path(__file__).resolve().parent.parent
    collector = Path(args.collector) if args.collector else repo_root / "scripts" / "m3c-collect-physical-evidence.sh"
    if not test_mode():
        require(collector.resolve() == (repo_root / "scripts" / "m3c-collect-physical-evidence.sh").resolve(),
                "production collector pinned to repository script")

    out = Path(args.output_dir)
    require(test_mode() or not str(out).startswith("/tmp"), "output dir must be persistent outside /tmp")
    require(not out.exists() or not any(out.iterdir()), f"output dir must be fresh: {out}")
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(out, 0o700)

    def fail(msg):
        durable_write(out / "failure.json", (json.dumps({"status": "FAIL", "failures": [msg]}, indent=2) + "\n").encode())
        print(f"FAIL: {msg}", file=sys.stderr)
        raise SystemExit(1)

    try:
        record = {"schema_version": 1, "status": "TARGET_VERIFIED", "created_unix": int(time.time())}
        boot_id = Path(args.boot_id_file).read_text().strip().replace("-", "")
        require(len(boot_id) == 32, "boot_id malformed")
        record["boot_id"] = boot_id
        record["dmi"] = verify_dmi(args.dmi_dir)

        payload_path, payload = discover_payload(args.payload, Path.home())
        record["payload"] = {"path": str(payload_path), "sha256": sha256_hex(payload), "length": len(payload)}
        durable_write(out / "payload.pin.json", (json.dumps(record["payload"], indent=2) + "\n").encode())

        # Installed -7 disk binary hash pin.
        disk_sha = sha256_hex(Path(args.disk_bin).read_bytes())
        require(disk_sha == pin("disk", EXPECTED_DISK_SHA256, "M7_EXPECTED_DISK_SHA256"),
                f"installed disk binary hash mismatch: {disk_sha}")
        record["disk_binary"] = {"path": args.disk_bin, "sha256": disk_sha}

        # Fresh evidence collection (default branch: before-set discovery).
        if args.evidence_dir:
            evid = Path(args.evidence_dir)
            require(evid.is_dir(), f"evidence dir missing: {evid}")
        else:
            Path("/tmp/opencode").mkdir(parents=True, exist_ok=True)
            before = set(glob.glob("/tmp/opencode/omafaze-m3c-physical.*"))
            proc = run_checked(["bash", str(collector)], "evidence collector")
            require("M3C_EVIDENCE_COLLECTED" in proc.stdout, "collector did not report success")
            after = set(glob.glob("/tmp/opencode/omafaze-m3c-physical.*"))
            new_dirs = sorted(after - before)
            require(len(new_dirs) == 1, f"expected exactly one new evidence dir, got {new_dirs}")
            evid = Path(new_dirs[0])
        # Evidence boot identity must equal current boot.
        manifest = (evid / "manifest.txt").read_text(errors="replace")
        evid_boot = None
        for line in manifest.splitlines():
            if line.startswith("boot_id="):
                evid_boot = line.split("=", 1)[1].strip().replace("-", "")
        require(evid_boot == boot_id, f"evidence boot_id {evid_boot} != current boot {boot_id}")
        evid_copy = out / "collector-evidence"
        shutil.copytree(evid, evid_copy)
        record["evidence"] = {"collector_dir_copied": str(evid_copy), "source": str(evid), "boot_id": evid_boot}

        # Live baseline PK/KEK/db (alias agreement, exact attrs).
        live = {}
        for name, guids in [("PK", GLOBAL_GUIDS), ("KEK", GLOBAL_GUIDS), ("db", [DB_GUID])]:
            got = read_var(args.efivars_dir, name, guids)
            require(got is not None, f"live {name} EFI variable missing")
            attr, body, _guid = got
            require(attr == SECURE_VAR_ATTR, f"live {name} attr 0x{attr:02x} != 0x27")
            live[name] = {"attr": attr, "body": body, "sha256": sha256_hex(body), "bytes": len(body)}
            durable_write(out / f"live-{name}.bin", attr.to_bytes(4, "little") + body)
        # Predecessor dbx: actual absence required (present-but-empty refused).
        dbx_present, _dbx = read_var_present(args.efivars_dir, "dbx", [DB_GUID])
        require(not dbx_present, "predecessor dbx entry present (including empty); actual absence required")
        record["predecessor_dbx"] = {"state": "absent", "sha256": sha256_hex(b""), "bytes": 0}

        # Collector/live agreement.
        coll_dir = evid_copy / "efivars"
        coll_names = {"PK": f"PK-{GLOBAL_GUIDS[0]}.raw", "KEK": f"KEK-{GLOBAL_GUIDS[0]}.raw",
                      "db": f"db-{DB_GUID}.raw"}
        for name, fname in coll_names.items():
            cp = coll_dir / fname
            require(cp.is_file(), f"collector evidence missing {fname}")
            craw = cp.read_bytes()
            require(len(craw) >= 4 and craw[4:] == live[name]["body"], f"collector/live {name} bodies disagree")

        for name, want in [("SecureBoot", b"\x01"), ("SetupMode", b"\x00")]:
            got = read_var(args.efivars_dir, name, GLOBAL_GUIDS)
            require(got is not None and got[1] == want, f"{name} unexpected value")

        # Boot routing records (apply revalidates).
        def u16_list(name, guid):
            got = read_var(args.efivars_dir, name, [guid])
            require(got is not None, f"{name} missing")
            b = got[1]
            return list(struct.unpack(f"<{len(b) // 2}H", b[: len(b) // 2 * 2]))
        record["boot_routing"] = {
            "boot_order": u16_list("BootOrder", GLOBAL_GUIDS[0]),
            "boot_current": u16_list("BootCurrent", GLOBAL_GUIDS[0]),
        }
        sel = read_var(args.efivars_dir, "LoaderEntrySelected", [LOADER_GUID])
        require(sel is not None, "LoaderEntrySelected missing")
        sel_body = sel[1]
        require(len(sel_body) >= 2 and len(sel_body) <= 508 and len(sel_body) % 2 == 0,
                "LoaderEntrySelected has invalid length")
        sel_decoded = sel_body.decode("utf-16-le", errors="strict")
        if "\x00" in sel_decoded:
            sel_decoded, _, sel_tail = sel_decoded.partition("\x00")
            require(not sel_tail.strip("\x00"),
                    "LoaderEntrySelected contains trailing data after NUL terminator")
        require(bool(sel_decoded) and sel_decoded == sel_decoded.strip(),
                "LoaderEntrySelected is empty or has surrounding whitespace")
        record["boot_routing"]["loader_entry_selected"] = sel_decoded
        require(record["boot_routing"]["boot_order"] and record["boot_routing"]["boot_order"][0] == 0x0002,
                "BootOrder first entry != 0002")
        require(record["boot_routing"]["boot_current"] == [0x0002], "BootCurrent != 0002")
        boot0002_destination_ok(args.efivars_dir)
        require(record["boot_routing"]["loader_entry_selected"] == (args.production_uki or PRODUCTION_UKI_NAME),
                "LoaderEntrySelected != qualified production UKI")

        esl = {}
        for name in ("PK", "KEK", "db"):
            p = out / f"{name}.esl"
            durable_write(p, live[name]["body"])
            esl[name] = p
        pred_dbx = out / "dbx-predecessor.esl"
        durable_write(pred_dbx, b"")

        expected_esl = pin("esl", EXPECTED_ESL_SHA256, "M7_EXPECTED_ESL_SHA256")
        base_argv = [args.disk_bin, "verify-dbx-update", "--update", str(payload_path),
                     "--kek-esl", str(esl["KEK"]), "--predecessor-dbx-esl", str(pred_dbx),
                     "--db-esl", str(esl["db"])]
        proc = run_checked(base_argv, "verify-dbx-update predicate")
        try:
            pred = json.loads(proc.stdout.strip().splitlines()[-1])
        except Exception as exc:
            raise Fail(f"predicate output unparseable: {exc}")
        require(pred.get("update_sha256") == record["payload"]["sha256"], "predicate update_sha256 mismatch")
        require(pred.get("effective_dbx_sha256") == expected_esl,
                f"predicate effective ESL mismatch: {pred.get('effective_dbx_sha256')}")
        eff_hex = pred.get("effective_dbx_hex", "")
        require(len(eff_hex) % 2 == 0 and eff_hex, "predicate effective_dbx_hex malformed")
        durable_write(out / "predicate.json", (json.dumps(pred, indent=2) + "\n").encode())
        record["predicate"] = pred
        record["expected_effective_esl_sha256"] = expected_esl
        record["expected_dbx_bytes"] = len(bytes.fromhex(eff_hex))

        # Qualified artifact pins + revocation (internal, USB copy, dbxDefault).
        esp = Path(args.esp_dir)
        prod_name = args.production_uki or PRODUCTION_UKI_NAME
        rec_name = args.recovery_uki or RECOVERY_UKI_NAME
        prod_path, rec_path = esp / prod_name, esp / rec_name
        require(prod_path.is_file() and rec_path.is_file(), "ESP production/recovery UKI missing")
        loader_path = Path(args.loader) if args.loader else esp.parent / "systemd" / "systemd-bootx64.efi"
        require(loader_path.is_file(), f"bootloader missing: {loader_path}")
        loader_conf_path = Path(args.loader_conf) if args.loader_conf else Path("/boot/loader/loader.conf")
        require(loader_conf_path.is_file(), f"loader.conf missing: {loader_conf_path}")
        prod_sha = sha256_hex(prod_path.read_bytes())
        rec_sha = sha256_hex(rec_path.read_bytes())
        loader_sha = sha256_hex(loader_path.read_bytes())
        require(prod_sha == pin("puki", EXPECTED_PRODUCTION_UKI_SHA256, "M7_EXPECTED_PRODUCTION_UKI_SHA256"),
                f"production UKI hash mismatch: {prod_sha}")
        require(rec_sha == pin("ruki", EXPECTED_RECOVERY_UKI_SHA256, "M7_EXPECTED_RECOVERY_UKI_SHA256"),
                f"recovery UKI hash mismatch: {rec_sha}")
        require(loader_sha == pin("loader", EXPECTED_LOADER_SHA256, "M7_EXPECTED_LOADER_SHA256"),
                f"bootloader hash mismatch: {loader_sha}")
        lc_sha = sha256_hex(loader_conf_path.read_bytes())
        require(lc_sha == pin("lconf", EXPECTED_LOADER_CONF_SHA256, "M7_EXPECTED_LOADER_CONF_SHA256"),
                f"loader.conf hash mismatch vs qualified pin: {lc_sha}")
        record["loader_conf"] = {"path": str(loader_conf_path), "sha256": lc_sha}

        usb_image, usb_identity = resolve_usb_image(args, out)
        usb_sha = sha256_hex(Path(usb_image).read_bytes())
        require(usb_sha == rec_sha, "USB UKI hash != qualified recovery UKI hash")

        images = [str(prod_path), str(rec_path), str(loader_path), str(usb_image)]
        img_argv = []
        for im in images:
            img_argv += ["--image", im]
        proc = run_checked(base_argv + img_argv, "revocation checks (effective dbx)")
        (out / "revocation.log").write_text(proc.stdout + proc.stderr)

        # dbxDefault assessment: independent membership checks (M3C.1),
        # never a synthetic append (dbxDefault and the update overlap
        # almost entirely; the authenticated predicate stays bound
        # exclusively to the actual absent live dbx above).
        dbxdef = read_var(args.efivars_dir, "dbxDefault", GLOBAL_GUIDS)
        require(dbxdef is not None, "dbxDefault EFI variable missing")
        d_attr, d_body, _g = dbxdef
        durable_write(out / "dbxDefault.esl", d_body)
        record["dbx_default"] = {"attr": d_attr, "sha256": sha256_hex(d_body), "bytes": len(d_body)}
        predict_mod = _load_predict_module()
        effective_body = bytes.fromhex(pred["effective_dbx_hex"])
        assessment = assess_revocations(
            {"production_uki": prod_path, "recovery_uki": rec_path,
             "loader": loader_path, "usb_uki": usb_image},
            d_body, effective_body, predict_mod)
        durable_write(out / "revocation-assessment.json",
                      (json.dumps(assessment, indent=2) + "\n").encode())
        record["dbx_default_assessment"] = assessment

        record["artifacts"] = {
            "production_uki": str(prod_path), "production_uki_sha256": prod_sha,
            "recovery_uki": str(rec_path), "recovery_uki_sha256": rec_sha,
            "usb_uki_sha256": usb_sha, "usb_verified": True, "usb_identity": usb_identity,
            "loader": str(loader_path), "loader_sha256": loader_sha,
        }

        state = Path(args.state_dir)
        ledger = json.loads((state / "issuer" / "issuer-attempt.json").read_text())
        require(ledger.get("state") == "idle", f"issuer not idle: {ledger.get('state')}")
        require(ledger.get("generation") == 8 and ledger.get("nv_debits") == 18,
                f"issuer accounting changed: gen={ledger.get('generation')} debits={ledger.get('nv_debits')}")
        enroll = json.loads((state / "issuer" / "issuer-enrollment.json").read_text())
        nvread = nvread_binary()
        for kind in ("anchor", "witness"):
            idx = f"0x{int(enroll[kind]['index']):08x}"
            proc = subprocess.run([nvread, "-C", idx, idx], capture_output=True)
            require(proc.returncode == 0, f"live {kind} nvread failed")
            require(proc.stdout == bytes(ledger[kind]["value"]), f"live {kind} != ledger")
        active = state / "active"
        entries = sorted(p.name for p in active.iterdir()) if active.is_dir() else []
        require(set(entries) <= {".omafaze-transaction.lock"}, f"active rollout not clean: {entries}")
        record["baseline"] = {k: {"attr": v["attr"], "sha256": v["sha256"], "bytes": v["bytes"]}
                              for k, v in live.items()}
        record["issuer"] = {"state": "idle", "generation": 8, "nv_debits": 18,
                            "anchor_value": bytes(ledger["anchor"]["value"]).hex(),
                            "witness_value": bytes(ledger["witness"]["value"]).hex(),
                            "anchor_index": enroll["anchor"]["index"],
                            "witness_index": enroll["witness"]["index"]}
        _st = os.statvfs(args.efivars_dir)
        _fr = _st.f_frsize or _st.f_bsize
        record["space_at_verify"] = {"free_bytes": _st.f_bfree * _fr, "avail_bytes": _st.f_bavail * _fr}
        durable_write(out / "target-record.json", (json.dumps(record, indent=2) + "\n").encode())
        lines = [f"payload {record['payload']['sha256']} len={record['payload']['length']} path={record['payload']['path']}",
                 f"effective_esl {record['expected_effective_esl_sha256']} bytes={record['expected_dbx_bytes']}",
                 f"PK {record['baseline']['PK']['sha256']} KEK {record['baseline']['KEK']['sha256']} db {record['baseline']['db']['sha256']}",
                 f"artifacts prod={prod_sha[:12]} rec={rec_sha[:12]} usb={usb_sha[:12]} loader={loader_sha[:12]} disk={disk_sha[:12]}",
                 "predecessor_dbx absent; dbxDefault assessment passed; anchor/witness live==ledger; generation 8/18; active clean",
                 f"TARGET_RECORD_WRITTEN {out / 'target-record.json'}"]
        durable_write(out / "summary.txt", ("\n".join(lines) + "\n").encode())
        print("\n".join(lines))
        print("M7_TARGET_VERIFIED")
        return 0
    except Fail as exc:
        fail(str(exc))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Fail as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
