#!/usr/bin/env python3
"""M7.3 direct authenticated dbx append (single write, no retry, no reboot).

Consumes the durable target record from m7-verify-firmware-target.py.
Production invocation pins physical paths and independently pins the
approved payload/ESL/artifact constants (record-supplied values are
never trusted without equality against the pins). Serializes on the
established lock hierarchy (omarchy-boot -> sync -> global
transaction), persists an exclusive single-use attempt marker with
fsync before firmware commitment, enforces the efivarfs space gate
immediately before the single O_CREAT|O_EXCL|O_NOFOLLOW write, never
retries, and always classifies the live state by complete readback
(COMMITTED / NOT_COMMITTED_PROVEN / AMBIGUOUS). Close errors are
recorded, never suppressed. Outcome persistence is atomic + fsynced.
Never reboots. Run as root (operator). Fixture hooks (write modes,
space override, binary overrides) are honored only under
M7_TEST_MODE=1, which categorically refuses physical efivarfs.
All validation is explicit (no assert statements).

Exit codes: 0 COMMITTED, 2 NOT_COMMITTED_PROVEN, 3 AMBIGUOUS,
1 VALIDATION_FAILED / ATTEMPT_CONSUMED_REFUSED (no write attempted
for the latter two unless outcome.write_attempted says otherwise).
"""
import argparse
import fcntl
import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

EXPECTED_UPDATE_SHA256 = "524c796ade42db0048b656f6cf3863832174ae7f58cad6986d1ccae1e3d3ecd1"
EXPECTED_PAYLOAD_LEN = 17256
EXPECTED_ESL_SHA256 = "e6c5405fe32e307d3a50029426fca7903426bfb433043db25d835d27a7fc95f7"
EXPECTED_ESL_BYTES = 13996
EXPECTED_PRODUCTION_UKI_SHA256 = "f3b5de9635a2ca5a6d3216a0310c21e850dba3cfb3518bb434126660b90cfea7"
EXPECTED_RECOVERY_UKI_SHA256 = "012891900b7dbec22d79c48c27eb27123229b8880522513c8a2b25ec411c684d"
EXPECTED_LOADER_SHA256 = "88fddf4a5a58759ad84227fb25287af7f9934db08a867acddb8f5a2ebb1edc48"
EXPECTED_LOADER_CONF_SHA256 = "3564c8a5eb7e7cc0d659377a4675223078c9cb127a8ea5b1438570222795afc6"
DB_GUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
GLOBAL_GUIDS = ["8be4df61-93ca-11d2-aa0d-00e098032b8c"]
LOADER_GUID = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
RECOVERY_ENTRY = "omafaze-recovery-012891900b7dbec22d79c48c27eb27123229b8880522513c8a2b25ec411c684d.efi"
PRODUCTION_UKI_NAME = "omafaze-f3b5de9635a2ca5a6d3216a0310c21e850dba3cfb3518bb434126660b90cfea7.efi"
RECOVERY_UKI_NAME = "omafaze-recovery-012891900b7dbec22d79c48c27eb27123229b8880522513c8a2b25ec411c684d.efi"
APPEND_ATTR = 0x67
STORED_ATTR = 0x27
NAME_UCS2_BYTES = (len("dbx") + 1) * 2
PHYSICAL_EFIVARS = "/sys/firmware/efi/efivars"
PHYSICAL_STATE = "/var/lib/omafaze-disk"
PHYSICAL_BOOT_ID = "/proc/sys/kernel/random/boot_id"
PHYSICAL_RUN = "/run"
MARKER_NAME = "attempt.marker.json"


class Fail(Exception):
    pass


def require(cond, msg):
    if not cond:
        raise Fail(msg)


def test_mode():
    return os.environ.get("M7_TEST_MODE") == "1"


def expected_uid():
    if test_mode() and os.environ.get("M7_EXPECTED_UID"):
        return int(os.environ["M7_EXPECTED_UID"])
    return 0


def pin(env_name, production_value):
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


class Lock:
    """One established native lock file with its native mode policy."""

    def __init__(self, path, label, strict_0600):
        self.label = label
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        create_mode = 0o600 if strict_0600 else 0o644
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, create_mode)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            os.close(fd)
            raise Fail(f"{label} lock file is not a regular single-link file: {path}")
        mode = st.st_mode & 0o777
        mode_ok = mode == 0o600 if strict_0600 else (mode & 0o022) == 0
        if st.st_uid != expected_uid() or not mode_ok:
            os.close(fd)
            raise Fail(f"{label} lock file owner/mode mismatch: {path} mode={oct(mode)}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise Fail(f"{label} lock is contended: {path}")
        self.fd = fd
        self.identity = (st.st_dev, st.st_ino)
        self.verify_identity()

    def verify_identity(self):
        ps, fs = os.stat(self.path), os.fstat(self.fd)
        if (ps.st_dev, ps.st_ino) != self.identity or (fs.st_dev, fs.st_ino) != self.identity:
            raise Fail(f"{self.label} lock file identity changed: {self.path}")

    def close(self):
        os.close(self.fd)


def acquire_locks(run_dir, state_dir):
    # Established native hierarchy: omarchy-boot -> sync -> coordinator
    # global transaction lock (/run/omafaze-disk/transaction.lock,
    # GlobalTransactionLock) -> protected storage lock
    # (<state>/active/.omafaze-transaction.lock, Storage LOCK_NAME),
    # matching acquire_lock_and_storage (global, then storage).
    locks = [
        Lock(Path(run_dir) / "omarchy-boot.lock", "omarchy-boot", strict_0600=False),
    ]
    try:
        locks.append(Lock(Path(run_dir) / "omafaze-omarchy-sync.lock", "omafaze-omarchy-sync", strict_0600=False))
        locks.append(Lock(Path(run_dir) / "omafaze-disk" / "transaction.lock", "global transaction", strict_0600=True))
        locks.append(Lock(Path(state_dir) / "active" / ".omafaze-transaction.lock", "storage", strict_0600=True))
    except BaseException:
        for lock in locks:
            lock.close()
        raise
    return locks


def read_var(efivars_dir, name, guids):
    """(attr, body) or None if absent in all allowlisted GUIDs.
    Matches GUID suffixes case-insensitively with O_NOFOLLOW; ignores
    non-allowlisted GUIDs; read errors and disagreement raise Fail."""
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
        require(len(raw) >= 4, f"{name} efivar too short")
        found.append((int.from_bytes(raw[:4], "little"), raw[4:]))
    if not found:
        return None
    for other in found[1:]:
        require(other == found[0], f"{name} allowlisted GUID disagreement")
    return found[0]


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


def space_avail_bytes(efivars_dir):
    if test_mode() and os.environ.get("M7_TEST_AVAIL_BYTES"):
        return int(os.environ["M7_TEST_AVAIL_BYTES"])
    st = os.statvfs(efivars_dir)
    return st.f_bavail * (st.f_frsize or st.f_bsize)


def firmware_write(path, blob):
    """Exactly one authenticated append attempt.

    Returns (written_or_None, error_or_None). Close errors are
    reported, never suppressed. Test-mode emulation (guarded)
    simulates the firmware store transform / failure modes.
    """
    written = None
    error = None
    fd = None
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    except OSError as exc:
        return None, f"open error errno={exc.errno}: {exc.strerror or exc}"
    try:
        if test_mode() and os.environ.get("M7_TEST_WRITE_MODE"):
            mode = os.environ["M7_TEST_WRITE_MODE"]
            if mode == "enospc":
                raise OSError(28, "No space left on device (fixture)")
            if mode == "ok":
                esl = Path(os.environ["M7_TEST_ESL_FILE"]).read_bytes()
                os.write(fd, struct.pack("<I", STORED_ATTR) + esl)
                written = len(blob)
            elif mode == "garbage":
                os.write(fd, struct.pack("<I", STORED_ATTR) + b"garbage-fixture")
                written = len(blob)
            elif mode == "short":
                written = os.write(fd, struct.pack("<I", STORED_ATTR) + b"x")
            elif mode == "dir":
                os.close(fd)
                fd = None
                os.unlink(path)
                os.mkdir(path)
                written = len(blob)
            else:
                raise Fail(f"unknown fixture write mode {mode}")
        else:
            written = os.write(fd, blob)
    except Fail:
        raise
    except OSError as exc:
        error = f"write error errno={exc.errno}: {exc.strerror or exc}"
        if test_mode():
            try:
                os.unlink(path)
            except OSError:
                pass
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError as exc:
                close_err = f"close error errno={exc.errno}: {exc.strerror or exc}"
                error = f"{error}; {close_err}" if error else close_err
    if written is not None and written != len(blob) and not error:
        error = f"short write {written}/{len(blob)}"
    return written, error


def classify(efivars_dir, record, pins):
    """Complete readback classification; read errors are AMBIGUOUS."""
    detail = {}
    for name, guids in [("PK", GLOBAL_GUIDS), ("KEK", GLOBAL_GUIDS), ("db", [DB_GUID])]:
        try:
            got = read_var(efivars_dir, name, guids)
        except Fail as exc:
            return "AMBIGUOUS", {**detail, "error": f"{name} readback: {exc}"}
        if got is None:
            return "AMBIGUOUS", {**detail, "error": f"{name} missing on readback"}
        attr, body = got
        want = record["baseline"][name]
        ok = (attr == want["attr"] and hashlib.sha256(body).hexdigest() == want["sha256"]
              and len(body) == want["bytes"])
        detail[name] = {"attr": attr, "sha256": hashlib.sha256(body).hexdigest(),
                        "bytes": len(body), "match": ok}
        if not ok:
            return "AMBIGUOUS", {**detail, "error": f"{name} changed vs record"}
    p = Path(efivars_dir) / f"dbx-{DB_GUID}"
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return "NOT_COMMITTED_PROVEN", {**detail, "dbx": "absent (ENOENT)"}
    except OSError as exc:
        return "AMBIGUOUS", {**detail, "error": f"dbx readback open error errno={exc.errno}"}
    try:
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        raw = b"".join(chunks)
    except OSError as exc:
        return "AMBIGUOUS", {**detail, "error": f"dbx readback error errno={exc.errno}"}
    finally:
        os.close(fd)
    if len(raw) < 4:
        return "AMBIGUOUS", {**detail, "error": "dbx entry too short (ambiguous)"}
    attr, body = int.from_bytes(raw[:4], "little"), raw[4:]
    detail["dbx"] = {"attr": attr, "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}
    if len(body) == 0:
        return "AMBIGUOUS", {**detail, "error": "dbx present but empty (ambiguous; not proof of unchanged state)"}
    if (attr == STORED_ATTR and len(body) == pins["esl_bytes"]
            and hashlib.sha256(body).hexdigest() == pins["esl_sha256"]):
        return "COMMITTED", detail
    return "AMBIGUOUS", {**detail, "error": "dbx body/attr/length unexpected"}


def verify_dmi(dmi_dir):
    def read(f):
        return Path(dmi_dir, f).read_text().strip()
    require(read("sys_vendor") == "LENOVO", "DMI sys_vendor mismatch")
    require(read("product_name") == "83UR", "DMI product mismatch")
    require(read("bios_vendor") == "LENOVO", "DMI bios_vendor mismatch")
    require(read("bios_version") == "TTCN19WW", "DMI bios_version mismatch")


def main():
    ap = argparse.ArgumentParser(description="M7 direct authenticated dbx append (single write, no reboot)")
    ap.add_argument("--record", required=True)
    ap.add_argument("--efivars-dir", default=PHYSICAL_EFIVARS)
    ap.add_argument("--state-dir", default=PHYSICAL_STATE)
    ap.add_argument("--run-dir", default=PHYSICAL_RUN)
    ap.add_argument("--boot-id-file", default=PHYSICAL_BOOT_ID)
    ap.add_argument("--esp-dir", default="/boot/EFI/Linux")
    ap.add_argument("--dmi-dir", default="/sys/class/dmi/id")
    args = ap.parse_args()

    if os.geteuid() != expected_uid():
        print("FAIL: must run as root (uid 0)", file=sys.stderr)
        return 1
    if not test_mode():
        require(args.efivars_dir == PHYSICAL_EFIVARS, "production efivars dir pinned")
        require(args.state_dir == PHYSICAL_STATE, "production state dir pinned")
        require(args.run_dir == PHYSICAL_RUN, "production run dir pinned")
        require(args.boot_id_file == PHYSICAL_BOOT_ID, "production boot-id source pinned")
        require(args.esp_dir == "/boot/EFI/Linux", "production ESP dir pinned")
        require(args.dmi_dir == "/sys/class/dmi/id", "production DMI dir pinned")
    else:
        assert_isolated(Path(args.efivars_dir).resolve(), PHYSICAL_EFIVARS, "efivars")
        assert_isolated(Path(args.state_dir).resolve(), PHYSICAL_STATE, "state")
        assert_isolated(Path(args.run_dir).resolve(), PHYSICAL_RUN, "run")
        assert_isolated(Path(args.dmi_dir).resolve(), "/sys/class/dmi/id", "dmi")

    pins = {
        "update_sha256": pin("M7_EXPECTED_UPDATE_SHA256", EXPECTED_UPDATE_SHA256),
        "payload_len": int(pin("M7_EXPECTED_PAYLOAD_LEN", EXPECTED_PAYLOAD_LEN)),
        "esl_sha256": pin("M7_EXPECTED_ESL_SHA256", EXPECTED_ESL_SHA256),
        "esl_bytes": int(pin("M7_EXPECTED_ESL_BYTES", EXPECTED_ESL_BYTES)),
        "production_uki_sha256": pin("M7_EXPECTED_PRODUCTION_UKI_SHA256", EXPECTED_PRODUCTION_UKI_SHA256),
        "recovery_uki_sha256": pin("M7_EXPECTED_RECOVERY_UKI_SHA256", EXPECTED_RECOVERY_UKI_SHA256),
        "loader_sha256": pin("M7_EXPECTED_LOADER_SHA256", EXPECTED_LOADER_SHA256),
        "loader_conf_sha256": pin("M7_EXPECTED_LOADER_CONF_SHA256", EXPECTED_LOADER_CONF_SHA256),
        "recovery_entry": pin("M7_EXPECTED_RECOVERY_ENTRY", RECOVERY_ENTRY),
    }

    record_path = Path(args.record)
    if not record_path.is_file():
        print(f"FAIL: target record missing: {record_path}", file=sys.stderr)
        return 1
    record_bytes = record_path.read_bytes()
    record = json.loads(record_bytes)
    outcome_dir = record_path.parent
    outcome = {"record": str(record_path), "record_sha256": hashlib.sha256(record_bytes).hexdigest(),
               "started_unix": int(time.time()), "write_attempted": False}
    locks = []

    def persist(classification):
        outcome["classification"] = classification
        outcome["finished_unix"] = int(time.time())
        data = (json.dumps(outcome, indent=2) + "\n").encode()
        p = outcome_dir / f"outcome-{int(time.time())}-{os.getpid()}.json"
        durable_write(p, data)
        durable_write(outcome_dir / "outcome-latest.json", data)
        print(f"outcome persisted: {p}")

    def safe_classify():
        try:
            return classify(args.efivars_dir, record, pins)
        except Exception as exc:  # never mask a completed write attempt
            return "AMBIGUOUS", {"error": f"readback exception: {exc}"}

    try:
        # Record integrity: schema/status, ownership, permissions, location.
        require(record.get("schema_version") == 1, "record schema_version != 1")
        require(record.get("status") == "TARGET_VERIFIED", "record status != TARGET_VERIFIED")
        rst = os.stat(record_path)
        require(rst.st_uid == expected_uid(), "record not owned by expected uid")
        require(rst.st_mode & 0o077 == 0, "record permissions too open (require 0600)")
        dst = os.stat(outcome_dir)
        require(dst.st_uid == expected_uid() and dst.st_mode & 0o077 == 0,
                "record directory must be owner-only (0700)")
        if not test_mode():
            require(str(record_path).startswith("/root/"), "production record must be under /root")
        require(record["payload"]["sha256"] == pins["update_sha256"], "record payload hash != pinned constant")
        require(record["payload"]["length"] == pins["payload_len"], "record payload length != pinned constant")
        require(record["expected_effective_esl_sha256"] == pins["esl_sha256"], "record ESL hash != pinned constant")
        require(record["expected_dbx_bytes"] == pins["esl_bytes"], "record ESL bytes != pinned constant")
        for key in ("payload", "baseline", "issuer", "boot_id", "artifacts", "loader_conf", "boot_routing"):
            require(key in record, f"record missing field {key}")

        try:
            locks = acquire_locks(args.run_dir, args.state_dir)
        except Fail as exc:
            outcome["validation_error"] = f"lock acquisition: {exc}"
            persist("VALIDATION_FAILED")
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1

        # Single-use attempt marker: refuse any previously attempted record.
        marker = outcome_dir / MARKER_NAME
        if marker.exists():
            outcome["validation_error"] = "attempt marker present; record already consumed (explicit reconciliation required)"
            persist("ATTEMPT_CONSUMED_REFUSED")
            print("FAIL: attempt marker present — record already consumed; explicit reconciliation required", file=sys.stderr)
            return 1

        boot_id = Path(args.boot_id_file).read_text().strip().replace("-", "")
        require(boot_id == record["boot_id"], "boot_id differs from record (reboot since verification)")
        verify_dmi(args.dmi_dir)
        for name, want in [("SecureBoot", b"\x01"), ("SetupMode", b"\x00")]:
            got = read_var(args.efivars_dir, name, GLOBAL_GUIDS)
            require(got is not None and got[1] == want, f"{name} unexpected")

        payload = Path(record["payload"]["path"]).read_bytes()
        require(hashlib.sha256(payload).hexdigest() == pins["update_sha256"], "payload hash != pinned constant")
        require(len(payload) == pins["payload_len"], "payload length != pinned constant")

        # Artifacts + loader.conf + routing revalidation.
        esp = Path(args.esp_dir)
        prod_name = Path(record["artifacts"]["production_uki"]).name if test_mode() else PRODUCTION_UKI_NAME
        rec_name = Path(record["artifacts"]["recovery_uki"]).name if test_mode() else RECOVERY_UKI_NAME
        prod_sha = hashlib.sha256((esp / prod_name).read_bytes()).hexdigest()
        rec_sha = hashlib.sha256((esp / rec_name).read_bytes()).hexdigest()
        require(prod_sha == pins["production_uki_sha256"], "production UKI changed since verification")
        require(rec_sha == pins["recovery_uki_sha256"], "recovery UKI changed since verification")
        loader_path = Path(record["artifacts"]["loader"])
        require(hashlib.sha256(loader_path.read_bytes()).hexdigest() == pins["loader_sha256"],
                "bootloader changed since verification")
        lc_sha = hashlib.sha256(Path(record["loader_conf"]["path"]).read_bytes()).hexdigest()
        require(lc_sha == pins["loader_conf_sha256"], "loader.conf hash != qualified pin")
        require(lc_sha == record["loader_conf"]["sha256"], "loader.conf changed since verification")
        require(record["loader_conf"]["sha256"] == pins["loader_conf_sha256"],
                "record loader.conf hash != qualified pin")
        routing = record["boot_routing"]
        bo = read_var(args.efivars_dir, "BootOrder", [GLOBAL_GUIDS[0]])
        bc = read_var(args.efivars_dir, "BootCurrent", [GLOBAL_GUIDS[0]])
        require(bo is not None and list(struct.unpack(f"<{len(bo[1]) // 2}H", bo[1][: len(bo[1]) // 2 * 2])) == routing["boot_order"],
                "BootOrder changed since verification")
        require(bc is not None and list(struct.unpack(f"<{len(bc[1]) // 2}H", bc[1][: len(bc[1]) // 2 * 2])) == routing["boot_current"],
                "BootCurrent changed since verification")
        sel = Path(args.efivars_dir) / f"LoaderEntrySelected-{LOADER_GUID}"
        require(sel.is_file(), "LoaderEntrySelected missing")
        sel_val = sel.read_bytes()[4:].decode("utf-16-le", errors="strict").rstrip("\0")
        require(sel_val == routing["loader_entry_selected"], "LoaderEntrySelected changed since verification")
        require(routing["boot_order"] and routing["boot_order"][0] == 0x0002
                and bo[1] and struct.unpack("<H", bo[1][:2])[0] == 0x0002,
                "BootOrder first entry != qualified 0002")
        require(routing["boot_current"] == [0x0002] and bc[1] == struct.pack("<H", 0x0002),
                "BootCurrent != qualified 0002")
        boot0002_destination_ok(args.efivars_dir)

        # Protected state.
        state = Path(args.state_dir)
        ledger = json.loads((state / "issuer" / "issuer-attempt.json").read_text())
        require(ledger.get("state") == "idle" and ledger.get("generation") == 8
                and ledger.get("nv_debits") == 18, "issuer ledger changed since verification")
        enroll = json.loads((state / "issuer" / "issuer-enrollment.json").read_text())
        require(enroll["anchor"]["index"] == record["issuer"]["anchor_index"], "anchor index changed")
        require(enroll["witness"]["index"] == record["issuer"]["witness_index"], "witness index changed")
        require(bytes(ledger["anchor"]["value"]).hex() == record["issuer"]["anchor_value"], "anchor changed")
        require(bytes(ledger["witness"]["value"]).hex() == record["issuer"]["witness_value"], "witness changed")
        nvread = os.environ.get("M7_TPM2_NVREAD") if test_mode() else "/usr/bin/tpm2_nvread"
        if not nvread:
            nvread = "tpm2_nvread"
        for kind in ("anchor", "witness"):
            idx = f"0x{int(enroll[kind]['index']):08x}"
            proc = subprocess.run([nvread, "-C", idx, idx], capture_output=True)
            require(proc.returncode == 0 and proc.stdout == bytes(ledger[kind]["value"]), f"live {kind} mismatch")
        active = state / "active"
        entries = sorted(p.name for p in active.iterdir()) if active.is_dir() else []
        require(set(entries) <= {".omafaze-transaction.lock"}, f"active rollout not clean: {entries}")

        for name, guids in [("PK", GLOBAL_GUIDS), ("KEK", GLOBAL_GUIDS), ("db", [DB_GUID])]:
            got = read_var(args.efivars_dir, name, guids)
            require(got is not None, f"live {name} missing")
            want = record["baseline"][name]
            require(got[0] == want["attr"] and hashlib.sha256(got[1]).hexdigest() == want["sha256"]
                    and len(got[1]) == want["bytes"], f"live {name} differs from record")
        dbx_path = Path(args.efivars_dir) / f"dbx-{DB_GUID}"
        require(not dbx_path.exists(), "dbx entry already exists; absent-only creation refused")

        oneshot = Path(args.efivars_dir) / f"LoaderEntryOneShot-{LOADER_GUID}"
        require(oneshot.is_file(), "LoaderEntryOneShot missing (not armed)")
        oraw = oneshot.read_bytes()
        require(len(oraw) >= 4 and int.from_bytes(oraw[:4], "little") == 0x07,
                "LoaderEntryOneShot attributes != 0x07")
        entry = oraw[4:].decode("utf-16-le", errors="strict").rstrip("\0")
        require(entry == pins["recovery_entry"], f"LoaderEntryOneShot entry mismatch: {entry!r}")
        require(not (Path(args.efivars_dir) / "BootNext-8be4df61-93ca-11d2-aa0d-00e098032b8c").exists(),
                "firmware BootNext present (unexpected; stop)")

        for lock in locks:
            lock.verify_identity()

        # Space gate (first check), then exclusive attempt marker + fsync.
        required = len(payload) + NAME_UCS2_BYTES
        avail = space_avail_bytes(args.efivars_dir)
        outcome["space_avail_before_write"] = avail
        outcome["space_required"] = required
        require(avail >= required, f"insufficient efivarfs avail {avail} < required {required}")
        marker_data = (json.dumps({"boot_id": boot_id, "record_sha256": outcome["record_sha256"],
                                   "pid": os.getpid(), "started_unix": int(time.time())}, indent=2) + "\n").encode()
        mfd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.write(mfd, marker_data)
            os.fsync(mfd)
        finally:
            os.close(mfd)
        fsync_dir(outcome_dir)
        outcome["attempt_marker"] = str(marker)

        # Recheck storage immediately before the single write.
        avail2 = space_avail_bytes(args.efivars_dir)
        outcome["space_avail_recheck"] = avail2
        require(avail2 >= required, f"space recheck failed: avail {avail2} < required {required}")

        outcome["write_attempted"] = True
        blob = struct.pack("<I", APPEND_ATTR) + payload
        written, write_error = firmware_write(dbx_path, blob)
        outcome["write_result"] = {"written": written, "expected": len(blob), "error": write_error}

        classification, detail = safe_classify()
        outcome["readback"] = detail
        exit_code = {"COMMITTED": 0, "NOT_COMMITTED_PROVEN": 2, "AMBIGUOUS": 3}[classification]
        persist(classification)
        if classification == "COMMITTED":
            print("M7_DBX_COMMITTED (exact target readback verified; reboot only by operator decision)")
        elif classification == "NOT_COMMITTED_PROVEN":
            print("M7_DBX_NOT_COMMITTED_PROVEN (write failed; old baseline proven by readback)")
        else:
            print(f"M7_DBX_AMBIGUOUS_STOP ({detail.get('error', 'see outcome')})", file=sys.stderr)
        return exit_code
    except Fail as exc:
        outcome["validation_error"] = str(exc)
        if outcome.get("write_attempted"):
            classification, detail = safe_classify()
            outcome["readback"] = detail
            persist(classification)
            print(f"M7_DBX_{classification} ({exc})", file=sys.stderr)
            return {"COMMITTED": 0, "NOT_COMMITTED_PROVEN": 2, "AMBIGUOUS": 3}[classification]
        try:
            c2, d2 = safe_classify()
            outcome["readback_at_failure"] = {"classification": c2, "detail": d2}
        except Exception as exc2:
            outcome["readback_at_failure"] = {"error": str(exc2)}
        persist("VALIDATION_FAILED")
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    finally:
        for lock in locks:
            try:
                lock.close()
            except OSError:
                pass


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Fail as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
