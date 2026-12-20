#!/usr/bin/env python3
"""M7.3 direct authenticated dbx append (single write, no retry, no reboot).

Consumes the durable target record from m7-verify-firmware-target.py,
revalidates payload/boot/protected state/live predecessor baseline,
requires the exact armed LoaderEntryOneShot with BootNext absent and
sufficient efivarfs space, performs exactly one authenticated append
write (O_CREAT|O_EXCL|O_NOFOLLOW, attr 0x67), then always classifies
the live firmware state by complete readback. Never retries, never
reboots. Run as root (operator). Fixture tests use M7_TEST_MODE=1
plus the guarded test-write/emulation hooks documented below;
production paths contain no emulation.

Exit codes: 0 COMMITTED, 2 NOT_COMMITTED_PROVEN (write failed, old
state proven by readback), 3 AMBIGUOUS (stop; manual resolution),
1 VALIDATION_FAILED (no write attempted).
"""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

DB_GUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
GLOBAL_GUIDS = ["8be4df61-93ca-11d2-aa4d-00a0c95c7b0d", "8be4df61-93ca-11d2-aa0d-00e098032b8c"]
LOADER_GUID = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
RECOVERY_ENTRY = "omafaze-recovery-012891900b7dbec22d79c48c27eb27123229b8880522513c8a2b25ec411c684d.efi"
APPEND_ATTR = 0x67
STORED_ATTR = 0x27
NAME_UCS2_BYTES = (len("dbx") + 1) * 2  # ucs2_strsize as used by kernel check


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


def read_var(efivars_dir, name, guids):
    """(attr, body) or None if absent in all GUIDs; alias disagreement = Fail."""
    found = []
    for guid in guids:
        p = Path(efivars_dir) / f"{name}-{guid}"
        if p.is_file():
            raw = p.read_bytes()
            require(len(raw) >= 4, f"{name} efivar too short")
            found.append((int.from_bytes(raw[:4], "little"), raw[4:]))
    if not found:
        return None
    for other in found[1:]:
        require(other == found[0], f"{name} canonical/alias disagreement")
    return found[0]


def firmware_write(path, blob):
    """Exactly one authenticated append write. Returns bytes written.

    Test-mode emulation (M7_TEST_MODE=1 only) simulates the firmware
    store transform / failure modes for fixtures; the production
    path is a single os.write of attr+payload.
    """
    if test_mode() and os.environ.get("M7_TEST_WRITE_MODE"):
        mode = os.environ["M7_TEST_WRITE_MODE"]
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        try:
            if mode == "enospc":
                raise OSError(28, "No space left on device (fixture)")
            if mode == "ok":
                esl = Path(os.environ["M7_TEST_ESL_FILE"]).read_bytes()
                data = struct.pack("<I", STORED_ATTR) + esl
            elif mode == "garbage":
                data = struct.pack("<I", STORED_ATTR) + b"garbage-fixture"
            elif mode == "short":
                data = struct.pack("<I", STORED_ATTR) + b"x"
                return os.write(fd, data[:5])
            else:
                raise Fail(f"unknown fixture write mode {mode}")
            os.write(fd, data)
            return len(blob)  # kernel consumed the full user buffer
        except OSError:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        finally:
            os.close(fd)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        return os.write(fd, blob)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def space_avail_bytes(efivars_dir):
    if test_mode() and os.environ.get("M7_TEST_AVAIL_BYTES"):
        return int(os.environ["M7_TEST_AVAIL_BYTES"])
    st = os.statvfs(efivars_dir)
    frsize = st.f_frsize or st.f_bsize
    return st.f_bavail * frsize


def classify(efivars_dir, record):
    """Complete readback classification. Returns (classification, detail)."""
    detail = {}
    exact = True
    for name, guids in [("PK", GLOBAL_GUIDS), ("KEK", GLOBAL_GUIDS), ("db", [DB_GUID])]:
        try:
            got = read_var(efivars_dir, name, guids)
        except Fail as exc:
            return "AMBIGUOUS", {**detail, "error": str(exc)}
        if got is None:
            return "AMBIGUOUS", {**detail, "error": f"{name} missing on readback"}
        attr, body = got
        want = record["baseline"][name]
        ok = attr == want["attr"] and hashlib.sha256(body).hexdigest() == want["sha256"] and len(body) == want["bytes"]
        detail[name] = {"attr": attr, "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body), "match": ok}
        exact = exact and ok
    if not exact:
        return "AMBIGUOUS", {**detail, "error": "PK/KEK/db changed vs record"}
    p = Path(efivars_dir) / f"dbx-{DB_GUID}"
    if not p.exists():
        return "NOT_COMMITTED_PROVEN", {**detail, "dbx": "absent"}
    try:
        raw = p.read_bytes()
    except OSError as exc:
        return "AMBIGUOUS", {**detail, "error": f"dbx readback error: {exc}"}
    if len(raw) < 4:
        return "AMBIGUOUS", {**detail, "error": "dbx entry too short (ambiguous empty entry)"}
    attr, body = int.from_bytes(raw[:4], "little"), raw[4:]
    detail["dbx"] = {"attr": attr, "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}
    if len(body) == 0:
        return "AMBIGUOUS", {**detail, "error": "dbx present but empty (ambiguous; not proof of unchanged state)"}
    if (attr == STORED_ATTR and len(body) == record.get("expected_dbx_bytes", 13996)
            and hashlib.sha256(body).hexdigest() == record["expected_effective_esl_sha256"]):
        return "COMMITTED", detail
    return "AMBIGUOUS", {**detail, "error": "dbx body/attr/length unexpected"}


def main():
    ap = argparse.ArgumentParser(description="M7 direct authenticated dbx append (single write, no reboot)")
    ap.add_argument("--record", required=True, help="target-record.json from m7-verify-firmware-target.py")
    ap.add_argument("--efivars-dir", default="/sys/firmware/efi/efivars")
    ap.add_argument("--state-dir", default="/var/lib/omafaze-disk")
    ap.add_argument("--boot-id-file", default="/proc/sys/kernel/random/boot_id")
    args = ap.parse_args()

    if os.geteuid() != expected_uid():
        print("FAIL: must run as root (uid 0)", file=sys.stderr)
        return 1
    record_path = Path(args.record)
    require(record_path.is_file(), f"target record missing: {record_path}")
    record = json.loads(record_path.read_text())
    outcome_dir = record_path.parent
    outcome = {"record": str(record_path), "started_unix": int(time.time()), "write_attempted": False}
    exit_code = 1

    def persist(classification, extra=None):
        outcome["classification"] = classification
        outcome["finished_unix"] = int(time.time())
        if extra:
            outcome.update(extra)
        p = outcome_dir / f"outcome-{int(time.time())}.json"
        tmp = outcome_dir / ".outcome.tmp"
        tmp.write_text(json.dumps(outcome, indent=2) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
        latest = outcome_dir / "outcome-latest.json"
        latest.write_text(json.dumps(outcome, indent=2) + "\n")
        os.chmod(latest, 0o600)
        print(f"outcome persisted: {p}")

    try:
        for key in ("payload", "baseline", "expected_effective_esl_sha256", "issuer", "boot_id"):
            require(key in record, f"target record missing field {key}")
        require(record["issuer"]["state"] == "idle" and record["issuer"]["generation"] == 8
                and record["issuer"]["nv_debits"] == 18, "record issuer accounting changed")

        # Boot identity: same boot as verification (one-shot unconsumed).
        boot_id = Path(args.boot_id_file).read_text().strip().replace("-", "")
        require(boot_id == record["boot_id"], "boot_id differs from target record (reboot since verification)")

        # Payload revalidation against the pinned record.
        payload = Path(record["payload"]["path"]).read_bytes()
        require(hashlib.sha256(payload).hexdigest() == record["payload"]["sha256"], "payload hash mismatch")
        require(len(payload) == record["payload"]["length"], "payload length mismatch")

        # Protected state: ledger idle 8/18, live anchor/witness, active clean.
        state = Path(args.state_dir)
        ledger = json.loads((state / "issuer" / "issuer-attempt.json").read_text())
        require(ledger.get("state") == "idle" and ledger.get("generation") == 8
                and ledger.get("nv_debits") == 18, "issuer ledger changed since verification")
        require(bytes(ledger["anchor"]["value"]).hex() == record["issuer"]["anchor_value"], "anchor changed")
        require(bytes(ledger["witness"]["value"]).hex() == record["issuer"]["witness_value"], "witness changed")
        enroll = json.loads((state / "issuer" / "issuer-enrollment.json").read_text())
        nvread = os.environ.get("M7_TPM2_NVREAD", "tpm2_nvread")
        for kind in ("anchor", "witness"):
            idx = f"0x{int(enroll[kind]['index']):08x}"
            proc = subprocess.run([nvread, "-C", idx, idx], capture_output=True)
            require(proc.returncode == 0 and proc.stdout == bytes(ledger[kind]["value"]),
                    f"live {kind} mismatch")
        active = state / "active"
        entries = sorted(p.name for p in active.iterdir()) if active.is_dir() else []
        require(set(entries) <= {".omafaze-transaction.lock"}, f"active rollout not clean: {entries}")

        # Live predecessor baseline exact + dbx absent-only.
        for name, guids in [("PK", GLOBAL_GUIDS), ("KEK", GLOBAL_GUIDS), ("db", [DB_GUID])]:
            got = read_var(args.efivars_dir, name, guids)
            require(got is not None, f"live {name} missing")
            want = record["baseline"][name]
            require(got[0] == want["attr"] and hashlib.sha256(got[1]).hexdigest() == want["sha256"]
                    and len(got[1]) == want["bytes"], f"live {name} differs from record")
        dbx_path = Path(args.efivars_dir) / f"dbx-{DB_GUID}"
        require(not dbx_path.exists(), "dbx entry already exists; absent-only creation refused")

        # Exact armed one-shot + BootNext absent.
        oneshot = Path(args.efivars_dir) / f"LoaderEntryOneShot-{LOADER_GUID}"
        require(oneshot.is_file(), "LoaderEntryOneShot missing (not armed)")
        oraw = oneshot.read_bytes()
        require(len(oraw) >= 4 and int.from_bytes(oraw[:4], "little") == 0x07,
                "LoaderEntryOneShot attributes != 0x07")
        entry = oraw[4:].decode("utf-16-le", errors="strict").rstrip("\0")
        expected_entry = os.environ.get("M7_EXPECTED_RECOVERY_ENTRY", RECOVERY_ENTRY) if test_mode() else RECOVERY_ENTRY
        require(entry == expected_entry, f"LoaderEntryOneShot entry mismatch: {entry!r}")
        require(not (Path(args.efivars_dir) / "BootNext-8be4df61-93ca-11d2-aa0d-00e098032b8c").exists(),
                "firmware BootNext present (unexpected; stop)")

        # Space gate immediately before writing (block-size accounted).
        required = len(payload) + NAME_UCS2_BYTES
        avail = space_avail_bytes(args.efivars_dir)
        outcome["space_avail_before_write"] = avail
        outcome["space_required"] = required
        require(avail >= required, f"insufficient efivarfs avail {avail} < required {required}")

        # Exactly one write. No retries on any error path.
        outcome["write_attempted"] = True
        blob = struct.pack("<I", APPEND_ATTR) + payload
        write_error = None
        written = None
        try:
            written = firmware_write(dbx_path, blob)
            if written != len(blob):
                write_error = f"short write {written}/{len(blob)}"
        except OSError as exc:
            write_error = f"write error errno={exc.errno}: {exc.strerror or exc}"
        except Fail:
            raise
        outcome["write_result"] = {"written": written, "expected": len(blob), "error": write_error}

        # Mandatory readback classification on every outcome.
        classification, detail = classify(args.efivars_dir, record)
        outcome["readback"] = detail
        exit_code = {"COMMITTED": 0, "NOT_COMMITTED_PROVEN": 2, "AMBIGUOUS": 3}[classification]
        persist(classification)
        if classification == "COMMITTED":
            print("M7_DBX_COMMITTED (exact target readback verified; reboot only by operator decision)")
        elif classification == "NOT_COMMITTED_PROVEN":
            print("M7_DBX_NOT_COMMITTED_PROVEN (old baseline proven by readback; production return permissible via recovery observation)")
        else:
            print(f"M7_DBX_AMBIGUOUS_STOP ({detail.get('error', 'see outcome')})", file=sys.stderr)
        return exit_code
    except Fail as exc:
        outcome["validation_error"] = str(exc)
        # Readback for the record even on validation failure (still no write if not attempted).
        try:
            classification, detail = classify(args.efivars_dir, record)
            outcome["readback_at_failure"] = {"classification": classification, "detail": detail}
        except Exception as exc2:  # classification must never mask the primary failure
            outcome["readback_at_failure"] = {"error": str(exc2)}
        persist("VALIDATION_FAILED")
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
