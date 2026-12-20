#!/usr/bin/env python3
"""M7 firmware target preflight (read-only with respect to firmware).

Collects fresh physical evidence, verifies the live predecessor
baseline and authenticated dbx payload with the installed -7 binary,
repeats revocation checks for internal and USB boot artifacts, and
writes a durable root-private target record consumed by
m7-apply-dbx.py. Performs no firmware writes, no arming, no reboot.

Run as root (operator). Fixture tests set M7_TEST_MODE=1 plus
M7_EXPECTED_UID to bypass the uid-0/output restrictions; production
defaults pin the exact payload and expected ESL hashes.
"""
import argparse
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

EXPECTED_UPDATE_SHA256 = "524c796ade42db0048b656f6cf3863832174ae7f58cad6986d1ccae1e3d3ecd1"
EXPECTED_ESL_SHA256 = "e6c5405fe32e307d3a50029426fca7903426bfb433043db25d835d27a7fc95f7"
EXPECTED_PAYLOAD_LEN = 17256
GLOBAL_GUIDS = ["8be4df61-93ca-11d2-aa4d-00a0c95c7b0d", "8be4df61-93ca-11d2-aa0d-00e098032b8c"]
DB_GUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
SECURE_VAR_ATTR = 0x27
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


def read_var(efivars_dir, name, guids):
    """Return (attr, body) with canonical/alias agreement enforced."""
    found = []
    for guid in guids:
        p = Path(efivars_dir) / f"{name}-{guid}"
        if p.is_file():
            raw = p.read_bytes()
            require(len(raw) >= 4, f"{name} efivar too short: {p}")
            found.append((int.from_bytes(raw[:4], "little"), raw[4:], guid))
    if not found:
        return None
    first = found[0]
    for other in found[1:]:
        require(other[1] == first[1], f"{name} canonical/alias EFI variable bodies disagree")
        require(other[0] == first[0], f"{name} canonical/alias EFI variable attributes disagree")
    return first


def discover_payload(explicit, home):
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    else:
        patterns = [
            str(home / "guest-work" / "m4-resume.*" / "M4-DBXUpdate.bin"),
            str(home / "guest-work" / "**" / "DBXUpdate-20260707.x64.bin"),
            str(home / ".local" / "state" / "**" / "DBXUpdate-20260707.x64.bin"),
            "/root/**/DBXUpdate-20260707.x64.bin",
        ]
        for pat in patterns:
            candidates.extend(Path(p) for p in sorted(glob.glob(pat, recursive=True)))
    expected = os.environ.get("M7_EXPECTED_UPDATE_SHA256", EXPECTED_UPDATE_SHA256) if test_mode() else EXPECTED_UPDATE_SHA256
    expected_len = int(os.environ.get("M7_EXPECTED_PAYLOAD_LEN", EXPECTED_PAYLOAD_LEN)) if test_mode() else EXPECTED_PAYLOAD_LEN
    for cand in candidates:
        if not cand.is_file():
            continue
        data = cand.read_bytes()
        if sha256_hex(data) == expected and len(data) == expected_len:
            return cand.resolve(), data
    raise Fail(f"exact payload not found (expected sha256 {expected}, len {expected_len}); "
             f"checked {len(candidates)} candidate(s); no substitution permitted")


def run_checked(argv, what):
    proc = subprocess.run(argv, capture_output=True, text=True)
    require(proc.returncode == 0, f"{what} failed rc={proc.returncode}: {proc.stderr.strip()[:400]}")
    return proc


def main():
    ap = argparse.ArgumentParser(description="M7 firmware target preflight (read-only)")
    ap.add_argument("--output-dir", required=True, help="fresh root-private persistent dir (not /tmp)")
    ap.add_argument("--payload", help="explicit payload path (otherwise discovered and hash-pinned)")
    ap.add_argument("--evidence-dir", help="pre-collected collector evidence dir (default: run collector)")
    ap.add_argument("--collector", default="scripts/m3c-collect-physical-evidence.sh")
    ap.add_argument("--disk-bin", default="/usr/bin/omafaze-disk")
    ap.add_argument("--efivars-dir", default="/sys/firmware/efi/efivars")
    ap.add_argument("--state-dir", default="/var/lib/omafaze-disk")
    ap.add_argument("--esp-dir", default="/boot/EFI/Linux")
    ap.add_argument("--loader", help="bootloader path (default: <esp-dir>/../systemd/systemd-bootx64.efi)")
    ap.add_argument("--production-uki", help="production UKI filename under esp dir")
    ap.add_argument("--recovery-uki", help="recovery UKI filename under esp dir")
    ap.add_argument("--usb-device", help="USB device partition e.g. /dev/sdX1 (mounted read-only)")
    ap.add_argument("--usb-image", help="USB recovery UKI file (hash-checked, no mount)")
    ap.add_argument("--boot-id-file", default="/proc/sys/kernel/random/boot_id")
    args = ap.parse_args()

    out = Path(args.output_dir)
    if os.geteuid() != expected_uid():
        print("FAIL: must run as root (uid 0)", file=sys.stderr)
        return 1
    require(test_mode() or not str(out).startswith("/tmp"), "output dir must be persistent outside /tmp")
    require(not out.exists() or not any(out.iterdir()), f"output dir must be fresh: {out}")
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(out, 0o700)
    failures = []

    def fail(msg):
        failures.append(msg)
        rec = out / "failure.json"
        rec.write_text(json.dumps({"status": "FAIL", "failures": failures}, indent=2))
        os.chmod(rec, 0o600)
        print(f"FAIL: {msg}", file=sys.stderr)
        raise SystemExit(1)

    try:
        record = {"schema_version": 1, "created_unix": int(time.time())}

        # Boot identity (binds target record to this boot; apply rechecks).
        boot_id = Path(args.boot_id_file).read_text().strip().replace("-", "")
        require(len(boot_id) == 32, "boot_id malformed")
        record["boot_id"] = boot_id

        # Payload discovery + pin.
        payload_path, payload = discover_payload(args.payload, Path.home())
        record["payload"] = {"path": str(payload_path), "sha256": sha256_hex(payload),
                             "length": len(payload)}
        (out / "payload.pin.json").write_text(json.dumps(record["payload"], indent=2))

        # Fresh physical evidence collection (read-only collector).
        if args.evidence_dir:
            evid = Path(args.evidence_dir)
            require(evid.is_dir(), f"evidence dir missing: {evid}")
        else:
            Path("/tmp/opencode").mkdir(parents=True, exist_ok=True)
            before = set(glob.glob("/tmp/opencode/omafaze-m3c-physical.*"))
            proc = run_checked(["bash", str(Path(args.collector))], "evidence collector")
            require("M3C_EVIDENCE_COLLECTED" in proc.stdout, "collector did not report success")
            new_dirs = sorted(set(glob.glob("/tmp/opencode/omafaze-m3c-phirebase.*")) -
                              set(glob.glob("/tmp/opencode/omafaze-m3c-physical.*")))
            require(len(new_dirs) == 1, f"expected exactly one new evidence dir, got {new_dirs}")
            evid = Path(new_dirs[0])
        evid_copy = out / "collector-evidence"
        shutil.copytree(evid, evid_copy)
        record["evidence"] = {"collector_dir_copied": str(evid_copy), "source": str(evid)}

        # Live baseline: PK/KEK/db identity+attributes, dbx absence, aliases.
        live = {}
        for name, guids in [("PK", GLOBAL_GUIDS), ("KEK", GLOBAL_GUIDS), ("db", [DB_GUID])]:
            got = read_var(args.efivars_dir, name, guids)
            require(got is not None, f"live {name} EFI variable missing")
            attr, body, _guid = got
            require(attr == SECURE_VAR_ATTR, f"live {name} attr 0x{attr:02x} != 0x27")
            live[name] = {"attr": attr, "body": body, "sha256": sha256_hex(body), "bytes": len(body)}
            snap = out / f"live-{name}.bin"
            snap.write_bytes(attr.to_bytes(4, "little") + body)
            os.chmod(snap, 0o600)
        dbx_got = read_var(args.efivars_dir, "dbx", [DB_GUID])
        if dbx_got is None:
            record["predecessor_dbx"] = {"state": "absent", "sha256": sha256_hex(b""), "bytes": 0}
        else:
            _a, dbx_body, _g = dbx_got
            require(len(dbx_body) == 0, f"predecessor dbx is populated ({len(dbx_body)} B); stop")
            record["predecessor_dbx"] = {"state": "absent-empty-entry", "sha256": sha256_hex(b""), "bytes": 0}

        # Collector/live agreement for PK/KEK/db.
        coll_dir = evid_copy / "efivars"
        coll_names = {"PK": f"PK-{GLOBAL_GUIDS[1]}.raw", "KEK": f"KEK-{GLOBAL_GUIDS[1]}.raw",
                      "db": f"db-{DB_GUID}.raw"}
        for name, fname in coll_names.items():
            cp = coll_dir / fname
            require(cp.is_file(), f"collector evidence missing {fname}")
            craw = cp.read_bytes()
            require(len(craw) >= 4 and craw[4:] == live[name]["body"],
                    f"collector/live {name} bodies disagree")

        # SecureBoot / SetupMode sanity.
        for name, want in [("SecureBoot", b"\x01"), ("SetupMode", b"\x00")]:
            got = read_var(args.efivars_dir, name, GLOBAL_GUIDS)
            require(got is not None and got[1] == want, f"{name} unexpected value")

        # ESL inputs for predicate (live bodies, private dir).
        esl = {}
        for name in ("PK", "KEK", "db"):
            p = out / f"{name}.esl"
            p.write_bytes(live[name]["body"])
            os.chmod(p, 0o600)
            esl[name] = p
        pred_dbx = out / "dbx-predecessor.esl"
        pred_dbx.write_bytes(b"")
        os.chmod(pred_dbx, 0o600)

        expected_esl = os.environ.get("M7_EXPECTED_ESL_SHA256", EXPECTED_ESL_SHA256) if test_mode() else EXPECTED_ESL_SHA256
        predicate_argv = [args.disk_bin, "verify-dbx-update", "--update", str(payload_path),
                          "--kek-esl", str(esl["KEK"]), "--predecessor-dbx-esl", str(pred_dbx),
                          "--db-esl", str(esl["db"])]
        proc = run_checked(predicate_argv, "verify-dbx-update predicate")
        try:
            pred = json.loads(proc.stdout.strip().splitlines()[-1])
        except Exception as exc:
            raise Fail(f"predicate output unparseable: {exc}")
        require(pred.get("update_sha256") == record["payload"]["sha256"], "predicate update_sha256 mismatch")
        require(pred.get("effective_dbx_sha256") == expected_esl,
                f"predicate effective ESL mismatch: {pred.get('effective_dbx_sha256')}")
        (out / "predicate.json").write_text(json.dumps(pred, indent=2))
        record["predicate"] = pred
        record["expected_effective_esl_sha256"] = expected_esl
        eff_hex = pred.get("effective_dbx_hex", "")
        require(len(eff_hex) % 2 == 0 and eff_hex, "predicate effective_dbx_hex malformed")
        record["expected_dbx_bytes"] = len(bytes.fromhex(eff_hex))

        # Revocation: internal artifacts + USB.
        esp = Path(args.esp_dir)
        prod_name = args.production_uki or PRODUCTION_UKI_NAME
        rec_name = args.recovery_uki or RECOVERY_UKI_NAME
        prod_path, rec_path = esp / prod_name, esp / rec_name
        require(prod_path.is_file() and rec_path.is_file(), "ESP production/recovery UKI missing")
        loader_path = Path(args.loader) if args.loader else esp.parent / "systemd" / "systemd-bootx64.efi"
        require(loader_path.is_file(), f"bootloader missing: {loader_path}")
        image_argv = ["--image", str(prod_path), "--image", str(rec_path), "--image", str(loader_path)]
        usb_hash = None
        usb_mount = None
        try:
            if args.usb_image:
                usb_file = Path(args.usb_image)
                require(usb_file.is_file(), "USB image missing")
                usb_hash = sha256_hex(usb_file.read_bytes())
                image_argv += ["--image", str(usb_file)]
            elif args.usb_device:
                dev = Path(args.usb_device)
                require(dev.exists(), f"USB device missing: {dev}")
                block = dev.name.rstrip("0123456789")
                transport = Path(f"/sys/block/{block}/device/transport").read_text().strip()
                require(transport == "usb", f"device transport {transport!r} != usb")
                usb_mount = out / "usb-mnt"
                usb_mount.mkdir(mode=0o700)
                run_checked(["mount", "-o", "ro", str(dev), str(usb_mount)], "USB mount")
                boot_file = usb_mount / "EFI" / "BOOT" / "BOOTX64.EFI"
                require(boot_file.is_file(), "USB BOOTX64.EFI missing")
                usb_hash = sha256_hex(boot_file.read_bytes())
                image_argv += ["--image", str(boot_file)]
            else:
                raise Fail("USB revocation check required: pass --usb-device or --usb-image")
            if usb_mount is not None:
                run_checked(["umount", str(usb_mount)], "USB umount")
                usb_mount = None
            proc = run_checked([args.disk_bin, "verify-dbx-update", "--update", str(payload_path),
                                "--kek-esl", str(esl["KEK"]), "--predecessor-dbx-esl", str(pred_dbx),
                                "--db-esl", str(esl["db"])] + image_argv, "revocation checks")
            (out / "revocation.log").write_text(proc.stdout + proc.stderr)
        finally:
            if usb_mount is not None:
                subprocess.run(["umount", str(usb_mount)], capture_output=True)
        rec_hash = sha256_hex(rec_path.read_bytes())
        require(usb_hash == rec_hash, "USB UKI hash != ESP recovery UKI hash")
        record["artifacts"] = {
            "production_uki": str(prod_path), "production_uki_sha256": sha256_hex(prod_path.read_bytes()),
            "recovery_uki": str(rec_path), "recovery_uki_sha256": rec_hash,
            "usb_uki_sha256": usb_hash, "usb_verified": True,
            "loader": str(loader_path), "loader_sha256": sha256_hex(loader_path.read_bytes()),
        }

        # Issuer ledger + live anchor/witness + active inventory.
        state = Path(args.state_dir)
        ledger = json.loads((state / "issuer" / "issuer-attempt.json").read_text())
        require(ledger.get("state") == "idle", f"issuer not idle: {ledger.get('state')}")
        require(ledger.get("generation") == 8 and ledger.get("nv_debits") == 18,
                f"issuer accounting changed: gen={ledger.get('generation')} debits={ledger.get('nv_debits')}")
        enroll = json.loads((state / "issuer" / "issuer-enrollment.json").read_text())
        nvread = os.environ.get("M7_TPM2_NVREAD", "tpm2_nvread")
        for kind in ("anchor", "witness"):
            idx = f"0x{int(enroll[kind]['index']):08x}"
            proc = subprocess.run([nvread, "-C", idx, idx], capture_output=True)
            require(proc.returncode == 0, f"live {kind} nvread failed")
            require(proc.stdout == bytes(ledger[kind]["value"]), f"live {kind} != ledger")
        active = state / "active"
        entries = sorted(p.name for p in active.iterdir()) if active.is_dir() else []
        require(set(entries) <= {".omafaze-transaction.lock"},
                f"active rollout not clean: {entries}")
        record["baseline"] = {k: {"attr": v["attr"], "sha256": v["sha256"], "bytes": v["bytes"]}
                              for k, v in live.items()}
        record["issuer"] = {"state": "idle", "generation": 8, "nv_debits": 18,
                            "anchor_value": bytes(ledger["anchor"]["value"]).hex(),
                            "witness_value": bytes(ledger["witness"]["value"]).hex(),
                            "anchor_index": enroll["anchor"]["index"],
                            "witness_index": enroll["witness"]["index"]}
        record["space_at_verify"] = {"free_bytes": os.statvfs(args.efivars_dir).f_bfree * os.statvfs(args.efivars_dir).f_frsize,
                                     "avail_bytes": os.statvfs(args.efivars_dir).f_bavail * os.statvfs(args.efivars_dir).f_frsize}
        record["status"] = "TARGET_VERIFIED"
        rec_path = out / "target-record.json"
        rec_path.write_text(json.dumps(record, indent=2) + "\n")
        os.chmod(rec_path, 0o600)
        lines = [f"payload {record['payload']['sha256']} len={record['payload']['length']} path={record['payload']['path']}",
                 f"effective_esl {record['expected_effective_esl_sha256']}",
                 f"PK {record['baseline']['PK']['sha256']} KEK {record['baseline']['KEK']['sha256']} db {record['baseline']['db']['sha256']}",
                 "predecessor_dbx absent; anchor/witness live==ledger; generation 8/18; active clean",
                 f"TARGET_RECORD_WRITTEN {rec_path}"]
        (out / "summary.txt").write_text("\n".join(lines) + "\n")
        print("\n".join(lines))
        print("M7_TARGET_VERIFIED")
        return 0
    except Fail as exc:
        fail(str(exc))


if __name__ == "__main__":
    sys.exit(main())
