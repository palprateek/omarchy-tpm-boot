#!/usr/bin/env python3
"""Unprivileged unit/integration tests for omafaze-auto-reconcile.

All external actors (omafaze-disk rollout-status, bootctl,
omafaze-omarchy-sync, the G4 successor assembler,
g3-early-unlock-evidence.sh, loginctl/runuser, cryptsetup) are fakes
injected via OMAFAZE_AR_* env overrides and a fake PATH.  No host
state, TPM, ESP or pacman database is touched.
"""
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CTL = ROOT / "integrations" / "omarchy" / "omafaze-auto-reconcile"
SYNC = ROOT / "integrations" / "omarchy" / "omafaze-omarchy-sync"

PASS = 0
FAIL = 0


def t(label, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS %s" % label)
    else:
        FAIL += 1
        print("FAIL %s %s" % (label, extra))


def sha(data: bytes):
    return hashlib.sha256(data).hexdigest()


PRED = sha(b"predecessor-uki")
CAND_BYTES = b"candidate-uki-bytes"
CAND = sha(CAND_BYTES)
LUKS = "2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab"
BOOT_OLD = "11111111-2222-3333-4444-555555555555"
BOOT_NEW = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

FAKE_DISK = r'''#!/usr/bin/env python3
import os, sys
if sys.argv[1:] == ["rollout-status"]:
    sys.stdout.write(open(os.environ["OMAFAZE_AR_TEST_STATUS_FILE"]).read())
else:
    sys.exit(3)
'''
FAKE_BOOTCTL = r'''#!/usr/bin/env python3
import os, sys
calls = os.path.join(os.path.dirname(os.environ["OMAFAZE_AR_TEST_CALLS"]), "bootctl.calls")
def log():
    with open(calls, "a") as fh: fh.write(" ".join(sys.argv[1:]) + "\n")
if sys.argv[1:3] == ["status", "--no-pager"]:
    sys.stdout.write(open(os.environ["OMAFAZE_AR_TEST_BOOTCTL_FILE"]).read()); sys.exit(0)
log()
if sys.argv[1:2] == ["set-default"] and len(sys.argv) > 2:
    loader = os.environ["OMAFAZE_AR_TEST_LOADER"]
    lines = open(loader).read().splitlines(True)
    out, done = [], False
    for line in lines:
        if line.startswith("default ") and not done:
            out.append("default %s\n" % sys.argv[2]); done = True
        else:
            out.append(line)
    if not done: out.append("default %s\n" % sys.argv[2])
    open(loader, "w").write("".join(out))
sys.exit(0)
'''
FAKE_SYNC = r'''#!/usr/bin/env python3
import hashlib, json, os, sys
from pathlib import Path
calls = Path(os.environ["OMAFAZE_AR_TEST_CALLS"])
control = json.loads(Path(os.environ["OMAFAZE_AR_TEST_CONTROL"]).read_text() or "{}")
with open(calls, "a") as fh:
    fh.write("sync %s gate=%s\n" % (" ".join(sys.argv[1:]),
             os.environ.get("OMAFAZE_CANCEL_TRANSITION", "-")))
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "prepare-candidate":
    state = Path(os.environ["OMAFAZE_AR_STATE_DIR"]); pend = state / "pending-candidate"
    pend.mkdir(parents=True, exist_ok=True)
    data = b"candidate-uki-bytes"
    (pend / "candidate.efi").write_bytes(data)
    (pend / "generation-receipt.json").write_text(json.dumps({
        "candidate_manifest_sha256": hashlib.sha256(data).hexdigest(),
        "previous_default_entry": "omafaze-%s.efi" % os.environ.get("OMAFAZE_AR_TEST_PRED", "0" * 64),
        "loader_conf_sha256_at_prepare": "0" * 64}))
    sys.exit(control.get("prepare_rc", 0))
if cmd == "deploy-transition":
    sys.exit(control.get("deploy_rc", 0))
if cmd == "finalize-boot":
    sys.exit(control.get("finalize_rc", 0))
if cmd == "cancel-transition":
    sys.exit(control.get("cancel_rc", 0))
sys.exit(0)
'''
FAKE_ASSEMBLER = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
calls = Path(os.environ["OMAFAZE_AR_TEST_CALLS"])
control = json.loads(Path(os.environ["OMAFAZE_AR_TEST_CONTROL"]).read_text() or "{}")
with open(calls, "a") as fh:
    fh.write("assembler %s gate=%s\n" % (" ".join(sys.argv[1:]),
             os.environ.get("OMAFAZE_G4_ASSEMBLE_SUCCESSOR", "-")))
if control.get("assemble_rc", 0):
    work = Path(sys.argv[1]); work.mkdir(parents=True, exist_ok=True)
    (work / "partial").write_text("x")
    sys.stderr.write("first noise line\nBOOM assemble exploded here\n")
    sys.exit(control["assemble_rc"])
work = Path(sys.argv[1]); bundle = work / "bundle"; bundle.mkdir(parents=True, exist_ok=True)
(bundle / "intent.json").write_text("{}")
sys.exit(0)
'''
FAKE_EVIDENCE = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
calls = Path(os.environ["OMAFAZE_AR_TEST_CALLS"])
control = json.loads(Path(os.environ["OMAFAZE_AR_TEST_CONTROL"]).read_text() or "{}")
out = Path(os.environ["OUT_DIR"]); (out / "raw").mkdir(parents=True, exist_ok=True)
with open(calls, "a") as fh:
    fh.write("evidence manifest=%s out=%s\n" % (os.environ.get("EXPECTED_CANDIDATE_MANIFEST_SHA256", ""), out))
ok = control.get("evidence_ok", True)
(out / "evidence-report.txt").write_text("EARLY_UNLOCK_EVIDENCE_OK\n" if ok else "BLOCKED\n")
sys.exit(0 if ok else 1)
'''
FAKE_LOGINCTL = r'''#!/usr/bin/env python3
import os, sys
if os.environ.get("OMAFAZE_AR_FAKE_NO_LOGINCTL") == "1":
    sys.exit(1)
print("1 1000 testuser seat0 tty1 active")
print("2 0 root - - active")
print("3 956 greeter seat0 tty2 active")
print("4 1000 testuser seat0 tty3 active")
'''
FAKE_RUNUSER = r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
with open(Path(os.environ["OMAFAZE_AR_TEST_CALLS"]).parent / "notify.calls", "a") as fh:
    fh.write(" ".join(sys.argv[1:]) + "\n")
'''
FAKE_CRYPTSETUP = r'''#!/usr/bin/env python3
import sys
pw = sys.stdin.readline().rstrip("\n")
sys.exit(0 if pw == "correct-horse" else 1)
'''
FAKE_FWUPDMGR = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
p = Path(os.environ["OMAFAZE_AR_TEST_FWUPD_FILE"])
data = json.loads(p.read_text()) if p.exists() else {}
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "get-devices":
    sys.stdout.write(json.dumps(data.get("devices", {"Devices": []})))
    sys.exit(0)
if cmd == "get-updates":
    upd = data.get("updates", {"Devices": []})
    sys.stdout.write(json.dumps(upd))
    sys.exit(0 if upd.get("Devices") else 2)
if cmd == "get-history":
    hist = data.get("history", {"Devices": []})
    sys.stdout.write(json.dumps(hist))
    sys.exit(0 if hist.get("Devices") else 2)
sys.exit(1)
'''
FAKE_SBVERIFY = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
control = json.loads(Path(os.environ["OMAFAZE_AR_TEST_CONTROL"]).read_text() or "{}")
with open(os.environ["OMAFAZE_AR_TEST_CALLS"], "a") as fh:
    fh.write("sbverify %s\n" % " ".join(sys.argv[1:]))
sys.exit(control.get("sbverify_rc", 0))
'''
FAKE_RECOVERY_ASM = r'''#!/usr/bin/env python3
import hashlib, json, os, struct, sys
from pathlib import Path

def H(b):
    return hashlib.sha256(b).digest()

def hlist(b):
    return list(H(b))

def encode_omfcrd1(creds_dir):
    if not creds_dir.is_dir():
        return None
    names = sorted(
        n for n in os.listdir(creds_dir)
        if n.endswith(".cred") and (creds_dir / n).is_file() and not (creds_dir / n).is_symlink()
    )
    if not names:
        return None
    out = b"OMFCRD1\x00" + struct.pack("<I", len(names))
    for n in names:
        d = (creds_dir / n).read_bytes()
        nb = n.encode("utf-8")
        out += struct.pack("<I", len(nb)) + nb + struct.pack("<I", len(d)) + d
    return out

control = json.loads(Path(os.environ["OMAFAZE_AR_TEST_CONTROL"]).read_text() or "{}")
with open(os.environ["OMAFAZE_AR_TEST_CALLS"], "a") as fh:
    fh.write("recovery-asm %s entry=%s\n" % (
        " ".join(sys.argv[1:]),
        os.environ.get("M3C_EXPECTED_RECOVERY_ENTRY", "-")))
sub = sys.argv[1] if len(sys.argv) > 1 else ""
if sub == "prepare":
    rec_mode = sys.argv[2]
    work = Path(sys.argv[3])
    work.mkdir(parents=True, exist_ok=True)
    if control.get("rec_prepare_rc", 0):
        sys.exit(control["rec_prepare_rc"])
    state = Path(os.environ["OMAFAZE_AR_STATE_DIR"])
    boot = Path(os.environ["OMAFAZE_AR_BOOT_DIR"])
    pcr_dir = Path(os.environ["OMAFAZE_AR_TPM_PCR_DIR"])
    efivars = Path(os.environ["OMAFAZE_AR_EFIVARS_DIR"])
    boot_id_hex = Path(os.environ["OMAFAZE_AR_BOOT_ID_FILE"]).read_text().strip().replace("-", "")
    ledger = json.loads((state / "issuer" / "issuer-attempt.json").read_text())
    pend = state / "pending-candidate"
    cand_bytes = (pend / "candidate.efi").read_bytes()
    cand_sha = hashlib.sha256(cand_bytes).hexdigest()
    rec_entry = os.environ["M3C_EXPECTED_RECOVERY_ENTRY"]
    rec_sha_hex = rec_entry[len("omafaze-recovery-"):-len(".efi")]
    loader_b = b"fake-systemd-boot"
    pk_b, kek_b, db_b = b"pk-esl", b"kek-esl", b"db-esl"
    dbx_var = efivars / "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
    dbx_b = dbx_var.read_bytes()[4:] if dbx_var.is_file() and dbx_var.stat().st_size > 4 else b""
    (work / "candidate.efi").write_bytes(cand_bytes)
    (work / "target-loader.efi").write_bytes(loader_b)
    (work / "PK.esl").write_bytes(pk_b)
    (work / "KEK.esl").write_bytes(kek_b)
    (work / "db.esl").write_bytes(db_b)
    (work / "dbx.esl").write_bytes(dbx_b)
    creds_blob = encode_omfcrd1(boot / "loader" / "credentials")
    if creds_blob:
        (work / "target-credentials.bin").write_bytes(creds_blob)
    pcr4 = bytes.fromhex((pcr_dir / "4").read_text().strip())
    pcr7 = bytes.fromhex((pcr_dir / "7").read_text().strip())
    pcr11 = bytes.fromhex((pcr_dir / "11").read_text().strip())
    pcr12 = bytes.fromhex((pcr_dir / "12").read_text().strip())
    cand_tuple = {"values": [list(pcr4), list(pcr7), list(pcr11), list(pcr12)]}
    rec_base_pcr11 = H(b"rec-base-11")
    rec_tuple = {"values": [list(H(b"rec-4")), list(pcr7), list(rec_base_pcr11), list(pcr12)]}
    sysinit11 = H(rec_base_pcr11 + H(b"sysinit"))
    ready11 = H(sysinit11 + H(b"ready"))
    rec_rt_tuple = {"values": [list(H(b"rec-4")), list(pcr7), list(ready11), list(pcr12)]}
    (work / "prospective-tuple.json").write_text(json.dumps({
        "artifacts_sha256": cand_sha, "tuple": cand_tuple,
    }))
    (work / "recovery-tuple.json").write_text(json.dumps({"tuple": rec_tuple}))
    (work / "boot-id.bin").write_bytes(bytes.fromhex(boot_id_hex))
    an_bytes = bytes([0x00, 0x0b]) + bytes([0x41] * 32)
    ap_bytes = bytes([0x42] * 32)
    nonce = bytes([0x43] * 32)
    (work / "anchor-name").write_text(an_bytes.hex())
    (work / "anchor-index").write_text("0x01500141")
    (work / "anchor-auth-policy").write_text(ap_bytes.hex())
    (work / "recovery-auth-nonce.bin").write_bytes(nonce)
    approval_signer = {"rsa": [0x51] * 32}
    writer_signer = {"rsa": [0x52] * 32}
    (work / "prod-template.json").write_text(json.dumps({
        "authorities": {
            "header_bytes": 16777216,
            "approval_signer": approval_signer,
            "anchor_policy": {"writer_signer": writer_signer},
        }
    }))
    unseal_ref = list(H(b"omafaze-disk/production/unseal-policy/v1"))
    review = {
        "schema_version": 1,
        "mode": rec_mode,
        "nv_index": 0x01500141,
        "nv_auth_policy": list(ap_bytes),
        "anchor_name": list(an_bytes[2:]),
        "witness_index": 0x01500142,
        "witness_auth_policy": [0x61] * 32,
        "witness_name": [0x62] * 32,
        "approval_signer": approval_signer,
        "writer_signer": writer_signer,
        "unseal_policy_ref": unseal_ref,
        "root": {"uuid": [1] * 16, "slot": 1, "header_sha256": [2] * 32},
        "header_bytes": 16777216,
        "predecessor_generation": ledger["generation"],
        "predecessor_anchor": ledger["anchor"]["value"],
        "predecessor_witness": ledger["witness"]["value"],
        "ledger_enrollment": ledger.get("enrollment", [0] * 32),
        "failed_transaction": None,
        "recovery_uki_sha256": list(bytes.fromhex(rec_sha_hex)),
        "recovery_base_tuple": rec_tuple,
        "recovery_runtime_tuple": rec_rt_tuple,
        "baseline": {
            "profile": "insyde-systemd-stub-v1",
            "loader_sha256": hlist(loader_b),
            "pk_esl_sha256": hlist(pk_b),
            "kek_esl_sha256": hlist(kek_b),
            "db_esl_sha256": hlist(db_b),
            "dbx_esl_sha256": hlist(dbx_b),
            "authority_esl_sha256": hlist(db_b),
            "credentials_bundle_sha256": hlist(creds_blob) if creds_blob else None,
        },
        "candidate_manifest": list(bytes.fromhex(cand_sha)),
        "candidate_tuple": cand_tuple,
        "publication_boot": list(bytes.fromhex(boot_id_hex)),
        "nonce": list(nonce),
    }
    override = control.get("rec_review_override")
    if isinstance(override, dict):
        for k, v in override.items():
            if k == "baseline" and isinstance(v, dict):
                review["baseline"].update(v)
            else:
                review[k] = v
    raw = json.dumps(review).encode()
    if control.get("rec_review_malformed"):
        raw = b"{not-json"
    rev_path = work / "recovery-auth-review.json"
    if control.get("rec_review_symlink"):
        real = work / "real-review.json"
        real.write_bytes(raw)
        rev_path.symlink_to(real)
    elif not control.get("rec_review_missing"):
        rev_path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    if control.get("rec_review_tamper_stdout"):
        digest = "0" * 64
    if not control.get("rec_review_omit_stdout"):
        print("RECOVERY_REVIEW_SHA256=%s" % digest)
    sys.exit(0)
if sub == "authorize":
    work = Path(sys.argv[2])
    supplied = sys.argv[4] if len(sys.argv) > 4 else ""
    rev_path = work / "recovery-auth-review.json"
    if not rev_path.is_file():
        sys.stderr.write("error: missing recovery-auth-review.json\n")
        sys.exit(1)
    expected = hashlib.sha256(rev_path.read_bytes()).hexdigest()
    if supplied != expected:
        sys.stderr.write("error: Recovery authorization differs from the explicitly approved review digest\n")
        sys.exit(1)
    bundle = work / "bundle"
    bundle.mkdir(parents=True, exist_ok=True)
    (bundle / "intent.json").write_text(json.dumps({"schema_version": 3}))
    sys.exit(control.get("rec_auth_rc", 0))
sys.exit(1)
'''
FAKE_COORD = r'''#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
calls = Path(os.environ["OMAFAZE_AR_TEST_CALLS"])
control = json.loads(Path(os.environ["OMAFAZE_AR_TEST_CONTROL"]).read_text() or "{}")
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "promote-firmware-policy":
    with open(calls, "a") as fh:
        fh.write("coordinator %s gate=%s\n" % (" ".join(sys.argv[1:]),
                 os.environ.get("OMAFAZE_PROMOTE_FIRMWARE_POLICY", "-")))
    if os.environ.get("OMAFAZE_PROMOTE_FIRMWARE_POLICY") != "YES-PROMOTE-FIRMWARE-POLICY":
        sys.stderr.write("missing promote gate\n")
        sys.exit(2)
    if control.get("promote_rc", 0):
        sys.stderr.write("BOOM promote refused\n")
        sys.exit(control["promote_rc"])
    pol_path = Path(sys.argv[sys.argv.index("--policy-path") + 1])
    new_ver = sys.argv[sys.argv.index("--new-version") + 1]
    src = sys.argv[sys.argv.index("--source") + 1]
    prev_min = "TTCN19WW"
    prev_count = 0
    if pol_path.exists():
        old = json.loads(pol_path.read_text())
        prev_min = old.get("min_bios_version", prev_min)
        prev_count = old.get("promotion_count", 0)
    now_epoch = int(os.environ.get("OMAFAZE_AR_NOW_EPOCH") or int(time.time()))
    pol = {
        "schema_version": 1,
        "sys_vendor": "LENOVO",
        "product_tokens": ["83UR", "IdeaPad"],
        "bios_vendors": ["LENOVO", "Insyde"],
        "bios_version_prefix": "TTCN",
        "bios_version_suffix": "WW",
        "min_bios_version": new_ver,
        "allowed_bios_versions": [new_ver],
        "promotion_count": prev_count + 1,
        "last_promoted_epoch_secs": now_epoch,
        "previous_bios_version": prev_min,
        "last_promotion_source": src,
    }
    pol_path.write_text(json.dumps(pol, indent=2) + "\n")
    sys.stdout.write(json.dumps({
        "policy_path": str(pol_path),
        "previous_min_bios_version": prev_min,
        "new_bios_version": new_ver,
        "promotion_count": prev_count + 1,
        "last_promoted_epoch_secs": now_epoch,
        "source": src,
        "min_interval_hours": 24,
    }))
    sys.exit(0)
with open(calls, "a") as fh:
    fh.write("coordinator %s gate=%s\n" % (" ".join(sys.argv[1:]),
             os.environ.get("OMAFAZE_ROTATE_NV_BUDGET", "-")))
if sys.argv[1:2] != ["rotate-nv-budget"]:
    sys.exit(3)
if os.environ.get("OMAFAZE_ROTATE_NV_BUDGET") != "YES-ROTATE-NV-BUDGET":
    sys.stderr.write("missing gate\n")
    sys.exit(2)
if control.get("rotate_rc", 0):
    sys.stderr.write("BOOM coordinator refused rotation\n")
    sys.exit(control["rotate_rc"])
issuer = Path(sys.argv[sys.argv.index("--issuer-dir") + 1])
ledger = json.loads((issuer / "issuer-attempt.json").read_text())
debits = ledger["nv_debits"]
bpath = issuer / "issuer-budget.json"
prev = json.loads(bpath.read_text()) if bpath.exists() else None
old_cap = prev["budget_cap"] if prev else 200
rot_count = (prev["rotation_count"] if prev else 0) + 1
new_cap = old_cap + 200
now_epoch = int(os.environ.get("OMAFAZE_AR_NOW_EPOCH") or int(time.time()))
state = {
    "schema_version": 1,
    "enrollment": [17] * 32,
    "budget_cap": new_cap,
    "rotation_count": rot_count,
    "last_rotated_epoch_secs": now_epoch,
    "last_rotated_at_debits": debits,
    "last_rotated_from_cap": old_cap,
}
bpath.write_text(json.dumps(state))
sys.stdout.write(json.dumps({
    "old_cap": old_cap,
    "new_cap": new_cap,
    "nv_debits": debits,
    "remaining": new_cap - debits,
    "rotation_count": rot_count,
    "last_rotated_epoch_secs": now_epoch,
    "min_interval_days": 30,
}))
'''


class Fixture:
    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="omafaze-ar-test-"))
        self.state = self.tmp / "state"
        self.boot = self.tmp / "boot"
        self.etc = self.tmp / "etc" / "omafaze-disk"
        self.run = self.tmp / "run"
        self.work = self.tmp / "work"
        self.bin = self.tmp / "bin"
        self.evbase = self.tmp / "evidence"
        for d in (self.state / "issuer", self.state / "pending-candidate",
                  self.boot / "loader" / "entries", self.boot / "EFI" / "Linux",
                  self.etc, self.run, self.work, self.bin, self.evbase,
                  self.tmp / "efivars", self.tmp / "dmi", self.tmp / "pcrs",
                  self.state / "issuer-approval"):
            d.mkdir(parents=True, exist_ok=True)
        self._fakes()
        self.write_config(mode="unattended", debits=38, auto_cancel="true")
        self.write_status({"phase": "idle", "anchor_position": "idle",
                           "phase_consistent": True})
        self.write_bootctl("omafaze-%s.efi" % PRED)
        self.write_pending()
        self.write_loader()
        self.write_dmi()
        self.write_pcrs()
        self.write_fwupd()
        self.cmdline_file = self.tmp / "cmdline"
        self.cmdline_file.write_text("root=/dev/mapper/omafaze-root omafaze.unlock=1\n")
        self.mountinfo_file = self.tmp / "mountinfo"
        self.mountinfo_file.write_text("")
        (self.state / "issuer-approval" / "signer.pem").write_text("fake-pem")
        (self.etc / "enrolled").write_text("")
        (self.etc / "cmdline").write_text(
            "cryptdevice=UUID=%s:root rootflags=subvol=@" % LUKS)
        self.cert = self.tmp / "db.pem"
        self.cert.write_text("cert")
        self.boot_id_file = self.tmp / "boot_id"
        self.boot_id_file.write_text(BOOT_OLD + "\n")
        self.write_control({})
        (self.tmp / "user" / "1000").mkdir(parents=True)
        (self.tmp / "user" / "1000" / "bus").write_text("")

    def _fakes(self):
        for name, body in (("omafaze-disk", FAKE_DISK), ("bootctl", FAKE_BOOTCTL),
                           ("loginctl", FAKE_LOGINCTL), ("runuser", FAKE_RUNUSER),
                           ("notify-send", "#!/bin/sh\nexit 0\n"),
                           ("cryptsetup", FAKE_CRYPTSETUP)):
            p = self.bin / name
            p.write_text(body)
            p.chmod(0o755)
        for name, body in (("sync-fake", FAKE_SYNC), ("assembler-fake", FAKE_ASSEMBLER),
                           ("evidence-fake", FAKE_EVIDENCE), ("coord-fake", FAKE_COORD),
                           ("fwupdmgr-fake", FAKE_FWUPDMGR), ("sbverify-fake", FAKE_SBVERIFY),
                           ("recovery-asm-fake", FAKE_RECOVERY_ASM)):
            p = self.tmp / name
            p.write_text(body)
            p.chmod(0o755)

    def write_dmi(self, sys_vendor="LENOVO", product_name="83UR",
                  bios_vendor="LENOVO", bios_version="TTCN19WW"):
        for k, v in (("sys_vendor", sys_vendor), ("product_name", product_name),
                     ("bios_vendor", bios_vendor), ("bios_version", bios_version)):
            (self.tmp / "dmi" / k).write_text(v + "\n")

    def write_pcrs(self, overrides=None):
        defaults = {
            "0": "00" * 32, "2": "22" * 32, "4": "44" * 32,
            "7": "77" * 32, "11": "11" * 32, "12": "00" * 32,
        }
        if overrides:
            defaults.update(overrides)
        for k, v in defaults.items():
            (self.tmp / "pcrs" / k).write_text(v + "\n")

    def write_dbx(self, payload: bytes):
        path = self.tmp / "efivars" / "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
        path.write_bytes(b"\x27\x00\x00\x00" + payload)
        return sha(payload) if payload else None

    def write_fwupd(self, devices=None, updates=None, history=None):
        self.fwupd_file = self.tmp / "fwupd.json"
        self.fwupd_file.write_text(json.dumps({
            "devices": devices or {"Devices": []},
            "updates": updates or {"Devices": []},
            "history": history or {"Devices": []},
        }))

    def write_recovery_uki(self, content=b"recovery-uki-bytes"):
        rec_sha = sha(content)
        rec_name = "omafaze-recovery-%s.efi" % rec_sha
        (self.boot / "EFI" / "Linux" / rec_name).write_bytes(content)
        self.cmdline_file.write_text("root=/dev/mapper/omafaze-root omafaze.recovery=1\n")
        sel = self.tmp / "efivars" / "LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
        sel.write_bytes(b"\x07\x00\x00\x00" + rec_name.encode("utf-16-le") + b"\x00\x00")
        return rec_name, rec_sha

    def write_config(self, mode="unattended", debits=38, auto_cancel="true",
                     restore_splash_cred="false"):
        (self.etc / "automation.conf").write_text(
            "MODE=%s\nLUKS_UUID=%s\nAUTO_CANCEL_ON_FALLBACK=%s\n"
            "NV_BUDGET_CAP=200\nNV_WARN_REMAINING=20\nEVIDENCE_KEEP=10\n"
            "RESTORE_SPLASH_CRED=%s\n"
            % (mode, LUKS, auto_cancel, restore_splash_cred))
        (self.state / "issuer" / "issuer-attempt.json").write_text(json.dumps({
            "state": "idle", "generation": 18, "nv_debits": debits,
            "enrollment": [0] * 32,
            "anchor": {"value": [0] * 32}, "witness": {"value": [1] * 32}}))

    def write_schema3_active(self, manifest=CAND, mode="idle_unexpected_baseline",
                             failed_tx=None, domain=None,
                             migration_ownership=False,
                             ra_manifest=None, missing_ra=False,
                             corrupt_ra=False, ra_schema=1):
        active = self.state / "active"
        active.mkdir(parents=True, exist_ok=True)
        prod_ref = list(hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest())
        use_ref = prod_ref if domain is None else domain
        (active / "intent.json").write_text(json.dumps({
            "schema_version": 3,
            "manifest": list(bytes.fromhex(manifest)),
        }))
        (active / "authorities.json").write_text(json.dumps({
            "unseal_policy_ref": use_ref,
        }))
        (active / "phase.json").write_text(json.dumps({"phase": "awaiting_boot"}))
        mo = active / "migration-ownership.json"
        if migration_ownership:
            mo.write_text(json.dumps({"ownership": "firmware_update_committed"}))
        elif mo.exists():
            mo.unlink()
        ra_path = active / "recovery-auth.json"
        if missing_ra:
            if ra_path.exists():
                ra_path.unlink()
        elif corrupt_ra:
            ra_path.write_text("{broken")
        else:
            ra_path.write_text(json.dumps({
                "schema_version": ra_schema,
                "mode": mode,
                "unseal_policy_ref": use_ref,
                "candidate_manifest": list(bytes.fromhex(ra_manifest or manifest)),
                "failed_transaction": failed_tx,
            }))

    def write_status(self, obj):
        self.status_file = self.tmp / "status.json"
        self.status_file.write_text(json.dumps(obj))
        intent_dir = self.state / "active"
        intent_dir.mkdir(parents=True, exist_ok=True)
        schema = obj.pop("schema", 1) if isinstance(obj, dict) else 1
        (intent_dir / "intent.json").write_text(json.dumps({
            "schema_version": schema,
            "manifest": list(bytes.fromhex(CAND))}))

    def write_bootctl(self, current):
        self.bootctl_file = self.tmp / "bootctl.txt"
        self.bootctl_file.write_text(
            "  Current Entry: %s\nSecure Boot: enabled\n" % current)

    def write_loader(self):
        self.loader = self.boot / "loader" / "loader.conf"
        self.loader.write_text(
            "# test\ntimeout 2\neditor no\ndefault omafaze-%s.efi\n" % PRED)
        (self.state / "loader-deployed.sha256").write_text(
            sha(self.loader.read_bytes()) + "\n")

    def write_pending(self):
        pend = self.state / "pending-candidate"
        pend.mkdir(parents=True, exist_ok=True)
        (pend / "candidate.efi").write_bytes(CAND_BYTES)
        (pend / "generation-receipt.json").write_text(json.dumps({
            "candidate_manifest_sha256": CAND,
            "previous_default_entry": "omafaze-%s.efi" % PRED,
            "loader_conf_sha256_at_prepare": sha(self.loader_bytes())}))

    def loader_bytes(self):
        p = self.boot / "loader" / "loader.conf"
        return p.read_bytes() if p.exists() else b"default x\n"

    def write_control(self, obj):
        self.control_file = self.tmp / "control.json"
        self.control_file.write_text(json.dumps(obj))

    def env(self, **extra):
        e = dict(os.environ)
        e.update({
            "PATH": "%s:/usr/bin:/bin" % self.bin,
            "HOME": str(self.tmp),
            "OMAFAZE_AR_STATE_DIR": str(self.state),
            "OMAFAZE_AR_BOOT_DIR": str(self.boot),
            "OMAFAZE_AR_RUN_DIR": str(self.run),
            "OMAFAZE_AR_ETC_DIR": str(self.etc),
            "OMAFAZE_AR_WORK_BASE": str(self.work),
            "OMAFAZE_AR_DISK_BIN": str(self.bin / "omafaze-disk"),
            "OMAFAZE_AR_SYNC_BIN": str(self.tmp / "sync-fake"),
            "OMAFAZE_AR_COORDINATOR_BIN": str(self.tmp / "coord-fake"),
            "OMAFAZE_AR_ASSEMBLER": str(self.tmp / "assembler-fake"),
            "OMAFAZE_AR_RECOVERY_ASSEMBLER": str(self.tmp / "recovery-asm-fake"),
            "OMAFAZE_AR_FWUPDMGR": str(self.tmp / "fwupdmgr-fake"),
            "OMAFAZE_AR_SBVERIFY": str(self.tmp / "sbverify-fake"),
            "OMAFAZE_AR_DMI_DIR": str(self.tmp / "dmi"),
            "OMAFAZE_AR_TPM_PCR_DIR": str(self.tmp / "pcrs"),
            "OMAFAZE_AR_CMDLINE_FILE": str(self.cmdline_file),
            "OMAFAZE_AR_MOUNTINFO_FILE": str(self.mountinfo_file),
            "OMAFAZE_AR_TEST_FWUPD_FILE": str(self.fwupd_file),
            "OMAFAZE_AR_LUKS_HEALTHY": "1",
            "OMAFAZE_AR_EVIDENCE_BIN": str(self.tmp / "evidence-fake"),
            "OMAFAZE_AR_BOOT_ID_FILE": str(self.boot_id_file),
            "OMAFAZE_AR_EFIVARS_DIR": str(self.tmp / "efivars"),
            "OMAFAZE_AR_EVIDENCE_BASE": str(self.evbase),
            "OMAFAZE_AR_DB_CERT": str(self.cert),
            "OMAFAZE_AR_USER_RUNTIME_BASE": str(self.tmp / "user"),
            "OMAFAZE_AR_TEST_CALLS": str(self.tmp / "calls.log"),
            "OMAFAZE_AR_TEST_CONTROL": str(self.control_file),
            "OMAFAZE_AR_TEST_STATUS_FILE": str(self.status_file),
            "OMAFAZE_AR_TEST_BOOTCTL_FILE": str(self.bootctl_file),
            "OMAFAZE_AR_TEST_LOADER": str(self.loader),
            "OMAFAZE_AR_TEST_PRED": PRED,
            "OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES": "1",
        })
        e.update(extra)
        return e

    def run_ctl(self, args, input_text=None, **env_extra):
        return subprocess.run(
            [sys.executable, str(CTL)] + args,
            capture_output=True, text=True, input=input_text,
            env=self.env(**env_extra), timeout=60,
        )

    def calls(self, name=None):
        p = self.tmp / "calls.log"
        text = p.read_text() if p.exists() else ""
        if name:
            return [l for l in text.splitlines() if l.startswith(name)]
        return text

    def notify_calls(self):
        p = self.tmp / "notify.calls"
        return p.read_text() if p.exists() else ""

    def history(self):
        p = self.state / "history.jsonl"
        return p.read_text() if p.exists() else ""

    def arm(self, boot_id=BOOT_OLD):
        (self.state / "armed.json").write_text(json.dumps({
            "schema_version": 1, "boot_id": boot_id, "manifest": CAND,
            "predecessor": PRED,
            "previous_default_entry": "omafaze-%s.efi" % PRED,
            "bundle": str(self.tmp / "bundle"), "armed_at": "2026-01-01T00:00:00Z"}))

    def awaiting(self, schema=1):
        self.write_status({"phase": "awaiting_boot",
                           "anchor_position": "transition",
                           "phase_consistent": True, "schema": schema})

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def case(label):
    print("\n== %s ==" % label)


def main():
    # 1. Hooks carry the full trigger set in both files.
    case("hook triggers")
    t90 = (ROOT / "integrations/omarchy/90-omarchy-omafaze-rebuild.hook").read_text()
    t95 = (ROOT / "integrations/omarchy/95-omarchy-omafaze-auto-stage.hook").read_text()
    required = ["usr/lib/modules/*/extramodules/", "usr/src/*/dkms.conf",
                "usr/lib/systemd/systemd", "usr/lib/systemd/systemd-udevd",
                "usr/bin/cryptsetup", "usr/bin/lvm", "usr/bin/mdadm",
                "usr/bin/pdata_tools", "usr/lib/libp11-kit.so*",
                "usr/lib/libpcsclite.so*", "usr/lib/modprobe.d/",
                "usr/bin/sway", "usr/bin/seatd", "usr/bin/seatd-launch",
                "usr/bin/quickshell", "usr/lib/libwlroots-0.20.so*"]
    t("90 hook has all required triggers",
      all("Target = %s" % r in t90 for r in required))
    t("95 hook has all required triggers",
      all("Target = %s" % r in t95 for r in required))
    t("95 hook has no AbortOnFail", "AbortOnFail" not in t95)
    t("95 hook execs auto-reconcile auto-stage",
      "Exec = /usr/bin/omafaze-auto-reconcile auto-stage" in t95)

    # 2. Attended mode no-op.
    case("attended no-op")
    fx = Fixture()
    fx.write_config(mode="attended")
    r = fx.run_ctl(["auto-stage"])
    t("attended auto-stage rc0", r.returncode == 0, r.stderr)
    t("attended auto-stage makes no calls", fx.calls() == "")
    r = fx.run_ctl(["run"])
    t("attended run rc0 no calls", r.returncode == 0 and fx.calls() == "")
    fx.cleanup()

    # 3. Happy path: auto-stage -> armed -> next-boot finalize.
    case("happy path stage + finalize (1 reboot)")
    fx = Fixture()
    for i in range(12):  # evidence rotation fodder
        d = fx.evbase / ("omafaze-g3-unlock-evidence-20260101%03d" % i)
        d.mkdir(parents=True); (d / "x").write_text("x")
    r = fx.run_ctl(["auto-stage"])
    asm = fx.calls("assembler")
    t("auto-stage rc0", r.returncode == 0, r.stdout + r.stderr)
    t("assembler called once", len(asm) == 1 and PRED in asm[0] and LUKS in asm[0], str(asm))
    t("assembler gate env set", bool(asm) and "YES-ASSEMBLE-PRODUCTION-SUCCESSOR" in asm[0])
    t("deploy called", len(fx.calls("sync")) == 1 and "deploy-transition" in fx.calls("sync")[0])
    armed = json.loads((fx.state / "armed.json").read_text())
    t("armed written with arming boot_id", armed["boot_id"] == BOOT_OLD and armed["manifest"] == CAND)
    t("reboot-once notification sent", "Reboot once" in fx.notify_calls())
    t("notification deduped per uid and skips system users",
      fx.notify_calls().count("notify-send") == 1
      and "testuser" in fx.notify_calls()
      and "greeter" not in fx.notify_calls()
      and "runuser -u root" not in fx.notify_calls(), fx.notify_calls())
    # Next boot: candidate entry, evidence ok -> finalize.
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    fx.awaiting()
    fx.write_bootctl("omafaze-%s.efi" % CAND)
    r = fx.run_ctl(["run"])
    t("boot run rc0", r.returncode == 0, r.stdout + r.stderr)
    t("evidence called with candidate manifest",
      any(CAND in l for l in fx.calls("evidence")), fx.calls())
    t("finalize-boot called", any("finalize-boot" in l for l in fx.calls("sync")), fx.calls())
    t("finalized marker written", (fx.run / "omafaze-disk-finalized-this-boot").exists())
    t("armed cleared after finalize", not (fx.state / "armed.json").exists())
    t("history records finalized", '"event": "finalized"' in fx.history())
    ev_dirs = list(fx.evbase.glob("omafaze-g3-unlock-evidence-*"))
    t("evidence dirs bounded to keep=10", len(ev_dirs) == 10, str(len(ev_dirs)))
    fx.cleanup()

    # 4. Same-boot post-finalize deferral.
    case("same-boot post-finalize deferral")
    fx = Fixture()
    (fx.run / "omafaze-disk-finalized-this-boot").write_text("x\n")
    r = fx.run_ctl(["auto-stage"])
    t("deferred rc0, no assembler", r.returncode == 0 and not fx.calls("assembler"))
    t("deferral logged", "finalized-this-boot" in fx.history())
    fx.cleanup()

    # 5. Active rollout deferral.
    case("active rollout deferral")
    fx = Fixture()
    fx.awaiting()
    r = fx.run_ctl(["auto-stage"])
    t("active rollout: no assembler", r.returncode == 0 and not fx.calls("assembler"))
    t("active rollout logged", "active-rollout" in fx.history())
    fx.cleanup()

    # 6. armed_boot_id same-boot guard.
    case("armed same-boot guard")
    fx = Fixture()
    fx.arm(boot_id=BOOT_OLD)  # boot_id file still BOOT_OLD
    fx.awaiting()
    fx.write_bootctl("omafaze-%s.efi" % PRED)
    r = fx.run_ctl(["run"])
    t("same-boot restart does not cancel/finalize",
      r.returncode == 0 and not fx.calls("sync") and not fx.calls("evidence"))
    fx.cleanup()

    # 7. Fallback auto-cancel + failed-candidates + retry suppression.
    case("fallback auto-cancel and retry")
    fx = Fixture()
    fx.arm(boot_id=BOOT_OLD)
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    fx.awaiting()
    fx.write_bootctl("omafaze-%s.efi" % PRED)
    r = fx.run_ctl(["run"])
    cancels = [l for l in fx.calls("sync") if "cancel-transition" in l]
    t("fallback cancels with gate", r.returncode == 0 and bool(cancels)
      and "YES-CANCEL-TRANSITION" in cancels[0], fx.calls())
    failed = json.loads((fx.state / "failed-candidates.json").read_text())
    t("failed candidate recorded", failed["failed"][0]["manifest"] == CAND)
    t("armed cleared after cancel", not (fx.state / "armed.json").exists())
    t("critical rollback notification", "rolled back" in fx.notify_calls())
    # Retry suppression: idle + same pending must not re-assemble.
    fx.write_status({"phase": "idle", "anchor_position": "idle", "phase_consistent": True})
    (fx.tmp / "calls.log").write_text("")
    r = fx.run_ctl(["auto-stage"])
    t("failed candidate not re-staged", r.returncode == 0 and not fx.calls("assembler"))
    # --retry clears and stages.
    r = fx.run_ctl(["--retry", CAND, "auto-stage"])
    t("--retry stages again", r.returncode == 0 and bool(fx.calls("assembler")), r.stdout + r.stderr)
    t("--retry cleared failure record",
      not (json.loads((fx.state / "failed-candidates.json").read_text())["failed"]))
    fx.cleanup()

    # 8. Schema 2/3 refusal (both finalize and cancel branches).
    case("schema 2/3 refusal")
    for schema, cur in ((2, CAND), (3, PRED)):
        fx = Fixture()
        fx.arm()
        fx.boot_id_file.write_text(BOOT_NEW + "\n")
        fx.awaiting(schema=schema)
        fx.write_bootctl("omafaze-%s.efi" % cur)
        r = fx.run_ctl(["run"])
        t("schema %d refused (no finalize/cancel/evidence)" % schema,
          r.returncode == 0 and not fx.calls("sync") and not fx.calls("evidence"))
        fx.cleanup()

    # 9. NV budget cap + warn.
    case("NV budget")
    fx = Fixture()
    fx.write_config(debits=198)
    r = fx.run_ctl(["auto-stage"])
    t("cap refuses staging", r.returncode == 0 and not fx.calls("assembler"))
    t("cap logged", "nv-budget" in fx.history())
    fx.cleanup()
    fx = Fixture()
    fx.write_config(debits=190)  # 10 remaining <= warn 20
    r = fx.run_ctl(["auto-stage"])
    t("warn does not block staging", bool(fx.calls("assembler")))
    t("warn notified", "NV budget low" in fx.notify_calls())
    fx.cleanup()

    # 10. EFI override refusal on fallback.
    case("EFI override refusal")
    fx = Fixture()
    fx.arm()
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    fx.awaiting()
    fx.write_bootctl("omafaze-%s.efi" % PRED)
    efivar = fx.tmp / "efivars" / "LoaderEntryOneShot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
    efivar.write_bytes(b"\x07\x00\x00\x00" + "omafaze-x.efi".encode("utf-16-le"))
    r = fx.run_ctl(["run"])
    t("override blocks auto-cancel", r.returncode == 0 and not fx.calls("sync"))
    t("override logged", "efi-overrides" in fx.history())
    fx.cleanup()

    # 11. Headless notification no-op (loginctl failing).
    case("headless notify")
    fx = Fixture()
    r = fx.run_ctl(["auto-stage"], OMAFAZE_AR_FAKE_NO_LOGINCTL="1")
    t("headless staging still works", r.returncode == 0 and bool(fx.calls("assembler")),
      r.stdout + r.stderr)
    fx.cleanup()

    # 12. Lock contention (controller lock + sync lock probe).
    case("lock contention")
    fx = Fixture()
    fd = os.open(fx.run / "omafaze-auto-reconcile.lock", os.O_RDWR | os.O_CREAT)
    fcntl.flock(fd, fcntl.LOCK_EX)
    r = fx.run_ctl(["auto-stage"])
    t("controller lock held -> defer rc0 no calls",
      r.returncode == 0 and not fx.calls("assembler"))
    fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)
    fd = os.open(fx.run / "omafaze-omarchy-sync.lock", os.O_RDWR | os.O_CREAT)
    fcntl.flock(fd, fcntl.LOCK_EX)
    r = fx.run_ctl(["auto-stage"])
    t("sync lock held -> defer rc0 no calls",
      r.returncode == 0 and not fx.calls("assembler"))
    fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)
    fx.cleanup()

    # 13. Assembly failure cleanup + deploy failure rollback of armed.
    case("assembly/deploy failure rollback")
    fx = Fixture()
    fx.write_control({"assemble_rc": 1})
    before = (fx.state / "pending-candidate" / "candidate.efi").read_bytes()
    r = fx.run_ctl(["auto-stage"])
    leftovers = list(fx.work.glob("omafaze-g4-successor-*"))
    t("assembly failure: work cleaned", r.returncode == 0 and leftovers == [], str(leftovers))
    t("assembly failure: pending untouched",
      (fx.state / "pending-candidate" / "candidate.efi").read_bytes() == before)
    t("assembly failure: no armed", not (fx.state / "armed.json").exists())
    t("assembly failure logs sanitized stderr tail",
      "BOOM assemble exploded here" in fx.history(), fx.history())
    fx.cleanup()
    fx = Fixture()
    fx.write_control({"deploy_rc": 1})
    r = fx.run_ctl(["auto-stage"])
    t("deploy failure: armed cleared on idle",
      r.returncode == 0 and not (fx.state / "armed.json").exists())
    fx.cleanup()

    # 14. Dry-run executes nothing mutating.
    case("dry-run")
    fx = Fixture()
    r = fx.run_ctl(["--dry-run", "auto-stage"])
    t("dry-run rc0 prints plan", r.returncode == 0 and "DRY-RUN" in r.stdout, r.stdout)
    t("dry-run made no mutating calls", not fx.calls("assembler") and not fx.calls("sync"))
    t("dry-run wrote no armed", not (fx.state / "armed.json").exists())
    fx.cleanup()

    # 15. Evidence failure blocks finalize.
    case("evidence failure blocks finalize")
    fx = Fixture()
    fx.arm()
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    fx.awaiting()
    fx.write_bootctl("omafaze-%s.efi" % CAND)
    fx.write_control({"evidence_ok": False})
    r = fx.run_ctl(["run"])
    t("evidence fail: no finalize", r.returncode == 0
      and not any("finalize-boot" in l for l in fx.calls("sync")))
    t("evidence fail: armed kept", (fx.state / "armed.json").exists())
    fx.cleanup()

    # 16. Status UX.
    case("status")
    fx = Fixture()
    r = fx.run_ctl(["status"])
    t("status shows debits/remaining/cycles",
      "38 / 200 used" in r.stdout and "162 left" in r.stdout and "~40 rollouts" in r.stdout,
      r.stdout)
    t("status shows mode + next action", "unattended" in r.stdout and "Next:" in r.stdout)
    r = fx.run_ctl(["status", "--json"])
    try:
        data = json.loads(r.stdout)
        t("status --json parses", data["nv_remaining"] == 162 and data["mode"] == "unattended")
    except ValueError:
        t("status --json parses", False, r.stdout)
    fx.cleanup()

    # 17. Guards (controller + sync delegation without lock deadlock).
    case("ALPM guards")
    fx = Fixture()
    own = fx.tmp / "omafaze-ownership.conf"
    env_own = {"OMAFAZE_AR_OWNERSHIP_FILE": str(own)}
    r = fx.run_ctl(["guard-pre-transaction-remove"], **env_own)
    t("guard-remove passes when unowned", r.returncode == 0)
    own.write_text("SCHEMA=1\n")
    r = fx.run_ctl(["guard-pre-transaction-remove"], **env_own)
    t("guard-remove refuses when owned", r.returncode == 1)
    # Hold the sync lock, then ask sync itself: must answer, not block.
    fd = os.open(fx.run / "omarchy-boot.lock", os.O_RDWR | os.O_CREAT)
    fcntl.flock(fd, fcntl.LOCK_EX)
    r = fx.run_ctl(["guard-pre-transaction"], **env_own)
    t("guard-pre-transaction refuses under held lock", r.returncode == 1)
    r = subprocess.run(["bash", str(SYNC), "guard-pre-transaction-remove"],
                       capture_output=True, text=True, timeout=20,
                       env=fx.env(OMAFAZE_AR_OWNERSHIP_FILE=str(own)))
    t("sync guard delegation refuses removal", r.returncode == 1, r.stdout + r.stderr)
    fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)
    r = fx.run_ctl(["guard-pre-transaction"], **env_own)
    t("guard-pre-transaction passes when locks free", r.returncode == 0)
    fx.cleanup()

    # 18. Unenroll --restore-stock (passphrase gate + stock restore).
    case("unenroll --restore-stock")
    fx = Fixture()
    (fx.boot / "loader" / "entries" / "omarchy-stocktest.conf").write_text(
        "title Omarchy\nlinux /vmlinuz\ninitrd /initrd.img\noptions root=/dev/x\n")
    rec = fx.boot / "EFI" / "Linux" / "omafaze-recovery-deadbeef.efi"
    rec.write_bytes(b"recovery")
    own = fx.tmp / "omafaze-ownership.conf"
    own.write_text("SCHEMA=1\n")
    gate = {"OMAFAZE_UNENROLL": "YES-RESTORE-STOCK",
            "OMAFAZE_AR_OWNERSHIP_FILE": str(own),
            "OMAFAZE_AR_LUKS_DEVICE": "/dev/null"}
    os.environ["OMAFAZE_AR_TEST_CALLS"] = str(fx.tmp / "calls.log")  # for readability only
    # Wrong passphrase first: nothing changes. Root-only gate is
    # bypassed only under root; unprivileged runs refuse at the root
    # check, which also proves no changes occur.
    r = fx.run_ctl(["unenroll", "--restore-stock"], input_text="wrong\n", **gate)
    t("unenroll refuses without root/wrong passphrase, no changes",
      r.returncode != 0 and (fx.etc / "enrolled").exists() and own.exists())
    if os.geteuid() == 0:
        r = fx.run_ctl(["unenroll", "--restore-stock"], input_text="correct-horse\n", **gate)
        t("unenroll restores stock default", r.returncode == 0
          and "omarchy-stocktest.conf" in fx.loader.read_text())
        t("unenroll releases ownership+enrollment",
          not own.exists() and not (fx.etc / "enrolled").exists())
        t("unenroll keeps recovery UKI", rec.exists())
    elif shutil.which("bwrap"):
        # Root success path under a disposable uid-0 bwrap namespace.
        probe = subprocess.run(
            ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0",
             "--die-with-parent", "--clearenv", "--ro-bind", "/usr", "/usr",
             "--ro-bind", "/etc", "/etc", "--symlink", "usr/bin", "/bin",
             "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
             "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
             "--setenv", "PATH", "/usr/bin:/bin",
             "/usr/bin/python3", "-c", "import os; print(os.geteuid())"],
            capture_output=True, text=True, timeout=15)
        if probe.returncode == 0 and probe.stdout.strip() == "0":
            benv = fx.env(**gate)
            benv = {k: (("/w/" + v[len(str(fx.tmp)) + 1:])
                         if isinstance(v, str) and v.startswith(str(fx.tmp))
                         else v) for k, v in benv.items()}
            benv["PATH"] = "/w/bin:/usr/bin:/bin"
            bargv = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0",
                     "--die-with-parent", "--clearenv",
                     "--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc",
                     "--symlink", "usr/bin", "/bin", "--ro-bind", "/lib", "/lib",
                     "--ro-bind", "/lib64", "/lib64", "--proc", "/proc",
                     "--dev", "/dev", "--tmpfs", "/tmp",
                     "--bind", str(fx.tmp), "/w",
                     "--ro-bind", str(ROOT), "/repo"]
            for k, v in benv.items():
                bargv += ["--setenv", k, v]
            bargv += ["/usr/bin/python3",
                      "/repo/" + str(CTL.relative_to(ROOT)),
                      "unenroll", "--restore-stock"]
            r = subprocess.run(bargv, capture_output=True, text=True,
                               input="correct-horse\n", timeout=60)
            t("unenroll (uid0 bwrap) restores stock default", r.returncode == 0
              and "omarchy-stocktest.conf" in fx.loader.read_text(),
              r.stdout + r.stderr)
            t("unenroll (uid0) releases ownership+enrollment",
              not own.exists() and not (fx.etc / "enrolled").exists())
            t("unenroll (uid0) keeps recovery UKI", rec.exists())
        else:
            print("SKIP unenroll success path (bwrap uid0 unavailable)")
    else:
        print("SKIP unenroll success path (requires root; covered by dry-run below)")
    r = fx.run_ctl(["--dry-run", "unenroll", "--restore-stock"])
    t("unenroll dry-run rc0", r.returncode == 0, r.stdout + r.stderr)
    fx.cleanup()

    # 19. Recalibrate wrapper (dry-run prints gated plan, executes nothing).
    case("recalibrate dry-run")
    fx = Fixture()
    r = fx.run_ctl(["--dry-run", "recalibrate"])
    t("recalibrate dry-run explains + rc0",
      r.returncode == 0 and "schema-3" in r.stdout and not fx.calls("sync"), r.stdout)
    fx.cleanup()

    # 20. Packaged qualification lookup: record beside archive dir,
    # no sibling next to a packaged-layout manifest (regression for
    # the live Step-6 missing qualification-candidate.json failure).
    case("packaged qualification lookup via archive dir")
    cand_dir = Path.home() / ".local/state/m6-candidate-0.1.0-8.6"
    cand_pkg = cand_dir / "omafaze-disk-integration-0.1.0-8.6-x86_64.pkg.tar.zst"
    if cand_pkg.is_file():
        fx = Fixture()
        share = fx.tmp / "share"
        share.mkdir()
        # Pre-promotion (8.4-qualified) manifest fixture: use the
        # historical 8.4 entry from the repo manifest as qualified.
        repo_manifest = json.loads(
            (ROOT / "packaging/arch/production/release-provenance.json").read_text())
        fixture_manifest = dict(repo_manifest)
        fixture_manifest["qualified_release"] = (
            repo_manifest.get("qualified_release_0_1_0_8_4_historical")
            or repo_manifest["qualified_release"])
        (share / "release-provenance.json").write_text(json.dumps(fixture_manifest))
        record_bytes = (ROOT / "packaging/arch/production/qualification-candidate.json").read_bytes()
        record_sha = hashlib.sha256(record_bytes).hexdigest()
        arch_dir = fx.tmp / "archdir"
        arch_dir.mkdir()
        shutil.copy2(cand_pkg, arch_dir / cand_pkg.name)
        (arch_dir / "qualification-candidate.json").write_bytes(record_bytes)
        r = subprocess.run(
            [sys.executable, str(ROOT / "scripts/resolve-release-pin.py"),
             "--manifest", str(share / "release-provenance.json"),
             "--qualification-admission", record_sha,
             "--predecessor", "784818ab683a9c31d8e9da9fb458157bcc376fdef278960c1371143f8c3248f2",
             "--archive-dir", str(arch_dir)],
            capture_output=True, text=True, timeout=60,
            env={k: v for k, v in os.environ.items()
                 if k != "OMAFAZE_QUALIFICATION_RECORD"})
        # The fixture manifest pins the 8.4 baseline regardless of
        # later promotion, so rc=0 proves archive-dir resolution.
        t("packaged-layout resolver finds record in archive dir",
          r.returncode == 0, r.stdout + r.stderr)
        fx.cleanup()
    else:
        print("SKIP packaged qualification lookup (8.6 candidate archive unavailable)")

    # 21. ESP cleanup helper: protects current/prev/recovery/omarchy.
    case("esp cleanup helper")
    import importlib.util as _ilu
    _spec = _ilu.spec_from_file_location(
        "esp_cleanup", ROOT / "scripts/esp-cleanup-dryrun.py")
    _esp = _ilu.module_from_spec(_spec); _spec.loader.exec_module(_esp)
    _fx = Fixture()
    _esp_dir = _fx.tmp / "esp"
    _lin = _esp_dir / "EFI" / "Linux"; _lin.mkdir(parents=True)
    _cur = "omafaze-" + "a" * 64 + ".efi"
    _prev = "omafaze-" + "b" * 64 + ".efi"
    _old = "omafaze-" + "c" * 64 + ".efi"
    _rec = "omafaze-recovery-" + "d" * 64 + ".efi"
    for _i, _n in enumerate([_old, _prev, _cur, _rec]):
        _p = _lin / _n; _p.write_bytes(b"x" * 100)
        os.utime(_p, (1000 + _i, 1000 + _i))
    (_lin / "omarchy-test.efi").write_bytes(b"y" * 50)
    (_esp_dir / "loader").mkdir()
    (_esp_dir / "loader" / "loader.conf").write_text("default %s\n" % _cur)
    _rows = _esp.classify(str(_esp_dir), str(_esp_dir / "loader" / "loader.conf"),
                          "omafaze.fallback=%s" % _rec, keep_prev=1)
    _cands = [r["name"] for r in _rows if r["verdict"] == "DELETE-CANDIDATE"]
    t("esp helper: only old UKI is a candidate", _cands == [_old], str(_cands))
    # Running entry != loader.conf default: both must be kept.
    _alt_cur = "omafaze-" + "e" * 64 + ".efi"
    (_lin / _alt_cur).write_bytes(b"z" * 40)
    os.utime(_lin / _alt_cur, (500, 500))
    _rows2 = _esp.classify(
        str(_esp_dir), str(_esp_dir / "loader" / "loader.conf"),
        "omafaze.fallback=/EFI/Linux/%s" % _rec,
        current_entry=_alt_cur, keep_prev=1)
    _by_name = {r["name"]: r["verdict"] for r in _rows2}
    t("esp helper: protects both running and default plus fallback path",
      _by_name[_alt_cur] == "KEEP" and _by_name[_cur] == "KEEP"
      and _by_name[_prev] == "KEEP" and _by_name[_rec] == "KEEP"
      and _by_name["omarchy-test.efi"] == "KEEP"
      and _by_name[_old] == "DELETE-CANDIDATE",
      str(_by_name))
    (_lin / _alt_cur).unlink()
    # Symlinks are never listed as deletion candidates.
    _sym = _lin / ("omafaze-" + "f" * 64 + ".efi")
    _sym.symlink_to(_lin / _old)
    _rows3 = _esp.classify(str(_esp_dir), str(_esp_dir / "loader" / "loader.conf"),
                           keep_prev=1)
    t("esp helper: ignores symlinks",
      _sym.name not in {r["name"] for r in _rows3})
    _sym.unlink()
    # >= 80% usage warning line.
    _wlines = _esp.usage_lines("/boot", 850 * 1024 * 1024, 1000 * 1024 * 1024,
                               150 * 1024 * 1024)
    _oklines = _esp.usage_lines("/boot", 420 * 1024 * 1024, 1000 * 1024 * 1024,
                                580 * 1024 * 1024)
    t("esp helper: warns at >=80% usage only",
      any("WARNING:" in l for l in _wlines)
      and not any("WARNING:" in l for l in _oklines),
      str((_wlines, _oklines)))
    _r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/esp-cleanup-dryrun.py"),
         "--esp-dir", str(_esp_dir), "--apply"],
        capture_output=True, text=True, env=_fx.env())
    t("esp helper: --apply without env gate refuses",
      _r.returncode == 2 and (_lin / _old).exists())
    _r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/esp-cleanup-dryrun.py"),
         "--esp-dir", str(_esp_dir), "--apply"],
        capture_output=True, text=True,
        env=_fx.env(OMAFAZE_ESP_CLEANUP="YES-DELETE-OLD-UKIS",
                    OMAFAZE_ESP_BOOTCTL="/nonexistent-bootctl"))
    t("esp helper: gated --apply deletes only the old UKI",
      _r.returncode == 0 and not (_lin / _old).exists()
      and (_lin / _cur).exists() and (_lin / _prev).exists()
      and (_lin / _rec).exists() and (_lin / "omarchy-test.efi").exists(),
      _r.stdout + _r.stderr)
    _fx.cleanup()

    # 22. Rate-limited automatic NV budget rotation.
    case("rate-limited NV budget rotation")
    import time as _time
    from datetime import datetime as _dt, timezone as _tz

    def _iso(epoch):
        return _dt.fromtimestamp(epoch, tz=_tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _clean_idle(fx, debits=180, pending_mode="absent"):
        fx.write_config(debits=debits)
        fx.write_status({"phase": "idle", "anchor_position": "idle",
                         "phase_consistent": True})
        # Remove Fixture's active/intent.json and pending-candidate contents.
        shutil.rmtree(fx.state / "active", ignore_errors=True)
        shutil.rmtree(fx.state / "pending-candidate", ignore_errors=True)
        if pending_mode == "empty_dir":
            (fx.state / "pending-candidate").mkdir()
        elif pending_mode == "non_empty":
            (fx.state / "pending-candidate").mkdir()
            (fx.state / "pending-candidate" / "generation-receipt.json").write_text("{}")

    _t0 = int(_time.time())

    # 22a. Remaining > 20 skips silently (no coordinator call).
    fx = Fixture()
    _clean_idle(fx, debits=179)
    r = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_t0))
    t("nv-rotate: skips when remaining=21 (179/200)",
      r.returncode == 0 and not fx.calls("coordinator"), fx.calls())
    fx.cleanup()

    # 22b. Triggers when remaining <= 20, idle, healthy, empty pending-candidate/ dir.
    fx = Fixture()
    _clean_idle(fx, debits=180, pending_mode="empty_dir")
    r = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_t0))
    _coord_calls = fx.calls("coordinator")
    _bstate = json.loads((fx.state / "issuer" / "issuer-budget.json").read_text()) if (fx.state / "issuer" / "issuer-budget.json").exists() else {}
    _ledger_after = json.loads((fx.state / "issuer" / "issuer-attempt.json").read_text())
    t("nv-rotate: triggers at 180/200 with empty pending-candidate/",
      r.returncode == 0 and len(_coord_calls) == 1
      and "YES-ROTATE-NV-BUDGET" in _coord_calls[0]
      and _bstate.get("budget_cap") == 400
      and _ledger_after["nv_debits"] == 180
      and '"event": "nv-budget-rotated"' in fx.history()
      and "NV budget rotated" in fx.notify_calls(),
      r.stdout + r.stderr + fx.calls() + fx.history())
    # status reflects new 400 cap and rotation count; auto-stage allows >= 200.
    _sr = fx.run_ctl(["status", "--json"])
    _sdata = json.loads(_sr.stdout)
    t("nv-rotate: status reflects 180/400 and rotation_count=1",
      _sdata.get("nv_cap") == 400 and _sdata.get("nv_remaining") == 220
      and _sdata.get("nv_rotation_count") == 1,
      _sr.stdout)
    # 22c. Runaway loop protection: repeated cycle at 380/400 within 30d blocked.
    fx.write_config(debits=380)
    (fx.tmp / "calls.log").write_text("")
    r_loop = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_t0 + 86400))
    t("nv-rotate: runaway blocked within 30d cooldown (budget-state)",
      r_loop.returncode == 0 and not fx.calls("coordinator")
      and "rotation-cooldown" in fx.history(),
      fx.calls() + fx.history())
    # Even if issuer-budget.json were cleared, history.jsonl still enforces cooldown.
    (fx.state / "issuer" / "issuer-budget.json").unlink()
    fx.write_config(debits=180)
    (fx.tmp / "calls.log").write_text("")
    r_hist = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_t0 + 86400))
    t("nv-rotate: history.jsonl blocks repeat rotation within 30d",
      r_hist.returncode == 0 and not fx.calls("coordinator")
      and '"source": "history"' in fx.history(),
      fx.calls() + fx.history())
    fx.cleanup()

    # 22d. Second rotation succeeds after >= 30d elapsed and clean history.
    fx = Fixture()
    _clean_idle(fx, debits=380)
    _past = _t0 - (31 * 86400)
    (fx.state / "issuer" / "issuer-budget.json").write_text(json.dumps({
        "schema_version": 1, "enrollment": [17] * 32,
        "budget_cap": 400, "rotation_count": 1,
        "last_rotated_epoch_secs": _past,
        "last_rotated_at_debits": 180, "last_rotated_from_cap": 200,
    }))
    (fx.state / "history.jsonl").write_text(json.dumps({
        "ts": _iso(_past), "event": "nv-budget-rotated", "boot_id": BOOT_OLD,
    }) + "\n")
    r_ok2 = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_t0))
    _b2 = json.loads((fx.state / "issuer" / "issuer-budget.json").read_text()) if (fx.state / "issuer" / "issuer-budget.json").exists() else {}
    t("nv-rotate: second rotation succeeds after 31 days (400->600)",
      r_ok2.returncode == 0 and len(fx.calls("coordinator")) == 1
      and _b2.get("budget_cap") == 600 and _b2.get("rotation_count") == 2,
      fx.calls() + fx.history())
    fx.cleanup()

    # 22e. Fail-closed skip conditions.
    for _label, _setup, _reason in (
        ("not idle (awaiting_boot)",
         lambda f: (f.write_status({"phase": "awaiting_boot", "anchor_position": "transition", "phase_consistent": True}),),
         "rollout-not-idle"),
        ("phase_consistent=false",
         lambda f: (f.write_status({"phase": "idle", "anchor_position": "idle", "phase_consistent": False}),
                    shutil.rmtree(f.state / "active", ignore_errors=True)),
         "rollout-not-idle"),
        ("armed.json present",
         lambda f: (f.state / "armed.json").write_text("{}"),
         "armed-present"),
        ("active/intent.json present",
         lambda f: ((f.state / "active").mkdir(exist_ok=True),
                    (f.state / "active" / "intent.json").write_text("{}")),
         "active-intent-present"),
        ("non-empty pending-candidate",
         lambda f: ((f.state / "pending-candidate").mkdir(exist_ok=True),
                    (f.state / "pending-candidate" / "generation-receipt.json").write_text("{}")),
         "pending-present"),
        ("issuer ledger not idle",
         lambda f: (f.state / "issuer" / "issuer-attempt.json").write_text(json.dumps({"state": "pending", "nv_debits": 180})),
         "issuer-not-idle"),
        ("held failed-candidates.json",
         lambda f: (f.state / "failed-candidates.json").write_text(json.dumps({"failed": [{"manifest": CAND}]})),
         "held-failed-candidate"),
        ("recent rollback in history.jsonl",
         lambda f: (f.state / "history.jsonl").write_text(json.dumps({"ts": _iso(_t0 - 3600), "event": "cancelled", "boot_id": BOOT_OLD}) + "\n"),
         "recent-failure"),
        ("recent auto-stage-failed in history.jsonl",
         lambda f: (f.state / "history.jsonl").write_text(json.dumps({"ts": _iso(_t0 - 3600), "event": "auto-stage-failed", "boot_id": BOOT_OLD}) + "\n"),
         "recent-failure"),
        ("clock moved backwards vs budget state",
         lambda f: ((f.state / "issuer" / "issuer-budget.json").write_text(json.dumps({
             "schema_version": 1, "enrollment": [17] * 32,
             "budget_cap": 400, "rotation_count": 1,
             "last_rotated_epoch_secs": _t0 + 3600,
             "last_rotated_at_debits": 180, "last_rotated_from_cap": 200,
         })), f.write_config(debits=380)),
         "clock-skew"),
        ("corrupt history.jsonl",
         lambda f: (f.state / "history.jsonl").write_text("{corrupt\n"),
         "history-unreadable"),
    ):
        fx = Fixture()
        _clean_idle(fx, debits=180)
        _setup(fx)
        r = fx.run_ctl(["rotate-budget"], OMAFAZE_AR_NOW_EPOCH=str(_t0))
        t("nv-rotate skip (%s)" % _label,
          r.returncode == 0 and not fx.calls("coordinator")
          and ('"reason": "%s"' % _reason) in fx.history(),
          fx.calls() + fx.history())
        fx.cleanup()

    # 22f. Attended mode is a no-op; --dry-run does not invoke coordinator.
    fx = Fixture()
    _clean_idle(fx, debits=180)
    fx.write_config(mode="attended", debits=180)
    r = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_t0))
    t("nv-rotate: attended mode skips", r.returncode == 0 and not fx.calls("coordinator"))
    fx.cleanup()
    fx = Fixture()
    _clean_idle(fx, debits=180)
    r = fx.run_ctl(["--dry-run", "rotate-budget"], OMAFAZE_AR_NOW_EPOCH=str(_t0))
    t("nv-rotate: --dry-run makes no coordinator call",
      r.returncode == 0 and "nv-budget-rotate-dryrun" in r.stdout
      and not fx.calls("coordinator") and not (fx.state / "issuer" / "issuer-budget.json").exists(),
      r.stdout + r.stderr)
    fx.cleanup()

    # 22g. Post-rotation auto-stage allows debits=198 (under 400 cap).
    fx = Fixture()
    _clean_idle(fx, debits=198)
    (fx.state / "issuer" / "issuer-budget.json").write_text(json.dumps({
        "schema_version": 1, "enrollment": [17] * 32,
        "budget_cap": 400, "rotation_count": 1,
        "last_rotated_epoch_secs": _t0 - 86400,
        "last_rotated_at_debits": 180, "last_rotated_from_cap": 200,
    }))
    (fx.state / "pending-candidate").mkdir(exist_ok=True)
    fx.write_pending()
    r = fx.run_ctl(["auto-stage"], OMAFAZE_AR_NOW_EPOCH=str(_t0))
    t("nv-rotate: auto-stage permits debits=198 under rotated 400 cap",
      r.returncode == 0 and bool(fx.calls("assembler")), r.stdout + r.stderr + fx.history())
    fx.cleanup()

    # 23. Firmware, TPM, and UEFI dbx resilience & fail-closed adaptation.
    case("firmware/TPM/dbx resilience")

    def _fw_idle_setup(fx, debits=50, dbx_bytes=b"old-dbx-esl-payload"):
        _clean_idle(fx, debits=debits)
        (fx.boot / "EFI" / "Linux" / ("omafaze-%s.efi" % PRED)).write_bytes(b"prod-uki")
        old_dbx_sha = fx.write_dbx(dbx_bytes)
        fx.write_dmi(bios_version="TTCN19WW")
        fx.write_pcrs()
        fx.write_fwupd(devices={"Devices": [
            {"DeviceId": "dev-dbx", "Name": "UEFI dbx", "Plugin": "uefi_dbx", "Version": "20260707"},
            {"DeviceId": "dev-tpm", "Name": "TPM", "Plugin": "tpm", "Version": "700.21.2.1380"},
            {"DeviceId": "dev-fw", "Name": "System Firmware", "Plugin": "uefi_capsule", "Version": "1898512409"},
        ]})
        return old_dbx_sha

    _fw_t0 = _t0

    # 23a. First healthy idle boot initializes baseline; pending fwupd update warns & snapshots.
    fx = Fixture()
    old_dbx = _fw_idle_setup(fx)
    r = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    _init = json.loads(r.stdout) if r.stdout.strip().startswith("{") else {}
    t("fw: initializes healthy baseline on idle Lenovo 83UR/TTCN19WW",
      r.returncode == 0 and _init.get("action") == "baseline-initialized"
      and (fx.state / "firmware-baseline.json").is_file(),
      r.stdout + r.stderr)

    new_dbx_payload = b"new-dbx-esl-payload-20261101"
    new_dbx_sha = sha(new_dbx_payload)
    fx.write_fwupd(
        devices={"Devices": [
            {"DeviceId": "dev-dbx", "Name": "UEFI dbx", "Plugin": "uefi_dbx", "Version": "20260707"},
        ]},
        updates={"Devices": [
            {"DeviceId": "dev-dbx", "Name": "UEFI dbx", "Plugin": "uefi_dbx", "Version": "20260707",
             "Releases": [{"Version": "20261101", "Checksum": ["aa" * 32],
                           "ExpectedDbxSha256": new_dbx_sha}]},
        ]},
    )
    r = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 10))
    snap = json.loads((fx.state / "firmware-pending-update.json").read_text()) if (fx.state / "firmware-pending-update.json").exists() else {}
    t("fw: pending fwupdmgr dbx update records pre-update snapshot & notifies",
      r.returncode == 0 and snap.get("dbx_sha256") == old_dbx
      and snap.get("dmi", {}).get("bios_version") == "TTCN19WW"
      and snap.get("pcrs", {}).get("7") == "77" * 32
      and snap.get("pending_updates", [{}])[0].get("target_version") == "20261101"
      and "firmware-update-pending" in fx.history()
      and "firmware/dbx update pending" in fx.notify_calls(),
      r.stdout + fx.history() + fx.notify_calls())

    # 23b. Verified DBX-only transition auto-adapts, re-seals, and finalizes cleanly.
    fx.write_dbx(new_dbx_payload)
    fx.write_pcrs({"7": "88" * 32, "11": "99" * 32})
    fx.write_recovery_uki()
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    fx.write_fwupd(
        devices={"Devices": [
            {"DeviceId": "dev-dbx", "Name": "UEFI dbx", "Plugin": "uefi_dbx", "Version": "20261101"},
        ]},
        history={"Devices": [
            {"DeviceId": "dev-dbx", "Name": "UEFI dbx", "Plugin": "uefi_dbx",
             "UpdateState": 2, "Version": "20261101", "Modified": _fw_t0 + 120,
             "Releases": [{"Version": "20261101", "Checksum": ["aa" * 32]}]},
        ]},
    )
    # Pre-update snapshot must NOT be overwritten when re-checked post-update.
    r_st = fx.run_ctl(["status", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180))
    _st = json.loads(r_st.stdout)
    t("fw: status classifies dbx-changed with untouched recovery slot",
      _st.get("firmware_event") == "dbx-changed"
      and _st.get("firmware_changed_pcrs") == ["7"]
      and "untouched" in (_st.get("firmware_recovery_note") or "").lower(),
      r_st.stdout)
    # Simulate prepare-candidate publishing pending receipt on recovery boot.
    (fx.tmp / "calls.log").write_text("")
    r_ad = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180))
    _armed_dbx = json.loads((fx.state / "armed.json").read_text()) if (fx.state / "armed.json").exists() else {}
    t("fw: verified dbx-only transition auto-adapts & re-seals via schema-3 recovery",
      r_ad.returncode == 0
      and '"event": "dbx-adapted"' in fx.history()
      and _armed_dbx.get("schema_version") == 3
      and _armed_dbx.get("adaptation_kind") == "dbx"
      and bool(fx.calls("recovery-asm"))
      and bool(fx.calls("sync deploy-transition"))
      and not fx.calls("coordinator promote-firmware-policy")
      and json.loads((fx.state / "firmware-pending-update.json").read_text()).get("dbx_sha256") == old_dbx,
      r_ad.stdout + r_ad.stderr + fx.calls() + fx.history())
    # Proof boot fallback on schema-3 must NOT auto-cancel.
    fx.write_status({"phase": "awaiting_boot", "anchor_position": "transition",
                     "phase_consistent": True, "schema": 3})
    fx.write_schema3_active(manifest=CAND)
    fx.boot_id_file.write_text("bbbbbbbb-cccc-dddd-eeee-ffffffffffff\n")
    fx.write_bootctl("omafaze-%s.efi" % PRED)
    (fx.tmp / "calls.log").write_text("")
    r_fb = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 240))
    t("fw: schema-3 adaptation fallback refuses auto-cancel",
      r_fb.returncode == 0 and not fx.calls("sync cancel-transition")
      and '"reason": "schema-3-manual-only"' in fx.history(),
      fx.calls() + fx.history())
    # Proof boot on candidate UKI finalizes and updates firmware baseline.
    fx.cmdline_file.write_text("root=/dev/mapper/omafaze-root rw omafaze.unlock=1\n")
    (fx.tmp / "efivars" / "LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f").write_bytes(
        b"\x07\x00\x00\x00" + ("omafaze-%s.efi" % CAND).encode("utf-16-le") + b"\x00\x00"
    )
    fx.write_bootctl("omafaze-%s.efi" % CAND)
    (fx.tmp / "calls.log").write_text("")
    r_fin = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 300))
    _bl_after = json.loads((fx.state / "firmware-baseline.json").read_text())
    t("fw: schema-3 adaptation proof boot finalizes and updates baseline",
      r_fin.returncode == 0 and bool(fx.calls("sync finalize-boot"))
      and _bl_after.get("dbx_sha256") == new_dbx_sha
      and _bl_after.get("pcrs", {}).get("7") == "88" * 32
      and not (fx.state / "firmware-pending-update.json").exists(),
      r_fin.stdout + r_fin.stderr + fx.calls() + fx.history())
    # Rate-limit cooldown blocks a second dbx adaptation within 24h.
    fx.write_dbx(b"third-dbx-payload")
    fx.write_pcrs({"7": "cc" * 32, "11": "99" * 32})
    fx.write_bootctl("omafaze-%s.efi" % CAND)
    (fx.boot / "loader" / "loader.conf").write_text("default omafaze-%s.efi\n" % CAND)
    (fx.boot / "EFI" / "Linux" / ("omafaze-%s.efi" % CAND)).write_bytes(b"cand-uki")
    fx.write_status({"phase": "idle", "anchor_position": "idle", "phase_consistent": True})
    shutil.rmtree(fx.state / "active", ignore_errors=True)
    (fx.tmp / "calls.log").write_text("")
    r_rl = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 600))
    t("fw: rate-limit cooldown blocks repeat dbx adaptation within 24h",
      r_rl.returncode == 0 and '"reason": "rate-limited-cooldown"' in r_rl.stdout
      and not fx.calls("recovery-asm"),
      r_rl.stdout + fx.calls())
    fx.cleanup()

    # 23c. Authorized 83UR BIOS upgrade (TTCN19WW -> TTCN20WW) promotes + re-seals.
    fx = Fixture()
    _fw_idle_setup(fx)
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    fx.write_fwupd(
        devices={"Devices": [
            {"DeviceId": "dev-fw", "Name": "System Firmware", "Plugin": "uefi_capsule", "Version": "1898512409"},
        ]},
        updates={"Devices": [
            {"DeviceId": "dev-fw", "Name": "System Firmware", "Plugin": "uefi_capsule", "Version": "1898512409",
             "Releases": [{"Version": "1898512410", "Checksum": ["bb" * 32]}]},
        ]},
    )
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 10))
    fx.write_dmi(bios_version="TTCN20WW")
    fx.write_pcrs({"0": "01" * 32, "2": "23" * 32, "7": "78" * 32, "11": "99" * 32})
    fx.write_recovery_uki()
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    fx.write_fwupd(
        devices={"Devices": [
            {"DeviceId": "dev-fw", "Name": "System Firmware", "Plugin": "uefi_capsule", "Version": "1898512410"},
        ]},
        history={"Devices": [
            {"DeviceId": "dev-fw", "Name": "System Firmware", "Plugin": "uefi_capsule",
             "UpdateState": 2, "Version": "1898512410", "Modified": _fw_t0 + 120,
             "Releases": [{"Version": "1898512410", "Checksum": ["bb" * 32]}]},
        ]},
    )
    # Unhealthy LUKS root MUST block auto-promotion!
    r_bad_luks = fx.run_ctl(["firmware-check", "--json"],
                            OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180),
                            OMAFAZE_AR_LUKS_HEALTHY="0")
    t("fw: BIOS upgrade refuses auto-promote without healthy LUKS unlock",
      r_bad_luks.returncode == 0 and '"reason": "unhealthy-luks-root"' in r_bad_luks.stdout
      and not (fx.etc / "firmware-policy.json").exists(),
      r_bad_luks.stdout)
    # Healthy boot promotes firmware-policy.json to TTCN20WW and re-seals.
    r_bios = fx.run_ctl(["firmware-check", "--json"],
                        OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180),
                        OMAFAZE_AR_LUKS_HEALTHY="1")
    _pol = json.loads((fx.etc / "firmware-policy.json").read_text()) if (fx.etc / "firmware-policy.json").exists() else {}
    t("fw: authorized 83UR BIOS upgrade promotes policy and re-seals",
      r_bios.returncode == 0 and '"action": "firmware-adapted"' in r_bios.stdout
      and _pol.get("min_bios_version") == "TTCN20WW"
      and _pol.get("allowed_bios_versions") == ["TTCN20WW"]
      and _pol.get("previous_bios_version") == "TTCN19WW"
      and bool(fx.calls("coordinator promote-firmware-policy"))
      and bool(fx.calls("recovery-asm")),
      r_bios.stdout + fx.calls() + fx.history())
    # Downgrade back to TTCN19WW after promoting TTCN20WW fails closed even with confirm!
    (fx.state / "armed.json").unlink()
    fx.write_dmi(bios_version="TTCN19WW")
    (fx.tmp / "calls.log").write_text("")
    r_dg = fx.run_ctl(
        ["--confirm-firmware-adaptation", "firmware-check", "--json"],
        OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 100000),
        OMAFAZE_CONFIRM_FIRMWARE_ADAPTATION="YES-CONFIRM-FIRMWARE-ADAPTATION",
    )
    t("fw: downgraded BIOS TTCN19WW refused even with operator confirm",
      r_dg.returncode == 0 and '"reason": "bios-downgrade"' in r_dg.stdout
      and not fx.calls("coordinator promote-firmware-policy")
      and not fx.calls("recovery-asm"),
      r_dg.stdout + fx.calls())
    fx.cleanup()

    # 23d. DMI mismatch, baseline downgrade, and unexplained PCR drift fail closed.
    for _lbl, _mutate, _exp_event, _exp_reason in (
        ("DMI vendor mismatch",
         lambda f: f.write_dmi(sys_vendor="DELL", bios_version="TTCN19WW"),
         "firmware-version-changed", "sys_vendor-mismatch"),
        ("DMI product mismatch",
         lambda f: f.write_dmi(product_name="ThinkPad X1", bios_version="TTCN19WW"),
         "firmware-version-changed", "product_name-mismatch"),
        ("BIOS downgrade below TTCN19WW",
         lambda f: f.write_dmi(bios_version="TTCN18WW"),
         "firmware-version-changed", "bios-downgrade"),
        ("unexplained PCR 0/2/7 drift",
         lambda f: f.write_pcrs({"0": "aa" * 32, "2": "bb" * 32, "7": "cc" * 32}),
         "pcr-drift", "unexplained-pcr-drift"),
        ("dbx shrunk/empty",
         lambda f: (f.write_dbx(b""), f.write_pcrs({"7": "88" * 32})),
         "dbx-changed", "dbx-shrunk-or-missing"),
        ("dbx changed with unexpected PCR 0 drift",
         lambda f: (f.write_dbx(b"tampered-dbx"), f.write_pcrs({"0": "de" * 32, "7": "88" * 32})),
         "pcr-drift", "unexplained-pcr-drift"),
    ):
        fx = Fixture()
        _fw_idle_setup(fx)
        fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
        _mutate(fx)
        fx.write_recovery_uki()
        fx.boot_id_file.write_text(BOOT_NEW + "\n")
        (fx.tmp / "calls.log").write_text("")
        r_bad = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180))
        _st_bad = json.loads(fx.run_ctl(["status", "--json"]).stdout)
        t("fw fail-closed (%s)" % _lbl,
          r_bad.returncode == 0
          and _st_bad.get("firmware_event") == _exp_event
          and ('"reason": "%s"' % _exp_reason) in r_bad.stdout
          and not fx.calls("coordinator promote-firmware-policy")
          and not fx.calls("recovery-asm")
          and not fx.calls("sync deploy-transition"),
          r_bad.stdout + fx.calls() + json.dumps(_st_bad))
        fx.cleanup()

    # 23e. Unexplained PCR drift adapts ONLY with explicit confirm flag + env gate.
    fx = Fixture()
    _fw_idle_setup(fx)
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    fx.write_pcrs({"7": "cc" * 32, "11": "99" * 32})
    fx.write_recovery_uki()
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    r_no_env = fx.run_ctl(["--confirm-firmware-adaptation", "firmware-check", "--json"],
                          OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180))
    t("fw: --confirm-firmware-adaptation without env gate refuses",
      r_no_env.returncode == 0 and '"reason": "missing-confirm-env-gate"' in r_no_env.stdout
      and not fx.calls("recovery-asm"),
      r_no_env.stdout)
    r_ok_cf = fx.run_ctl(
        ["--confirm-firmware-adaptation", "firmware-check", "--json"],
        OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180),
        OMAFAZE_CONFIRM_FIRMWARE_ADAPTATION="YES-CONFIRM-FIRMWARE-ADAPTATION",
    )
    t("fw: explicit operator confirm + env gate allows PCR drift re-seal",
      r_ok_cf.returncode == 0 and '"action": "firmware-adapted"' in r_ok_cf.stdout
      and bool(fx.calls("recovery-asm")),
      r_ok_cf.stdout + fx.calls())
    fx.cleanup()

    # 23f. 30-day global rate limit caps adaptations (4 max) and blocks history tampering.
    fx = Fixture()
    _fw_idle_setup(fx)
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    fx.write_pcrs({"7": "cc" * 32, "11": "99" * 32})
    fx.write_recovery_uki()
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    (fx.state / "firmware-adapt-state.json").write_text(json.dumps({
        "schema_version": 1,
        "adaptations": [
            {"ts_epoch": _fw_t0 - (i + 2) * 86400, "kind": "dbx", "target": "v%d" % i}
            for i in range(4)
        ],
        "failed_keys": [],
    }))
    r_win = fx.run_ctl(
        ["--confirm-firmware-adaptation", "firmware-check", "--json"],
        OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180),
        OMAFAZE_CONFIRM_FIRMWARE_ADAPTATION="YES-CONFIRM-FIRMWARE-ADAPTATION",
    )
    t("fw: 30d window cap blocks 5th adaptation even with operator confirm",
      r_win.returncode == 0 and '"reason": "rate-limited-window"' in r_win.stdout
      and not fx.calls("recovery-asm"),
      r_win.stdout)
    # Deleting firmware-adapt-state.json cannot bypass history.jsonl rate limit.
    (fx.state / "firmware-adapt-state.json").unlink()
    with open(fx.state / "history.jsonl", "a") as fh:
        for i in range(4):
            fh.write(json.dumps({
                "ts": _iso(_fw_t0 - (i + 2) * 86400),
                "event": "dbx-adapted",
                "kind": "dbx",
                "boot_id": BOOT_OLD,
            }) + "\n")
    r_hist_win = fx.run_ctl(
        ["--confirm-firmware-adaptation", "firmware-check", "--json"],
        OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180),
        OMAFAZE_CONFIRM_FIRMWARE_ADAPTATION="YES-CONFIRM-FIRMWARE-ADAPTATION",
    )
    t("fw: history.jsonl backs up 30d rate-limit when state file deleted",
      r_hist_win.returncode == 0 and '"reason": "rate-limited-window"' in r_hist_win.stdout
      and not fx.calls("recovery-asm"),
      r_hist_win.stdout)
    fx.cleanup()

    # 23g. Normal kernel UKI update (PCR 4 + uki_sha256 change together) is NOT pcr-drift.
    fx = Fixture()
    _fw_idle_setup(fx)
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    fx.write_bootctl("omafaze-%s.efi" % CAND)
    (fx.boot / "loader" / "loader.conf").write_text("default omafaze-%s.efi\n" % CAND)
    fx.write_pcrs({"4": "55" * 32})
    r_kern = fx.run_ctl(["status", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    t("fw: normal kernel UKI update (PCR 4 + UKI hash) reports baseline-stale (not pcr-drift)",
      r_kern.returncode == 0
      and json.loads(r_kern.stdout).get("firmware_event") == "baseline-stale",
      r_kern.stdout)
    fx.cleanup()

    # 23h. Attended mode only classifies and warns; never promotes or re-seals.
    fx = Fixture()
    _fw_idle_setup(fx)
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    fx.write_config(mode="attended", debits=50)
    fx.write_dmi(bios_version="TTCN20WW")
    fx.write_pcrs({"0": "01" * 32, "7": "78" * 32})
    fx.write_recovery_uki()
    r_att = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    t("fw: attended mode classifies only, never promotes or re-seals",
      r_att.returncode == 0 and '"action": "classified-only"' in r_att.stdout
      and not (fx.etc / "firmware-policy.json").exists()
      and not fx.calls("recovery-asm"),
      r_att.stdout + fx.calls())
    fx.cleanup()

    # 23i. DBX mismatch vs expected_dbx_sha256, missing fwupd history, and TPM firmware update.
    fx = Fixture()
    _fw_idle_setup(fx)
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    fx.write_fwupd(
        devices={"Devices": [
            {"DeviceId": "dev-dbx", "Name": "UEFI dbx", "Plugin": "uefi_dbx", "Version": "20260707"},
        ]},
        updates={"Devices": [
            {"DeviceId": "dev-dbx", "Name": "UEFI dbx", "Plugin": "uefi_dbx", "Version": "20260707",
             "Releases": [{"Version": "20261101", "Checksum": ["aa" * 32],
                           "ExpectedDbxSha256": sha(b"expected-dbx")}]},
        ]},
    )
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 10))
    fx.write_dbx(b"wrong-dbx")
    fx.write_pcrs({"7": "88" * 32, "11": "99" * 32})
    fx.write_recovery_uki()
    r_mm = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 120))
    t("fw: dbx payload differing from expected_dbx_sha256 fails closed",
      r_mm.returncode == 0 and '"reason": "dbx-hash-mismatch"' in r_mm.stdout
      and not fx.calls("recovery-asm"),
      r_mm.stdout)
    fx.write_dbx(b"expected-dbx")
    r_nh = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 120))
    t("fw: dbx update without matching fwupd history fails closed",
      r_nh.returncode == 0 and '"reason": "fwupd-history-mismatch"' in r_nh.stdout
      and not fx.calls("recovery-asm"),
      r_nh.stdout)
    fx.cleanup()

    fx = Fixture()
    _fw_idle_setup(fx)
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    fx.write_fwupd(
        devices={"Devices": [
            {"DeviceId": "dev-tpm", "Name": "TPM", "Plugin": "tpm", "Version": "700.21.2.1380"},
        ]},
        updates={"Devices": [
            {"DeviceId": "dev-tpm", "Name": "TPM", "Plugin": "tpm", "Version": "700.21.2.1380",
             "Releases": [{"Version": "700.22.0.1400", "Checksum": ["cc" * 32]}]},
        ]},
    )
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 10))
    fx.write_pcrs({"0": "02" * 32, "2": "24" * 32, "7": "79" * 32, "11": "99" * 32})
    fx.write_recovery_uki()
    fx.write_fwupd(
        devices={"Devices": [
            {"DeviceId": "dev-tpm", "Name": "TPM", "Plugin": "tpm", "Version": "700.22.0.1400"},
        ]},
        history={"Devices": [
            {"DeviceId": "dev-tpm", "Name": "TPM", "Plugin": "tpm",
             "UpdateState": 2, "Version": "700.22.0.1400", "Modified": _fw_t0 + 120,
             "Releases": [{"Version": "700.22.0.1400", "Checksum": ["cc" * 32]}]},
        ]},
    )
    r_tpm = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180))
    t("fw: verified TPM firmware update classifies and re-seals cleanly",
      r_tpm.returncode == 0 and '"action": "firmware-adapted"' in r_tpm.stdout
      and '"target": "700.22.0.1400"' in r_tpm.stdout
      and bool(fx.calls("recovery-asm"))
      and not fx.calls("coordinator promote-firmware-policy"),
      r_tpm.stdout + fx.calls())
    fx.cleanup()

    # Load predictor & controller modules for exact CPIO parity and argv tests.
    def _load_mod(name, path):
        loader = importlib.machinery.SourceFileLoader(name, str(path))
        spec = importlib.util.spec_from_loader(name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod

    ctl_mod = _load_mod("omafaze_ar_mod", CTL)
    pred_mod = _load_mod("predict_pcr_mod", ROOT / "scripts" / "predict-physical-uki-pcr.py")

    def _cred_pcr12(pairs):
        if not pairs:
            return "00" * 32
        cpio = pred_mod.credentials_archive(pairs)
        return hashlib.sha256(bytes(32) + hashlib.sha256(cpio).digest()).hexdigest()

    # 24. Issue 1: recovery-auth-review.json validation and digest passing.
    case("Issue 1: assemble-authorize review digest verification")
    fx = Fixture()
    _fw_idle_setup(fx)
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    fx.write_pcrs({"7": "cc" * 32, "11": "99" * 32})
    rec_name, rec_sha = fx.write_recovery_uki()
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    # 24a. Dry-run must NOT print recovery UKI hash as authorize arg 4.
    r_dr = fx.run_ctl(
        ["--dry-run", "--confirm-firmware-adaptation", "firmware-check"],
        OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180),
        OMAFAZE_CONFIRM_FIRMWARE_ADAPTATION="YES-CONFIRM-FIRMWARE-ADAPTATION",
    )
    t("i1: dry-run explains review digest derivation without passing recovery UKI hash",
      r_dr.returncode == 0
      and "recovery-auth-review.json" in r_dr.stdout
      and "RECOVERY_REVIEW_SHA256" in r_dr.stdout
      and ("authorize " not in r_dr.stdout or rec_sha not in [
          ln.split()[-1] for ln in r_dr.stdout.splitlines() if "authorize " in ln
      ])
      and "<SHA256_OF_RECOVERY_AUTH_REVIEW_JSON>" in r_dr.stdout,
      r_dr.stdout + r_dr.stderr)
    # 24b. Live execution passes exact sha256(recovery-auth-review.json), != recovery UKI hash.
    (fx.tmp / "calls.log").write_text("")
    r_ok = fx.run_ctl(
        ["--confirm-firmware-adaptation", "firmware-check", "--json"],
        OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180),
        OMAFAZE_CONFIRM_FIRMWARE_ADAPTATION="YES-CONFIRM-FIRMWARE-ADAPTATION",
    )
    auth_lines = fx.calls("recovery-asm authorize")
    auth_arg4 = auth_lines[0].split()[4] if auth_lines else ""
    t("i1: live assemble-authorize passes verified review SHA-256 (not recovery UKI SHA-256)",
      r_ok.returncode == 0 and '"action": "firmware-adapted"' in r_ok.stdout
      and len(auth_arg4) == 64 and auth_arg4 != rec_sha
      and bool(fx.calls("sync deploy-transition")),
      r_ok.stdout + fx.calls() + fx.history())
    fx.cleanup()

    # 24c. Fail-closed on every tampered/missing/mismatched review condition.
    for _lbl, _ctrl, _exp_err in (
        ("missing RECOVERY_REVIEW_SHA256 stdout",
         {"rec_review_omit_stdout": True}, "review-digest-missing-or-ambiguous"),
        ("stdout digest disagrees with file",
         {"rec_review_tamper_stdout": True}, "review-digest-mismatch"),
        ("missing review JSON file",
         {"rec_review_missing": True}, "review-json-missing"),
        ("symlink review JSON file",
         {"rec_review_symlink": True}, "review-json-invalid"),
        ("malformed review JSON",
         {"rec_review_malformed": True}, "review-json-malformed"),
        ("wrong mode",
         {"rec_review_override": {"mode": "transition_unexpected_baseline"}}, "review-mode-mismatch"),
        ("non-null failed_transaction",
         {"rec_review_override": {"failed_transaction": {"phase": "awaiting_boot"}}}, "review-failed-tx-present"),
        ("wrong unseal_policy_ref",
         {"rec_review_override": {"unseal_policy_ref": [9] * 32}}, "review-domain-mismatch"),
        ("wrong recovery_uki_sha256",
         {"rec_review_override": {"recovery_uki_sha256": [8] * 32}}, "review-recovery-uki-mismatch"),
        ("wrong candidate_manifest",
         {"rec_review_override": {"candidate_manifest": [7] * 32}}, "review-candidate-manifest-mismatch"),
        ("wrong dbx_esl_sha256",
         {"rec_review_override": {"baseline": {"dbx_esl_sha256": [6] * 32}}}, "review-baseline-dbx_esl_sha256-mismatch"),
        ("unexpected credentials_bundle_sha256",
         {"rec_review_override": {"baseline": {"credentials_bundle_sha256": [5] * 32}}}, "review-credentials-bundle-mismatch"),
        ("wrong predecessor_generation",
         {"rec_review_override": {"predecessor_generation": 999}}, "review-generation-mismatch"),
    ):
        fx = Fixture()
        _fw_idle_setup(fx)
        fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
        fx.write_pcrs({"7": "cc" * 32, "11": "99" * 32})
        fx.write_recovery_uki()
        fx.boot_id_file.write_text(BOOT_NEW + "\n")
        fx.write_control(_ctrl)
        (fx.tmp / "calls.log").write_text("")
        r_bad = fx.run_ctl(
            ["--confirm-firmware-adaptation", "firmware-check", "--json"],
            OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180),
            OMAFAZE_CONFIRM_FIRMWARE_ADAPTATION="YES-CONFIRM-FIRMWARE-ADAPTATION",
        )
        t("i1 fail-closed (%s)" % _lbl,
          r_bad.returncode == 0
          and ('"reason": "%s"' % _exp_err) in r_bad.stdout
          and not fx.calls("recovery-asm authorize")
          and not fx.calls("sync deploy-transition"),
          r_bad.stdout + fx.calls() + fx.history())
        fx.cleanup()

    # 25. Issue 2: schema-3 boot-time auto-finalization boundaries.
    case("Issue 2: schema-3 auto-finalization boundaries")
    # 25a. Manual schema-3 idle_unexpected_baseline (NO armed.json!) auto-finalizes
    #      and updates firmware-baseline.json + syncs splash backup.
    fx = Fixture()
    _fw_idle_setup(fx)
    splash_bytes = b"background=#111111\nforeground=#eeeeee\naccent=#22aa22\nerror=#cc2222\n"
    creds_dir = fx.boot / "loader" / "credentials"
    creds_dir.mkdir(parents=True, exist_ok=True)
    (creds_dir / "omarchy-splash.cred").write_bytes(splash_bytes)
    splash_pcr12 = _cred_pcr12([("omarchy-splash.cred", splash_bytes)])
    fx.write_pcrs({"4": "55" * 32, "12": splash_pcr12})
    fx.write_dmi(bios_version="TTCN19WW")
    fx.write_status({"phase": "awaiting_boot", "anchor_position": "transition",
                     "phase_consistent": True, "schema": 3})
    fx.write_schema3_active(manifest=CAND, mode="idle_unexpected_baseline")
    assert not (fx.state / "armed.json").exists()
    fx.write_bootctl("omafaze-%s.efi" % CAND)
    fx.write_pending()
    (fx.boot / "EFI" / "Linux" / ("omafaze-%s.efi" % CAND)).write_bytes(CAND_BYTES)
    r_m3 = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 400))
    _bl_m3 = json.loads((fx.state / "firmware-baseline.json").read_text()) if (fx.state / "firmware-baseline.json").exists() else {}
    _bak_m3 = fx.state / "credentials-baseline" / "omarchy-splash.cred"
    t("i2: manual schema-3 idle_unexpected_baseline (no armed.json) auto-finalizes & syncs splash backup",
      r_m3.returncode == 0
      and bool(fx.calls("sync finalize-boot"))
      and '"source": "manual-schema-3"' in fx.history()
      and _bl_m3.get("uki_sha256") == CAND
      and _bl_m3.get("pcrs", {}).get("12") == splash_pcr12
      and _bl_m3.get("credentials", {}).get("files", {}).get("omarchy-splash.cred") == sha(splash_bytes)
      and _bak_m3.is_file() and _bak_m3.read_bytes() == splash_bytes,
      r_m3.stdout + r_m3.stderr + fx.calls() + fx.history())
    # Re-sealing back to absent omarchy-splash.cred removes stale backup.
    (creds_dir / "omarchy-splash.cred").unlink()
    fx.write_pcrs({"4": "55" * 32, "12": "00" * 32})
    fx.write_status({"phase": "awaiting_boot", "anchor_position": "transition",
                     "phase_consistent": True, "schema": 3})
    fx.write_schema3_active(manifest=CAND, mode="idle_unexpected_baseline")
    (fx.tmp / "calls.log").write_text("")
    r_m3_rm = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 500))
    _bl_rm = json.loads((fx.state / "firmware-baseline.json").read_text())
    t("i2: manual schema-3 finalize without splash cred removes stale backup",
      r_m3_rm.returncode == 0
      and bool(fx.calls("sync finalize-boot"))
      and _bl_rm.get("credentials", {}).get("files") == {}
      and _bl_rm.get("pcrs", {}).get("12") == "00" * 32
      and not _bak_m3.exists(),
      r_m3_rm.stdout + fx.calls() + fx.history())
    fx.cleanup()

    # 25b. Manual schema-3 fallback refuses auto-cancel.
    fx = Fixture()
    _fw_idle_setup(fx)
    rec_name, _ = fx.write_recovery_uki()
    (fx.boot / "loader" / "loader.conf").write_text("default %s\n" % rec_name)
    (fx.state / "pending-candidate").mkdir(parents=True, exist_ok=True)
    (fx.state / "pending-candidate" / "generation-receipt.json").write_text(json.dumps({
        "candidate_manifest_sha256": CAND,
        "previous_default_entry": rec_name,
    }))
    fx.write_status({"phase": "awaiting_boot", "anchor_position": "transition",
                     "phase_consistent": True, "schema": 3})
    fx.write_schema3_active(manifest=CAND, mode="idle_unexpected_baseline")
    fx.write_bootctl(rec_name)
    r_m3_fb = fx.run_ctl(["run"])
    t("i2: manual schema-3 fallback boot refuses auto-cancel",
      r_m3_fb.returncode == 0 and not fx.calls("sync cancel-transition")
      and '"reason": "schema-3-manual-only"' in fx.history(),
      fx.calls() + fx.history())
    fx.cleanup()

    # 25c. Armed schema-3 post-boot credential drift skips backup overwrite cleanly.
    fx = Fixture()
    _fw_idle_setup(fx)
    creds_dir = fx.boot / "loader" / "credentials"
    creds_dir.mkdir(parents=True, exist_ok=True)
    (creds_dir / "omarchy-splash.cred").write_bytes(b"post-boot-drifted")
    fx.write_pcrs({"4": "55" * 32, "12": "00" * 32})
    fx.write_status({"phase": "awaiting_boot", "anchor_position": "transition",
                     "phase_consistent": True, "schema": 3})
    fx.write_schema3_active(manifest=CAND, mode="idle_unexpected_baseline")
    (fx.state / "armed.json").write_text(json.dumps({
        "schema_version": 3, "adaptation_kind": "dbx", "manifest": CAND,
        "boot_id": BOOT_OLD, "previous_default_entry": "omafaze-%s.efi" % PRED,
        "new_dmi": {"sys_vendor": "LENOVO", "product_name": "83UR",
                    "bios_vendor": "LENOVO", "bios_version": "TTCN19WW"},
        "new_pcrs": {"0": "00" * 32, "2": "22" * 32, "4": "55" * 32,
                     "7": "77" * 32, "11": "11" * 32, "12": "00" * 32},
        "new_dbx_state": "present", "new_dbx_sha256": sha(b"dbx"),
        "new_credentials": {"state": "absent", "files": {},
                            "bundle_sha256": None, "predicted_pcr12": "00" * 32},
    }))
    fx.write_bootctl("omafaze-%s.efi" % CAND)
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    r_pb = fx.run_ctl(["run"])
    t("i2: armed schema-3 finalize skips splash backup when post-boot creds drifted",
      r_pb.returncode == 0 and bool(fx.calls("sync finalize-boot"))
      and '"event": "splash-backup-sync-skipped"' in fx.history()
      and not (fx.state / "credentials-baseline" / "omarchy-splash.cred").exists(),
      r_pb.stdout + fx.history())
    fx.cleanup()

    # 25d. Schema-3 auto-finalization refusals.
    for _lbl, _setup, _exp_reason in (
        ("inconsistent phase",
         lambda f: (f.write_status({"phase": "awaiting_boot", "anchor_position": "transition",
                                    "phase_consistent": False, "schema": 3}),
                    f.write_schema3_active(manifest=CAND)),
         "phase-inconsistent"),
        ("armed manifest mismatch",
         lambda f: (f.write_schema3_active(manifest=CAND),
                    (f.state / "armed.json").write_text(json.dumps({
                        "schema_version": 3, "manifest": PRED, "boot_id": BOOT_OLD}))),
         "armed-manifest-mismatch"),
        ("non-production unseal domain",
         lambda f: f.write_schema3_active(manifest=CAND, domain=[3] * 32),
         "schema-3-non-production-domain"),
        ("migration-ownership.json present",
         lambda f: f.write_schema3_active(manifest=CAND, migration_ownership=True),
         "schema-3-migration-ownership-present"),
        ("missing recovery-auth.json",
         lambda f: f.write_schema3_active(manifest=CAND, missing_ra=True),
         "schema-3-recovery-auth-missing"),
        ("corrupt recovery-auth.json",
         lambda f: f.write_schema3_active(manifest=CAND, corrupt_ra=True),
         "schema-3-recovery-auth-invalid"),
        ("recovery-auth candidate_manifest mismatch",
         lambda f: f.write_schema3_active(manifest=CAND, ra_manifest=PRED),
         "schema-3-recovery-auth-manifest-mismatch"),
        ("transition_unexpected_baseline kept manual",
         lambda f: f.write_schema3_active(manifest=CAND, mode="transition_unexpected_baseline",
                                          failed_tx={"phase": "awaiting_boot"}),
         "schema-3-failed-tx-manual"),
        ("transition_firmware_rejected kept manual",
         lambda f: f.write_schema3_active(manifest=CAND, mode="transition_firmware_rejected",
                                          failed_tx={"phase": "awaiting_boot"}),
         "schema-3-failed-tx-manual"),
        ("cancel_post_nv_drift kept manual",
         lambda f: f.write_schema3_active(manifest=CAND, mode="cancel_post_nv_drift",
                                          failed_tx={"phase": "awaiting_boot"}),
         "schema-3-failed-tx-manual"),
        ("idle_unexpected_baseline with non-null failed_transaction",
         lambda f: f.write_schema3_active(manifest=CAND, mode="idle_unexpected_baseline",
                                          failed_tx={"phase": "awaiting_boot"}),
         "schema-3-failed-tx-manual"),
    ):
        fx = Fixture()
        _fw_idle_setup(fx)
        fx.write_status({"phase": "awaiting_boot", "anchor_position": "transition",
                         "phase_consistent": True, "schema": 3})
        _setup(fx)
        fx.write_bootctl("omafaze-%s.efi" % CAND)
        (fx.tmp / "calls.log").write_text("")
        r_ref = fx.run_ctl(["run"])
        t("i2 refuse (%s)" % _lbl,
          r_ref.returncode == 0
          and not fx.calls("sync finalize-boot")
          and ('"reason": "%s"' % _exp_reason) in fx.history(),
          r_ref.stdout + fx.calls() + fx.history())
        fx.cleanup()

    # 26. Issue 3: --confirm-firmware-adaptation CLI forwarding / fail-closed rejection.
    case("Issue 3: --confirm-firmware-adaptation CLI handling")
    fx = Fixture()
    _fw_idle_setup(fx)
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    fx.write_pcrs({"7": "cc" * 32, "11": "99" * 32})
    fx.write_recovery_uki()
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    # 26a. run --confirm-firmware-adaptation without env gate -> missing-confirm-env-gate.
    r_run_ne = fx.run_ctl(["--confirm-firmware-adaptation", "run"],
                          OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180))
    t("i3: run --confirm-firmware-adaptation without env gate hits missing-confirm-env-gate",
      r_run_ne.returncode == 0
      and '"reason": "missing-confirm-env-gate"' in fx.history()
      and not fx.calls("recovery-asm"),
      r_run_ne.stdout + fx.history())
    # 26b. run --confirm-firmware-adaptation WITH env gate -> adapts cleanly.
    r_run_ok = fx.run_ctl(
        ["--confirm-firmware-adaptation", "run"],
        OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 180),
        OMAFAZE_CONFIRM_FIRMWARE_ADAPTATION="YES-CONFIRM-FIRMWARE-ADAPTATION",
    )
    t("i3: run --confirm-firmware-adaptation with env gate adapts PCR drift",
      r_run_ok.returncode == 0
      and '"event": "firmware-adapted"' in fx.history()
      and bool(fx.calls("recovery-asm authorize"))
      and bool(fx.calls("sync deploy-transition")),
      r_run_ok.stdout + fx.calls() + fx.history())
    # 26c. All unsupported subcommands fail closed with exit 2 (never silently drop!).
    for _cmd_args in (
        ["--confirm-firmware-adaptation", "firmware-snapshot"],
        ["--confirm-firmware-adaptation", "auto-stage"],
        ["--confirm-firmware-adaptation", "--retry", CAND, "run"],
        ["--confirm-firmware-adaptation", "rotate-budget"],
        ["--confirm-firmware-adaptation", "status"],
        ["--confirm-firmware-adaptation", "user-status"],
        ["--confirm-firmware-adaptation", "cred-check"],
        ["--confirm-firmware-adaptation", "cred-restore"],
        ["--confirm-firmware-adaptation", "recalibrate"],
        ["--confirm-firmware-adaptation", "unenroll", "--restore-stock"],
        ["--confirm-firmware-adaptation", "guard-pre-transaction"],
        ["--confirm-firmware-adaptation", "guard-pre-transaction-remove"],
    ):
        r_rej = fx.run_ctl(_cmd_args)
        t("i3: rejects --confirm-firmware-adaptation on %s" % " ".join(_cmd_args[1:]),
          r_rej.returncode == 2
          and "only supported with" in r_rej.stderr,
          "rc=%d stderr=%s" % (r_rej.returncode, r_rej.stderr))
    # 26d. Empty argv=[] in main() must not inherit sys.argv[1:].
    old_argv = sys.argv
    old_env = dict(os.environ)
    try:
        os.environ.update(fx.env())
        sys.argv = ["omafaze-auto-reconcile", "--confirm-firmware-adaptation", "status"]
        rc_empty = ctl_mod.main([])
    finally:
        sys.argv = old_argv
        os.environ.clear()
        os.environ.update(old_env)
    t("i3: main([]) ignores process sys.argv[1:]", rc_empty == 0, "rc=%d" % rc_empty)
    fx.cleanup()

    # 27. Issue 4: PCR 12 / omarchy-splash.cred drift, cred-check, cred-restore,
    #     recovery-mode PCR 4 disambiguation, diagnostics, and Edge Cases 1-4.
    case("Issue 4: ESP credentials PCR 12 & recovery diagnostics")
    # 27a. Exact CPIO byte parity with predict-physical-uki-pcr.py.
    _pairs = [
        ("z-last.cred", b"hello"),
        ("a-first.cred", b"background=#123456\n"),
    ]
    t("i4: _pack_credentials_cpio byte-matches predict-physical-uki-pcr.py",
      ctl_mod.Controller._pack_credentials_cpio(_pairs)
      == pred_mod.credentials_archive(_pairs))

    # 27b. Baseline WITH omarchy-splash.cred: alert-only default, cred-restore,
    #      deleted restore, opt-in auto-restore, and safety refusals.
    fx = Fixture()
    _fw_idle_setup(fx)
    creds_dir = fx.boot / "loader" / "credentials"
    creds_dir.mkdir(parents=True, exist_ok=True)
    orig_splash = b"background=#1a1b26\nforeground=#c0caf5\naccent=#a8cd76\nerror=#f7768e\n"
    new_splash = b"background=#000000\nforeground=#ffffff\naccent=#ff5500\nerror=#ff0000\n"
    (creds_dir / "omarchy-splash.cred").write_bytes(orig_splash)
    orig_pcr12 = _cred_pcr12([("omarchy-splash.cred", orig_splash)])
    new_pcr12 = _cred_pcr12([("omarchy-splash.cred", new_splash)])
    fx.write_pcrs({"12": orig_pcr12})
    r_bi = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    bak_file = fx.state / "credentials-baseline" / "omarchy-splash.cred"
    t("i4: initializes credentials baseline & 0600 backup when splash cred present",
      r_bi.returncode == 0
      and bak_file.is_file() and bak_file.read_bytes() == orig_splash
      and (bak_file.stat().st_mode & 0o777) == 0o600
      and json.loads((fx.state / "firmware-baseline.json").read_text()).get("pcrs", {}).get("12") == orig_pcr12,
      r_bi.stdout)
    # Theme switch modifies omarchy-splash.cred; default RESTORE_SPLASH_CRED=false alerts only.
    (creds_dir / "omarchy-splash.cred").write_bytes(new_splash)
    r_cc = fx.run_ctl(["cred-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 10))
    r_st_c = fx.run_ctl(["status", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 10))
    st_c = json.loads(r_st_c.stdout)
    r_st_txt = fx.run_ctl(["status"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 10))
    t("i4: default RESTORE_SPLASH_CRED=false alerts without modifying ESP",
      r_cc.returncode == 0 and json.loads(r_cc.stdout).get("action") == "alerted"
      and (creds_dir / "omarchy-splash.cred").read_bytes() == new_splash
      and st_c.get("firmware_event") == "esp-credentials-changed"
      and st_c.get("firmware_subkind") == "splash-only"
      and "12" in st_c.get("firmware_changed_pcrs", [])
      and "cred-restore" in r_st_txt.stdout
      and "ESP credentials changed" in fx.notify_calls(),
      r_cc.stdout + r_st_txt.stdout + fx.notify_calls())
    # cred-restore --dry-run leaves file untouched.
    r_cr_dr = fx.run_ctl(["--dry-run", "cred-restore", "--json"])
    t("i4: cred-restore --dry-run reports would-restore without ESP write",
      r_cr_dr.returncode == 0
      and json.loads(r_cr_dr.stdout).get("action") == "would-restore"
      and (creds_dir / "omarchy-splash.cred").read_bytes() == new_splash,
      r_cr_dr.stdout)
    # Live cred-restore restores exact baseline bytes with 0 NV debits.
    r_cr = fx.run_ctl(["cred-restore", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 20))
    r_cc_clean = fx.run_ctl(["cred-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 25))
    t("i4: cred-restore atomically restores modified omarchy-splash.cred (0 NV debits)",
      r_cr.returncode == 0
      and json.loads(r_cr.stdout).get("action") == "restored"
      and (creds_dir / "omarchy-splash.cred").read_bytes() == orig_splash
      and json.loads(r_cc_clean.stdout).get("drifted") is False,
      r_cr.stdout + r_cc_clean.stdout)
    # Deleted omarchy-splash.cred is also restored from backup.
    (creds_dir / "omarchy-splash.cred").unlink()
    r_cr_del = fx.run_ctl(["cred-restore", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 30))
    t("i4: cred-restore restores deleted omarchy-splash.cred from backup",
      r_cr_del.returncode == 0
      and json.loads(r_cr_del.stdout).get("action") == "restored"
      and (creds_dir / "omarchy-splash.cred").read_bytes() == orig_splash,
      r_cr_del.stdout)
    # RESTORE_SPLASH_CRED=true auto-restores silently on cred-check (0 notifications,
    # structured audit event still recorded in history.jsonl + stdout).
    fx.write_config(mode="unattended", debits=50, restore_splash_cred="true")
    (fx.tmp / "notify.calls").unlink(missing_ok=True)
    (creds_dir / "omarchy-splash.cred").write_bytes(new_splash)
    r_auto = fx.run_ctl(["cred-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 40))
    t("i4: RESTORE_SPLASH_CRED=true auto-restores silently with audit log",
      r_auto.returncode == 0
      and (creds_dir / "omarchy-splash.cred").read_bytes() == orig_splash
      and not fx.notify_calls()
      and "splash-cred-restored" in r_auto.stdout
      and '"event": "splash-cred-restored"' in fx.history(),
      r_auto.stdout + fx.notify_calls() + fx.history())
    # Refused auto-restore (corrupted backup) MUST still fire a critical notification.
    (fx.tmp / "notify.calls").unlink(missing_ok=True)
    (creds_dir / "omarchy-splash.cred").write_bytes(new_splash)
    bak_file.write_bytes(b"corrupted-backup")
    r_auto_ref = fx.run_ctl(["cred-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 45))
    t("i4: RESTORE_SPLASH_CRED=true refused auto-restore still sends critical alert",
      r_auto_ref.returncode == 0
      and json.loads(r_auto_ref.stdout).get("action") == "alerted"
      and "ESP credentials changed" in fx.notify_calls()
      and "notify-send -u critical" in fx.notify_calls()
      and '"event": "splash-cred-restore-refused"' in fx.history(),
      r_auto_ref.stdout + fx.notify_calls() + fx.history())
    # Safety refusals for cred-restore.
    (creds_dir / "omarchy-splash.cred").write_bytes(new_splash)
    bak_file.write_bytes(b"corrupted-backup")
    r_bak_bad = fx.run_ctl(["cred-restore", "--json"])
    t("i4: cred-restore refuses corrupted backup",
      r_bak_bad.returncode == 1
      and json.loads(r_bak_bad.stdout).get("action") == "splash-backup-hash-mismatch",
      r_bak_bad.stdout)
    bak_file.write_bytes(orig_splash)
    fx.write_pcrs({"12": new_pcr12})
    r_pcr_mm = fx.run_ctl(["cred-restore", "--json"])
    t("i4: cred-restore refuses when live PCR 12 differs from baseline",
      r_pcr_mm.returncode == 1
      and json.loads(r_pcr_mm.stdout).get("action") == "live-pcr12-mismatch",
      r_pcr_mm.stdout)
    fx.write_pcrs({"12": orig_pcr12})
    (creds_dir / "evil.cred").write_bytes(b"unexpected")
    r_extra = fx.run_ctl(["cred-restore", "--json"])
    t("i4: cred-restore refuses when unexpected extra .cred exists (and leaves it untouched)",
      r_extra.returncode == 1
      and json.loads(r_extra.stdout).get("action") == "non-splash-credentials-drift"
      and (creds_dir / "evil.cred").is_file(),
      r_extra.stdout)
    (creds_dir / "evil.cred").unlink()
    fx.write_recovery_uki()
    r_in_rec = fx.run_ctl(["cred-restore", "--json"])
    t("i4: cred-restore refuses in recovery boot",
      r_in_rec.returncode == 1
      and json.loads(r_in_rec.stdout).get("action") == "in-recovery-boot",
      r_in_rec.stdout)
    fx.cleanup()

    # 27c. Edge Case 1: Baseline WITHOUT omarchy-splash.cred (matches live host!).
    fx = Fixture()
    _fw_idle_setup(fx)
    r_abs_init = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    creds_dir = fx.boot / "loader" / "credentials"
    creds_dir.mkdir(parents=True, exist_ok=True)
    (creds_dir / "omarchy-splash.cred").write_bytes(new_splash)
    r_abs_cc = fx.run_ctl(["cred-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 10))
    t("i4-ec1: absent-baseline alerts when theme switch creates omarchy-splash.cred",
      r_abs_init.returncode == 0
      and r_abs_cc.returncode == 0
      and json.loads(r_abs_cc.stdout).get("action") == "alerted"
      and json.loads(r_abs_cc.stdout).get("diff", {}).get("splash_only") is True
      and (creds_dir / "omarchy-splash.cred").is_file(),
      r_abs_cc.stdout)
    r_abs_rm = fx.run_ctl(["cred-restore", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 20))
    t("i4-ec1: cred-restore unlinks created omarchy-splash.cred when absent in baseline",
      r_abs_rm.returncode == 0
      and json.loads(r_abs_rm.stdout).get("action") == "removed"
      and not (creds_dir / "omarchy-splash.cred").exists(),
      r_abs_rm.stdout)
    # Opt-in RESTORE_SPLASH_CRED=true also silently auto-unlinks created omarchy-splash.cred.
    fx.write_config(mode="unattended", debits=50, restore_splash_cred="true")
    (fx.tmp / "notify.calls").unlink(missing_ok=True)
    (creds_dir / "omarchy-splash.cred").write_bytes(new_splash)
    r_abs_auto = fx.run_ctl(["cred-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 30))
    t("i4-ec1: RESTORE_SPLASH_CRED=true auto-unlinks silently with audit log",
      r_abs_auto.returncode == 0
      and not (creds_dir / "omarchy-splash.cred").exists()
      and not fx.notify_calls()
      and "splash-cred-restored" in r_abs_auto.stdout
      and '"action": "removed"' in fx.history(),
      r_abs_auto.stdout + fx.notify_calls() + fx.history())
    # Extra .cred or non-regular entry refuses unlink/restore and fires critical alert.
    (fx.tmp / "notify.calls").unlink(missing_ok=True)
    (creds_dir / "omarchy-splash.cred").write_bytes(new_splash)
    (creds_dir / "rogue.cred").write_bytes(b"bad")
    r_abs_rogue = fx.run_ctl(["cred-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 40))
    t("i4-ec1: extra .cred prevents auto-unlink and triggers critical alert",
      r_abs_rogue.returncode == 0
      and json.loads(r_abs_rogue.stdout).get("action") == "alerted"
      and "notify-send -u critical" in fx.notify_calls()
      and (creds_dir / "omarchy-splash.cred").is_file()
      and (creds_dir / "rogue.cred").is_file(),
      r_abs_rogue.stdout + fx.notify_calls())
    fx.cleanup()

    # 27d. Edge Case 4: atomic-write settle ignores transient .omarchy-splash.cred.*
    #      temp file, but still alerts on persistent leftovers or junk files.
    fx = Fixture()
    _fw_idle_setup(fx)
    creds_dir = fx.boot / "loader" / "credentials"
    creds_dir.mkdir(parents=True, exist_ok=True)
    (creds_dir / "omarchy-splash.cred").write_bytes(orig_splash)
    fx.write_pcrs({"12": orig_pcr12})
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    tmp_cred = creds_dir / ".omarchy-splash.cred.Ab12Cd34"
    tmp_cred.write_bytes(orig_splash)

    def _finish_rename():
        time.sleep(0.2)
        if tmp_cred.exists():
            os.replace(tmp_cred, creds_dir / "omarchy-splash.cred")

    th = threading.Thread(target=_finish_rename, daemon=True)
    th.start()
    r_settle = fx.run_ctl(["cred-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 10))
    th.join(timeout=2)
    t("i4-ec4: transient .omarchy-splash.cred.* temp file settles without false alert",
      r_settle.returncode == 0
      and json.loads(r_settle.stdout).get("drifted") is False,
      r_settle.stdout)
    # Persistent leftover temp file MUST still alert.
    tmp_cred.write_bytes(b"stale")
    r_stale_tmp = fx.run_ctl(["cred-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 20))
    t("i4-ec4: persistent leftover temp file alerts as unexpected entry",
      r_stale_tmp.returncode == 0
      and json.loads(r_stale_tmp.stdout).get("action") == "alerted"
      and ".omarchy-splash.cred.Ab12Cd34" in json.loads(r_stale_tmp.stdout).get("diff", {}).get("unexpected", []),
      r_stale_tmp.stdout)
    fx.cleanup()

    # 27e. Edge Case 3: Legacy pre-PCR12 baseline backfill (no false alert when clean;
    #      refuses backfill when live PCR 12 already drifted).
    fx = Fixture()
    _fw_idle_setup(fx)
    creds_dir = fx.boot / "loader" / "credentials"
    creds_dir.mkdir(parents=True, exist_ok=True)
    (creds_dir / "omarchy-splash.cred").write_bytes(orig_splash)
    fx.write_pcrs({"12": orig_pcr12})
    (fx.state / "firmware-baseline.json").write_text(json.dumps({
        "schema_version": 1,
        "recorded_at": _iso(_fw_t0),
        "recorded_epoch_secs": _fw_t0,
        "boot_id": BOOT_OLD,
        "dmi": {"sys_vendor": "LENOVO", "product_name": "83UR",
                "bios_vendor": "LENOVO", "bios_version": "TTCN19WW"},
        "pcrs": {"0": "00" * 32, "2": "22" * 32, "4": "44" * 32,
                 "7": "77" * 32, "11": "11" * 32},
        "dbx_state": "present",
        "dbx_sha256": sha(b"old-dbx-esl-payload"),
        "uki_sha256": PRED,
    }))
    r_bf = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 10))
    _bl_bf = json.loads((fx.state / "firmware-baseline.json").read_text())
    t("i4-ec3: legacy baseline backfills PCR 12 & splash backup without false alert",
      r_bf.returncode == 0
      and json.loads(r_bf.stdout).get("action") == "baseline-backfilled"
      and _bl_bf.get("pcrs", {}).get("12") == orig_pcr12
      and (fx.state / "credentials-baseline" / "omarchy-splash.cred").read_bytes() == orig_splash
      and "esp-credentials-changed" not in fx.history(),
      r_bf.stdout + fx.history())
    # Legacy baseline with live PCR 12 != predicted PCR 12 must NOT silently backfill.
    (fx.state / "firmware-baseline.json").write_text(json.dumps({
        "schema_version": 1, "recorded_at": _iso(_fw_t0), "recorded_epoch_secs": _fw_t0,
        "boot_id": BOOT_OLD,
        "dmi": {"sys_vendor": "LENOVO", "product_name": "83UR",
                "bios_vendor": "LENOVO", "bios_version": "TTCN19WW"},
        "pcrs": {"0": "00" * 32, "2": "22" * 32, "4": "44" * 32,
                 "7": "77" * 32, "11": "11" * 32},
        "dbx_state": "present", "dbx_sha256": sha(b"old-dbx-esl-payload"), "uki_sha256": PRED,
    }))
    (creds_dir / "omarchy-splash.cred").write_bytes(new_splash)
    r_bf_bad = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 20))
    t("i4-ec3: legacy baseline refuses silent backfill when credentials already drifted",
      r_bf_bad.returncode == 0
      and json.loads(r_bf_bad.stdout).get("event") == "esp-credentials-changed"
      and json.loads(r_bf_bad.stdout).get("reason") == "esp-credentials-drift",
      r_bf_bad.stdout)
    fx.cleanup()

    # 27f. Edge Case 2 + Recovery diagnostics + omafaze-diagnostics.txt parsing.
    fx = Fixture()
    _fw_idle_setup(fx)
    fx.run_ctl(["firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0))
    creds_dir = fx.boot / "loader" / "credentials"
    creds_dir.mkdir(parents=True, exist_ok=True)
    (creds_dir / "omarchy-splash.cred").write_bytes(new_splash)
    fx.write_pcrs({"4": "99" * 32, "11": "99" * 32, "12": new_pcr12})
    rec_name, _ = fx.write_recovery_uki()
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    (fx.boot / "loader" / "omafaze-diagnostics.txt").write_text(
        "diag boot_id=12345678-aaaa-bbbb-cccc-dddddddddddd stage=early-unlock "
        "reason=early-unlock.failed.code=approval-tuple-mismatch fallback=%s "
        "esp=present pcr_phase=postclosure pcr4=%s pcr7=%s pcr11=%s pcr12=%s\n"
        % (rec_name, "44" * 32, "77" * 32, "11" * 32, new_pcr12)
    )
    r_rec_st = fx.run_ctl(["status", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    rec_st = json.loads(r_rec_st.stdout)
    r_rec_txt = fx.run_ctl(["status"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    t("i4: recovery diagnostics separate expected PCR 4 from PCR 12 & parse diagnostics.txt",
      r_rec_st.returncode == 0
      and rec_st.get("firmware_event") == "esp-credentials-changed"
      and rec_st.get("firmware_changed_pcrs") == ["12"]
      and rec_st.get("recovery_pcr4_expected") is True
      and rec_st.get("last_diagnostic", {}).get("code") == "approval-tuple-mismatch"
      and rec_st.get("last_diagnostic", {}).get("drifted_pcrs_vs_baseline") == ["12"]
      and "expected in recovery UKI boot" in r_rec_txt.stdout
      and "approval-tuple-mismatch" in r_rec_txt.stdout
      and "drifted PCRs vs baseline: 12" in r_rec_txt.stdout,
      r_rec_st.stdout + r_rec_txt.stdout)
    # Without operator confirm, esp-credentials-changed refuses re-seal.
    r_cr_ref = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    t("i4-ec2: esp-credentials-changed refuses re-seal without confirm gate",
      r_cr_ref.returncode == 0
      and json.loads(r_cr_ref.stdout).get("reason") == "esp-credentials-drift"
      and not fx.calls("recovery-asm"),
      r_cr_ref.stdout)
    # With --confirm-firmware-adaptation + env gate in recovery, re-seal succeeds!
    r_cr_ad = fx.run_ctl(
        ["--confirm-firmware-adaptation", "firmware-check", "--json"],
        OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60),
        OMAFAZE_CONFIRM_FIRMWARE_ADAPTATION="YES-CONFIRM-FIRMWARE-ADAPTATION",
    )
    t("i4-ec2: esp-credentials-changed re-seals cleanly with operator confirm + env gate",
      r_cr_ad.returncode == 0
      and json.loads(r_cr_ad.stdout).get("action") == "firmware-adapted"
      and json.loads(r_cr_ad.stdout).get("target") == "credentials-confirmed"
      and bool(fx.calls("recovery-asm authorize"))
      and bool(fx.calls("sync deploy-transition")),
      r_cr_ad.stdout + fx.calls() + fx.history())
    fx.cleanup()

    # 28. Post-manual-finalize stale baseline reconciliation & Last failure noise filter.
    case("baseline-stale reconciliation & healthy status cleanup")
    def _stale_live_setup(fx, gen=26, uki=CAND, baseline_uki=PRED,
                          baseline_gen=None, baseline_pcr12="2d" * 32,
                          with_stale_bak=True, live_pcr12_override=None,
                          loader_uki=None, with_diag=True):
        _fw_idle_setup(fx, debits=54)
        # Update ledger generation to simulate post-recovery finalization.
        led_p = fx.state / "issuer" / "issuer-attempt.json"
        led = json.loads(led_p.read_text())
        led["generation"] = gen
        led["nv_debits"] = 54
        led_p.write_text(json.dumps(led))
        (fx.boot / "EFI" / "Linux" / ("omafaze-%s.efi" % uki)).write_bytes(CAND_BYTES)
        use_loader = loader_uki or uki
        (fx.boot / "loader" / "loader.conf").write_text("default omafaze-%s.efi\n" % use_loader)
        fx.write_bootctl("omafaze-%s.efi" % uki)
        cdir = fx.boot / "loader" / "credentials"
        cdir.mkdir(parents=True, exist_ok=True)
        for old_f in list(cdir.iterdir()):
            old_f.unlink()
        pair_a = ("nvpcr-anchor.test.cred", b"anchor-cred-data")
        pair_b = ("pcrlock.omafaze-prototype.cred", b"pcrlock-cred-data")
        (cdir / pair_a[0]).write_bytes(pair_a[1])
        (cdir / pair_b[0]).write_bytes(pair_b[1])
        want_pcr12 = _cred_pcr12([pair_a, pair_b])
        fx.write_pcrs({
            "4": "55" * 32,
            "12": want_pcr12 if live_pcr12_override is None else live_pcr12_override,
        })
        bl = {
            "schema_version": 1,
            "recorded_at": _iso(_fw_t0),
            "recorded_epoch_secs": _fw_t0,
            "boot_id": BOOT_OLD,
            "dmi": {"sys_vendor": "LENOVO", "product_name": "83UR",
                    "bios_vendor": "LENOVO", "bios_version": "TTCN19WW"},
            "pcrs": {"0": "00" * 32, "2": "22" * 32, "4": "44" * 32,
                     "7": "77" * 32, "11": "11" * 32, "12": baseline_pcr12},
            "dbx_state": "present",
            "dbx_sha256": sha(b"old-dbx-esl-payload"),
            "uki_sha256": baseline_uki,
        }
        if baseline_gen is not None:
            bl["generation"] = baseline_gen
        (fx.state / "firmware-baseline.json").write_text(json.dumps(bl))
        if with_stale_bak:
            bdir = fx.state / "credentials-baseline"
            bdir.mkdir(parents=True, exist_ok=True)
            (bdir / "omarchy-splash.cred").write_bytes(b"stale-splash")
        if with_diag:
            (fx.boot / "loader" / "omafaze-diagnostics.txt").write_text(
                "diag boot_id=deadbeef-0000-0000-0000-000000000000 stage=early-unlock "
                "reason=early-unlock.failed.code=approval-tuple-mismatch "
                "fallback=omafaze-recovery-%s.efi esp=present pcr_phase=postclosure "
                "pcr4=%s pcr7=%s pcr11=%s pcr12=%s\n"
                % ("a" * 64, "44" * 32, "77" * 32, "11" * 32, want_pcr12)
            )
        return want_pcr12

    # 28a. status reports non-alarm baseline-stale, hides historical Last failure in text
    #      (while retaining last_diagnostic in JSON), and --dry-run does not mutate.
    fx = Fixture()
    want_p12 = _stale_live_setup(fx)
    bl_before = (fx.state / "firmware-baseline.json").read_text()
    r_st_j = fx.run_ctl(["status", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    st_j = json.loads(r_st_j.stdout)
    r_st_t = fx.run_ctl(["status"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    t("s28: status reports baseline-stale (not esp-credentials-changed) & hides historical Last failure",
      r_st_j.returncode == 0
      and st_j.get("firmware_event") == "baseline-stale"
      and st_j.get("firmware_stale_info", {}).get("new_generation") == 26
      and st_j.get("last_diagnostic", {}).get("code") == "approval-tuple-mismatch"
      and "baseline-stale" in r_st_t.stdout
      and "firmware-check" in r_st_t.stdout
      and "Changed PCRs:" not in r_st_t.stdout
      and "DRIFT" not in r_st_t.stdout
      and "Last failure:" not in r_st_t.stdout
      and "matches live PCR 12" in r_st_t.stdout,
      r_st_j.stdout + r_st_t.stdout)
    (fx.tmp / "calls.log").write_text("")
    r_dr_bs = fx.run_ctl(["--dry-run", "firmware-check"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    t("s28: --dry-run firmware-check previews baseline refresh without writing",
      r_dr_bs.returncode == 0
      and "would verify finalized boot" in r_dr_bs.stdout
      and "0 NV debits" in r_dr_bs.stdout
      and (fx.state / "firmware-baseline.json").read_text() == bl_before
      and (fx.state / "credentials-baseline" / "omarchy-splash.cred").is_file()
      and not fx.calls("evidence"),
      r_dr_bs.stdout + fx.calls())
    # Live firmware-check verifies evidence, refreshes baseline (incl. generation + creds),
    # prunes stale splash backup, logs firmware-baseline-refreshed, no critical alert.
    (fx.tmp / "calls.log").write_text("")
    r_ref = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 70))
    bl_new = json.loads((fx.state / "firmware-baseline.json").read_text())
    r_st_ok_t = fx.run_ctl(["status"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 80))
    r_st_ok_j = fx.run_ctl(["status", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 80))
    t("s28: live firmware-check refreshes stale baseline, records generation, prunes stale backup",
      r_ref.returncode == 0
      and json.loads(r_ref.stdout).get("action") == "baseline-refreshed"
      and json.loads(r_ref.stdout).get("reason") == "post-manual-finalize"
      and bool(fx.calls("evidence"))
      and bl_new.get("uki_sha256") == CAND
      and bl_new.get("generation") == 26
      and bl_new.get("pcrs", {}).get("12") == want_p12
      and set((bl_new.get("credentials") or {}).get("files", {}).keys()) == {
          "nvpcr-anchor.test.cred", "pcrlock.omafaze-prototype.cred"}
      and not (fx.state / "credentials-baseline" / "omarchy-splash.cred").exists()
      and '"event": "firmware-baseline-refreshed"' in fx.history()
      and "ESP credentials changed" not in fx.notify_calls()
      and json.loads(r_st_ok_j.stdout).get("firmware_event") == "ok"
      and json.loads(r_st_ok_j.stdout).get("last_diagnostic", {}).get("code") == "approval-tuple-mismatch"
      and "Last failure:" not in r_st_ok_t.stdout,
      r_ref.stdout + fx.calls() + fx.history() + r_st_ok_t.stdout)
    fx.cleanup()

    # 28b. run also refreshes baseline-stale when generation strictly increases on same UKI.
    fx = Fixture()
    _stale_live_setup(fx, uki=CAND, baseline_uki=CAND, baseline_gen=25, gen=26)
    r_run_ref = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 90))
    bl_g = json.loads((fx.state / "firmware-baseline.json").read_text())
    t("s28: run refreshes stale baseline when generation increased on same UKI",
      r_run_ref.returncode == 0
      and bl_g.get("generation") == 26
      and '"event": "firmware-baseline-refreshed"' in fx.history(),
      r_run_ref.stdout + fx.history())
    fx.cleanup()

    # 28c. Fail-closed: post-boot credential tampering (esp_credentials_pcr12 != live PCR 12)
    #      NEVER classifies as baseline-stale.
    fx = Fixture()
    _stale_live_setup(fx, live_pcr12_override="aa" * 32)
    r_tamper = fx.run_ctl(["status", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    r_tamper_fc = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    t("s28 fail-closed: post-boot credential mismatch never treated as baseline-stale",
      json.loads(r_tamper.stdout).get("firmware_event") == "esp-credentials-changed"
      and json.loads(r_tamper_fc.stdout).get("reason") == "esp-credentials-drift"
      and json.loads((fx.state / "firmware-baseline.json").read_text()).get("uki_sha256") == PRED,
      r_tamper.stdout + r_tamper_fc.stdout)
    fx.cleanup()

    # 28d. Fail-closed: same UKI & no newer generation with drifted PCR 12 or PCR 7.
    fx = Fixture()
    _stale_live_setup(fx, uki=CAND, baseline_uki=CAND, baseline_gen=26, gen=26,
                      baseline_pcr12="2d" * 32)
    fx.write_pcrs({"4": "44" * 32, "12": _cred_pcr12([
        ("nvpcr-anchor.test.cred", b"anchor-cred-data"),
        ("pcrlock.omafaze-prototype.cred", b"pcrlock-cred-data"),
    ])})
    r_same_p12 = fx.run_ctl(["status", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    t("s28 fail-closed: same UKI & generation with PCR 12 drift alerts as esp-credentials-changed",
      json.loads(r_same_p12.stdout).get("firmware_event") == "esp-credentials-changed",
      r_same_p12.stdout)
    fx.write_pcrs({"7": "99" * 32})
    r_same_p7 = fx.run_ctl(["status", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    t("s28 fail-closed: same UKI & generation with PCR 7 drift alerts as pcr-drift",
      json.loads(r_same_p7.stdout).get("firmware_event") == "pcr-drift",
      r_same_p7.stdout)
    fx.cleanup()

    # 28e. Fail-closed: failed finalized-boot evidence or unhealthy LUKS refuses refresh.
    fx = Fixture()
    _stale_live_setup(fx)
    fx.write_control({"evidence_ok": False})
    r_ev_fail = fx.run_ctl(["firmware-check", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    t("s28 fail-closed: failing evidence refuses stale baseline refresh",
      r_ev_fail.returncode == 0
      and json.loads(r_ev_fail.stdout).get("reason") == "finalized-boot-evidence-failed"
      and json.loads((fx.state / "firmware-baseline.json").read_text()).get("uki_sha256") == PRED
      and (fx.state / "credentials-baseline" / "omarchy-splash.cred").is_file(),
      r_ev_fail.stdout)
    fx.write_control({"evidence_ok": True})
    r_luks_fail = fx.run_ctl(["firmware-check", "--json"],
                             OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60),
                             OMAFAZE_AR_LUKS_HEALTHY="0")
    t("s28 fail-closed: unhealthy LUKS root refuses stale baseline refresh",
      r_luks_fail.returncode == 0
      and json.loads(r_luks_fail.stdout).get("reason") == "unhealthy-luks-root"
      and json.loads((fx.state / "firmware-baseline.json").read_text()).get("uki_sha256") == PRED,
      r_luks_fail.stdout)
    fx.cleanup()

    # 28f. Fail-closed: running UKI != loader.conf persistent default never treated as baseline-stale.
    fx = Fixture()
    _stale_live_setup(fx, uki=CAND, loader_uki=PRED)
    r_nm = fx.run_ctl(["status", "--json"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 60))
    t("s28 fail-closed: running UKI != persistent default never treated as baseline-stale",
      json.loads(r_nm.stdout).get("firmware_event") == "esp-credentials-changed",
      r_nm.stdout)
    fx.cleanup()

    # 29. Task 2: status surfaces missing recovery kernel modules cleanly (non-alarm).
    case("status missing recovery kernel modules visibility")
    fx = Fixture()
    _fw_idle_setup(fx)
    fake_rm = fx.tmp / "fake-rm"
    fake_rm.write_text(
        "#!/usr/bin/env python3\nimport json, os, sys\n"
        "if os.environ.get('FAKE_RM_AVAIL') == '1':\n"
        "  print(json.dumps({'recovery_kver':'7.3.6-17-omarchy','available':True,'source':'preserved','backfill_hint':None}))\n"
        "else:\n"
        "  print(json.dumps({'recovery_kver':'7.3.6-17-omarchy','available':False,'source':'missing',"
        "'backfill_hint':'Backfill with sudo /usr/lib/omafaze-disk/scripts/omafaze-recovery-modules backfill --pkg <pkg>'}))\n"
    )
    fake_rm.chmod(0o755)
    r_rm_miss = fx.run_ctl(["status"], OMAFAZE_AR_RECOVERY_MODULES_BIN=str(fake_rm), FAKE_RM_AVAIL="0")
    r_rm_miss_j = fx.run_ctl(["status", "--json"], OMAFAZE_AR_RECOVERY_MODULES_BIN=str(fake_rm), FAKE_RM_AVAIL="0")
    r_rm_ok = fx.run_ctl(["status"], OMAFAZE_AR_RECOVERY_MODULES_BIN=str(fake_rm), FAKE_RM_AVAIL="1")
    t("t2: status shows non-alarm Recovery mods MISSING line + backfill hint when absent",
      r_rm_miss.returncode == 0
      and "Recovery mods: MISSING for 7.3.6-17-omarchy" in r_rm_miss.stdout
      and "omafaze-recovery-modules backfill --pkg" in r_rm_miss.stdout
      and json.loads(r_rm_miss_j.stdout).get("recovery_modules", {}).get("available") is False
      and "Recovery mods:" not in r_rm_ok.stdout,
      r_rm_miss.stdout + r_rm_ok.stdout)
    fx.cleanup()

    # 30. Audit AUD-02: OMAFAZE_AR_* overrides ignored without opt-in gate.
    case("AUD-02 ungated env overrides ignored")
    import importlib.util as _ilu
    from importlib.machinery import SourceFileLoader as _SFL
    _loader = _SFL("omafaze_ar_mod", str(CTL))
    _spec = _ilu.spec_from_loader("omafaze_ar_mod", _loader)
    _ar = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_ar)
    _saved_env = dict(os.environ)
    try:
        os.environ.pop("OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES", None)
        os.environ["OMAFAZE_AR_STATE_DIR"] = "/tmp/evil-state"
        os.environ["OMAFAZE_AR_BOOT_DIR"] = "/tmp/evil-boot"
        os.environ["OMAFAZE_AR_EFIVARS_DIR"] = "/tmp/evil-efivars"
        os.environ["OMAFAZE_AR_DISK_BIN"] = "/tmp/evil-disk"
        os.environ["OMAFAZE_AR_SYNC_BIN"] = "/tmp/evil-sync"
        os.environ["OMAFAZE_AR_BOOTCTL"] = "/tmp/evil-bootctl"
        _cfg = _ar.Config()
        _ctl = _ar.Controller(_cfg, dry_run=True)
        t("AUD-02: state/boot/efivars/bin overrides ignored without opt-in",
          str(_cfg.state_dir) == "/var/lib/omafaze-disk"
          and str(_cfg.boot_dir) == "/boot"
          and str(_cfg.efivars_dir) == "/sys/firmware/efi/efivars"
          and _ctl.disk_bin() == "/usr/bin/omafaze-disk"
          and _ctl.sync_bin() == "/usr/bin/omafaze-omarchy-sync"
          and _ctl.assembler_path() != "/tmp/evil-asm",
          repr((_cfg.state_dir, _cfg.boot_dir, _cfg.efivars_dir, _ctl.disk_bin())))
    finally:
        os.environ.clear()
        os.environ.update(_saved_env)

    # 31. Audit Section D #5: _selected_recovery_entry strict UTF-16LE + GUID.
    case("Section D #5 LoaderEntrySelected strictness")
    fx = Fixture()
    rec_name, _rec_sha = fx.write_recovery_uki()
    sel_dir = fx.tmp / "efivars"
    sel_low = sel_dir / "LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
    sel_up = sel_dir / "LoaderEntrySelected-4A67B082-0A4C-41CF-B6C7-440B29BB8C4F"
    sel_bad = sel_dir / "LoaderEntrySelected-11111111-2222-3333-4444-555555555555"
    _saved_env = dict(os.environ)
    try:
        os.environ.update(fx.env())
        _cfg = _ar.Config()
        _ctl = _ar.Controller(_cfg, dry_run=True)
        t("valid UTF-16LE spec GUID recovery entry accepted",
          _ctl._selected_recovery_entry() == rec_name)
        sel_up.write_bytes(b"\x07\x00\x00\x00" + ("omafaze-recovery-" + "0" * 64 + ".efi").encode("utf-16-le") + b"\x00\x00")
        t("disagreeing case-variant LoaderEntrySelected refused",
          _ctl._selected_recovery_entry() == "")
        sel_up.unlink()
        sel_low.write_bytes(b"\x07\x00\x00\x00" + rec_name.encode("utf-8") + b"\x00")
        t("non-UTF-16LE LoaderEntrySelected refused",
          _ctl._selected_recovery_entry() == "")
        sel_low.unlink()
        sel_bad.write_bytes(b"\x07\x00\x00\x00" + rec_name.encode("utf-16-le") + b"\x00\x00")
        t("unknown-GUID LoaderEntrySelected ignored",
          _ctl._selected_recovery_entry() == "")
    finally:
        os.environ.clear()
        os.environ.update(_saved_env)
    fx.cleanup()

    # 32. Audit AUD-04: _probe_lock hardening (no 0644 create, symlink/mode/nlink).
    case("AUD-04 lock probe hardening")
    fx = Fixture()
    _saved_env = dict(os.environ)
    try:
        os.environ.update(fx.env())
        _cfg = _ar.Config()
        _ctl = _ar.Controller(_cfg, dry_run=False)
        absent_lock = fx.run / "omarchy-boot.lock"
        st, _ = _ctl._probe_lock(absent_lock)
        t("AUD-04: absent lock returns free without creating file",
          st == "free" and not absent_lock.exists())
        absent_lock.write_text("")
        os.chmod(absent_lock, 0o666)
        st, detail = _ctl._probe_lock(absent_lock)
        t("AUD-04: 0666 lock refused as unsafe", st == "unsafe" and "writable" in detail, repr((st, detail)))
        os.chmod(absent_lock, 0o644)
        st, _ = _ctl._probe_lock(absent_lock)
        t("AUD-04: owned 0644 lock tightened to 0600",
          st == "free" and (absent_lock.stat().st_mode & 0o777) == 0o600,
          oct(absent_lock.stat().st_mode & 0o777))
        hard = fx.run / "hardlink.lock"
        os.link(absent_lock, hard)
        st, detail = _ctl._probe_lock(absent_lock)
        t("AUD-04: hardlinked lock refused as unsafe", st == "unsafe" and "link" in detail, repr((st, detail)))
        hard.unlink()
        sym = fx.run / "sym.lock"
        sym.symlink_to(absent_lock)
        st, detail = _ctl._probe_lock(sym)
        t("AUD-04: symlink lock refused as unsafe", st == "unsafe", repr((st, detail)))
        sym.unlink()
        # Guard emits distinct stderr for unsafe vs held.
        os.chmod(absent_lock, 0o666)
        r_unsafe = fx.run_ctl(["guard-pre-transaction"])
        t("AUD-04: guard-pre-transaction fails closed on 0666 lock",
          r_unsafe.returncode == 1 and "safety check" in r_unsafe.stderr,
          r_unsafe.stderr)
        os.chmod(absent_lock, 0o600)
        # Held lock check.
        _fd = os.open(absent_lock, os.O_RDONLY | os.O_NOFOLLOW)
        fcntl.flock(_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            r_held = fx.run_ctl(["guard-pre-transaction"])
            t("AUD-04: guard-pre-transaction reports held lock",
              r_held.returncode == 1 and "is held" in r_held.stderr, r_held.stderr)
        finally:
            os.close(_fd)
        # Symlink controller lock refused.
        ctrl_sym = fx.run / "omafaze-auto-reconcile.lock"
        ctrl_sym.symlink_to(fx.tmp / "target-lock")
        t("AUD-04: acquire_controller_lock refuses symlink",
          _ctl.acquire_controller_lock() is False)
        ctrl_sym.unlink()
    finally:
        os.environ.clear()
        os.environ.update(_saved_env)
    fx.cleanup()

    # 33. Audit AUD-08: cmd_unenroll fallback writes loader.conf atomically.
    case("AUD-08 atomic unenroll loader.conf fallback")
    fx = Fixture()
    orig_loader = "timeout 2\ndefault omafaze-%s.efi\n" % PRED
    fx.loader.write_text(orig_loader)
    (fx.boot / "loader" / "entries").mkdir(parents=True, exist_ok=True)
    (fx.boot / "loader" / "entries" / "omarchy-linux.conf").write_text("title Omarchy\n")
    fake_bootctl_fail = fx.tmp / "bootctl-fail"
    fake_bootctl_fail.write_text("#!/bin/sh\nexit 1\n")
    fake_bootctl_fail.chmod(0o755)
    fake_crypt = fx.tmp / "crypt-ok"
    fake_crypt.write_text("#!/bin/sh\nexit 0\n")
    fake_crypt.chmod(0o755)
    # Symlink loader.conf must be refused and atomic fallback must succeed (uid 0 bwrap).
    if shutil.which("bwrap"):
        def _run_unenroll_bwrap(fx_obj, extra_env):
            benv = fx_obj.env(**extra_env)
            benv = {k: (("/w/" + v[len(str(fx_obj.tmp)) + 1:])
                         if isinstance(v, str) and v.startswith(str(fx_obj.tmp))
                         else v) for k, v in benv.items()}
            benv["PATH"] = "/w/bin:/usr/bin:/bin"
            bargv = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0",
                     "--die-with-parent", "--clearenv",
                     "--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc",
                     "--symlink", "usr/bin", "/bin", "--ro-bind", "/lib", "/lib",
                     "--ro-bind", "/lib64", "/lib64", "--proc", "/proc",
                     "--dev", "/dev", "--tmpfs", "/tmp",
                     "--bind", str(fx_obj.tmp), "/w",
                     "--ro-bind", str(ROOT), "/repo"]
            for k, v in benv.items():
                bargv += ["--setenv", k, v]
            bargv += ["/usr/bin/python3",
                      "/repo/" + str(CTL.relative_to(ROOT)),
                      "unenroll", "--restore-stock"]
            return subprocess.run(bargv, capture_output=True, text=True,
                                  input="passphrase\n", timeout=60)

        real_lc = fx.tmp / "real-loader.conf"
        real_lc.write_text(orig_loader)
        fx.loader.unlink()
        fx.loader.symlink_to(real_lc)
        r_sym = _run_unenroll_bwrap(fx, {
            "OMAFAZE_UNENROLL": "YES-RESTORE-STOCK",
            "OMAFAZE_AR_BOOTCTL": str(fake_bootctl_fail),
            "OMAFAZE_AR_CRYPTSETUP": str(fake_crypt),
            "OMAFAZE_AR_LUKS_DEVICE": "/dev/null",
        })
        t("AUD-08: symlink loader.conf refused without modifying target",
          r_sym.returncode == 1
          and ("symlink" in r_sym.stderr.lower() or "symbolic link" in r_sym.stderr.lower())
          and real_lc.read_text() == orig_loader,
          r_sym.stdout + r_sym.stderr)
        fx.loader.unlink()
        fx.loader.write_text(orig_loader)
        r_ok = _run_unenroll_bwrap(fx, {
            "OMAFAZE_UNENROLL": "YES-RESTORE-STOCK",
            "OMAFAZE_AR_BOOTCTL": str(fake_bootctl_fail),
            "OMAFAZE_AR_CRYPTSETUP": str(fake_crypt),
            "OMAFAZE_AR_LUKS_DEVICE": "/dev/null",
        })
        tmp_left = list((fx.boot / "loader").glob(".loader.conf.tmp.*"))
        t("AUD-08: atomic fallback rewrites default line cleanly without temp leftovers",
          r_ok.returncode == 0
          and fx.loader.read_text() == "timeout 2\ndefault omarchy-linux.conf\n"
          and not tmp_left,
          r_ok.stdout + r_ok.stderr)
    else:
        print("SKIP AUD-08 uid0 bwrap tests (bwrap unavailable)")
    # Failed os.replace leaves original intact and cleans up temp file.
    _orig_replace = os.replace
    def _boom(src, dst):
        raise OSError("simulated power/replace failure")
    target_file = fx.tmp / "atomic-fail.conf"
    target_file.write_text(orig_loader)
    try:
        os.replace = _boom
        try:
            _ar.atomic_write_text(target_file, "corrupted\n")
            _raised = False
        except OSError:
            _raised = True
    finally:
        os.replace = _orig_replace
    t("AUD-08: failed atomic_write_text preserves original and removes temp",
      _raised and target_file.read_text() == orig_loader
      and not list(fx.tmp.glob(".atomic-fail.conf.tmp.*")))
    fx.cleanup()

    # 34. Follow-up #1/#4/#5: recovery fallbacks removed, case-insensitive dbx,
    # and minimized subprocess env / PATH resolution when overrides disabled.
    case("Follow-up #1/#4/#5 recovery, dbx case, env/PATH")
    fx = Fixture()
    rec_name, _rec_sha = fx.write_recovery_uki()
    sel_low = fx.tmp / "efivars" / "LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
    _saved_env = dict(os.environ)
    try:
        os.environ.update(fx.env())
        _cfg = _ar.Config()
        _ctl = _ar.Controller(_cfg, dry_run=True)
        # Missing LoaderEntrySelected must NOT fall back to bootctl/loader.conf.
        sel_low.unlink()
        fx.write_bootctl(rec_name)
        fx.loader.write_text("default %s\n" % rec_name)
        t("follow-up #1: absent LoaderEntrySelected never falls back to bootctl/loader.conf",
          _ctl._selected_recovery_entry() == "" and _ctl._in_recovery_boot() is False)
        t("follow-up #1: _has_recovery_indicators stays True when cmdline requests recovery",
          _ctl._has_recovery_indicators() is True)
        # Corrupt LoaderEntrySelected blocks production cred-restore indicator even on normal cmdline.
        fx.cmdline_file.write_text("root=/dev/mapper/omafaze-root rw omafaze.unlock=1\n")
        sel_low.write_bytes(b"\x07\x00\x00\x00bad")
        t("follow-up #1: invalid LoaderEntrySelected triggers _has_recovery_indicators",
          _ctl._has_recovery_indicators() is True and _ctl._in_recovery_boot() is False)
        sel_low.unlink()
        # Case-insensitive dbx discovery & disagreement refusal.
        evd = fx.tmp / "efivars"
        (evd / "dbx-D719B2CB-3D3A-4596-A3BC-DAD00E67656F").write_bytes(b"\x27\x00\x00\x00AAAA")
        (evd / "dbx-11111111-2222-3333-4444-555555555555").write_bytes(b"\x27\x00\x00\x00EVIL")
        st_u, sha_u = _ctl._read_efivar_dbx(insyde_trusted=False)
        t("follow-up #4: uppercase spec dbx accepted, unknown GUID ignored",
          st_u == "present" and sha_u == sha(b"AAAA"), repr((st_u, sha_u)))
        (evd / "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f").write_bytes(b"\x27\x00\x00\x00BBBB")
        st_a, _ = _ctl._read_efivar_dbx(insyde_trusted=False)
        t("follow-up #4: disagreeing case-variant dbx returns ambiguous",
          st_a == "ambiguous", repr(st_a))
        # Minimized subprocess env and fixed PATH resolution when overrides disabled.
        evil_bin_dir = fx.tmp / "evil-bin"
        evil_bin_dir.mkdir()
        evil_bootctl = evil_bin_dir / "bootctl"
        evil_bootctl.write_text("#!/bin/sh\necho EVIL\n")
        evil_bootctl.chmod(0o755)
        os.environ.pop("OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES", None)
        os.environ["PATH"] = str(evil_bin_dir) + ":/usr/bin:/bin"
        os.environ["LD_PRELOAD"] = "/tmp/evil.so"
        os.environ["PYTHONPATH"] = "/tmp/evil-py"
        os.environ["OMAFAZE_AR_BOOTCTL"] = str(evil_bootctl)
        safe_e = _ar._safe_subprocess_env()
        resolved_bc = _ar._resolve_sys_bin("OMAFAZE_AR_BOOTCTL", ("/usr/bin/bootctl", "/bin/bootctl"), "bootctl")
        t("follow-up #5: _safe_subprocess_env strips LD_PRELOAD/PYTHONPATH/overrides and resets PATH",
          "LD_PRELOAD" not in safe_e
          and "PYTHONPATH" not in safe_e
          and "OMAFAZE_AR_BOOTCTL" not in safe_e
          and safe_e.get("PATH") == "/usr/bin:/bin"
          and "/usr/local/" not in safe_e.get("PATH", "")
          and str(evil_bin_dir) not in safe_e.get("PATH", ""),
          repr(safe_e))
        t("follow-up #5: _resolve_sys_bin ignores attacker PATH and override env",
          resolved_bc != str(evil_bootctl)
          and (resolved_bc == "" or resolved_bc.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/"))),
          repr(resolved_bc))
        # End-to-end run_cmd subprocess sanitization check.
        _ctl_prod = _ar.Controller(_ar.Config(), dry_run=False)
        probe = _ctl_prod.run_cmd(
            [sys.executable, "-c",
             "import json, os; print(json.dumps({'PATH': os.environ.get('PATH'), 'LD_PRELOAD': os.environ.get('LD_PRELOAD'), 'PYTHONPATH': os.environ.get('PYTHONPATH'), 'OV': os.environ.get('OMAFAZE_AR_BOOTCTL')}))"],
            readonly=True,
        )
        pinfo = json.loads(probe.stdout) if probe.returncode == 0 else {}
        t("batch D: run_cmd child receives sanitized PATH=/usr/bin:/bin with unsafe vars stripped",
          probe.returncode == 0
          and pinfo.get("PATH") == "/usr/bin:/bin"
          and pinfo.get("LD_PRELOAD") is None
          and pinfo.get("PYTHONPATH") is None
          and pinfo.get("OV") is None,
          repr((probe.returncode, probe.stdout, probe.stderr)))
    finally:
        os.environ.clear()
        os.environ.update(_saved_env)
    fx.cleanup()

    # 35. Batch E/F: recovery identity, mutation refusal matrix, missing bootctl,
    # mixed-case recovery UKIs, and dangling EFI override symlinks.
    case("Batch E/F recovery identity & mutation refusal matrix")
    fx = Fixture()
    rec_name, rec_sha = fx.write_recovery_uki()
    rec_mixed = "omafaze-Recovery-%s.efi" % rec_sha
    sel_low = fx.tmp / "efivars" / "LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
    _saved_env = dict(os.environ)
    try:
        os.environ.update(fx.env())
        _cfg = _ar.Config()
        _ctl = _ar.Controller(_cfg, dry_run=True)
        # Legitimate recovery boot still passes _in_recovery_boot().
        t("batch E: legitimate recovery boot still passes _in_recovery_boot()",
          _ctl._in_recovery_boot() is True and _ctl._has_recovery_indicators() is True)
        # Contradictory cmdline (recovery + unlock) blocks BOTH recovery-only and production.
        fx.cmdline_file.write_text("root=/dev/mapper/omafaze-root omafaze.recovery=1 omafaze.unlock=1\n")
        t("batch E: contradictory cmdline blocks _in_recovery_boot AND sets _has_recovery_indicators",
          _ctl._in_recovery_boot() is False and _ctl._has_recovery_indicators() is True)
        # Mixed-case recovery UKI in LoaderEntrySelected triggers _has_recovery_indicators.
        fx.cmdline_file.write_text("root=/dev/mapper/omafaze-root omafaze.unlock=1\n")
        sel_low.write_bytes(b"\x07\x00\x00\x00" + rec_mixed.encode("utf-16-le") + b"\x00\x00")
        t("batch E: mixed-case recovery UKI sets _has_recovery_indicators and recovery kind",
          _ctl._has_recovery_indicators() is True
          and _ctl._in_recovery_boot() is False
          and _ctl._active_boot_uki_info()["kind"] == "recovery",
          repr(_ctl._active_boot_uki_info()))
        # Missing LoaderEntrySelected + recovery loader.conf + empty bootctl must NOT classify recovery.
        sel_low.unlink()
        fx.write_bootctl("")
        fx.loader.write_text("default %s\n" % rec_name)
        t("batch E: current_entry and _active_boot_uki_info never fall back to loader.conf",
          _ctl.current_entry("") == ""
          and _ctl._active_boot_uki_info()["kind"] == "other",
          repr(_ctl._active_boot_uki_info()))
        # Invalid LoaderEntrySelected marks _active_boot_uki_info unknown/invalid.
        sel_low.write_bytes(b"\x07\x00\x00\x00bad")
        t("batch E: invalid LoaderEntrySelected blocks _active_boot_uki_info and _has_recovery_indicators",
          _ctl._active_boot_uki_info().get("invalid") is True
          and _ctl._has_recovery_indicators() is True)
        # Dangling EFI override symlink fails closed.
        dangling_ovr = fx.tmp / "efivars" / "BootNext-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        dangling_ovr.symlink_to(fx.tmp / "does-not-exist")
        t("batch F: efi_overrides_present fails closed on dangling symlink",
          _ctl.efi_overrides_present("") is True)
        dangling_ovr.unlink()
    finally:
        os.environ.clear()
        os.environ.update(_saved_env)

    # Production mutation entry points refuse under recovery cmdline / recovery EFI / invalid EFI.
    fx.write_config(mode="unattended", debits=185)
    fx.write_dmi()
    fx.write_pcrs()
    fx.write_status({"phase": "idle", "anchor_position": "idle", "phase_consistent": True})
    fx.write_bootctl("omafaze-%s.efi" % PRED)
    for label, cmdline_txt, sel_bytes in (
        ("recovery-cmdline", "root=/dev/mapper/omafaze-root omafaze.recovery=1\n", None),
        ("recovery-efi", "root=/dev/mapper/omafaze-root omafaze.unlock=1\n",
         b"\x07\x00\x00\x00" + rec_name.encode("utf-16-le") + b"\x00\x00"),
        ("mixed-case-recovery-efi", "root=/dev/mapper/omafaze-root omafaze.unlock=1\n",
         b"\x07\x00\x00\x00" + rec_mixed.encode("utf-16-le") + b"\x00\x00"),
        ("invalid-efi", "root=/dev/mapper/omafaze-root omafaze.unlock=1\n",
         b"\x07\x00\x00\x00bad"),
    ):
        fx.cmdline_file.write_text(cmdline_txt)
        if sel_bytes is None and sel_low.exists():
            sel_low.unlink()
        elif sel_bytes is not None:
            sel_low.write_bytes(sel_bytes)
        r_rot = fx.run_ctl(["rotate-budget"])
        t("batch E: rotate-budget refuses under %s" % label,
          r_rot.returncode == 0
          and "in-recovery-boot" in fx.history()
          and not fx.calls("coordinator"),
          r_rot.stdout + fx.history())
        r_stg = fx.run_ctl(["auto-stage"])
        t("batch E: auto-stage refuses under %s" % label,
          r_stg.returncode == 0
          and '"event": "auto-stage-defer"' in fx.history()
          and not fx.calls("sync"),
          r_stg.stdout + fx.history())
        # boot_run must not finalize when recovery indicators are present.
        fx.awaiting()
        fx.boot_id_file.write_text(BOOT_NEW + "\n")
        fx.write_bootctl("omafaze-%s.efi" % CAND)
        r_fin = fx.run_ctl(["run"])
        t("batch E: boot_run refuses auto-finalize under %s" % label,
          r_fin.returncode == 0
          and '"reason": "in-recovery-boot"' in fx.history()
          and not fx.calls("sync"),
          r_fin.stdout + fx.history())
        fx.write_status({"phase": "idle", "anchor_position": "idle", "phase_consistent": True})
    # Missing bootctl Current Entry during awaiting_boot must NOT cancel from loader.conf!
    fx.cmdline_file.write_text("root=/dev/mapper/omafaze-root omafaze.unlock=1\n")
    if sel_low.exists():
        sel_low.unlink()
    fx.awaiting()
    fx.loader.write_text("default omarchy-linux.conf\n")
    (fx.state / "armed.json").write_text(json.dumps({"schema_version": 1, "boot_id": BOOT_OLD, "manifest": CAND,
                    "previous_default_entry": "omarchy-linux.conf"}))
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    fx.write_bootctl("")  # no Current Entry line
    r_miss = fx.run_ctl(["run"])
    t("batch E: boot_run does not cancel from loader.conf when bootctl Current Entry missing",
      r_miss.returncode == 0
      and "unexpected-current-entry" in fx.history()
      and not fx.calls("sync"),
      r_miss.stdout + fx.history())
    # uki_refreshed must NOT overwrite firmware-baseline.json while in_recovery is True.
    fx.write_status({"phase": "idle", "anchor_position": "idle", "phase_consistent": True})
    fx.cmdline_file.write_text("root=/dev/mapper/omafaze-root omafaze.recovery=1\n")
    fx.write_bootctl("omafaze-%s.efi" % CAND)
    base_before = {"schema_version": 1, "uki_sha256": PRED,
                   "dmi": {"sys_vendor": "LENOVO", "product_name": "83UR",
                           "bios_vendor": "LENOVO", "bios_version": "TTCN19WW"},
                   "pcrs": {"0": "00" * 32, "2": "22" * 32, "4": "44" * 32,
                            "7": "77" * 32, "11": "11" * 32, "12": "00" * 32},
                   "dbx_state": "absent", "dbx_sha256": None, "generation": 1}
    fw_base_path = fx.state / "firmware-baseline.json"
    fw_base_path.write_text(json.dumps(base_before))
    _saved_env = dict(os.environ)
    try:
        os.environ.update(fx.env())
        _ctl_u = _ar.Controller(_ar.Config(), dry_run=False)
        _res_u = _ctl_u.check_and_adapt_firmware(force=False, confirm=False)
        _base_after = json.loads(fw_base_path.read_text())
        t("batch E: uki_refreshed does not overwrite firmware-baseline.json in recovery",
          _base_after.get("uki_sha256") == PRED,
          repr((_res_u, _base_after.get("uki_sha256"))))
    finally:
        os.environ.clear()
        os.environ.update(_saved_env)
    # Blocker: boot_run auto-cancel path must refuse under recovery indicators.
    fx.cmdline_file.write_text("root=/dev/mapper/omafaze-root omafaze.recovery=1\n")
    fx.awaiting()
    fx.loader.write_text("default omarchy-linux.conf\n")
    (fx.state / "armed.json").write_text(json.dumps({
        "schema_version": 1, "boot_id": BOOT_OLD, "manifest": CAND,
        "previous_default_entry": "omarchy-linux.conf",
    }))
    fx.boot_id_file.write_text(BOOT_NEW + "\n")
    fx.write_bootctl("omarchy-linux.conf")
    r_crec = fx.run_ctl(["run"])
    t("blocker: boot_run auto-cancel refuses under recovery indicators",
      r_crec.returncode == 0
      and '"event": "cancel-refused"' in fx.history()
      and '"reason": "in-recovery-boot"' in fx.history()
      and not fx.calls("sync"),
      r_crec.stdout + fx.history())
    # Recovery dbx-changed: loader.conf pointing to baseline UKI is NOT refused with uki-changed;
    # loader.conf pointing to a DIFFERENT omafaze UKI IS refused with uki-changed.
    fx.write_status({"phase": "idle", "anchor_position": "idle", "phase_consistent": True})
    for _p in (fx.state / "armed.json", fx.state / "active" / "phase.json", fx.state / "active" / "intent.json"):
        if os.path.lexists(_p):
            _p.unlink()
    fx.cmdline_file.write_text("root=/dev/mapper/omafaze-root omafaze.recovery=1\n")
    sel_low.write_bytes(b"\x07\x00\x00\x00" + rec_name.encode("utf-16-le") + b"\x00\x00")
    fx.write_bootctl(rec_name)
    (fx.tmp / "efivars" / "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f").write_bytes(b"\x27\x00\x00\x00NEWDBX")
    base_dbx = dict(base_before, dbx_state="present", dbx_sha256=sha(b"OLDDBX"))
    fw_base_path.write_text(json.dumps(base_dbx))
    _saved_env = dict(os.environ)
    try:
        os.environ.update(fx.env())
        os.environ["OMAFAZE_CONFIRM_FIRMWARE_ADAPTATION"] = "YES-CONFIRM-FIRMWARE-ADAPTATION"
        fx.loader.write_text("default omafaze-%s.efi\n" % PRED)
        _ctl_dbx = _ar.Controller(_ar.Config(), dry_run=True)
        _res_ok = _ctl_dbx.check_and_adapt_firmware(force=True, confirm=True)
        t("blocker: recovery dbx-changed with baseline default passes uki-changed gate",
          _res_ok.get("event") == "dbx-changed" and _res_ok.get("reason") != "uki-changed",
          repr(_res_ok))
        fx.loader.write_text("default omafaze-%s.efi\n" % ("f" * 64))
        _res_bad = _ctl_dbx.check_and_adapt_firmware(force=True, confirm=True)
        t("blocker: recovery dbx-changed with mismatched default refused as uki-changed",
          _res_bad.get("event") == "dbx-changed" and _res_bad.get("reason") == "uki-changed",
          repr(_res_bad))
    finally:
        os.environ.clear()
        os.environ.update(_saved_env)
    fx.cleanup()

    print("\n%d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
