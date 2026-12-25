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
import json
import os
import shutil
import subprocess
import sys
import tempfile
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
import json, os, sys
from pathlib import Path
control = json.loads(Path(os.environ["OMAFAZE_AR_TEST_CONTROL"]).read_text() or "{}")
with open(os.environ["OMAFAZE_AR_TEST_CALLS"], "a") as fh:
    fh.write("recovery-asm %s entry=%s\n" % (
        " ".join(sys.argv[1:]),
        os.environ.get("M3C_EXPECTED_RECOVERY_ENTRY", "-")))
sub = sys.argv[1] if len(sys.argv) > 1 else ""
if sub == "prepare":
    work = Path(sys.argv[3]); work.mkdir(parents=True, exist_ok=True)
    sys.exit(control.get("rec_prepare_rc", 0))
if sub == "authorize":
    work = Path(sys.argv[2]); bundle = work / "bundle"; bundle.mkdir(parents=True, exist_ok=True)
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
            "7": "77" * 32, "11": "11" * 32, "12": "12" * 32,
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
        sel.write_bytes(b"\x07\x00\x00\x00" + rec_name.encode() + b"\x00")
        return rec_name, rec_sha

    def write_config(self, mode="unattended", debits=38, auto_cancel="true"):
        (self.etc / "automation.conf").write_text(
            "MODE=%s\nLUKS_UUID=%s\nAUTO_CANCEL_ON_FALLBACK=%s\n"
            "NV_BUDGET_CAP=200\nNV_WARN_REMAINING=20\nEVIDENCE_KEEP=10\n"
            % (mode, LUKS, auto_cancel))
        (self.state / "issuer" / "issuer-attempt.json").write_text(json.dumps({
            "state": "idle", "generation": 18, "nv_debits": debits,
            "anchor": {"value": [0] * 32}, "witness": {"value": [1] * 32}}))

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
    efivar = fx.tmp / "efivars" / "LoaderEntryOneShot-8be4df61-93ca-11d2-aa4d-00a0c95c7b0d"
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
                     "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
                     "--symlink", "usr/lib", "/lib64", "--proc", "/proc",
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
        os.symlink(cand_pkg, arch_dir / cand_pkg.name)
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
    fx.boot_id_file.write_text("bbbbbbbb-cccc-dddd-eeee-ffffffffffff\n")
    fx.write_bootctl("omafaze-%s.efi" % PRED)
    (fx.tmp / "calls.log").write_text("")
    r_fb = fx.run_ctl(["run"], OMAFAZE_AR_NOW_EPOCH=str(_fw_t0 + 240))
    t("fw: schema-3 adaptation fallback refuses auto-cancel",
      r_fb.returncode == 0 and not fx.calls("sync cancel-transition")
      and '"reason": "schema-3-manual-only"' in fx.history(),
      fx.calls() + fx.history())
    # Proof boot on candidate UKI finalizes and updates firmware baseline.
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
    t("fw: normal kernel UKI update (PCR 4 + UKI hash) stays ok",
      r_kern.returncode == 0 and json.loads(r_kern.stdout).get("firmware_event") == "ok",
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

    print("\n%d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
