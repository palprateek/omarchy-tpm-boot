#!/usr/bin/env python3
"""Unprivileged unit and integration tests for automated ESP cleanup.

Exercises integrations/omarchy/omafaze-esp-cleanup against the real
scripts/esp-cleanup-dryrun.py with fake omafaze-disk / bootctl binaries
and isolated temp dirs.  No host ESP, TPM, systemd, or pacman state is
touched.
"""

import fcntl
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import namedtuple
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
WRAPPER = ROOT / "integrations" / "omarchy" / "omafaze-esp-cleanup"
HELPER = ROOT / "scripts" / "esp-cleanup-dryrun.py"
SERVICE = ROOT / "integrations" / "omarchy" / "omafaze-esp-cleanup.service"
TIMER = ROOT / "integrations" / "omarchy" / "omafaze-esp-cleanup.timer"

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


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


CUR = "omafaze-" + "a" * 64 + ".efi"
PREV = "omafaze-" + "b" * 64 + ".efi"
OLD1 = "omafaze-" + "c" * 64 + ".efi"
OLD2 = "omafaze-" + "d" * 64 + ".efi"
REC = "omafaze-recovery-" + "e" * 64 + ".efi"
ALT_FB = "omafaze-" + "f" * 64 + ".efi"
OMARCHY = "omarchy-linux-7.3.10-6.efi"
SYM = "omafaze-" + "1" * 64 + ".efi"
UNRELATED = "other.efi"

FAKE_DISK = r'''#!/usr/bin/env python3
import os, sys
if sys.argv[1:] == ["rollout-status"]:
    rc = int(os.environ.get("OMAFAZE_TEST_DISK_RC", "0"))
    if rc != 0:
        sys.exit(rc)
    sys.stdout.write(open(os.environ["OMAFAZE_TEST_STATUS_FILE"]).read())
else:
    sys.exit(3)
'''

FAKE_BOOTCTL = r'''#!/usr/bin/env python3
import os, sys
if sys.argv[1:3] == ["status", "--no-pager"]:
    rc = int(os.environ.get("OMAFAZE_TEST_BOOTCTL_RC", "0"))
    if rc != 0:
        sys.exit(rc)
    sys.stdout.write(open(os.environ["OMAFAZE_TEST_BOOTCTL_FILE"]).read())
    sys.exit(0)
sys.exit(3)
'''

DiskUsage = namedtuple("DiskUsage", ["total", "used", "free"])


def load_wrapper_module():
    loader = importlib.machinery.SourceFileLoader("omafaze_esp_cleanup", str(WRAPPER))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class Fixture:
    def __init__(self, mode="unattended", extra_conf=""):
        self.tmp = Path(tempfile.mkdtemp(prefix="omafaze-esp-cleanup-test-"))
        self.state = self.tmp / "state"
        self.boot = self.tmp / "boot"
        self.linux = self.boot / "EFI" / "Linux"
        self.loader_dir = self.boot / "loader"
        self.etc = self.tmp / "etc" / "omafaze-disk"
        self.run_dir = self.tmp / "run"
        self.bin = self.tmp / "bin"
        self.efivars = self.tmp / "efivars"
        self.evbase = self.tmp / "evidence"
        for d in (self.state / "issuer", self.linux, self.loader_dir,
                  self.etc, self.run_dir, self.bin, self.efivars, self.evbase):
            d.mkdir(parents=True, exist_ok=True)
        self.disk_bin = self.bin / "omafaze-disk"
        self.bootctl_bin = self.bin / "bootctl"
        self.disk_bin.write_text(FAKE_DISK)
        self.disk_bin.chmod(0o755)
        self.bootctl_bin.write_text(FAKE_BOOTCTL)
        self.bootctl_bin.chmod(0o755)
        (self.etc / "enrolled").write_text("")
        self.write_config(mode=mode, extra=extra_conf)
        self.write_ledger({"state": "idle", "generation": 20, "nv_debits": 50})
        self.status_file = self.tmp / "status.json"
        self.write_status({"phase": "idle", "anchor_position": "idle",
                           "phase_consistent": True})
        self.bootctl_file = self.tmp / "bootctl.txt"
        self.write_bootctl("  Current Entry: %s\nSecure Boot: enabled\n" % CUR)
        self.loader_conf = self.loader_dir / "loader.conf"
        self.write_loader(CUR)
        self.cmdline_file = self.tmp / "cmdline"
        self.cmdline_file.write_text(
            "root=UUID=00000000-0000-0000-0000-000000000000 "
            "omafaze.fallback=/EFI/Linux/%s\n" % ALT_FB
        )
        self.boot_id_file = self.tmp / "boot_id"
        self.boot_id_file.write_text("11111111-2222-3333-4444-555555555555\n")
        self.populate_esp()

    def write_config(self, mode="unattended", extra=""):
        text = "MODE=%s\nEVIDENCE_DIR=%s\n%s\n" % (mode, self.evbase, extra)
        (self.etc / "automation.conf").write_text(text)

    def write_ledger(self, obj):
        (self.state / "issuer" / "issuer-attempt.json").write_text(
            json.dumps(obj)
        )

    def write_status(self, obj):
        self.status_file.write_text(json.dumps(obj))

    def write_bootctl(self, text):
        self.bootctl_file.write_text(text)

    def write_loader(self, entry, write_marker=True):
        content = (
            "# Managed by Omafaze Disk\ntimeout 2\neditor no\n"
            "default %s\n" % entry
        ).encode()
        self.loader_conf.write_bytes(content)
        if write_marker:
            (self.state / "loader-deployed.sha256").write_text(
                sha256_bytes(content) + "\n"
            )

    def populate_esp(self):
        # Oldest to newest mtimes: ALT_FB (oldest fallback), OLD2, OLD1, PREV, CUR, REC
        items = [
            (ALT_FB, 100, b"fallback" * 10),
            (OLD2, 200, b"old2" * 25),
            (OLD1, 300, b"old1" * 25),
            (PREV, 400, b"prev" * 25),
            (CUR, 500, b"curr" * 25),
            (REC, 600, b"recv" * 25),
            (OMARCHY, 150, b"omar" * 20),
            (UNRELATED, 160, b"othr" * 10),
        ]
        for name, mtime, payload in items:
            p = self.linux / name
            p.write_bytes(payload)
            os.utime(p, (mtime, mtime))
        (self.linux / SYM).symlink_to(self.linux / OLD1)

    def all_ukis_present(self):
        return all((self.linux / n).exists() for n in (
            CUR, PREV, OLD1, OLD2, REC, ALT_FB, OMARCHY, UNRELATED
        )) and (self.linux / SYM).is_symlink()

    def env(self, **extra):
        e = dict(os.environ)
        e.pop("OMAFAZE_ESP_CLEANUP", None)
        e.update({
            "OMAFAZE_AR_ETC_DIR": str(self.etc),
            "OMAFAZE_AR_STATE_DIR": str(self.state),
            "OMAFAZE_AR_BOOT_DIR": str(self.boot),
            "OMAFAZE_AR_RUN_DIR": str(self.run_dir),
            "OMAFAZE_AR_EFIVARS_DIR": str(self.efivars),
            "OMAFAZE_AR_EVIDENCE_BASE": str(self.evbase),
            "OMAFAZE_AR_BOOT_ID_FILE": str(self.boot_id_file),
            "OMAFAZE_AR_DISK_BIN": str(self.disk_bin),
            "OMAFAZE_ESP_BOOTCTL": str(self.bootctl_bin),
            "OMAFAZE_ESP_CMDLINE_FILE": str(self.cmdline_file),
            "OMAFAZE_ESP_CLEANUP_HELPER": str(HELPER),
            "OMAFAZE_TEST_STATUS_FILE": str(self.status_file),
            "OMAFAZE_TEST_BOOTCTL_FILE": str(self.bootctl_file),
            "OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES": "1",
        })
        e.update(extra)
        return e

    def run_wrapper(self, args=(), **env_extra):
        return subprocess.run(
            [sys.executable, str(WRAPPER)] + list(args),
            capture_output=True, text=True,
            env=self.env(**env_extra), timeout=30,
        )

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def test_skip(label, mutate, expected_reason, args=("--min-used-pct", "0"),
              env_extra=None):
    fx = Fixture()
    try:
        mutate(fx)
        r = fx.run_wrapper(list(args), **(env_extra or {}))
        t("%s: rc=0, reason=%s, nothing deleted" % (label, expected_reason),
          r.returncode == 0
          and ('"reason": "%s"' % expected_reason) in r.stdout
          and fx.all_ukis_present(),
          r.stdout + r.stderr)
    finally:
        fx.cleanup()


def main():
    # 1-13: Fail-closed skip guards.
    test_skip("not enrolled",
              lambda fx: (fx.etc / "enrolled").unlink(),
              "not-enrolled")
    test_skip("disabled by config",
              lambda fx: fx.write_config(extra="ESP_CLEANUP_ENABLED=false"),
              "disabled-by-config")
    test_skip("invalid keep_prev=0",
              lambda fx: fx.write_config(extra="ESP_CLEANUP_KEEP_PREV=0"),
              "invalid-keep-prev")
    test_skip("rollout awaiting_boot/transition",
              lambda fx: fx.write_status({
                  "phase": "awaiting_boot",
                  "anchor_position": "transition",
                  "phase_consistent": True}),
              "rollout-not-idle")
    test_skip("rollout idle but phase_consistent=false",
              lambda fx: fx.write_status({
                  "phase": "idle",
                  "anchor_position": "idle",
                  "phase_consistent": False}),
              "rollout-not-idle")
    test_skip("rollout-status command failed",
              lambda fx: None,
              "rollout-status-failed",
              env_extra={"OMAFAZE_TEST_DISK_RC": "2"})
    test_skip("rollout-status invalid json",
              lambda fx: fx.status_file.write_text("{bad"),
              "rollout-status-invalid-json")
    test_skip("armed.json present while idle",
              lambda fx: (fx.state / "armed.json").write_text("{}"),
              "armed-present")
    test_skip("pending-candidate non-empty dir blocks cleanup",
              lambda fx: ((fx.state / "pending-candidate").mkdir(),
                          (fx.state / "pending-candidate" / "generation-receipt.json").write_text("{}")),
              "pending-present")
    test_skip("pending-candidate dotfile blocks cleanup",
              lambda fx: ((fx.state / "pending-candidate").mkdir(),
                          (fx.state / "pending-candidate" / ".partial").write_text("x")),
              "pending-present")
    test_skip("pending-candidate symlink to empty dir blocks cleanup",
              lambda fx: ((fx.tmp / "empty-dir").mkdir(),
                          (fx.state / "pending-candidate").symlink_to(fx.tmp / "empty-dir")),
              "pending-present")
    test_skip("pending-candidate regular file blocks cleanup",
              lambda fx: (fx.state / "pending-candidate").write_text("x"),
              "pending-present")
    test_skip("active/phase.json present while idle",
              lambda fx: ((fx.state / "active").mkdir(exist_ok=True),
                          (fx.state / "active" / "phase.json").write_text("{}")),
              "active-phase-present")
    test_skip("active/intent.json present while idle",
              lambda fx: ((fx.state / "active").mkdir(exist_ok=True),
                          (fx.state / "active" / "intent.json").write_text("{}")),
              "active-intent-present")
    test_skip("broken armed.json symlink blocks cleanup",
              lambda fx: (fx.state / "armed.json").symlink_to("/nonexistent"),
              "armed-present")
    test_skip("issuer ledger not idle",
              lambda fx: fx.write_ledger({"state": "reserved", "nv_debits": 52}),
              "issuer-not-idle")
    test_skip("issuer ledger malformed",
              lambda fx: (fx.state / "issuer" / "issuer-attempt.json").write_text("{"),
              "issuer-ledger-unreadable")
    test_skip("issuer ledger missing while issuer dir exists",
              lambda fx: (fx.state / "issuer" / "issuer-attempt.json").unlink(),
              "issuer-ledger-unavailable")
    test_skip("EFI variable LoaderEntryOneShot set",
              lambda fx: (fx.efivars / "LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f").write_bytes(b"\x07\x00\x00\x00a"),
              "efi-overrides-present")
    test_skip("EFI BootNext reported by bootctl",
              lambda fx: fx.write_bootctl("  Current Entry: %s\n  BootNext: 0001\n" % CUR),
              "efi-overrides-present")
    test_skip("bootctl status failed",
              lambda fx: None,
              "bootctl-failed",
              env_extra={"OMAFAZE_TEST_BOOTCTL_RC": "1"})
    test_skip("current entry differs from loader default (recovery boot)",
              lambda fx: fx.write_bootctl("  Current Entry: %s\n" % REC),
              "current-entry-mismatch")
    test_skip("loader default is not omafaze UKI",
              lambda fx: (fx.write_loader("omarchy-linux.conf"),
                          fx.write_bootctl("  Current Entry: omarchy-linux.conf\n")),
              "loader-default-not-omafaze")
    test_skip("loader-deployed.sha256 drift",
              lambda fx: (fx.state / "loader-deployed.sha256").write_text("0" * 64 + "\n"),
              "loader-drift")

    # Lock contention checks (real fcntl.flock).
    for lock_name, expected in (
        ("omafaze-auto-reconcile.lock", "controller-lock-held"),
        ("omafaze-omarchy-sync.lock", "lock-held"),
        ("omarchy-boot.lock", "lock-held"),
        ("omarchy-boot-rebuild.lock", "lock-held"),
    ):
        fx = Fixture()
        try:
            lp = fx.run_dir / lock_name
            fd = os.open(lp, os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                r = fx.run_wrapper(["--min-used-pct", "0"])
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
            t("lock held (%s): rc=0, reason=%s, nothing deleted" % (lock_name, expected),
              r.returncode == 0
              and ('"reason": "%s"' % expected) in r.stdout
              and fx.all_ukis_present(),
              r.stdout + r.stderr)
        finally:
            fx.cleanup()

    # Exact 65% default threshold boundary (in-process unit test mocking disk_usage).
    mod = load_wrapper_module()
    fx = Fixture()
    try:
        paths = {
            "enrolled": fx.etc / "enrolled",
            "state_dir": fx.state,
            "boot_dir": fx.boot,
            "run_dir": fx.run_dir,
            "efivars_dir": fx.efivars,
            "loader_conf": fx.loader_conf,
        }
        with mock.patch.dict(os.environ, fx.env()):
            with mock.patch.object(mod.shutil, "disk_usage",
                                   return_value=DiskUsage(1000, 649, 351)):
                ok, reason, details = mod.check_preconditions(
                    paths, 65.0, 1, True, str(fx.disk_bin), str(fx.bootctl_bin))
            t("threshold 64.9% skips below-threshold",
              not ok and reason == "below-threshold" and details.get("used_pct") == 64.9,
              str((ok, reason, details)))
            with mock.patch.object(mod.shutil, "disk_usage",
                                   return_value=DiskUsage(1000, 650, 350)):
                ok, reason, details = mod.check_preconditions(
                    paths, 65.0, 1, True, str(fx.disk_bin), str(fx.bootctl_bin))
            t("threshold 65.0% permits cleanup",
              ok and reason == "ok" and details.get("used_pct") == 65.0,
              str((ok, reason, details)))
    finally:
        fx.cleanup()

    # Live CLI threshold skip when min_used_pct > actual temp fs usage.
    fx = Fixture()
    try:
        r = fx.run_wrapper(["--min-used-pct", "100"])
        t("below live min_used_pct=100 skips without deletion",
          r.returncode == 0
          and '"reason": "below-threshold"' in r.stdout
          and fx.all_ukis_present(),
          r.stdout + r.stderr)
    finally:
        fx.cleanup()

    # --dry-run preserves everything even when all gates pass.
    fx = Fixture()
    try:
        r = fx.run_wrapper(["--dry-run", "--min-used-pct", "0"])
        t("--dry-run logs esp-cleanup-dryrun and deletes nothing",
          r.returncode == 0
          and "esp-cleanup-dryrun " in r.stdout
          and "DELETE-CANDIDATE" in r.stdout
          and fx.all_ukis_present()
          and not (fx.state / "history.jsonl").exists(),
          r.stdout + r.stderr)
    finally:
        fx.cleanup()

    # Empty real pending-candidate/ dir (created by pacman install scriptlet)
    # must not block cleanup.
    fx = Fixture()
    try:
        (fx.state / "pending-candidate").mkdir()
        r = fx.run_wrapper(["--min-used-pct", "0"])
        t("empty pending-candidate/ dir permits cleanup",
          r.returncode == 0
          and "esp-cleanup-done " in r.stdout
          and '"deleted": 2' in r.stdout
          and not (fx.linux / OLD1).exists()
          and not (fx.linux / OLD2).exists()
          and all((fx.linux / n).exists() for n in (CUR, PREV, REC, ALT_FB, OMARCHY, UNRELATED)),
          r.stdout + r.stderr)
    finally:
        fx.cleanup()

    # Full gated apply in both unattended and attended modes.
    for mode in ("unattended", "attended"):
        fx = Fixture(mode=mode)
        try:
            r = fx.run_wrapper(["--min-used-pct", "0"])
            kept = [CUR, PREV, REC, ALT_FB, OMARCHY, UNRELATED]
            deleted = [OLD1, OLD2]
            hist = (fx.state / "history.jsonl").read_text() if (fx.state / "history.jsonl").exists() else ""
            t("apply (%s): deletes only old UKIs, preserves current/prev/recovery/fallback/omarchy/symlink" % mode,
              r.returncode == 0
              and "esp-cleanup-done " in r.stdout
              and '"deleted": 2' in r.stdout
              and all(not (fx.linux / n).exists() for n in deleted)
              and all((fx.linux / n).exists() for n in kept)
              and (fx.linux / SYM).is_symlink()
              and '"event": "esp-cleanup-done"' in hist,
              r.stdout + r.stderr)
            # Re-running when only current+prev remain is a clean 0-delete no-op.
            r2 = fx.run_wrapper(["--min-used-pct", "0"])
            t("re-run (%s): clean 0-delete idempotency" % mode,
              r2.returncode == 0
              and '"deleted": 0' in r2.stdout
              and all((fx.linux / n).exists() for n in kept),
              r2.stdout + r2.stderr)
        finally:
            fx.cleanup()

    # Helper path itself still refuses --apply without env gate.
    fx = Fixture()
    try:
        r = subprocess.run(
            [sys.executable, str(HELPER), "--esp-dir", str(fx.boot),
             "--keep-prev", "1", "--apply"],
            capture_output=True, text=True, env=fx.env(), timeout=30,
        )
        t("helper still refuses --apply without OMAFAZE_ESP_CLEANUP gate",
          r.returncode == 2 and fx.all_ukis_present(),
          r.stdout + r.stderr)
    finally:
        fx.cleanup()

    # Systemd unit static contract.
    svc_text = SERVICE.read_text()
    tmr_text = TIMER.read_text()
    t("service unit contract",
      "Type=oneshot" in svc_text
      and "ExecStart=/usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup" in svc_text
      and "After=local-fs.target omafaze-auto-reconcile.service" in svc_text
      and "RequiresMountsFor=/boot /var/lib/omafaze-disk" in svc_text
      and "ConditionPathExists=/etc/omafaze-disk/enrolled" in svc_text,
      svc_text)
    t("timer unit contract",
      "OnCalendar=weekly" in tmr_text
      and "Persistent=true" in tmr_text
      and "Unit=omafaze-esp-cleanup.service" in tmr_text
      and "WantedBy=timers.target" in tmr_text,
      tmr_text)

    # Audit AUD-02: overrides ignored without OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES=1.
    import importlib.util as _ilu
    from importlib.machinery import SourceFileLoader as _SFL
    _loader = _SFL("omafaze_esp_mod", str(WRAPPER))
    _spec = _ilu.spec_from_loader("omafaze_esp_mod", _loader)
    _esp = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_esp)
    _saved_env = dict(os.environ)
    try:
        os.environ.pop("OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES", None)
        os.environ["OMAFAZE_ESP_CLEANUP_HELPER"] = "/tmp/evil-helper"
        t("AUD-02: OMAFAZE_ESP_CLEANUP_HELPER ignored without opt-in",
          _esp.helper_path() != "/tmp/evil-helper")
    finally:
        os.environ.clear()
        os.environ.update(_saved_env)

    # Audit AUD-04: unsafe locks skip cleanly.
    def _chmod_666(fx):
        p = fx.run_dir / "omarchy-boot.lock"
        p.write_text("")
        os.chmod(p, 0o666)
    test_skip("AUD-04: world-writable lock refused", _chmod_666, "lock-held")

    def _symlink_lock(fx):
        p = fx.run_dir / "omarchy-boot.lock"
        tfile = fx.tmp / "symtarget"
        tfile.write_text("")
        p.symlink_to(tfile)
    test_skip("AUD-04: symlink lock refused", _symlink_lock, "lock-held")

    fx_lock = Fixture()
    try:
        lk = fx_lock.run_dir / "omarchy-boot.lock"
        lk.write_text("")
        os.chmod(lk, 0o644)
        _saved_env = dict(os.environ)
        try:
            os.environ["OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES"] = "1"
            t("AUD-04: lock_is_free tightens owned 0644 lock to 0600",
              _esp.lock_is_free(lk) is True and (lk.stat().st_mode & 0o777) == 0o600,
              oct(lk.stat().st_mode & 0o777))
        finally:
            os.environ.clear()
            os.environ.update(_saved_env)
    finally:
        fx_lock.cleanup()

    # Follow-up #5: minimal env and fixed bootctl resolution when overrides off.
    _saved_env = dict(os.environ)
    try:
        os.environ.pop("OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES", None)
        os.environ["PATH"] = "/tmp/evil-bin:/usr/bin:/bin"
        os.environ["LD_PRELOAD"] = "/tmp/evil.so"
        os.environ["PYTHONPATH"] = "/tmp/evil-py"
        os.environ["OMAFAZE_ESP_BOOTCTL"] = "/tmp/evil-bootctl"
        se = _esp._safe_subprocess_env()
        rb = _esp._resolve_bootctl()
        t("follow-up #5: esp-cleanup _safe_subprocess_env strips unsafe env and resets PATH",
          "LD_PRELOAD" not in se
          and "PYTHONPATH" not in se
          and "OMAFAZE_ESP_BOOTCTL" not in se
          and se.get("PATH") == "/usr/bin:/bin"
          and "/usr/local/" not in se.get("PATH", "")
          and "/tmp/evil-bin" not in se.get("PATH", ""),
          repr(se))
        t("follow-up #5: esp-cleanup _resolve_bootctl ignores attacker PATH and override",
          rb != "/tmp/evil-bootctl"
          and (rb == "" or rb.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/"))),
          repr(rb))
        # End-to-end child process test using _safe_subprocess_env().
        child = subprocess.run(
            [sys.executable, "-c",
             "import json, os; print(json.dumps({'PATH': os.environ.get('PATH'), 'LD_PRELOAD': os.environ.get('LD_PRELOAD'), 'PYTHONPATH': os.environ.get('PYTHONPATH'), 'OV': os.environ.get('OMAFAZE_ESP_BOOTCTL')}))"],
            capture_output=True, text=True, env=_esp._safe_subprocess_env(),
        )
        child_env = json.loads(child.stdout) if child.returncode == 0 else {}
        t("batch D: esp-cleanup child process receives sanitized PATH=/usr/bin:/bin",
          child.returncode == 0
          and child_env.get("PATH") == "/usr/bin:/bin"
          and child_env.get("LD_PRELOAD") is None
          and child_env.get("PYTHONPATH") is None
          and child_env.get("OV") is None,
          repr((child.returncode, child.stdout, child.stderr)))
        # Dangling symlink override in efivars must fail closed.
        fx_ovr = Fixture()
        try:
            dangling = fx_ovr.efivars / "LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
            dangling.symlink_to(fx_ovr.tmp / "nonexistent")
            t("batch F: esp-cleanup efi_overrides_present fails closed on dangling symlink",
              _esp.efi_overrides_present(fx_ovr.efivars, "") is True)
        finally:
            fx_ovr.cleanup()
        # Direct CLI esp-cleanup-dryrun.py must ignore ungated OMAFAZE_ESP_BOOTCTL and attacker PATH.
        fx_cli = Fixture()
        try:
            evil_dir = fx_cli.tmp / "evil-cli-bin"
            evil_dir.mkdir()
            marker = fx_cli.tmp / "evil-ran"
            evil_bc = evil_dir / "bootctl"
            evil_bc.write_text(f"#!/bin/sh\necho EVIL > '{marker}'\necho 'Current Entry: evil.efi'\n")
            evil_bc.chmod(0o755)
            cli_env = {
                "PATH": f"{evil_dir}:/usr/bin:/bin",
                "HOME": str(fx_cli.tmp),
                "OMAFAZE_ESP_BOOTCTL": str(evil_bc),
            }
            r_cli = subprocess.run(
                [sys.executable, str(HELPER),
                 "--esp-dir", str(fx_cli.boot),
                 "--evidence-base", str(fx_cli.evbase),
                 "--loader-conf", str(fx_cli.loader_conf),
                 "--cmdline-file", str(fx_cli.cmdline_file)],
                capture_output=True, text=True, env=cli_env,
            )
            t("blocker 2: direct CLI esp-cleanup-dryrun.py ignores ungated OMAFAZE_ESP_BOOTCTL and attacker PATH",
              r_cli.returncode == 0 and not marker.exists(),
              repr((r_cli.returncode, r_cli.stderr, marker.exists())))
        finally:
            fx_cli.cleanup()
    finally:
        os.environ.clear()
        os.environ.update(_saved_env)

    print("\n%d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
