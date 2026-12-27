#!/usr/bin/env python3
"""Unprivileged offline unit tests for omafaze-recovery-modules and its hook/unit."""
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "integrations" / "omarchy" / "omafaze-recovery-modules"
HOOK = ROOT / "integrations" / "omarchy" / "03-omafaze-preserve-recovery-modules.hook"
UNIT = ROOT / "integrations" / "omarchy" / "omafaze-recovery-modules.service"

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


def make_pe_with_uname(kver: str) -> bytes:
    """Build a minimal valid PE32+ binary containing a .uname section (readable by pefile)."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)  # e_lfanew

    sec_name = b".uname\x00\x00"
    uname_data = kver.encode("utf-8") + b"\x00"
    raw_size = 0x200
    raw_ptr = 0x200
    sec_bytes = uname_data.ljust(raw_size, b"\x00")

    pe_sig = b"PE\x00\x00"
    # COFF header: Machine=AMD64, NumberOfSections=1, SizeOfOptionalHeader=240
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    # Optional header PE32+ (240 bytes)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x020B)       # Magic PE32+
    struct.pack_into("<I", opt, 32, 0x1000)      # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)       # FileAlignment
    struct.pack_into("<I", opt, 56, 0x2000)      # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)       # SizeOfHeaders
    struct.pack_into("<I", opt, 108, 16)         # NumberOfRvaAndSizes
    # Section header (40 bytes)
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        sec_name, len(uname_data), 0x1000, raw_size, raw_ptr,
        0, 0, 0, 0, 0x40000040,
    )
    headers = bytes(dos) + pe_sig + coff + bytes(opt) + sec_hdr
    headers = headers.ljust(raw_ptr, b"\x00")
    return headers + sec_bytes


def write_pkg_zst(path: Path, members):
    """Create a .pkg.tar.zst from list of (name, kind, payload_or_target)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, kind, data in members:
            info = tarfile.TarInfo(name=name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tf.addfile(info)
            elif kind == "reg":
                info.type = tarfile.REGTYPE
                info.mode = 0o644
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            elif kind == "sym":
                info.type = tarfile.SYMTYPE
                info.mode = 0o777
                info.linkname = data
                tf.addfile(info)
            elif kind == "lnk":
                info.type = tarfile.LNKTYPE
                info.linkname = data
                tf.addfile(info)
    proc = subprocess.run(
        ["zstd", "-q", "-f", "-o", str(path)],
        input=buf.getvalue(),
        check=True,
    )
    assert proc.returncode == 0


def populate_modules(base: Path, kver: str, dep_text=b"kernel/drivers/net/mt7921e.ko.zst:\n"):
    mdir = base / kver
    (mdir / "kernel" / "drivers" / "net").mkdir(parents=True, exist_ok=True)
    (mdir / "kernel" / "drivers" / "net" / "mt7921e.ko.zst").write_bytes(b"fake-wifi-mod")
    (mdir / "kernel" / "drivers" / "hid").mkdir(parents=True, exist_ok=True)
    (mdir / "kernel" / "drivers" / "hid" / "i2c-hid-acpi.ko.zst").write_bytes(b"fake-touchpad-mod")
    (mdir / "build").mkdir(parents=True, exist_ok=True)
    (mdir / "build" / "huge-header.h").write_bytes(b"excluded")
    (mdir / "source").mkdir(parents=True, exist_ok=True)
    (mdir / "source" / "Makefile").write_bytes(b"excluded")
    (mdir / "vmlinuz").write_bytes(b"excluded-kernel")
    (mdir / "modules.dep").write_bytes(dep_text)
    (mdir / "pkgbase").write_text("linux-omarchy\n")
    return mdir


class Fixture:
    def __init__(self, rec_kver="7.3.6-17-omarchy", running_kver="7.3.10-6-omarchy"):
        self.tmp = Path(tempfile.mkdtemp(prefix="omafaze-rm-test-"))
        self.state = self.tmp / "state"
        self.boot = self.tmp / "boot"
        self.etc = self.tmp / "etc"
        self.mods = self.tmp / "modules"
        self.calls = self.tmp / "calls.log"
        self.calls.write_text("")
        self.ctl_file = self.tmp / "ctl.json"
        self.ctl_file.write_text("{}")
        for d in (self.state, self.boot / "EFI" / "Linux", self.etc, self.mods):
            d.mkdir(parents=True, exist_ok=True)
        (self.etc / "enrolled").write_text("1\n")
        pe = make_pe_with_uname(rec_kver)
        self.rec_sha = hashlib.sha256(pe).hexdigest()
        self.rec_entry = "omafaze-recovery-%s.efi" % self.rec_sha
        (self.boot / "EFI" / "Linux" / self.rec_entry).write_bytes(pe)
        (self.etc / "cmdline").write_text(
            "root=/dev/mapper/omafaze-root omafaze.unlock=1 omafaze.fallback=%s\n"
            % self.rec_entry
        )
        self.running_kver = running_kver
        self.rec_kver = rec_kver
        self._write_fakes()

    def _write_fakes(self):
        for name, body in (
            ("mount-fake", "#!/usr/bin/env python3\nimport json, os, sys\n"
             "c = json.loads(open(os.environ['RM_CTL']).read())\n"
             "open(os.environ['RM_CALLS'],'a').write('mount ' + ' '.join(sys.argv[1:]) + '\\n')\n"
             "sys.exit(c.get('mount_rc', 0))\n"),
            ("umount-fake", "#!/usr/bin/env python3\nimport json, os, sys\n"
             "c = json.loads(open(os.environ['RM_CTL']).read())\n"
             "open(os.environ['RM_CALLS'],'a').write('umount ' + ' '.join(sys.argv[1:]) + '\\n')\n"
             "sys.exit(c.get('umount_rc', 0))\n"),
            ("systemctl-fake", "#!/usr/bin/env python3\nimport json, os, sys\n"
             "c = json.loads(open(os.environ['RM_CTL']).read())\n"
             "open(os.environ['RM_CALLS'],'a').write('systemctl ' + ' '.join(sys.argv[1:]) + '\\n')\n"
             "sys.exit(0 if c.get('udevd_active', False) else 3)\n"),
            ("udevadm-fake", "#!/usr/bin/env python3\nimport os, sys\n"
             "open(os.environ['RM_CALLS'],'a').write('udevadm ' + ' '.join(sys.argv[1:]) + '\\n')\n"
             "sys.exit(0)\n"),
            ("depmod-fake", "#!/usr/bin/env python3\nimport json, os, sys\nfrom pathlib import Path\n"
             "c = json.loads(open(os.environ['RM_CTL']).read())\n"
             "open(os.environ['RM_CALLS'],'a').write('depmod ' + ' '.join(sys.argv[1:]) + '\\n')\n"
             "if c.get('depmod_rc', 0) != 0:\n"
             "    sys.stderr.write('simulated depmod error\\n')\n"
             "    sys.exit(c['depmod_rc'])\n"
             "assert len(sys.argv) == 5 and sys.argv[1] == '-a' and sys.argv[2] == '-b', sys.argv\n"
             "base = Path(sys.argv[3]) / 'lib' / 'modules' / sys.argv[4]\n"
             "assert (base / 'kernel' / 'mt7921e.ko.zst').is_file(), f'missing mod under {base}'\n"
             "if c.get('depmod_empty', False):\n"
             "    (base / 'modules.dep').write_bytes(b'')\n"
             "else:\n"
             "    (base / 'modules.dep').write_bytes(b'kernel/mt7921e.ko.zst:\\n')\n"
             "sys.exit(0)\n"),
        ):
            p = self.tmp / name
            p.write_text(body)
            p.chmod(0o755)

    def env(self, **extra):
        e = dict(os.environ)
        e.update({
            "OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES": "1",
            "OMAFAZE_RM_STATE_DIR": str(self.state),
            "OMAFAZE_RM_BOOT_DIR": str(self.boot),
            "OMAFAZE_RM_ETC_DIR": str(self.etc),
            "OMAFAZE_RM_MODULES_DIR": str(self.mods),
            "OMAFAZE_RM_UNAME": self.running_kver,
            "OMAFAZE_RM_CHECK_UID0": "0",
            "OMAFAZE_RM_MOUNT_BIN": str(self.tmp / "mount-fake"),
            "OMAFAZE_RM_UMOUNT_BIN": str(self.tmp / "umount-fake"),
            "OMAFAZE_RM_SYSTEMCTL_BIN": str(self.tmp / "systemctl-fake"),
            "OMAFAZE_RM_UDEVADM_BIN": str(self.tmp / "udevadm-fake"),
            "OMAFAZE_RM_DEPMOD_BIN": str(self.tmp / "depmod-fake"),
            "RM_CALLS": str(self.calls),
            "RM_CTL": str(self.ctl_file),
        })
        e.update(extra)
        return e

    def run(self, args, **extra):
        return subprocess.run(
            [sys.executable, str(HELPER)] + args,
            capture_output=True, text=True, env=self.env(**extra),
        )

    def read_calls(self):
        return self.calls.read_text()

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def main():
    # 1. status & resolve_recovery_kver (including missing state).
    fx = Fixture()
    r = fx.run(["status", "--json"])
    st = json.loads(r.stdout)
    t("status: resolves .uname from recovery UKI & reports missing",
      r.returncode == 0
      and st["recovery_kver"] == "7.3.6-17-omarchy"
      and st["available"] is False
      and st["source"] == "missing"
      and "backfill --pkg" in (st["backfill_hint"] or ""),
      r.stdout + r.stderr)

    # 2. preserve skips when unenrolled.
    populate_modules(fx.mods, "7.3.6-17-omarchy")
    (fx.etc / "enrolled").unlink()
    r_un = fx.run(["preserve", "--json"])
    t("preserve: skips cleanly when unenrolled",
      r_un.returncode == 0 and json.loads(r_un.stdout)["reason"] == "not-enrolled"
      and not (fx.state / "recovery-modules" / "7.3.6-17-omarchy").exists(),
      r_un.stdout)
    (fx.etc / "enrolled").write_text("1\n")

    # 3. preserve skips when live dir is a mountpoint (no self-copy).
    r_mp = fx.run(["preserve", "--json"], OMAFAZE_RM_FORCE_MOUNTPOINT="1")
    t("preserve: skips when live modules dir is a mountpoint",
      r_mp.returncode == 0 and json.loads(r_mp.stdout)["reason"] == "live-is-mountpoint",
      r_mp.stdout)

    # 4. preserve --dry-run does not write.
    r_dr = fx.run(["--dry-run", "preserve", "--json"])
    t("preserve --dry-run: previews without writing",
      r_dr.returncode == 0 and json.loads(r_dr.stdout)["action"] == "would-preserve"
      and not (fx.state / "recovery-modules" / "7.3.6-17-omarchy").exists(),
      r_dr.stdout)

    # 5. preserve copies runtime modules (excludes build/source/vmlinuz) & prunes only superseded.
    stale_dir = fx.state / "recovery-modules" / "7.2.0-1-omarchy"
    stale_dir.mkdir(parents=True, exist_ok=True)
    (stale_dir / "modules.dep").write_bytes(b"old")
    run_keep = fx.state / "recovery-modules" / "7.3.10-6-omarchy"
    run_keep.mkdir(parents=True, exist_ok=True)
    (run_keep / "modules.dep").write_bytes(b"running")
    r_p = fx.run(["preserve", "--json"])
    pres = fx.state / "recovery-modules" / "7.3.6-17-omarchy"
    t("preserve: copies runtime modules, excludes build/source/vmlinuz, prunes superseded only",
      r_p.returncode == 0
      and json.loads(r_p.stdout)["action"] == "preserved"
      and (pres / "modules.dep").is_file()
      and (pres / "kernel" / "drivers" / "net" / "mt7921e.ko.zst").is_file()
      and (pres / "kernel" / "drivers" / "hid" / "i2c-hid-acpi.ko.zst").is_file()
      and not (pres / "build").exists()
      and not (pres / "source").exists()
      and not (pres / "vmlinuz").exists()
      and not stale_dir.exists()
      and run_keep.exists(),
      r_p.stdout + r_p.stderr)

    # 6. Second preserve is idempotent fast-path.
    r_p2 = fx.run(["preserve", "--json"])
    t("preserve: second run reports already-preserved",
      r_p2.returncode == 0 and json.loads(r_p2.stdout)["action"] == "already-preserved",
      r_p2.stdout)
    fx.cleanup()

    # 7. mount & unmount behavior (including Refinements 1 & 2).
    fx = Fixture(rec_kver="7.3.6-17-omarchy", running_kver="7.3.6-17-omarchy")
    populate_modules(fx.state / "recovery-modules", "7.3.6-17-omarchy")
    # 7a. No-op when live modules exist.
    populate_modules(fx.mods, "7.3.6-17-omarchy")
    r_noop = fx.run(["mount", "--json"])
    t("mount: no-op when live modules.dep exists",
      r_noop.returncode == 0 and json.loads(r_noop.stdout)["reason"] == "live-modules-present"
      and fx.read_calls() == "",
      r_noop.stdout + fx.read_calls())
    shutil.rmtree(fx.mods / "7.3.6-17-omarchy")

    # 7b. Refuses symlink mountpoint.
    (fx.mods / "7.3.6-17-omarchy").symlink_to(fx.tmp)
    r_sym = fx.run(["mount", "--json"])
    t("mount: refuses symlink mountpoint",
      r_sym.returncode == 1 and "symlink" in r_sym.stderr,
      r_sym.stderr)
    (fx.mods / "7.3.6-17-omarchy").unlink()

    # 7c. Refuses non-empty dir without modules.dep.
    (fx.mods / "7.3.6-17-omarchy").mkdir()
    (fx.mods / "7.3.6-17-omarchy" / "stray").write_text("x")
    r_ne = fx.run(["mount", "--json"])
    t("mount: refuses non-empty mountpoint",
      r_ne.returncode == 1 and "non-empty" in r_ne.stderr,
      r_ne.stderr)
    (fx.mods / "7.3.6-17-omarchy" / "stray").unlink()

    # 7d. Cleanly reuses empty leftover dir (Refinement 1); skips udevadm when udevd inactive.
    fx.calls.write_text("")
    r_m = fx.run(["mount", "--json"], OMAFAZE_RM_FORCE_MOUNTPOINT="0")
    calls_m = fx.read_calls()
    t("mount: reuses empty dir, ro bind-mounts, skips trigger when udevd inactive",
      r_m.returncode == 0
      and json.loads(r_m.stdout)["reused_empty_mountpoint"] is True
      and json.loads(r_m.stdout)["udevadm_triggered"] is False
      and "mount --bind" in calls_m
      and "mount -o remount,ro,bind" in calls_m
      and "udevadm" not in calls_m,
      r_m.stdout + r_m.stderr + calls_m)

    # 7e. Triggers pci/i2c/hid/net/acpi/platform when udevd already active (Refinement 2).
    fx.calls.write_text("")
    fx.ctl_file.write_text(json.dumps({"udevd_active": True}))
    r_mt = fx.run(["mount", "--json"], OMAFAZE_RM_FORCE_MOUNTPOINT="0")
    calls_mt = fx.read_calls()
    t("mount: fallback udevadm trigger includes pci/i2c/hid/net/acpi/platform",
      r_mt.returncode == 0
      and json.loads(r_mt.stdout)["udevadm_triggered"] is True
      and all("--subsystem-match=%s" % s in calls_mt
              for s in ("pci", "i2c", "hid", "net", "acpi", "platform")),
      r_mt.stdout + calls_mt)

    # 7f. unmount handles busy cleanly (exit 0) and removes empty dir when unmounted.
    fx.calls.write_text("")
    fx.ctl_file.write_text(json.dumps({"umount_rc": 32}))
    r_busy = fx.run(["unmount", "--json"], OMAFAZE_RM_FORCE_MOUNTPOINT="1")
    t("unmount: exits 0 gracefully when busy",
      r_busy.returncode == 0 and json.loads(r_busy.stdout)["action"] == "busy",
      r_busy.stdout + r_busy.stderr)
    fx.ctl_file.write_text(json.dumps({"umount_rc": 0}))
    r_um = fx.run(["unmount", "--json"], OMAFAZE_RM_FORCE_MOUNTPOINT="0")
    t("unmount: removes empty mountpoint directory",
      r_um.returncode == 0 and not (fx.mods / "7.3.6-17-omarchy").exists(),
      r_um.stdout + r_um.stderr)
    fx.cleanup()

    # 8. backfill via --from-dir and --pkg (.pkg.tar.zst via zstd -dc | tarfile).
    fx = Fixture()
    snap = fx.tmp / "snap"
    populate_modules(snap / "usr" / "lib" / "modules", "7.3.6-17-omarchy")
    r_bf_dir = fx.run(["backfill", "--from-dir", str(snap), "--json"])
    pres = fx.state / "recovery-modules" / "7.3.6-17-omarchy"
    t("backfill --from-dir: extracts runtime modules excluding build/source/vmlinuz",
      r_bf_dir.returncode == 0
      and json.loads(r_bf_dir.stdout)["action"] == "backfilled"
      and (pres / "modules.dep").is_file()
      and not (pres / "build").exists()
      and not (pres / "vmlinuz").exists(),
      r_bf_dir.stdout + r_bf_dir.stderr)
    shutil.rmtree(pres)

    good_pkg = fx.tmp / "linux-omarchy-7.3.6-17.pkg.tar.zst"
    write_pkg_zst(good_pkg, [
        ("usr/lib/modules/7.3.6-17-omarchy/", "dir", None),
        ("usr/lib/modules/7.3.6-17-omarchy/modules.dep", "reg", b"kernel/mt7921e.ko.zst:\n"),
        ("usr/lib/modules/7.3.6-17-omarchy/kernel/mt7921e.ko.zst", "reg", b"wifi"),
        ("usr/lib/modules/7.3.6-17-omarchy/build/skip.h", "reg", b"skip"),
        ("usr/lib/modules/7.3.6-17-omarchy/vmlinuz", "reg", b"skip"),
        ("usr/lib/modules/7.3.6-17-omarchy/kernel/alias.ko.zst", "sym", "mt7921e.ko.zst"),
    ])
    fx.calls.write_text("")
    r_bf_pkg = fx.run(["backfill", "--pkg", str(good_pkg), "--json"])
    bf_pkg_out = json.loads(r_bf_pkg.stdout) if r_bf_pkg.returncode == 0 else {}
    t("backfill --pkg (.pkg.tar.zst via zstd -dc | tarfile): succeeds & excludes build/vmlinuz",
      r_bf_pkg.returncode == 0
      and bf_pkg_out.get("depmod_generated") is False
      and "depmod " not in fx.read_calls()
      and (pres / "modules.dep").is_file()
      and (pres / "kernel" / "mt7921e.ko.zst").is_file()
      and (pres / "kernel" / "alias.ko.zst").is_symlink()
      and not (pres / "build").exists()
      and not (pres / "vmlinuz").exists(),
      r_bf_pkg.stdout + r_bf_pkg.stderr + fx.read_calls())

    # Raw .pkg.tar.zst omitting modules.dep runs depmod -a -b on staging root.
    shutil.rmtree(pres)
    raw_pkg = fx.tmp / "linux-omarchy-7.3.6-17-raw.pkg.tar.zst"
    write_pkg_zst(raw_pkg, [
        ("usr/lib/modules/7.3.6-17-omarchy/", "dir", None),
        ("usr/lib/modules/7.3.6-17-omarchy/kernel/mt7921e.ko.zst", "reg", b"wifi"),
        ("usr/lib/modules/7.3.6-17-omarchy/build/skip.h", "reg", b"skip"),
        ("usr/lib/modules/7.3.6-17-omarchy/vmlinuz", "reg", b"skip"),
    ])
    fx.calls.write_text("")
    fx.ctl_file.write_text("{}")
    r_raw = fx.run(["backfill", "--pkg", str(raw_pkg), "--json"])
    raw_out = json.loads(r_raw.stdout) if r_raw.returncode == 0 else {}
    leftovers = [n for n in os.listdir(fx.state / "recovery-modules") if n.startswith(".")]
    t("backfill --pkg: runs depmod -a -b on staging root when modules.dep omitted",
      r_raw.returncode == 0
      and raw_out.get("depmod_generated") is True
      and "depmod -a -b " in fx.read_calls()
      and " 7.3.6-17-omarchy" in fx.read_calls()
      and (pres / "modules.dep").read_bytes() == b"kernel/mt7921e.ko.zst:\n"
      and not (pres / "build").exists()
      and not (pres / "vmlinuz").exists()
      and not leftovers,
      r_raw.stdout + r_raw.stderr + fx.read_calls() + str(leftovers))

    # depmod failure fails closed with clean staging cleanup.
    shutil.rmtree(pres)
    fx.calls.write_text("")
    fx.ctl_file.write_text(json.dumps({"depmod_rc": 1}))
    r_df = fx.run(["backfill", "--pkg", str(raw_pkg), "--json"])
    leftovers_df = [n for n in os.listdir(fx.state / "recovery-modules") if n.startswith(".")]
    t("backfill --pkg: fails closed when depmod exits nonzero & cleans staging",
      r_df.returncode == 1
      and "depmod failed" in r_df.stderr
      and not pres.exists()
      and not leftovers_df,
      r_df.stdout + r_df.stderr + str(leftovers_df))

    # Real depmod on a package with no modules produces empty modules.dep -> fails closed.
    no_mod_pkg = fx.tmp / "linux-omarchy-7.3.6-17-empty.pkg.tar.zst"
    write_pkg_zst(no_mod_pkg, [
        ("usr/lib/modules/7.3.6-17-omarchy/", "dir", None),
        ("usr/lib/modules/7.3.6-17-omarchy/pkgbase", "reg", b"linux-omarchy\n"),
    ])
    fx.ctl_file.write_text("{}")
    r_real_empty = fx.run(
        ["backfill", "--pkg", str(no_mod_pkg), "--json"],
        OMAFAZE_RM_DEPMOD_BIN=shutil.which("depmod") or "depmod",
    )
    leftovers_re = [n for n in os.listdir(fx.state / "recovery-modules") if n.startswith(".")]
    t("backfill --pkg: real depmod empty modules.dep fails closed & cleans staging",
      r_real_empty.returncode == 1
      and "missing non-empty modules.dep" in r_real_empty.stderr
      and not pres.exists()
      and not leftovers_re,
      r_real_empty.stdout + r_real_empty.stderr + str(leftovers_re))

    # Symlink modules.dep refused without invoking depmod.
    sym_mdep_pkg = fx.tmp / "linux-omarchy-7.3.6-17-sym.pkg.tar.zst"
    write_pkg_zst(sym_mdep_pkg, [
        ("usr/lib/modules/7.3.6-17-omarchy/modules.dep", "sym", "other"),
        ("usr/lib/modules/7.3.6-17-omarchy/kernel/mt7921e.ko.zst", "reg", b"wifi"),
    ])
    fx.calls.write_text("")
    r_sym_mdep = fx.run(["backfill", "--pkg", str(sym_mdep_pkg), "--json"])
    t("backfill --pkg: rejects symlink modules.dep without calling depmod",
      r_sym_mdep.returncode == 1
      and "invalid modules.dep" in r_sym_mdep.stderr
      and "depmod " not in fx.read_calls(),
      r_sym_mdep.stdout + r_sym_mdep.stderr + fx.read_calls())

    # Reject wrong kernel version pkg.
    wrong_pkg = fx.tmp / "linux-omarchy-7.3.10-6.pkg.tar.zst"
    write_pkg_zst(wrong_pkg, [
        ("usr/lib/modules/7.3.10-6-omarchy/modules.dep", "reg", b"x:\n"),
    ])
    r_wrong = fx.run(["backfill", "--pkg", str(wrong_pkg), "--json"])
    t("backfill --pkg: rejects mismatched kernel version",
      r_wrong.returncode == 1 and "7.3.10-6-omarchy" in r_wrong.stderr,
      r_wrong.stderr)

    # Reject path traversal and escaping symlinks.
    trav_pkg = fx.tmp / "trav.pkg.tar.zst"
    write_pkg_zst(trav_pkg, [
        ("usr/lib/modules/7.3.6-17-omarchy/../evil", "reg", b"bad"),
    ])
    r_trav = fx.run(["backfill", "--pkg", str(trav_pkg), "--json"])
    t("backfill --pkg: rejects path traversal",
      r_trav.returncode == 1 and "unsafe archive path" in r_trav.stderr,
      r_trav.stderr)

    esc_pkg = fx.tmp / "esc.pkg.tar.zst"
    write_pkg_zst(esc_pkg, [
        ("usr/lib/modules/7.3.6-17-omarchy/modules.dep", "reg", b"x:\n"),
        ("usr/lib/modules/7.3.6-17-omarchy/evil-link", "sym", "../../../../etc/passwd"),
    ])
    r_esc = fx.run(["backfill", "--pkg", str(esc_pkg), "--json"])
    t("backfill --pkg: rejects escaping symlink",
      r_esc.returncode == 1 and "escaping symlink" in r_esc.stderr,
      r_esc.stderr)
    fx.cleanup()

    # 9. ALPM hook & systemd unit contracts.
    hook_text = HOOK.read_text()
    t("hook: PreTransaction, Upgrade/Remove, no AbortOnFail, invokes preserve",
      "When = PreTransaction" in hook_text
      and "Operation = Upgrade" in hook_text
      and "Operation = Remove" in hook_text
      and "AbortOnFail" not in hook_text
      and "omafaze-recovery-modules preserve" in hook_text,
      hook_text)
    unit_text = UNIT.read_text()
    t("unit: ordered after systemd-remount-fs, before udevd/modules-load, no local-fs cycle",
      "DefaultDependencies=no" in unit_text
      and "After=systemd-remount-fs.service" in unit_text
      and "local-fs.target" not in unit_text
      and "Before=systemd-modules-load.service systemd-udevd.service systemd-udev-trigger.service" in unit_text
      and "ConditionPathExists=!/usr/lib/modules/%v/modules.dep" in unit_text
      and "ConditionPathExists=/var/lib/omafaze-disk/recovery-modules/%v/modules.dep" in unit_text
      and "WantedBy=sysinit.target" in unit_text,
      unit_text)

    print("\n%d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
