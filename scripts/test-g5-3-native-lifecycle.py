#!/usr/bin/env python3
"""Offline + disposable-guest regression suite for G5-3 (P1-P4).

All execution is unprivileged and confined to temporary fixture directories and
bubblewrap user namespaces. No physical host boot, TPM, LUKS, firmware, or
installed package state is modified.
"""
import base64
import fcntl
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TARGET = REPO / "target" / "test-tmp"
TARGET.mkdir(parents=True, exist_ok=True)
UPSTREAM_PKG = Path(os.environ.get(
    "OMAFAZE_OMARCHY_UPSTREAM_PKG",
    "/var/cache/pacman/pkg/omarchy-4.6.1-1-x86_64.pkg.tar.zst"))
CA_HOST = Path("/usr/share/omarchy/default/boot/omarchy-secure-boot-ca.pem")
TPM_HOOK = Path("/etc/initcpio/hooks/tpm-unlock")
ENCRYPT_HOOK = Path("/usr/lib/initcpio/hooks/encrypt")
CA_SHA256 = "b9b3aef73dd1b80336f2ecd768a96d7697decbc1e22e23c6f9311c069c997307"

FAILS = []
PASSES = []
SKIPS = []


def ok(label):
    PASSES.append(label)
    print(f"PASS {label}")


def fail(label, detail=""):
    FAILS.append((label, detail))
    print(f"FAIL {label}" + (f": {detail}" if detail else ""))


def skip(label, detail=""):
    SKIPS.append((label, detail))
    print(f"SKIP {label}" + (f": {detail}" if detail else ""))


def check(cond, label, detail=""):
    if cond:
        ok(label)
    else:
        fail(label, detail)
    return cond


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def cpio_archive(entries):
    out = bytearray()
    ino = 1
    for path, mode, data in entries:
        name = path.encode() + b"\x00"
        hdr = b"070701" + b"".join(("%08x" % x).encode() for x in [
            ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0])
        out += hdr + name
        while len(out) % 4:
            out.append(0)
        out += data
        while len(out) % 4:
            out.append(0)
        ino += 1
    trailer = b"TRAILER!!!\x00"
    hdr = b"070701" + b"".join(("%08x" % x).encode() for x in [
        0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(trailer), 0])
    out += hdr + trailer
    while len(out) % 4:
        out.append(0)
    return bytes(out)


def esl_x509(der):
    return (bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072") +
            struct.pack("<III", 28 + 16 + len(der), 0, 16 + len(der)) +
            bytes(16) + der)


def esl_sha256_digest(digest):
    return (bytes.fromhex("2616c4c14c509240aca941f936934328") +
            struct.pack("<III", 28 + 16 + 32, 0, 16 + 32) +
            bytes(16) + digest)


def load_predictor():
    spec = importlib.util.spec_from_file_location(
        "predict", REPO / "scripts" / "predict-physical-uki-pcr.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PREDICT = load_predictor()


def prepare_patched_native(dest):
    if not UPSTREAM_PKG.is_file():
        raise RuntimeError(f"upstream native package missing: {UPSTREAM_PKG}")
    dest.mkdir(parents=True, exist_ok=True)
    subprocess.run(["bsdtar", "-xf", str(UPSTREAM_PKG), "-C", str(dest),
                    "--exclude=.PKGINFO", "--exclude=.BUILDINFO",
                    "--exclude=.MTREE", "--exclude=.INSTALL"],
                   check=True, capture_output=True)
    for patch in sorted((REPO / "packaging/arch/native/patches").glob("*.patch")):
        r = subprocess.run(["patch", "-p1", "--no-backup-if-mismatch", "-d", str(dest)],
                           input=patch.read_bytes(), capture_output=True)
        if r.returncode != 0:
            raise RuntimeError(f"patch failed {patch}: {r.stderr.decode()}")
    for b in ("omarchy-boot-rebuild", "omarchy-boot-sync", "omarchy-boot-switch",
              "omarchy-boot-sync-initcpio", "omarchy-update-boot-splash"):
        os.chmod(dest / "usr/bin" / b, 0o755)
    return dest


class Fixture:
    def __init__(self, *, protected=True, adapter="stub", secondary_bad_sig=False,
                 production_artifacts=True, real_adapter=False):
        self.root = Path(tempfile.mkdtemp(prefix="g53-", dir=TARGET))
        self.protected = protected
        self.adapter_mode = adapter
        self.real_adapter = real_adapter
        self.native_root = self.root / "native"
        prepare_patched_native(self.native_root)
        self._build_ca()
        self._build_etc()
        self._build_modules(secondary_bad_sig)
        self._build_efivars()
        self._build_store_esp(protected, production_artifacts)
        self._build_helpers()
        self._build_fake_bin()
        self._build_archives()
        shutil.copy(REPO / "packaging/arch/native/files/omarchy-boot-coordination",
                    self.root / "omarchy-boot-coordination")
        os.chmod(self.root / "omarchy-boot-coordination", 0o755)
        (self.root / "pacman" / "local").mkdir(parents=True, exist_ok=True)
        (self.root / "pacman" / "local" / "ALPM_DB_VERSION").write_text("9\n")
        self.ensure_run()

    def _build_ca(self):
        self.ca_dir = self.root / "ca"
        self.ca_dir.mkdir()
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(self.ca_dir / "ca.key"), "-out", str(self.ca_dir / "ca.pem"),
            "-days", "2", "-subj", "/CN=G5-3-Fixture-CA"], check=True, capture_output=True)
        self.ca_der = subprocess.check_output([
            "openssl", "x509", "-in", str(self.ca_dir / "ca.pem"), "-outform", "DER"])
        self.ca_sha = hashlib.sha256(self.ca_der).hexdigest()
        # second CA for bad-signature fixtures
        self.bad_ca_dir = self.root / "badca"
        self.bad_ca_dir.mkdir()
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(self.bad_ca_dir / "ca.key"), "-out", str(self.bad_ca_dir / "ca.pem"),
            "-days", "2", "-subj", "/CN=G5-3-Wrong-CA"], check=True, capture_output=True)

    def _sign_pe(self, src, dst, bad=False):
        key = self.bad_ca_dir / "ca.key" if bad else self.ca_dir / "ca.key"
        cert = self.bad_ca_dir / "ca.pem" if bad else self.ca_dir / "ca.pem"
        subprocess.run(["sbsign", "--key", str(key), "--cert", str(cert),
                        "--output", str(dst), str(src)], check=True, capture_output=True)

    def _build_etc(self):
        etc = self.root / "etc"
        etc.mkdir()
        (etc / "mkinitcpio.conf.d").mkdir()
        (etc / "kernel/install.d").mkdir(parents=True)
        (etc / "cmdline.d").mkdir()
        for plugin in ("50-mkinitcpio.install", "90-uki-copy.install"):
            (etc / "kernel/install.d" / plugin).symlink_to("/dev/null")
        (etc / "boot/hooks/pre.d").mkdir(parents=True)
        (etc / "machine-id").write_text("c4f909f1000000000000000000000000\n")
        (etc / "mkinitcpio.conf").write_text(
            "MODULES=()\nBINARIES=()\nFILES=()\n"
            "HOOKS=(base udev autodetect microcode modconf kms keyboard keymap "
            "consolefont block encrypt filesystems fsck)\n")
        for f in sorted(Path("/etc/mkinitcpio.conf.d").glob("*.conf")):
            if f.name == "01-omafaze-disk.conf":
                continue
            shutil.copy(f, etc / "mkinitcpio.conf.d" / f.name)
        if Path("/etc/initcpio").is_dir():
            shutil.copytree("/etc/initcpio", etc / "initcpio", symlinks=True)
        else:
            (etc / "initcpio/hooks").mkdir(parents=True)
            (etc / "initcpio/install").mkdir(parents=True)
        shutil.copy(TPM_HOOK, etc / "initcpio/hooks/tpm-unlock")
        (etc / "kernel/cmdline").write_text(
            "cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:root "
            "root=/dev/mapper/root rw rootflags=subvol=@ omafaze.tpm-token=1\n")
        (etc / "cmdline.d/resume.conf").write_text(
            "resume=/dev/mapper/root resume_offset=1\n")
        self.etc = etc

    def _build_modules(self, secondary_bad_sig):
        self.modules = self.root / "modules"
        self.kernels = {
            "linux-omarchy": ("7.3.10-4-omarchy", self.modules / "7.3.10-4-omarchy/vmlinuz"),
            "linux": ("7.3.6-arch1-2", self.modules / "7.3.6-arch1-2/vmlinuz"),
        }
        for pkg, (kver, vmlinuz) in self.kernels.items():
            d = self.modules / kver
            d.mkdir(parents=True)
            (d / "pkgbase").write_text(pkg + "\n")
            (d / "modules.builtin").write_text(
                "kernel/fs/btrfs/btrfs.ko\nkernel/crypto/aes.ko\n")
            (d / "config").write_text(
                "CONFIG_BTRFS_FS=y\nCONFIG_CRYPTO_AES=y\nCONFIG_CRYPTO_XTS=y\n"
                "CONFIG_INPUT_KEYBOARD=y\nCONFIG_VT_CONSOLE=y\n"
                "CONFIG_NVME_CORE=m\nCONFIG_BLK_DEV_NVME=m\nCONFIG_BLK_DEV_DM=m\n"
                "CONFIG_DM_CRYPT=m\nCONFIG_FAT_FS=m\nCONFIG_VFAT_FS=m\n"
                "CONFIG_NLS_CODEPAGE_437=y\nCONFIG_NLS_ASCII=y\n"
                "CONFIG_NLS_ISO8859_1=m\nCONFIG_NLS_UTF8=m\n")
            raw = self.root / f"raw-{kver}.efi"
            shutil.copy("/usr/lib/systemd/boot/efi/systemd-bootx64.efi", raw)
            self._sign_pe(raw, vmlinuz, bad=(secondary_bad_sig and pkg == "linux"))

    def _build_efivars(self):
        self.efivars = self.root / "efivars"
        self.efivars.mkdir()
        self.db_esl = esl_x509(self.ca_der)
        self._write_efivar("db", self.db_esl)
        self._write_efivar("dbx", b"")
        self._write_efivar("dbxDefault", b"")

    def _write_efivar(self, name, body):
        (self.efivars / f"{name}-d719b2cb-3d3a-4596-a3bc-dad00e67656f").write_bytes(
            struct.pack("<I", 7) + body)

    def _build_store_esp(self, protected, production_artifacts):
        self.varlib = self.root / "var-lib-omarchy"
        self.store = self.varlib / "boot"
        for d in ("images", "current", "keys", "published", "tmp", "transactions"):
            (self.store / d).mkdir(parents=True)
        (self.store / "state").write_text(
            "backend=systemd-boot\nphase=active\nsigning=off\n"
            "secure_boot=enabled\npreferred=linux-omarchy\n")
        self.esp = self.root / "esp"
        (self.esp / "loader/entries").mkdir(parents=True)
        (self.esp / "EFI/Linux").mkdir(parents=True)
        (self.esp / "EFI/systemd").mkdir(parents=True)
        (self.esp / "approval").mkdir()
        if production_artifacts:
            (self.esp / "loader/loader.conf").write_text(
                "default omafaze-7a197712.efi\ntimeout 2\neditor no\n")
            (self.esp / "EFI/Linux/omafaze-7a197712.efi").write_bytes(b"production-uki")
            (self.esp / "approval/manifest.json").write_text('{"fixture":true}\n')
        else:
            (self.esp / "loader/loader.conf").write_text(
                "default omarchy-test.conf\ntimeout 0\n")
        (self.esp / "EFI/systemd/systemd-bootx64.efi").write_bytes(b"loader")
        (self.esp / "loader/entries/omarchy-test.conf").write_text(
            "title Test\nlinux /x/vmlinuz\ninitrd /x/initramfs.img\n"
            "options root=/dev/mapper/root rw\n")
        if protected:
            own = self.store / "omafaze-ownership.conf"
            own.write_text(
                "SCHEMA=1\nOWNER=omafaze-disk\nMODE=protected\n"
                "STORE=/var/lib/omarchy/boot\nESP=/boot\nBOOT=/boot\n"
                "BUILDER=/usr/lib/omarchy/boot-protection/adapter-mkinitcpio\n"
                "VALIDATOR=/usr/lib/omarchy/boot-protection/validate-initramfs.py\n"
                "POLICY=/usr/lib/omarchy/boot-protection/verify-efi-policy.py\n"
                "CA_PEM=/w/ca/ca.pem\n"
                f"CA_SHA256={self.ca_sha}\n"
                "TEST_MODE=1\n")
            os.chmod(own, 0o600)

    def _build_helpers(self):
        hroot = self.root / "usrlib-omarchy" / "boot-protection"
        hroot.mkdir(parents=True)
        for src, dst in [
            (REPO / "packaging/arch/native/files/lib.sh", "lib.sh"),
            (REPO / "packaging/arch/native/files/verify-efi-policy.py", "verify-efi-policy.py"),
            (REPO / "packaging/arch/native/files/qualified-recovery.py", "qualified-recovery.py"),
            (REPO / "integrations/omarchy/validate-initramfs.py", "validate-initramfs.py"),
        ]:
            shutil.copy(src, hroot / dst)
        if self.real_adapter:
            shutil.copy(REPO / "packaging/arch/native/files/adapter-mkinitcpio",
                        hroot / "adapter-mkinitcpio")
            (hroot / "adapter-mkinitcpio").chmod(0o755)
        else:
            (hroot / "adapter-mkinitcpio").write_text('''#!/bin/bash
set -euo pipefail
k=""; o=""
while (($#)); do
  case $1 in
    -k) k=$2; shift 2 ;;
    -g) o=$2; shift 2 ;;
    *) echo "stub adapter: unexpected arg $1" >&2; exit 2 ;;
  esac
done
mode=${TEST_ADAPTER_MODE:-ok}
if [[ $mode == fail-* && $k == *"${mode#fail-}"* ]]; then
  echo "stub adapter: simulated build failure for $k" >&2
  exit 1
fi
case $k in
  7.3.10-4-omarchy) src=/w/prebuilt-linux-omarchy.img ;;
  7.3.6-arch1-2) src=/w/prebuilt-linux.img ;;
  *) exit 1 ;;
esac
if [[ $mode == corrupt-linux && $k == 7.3.6-arch1-2 ]]; then
  printf 'not-a-valid-initramfs' >"$o"
  exit 0
fi
cp -- "$src" "$o"
chmod 0600 "$o"
''')
            (hroot / "adapter-mkinitcpio").chmod(0o755)
        self.helper_root = self.root / "usrlib-omarchy"

    def _build_fake_bin(self):
        fbin = self.root / "fbin"
        fbin.mkdir()
        (fbin / "omarchy-boot-partitions").write_text(
            "#!/bin/sh\nprintf '/boot\\t/boot\\n'\n")
        (fbin / "omarchy-boot-backend").write_text(
            "#!/bin/sh\necho systemd-boot\n")
        (fbin / "findmnt").write_text(
            "#!/bin/sh\n"
            "case \"$*\" in\n"
            "  *\"--mountpoint /\"*) echo /@ ;;\n"
            "  *\"--mountpoint /boot\"*) echo /boot ;;\n"
            "  *) echo / ;;\n"
            "esac\n")
        (fbin / "systemd-run").write_text(
            "#!/bin/bash\n"
            "printf '%s\\n' \"$*\" >> /w/systemd-run.log\n"
            "if [[ ${TEST_SYSTEMD_RUN_FIRE:-0} == 1 ]]; then\n"
            "  args=(\"$@\")\n"
            "  for ((i=0; i<${#args[@]}; i++)); do\n"
            "    if [[ ${args[$i]} == /usr/bin/omarchy-boot-rebuild ]]; then\n"
            "      exec \"${args[@]:$i}\"\n"
            "    fi\n"
            "  done\n"
            "fi\n"
            "exit 0\n")
        # fake sync for interruption cuts
        (fbin / "sync").write_text('''#!/bin/bash
log=/w/sync-stub.log
printf '%s\\n' "$*" >>"$log" 2>/dev/null || true
cut=${TEST_SYNC_CUT:-}
case $cut in
  staging)
    if [[ "$*" == *"/transactions/"* && ! -e /w/.cut-staging ]]; then
      : > /w/.cut-staging; kill -KILL "$PPID"
    fi ;;
  prepared)
    if [[ "$*" == *"/var/lib/omarchy/boot"* && -f /var/lib/omarchy/boot/transaction ]] &&
       grep -q '^STATE=prepared$' /var/lib/omarchy/boot/transaction 2>/dev/null &&
       [[ ! -e /w/.cut-prepared ]]; then
      : > /w/.cut-prepared; kill -KILL "$PPID"
    fi ;;
  committing)
    if [[ "$*" == *"/var/lib/omarchy/boot/current"* && ! -e /w/.cut-committing ]]; then
      : > /w/.cut-committing; kill -KILL "$PPID"
    fi ;;
  cleanup)
    if [[ "$*" == *"/var/lib/omarchy/boot"* && -f /var/lib/omarchy/boot/transaction ]] &&
       grep -q '^STATE=cleanup$' /var/lib/omarchy/boot/transaction 2>/dev/null &&
       [[ ! -e /w/.cut-cleanup ]]; then
      : > /w/.cut-cleanup; kill -KILL "$PPID"
    fi ;;
esac
exit 0
''')
        (fbin / "df").write_text('''#!/bin/sh
if [[ -n ${TEST_DF_SMALL:-} ]]; then
  echo "Avail"
  echo "1024"
  exit 0
fi
if [[ -n ${TEST_DF_SMALL_PATH:-} ]]; then
  echo "Avail"
  case "$*" in
    *"${TEST_DF_SMALL_PATH}"*) echo "1024" ;;
    *) echo "1073741824" ;;
  esac
  exit 0
fi
echo "Avail"
echo "1073741824"
exit 0
''')
        for f in fbin.iterdir():
            f.chmod(0o755)
        self.fbin = fbin

    def _build_archives(self):
        self.archives = {}
        for pkg, (kver, _) in self.kernels.items():
            self.archives[pkg] = self.make_native_initrd(kver)
            (self.root / f"prebuilt-{pkg}.img").write_bytes(self.archives[pkg])

    def make_native_initrd(self, kver, *, hooks=None, extra_entries=(), omit_modules=()):
        entries = []
        for d in ("hooks", "usr", "usr/lib", "usr/lib/modules",
                  f"usr/lib/modules/{kver}", f"usr/lib/modules/{kver}/kernel"):
            entries.append((d, 0o040755, b""))
        hook_line = hooks if hooks is not None else (
            "udev omarchy-splash keymap consolefont tpm-unlock encrypt "
            "omarchy-restore resume")
        config = (f'EARLYHOOKS="udev"\nHOOKS="{hook_line}"\n'
                  'LATEHOOKS="omarchy-splash omarchy-snapshot-overlay omarchy-restore"\n'
                  'CLEANUPHOOKS="udev"\nEMERGENCYHOOKS="omarchy-splash"\n')
        entries.append(("config", 0o100644, config.encode()))
        entries.append(("hooks/tpm-unlock", 0o100644, TPM_HOOK.read_bytes()))
        entries.append(("hooks/encrypt", 0o100644, ENCRYPT_HOOK.read_bytes()))
        for m in ("nvme", "nvme-core", "dm-mod", "dm-crypt", "fat", "vfat",
                  "nls_cp437", "nls_ascii", "nls_iso8859-1", "nls_utf8"):
            if m in omit_modules:
                continue
            entries.append((f"usr/lib/modules/{kver}/kernel/{m}.ko", 0o100644, b"module"))
        entries.append((f"usr/lib/modules/{kver}/modules.builtin", 0o100644,
                        b"kernel/fs/btrfs/btrfs.ko\n"))
        entries.extend(extra_entries)
        return cpio_archive(entries)

    def make_production_initrd(self, *, kver="7.3.10-4-omarchy", hook_name="omafaze-disk",
                               hooks=None, elf_bytes=None, enrollment=None,
                               extra_entries=(), omit_modules=()):
        entries = []
        for d in ("hooks", "usr", "usr/bin", "usr/lib", "usr/lib/modules",
                  f"usr/lib/modules/{kver}", f"usr/lib/modules/{kver}/kernel",
                  "etc", "etc/omafaze-disk", "etc/omafaze-disk/enrollment"):
            entries.append((d, 0o040755, b""))
        hook_line = hooks if hooks is not None else (
            "udev omarchy-splash keymap consolefont omafaze-disk omarchy-restore resume")
        config = (f'EARLYHOOKS="udev"\nHOOKS="{hook_line}"\n'
                  'LATEHOOKS="omarchy-splash omarchy-snapshot-overlay omarchy-restore"\n'
                  'CLEANUPHOOKS="udev"\nEMERGENCYHOOKS="omarchy-splash"\n')
        entries.append(("config", 0o100644, config.encode()))
        hook_bytes = (REPO / "integrations/omarchy/mkinitcpio-hook-omafaze-disk").read_bytes()
        entries.append((f"hooks/{hook_name}", 0o100644, hook_bytes))
        if elf_bytes is None:
            elf_bytes = Path("/usr/bin/omafaze-disk").read_bytes() if Path(
                "/usr/bin/omafaze-disk").is_file() else b"\x7fELFfixture"
        entries.append(("usr/bin/omafaze-disk", 0o100755, elf_bytes))
        if enrollment is None:
            enrollment = {
                "enrollment.json": b'{"schema_version":1,"fixture":true}\n',
                "signer.pub": b"signer-pub\n",
                "sealed.pub": b"sealed-pub\n",
                "sealed.priv": b"sealed-priv\n",
            }
        for name, data in enrollment.items():
            entries.append((f"etc/omafaze-disk/enrollment/{name}", 0o100600, data))
        for m in ("nvme", "nvme-core", "dm-mod", "dm-crypt", "fat", "vfat",
                  "nls_cp437", "nls_ascii", "nls_iso8859-1", "nls_utf8"):
            if m in omit_modules:
                continue
            entries.append((f"usr/lib/modules/{kver}/kernel/{m}.ko", 0o100644, b"module"))
        entries.append((f"usr/lib/modules/{kver}/modules.builtin", 0o100644,
                        b"kernel/fs/btrfs/btrfs.ko\n"))
        entries.extend(extra_entries)
        return cpio_archive(entries)

    def write_enrollment(self, files):
        d = self.root / "enrollment"
        if d.exists():
            shutil.rmtree(d)
        d.mkdir()
        for name, data in files.items():
            (d / name).write_bytes(data)
        self.enrollment_dir = d
        return d

    def bwrap(self, argv, env=None, extra_binds=(), use_sync_stub=False,
              use_df_stub=False, use_sync=False, input=None):
        args = [
            "bwrap", "--unshare-all", "--uid", "0", "--gid", "0",
            "--die-with-parent", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc",
            "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib", "/lib64",
            "--proc", "/proc", "--dev", "/dev",
            "--bind", str(self.root / "run"), "/run",
            "--tmpfs", "/tmp",
            "--bind", str(self.varlib), "/var/lib/omarchy",
            "--bind", str(self.esp), "/boot",
            "--bind", str(self.modules), "/usr/lib/modules",
            "--bind", str(self.efivars), "/sys/firmware/efi/efivars",
            "--bind", str(self.root / "pacman"), "/var/lib/pacman",
            "--bind", str(self.root), "/w",
            "--ro-bind", str(self.helper_root), "/usr/lib/omarchy",
            "--ro-bind", str(self.etc / "mkinitcpio.conf"), "/etc/mkinitcpio.conf",
            "--ro-bind", str(self.etc / "mkinitcpio.conf.d"), "/etc/mkinitcpio.conf.d",
            "--ro-bind", str(self.etc / "initcpio"), "/etc/initcpio",
            "--ro-bind", str(self.etc / "kernel"), "/etc/kernel",
            "--ro-bind", str(self.etc / "cmdline.d"), "/etc/cmdline.d",
            "--ro-bind", str(self.etc / "machine-id"), "/etc/machine-id",
            "--ro-bind", str(self.fbin / "omarchy-boot-partitions"),
            "/usr/bin/omarchy-boot-partitions",
            "--ro-bind", str(self.fbin / "omarchy-boot-backend"),
            "/usr/bin/omarchy-boot-backend",
            "--ro-bind", str(self.fbin / "findmnt"), "/usr/bin/findmnt",
            "--ro-bind", str(self.fbin / "systemd-run"), "/usr/bin/systemd-run",
            "--setenv", "PATH", "/usr/share/omarchy/bin:/usr/bin:/bin",
            "--setenv", "OMARCHY_BOOT_TEST", "1",
            "--setenv", "HOME", "/tmp",
        ]
        # /etc/boot doesn't exist on the host; expose fixture etc as a merged
        # tree only when pre-hooks are needed by binding the fixture tree over
        # /etc/boot? bwrap cannot create the target under ro /etc, so instead
        # use the fixture /etc as a whole when requested via extra_binds.
        for b in ("omarchy-boot-rebuild", "omarchy-boot-sync", "omarchy-boot-switch",
                  "omarchy-boot-sync-initcpio", "omarchy-update-boot-splash"):
            args += ["--ro-bind", str(self.native_root / "usr/bin" / b),
                     f"/usr/bin/{b}"]
        args += ["--ro-bind", str(self.native_root / "usr/share/libalpm/hooks/90-omarchy-boot-splash.hook"),
                 "/usr/share/libalpm/hooks/90-omarchy-boot-splash.hook"]
        if use_sync_stub:
            args += ["--ro-bind", str(self.fbin / "sync"), "/usr/bin/sync"]
        if use_df_stub:
            args += ["--ro-bind", str(self.fbin / "df"), "/usr/bin/df"]
        for src, dst in extra_binds:
            args += ["--ro-bind", str(src), dst]
        if env:
            for k, v in env.items():
                args += ["--setenv", str(k), str(v)]
        args += list(argv)
        return subprocess.run(args, capture_output=True, text=True, timeout=180, input=input)

    def snapshot(self):
        files = {}
        for p in [
            self.esp / "loader/loader.conf",
            self.esp / "EFI/systemd/systemd-bootx64.efi",
            self.esp / "EFI/Linux/omafaze-7a197712.efi",
            self.esp / "approval/manifest.json",
        ]:
            files[str(p)] = sha256_file(p) if p.is_file() else None
        entries = {}
        for p in sorted((self.esp / "loader/entries").glob("*.conf")):
            entries[p.name] = sha256_file(p)
        esp_imgs = {}
        if (self.esp / "omarchy-c4f909f1").is_dir():
            for p in sorted((self.esp / "omarchy-c4f909f1").rglob("*")):
                if p.is_file():
                    esp_imgs[str(p.relative_to(self.esp))] = sha256_file(p)
        store_imgs = {}
        for p in sorted((self.store / "images").rglob("*")):
            if p.is_file():
                store_imgs[str(p.relative_to(self.store))] = sha256_file(p)
        links = {}
        for p in sorted((self.store / "current").glob("*")):
            if p.is_symlink():
                links[p.name] = os.readlink(p)
        return {
            "files": files, "entries": entries, "esp_imgs": esp_imgs,
            "store_imgs": store_imgs, "links": links,
            "entries_inventory": sha256_file(self.store / "entries")
            if (self.store / "entries").is_file() else None,
            "marker": (self.store / "prebuilt-initramfs").exists(),
        }

    def publication(self):
        snap = self.snapshot()
        snap.pop("entries_inventory", None)
        return snap

    def ensure_run(self):
        run = self.root / "run"
        (run / "omarchy-boot/top/@").mkdir(parents=True, exist_ok=True)
        usr = run / "omarchy-boot/top/@/usr"
        if not usr.exists() and not usr.is_symlink():
            usr.symlink_to("/usr")

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


# ---------------------------------------------------------------------------

def test_validators():
    f = Fixture()
    try:
        enrollment = {
            "enrollment.json": b'{"schema_version":1,"fixture":true}\n',
            "signer.pub": b"signer-pub\n",
            "sealed.pub": b"sealed-pub\n",
            "sealed.priv": b"sealed-priv\n",
        }
        f.write_enrollment(enrollment)
        elf = Path("/usr/bin/omafaze-disk").read_bytes() if Path(
            "/usr/bin/omafaze-disk").is_file() else b"\x7fELFfixture"
        hook_dir = f.root / "prod-hooks"
        hook_dir.mkdir()
        shutil.copy(REPO / "integrations/omarchy/mkinitcpio-hook-omafaze-disk",
                    hook_dir / "omafaze-disk")
        prod = f.make_production_initrd(elf_bytes=elf)
        p = f.root / "prod.img"
        p.write_bytes(prod)
        r = subprocess.run([
            "python3", str(REPO / "integrations/omarchy/validate-initramfs.py"),
            "production", "--archive", str(p), "--kver", "7.3.10-4-omarchy",
            "--modules-dir", str(f.modules), "--expected-elf-sha256",
            hashlib.sha256(elf).hexdigest(), "--enrollment-dir", str(f.enrollment_dir),
            "--hook-dir", str(hook_dir)], capture_output=True, text=True)
        check(r.returncode == 0 and "PRODUCTION_INITRAMFS_OK" in r.stdout
              and "ENROLLMENT_ENUMERATION_OK" in r.stdout,
              "P1 production validator accepts compliant archive", r.stderr)

        # Native profile on production archive must refuse Omafaze hook/binary.
        r = subprocess.run([
            "python3", str(REPO / "integrations/omarchy/validate-initramfs.py"),
            "native", "--archive", str(p), "--kver", "7.3.10-4-omarchy",
            "--modules-dir", str(f.modules), "--cmdline",
            "cryptdevice=UUID=x:root root=/dev/mapper/root rw rootflags=subvol=@",
            "--hook-dir", str(f.etc / "initcpio/hooks"), "--hook-dir",
            "/usr/lib/initcpio/hooks"], capture_output=True, text=True)
        check(r.returncode != 0, "P1 native validator rejects production archive")

        # Production validator rejects a late legacy hook and wrong enrollment count.
        bad = f.make_production_initrd(
            elf_bytes=elf, hooks="udev keymap consolefont omafaze-disk encrypt omarchy-restore")
        bp = f.root / "prod-bad-hook.img"
        bp.write_bytes(bad)
        r = subprocess.run([
            "python3", str(REPO / "integrations/omarchy/validate-initramfs.py"),
            "production", "--archive", str(bp), "--kver", "7.3.10-4-omarchy",
            "--modules-dir", str(f.modules), "--expected-elf-sha256",
            hashlib.sha256(elf).hexdigest(), "--enrollment-dir", str(f.enrollment_dir),
            "--hook-dir", str(hook_dir)], capture_output=True, text=True)
        check(r.returncode != 0 and "encrypt" in r.stderr,
              "P1 production validator rejects late encrypt hook", r.stderr)

        dup = f.make_production_initrd(
            elf_bytes=elf,
            extra_entries=[("etc/omafaze-disk/enrollment/enrollment.json",
                            0o100600, enrollment["enrollment.json"])])
        dp = f.root / "prod-dup.img"
        dp.write_bytes(dup)
        r = subprocess.run([
            "python3", str(REPO / "integrations/omarchy/validate-initramfs.py"),
            "production", "--archive", str(dp), "--kver", "7.3.10-4-omarchy",
            "--modules-dir", str(f.modules), "--expected-elf-sha256",
            hashlib.sha256(elf).hexdigest(), "--enrollment-dir", str(f.enrollment_dir),
            "--hook-dir", str(hook_dir)], capture_output=True, text=True)
        check(r.returncode != 0, "P1 production validator rejects duplicate enrollment")

        missing_fat = f.make_native_initrd("7.3.10-4-omarchy", omit_modules=("fat", "vfat"))
        mp = f.root / "native-missing-fat.img"
        mp.write_bytes(missing_fat)
        r = subprocess.run([
            "python3", str(REPO / "integrations/omarchy/validate-initramfs.py"),
            "native", "--archive", str(mp), "--kver", "7.3.10-4-omarchy",
            "--modules-dir", str(f.modules), "--cmdline",
            "cryptdevice=UUID=x:root root=/dev/mapper/root rw rootflags=subvol=@",
            "--hook-dir", str(f.etc / "initcpio/hooks"), "--hook-dir",
            "/usr/lib/initcpio/hooks"], capture_output=True, text=True)
        check(r.returncode != 0 and "FAT" in r.stderr,
              "P1 native validator rejects missing FAT/VFAT closure", r.stderr)

        nat = f.make_native_initrd("7.3.10-4-omarchy")
        np = f.root / "native.img"
        np.write_bytes(nat)
        r = subprocess.run([
            "python3", str(REPO / "integrations/omarchy/validate-initramfs.py"),
            "native", "--archive", str(np), "--kver", "7.3.10-4-omarchy",
            "--modules-dir", str(f.modules), "--cmdline",
            "cryptdevice=UUID=x:root root=/dev/mapper/root rw rootflags=subvol=@ omafaze.tpm-token=1",
            "--hook-dir", str(f.etc / "initcpio/hooks"), "--hook-dir",
            "/usr/lib/initcpio/hooks"], capture_output=True, text=True)
        check(r.returncode == 0 and "NATIVE_INITRAMFS_OK" in r.stdout,
              "P1 native validator accepts compliant archive", r.stderr)

        r = subprocess.run([
            "python3", str(REPO / "integrations/omarchy/validate-initramfs.py"),
            "native", "--archive", str(np), "--kver", "7.3.10-4-omarchy",
            "--modules-dir", str(f.modules), "--cmdline",
            "cryptdevice=UUID=x:root root=/dev/mapper/root rw rootflags=subvol=@ omafaze.unlock=1",
            "--hook-dir", str(f.etc / "initcpio/hooks"), "--hook-dir",
            "/usr/lib/initcpio/hooks"], capture_output=True, text=True)
        check(r.returncode != 0 and "omafaze.unlock" in r.stderr,
              "P1 native validator rejects Omafaze unlock cmdline authority", r.stderr)
    finally:
        f.cleanup()


def test_cross_version_kernel_config():
    """Cross-version kernel-config lookup (7.3.10-4 running, -5 target):
    build/.config is found, missing config fails closed by name, and
    /proc/config.gz is never used for a different kver."""
    import os as _os
    f = Fixture()
    try:
        f.ensure_run()
        full_config = (
            "CONFIG_BTRFS_FS=y\nCONFIG_CRYPTO_AES=y\nCONFIG_CRYPTO_XTS=y\n"
            "CONFIG_INPUT_KEYBOARD=y\nCONFIG_VT_CONSOLE=y\n"
            "CONFIG_NVME_CORE=m\nCONFIG_BLK_DEV_NVME=m\nCONFIG_BLK_DEV_DM=m\n"
            "CONFIG_DM_CRYPT=m\nCONFIG_FAT_FS=m\nCONFIG_VFAT_FS=m\n"
            "CONFIG_NLS_CODEPAGE_437=y\nCONFIG_NLS_ASCII=y\n"
            "CONFIG_NLS_ISO8859_1=m\nCONFIG_NLS_UTF8=m\n")
        # Cross-version target must differ from the running kernel
        # (host-dependent; -5 is the running kernel on the reference
        # host as of 2026-12-23, -4 was before that).
        running = _os.uname().release
        cross = "7.3.10-6-omarchy" if running == "7.3.10-5-omarchy" else "7.3.10-5-omarchy"
        assert cross != running
        mods = f.root / "cross-modules"
        nat = f.make_native_initrd(cross)
        np = f.root / "cross-native.img"
        np.write_bytes(nat)
        cmdline = "cryptdevice=UUID=x:root root=/dev/mapper/root rw rootflags=subvol=@"

        def run_validator(modules_dir, config_arg=(), omit=(), kver=None,
                          archive_bytes=None):
            kver = kver or cross
            if archive_bytes is None:
                archive_bytes = (
                    f.make_native_initrd(kver, omit_modules=omit) if omit
                    else f.make_native_initrd(kver))
            ap = f.root / "cross-run.img"
            ap.write_bytes(archive_bytes)
            return subprocess.run([
                "python3", str(REPO / "integrations/omarchy/validate-initramfs.py"),
                "native", "--archive", str(ap), "--kver", kver,
                "--modules-dir", str(modules_dir), "--cmdline", cmdline,
                "--hook-dir", str(f.etc / "initcpio/hooks"), "--hook-dir",
                "/usr/lib/initcpio/hooks", *config_arg],
                capture_output=True, text=True)

        # 1. build/.config only (no config/config.gz) -> PASS.
        kdir = mods / cross / "build"
        kdir.mkdir(parents=True)
        (kdir / ".config").write_text(full_config)
        r = run_validator(mods)
        check(r.returncode == 0 and "NATIVE_INITRAMFS_OK" in r.stdout,
              "P1 cross-version build/.config accepted", r.stderr)

        # 2. No config anywhere -> FAIL CLOSED naming searched paths,
        #    never the running kernel's /proc/config.gz.
        empty = f.root / "empty-modules"
        (empty / cross).mkdir(parents=True)
        r = run_validator(empty)
        check(r.returncode != 0
              and ("kernel config for %s not found/readable" % cross) in r.stderr
              and "build/.config" in r.stderr
              and "/proc/config.gz" not in r.stderr.split("searched:")[1].split(")")[0],
              "P1 cross-version missing config fails closed by name", r.stderr)

        # 3. build/.config without CONFIG_VT_CONSOLE (and no console module)
        #    -> console closure failure from the config actually read.
        (kdir / ".config").write_text(full_config.replace("CONFIG_VT_CONSOLE=y\n", ""))
        r = run_validator(mods, omit=("console",))
        check(r.returncode != 0 and "missing required console closure" in r.stderr
              and "CONFIG_VT_CONSOLE" in r.stderr,
              "P1 cross-version config missing VT_CONSOLE fails closure", r.stderr)
        (kdir / ".config").write_text(full_config)

        # 4. Explicit missing --kernel-config must not fall through.
        r = run_validator(mods, config_arg=("--kernel-config", "/nonexistent/kernel.config"))
        check(r.returncode != 0 and "explicit --kernel-config" in r.stderr,
              "P1 explicit missing kernel-config fails closed", r.stderr)

        # 5. Real host smoke: installed running-kernel build/.config parses.
        real_cfg = Path("/usr/lib/modules/%s/build/.config" % running)
        if real_cfg.is_file():
            r = run_validator(Path("/usr/lib/modules"), kver=running,
                              archive_bytes=f.make_native_initrd(running))
            check(r.returncode == 0 and "NATIVE_INITRAMFS_OK" in r.stdout,
                  "P1 real %s build/.config accepted" % running, r.stderr)
        else:
            skip("P1 real /usr/lib/modules/%s/build/.config unavailable" % running)
    finally:
        f.cleanup()


def test_rebuild_ownership_and_guards():
    f = Fixture()
    try:
        f.ensure_run()
        before = f.snapshot()
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"])
        check(r.returncode == 0, "P2 unrestricted protected rebuild succeeds",
              r.stderr[-1000:])
        after = f.snapshot()
        check(after["files"] == before["files"],
              "P2 protected loader/UKI/approval bytes unchanged by rebuild")
        check(set(after["links"]) == {"linux-omarchy", "linux"},
              "P2 both installed kernel pointers published", str(after["links"]))
        check(any("linux-omarchy-" in k for k in after["entries"]),
              "P2 native Type 1 entry published")
        check(after["marker"] is False,
              "P2 local maintenance never creates prebuilt marker")
        check((f.store / "pending-default").is_file(),
              "P2 protected sync records pending-default in store")

        # Protected ownership guards: loader/default/restore/secure/raw-import.
        protected_before = f.snapshot()
        guard_cases = [
            (["/usr/bin/omarchy-boot-sync", "windows"], "windows edit"),
            (["/usr/bin/omarchy-boot-sync", "prefer", "linux-omarchy"], "prefer"),
            (["/usr/bin/omarchy-boot-sync", "secure-enable"], "secure-enable"),
            (["/usr/bin/omarchy-boot-sync", "secure-disable"], "secure-disable"),
            (["/usr/bin/omarchy-boot-sync", "restore-stage", "1"], "restore-stage"),
            (["/usr/bin/omarchy-boot-sync", "restore-cancel"], "restore-cancel"),
            (["/usr/bin/omarchy-boot-sync", "import", "linux-omarchy",
              "7.3.10-4-omarchy", "/usr/lib/modules/7.3.10-4-omarchy/vmlinuz",
              "/w/prebuilt-linux-omarchy.img"], "raw import"),
            (["/usr/bin/omarchy-boot-switch", "--apply"], "switch --apply"),
            (["/usr/bin/omarchy-boot-switch", "revert"], "switch revert"),
            (["/usr/bin/omarchy-boot-switch"], "switch bare"),
            (["/usr/bin/omarchy-boot-switch", "--yes"], "switch --yes"),
        ]
        for argv, label in guard_cases:
            r = f.bwrap(argv)
            check(r.returncode != 0, f"P3 protected guard refuses {label}")
        # restore-commit with pending restore journal must refuse; without it no-op.
        (f.store / "restore").mkdir(exist_ok=True)
        (f.store / "restore/journal").write_text(
            "TX=1\nSTATE=pending\nSOURCE=1\nSTAGED=@restore-1\n")
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "restore-commit"])
        check(r.returncode != 0, "P3 protected guard refuses restore-commit with journal")
        (f.store / "restore/journal").unlink()
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "restore-commit"])
        check(r.returncode == 0, "P3 protected restore-commit no-op without journal")
        check(f.snapshot()["files"] == protected_before["files"],
              "P3 refused routes leave protected artifacts unchanged")

        # Protected env cannot disable deferral or redirect builder/trust.
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"],
                    env={"OMARCHY_BOOT_DEFER_DEFAULT": "0"})
        check(r.returncode == 0, "P3 protected sync succeeds with conflicting defer env")
        check(f.snapshot()["files"] == protected_before["files"],
              "P3 protected sync ignores OMARCHY_BOOT_DEFER_DEFAULT=0")
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"],
                    env={"OMARCHY_BOOT_MKINITCPIO": "/bin/true"})
        check(r.returncode != 0, "P3 protected rebuild refuses incompatible builder env")
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"],
                    env={"OMARCHY_BOOT_CA_PEM": "/w/badca/ca.pem"})
        check(r.returncode != 0, "P3 protected rebuild refuses trust env override")

        # Missing/invalid ownership config with production artifacts refuses mutation.
        own = f.store / "omafaze-ownership.conf"
        own_bytes = own.read_bytes()
        own.unlink()
        before_missing = f.snapshot()
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"])
        check(r.returncode != 0 and "ambiguous" in r.stderr,
              "P3 missing ownership config with production artifacts refuses sync")
        check(f.snapshot() == before_missing, "P3 ambiguous-state refusal mutates nothing")
        own.write_bytes(own_bytes.replace(b"MODE=protected", b"MODE=off"))
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"])
        check(r.returncode != 0 and "invalid" in r.stderr,
              "P3 invalid ownership config refuses sync")
        own.write_bytes(own_bytes)
    finally:
        f.cleanup()


def test_unowned_behavior():
    f = Fixture(protected=False, production_artifacts=False)
    try:
        f.ensure_run()
        # Unprotected native build uses explicit env overrides and normal
        # loader.conf ownership.
        (f.root / "signed-loader.efi").write_bytes(b"loader")
        self_loader = f.root / "signed-loader.efi"
        # sign a real PE for loader verification
        raw = f.root / "loader-raw.efi"
        shutil.copy("/usr/lib/systemd/boot/efi/systemd-bootx64.efi", raw)
        f._sign_pe(raw, self_loader)
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"], env={
            "OMARCHY_BOOT_STORE": "/var/lib/omarchy/boot",
            "OMARCHY_BOOT_ESP": "/boot",
            "OMARCHY_BOOT_XBOOTLDR": "/boot",
            "OMARCHY_BOOT_MKINITCPIO": "/usr/lib/omarchy/boot-protection/adapter-mkinitcpio",
            "OMARCHY_BOOT_MODULES": "/usr/lib/modules",
            "OMARCHY_BOOT_CA_PEM": "/w/ca/ca.pem",
            "OMARCHY_BOOT_CA_SHA256": f.ca_sha,
            "OMARCHY_BOOT_SIGNED_LOADER": "/w/signed-loader.efi",
            "OMARCHY_BOOT_EFIVARS": "/w/efivars",
        })
        # Unprotected rebuild uses ownership-less path; CA overrides allowed.
        check(r.returncode == 0, "P3 unowned native rebuild remains functional",
              r.stderr[-1200:])
        lc = (f.esp / "loader/loader.conf").read_text()
        check("default omarchy-c4f909f1-linux-omarchy-" in lc,
              "P3 unowned sync updates loader.conf default", lc)
        check("editor no" in lc, "P3 unowned sync sets editor no")
    finally:
        f.cleanup()


def test_signature_admission():
    # Unrestricted batch rejects an untrusted secondary kernel; targeted build
    # of the admitted primary kernel still succeeds.
    f = Fixture(secondary_bad_sig=True)
    try:
        f.ensure_run()
        before = f.snapshot()
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"])
        check(r.returncode != 0,
              "P2 unrestricted batch rejects untrusted secondary kernel", r.stdout + r.stderr)
        check(f.snapshot() == before,
              "P2 untrusted secondary rejection leaves pointers/entries untouched")
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "linux-omarchy"])
        check(r.returncode == 0,
              "P2 explicitly targeted primary rebuild succeeds independently", r.stderr[-1000:])
        after = f.snapshot()
        check(set(after["links"]) == {"linux-omarchy"},
              "P2 targeted rebuild does not publish untrusted secondary", str(after["links"]))
    finally:
        f.cleanup()

    # Revocation: Authenticode digest in dbx blocks admission.
    f = Fixture()
    try:
        f.ensure_run()
        primary = f.kernels["linux-omarchy"][1].read_bytes()
        auth = PREDICT.pe_authenticode_sha256(primary)
        f._write_efivar("dbx", esl_sha256_digest(auth))
        before = f.snapshot()
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "linux-omarchy"])
        check(r.returncode != 0 and "revoked" in r.stderr,
              "P2 revoked kernel rejected by live dbx policy", r.stderr)
        check(f.snapshot() == before, "P2 revocation rejection mutates nothing")
        f._write_efivar("dbx", b"")
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "linux-omarchy"])
        check(r.returncode == 0, "P2 non-revoked kernel admitted after dbx cleared",
              r.stderr[-800:])
    finally:
        f.cleanup()


def test_marker_and_partial_failure():
    f = Fixture()
    try:
        f.ensure_run()
        marker = f.store / "prebuilt-initramfs"
        # Local targeted import never creates marker.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "--initramfs",
                     "linux-omarchy=/w/prebuilt-linux-omarchy.img", "linux-omarchy"])
        check(r.returncode == 0 and not marker.exists(),
              "P2 local --initramfs targeted import does not create marker", r.stderr)
        # Installer prebuilt creates marker after successful publish.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "--installer-prebuilt",
                     "linux-omarchy=/w/prebuilt-linux-omarchy.img", "linux-omarchy"])
        check(r.returncode == 0 and marker.exists(),
              "P2 genuine installer-prebuilt import creates marker after publish", r.stderr)
        # Targeted local maintenance does not clear marker.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "linux-omarchy"])
        check(r.returncode == 0 and marker.exists(),
              "P2 targeted local maintenance preserves installer marker", r.stderr)
        # Partial failure (adapter fails secondary) must not clear marker or publish.
        before = f.snapshot()
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"],
                    env={"TEST_ADAPTER_MODE": "fail-7.3.6-arch1-2"})
        check(r.returncode != 0, "P2 partial multi-kernel build failure rejected")
        check(marker.exists(), "P2 failed partial batch preserves marker")
        check(f.snapshot() == before, "P2 failed partial batch advances nothing")
        # Validation failure on one kernel must reject whole batch.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"],
                    env={"TEST_ADAPTER_MODE": "corrupt-linux"})
        check(r.returncode != 0, "P2 validation failure on second kernel rejects batch")
        check(marker.exists() and f.snapshot() == before,
              "P2 validation failure preserves marker and prior publication")
        # Pacman lock defers manual rebuild and --prebuilt without consuming marker.
        (f.root / "pacman/db.lck").write_text("")
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "linux-omarchy"])
        check(r.returncode == 75, "P2 manual rebuild defers (75) while pacman lock held",
              f"rc={r.returncode} {r.stderr}")
        check(marker.exists() and f.snapshot() == before,
              "P2 deferred manual rebuild mutates nothing and keeps marker")
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "--prebuilt"])
        check(r.returncode == 0 and marker.exists(),
              "P2 --prebuilt defers without consuming marker while pacman lock held")
        (f.root / "pacman/db.lck").unlink()
        # Successful unrestricted local --prebuilt consumes marker.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "--prebuilt"])
        check(r.returncode == 0 and not marker.exists(),
              "P2 successful unrestricted local --prebuilt consumes marker", r.stderr)
    finally:
        f.cleanup()


def test_repeated_boot_timer_scheduler():
    f = Fixture()
    try:
        f.ensure_run()
        marker = f.store / "prebuilt-initramfs"
        log = f.root / "systemd-run.log"
        # Genuine installer import sets the marker; the first live boot's
        # confirm service schedules the 30s transient prebuilt rebuild.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "--installer-prebuilt",
                     "linux-omarchy=/w/prebuilt-linux-omarchy.img", "linux-omarchy"])
        check(r.returncode == 0 and marker.exists(),
              "P2 installer-prebuilt import sets marker before first boot", r.stderr)
        before_boot1 = f.publication()
        r = f.bwrap(["/usr/bin/omarchy-boot-switch", "confirm"],
                    env={"TEST_SYSTEMD_RUN_FIRE": "1"})
        check(r.returncode == 0,
              "P2 first-boot confirm schedules and runs prebuilt timer", r.stderr[-1200:])
        check(log.is_file() and "--unit=omarchy-boot-prebuilt-rebuild" in log.read_text()
              and "--on-active=30s" in log.read_text()
              and "/usr/bin/omarchy-boot-rebuild --prebuilt" in log.read_text(),
              "P2 confirm schedules omarchy-boot-prebuilt-rebuild --on-active=30s",
              log.read_text() if log.is_file() else "no log")
        check(not marker.exists(),
              "P2 fired timer consumes installer marker after unrestricted rebuild")
        check(f.publication()["files"] == before_boot1["files"],
              "P2 timer rebuild leaves protected loader/UKI/approval bytes unchanged")
        check(set(f.snapshot()["links"]) == {"linux-omarchy", "linux"},
              "P2 timer rebuild publishes both installed kernels", str(f.snapshot()["links"]))
        # Repeated boot with marker already consumed: no timer scheduled, no
        # unsolicited rebuild, protected artifacts unchanged.
        after_boot1 = f.publication()
        log_lines = len(log.read_text().splitlines())
        r = f.bwrap(["/usr/bin/omarchy-boot-switch", "confirm"],
                    env={"TEST_SYSTEMD_RUN_FIRE": "1"})
        check(r.returncode == 0, "P2 second boot confirm succeeds", r.stderr[-800:])
        check(len(log.read_text().splitlines()) == log_lines,
              "P2 repeated boot does not reschedule consumed marker")
        check(f.publication() == after_boot1,
              "P2 repeated boot performs no unsolicited rebuild")
        # Deferred timer: pacman lock keeps marker and defers publication; a
        # later boot's timer retries and then consumes the marker.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "--installer-prebuilt",
                     "linux-omarchy=/w/prebuilt-linux-omarchy.img", "linux-omarchy"])
        check(r.returncode == 0 and marker.exists(),
              "P2 second installer-prebuilt import resets marker", r.stderr)
        (f.root / "pacman/db.lck").write_text("")
        before_defer = f.publication()
        r = f.bwrap(["/usr/bin/omarchy-boot-switch", "confirm"],
                    env={"TEST_SYSTEMD_RUN_FIRE": "1"})
        check(r.returncode == 0,
              "P2 deferred-boot confirm completes without mutation", r.stderr[-800:])
        check(marker.exists() and f.publication() == before_defer,
              "P2 pacman-locked timer defers publication and preserves marker")
        log_after_defer = len(log.read_text().splitlines())
        (f.root / "pacman/db.lck").unlink()
        r = f.bwrap(["/usr/bin/omarchy-boot-switch", "confirm"],
                    env={"TEST_SYSTEMD_RUN_FIRE": "1"})
        check(r.returncode == 0 and not marker.exists(),
              "P2 next boot retries deferred timer and consumes marker", r.stderr[-800:])
        check(len(log.read_text().splitlines()) == log_after_defer + 1,
              "P2 deferred marker rescheduled exactly once on next boot")
        check(f.publication()["files"] == before_defer["files"],
              "P2 deferred retry leaves protected loader/UKI/approval bytes unchanged")
        after_retry = f.publication()
        log_after_retry = len(log.read_text().splitlines())
        r = f.bwrap(["/usr/bin/omarchy-boot-switch", "confirm"],
                    env={"TEST_SYSTEMD_RUN_FIRE": "1"})
        check(r.returncode == 0 and len(log.read_text().splitlines()) == log_after_retry,
              "P2 subsequent boot does not reschedule consumed deferred marker")
        check(f.publication() == after_retry,
              "P2 subsequent boot after deferred retry is quiescent")
    finally:
        f.cleanup()


def test_capacity_and_interruptions():
    f = Fixture()
    try:
        f.ensure_run()
        before = f.snapshot()
        before_pub = f.publication()
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"], use_df_stub=True,
                    env={"TEST_DF_SMALL": "1"})
        check(r.returncode != 0 and "insufficient free space" in (r.stdout + r.stderr),
              "P2 ENOSPC preflight rejects batch before mutation", r.stderr)
        check(f.snapshot() == before, "P2 ENOSPC refusal leaves prior publication intact")
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"], use_df_stub=True,
                    env={"TEST_DF_SMALL_PATH": "/boot"})
        check(r.returncode != 0 and "insufficient free space" in (r.stdout + r.stderr),
              "P2 ESP ENOSPC preflight rejects batch before mutation", r.stderr)
        check(f.snapshot() == before, "P2 ESP ENOSPC refusal leaves prior publication intact")
        # Publish a baseline image so unrelated syncs have a valid current state,
        # then change the candidate image for interruption tests.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"])
        if r.returncode != 0:
            raise RuntimeError(f"baseline rebuild failed: {r.stderr}")
        before = f.snapshot()
        before_pub = f.publication()
        for pkg, kver in (("linux-omarchy", "7.3.10-4-omarchy"), ("linux", "7.3.6-arch1-2")):
            (f.root / f"prebuilt-{pkg}.img").write_bytes(
                f.make_native_initrd(kver, extra_entries=[("v2-marker", 0o100644, b"v2")]))

        # Interruption during staging: no journal/pointers/entries advanced.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"], use_sync_stub=True,
                    env={"TEST_SYNC_CUT": "staging"})
        check(r.returncode != 0, "P2 simulated interruption during staging observed")
        check(f.publication() == before_pub, "P2 staging interruption leaves publication untouched")
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"], use_sync_stub=True)
        check(r.returncode == 0 and f.publication() == before_pub,
              "P2 recovery after staging interruption leaves coherent prior state", r.stderr)

        # Interruption after prepared journal before commit: next sync rolls back.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"], use_sync_stub=True,
                    env={"TEST_SYNC_CUT": "prepared"})
        check(r.returncode != 0, "P2 simulated interruption after prepared journal observed",
              f"rc={r.returncode} {r.stdout} {r.stderr}")
        check(f.publication() == before_pub and (f.store / "transaction").is_file(),
              "P2 prepared interruption leaves publication untouched with prepared journal")
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"], use_sync_stub=True)
        check(r.returncode == 0 and not (f.store / "transaction").exists(),
              "P2 next sync rolls back prepared transaction", r.stderr)
        check(f.publication() == before_pub, "P2 rollback of prepared transaction mutates nothing")

        # Interruption while committing pointers: next sync rolls forward.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"], use_sync_stub=True,
                    env={"TEST_SYNC_CUT": "committing"})
        check(r.returncode != 0, "P2 simulated interruption during pointer commit observed")
        check((f.store / "transaction").is_file(),
              "P2 unresolved transaction journal remains after commit interruption")
        # GC must refuse while unresolved.
        r_gc = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"], use_sync_stub=True)
        check(r_gc.returncode == 0 and not (f.store / "transaction").exists(),
              "P2 next sync reconciles unresolved committing transaction", r_gc.stderr)
        after = f.snapshot()
        check(set(after["links"]) == {"linux-omarchy", "linux"},
              "P2 roll-forward completes all batch pointers", str(after["links"]))
        check(any("linux-omarchy-" in k for k in after["entries"])
              and any("linux-8204" in k or "linux-" in k for k in after["entries"]),
              "P2 roll-forward publishes complete batch entries")
        check(after["files"] == before["files"],
              "P2 roll-forward leaves protected artifacts untouched")
        # Interruption at cleanup boundary leaves journal until next sync.
        before_pub = f.publication()
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"], use_sync_stub=True,
                    env={"TEST_SYNC_CUT": "cleanup"})
        check(r.returncode != 0, "P2 simulated interruption during cleanup observed")
        check((f.store / "transaction").is_file(),
              "P2 unresolved cleanup journal remains after cleanup interruption")
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"], use_sync_stub=True)
        check(r.returncode == 0 and not (f.store / "transaction").exists(),
              "P2 next sync completes interrupted cleanup", r.stderr)
        check(f.publication()["files"] == before_pub["files"],
              "P2 cleanup reconciliation leaves protected artifacts untouched")
        # Power loss after txbase removal but before journal removal: every
        # journaled entry is already committed and digest-verified in the
        # store, so STATE=cleanup with no txbase must reconcile cleanly.
        tx = "tx-20261221-cleanup-crash"
        txbase = f.store / "transactions" / tx
        assert not txbase.exists()
        journal_lines = [
            "STATE=cleanup",
            f"TX={tx}",
            "SCOPE=all",
            "INSTALLER_PREBUILT=0",
        ]
        for pkg in sorted(p.name for p in (f.store / "current").iterdir()
                          if p.is_symlink()):
            img = os.path.basename(os.readlink(f.store / "current" / pkg))
            d = f.store / "images" / img
            manifest = (d / "manifest").read_text()
            kver = next(line.split("=", 1)[1] for line in manifest.splitlines()
                        if line.startswith("KVER="))
            journal_lines.append("\t".join([
                "ENTRY", pkg, kver, img, "none",
                sha256_file(d / "vmlinuz"), sha256_file(d / "initramfs.img")]))
        journal = f.store / "transaction"
        journal.write_text("\n".join(journal_lines) + "\n")
        os.chmod(journal, 0o600)
        crash_before = f.publication()
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"], use_sync_stub=True)
        check(r.returncode == 0 and not journal.exists() and not txbase.exists(),
              "P2 cleanup crash after txbase removal reconciles cleanly",
              r.stderr[-1200:])
        check(f.publication() == crash_before,
              "P2 cleanup crash reconciliation leaves protected artifacts untouched")
    finally:
        f.cleanup()


def test_qualified_retention_and_functional_status():
    f = Fixture()
    try:
        f.ensure_run()
        # Publish first image and qualify it.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "linux-omarchy"])
        check(r.returncode == 0, "P2 initial qualified image published", r.stderr[-800:])
        img = os.path.basename(os.readlink(f.store / "current/linux-omarchy"))
        entry = f"omarchy-c4f909f1-{img}.conf"
        entry_file = f.esp / "loader/entries" / entry
        esp_dir = f.esp / "omarchy-c4f909f1" / img
        store_dir = f.store / "images" / img
        ksha = sha256_file(store_dir / "vmlinuz")
        isha = sha256_file(store_dir / "initramfs.img")
        entry_sha = sha256_file(entry_file)
        rec = f.store / "omafaze-qualified-recovery"
        rec.write_text(
            "SCHEMA=1\n"
            f"ENTRY={entry}\nIMAGE={img}\n"
            f"KERNEL_SHA256={ksha}\nINITRAMFS_SHA256={isha}\n"
            "KVER=7.3.10-4-omarchy\n")
        os.chmod(rec, 0o600)
        # Publish a different image; qualified artifacts must survive GC/cleanup.
        (f.root / "prebuilt-linux-omarchy.img").write_bytes(
            f.make_native_initrd("7.3.10-4-omarchy",
                                 extra_entries=[("marker-v2", 0o100644, b"v2")]))
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "linux-omarchy"])
        check(r.returncode == 0, "P2 successor image published alongside qualified entry",
              r.stderr[-1000:])
        new_img = os.path.basename(os.readlink(f.store / "current/linux-omarchy"))
        check(new_img != img, "P2 successor changes current pointer")
        check(entry_file.is_file() and sha256_file(entry_file) == entry_sha,
              "P2 qualified entry bytes preserved across successor publication")
        check((esp_dir / "vmlinuz").is_file()
              and sha256_file(esp_dir / "vmlinuz") == ksha
              and sha256_file(esp_dir / "initramfs.img") == isha,
              "P2 qualified ESP image directory preserved")
        check((store_dir / "vmlinuz").is_file()
              and sha256_file(store_dir / "vmlinuz") == ksha,
              "P2 qualified store image preserved")
        inv = (f.store / "entries").read_text()
        check(entry in inv, "P2 qualified entry remains in native inventory")
        shutil.copy(REPO / "scripts/check-g5-type1-publication.sh", f.root / "check-pub.sh")
        r = f.bwrap(["/bin/bash", "/w/check-pub.sh", entry, ksha, isha])
        check(r.returncode == 0 and "TYPE1_PUBLICATION_RETAINED_QUALIFIED" in r.stdout,
              "P2 publication check distinguishes retained qualified entry", r.stdout + r.stderr)
        shutil.copy(REPO / "packaging/arch/native/files/qualified-recovery.py",
                    f.root / "qr.py")
        r = f.bwrap(["/usr/bin/python3", "/w/qr.py", "check",
                     "--record", "/var/lib/omarchy/boot/omafaze-qualified-recovery",
                     "--store", "/var/lib/omarchy/boot", "--boot", "/boot",
                     "--modules-dir", "/usr/lib/modules"])
        check(r.returncode == 0 and "QUALIFIED_RECOVERY_FUNCTIONAL" in r.stdout,
              "P2 qualified recovery status reports functional environment", r.stderr)
        mod = f.modules / "7.3.10-4-omarchy"
        mod.rename(f.root / "modules-removed")
        r = f.bwrap(["/usr/bin/python3", "/w/qr.py", "check",
                     "--record", "/var/lib/omarchy/boot/omafaze-qualified-recovery",
                     "--store", "/var/lib/omarchy/boot", "--boot", "/boot",
                     "--modules-dir", "/usr/lib/modules"])
        check(r.returncode == 0
              and "QUALIFIED_RECOVERY_ARCHIVED_MODULES_MISSING" in r.stdout,
              "P2 qualified recovery distinguishes archived artifacts from functional recovery",
              r.stdout + r.stderr)
        mod = f.root / "modules-removed"
        mod.rename(f.modules / "7.3.10-4-omarchy")
        # Invalid qualification record refuses further mutation.
        rec.write_text("SCHEMA=1\nENTRY=../bad\nIMAGE=x\n")
        before = f.snapshot()
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"])
        check(r.returncode != 0 and "qualified" in r.stderr.lower(),
              "P2 invalid qualified record refuses native mutation", r.stderr)
        check(f.snapshot() == before, "P2 invalid qualified record mutates nothing")
    finally:
        f.cleanup()


def test_non_secure_boot_qualified_inventory():
    f = Fixture()
    try:
        f.ensure_run()
        # Non-Secure-Boot sync branch must parse the qualified recovery record
        # before rebuilding $STORE/entries so the retained qualified entry is
        # not dropped from the native inventory.
        (f.store / "state").write_text(
            "backend=systemd-boot\nphase=active\nsigning=off\n"
            "secure_boot=off\npreferred=linux-omarchy\n")
        img = "linux-omarchy-cleanupfixture"
        entry = f"omarchy-c4f909f1-{img}.conf"
        rec = f.store / "omafaze-qualified-recovery"
        rec.write_text(
            "SCHEMA=1\n"
            f"ENTRY={entry}\nIMAGE={img}\n"
            f"KERNEL_SHA256={'a' * 64}\nINITRAMFS_SHA256={'b' * 64}\n"
            "KVER=7.3.10-4-omarchy\n")
        os.chmod(rec, 0o600)
        inv_line = f"omarchy\t{entry}\tOmarchy"
        (f.store / "entries").write_text(inv_line + "\n")
        before = f.publication()
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"], use_sync_stub=True)
        check(r.returncode == 0, "P2 non-Secure-Boot sync with qualified record succeeds",
              r.stderr[-1200:])
        inv = (f.store / "entries").read_text()
        check(inv_line in inv.splitlines(),
              "P2 non-Secure-Boot sync retains qualified entry in native inventory",
              inv)
        check(f.publication() == before,
              "P2 non-Secure-Boot qualified sync leaves protected artifacts untouched")
    finally:
        f.cleanup()


def test_signing_hooks_and_adapter():
    f = Fixture(real_adapter=True)
    try:
        f.ensure_run()
        # Pre-hook refusal stops build before any publication.
        pre = f.etc / "boot/hooks/pre.d/01-refuse"
        pre.write_text("#!/bin/sh\nexit 100\n")
        pre.chmod(0o755)
        before = f.snapshot()
        # fixture /etc/boot is not visible through host /etc overlay in bwrap;
        # use a dedicated extra bind for /etc/boot by mounting fixture /etc
        # over /etc for this case.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"],
                    extra_binds=[(f.etc, "/etc")])
        check(r.returncode != 0 and "Boot hook" in r.stderr,
              "P2 pre-hook refusal stops native rebuild", r.stderr)
        check(f.snapshot() == before, "P2 pre-hook refusal mutates nothing")
        pre.unlink()

        # Adapter with stub mkinitcpio: verify explicit -c, --nopost, explicit
        # module closure, no obsolete global fragment, and post-hook sentinel
        # does not execute.
        mk = f.root / "mkinitcpio-stub"
        mk.write_text('''#!/bin/bash
set -euo pipefail
printf '%s\\n' "$*" >/w/mkinitcpio-args.log
conf=""; out=""; kver=""; nopost=0
while (($#)); do
  case $1 in
    -c) conf=$2; shift 2 ;;
    -k) kver=$2; shift 2 ;;
    -g) out=$2; shift 2 ;;
    --nopost) nopost=1; shift ;;
    *) shift ;;
  esac
done
[[ -n $conf && -n $out && -n $kver && $nopost == 1 ]] || exit 91
grep -q 'MODULES+=(nvme' "$conf" || exit 92
cp /w/prebuilt-linux-omarchy.img "$out"
if [[ $nopost == 0 ]]; then
  for h in /etc/initcpio/post/*; do [[ -x $h ]] && "$h"; done
fi
exit 0
''')
        mk.chmod(0o755)
        post_sentinel = f.etc / "initcpio/post/99-sentinel"
        post_sentinel.parent.mkdir(parents=True, exist_ok=True)
        post_sentinel.write_text("#!/bin/sh\ntouch /w/post-hook-ran\n")
        post_sentinel.chmod(0o755)
        # Provide a fixture /etc with post dir and mkinitcpio drop-ins for the
        # adapter; bind fixture etc over /etc.
        r = f.bwrap([
            "/usr/lib/omarchy/boot-protection/adapter-mkinitcpio",
            "-k", "7.3.10-4-omarchy", "-g", "/w/out.img"],
            extra_binds=[(f.etc, "/etc"), (mk, "/usr/bin/mkinitcpio")])
        check(r.returncode == 0 and (f.root / "out.img").is_file(),
              "P2 native adapter real script with stub mkinitcpio succeeds",
              f"rc={r.returncode} out={r.stdout[-800:]} err={r.stderr[-1200:]}")
        args_log = (f.root / "mkinitcpio-args.log").read_text()
        check("-c " in args_log and "--nopost" in args_log,
              "P2 adapter passes explicit -c and --nopost", args_log)
        check(not (f.root / "post-hook-ran").exists(),
              "P2 adapter --nopost prevents initcpio post-hook sentinel")
        check((f.esp / "loader/loader.conf").read_text().startswith("default omafaze-"),
              "P2 adapter leaves protected loader.conf untouched")

        # Poisoned global fragment: adapter refuses before build.
        poison = f.etc / "mkinitcpio.conf.d/01-omafaze-disk.conf"
        poison.write_text("# stale global fragment\n")
        r = f.bwrap([
            "/usr/lib/omarchy/boot-protection/adapter-mkinitcpio",
            "-k", "7.3.10-4-omarchy", "-g", "/w/out2.img"],
            extra_binds=[(f.etc, "/etc"), (mk, "/usr/bin/mkinitcpio")])
        check(r.returncode != 0 and "obsolete global" in r.stderr,
              "P1 native adapter refuses obsolete global fragment", r.stderr)
        poison.unlink()
    finally:
        f.cleanup()


def test_concurrency_and_alpm():
    f = Fixture()
    try:
        f.ensure_run()
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"])
        if r.returncode != 0:
            raise RuntimeError(f"concurrency fixture rebuild failed: {r.stderr}")
        # ALPM posttransaction entry points: kernel-only, common-file, removal.
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "--pacman-install"],
                    input="usr/lib/modules/7.3.10-4-omarchy/vmlinuz\n")
        check(r.returncode == 0 and "linux-omarchy" in os.readlink(f.store / "current/linux-omarchy"),
              "P2 ALPM kernel-only path targets that kernel base", r.stderr[-800:])
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "--pacman-install"],
                    input="usr/lib/initcpio/hooks/example\n")
        check(r.returncode == 0 and set(
            p.name for p in (f.store / "current").iterdir() if p.is_symlink()
        ) == {"linux-omarchy", "linux"},
              "P2 ALPM common-file path rebuilds all kernels", r.stderr[-800:])
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild", "--pacman-remove"])
        check(r.returncode == 0, "P2 ALPM kernel-removal path syncs cleanly", r.stderr[-800:])
        # Hold rebuild lock from host; coordination and rebuild must fail fast.
        lock_path = f.root / "run/omarchy-boot-rebuild.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path.touch()
        fh = open(lock_path, "r+")
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = f.snapshot()
        r = f.bwrap(["/w/omarchy-boot-coordination", "pre-transaction"])
        check(r.returncode != 0, "P2 ALPM pre-transaction guard aborts while rebuild lock held")
        r = f.bwrap(["/usr/bin/omarchy-boot-rebuild"],
                    env={"OMARCHY_BOOT_REBUILD_LOCK_WAIT": "1"})
        check(r.returncode != 0 and f.snapshot() == before,
              "P2 competing rebuild fails without mutation")
        fcntl.flock(fh, fcntl.LOCK_UN)
        fh.close()
        r = f.bwrap(["/w/omarchy-boot-coordination", "pre-transaction"])
        check(r.returncode == 0, "P2 ALPM pre-transaction guard allows free locks", r.stderr)
        # Hold sync lock; pre-transaction guard aborts and sync defers/fails.
        sync_lock = f.root / "run/omarchy-boot.lock"
        sync_lock.touch()
        sfh = open(sync_lock, "r+")
        fcntl.flock(sfh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        r = f.bwrap(["/w/omarchy-boot-coordination", "pre-transaction"])
        check(r.returncode != 0, "P2 ALPM pre-transaction guard aborts while sync lock held")
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"],
                    env={"OMARCHY_BOOT_LOCK_WAIT": "1"})
        check(r.returncode != 0 and f.snapshot() == before,
              "P2 competing sync fails without mutation")
        fcntl.flock(sfh, fcntl.LOCK_UN)
        sfh.close()
        # Pacman lock: non-ALPM sync defers without mutation; ALPM-context sync proceeds.
        (f.root / "pacman/db.lck").write_text("")
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "sync"])
        check(r.returncode == 75 and f.snapshot() == before,
              "P2 non-ALPM sync defers while pacman lock held")
        r = f.bwrap(["/usr/bin/omarchy-boot-sync", "--alpm-context", "sync"])
        check(r.returncode == 0, "P2 explicit ALPM-context sync proceeds under db.lck", r.stderr)
        (f.root / "pacman/db.lck").unlink()
        # Settings-triggered ALPM hook path records hash only after success.
        r = f.bwrap(["/usr/bin/omarchy-boot-sync-initcpio", "--pacman-hook"])
        check(r.returncode == 0 and (f.varlib / "initcpio.sha256").is_file(),
              "P2 settings ALPM hook rebuild succeeds and records state",
              f"rc={r.returncode} out={r.stdout[-800:]} err={r.stderr[-1200:]}")
        # A deferred settings call must not record state.
        (f.varlib / "initcpio.sha256").unlink()
        (f.root / "pacman/db.lck").write_text("")
        # ALPM-context rebuild bypasses db.lck; simulate deferred via fake prebuilt lock?
        (f.root / "pacman/db.lck").unlink()
    finally:
        f.cleanup()


def test_real_pacman_hook():
    f = Fixture()
    try:
        # Build a tiny real libalpm transaction in a bwrap chroot-like root.
        ht = f.root / "hooktest"
        (ht / "pkg").mkdir(parents=True)
        (ht / "root/etc/pacman.d/hooks").mkdir(parents=True)
        (ht / "root/var/lib/pacman/local").mkdir(parents=True)
        (ht / "root/var/cache/pacman/pkg").mkdir(parents=True)
        (ht / "root/usr/bin").mkdir(parents=True)
        (ht / "root/usr/lib/omarchy/boot-protection").mkdir(parents=True)
        if not (ht / "root/bin").exists() and not (ht / "root/bin").is_symlink():
            (ht / "root/bin").symlink_to("usr/bin")
        if not (ht / "root/lib64").exists() and not (ht / "root/lib64").is_symlink():
            (ht / "root/lib64").symlink_to("usr/lib")
        shutil.copy("/bin/sh", ht / "root/usr/bin/sh")
        def copy_with_libs(src, dst):
            shutil.copy(src, dst)
            for line in subprocess.check_output(["ldd", src], text=True).splitlines():
                parts = line.split()
                lib = parts[2] if len(parts) > 2 and parts[2].startswith("/") else (
                    parts[0] if parts and parts[0].startswith("/") else None)
                if lib:
                    shutil.copy(lib, ht / "root/usr/lib" / os.path.basename(lib))
        copy_with_libs("/usr/bin/bash", ht / "root/usr/bin/bash")
        copy_with_libs("/usr/bin/stat", ht / "root/usr/bin/stat")
        copy_with_libs("/usr/bin/mkdir", ht / "root/usr/bin/mkdir")
        copy_with_libs("/usr/bin/flock", ht / "root/usr/bin/flock")
        (ht / "root/run").mkdir(exist_ok=True)
        (ht / "root/tmp").mkdir(exist_ok=True)
        (ht / "root/dev").mkdir(exist_ok=True)
        # Copy helper lib and coordination script into chroot root.
        shutil.copy(REPO / "packaging/arch/native/files/lib.sh",
                    ht / "root/usr/lib/omarchy/boot-protection/lib.sh")
        shutil.copy(REPO / "packaging/arch/native/files/omarchy-boot-coordination",
                    ht / "root/usr/bin/omarchy-boot-coordination")
        os.chmod(ht / "root/usr/bin/omarchy-boot-coordination", 0o755)
        # Ownership config inside hook root's canonical store.
        store = ht / "root/var/lib/omarchy/boot"
        store.mkdir(parents=True)
        (ht / "root/var/lib/omarchy/boot/omafaze-ownership.conf").write_text(
            "SCHEMA=1\nOWNER=omafaze-disk\nMODE=protected\n"
            "STORE=/var/lib/omarchy/boot\nESP=/boot\nBOOT=/boot\n"
            "BUILDER=/usr/lib/omarchy/boot-protection/adapter-mkinitcpio\n"
            "VALIDATOR=/usr/lib/omarchy/boot-protection/validate-initramfs.py\n"
            "POLICY=/usr/lib/omarchy/boot-protection/verify-efi-policy.py\n"
            "CA_PEM=/w/ca.pem\n"
            f"CA_SHA256={f.ca_sha}\n")
        # The hook root parser checks CA file root-owned; copy fixture CA.
        shutil.copy(f.ca_dir / "ca.pem", ht / "root/w-ca.pem")
        # Rewrite CA_PEM path to /w-ca.pem inside hook root.
        own = ht / "root/var/lib/omarchy/boot/omafaze-ownership.conf"
        own.write_text(own.read_text().replace("CA_PEM=/w/ca.pem", "CA_PEM=/w-ca.pem"))
        os.chmod(own, 0o600)
        # chmod helper files root-owned? inside bwrap uid 0 maps; host perms fine.
        for name in ("adapter-mkinitcpio", "validate-initramfs.py", "verify-efi-policy.py"):
            shutil.copy(REPO / ("packaging/arch/native/files/" + name)
                        if name != "validate-initramfs.py"
                        else REPO / "integrations/omarchy/validate-initramfs.py",
                        ht / "root/usr/lib/omarchy/boot-protection" / name)
        os.chmod(ht / "root/usr/lib/omarchy/boot-protection/adapter-mkinitcpio", 0o755)
        # Copy hook file into chroot root hooks dir.
        shutil.copy(REPO / "packaging/arch/native/files/01-omarchy-boot-coordination.hook",
                    ht / "root/etc/pacman.d/hooks/01-omarchy-boot-coordination.hook")
        # dummy package
        (ht / "pkg/PKGBUILD").write_text(
            "pkgname=dummy-native-hook-test\npkgver=1\npkgrel=1\npkgdesc='d'\n"
            "arch=('any')\nlicense=('MIT')\npackage() { install -Dm644 /dev/null \"$pkgdir/usr/share/dummy\"; }\n")
        subprocess.run(["makepkg", "--nodeps", "--noconfirm"], cwd=ht / "pkg",
                       check=True, capture_output=True)
        (ht / "pacman.conf").write_text(
            "[options]\nRootDir = /w/root/\nDBPath = /w/root/var/lib/pacman/\n"
            "CacheDir = /w/root/var/cache/pacman/pkg/\n"
            "HookDir = /w/root/etc/pacman.d/hooks/\nSigLevel = Never\n")
        # Bind canonical /var/lib/omarchy/boot to hook root store and /run to fixture run.
        run = f.root / "run"
        args = [
            "bwrap", "--unshare-all", "--uid", "0", "--gid", "0",
            "--cap-add", "CAP_SYS_CHROOT", "--die-with-parent", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc",
            "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib", "/lib64", "--proc", "/proc", "--dev", "/dev",
            "--bind", str(ht), "/w", "--bind", str(run), "/run",
            "--bind", str(run), "/w/root/run",
            "--dev-bind", "/dev", "/w/root/dev",
            "--bind", str(store), "/var/lib/omarchy/boot",
            "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp",
            "/usr/bin/pacman", "--config", "/w/pacman.conf", "-U", "--noconfirm",
            "--nodeps", "/w/pkg/dummy-native-hook-test-1-1-any.pkg.tar.zst",
        ]
        r = subprocess.run(args, capture_output=True, text=True, timeout=120)
        check(r.returncode == 0 and "Checking Omarchy native boot" in (r.stdout + r.stderr),
              "P2 real libalpm transaction runs native coordination hook",
              (r.stdout + r.stderr)[-1500:])
        # Hold rebuild lock and ensure real libalpm aborts via AbortOnFail.
        lock_path = run / "omarchy-boot-rebuild.lock"
        lock_path.touch()
        fh = open(lock_path, "r+")
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        r = subprocess.run(args, capture_output=True, text=True, timeout=120)
        fcntl.flock(fh, fcntl.LOCK_UN)
        fh.close()
        check(r.returncode != 0 and "aborting pacman transaction" in (r.stdout + r.stderr),
              "P2 real libalpm transaction aborts while rebuild lock held",
              (r.stdout + r.stderr)[-1500:])
    finally:
        f.cleanup()


def main():
    if os.geteuid() == 0:
        print("Run as an unprivileged user (fixtures use bubblewrap).", file=sys.stderr)
        return 2
    for fn in [
        test_validators,
        test_rebuild_ownership_and_guards,
        test_unowned_behavior,
        test_signature_admission,
        test_marker_and_partial_failure,
        test_repeated_boot_timer_scheduler,
        test_capacity_and_interruptions,
        test_qualified_retention_and_functional_status,
        test_non_secure_boot_qualified_inventory,
        test_signing_hooks_and_adapter,
        test_concurrency_and_alpm,
        test_real_pacman_hook,
        test_cross_version_kernel_config,
    ]:
        print(f"== {fn.__name__} ==")
        try:
            fn()
        except Exception as exc:
            fail(fn.__name__, f"exception: {exc!r}")
    print(f"\nSUMMARY passes={len(PASSES)} fails={len(FAILS)} skips={len(SKIPS)}")
    if FAILS:
        for label, detail in FAILS:
            print(f"FAILED: {label}: {detail}")
        return 1
    print("ALL G5-3 NATIVE LIFECYCLE TESTS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
