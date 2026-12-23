#!/usr/bin/env python3
"""Validate a mkinitcpio archive for the G5-3 build profiles.

Two profiles are supported:

  production  Enrolled Omafaze production UKI initramfs. Exactly one
              omafaze-disk hook (byte-identical to the installed hook), no
              alternate unlock hook, the embedded omafaze-disk ELF matching the
              expected digest, storage/console closure, no keyfile/cache, and
              exactly the canonical enrollment material across every cpio
              segment.
  native      Ordinary Omarchy Type 1 initramfs. tpm-unlock before encrypt
              (both byte-identical to the installed hooks), no Omafaze hook,
              binary, enrollment or transition context, explicit storage and
              console closure, and no embedded keyfiles.

Only metadata and digests are printed; file contents (including enrollment or
key material) are never logged.
"""
import argparse
import gzip
import hashlib
import lzma
import os
import posixpath
import re
import struct
import sys
from pathlib import Path

CPIO_MAGIC = b"070701"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
GZIP_MAGIC = b"\x1f\x8b"
XZ_MAGIC = b"\xfd7zXZ\x00"
MAX_TOTAL = 1024 * 1024 * 1024  # 1 GiB decompressed budget
SMALL_FILE_LIMIT = 256 * 1024
MODULE_SUFFIXES = (".ko.zst", ".ko.xz", ".ko.gz", ".ko")


class ValidationError(Exception):
    pass


def require(cond, message):
    if not cond:
        raise ValidationError(message)


def canon_path(raw):
    p = raw
    while p.startswith("/") or p.startswith("./"):
        p = p[1:] if p.startswith("/") else p[2:]
    p = p.rstrip("/")
    if p in ("", "."):
        return "."
    for part in p.split("/"):
        if part in ("..",):
            raise ValidationError(f"malformed archive path: {raw!r}")
    return p


def parse_cpio(data, start, label, out, budget):
    cur = start
    while True:
        hdr = data[cur:cur + 110]
        if len(hdr) < 110 or hdr[:6] != CPIO_MAGIC:
            raise ValidationError(f"{label}: bad cpio header at {cur}")
        try:
            fields = [int(hdr[a:b].decode("ascii"), 16) for a, b in (
                (6, 14), (14, 22), (22, 30), (30, 38), (38, 46),
                (46, 54), (54, 62), (62, 70), (70, 78), (78, 86),
                (86, 94), (94, 102), (102, 110))]
        except (UnicodeDecodeError, ValueError):
            raise ValidationError(f"{label}: malformed cpio header at {cur}")
        ino, mode, uid, gid, nlink, mtime, filesize, devmajor, devminor, \
            rdevmajor, rdevminor, namesize, check = fields
        if namesize < 1 or namesize > 65536:
            raise ValidationError(f"{label}: invalid cpio name size at {cur}")
        name_raw = data[cur + 110:cur + 110 + namesize]
        if len(name_raw) < namesize or name_raw[-1:] != b"\x00":
            raise ValidationError(f"{label}: unterminated cpio name at {cur}")
        try:
            raw_name = name_raw[:-1].decode("utf-8")
        except UnicodeDecodeError:
            raise ValidationError(f"{label}: non-UTF-8 cpio name at {cur}")
        data_start = cur + 110 + namesize
        data_start += (4 - (data_start % 4)) % 4
        data_end = data_start + filesize
        if data_end > len(data):
            raise ValidationError(f"{label}: truncated cpio member {raw_name!r}")
        next_cur = data_end + ((4 - (filesize % 4)) % 4)
        if raw_name == "TRAILER!!!":
            if filesize != 0:
                raise ValidationError(f"{label}: non-empty cpio trailer")
            return next_cur
        budget[0] -= filesize
        if budget[0] < 0:
            raise ValidationError("archive exceeds decompressed size budget")
        path = canon_path(raw_name)
        ftype = mode & 0o170000
        payload = data[data_start:data_end]
        digest = hashlib.sha256(payload).hexdigest()
        content = payload if filesize <= SMALL_FILE_LIMIT else None
        out.append({
            "segment": label,
            "raw": raw_name,
            "path": path,
            "mode": mode,
            "type": ftype,
            "size": filesize,
            "sha256": digest,
            "prefix": payload[:4],
            "content": content,
        })
        cur = next_cur


def parse_segments(data, label, out, budget, depth=0):
    if depth > 4:
        raise ValidationError(f"{label}: archive nesting too deep")
    off = 0
    seg = 0
    n = len(data)
    while True:
        while off < n and data[off] == 0:
            off += 1
        if off >= n:
            return
        if data[off:off + 6] == CPIO_MAGIC:
            off = parse_cpio(data, off, f"{label}/cpio{seg}", out, budget)
            seg += 1
            continue
        if data[off:off + 4] == ZSTD_MAGIC:
            try:
                from compression import zstd
            except ImportError:
                raise ValidationError("zstd archive segment but Python zstd support is unavailable")
            d = zstd.ZstdDecompressor()
            flat = data[off:]
            chunks = []
            total = 0
            inp = flat
            while True:
                chunk = d.decompress(inp, max_length=64 * 1024 * 1024)
                chunks.append(chunk)
                total += len(chunk)
                inp = b""
                if total > budget[0]:
                    raise ValidationError("zstd segment exceeds decompressed budget")
                if d.eof or d.needs_input:
                    break
            body = b"".join(chunks)
            consumed = len(flat) - len(d.unused_data)
            if consumed <= 0:
                raise ValidationError(f"{label}: zstd frame consumed 0 bytes")
            budget[0] -= total
            parse_segments(body, f"{label}/zstd{seg}", out, budget, depth + 1)
            off += consumed
            seg += 1
            continue
        if data[off:off + 2] == GZIP_MAGIC:
            body = gzip.decompress(data[off:])
            budget[0] -= len(body)
            if budget[0] < 0:
                raise ValidationError("gzip segment exceeds decompressed budget")
            parse_segments(body, f"{label}/gzip{seg}", out, budget, depth + 1)
            return
        if data[off:off + 6] == XZ_MAGIC:
            body = lzma.decompress(data[off:])
            budget[0] -= len(body)
            if budget[0] < 0:
                raise ValidationError("xz segment exceeds decompressed budget")
            parse_segments(body, f"{label}/xz{seg}", out, budget, depth + 1)
            return
        raise ValidationError(f"{label}: unsupported archive segment at offset {off}")


def load_archive(path):
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise ValidationError(f"cannot read archive {path}: {exc}")
    out = []
    parse_segments(data, "initrd", out, [MAX_TOTAL])
    return out


def entries_by_path(entries):
    grouped = {}
    for e in entries:
        grouped.setdefault(e["path"], []).append(e)
    return grouped


def find_entries(grouped, path):
    return grouped.get(path, [])


def require_one_file(grouped, path, label, executable=False):
    found = find_entries(grouped, path)
    require(len(found) == 1, f"{label}: expected exactly one {path} (found {len(found)})")
    e = found[0]
    require(e["type"] == 0o100000, f"{label}: {path} is not a regular file")
    if executable:
        require((e["mode"] & 0o111) != 0, f"{label}: {path} is not executable")
    return e


def host_hook_bytes(hook_dirs, name):
    for d in hook_dirs:
        p = Path(d) / name
        if p.is_file() and not p.is_symlink():
            return p.read_bytes()
    raise ValidationError(f"installed {name} hook not found in {':'.join(hook_dirs)}")


def parse_embedded_config(grouped):
    cfg = find_entries(grouped, "config")
    require(len(cfg) == 1 and cfg[0]["content"] is not None,
            "embedded mkinitcpio config missing")
    text = cfg[0]["content"].decode("utf-8", errors="strict")
    lists = {}
    for key in ("EARLYHOOKS", "HOOKS", "LATEHOOKS", "CLEANUPHOOKS", "EMERGENCYHOOKS"):
        m = re.search(rf'^{key}="([^"]*)"\s*$', text, re.M)
        if m:
            lists[key] = m.group(1).split()
    require("HOOKS" in lists, "embedded mkinitcpio config has no HOOKS list")
    return lists


def all_hook_names(lists):
    names = []
    for key in ("EARLYHOOKS", "HOOKS", "LATEHOOKS", "CLEANUPHOOKS", "EMERGENCYHOOKS"):
        names.extend(lists.get(key, []))
    return names


def load_kernel_closure_inputs(modules_dir, kver, config_path):
    builtin = set()
    builtin_file = Path(modules_dir) / kver / "modules.builtin"
    if builtin_file.is_file():
        for line in builtin_file.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            base = line.rsplit("/", 1)[-1]
            for suf in MODULE_SUFFIXES:
                if base.endswith(suf):
                    base = base[:-len(suf)]
                    break
            builtin.add(norm_mod(base))
    config = {}
    if config_path:
        # Explicitly provided: use only this path, fail closed if unreadable.
        candidates = [Path(config_path)]
        explicit = True
    else:
        candidates = [
            Path(modules_dir) / kver / "config",
            Path(modules_dir) / kver / "config.gz",
            Path(modules_dir) / kver / "build" / ".config",
        ]
        if kver == os.uname().release:
            candidates.append(Path("/proc/config.gz"))
        explicit = False
    found = False
    for cand in candidates:
        try:
            if cand.name.endswith(".gz"):
                text = gzip.decompress(cand.read_bytes()).decode("utf-8", errors="replace")
            else:
                text = cand.read_text(errors="replace")
        except OSError:
            continue
        found = True
        for line in text.splitlines():
            if line.startswith("CONFIG_") and "=" in line:
                k, v = line.split("=", 1)
                config[k] = v.strip()
        break
    if not found:
        raise ValidationError(
            f"kernel config for {kver} not found/readable "
            f"(searched: {', '.join(str(c) for c in candidates)}"
            + ("); explicit --kernel-config must exist" if explicit else
               f"); install linux-omarchy-headers for build/.config when "
               f"kver != running kernel ({os.uname().release}); "
               "refusing to fall back to the running kernel's config"))
    return builtin, config


def norm_mod(name):
    return name.lower().replace("-", "_")


def archive_module_names(entries, kver, profile):
    names = set()
    expected_prefix = f"usr/lib/modules/{kver}/"
    for e in entries:
        p = e["path"]
        if not p.startswith("usr/lib/modules/"):
            continue
        if p == expected_prefix.rstrip("/"):
            continue
        require(p.startswith(expected_prefix),
                f"{profile}: archive embeds modules for another kernel: {p}")
        if e["type"] != 0o100000:
            continue
        base = p.rsplit("/", 1)[-1]
        for suf in MODULE_SUFFIXES:
            if base.endswith(suf):
                names.add(norm_mod(base[:-len(suf)]))
                break
    return names


def require_feature(profile, label, module_names, config_symbols, mods, builtin, config):
    if any(norm_mod(m) in mods for m in module_names):
        return
    if any(norm_mod(m) in builtin for m in module_names):
        return
    if any(config.get(s) == "y" for s in config_symbols):
        return
    detail = f"modules={','.join(module_names)} symbols={','.join(config_symbols)}"
    raise ValidationError(f"{profile}: missing required {label} closure ({detail})")


def check_storage_closure(profile, entries, kver, modules_dir, config_path, hook_lists):
    builtin, config = load_kernel_closure_inputs(modules_dir, kver, config_path)
    mods = archive_module_names(entries, kver, profile)
    reqs = [
        ("NVMe core", ["nvme-core", "nvme_core"], ["CONFIG_NVME_CORE"]),
        ("NVMe block", ["nvme"], ["CONFIG_BLK_DEV_NVME"]),
        ("device-mapper core", ["dm-mod", "dm_mod"], ["CONFIG_BLK_DEV_DM"]),
        ("dm-crypt", ["dm-crypt", "dm_crypt"], ["CONFIG_DM_CRYPT"]),
        ("Btrfs", ["btrfs"], ["CONFIG_BTRFS_FS"]),
        ("FAT", ["fat"], ["CONFIG_FAT_FS"]),
        ("VFAT", ["vfat"], ["CONFIG_VFAT_FS"]),
        ("NLS cp437", ["nls_cp437"], ["CONFIG_NLS_CODEPAGE_437"]),
        ("NLS ascii", ["nls_ascii"], ["CONFIG_NLS_ASCII"]),
        ("NLS iso8859-1", ["nls_iso8859-1", "nls_iso8859_1"], ["CONFIG_NLS_ISO8859_1"]),
        ("NLS utf8", ["nls_utf8"], ["CONFIG_NLS_UTF8"]),
        ("crypto AES", ["aes", "aesni-intel", "aesni_intel", "crypto_aes"], ["CONFIG_CRYPTO_AES"]),
        ("crypto XTS", ["xts", "crypto_xts"], ["CONFIG_CRYPTO_XTS"]),
        ("keyboard input", ["hid-generic", "usbhid", "atkbd"], ["CONFIG_INPUT_KEYBOARD"]),
        ("console", ["console"], ["CONFIG_VT_CONSOLE"]),
    ]
    for label, names, symbols in reqs:
        require_feature(profile, label, names, symbols, mods, builtin, config)
    hooks = hook_lists["HOOKS"]
    require(any(h in hooks for h in ("keyboard", "keymap", "sd-vconsole")),
            f"{profile}: HOOKS lacks keyboard/keymap hook")
    require(("consolefont" in hooks or "sd-vconsole" in hooks),
            f"{profile}: HOOKS lacks consolefont/sd-vconsole hook")


def reject_keyfiles_and_caches(profile, grouped, allow_ld_cache=False):
    forbidden_exact = {
        "etc/crypttab",
        "etc/ld.so.preload",
    }
    if not allow_ld_cache:
        forbidden_exact.add("etc/ld.so.cache")
    for path, items in grouped.items():
        base = path.rsplit("/", 1)[-1].lower()
        if path in forbidden_exact:
            raise ValidationError(f"{profile}: forbidden embedded file {path}")
        if "keyfile" in base or "crypto_keyfile" in base or base.endswith(".key"):
            raise ValidationError(f"{profile}: forbidden embedded keyfile {path}")
        if path.startswith("etc/cryptsetup-keys.d/"):
            raise ValidationError(f"{profile}: forbidden cryptsetup key directory entry {path}")
        if path.startswith("etc/keys/"):
            raise ValidationError(f"{profile}: forbidden key directory entry {path}")


def validate_production(args):
    entries = load_archive(args.archive)
    grouped = entries_by_path(entries)
    hook_lists = parse_embedded_config(grouped)
    all_hooks = all_hook_names(hook_lists)
    bad = {"encrypt", "sd-encrypt", "tpm-unlock", "omafaze-recovery-encrypt"}
    for h in all_hooks:
        require(h not in bad, f"production: forbidden unlock hook {h} present")
    require(all_hooks.count("omafaze-disk") == 1 and hook_lists["HOOKS"].count("omafaze-disk") == 1,
            "production: expected exactly one omafaze-disk runtime hook")
    if "filesystems" in hook_lists["HOOKS"]:
        require(hook_lists["HOOKS"].index("omafaze-disk") <
                hook_lists["HOOKS"].index("filesystems"),
                "production: omafaze-disk hook must precede filesystems")

    hook_entry = require_one_file(grouped, "hooks/omafaze-disk", "production")
    expected_hook = host_hook_bytes(args.hook_dir, "omafaze-disk")
    require(hook_entry["sha256"] == hashlib.sha256(expected_hook).hexdigest() and
            hook_entry["size"] == len(expected_hook),
            "production: embedded hooks/omafaze-disk differs from installed hook")

    elf = require_one_file(grouped, "usr/bin/omafaze-disk", "production", executable=True)
    require(elf["prefix"] == b"\x7fELF", "production: usr/bin/omafaze-disk is not ELF")
    require(elf["sha256"] == args.expected_elf_sha256.lower(),
            "production: embedded omafaze-disk ELF digest mismatch")

    reject_keyfiles_and_caches("production", grouped)
    # Only the canonical enrollment tree may live under /etc/omafaze-disk.
    enrollment_prefix = "etc/omafaze-disk/"
    allowed_files = {
        "etc/omafaze-disk/enrollment/enrollment.json",
        "etc/omafaze-disk/enrollment/signer.pub",
        "etc/omafaze-disk/enrollment/sealed.pub",
        "etc/omafaze-disk/enrollment/sealed.priv",
    }
    for path, items in grouped.items():
        if path == "etc/omafaze-disk" or path == "etc/omafaze-disk/enrollment":
            require(len(items) >= 1 and all(e["type"] == 0o40000 for e in items),
                    f"production: {path} is not a directory")
            continue
        if path.startswith(enrollment_prefix):
            require(path in allowed_files,
                    f"production: unexpected embedded omafaze state {path}")
    # Directory entries may be duplicated across segments; require at least one.
    for d in ("etc/omafaze-disk", "etc/omafaze-disk/enrollment"):
        found = find_entries(grouped, d)
        require(len(found) >= 1 and all(e["type"] == 0o40000 for e in found),
                f"production: missing directory {d}")
    enrollment_dir = Path(args.enrollment_dir)
    require(enrollment_dir.is_dir(), f"production: enrollment dir missing: {enrollment_dir}")
    for name in ("enrollment.json", "signer.pub", "sealed.pub", "sealed.priv"):
        expected = (enrollment_dir / name).read_bytes()
        entry = require_one_file(grouped, f"etc/omafaze-disk/enrollment/{name}", "production")
        require(entry["sha256"] == hashlib.sha256(expected).hexdigest() and
                entry["size"] == len(expected),
                f"production: canonical enrollment mismatch for {name}")
    check_storage_closure("production", entries, args.kver, args.modules_dir,
                          args.kernel_config, hook_lists)
    print(f"PRODUCTION_INITRAMFS_OK kver={args.kver} entries={len(entries)} "
          f"hooks={len(all_hooks)} enrollment=4/4")
    print("ENROLLMENT_ENUMERATION_OK")


def validate_native(args):
    entries = load_archive(args.archive)
    grouped = entries_by_path(entries)
    hook_lists = parse_embedded_config(grouped)
    all_hooks = all_hook_names(hook_lists)
    for h in all_hooks:
        require("omafaze" not in h, f"native: Omafaze hook {h} present")
    hooks = hook_lists["HOOKS"]
    require(hooks.count("tpm-unlock") == 1, "native: expected exactly one tpm-unlock hook")
    require(hooks.count("encrypt") == 1, "native: expected exactly one encrypt hook")
    require(hooks.index("tpm-unlock") < hooks.index("encrypt"),
            "native: tpm-unlock must precede encrypt")
    require("sd-encrypt" not in all_hooks, "native: sd-encrypt present")

    for name in ("tpm-unlock", "encrypt"):
        entry = require_one_file(grouped, f"hooks/{name}", "native")
        expected = host_hook_bytes(args.hook_dir, name)
        require(entry["sha256"] == hashlib.sha256(expected).hexdigest() and
                entry["size"] == len(expected),
                f"native: embedded hooks/{name} differs from installed hook")

    for path, items in grouped.items():
        if path.startswith("etc/omafaze-disk") or "omafaze" in path.rsplit("/", 1)[-1].lower():
            raise ValidationError(f"native: forbidden Omafaze artifact {path}")
    reject_keyfiles_and_caches("native", grouped, allow_ld_cache=True)

    # Normal-root cmdline: reject Omafaze unlock authority / transition context.
    cmdline = args.cmdline.strip()
    tokens = cmdline.split()
    require(cmdline and any(t.startswith("root=") for t in tokens),
            "native: cmdline lacks root=")
    require(any(t.startswith("cryptdevice=") for t in tokens),
            "native: cmdline lacks cryptdevice=")
    forbidden_tokens = (
        "omafaze.unlock=", "omafaze.fallback=", "omafaze.esp=", "omafaze.recovery=",
        "omarchy.restore=", "subvolid=", "/.snapshots", "crypto_keyfile", "cryptkey",
    )
    for tok in cmdline.split():
        for prefix in forbidden_tokens:
            if tok == prefix or tok.startswith(prefix):
                raise ValidationError(f"native: forbidden cmdline token {prefix}*")
    if "omafaze.tpm-token=" in cmdline:
        require("tpm-unlock" in hooks, "native: legacy tpm token without tpm-unlock hook")

    check_storage_closure("native", entries, args.kver, args.modules_dir,
                          args.kernel_config, hook_lists)
    print(f"NATIVE_INITRAMFS_OK kver={args.kver} entries={len(entries)} "
          f"hooks={len(all_hooks)} tpm-unlock-before-encrypt=1")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="profile", required=True)

    for name in ("production", "native"):
        p = sub.add_parser(name)
        p.add_argument("--archive", required=True)
        p.add_argument("--kver", required=True)
        p.add_argument("--modules-dir", default="/usr/lib/modules")
        p.add_argument("--kernel-config", default="")
        p.add_argument("--hook-dir", action="append", default=[])
        if name == "production":
            p.add_argument("--expected-elf-sha256", required=True)
            p.add_argument("--enrollment-dir", default="/var/lib/omafaze-disk/enrollment")
        else:
            p.add_argument("--cmdline", required=True)
    args = ap.parse_args()
    if not args.hook_dir:
        args.hook_dir = ["/etc/initcpio/hooks", "/usr/lib/initcpio/hooks"]
    try:
        if args.profile == "production":
            validate_production(args)
        else:
            validate_native(args)
    except ValidationError as exc:
        print(f"VALIDATION_FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
