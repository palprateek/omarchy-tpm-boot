#!/usr/bin/env python3
"""Check a qualified Type 1 recovery retention record.

Distinguishes preserved/archived artifacts from a currently functional
recovery environment. The record binds an exact ESP entry, ESP image
directory, store image and digests. Functional recovery additionally requires
the matching rootfs module tree to still be installed; a missing tree yields
ARCHIVED_MODULES_MISSING (artifacts preserved, not a functional recovery
environment), never a silent substitution.
"""
import argparse
import hashlib
import re
import sys
from pathlib import Path

KEYS = {"SCHEMA", "ENTRY", "IMAGE", "KERNEL_SHA256", "INITRAMFS_SHA256", "KVER",
        "QUALIFIED_AT", "EVIDENCE"}


def fail(msg):
    print(f"QUALIFIED_RECOVERY_INVALID: {msg}", file=sys.stderr)
    return 1


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_record(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError("record missing or not a regular file")
    st = path.stat()
    if st.st_uid != 0 or (st.st_mode & 0o022):
        raise ValueError("record owner/mode unsafe")
    values = {}
    for line in path.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError("malformed record line")
        key, value = line.split("=", 1)
        if key not in KEYS:
            raise ValueError(f"unknown record key {key}")
        if key in values:
            raise ValueError(f"duplicate record key {key}")
        values[key] = value
    for key in ("SCHEMA", "ENTRY", "IMAGE", "KERNEL_SHA256", "INITRAMFS_SHA256"):
        if key not in values:
            raise ValueError(f"missing record key {key}")
    if values["SCHEMA"] != "1":
        raise ValueError("unsupported record schema")
    if not re.fullmatch(r"omarchy-[0-9a-f]{8}-[A-Za-z0-9._-]+\.(conf|efi)", values["ENTRY"]):
        raise ValueError("malformed ENTRY")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", values["IMAGE"]):
        raise ValueError("malformed IMAGE")
    for key in ("KERNEL_SHA256", "INITRAMFS_SHA256"):
        if not re.fullmatch(r"[0-9a-f]{64}", values[key]):
            raise ValueError(f"malformed {key}")
    return values


def check(args):
    try:
        rec = parse_record(Path(args.record))
    except ValueError as exc:
        return fail(str(exc))
    entry = rec["ENTRY"]
    image = rec["IMAGE"]
    ns_match = re.match(r"^(omarchy-[0-9a-f]{8})-", entry)
    if not ns_match:
        return fail("entry namespace malformed")
    ns = ns_match.group(1)
    store_img = Path(args.store) / "images" / image
    esp_entry = Path(args.boot) / "loader" / "entries" / entry
    esp_img = Path(args.boot) / ns / image
    for p, label in ((store_img / "vmlinuz", "store kernel"),
                     (store_img / "initramfs.img", "store initramfs"),
                     (store_img / "manifest", "store manifest"),
                     (esp_entry, "ESP entry"),
                     (esp_img / "vmlinuz", "ESP kernel"),
                     (esp_img / "initramfs.img", "ESP initramfs")):
        if not p.is_file() or p.is_symlink():
            return fail(f"{label} missing: {p}")
    if sha256_file(store_img / "vmlinuz") != rec["KERNEL_SHA256"]:
        return fail("store kernel digest mismatch")
    if sha256_file(store_img / "initramfs.img") != rec["INITRAMFS_SHA256"]:
        return fail("store initramfs digest mismatch")
    if sha256_file(esp_img / "vmlinuz") != rec["KERNEL_SHA256"]:
        return fail("ESP kernel digest mismatch")
    if sha256_file(esp_img / "initramfs.img") != rec["INITRAMFS_SHA256"]:
        return fail("ESP initramfs digest mismatch")
    expected_linux = f"/{ns}/{image}/vmlinuz"
    expected_initrd = f"/{ns}/{image}/initramfs.img"
    lines = esp_entry.read_text().splitlines()
    fields = {}
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) == 2:
            fields[parts[0]] = parts[1].strip()
    if fields.get("linux") != expected_linux or fields.get("initrd") != expected_initrd:
        return fail("ESP entry does not reference the retained image")
    manifest = {}
    for line in (store_img / "manifest").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            manifest[k] = v
    if manifest.get("KVER") and rec.get("KVER") and manifest["KVER"] != rec["KVER"]:
        return fail("record KVER disagrees with store manifest")
    kver = manifest.get("KVER") or rec.get("KVER", "")
    pkgbase = manifest.get("PKGBASE", "")
    if not kver or not pkgbase or not image.startswith(pkgbase + "-"):
        return fail("store manifest identity incomplete or inconsistent")
    module_tree = Path(args.modules_dir) / kver
    functional = True
    reason = ""
    if not (module_tree / "pkgbase").is_file():
        functional = False
        reason = f"rootfs module tree missing for {kver}"
    else:
        try:
            if (module_tree / "pkgbase").read_text().strip() != pkgbase:
                functional = False
                reason = f"rootfs module tree pkgbase mismatch for {kver}"
        except OSError:
            functional = False
            reason = f"rootfs module tree unreadable for {kver}"
    print(f"QUALIFIED_RECOVERY_ENTRY={entry} IMAGE={image} KVER={kver} ARTIFACTS_PRESERVED=1")
    if functional:
        print("QUALIFIED_RECOVERY_FUNCTIONAL")
    else:
        print(f"QUALIFIED_RECOVERY_ARCHIVED_MODULES_MISSING reason={reason}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check")
    p.add_argument("--record", default="/var/lib/omarchy/boot/omafaze-qualified-recovery")
    p.add_argument("--store", default="/var/lib/omarchy/boot")
    p.add_argument("--boot", default="/boot")
    p.add_argument("--modules-dir", default="/usr/lib/modules")
    args = ap.parse_args()
    if args.cmd == "check":
        return check(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
