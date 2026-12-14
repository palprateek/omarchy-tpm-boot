#!/usr/bin/env python3
"""Semantic embedded-cmdline policy for production candidates.

Used by g3-verify-candidate.sh (staged into verified-scripts) and
unit-tested by scripts/test-g3-cmdline-policy.sh. Token-based, not
substring-based: `subvol=@` and `subvol=/@` are equivalent root
subvolume references (both accepted), while snapshot paths, wrong
subvolumes, duplicate/conflicting rootflags, and enrollment or
restore tokens are rejected.

CLI: g3-cmdline-policy.py <cmdline-string>   (or <file path> if the
single argument names an existing file)
Prints one line per policy error; exit 1 if any, else 0.
"""
import os
import sys


def _is_partuuid_selector(value):
    if not value.startswith("PARTUUID="):
        return False
    uuid = value[len("PARTUUID="):]
    parts = uuid.split("-")
    if len(parts) != 5 or [len(p) for p in parts] != [8, 4, 4, 4, 12]:
        return False
    return all(c in "0123456789abcdefABCDEF" for part in parts for c in part)


def cmdline_policy_errors(cmdline):
    errors = []
    tokens = cmdline.split()

    def vals(prefix):
        return [t[len(prefix):] for t in tokens if t.startswith(prefix)]

    if any('"' in t or "'" in t for t in tokens):
        errors.append("quoted cmdline token present")

    unlock = vals("omafaze.unlock=")
    if unlock != ["1"]:
        errors.append(
            f"omafaze.unlock must be exactly one '=1' token (found {unlock})")

    fallback = vals("omafaze.fallback=")
    if len(fallback) != 1 or not fallback[0]:
        errors.append(
            f"omafaze.fallback must be exactly one non-empty token (found {fallback})")

    esp = vals("omafaze.esp=")
    if len(esp) != 1:
        errors.append(
            f"omafaze.esp must appear exactly once (found {len(esp)}); "
            "the initramfs hook requires it to locate and mount the ESP")
    elif not _is_partuuid_selector(esp[0]):
        errors.append(
            f"omafaze.esp must be omafaze.esp=PARTUUID=<uuid> (found {esp[0]!r})")

    for bad in ("omafaze.recovery=", "omafaze.stage1_marker="):
        if vals(bad):
            errors.append(f"forbidden token {bad}* present in production cmdline")

    if vals("omarchy.restore=") or vals("subvolid="):
        errors.append("restore/subvolid token present (not a normal-root boot)")

    rootflags = vals("rootflags=")
    if len(rootflags) != 1:
        errors.append(f"rootflags must appear exactly once (found {len(rootflags)})")
    else:
        items = rootflags[0].split(",")
        subs = [i[len("subvol="):] for i in items if i.startswith("subvol=")]
        if len(subs) != 1:
            errors.append(f"rootflags must carry exactly one subvol= (found {len(subs)})")
        elif subs[0] not in ("@", "/@"):
            errors.append(f"incorrect subvol '{subs[0]}' (expected @ or /@)")

    roots = vals("root=")
    if roots != ["/dev/mapper/omafaze-root"]:
        errors.append(
            f"root= must be exactly /dev/mapper/omafaze-root (found {roots})")

    crypts = vals("cryptdevice=")
    if len(crypts) > 1:
        errors.append(f"multiple cryptdevice tokens (found {len(crypts)})")
    for cd in crypts:
        if not cd.endswith(":omafaze-root"):
            errors.append(f"cryptdevice mapper is not omafaze-root: {cd}")

    return errors


def main(argv):
    if len(argv) != 2:
        print("usage: g3-cmdline-policy.py <cmdline-or-file>", file=sys.stderr)
        return 2
    arg = argv[1]
    text = open(arg).read() if os.path.isfile(arg) else arg
    errors = cmdline_policy_errors(text.strip())
    for e in errors:
        print(f"cmdline policy: {e}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
