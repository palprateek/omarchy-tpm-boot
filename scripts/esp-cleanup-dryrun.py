#!/usr/bin/env python3
"""Read-only ESP retention report (dry-run by default).

Lists omafaze UKIs on the ESP and which of them *would* be safe to
delete, without touching anything.  Protected forever by this tool:
the current/default entry, the newest previous rollback UKI(s)
(--keep-prev, default 1), every omafaze-recovery*.efi (including any
named by an omafaze.fallback= cmdline selector), and every
omarchy-* file (listed for visibility only, never candidates here).

Deletion requires BOTH --apply and
OMAFAZE_ESP_CLEANUP=YES-DELETE-OLD-UKIS, and still refuses to leave
fewer than the current entry plus --keep-prev previous UKIs.

Evidence dirs (/var/lib/omafaze-g3-unlock-evidence-*) are reported
with count/size; the boot controller prunes them to EVIDENCE_KEEP
(default 10) after each successful evidence run.  This tool never
deletes evidence.

The optional >= 80% /boot warning in omafaze-auto-reconcile status is
intentionally deferred to the next runtime feature release so
0.1.0-8.8 remains byte-identical to the proven 0.1.0-8.7 payload.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

OMFAZE_RE = re.compile(r"^omafaze-([0-9a-f]{64})\.efi$")
RECOVERY_RE = re.compile(r"^omafaze-recovery.*\.efi$")


def loader_default(loader_conf):
    try:
        for line in Path(loader_conf).read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "default":
                return parts[1]
    except OSError:
        pass
    return ""


def fallback_selectors(cmdline_text):
    return {
        Path(m).name
        for m in re.findall(r"omafaze\.fallback=([^\s]+)", cmdline_text or "")
        if m
    }


def usage_lines(esp_dir, used, total, free, warn_pct=80.0):
    used_pct = 100.0 * used / max(total, 1)
    free_pct = 100.0 * free / max(total, 1)
    lines = [
        "%s usage: %dM used / %dM total (%.0f%% used, %.0f%% free)" % (
            esp_dir, used // (1024 * 1024), total // (1024 * 1024),
            used_pct, free_pct,
        )
    ]
    if used_pct >= warn_pct:
        lines.append(
            "WARNING: %s usage is %.0f%% (>= %.0f%%); review DELETE-CANDIDATE entries."
            % (esp_dir, used_pct, warn_pct)
        )
    return lines


def _allow_overrides():
    return os.environ.get("OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES") == "1"


def _resolve_bootctl():
    if _allow_overrides():
        override = os.environ.get("OMAFAZE_ESP_BOOTCTL", "")
        if override:
            return override
        return shutil.which("bootctl") or ""
    for cand in ("/usr/bin/bootctl", "/bin/bootctl"):
        if os.path.isfile(cand) and not os.path.islink(cand) and os.access(cand, os.X_OK):
            return cand
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            real = os.path.realpath(cand)
            if real.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/")):
                return real
    return ""


def _safe_bootctl_env():
    if _allow_overrides():
        return dict(os.environ)
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"}


def bootctl_current(bootctl="bootctl"):
    try:
        proc = subprocess.run([bootctl, "status", "--no-pager"],
                              capture_output=True, text=True, timeout=10,
                              env=_safe_bootctl_env())
    except (OSError, subprocess.SubprocessError):
        return ""
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("current entry:"):
            return stripped.split(":", 1)[1].strip()
    return ""


def classify(esp_dir, loader_conf, cmdline_text="", current_entry="",
             keep_prev=1):
    """Return sorted candidate dicts: name, path, size, verdict, why."""
    esp = Path(esp_dir) / "EFI" / "Linux"
    entries = []
    if esp.is_dir():
        for p in esp.iterdir():
            if p.is_file() and not p.is_symlink():
                entries.append(p)
    protected_current = set()
    if current_entry:
        protected_current.add(Path(current_entry).name)
    default_entry = loader_default(loader_conf)
    if default_entry:
        protected_current.add(Path(default_entry).name)
    fallbacks = fallback_selectors(cmdline_text)
    omafaze = [p for p in entries if OMFAZE_RE.match(p.name)]
    # Newest first (mtime); protections applied in order below.
    omafaze.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
    protected_prev = set()
    for p in omafaze:
        if p.name in protected_current:
            continue
        if len(protected_prev) < max(keep_prev, 0):
            protected_prev.add(p.name)
    out = []
    for p in sorted(entries, key=lambda x: x.name):
        try:
            size = p.stat().st_size
        except OSError:
            size = 0
        if RECOVERY_RE.match(p.name) or p.name in fallbacks:
            verdict, why = "KEEP", "recovery/fallback selector"
        elif p.name in protected_current:
            verdict, why = "KEEP", "current/default entry"
        elif p.name in protected_prev:
            verdict, why = "KEEP", "previous rollback entry"
        elif OMFAZE_RE.match(p.name):
            verdict, why = "DELETE-CANDIDATE", "old omafaze UKI"
        elif p.name.startswith("omarchy-"):
            verdict, why = "KEEP", "omarchy entry (out of scope)"
        else:
            verdict, why = "KEEP", "unrelated"
        out.append({"name": p.name, "path": str(p), "size": size,
                    "verdict": verdict, "why": why})
    return out


def evidence_report(base):
    base = Path(base)
    dirs = []
    total = 0
    if base.is_dir():
        for d in sorted(base.glob("omafaze-g3-unlock-evidence-*")):
            if not d.is_dir() or d.is_symlink():
                continue
            size = 0
            for f in d.rglob("*"):
                if f.is_symlink() or not f.is_file():
                    continue
                try:
                    size += f.stat().st_size
                except OSError:
                    continue
            dirs.append((d.name, size))
            total += size
    return dirs, total


def main(argv=None):
    ap = argparse.ArgumentParser(description="ESP omafaze retention report (dry-run by default)")
    ap.add_argument("--esp-dir", default="/boot")
    ap.add_argument("--evidence-base", default="/var/lib")
    ap.add_argument("--loader-conf", default="")
    ap.add_argument("--cmdline-file", default="/proc/cmdline")
    ap.add_argument("--keep-prev", type=int, default=1)
    ap.add_argument("--apply", action="store_true",
                    help="delete DELETE-CANDIDATE files (also requires env gate)")
    args = ap.parse_args(argv)

    loader_conf = args.loader_conf or str(Path(args.esp_dir) / "loader" / "loader.conf")
    try:
        cmdline_text = Path(args.cmdline_file).read_text()
    except OSError:
        cmdline_text = ""
    bootctl = _resolve_bootctl()
    current = bootctl_current(bootctl) if bootctl else ""
    rows = classify(args.esp_dir, loader_conf, cmdline_text,
                    current_entry=current, keep_prev=args.keep_prev)

    try:
        usage = shutil.disk_usage(args.esp_dir)
        for line in usage_lines(args.esp_dir, usage.used, usage.total, usage.free):
            print(line)
    except OSError:
        pass
    reclaimable = 0
    print("%-72s %10s  %-18s %s" % ("FILE", "SIZE", "VERDICT", "WHY"))
    for row in rows:
        print("%-72s %10d  %-18s %s" % (row["name"], row["size"],
                                       row["verdict"], row["why"]))
        if row["verdict"] == "DELETE-CANDIDATE":
            reclaimable += row["size"]
    ev_dirs, ev_size = evidence_report(args.evidence_base)
    print("evidence: %d dir(s), %d bytes under %s (controller prunes to EVIDENCE_KEEP)"
          % (len(ev_dirs), ev_size, args.evidence_base))
    print("reclaimable by --apply: %d bytes" % reclaimable)

    if not args.apply:
        print("dry-run only; nothing deleted (add --apply plus env gate to delete)")
        return 0
    if os.environ.get("OMAFAZE_ESP_CLEANUP") != "YES-DELETE-OLD-UKIS":
        print("refusing --apply: set OMAFAZE_ESP_CLEANUP=YES-DELETE-OLD-UKIS",
              file=sys.stderr)
        return 2
    candidates = [r for r in rows if r["verdict"] == "DELETE-CANDIDATE"]
    # Belt-and-braces re-check at deletion time.
    remaining = [r for r in rows if r["verdict"] == "KEEP"
                 and OMFAZE_RE.match(r["name"])]
    if candidates and len(remaining) < 1 + max(args.keep_prev, 0):
        print("refusing: would leave fewer than current+%d omafaze UKIs"
              % args.keep_prev, file=sys.stderr)
        return 2
    protected_names = {
        Path(x).name for x in (current, loader_default(loader_conf)) if x
    } | fallback_selectors(cmdline_text)
    freed = 0
    deleted = 0
    for row in candidates:
        p = Path(row["path"])
        if (
            p.is_symlink()
            or not p.is_file()
            or RECOVERY_RE.match(p.name)
            or p.name.startswith("omarchy-")
            or p.name in protected_names
        ):
            continue
        size = p.stat().st_size
        p.unlink()
        freed += size
        deleted += 1
        print("deleted %s (%d bytes)" % (p.name, size))
    if deleted > 0:
        dirfd = os.open(
            Path(args.esp_dir) / "EFI" / "Linux",
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        )
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    print("freed %d bytes" % freed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
