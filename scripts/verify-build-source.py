#!/usr/bin/env python3
"""Verify packaged source inputs come cleanly from a declared git commit.

Used by packaging/arch/production/PKGBUILD (prepare) and provenance
release gates to prevent building an artifact whose shipped files
diverge from its declared source_commit.

Note: --verify-manifest checks non-compiled payload members 1:1 against
git blobs at source_commit; build-source.json and compiled Rust binaries
(omafaze-disk, omafaze-coordinator) are exempt because bit-for-bit
reproducible binary verification is not yet performed here. Clean-tree
git archive ensures committed inputs at build time, not binary identity.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

MAX_METADATA_BYTES = 1024 * 1024

PACKAGED_SCRIPTS = (
    "g4-assemble-production-successor.sh",
    "g4-assemble-insyde-recovery.sh",
    "g3-early-unlock-evidence.sh",
    "g3-verify-candidate.sh",
    "archive-home.sh",
    "resolve-release-pin.py",
    "resolve-loader-conf-pin.py",
    "g2-approval-signer.py",
    "g2-policy-digests.py",
    "g3-cmdline-policy.py",
    "g3-baseline-epoch.py",
    "lib-efivar-db.sh",
    "native-production-bundle.py",
    "predict-physical-uki-pcr.py",
    "tcg2-to-yaml.py",
    "verify-initrd-elf-closure.py",
    "verify-predecessor-envelope.py",
    "enumerate-enrollment.py",
    "esp-cleanup-dryrun.py",
)

SHIPPED_PATHS = (
    "Cargo.toml",
    "Cargo.lock",
    "src",
    "examples",
    "integrations/omarchy",
    "packaging/arch/production",
    "scripts/verify-build-source.py",
) + tuple(f"scripts/{name}" for name in PACKAGED_SCRIPTS)

# Generated or compiled archive members that have no 1:1 raw repo blob.
EXEMPT_GENERATED_MEMBERS = frozenset({
    ".BUILDINFO",
    ".MTREE",
    ".PKGINFO",
    "usr/bin/omafaze-disk",
    "usr/bin/omafaze-coordinator",
    "usr/share/omafaze-disk/build-source.json",
})

# Mapping from package archive member path to repository source path for
# non-compiled payload files (used by --verify-commit-files).
PKG_TO_REPO_MAP = {
    ".INSTALL": "packaging/arch/production/omafaze-disk-integration.install",
    "usr/bin/omafaze-omarchy-sync": "integrations/omarchy/omafaze-omarchy-sync",
    "etc/initcpio/install/omafaze-disk": "integrations/omarchy/mkinitcpio-install-omafaze-disk",
    "etc/initcpio/hooks/omafaze-disk": "integrations/omarchy/mkinitcpio-hook-omafaze-disk",
    "usr/lib/omafaze-disk/mkinitcpio-production.conf": "integrations/omarchy/mkinitcpio-production.conf",
    "usr/lib/omafaze-disk/validate-initramfs.py": "integrations/omarchy/validate-initramfs.py",
    "etc/pacman.d/hooks/90-omarchy-omafaze-rebuild.hook": "integrations/omarchy/90-omarchy-omafaze-rebuild.hook",
    "usr/bin/omafaze-auto-reconcile": "integrations/omarchy/omafaze-auto-reconcile",
    "usr/share/omafaze-disk/automation.conf": "integrations/omarchy/automation.conf",
    "etc/pacman.d/hooks/95-omarchy-omafaze-auto-stage.hook": "integrations/omarchy/95-omarchy-omafaze-auto-stage.hook",
    "etc/pacman.d/hooks/01-omarchy-boot-coordination.hook": "integrations/omarchy/01-omarchy-boot-coordination.hook",
    "etc/pacman.d/hooks/02-omafaze-ownership-removal-guard.hook": "integrations/omarchy/02-omafaze-ownership-removal-guard.hook",
    "etc/pacman.d/hooks/03-omafaze-preserve-recovery-modules.hook": "integrations/omarchy/03-omafaze-preserve-recovery-modules.hook",
    "usr/lib/systemd/system/omafaze-auto-reconcile.service": "integrations/omarchy/omafaze-auto-reconcile.service",
    "usr/lib/systemd/system/omafaze-esp-cleanup.service": "integrations/omarchy/omafaze-esp-cleanup.service",
    "usr/lib/systemd/system/omafaze-esp-cleanup.timer": "integrations/omarchy/omafaze-esp-cleanup.timer",
    "usr/lib/systemd/system/omafaze-cred-watch.path": "integrations/omarchy/omafaze-cred-watch.path",
    "usr/lib/systemd/system/omafaze-cred-watch.service": "integrations/omarchy/omafaze-cred-watch.service",
    "usr/lib/systemd/system/omafaze-recovery-modules.service": "integrations/omarchy/omafaze-recovery-modules.service",
    "usr/lib/systemd/system/omarchy-boot-sync.service.d/10-omafaze-guard.conf": "integrations/omarchy/omarchy-boot-sync.service.d-10-omafaze-guard.conf",
    "usr/lib/systemd/system/omarchy-boot-confirm.service.d/10-omafaze-guard.conf": "integrations/omarchy/omarchy-boot-confirm.service.d-10-omafaze-guard.conf",
    "usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup": "integrations/omarchy/omafaze-esp-cleanup",
    "usr/lib/omafaze-disk/scripts/omafaze-recovery-modules": "integrations/omarchy/omafaze-recovery-modules",
    "usr/share/omafaze-disk/release-provenance.json": "packaging/arch/production/release-provenance.json",
}
for _script in PACKAGED_SCRIPTS:
    PKG_TO_REPO_MAP[f"usr/lib/omafaze-disk/scripts/{_script}"] = f"scripts/{_script}"


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def git(repo, *args, check=True, text=True):
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=text,
    )
    if check and proc.returncode != 0:
        err = proc.stderr.strip() if text else proc.stderr.decode(errors="replace").strip()
        fail(f"git {' '.join(args)} failed: {err}")
    return proc


def check_clean(repo, commit):
    head = git(repo, "rev-parse", "HEAD").stdout.strip()
    if commit and head != commit:
        fail(f"HEAD ({head}) does not match expected source commit ({commit})")
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        fail(f"invalid HEAD commit hash: {head}")
    tree = git(repo, "rev-parse", f"{head}^{{tree}}").stdout.strip()
    status = git(repo, "status", "--porcelain", "--untracked-files=normal", "--", *SHIPPED_PATHS).stdout.strip()
    if status:
        fail(f"shipped build inputs have uncommitted changes:\n{status}")
    return head, tree


def extract_archive(repo, commit, dest):
    dest = Path(dest)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    proc = git(repo, "archive", "--format=tar", commit, "--", *SHIPPED_PATHS, text=False)
    import io
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tf:
        for member in tf.getmembers():
            target = Path(member.name)
            if target.is_absolute() or ".." in target.parts:
                fail(f"unsafe path in git archive: {member.name}")
            if not (member.isreg() or member.isdir()):
                fail(f"unexpected non-regular entry in git archive: {member.name}")
        if hasattr(tarfile, "data_filter"):
            tf.extractall(dest, filter="data")
        else:
            tf.extractall(dest)


def read_regular_nofollow(path, max_bytes=MAX_METADATA_BYTES):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"not a regular file: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > max_bytes:
        raise OSError(f"oversized file: {path}")
    return data


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate manifest field: {key}")
        result[key] = value
    return result


def verify_manifest_commit_files(repo, manifest_path):
    try:
        raw = read_regular_nofollow(Path(manifest_path), MAX_METADATA_BYTES)
        manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    except Exception as exc:
        fail(f"manifest unreadable or invalid: {exc}")
    if not isinstance(manifest, dict):
        fail("manifest root must be a JSON object")
    qual = manifest.get("qualified_release")
    if not isinstance(qual, dict):
        fail("manifest missing qualified_release")
    commit = qual.get("source_commit", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        fail(f"invalid qualified_release.source_commit: {commit!r}")
    git(repo, "cat-file", "-e", f"{commit}^{{commit}}")
    files = qual.get("regular_file_sha256")
    if not isinstance(files, dict):
        fail("manifest missing qualified_release.regular_file_sha256")
    mismatches = []
    unmapped = []
    for member, expected_sha in sorted(files.items()):
        if member in EXEMPT_GENERATED_MEMBERS:
            continue
        repo_rel = PKG_TO_REPO_MAP.get(member)
        if not repo_rel:
            unmapped.append(member)
            continue
        blob = git(repo, "show", f"{commit}:{repo_rel}", check=False, text=False)
        if blob.returncode != 0:
            mismatches.append(f"{member} ({repo_rel} missing at {commit[:8]})")
            continue
        actual_sha = hashlib.sha256(blob.stdout).hexdigest()
        if actual_sha != expected_sha:
            mismatches.append(f"{member} ({actual_sha[:12]} != {expected_sha[:12]} at {commit[:8]})")
    if unmapped:
        fail("unmapped packaged payload member(s) in manifest: " + ", ".join(unmapped))
    if mismatches:
        fail(
            f"qualified_release.source_commit ({commit[:8]}) does not match "
            f"packaged payload files:\n  " + "\n  ".join(mismatches)
        )
    return commit


def main():
    ap = argparse.ArgumentParser(description="verify committed build source inputs")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--expected-commit", default="")
    ap.add_argument("--archive-to", default="")
    ap.add_argument("--allow-dirty", action="store_true")
    ap.add_argument("--verify-manifest", default="",
                    help="verify qualified_release.source_commit matches packaged non-binary files")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    if args.verify_manifest:
        commit = verify_manifest_commit_files(repo, args.verify_manifest)
        print(json.dumps({"source_commit": commit, "verified_manifest": True}))
        return 0

    if not (repo / ".git").exists():
        if args.allow_dirty:
            print(json.dumps({"source_commit": "", "source_tree": "", "clean": False, "reason": "no-git"}))
            return 0
        fail(f"repository has no .git metadata (refusing unprovenanced build): {repo}")

    if args.allow_dirty:
        head = git(repo, "rev-parse", "HEAD").stdout.strip()
        tree = git(repo, "rev-parse", f"{head}^{{tree}}").stdout.strip()
        status = git(repo, "status", "--porcelain", "--untracked-files=normal", "--", *SHIPPED_PATHS).stdout.strip()
        if args.archive_to and not status:
            extract_archive(repo, head, args.archive_to)
        print(json.dumps({"source_commit": head, "source_tree": tree, "clean": not bool(status)}))
        return 0

    head, tree = check_clean(repo, args.expected_commit)
    if args.archive_to:
        extract_archive(repo, head, args.archive_to)
    print(json.dumps({"source_commit": head, "source_tree": tree, "clean": True}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
