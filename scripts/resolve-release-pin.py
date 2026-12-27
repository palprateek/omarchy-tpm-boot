#!/usr/bin/env python3
"""Resolve the canonical qualified-release disk pin from provenance.

Fail-closed rules (no legacy fallback pins):
  * manifest must parse and contain qualified_release.components.disk
  * an explicit --env-pin, when given, must EQUAL the qualified pin
    (explicit pins never bypass canonical provenance)
  * --actual-sha256, when given, must equal the qualified pin
  * --archive-dir (repeatable), when given, must contain the qualified
    package file whose SHA-256 equals qualified_release.package.sha256
Prints the qualified disk SHA-256 on success; exits 1 otherwise.
Historical top-level provenance entries are archival only and are
never consulted as pins.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

MAX_METADATA_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def read_regular_nofollow(path, max_bytes=None):
    """Open path without following symlinks, require regular file, bound read."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"not a regular file: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            if max_bytes is None:
                return fh.read()
            data = fh.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise OSError(f"oversized file: {path}")
            return data
    finally:
        if fd >= 0:
            os.close(fd)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate provenance field: {key}")
        result[key] = value
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid_delta_path(value):
    if not isinstance(value, str) or not value:
        return False
    if value.startswith("/") or value.endswith("/") or "//" in value:
        return False
    parts = Path(value).parts
    return bool(parts) and all(part not in ("", ".", "..") for part in parts)


def inventory_delta_matches(delta, qualified_keys, candidate_keys):
    """Reviewed layout transition: (qualified - removed) | added == candidate."""
    if not isinstance(delta, dict) or set(delta) != {"removed", "added"}:
        return False
    for entries in (delta["removed"], delta["added"]):
        if (not isinstance(entries, list) or entries != sorted(entries)
                or len(entries) != len(set(entries))
                or not all(valid_delta_path(entry) for entry in entries)):
            return False
    removed, added = set(delta["removed"]), set(delta["added"])
    return (removed <= qualified_keys and not added & qualified_keys
            and not removed & added
            and (qualified_keys - removed) | added == candidate_keys)


def verify_installed(files, release, root="/"):
    for member, sha in files.items():
        if member.startswith("."):
            continue
        relative = Path(member)
        if relative.is_absolute() or ".." in relative.parts:
            fail("invalid installed payload path in provenance")
        installed = Path(root) / relative
        try:
            data = read_regular_nofollow(installed)
        except OSError:
            fail(f"{release} installed payload mismatch: {member}")
        if digest(data) != sha:
            fail(f"{release} installed payload mismatch: {member}")


def qualification_record_path(args):
    """Locate the candidate record explicitly without uncontrolled env overrides.

    Order:
      1. explicit --qualification-record <abs-path>
      2. $OMAFAZE_QUALIFICATION_RECORD (ONLY when
         OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES=1; must be absolute)
      3. sibling qualification-candidate.json beside --manifest
      4. qualification-candidate.json inside the single --archive-dir
    In every case, qualification_pin() reads via O_NOFOLLOW + regular-file
    check + size bound and enforces exact SHA-256 match against
    --qualification-admission.
    """
    explicit = getattr(args, "qualification_record", "") or ""
    if explicit:
        p = Path(explicit)
        if not p.is_absolute():
            fail("--qualification-record must be an absolute path")
        return p
    if os.environ.get("OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES") == "1":
        env_path = os.environ.get("OMAFAZE_QUALIFICATION_RECORD", "")
        if env_path:
            p = Path(env_path)
            if not p.is_absolute():
                fail("OMAFAZE_QUALIFICATION_RECORD must be an absolute path")
            return p
    sibling = Path(args.manifest).with_name("qualification-candidate.json")
    if sibling.is_file() and not sibling.is_symlink():
        return sibling
    if len(getattr(args, "archive_dir", []) or []) == 1:
        cand = Path(args.archive_dir[0]) / "qualification-candidate.json"
        if cand.is_file() and not cand.is_symlink():
            return cand
    return sibling


def qualification_pin(args, qualified):
    """Read-only review of the single versioned candidate record."""
    if not re.fullmatch(r"[0-9a-f]{64}", args.qualification_admission or ""):
        fail("--qualification-admission must be a 64-character lowercase SHA-256 hex digest")
    record_bytes = read_regular_nofollow(qualification_record_path(args), MAX_METADATA_BYTES)
    if digest(record_bytes) != args.qualification_admission:
        fail("candidate record does not match explicit qualification approval")
    record = json.loads(record_bytes, object_pairs_hook=unique_fields)
    if record["schema_version"] != 1 or record["status"] != "qualification-only":
        fail("record does not authorize qualification")
    if record["baseline_archive_sha256"] != qualified["package"]["sha256"]:
        fail("candidate is not bound to the current qualified release")
    if not args.predecessor or args.predecessor != record["predecessor_uki_sha256"]:
        fail("qualification predecessor UKI mismatch")
    if args.recovery is not None and args.recovery != record["recovery_uki_sha256"]:
        fail("qualification recovery UKI mismatch")
    evidence = record["offline_evidence"]
    if (not re.fullmatch(r"[0-9a-f]{40}", record["source_commit"])
            or not re.fullmatch(r"[0-9a-f]{64}", evidence["install_log_sha256"])
            or not evidence["gate"] or evidence["passed_assertions"] < 1):
        fail("qualification source or offline evidence is missing")
    if len(args.archive_dir) != 1:
        fail("qualification requires one explicit candidate archive directory")
    package = record["package"]
    filename = package["file"]
    if filename != f"omafaze-disk-integration-{package['version']}-x86_64.pkg.tar.zst":
        fail("candidate archive name/version mismatch")
    if Path(filename).name != filename or filename == qualified["package"]["file"]:
        fail("invalid candidate archive name")
    archive = read_regular_nofollow(Path(args.archive_dir[0]) / filename, MAX_ARCHIVE_BYTES)
    if digest(archive) != package["sha256"]:
        fail("qualification archive SHA-256 mismatch")

    def archive_output(*options):
        return subprocess.check_output(
            ["/usr/bin/bsdtar", *options], input=archive,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
        )

    inventory = archive_output("-tf", "-")
    members = inventory.decode().splitlines()
    files = record["regular_file_sha256"]
    qualified_keys = set(qualified["regular_file_sha256"].keys())
    if "inventory_delta" in record:
        layout_ok = inventory_delta_matches(
            record["inventory_delta"], qualified_keys, set(files.keys()))
    else:
        layout_ok = set(files.keys()) == qualified_keys
    if (digest(inventory) != package["inventory_sha256"]
            or len(members) != len(set(members))
            or {name for name in members if not name.endswith("/")} != files.keys()):
        fail("qualification archive inventory mismatch")
    if not layout_ok:
        fail("qualification archive inventory mismatch: invalid inventory_delta")
    for member, sha in files.items():
        content = archive_output("-xOf", "-", member)
        if digest(content) != sha:
            fail(f"qualification archive member mismatch: {member}")
        if member == ".BUILDINFO":
            fields = content.decode().splitlines()
            if (f"pkgbuild_sha256sum = {package['pkgbuild_sha256']}" not in fields
                    or f"pkgver = {package['version']}" not in fields):
                fail("qualification build metadata mismatch")
    if args.verify_installed:
        verify_installed(files, "qualification", root=args.install_root)
    return files["usr/bin/omafaze-disk"]


def main():
    ap = argparse.ArgumentParser(description="resolve canonical qualified-release disk pin")
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--env-pin", default="", help="explicit EXPECTED_DISK_SHA256 value (must match provenance)")
    ap.add_argument("--actual-sha256", default="", help="actual binary SHA-256 to validate against the pin")
    ap.add_argument("--archive-dir", action="append", default=[],
                    help="directory that may contain the qualified package archive (repeatable)")
    ap.add_argument("--qualification-admission", help="explicit SHA-256 of the reviewed candidate record")
    ap.add_argument("--qualification-record", default="",
                    help="explicit absolute path to qualification-candidate.json")
    ap.add_argument("--predecessor", help="qualification predecessor UKI SHA-256")
    ap.add_argument("--recovery", help="qualification fallback UKI SHA-256")
    ap.add_argument("--verify-installed", action="store_true", help="compare selected release payload under --install-root")
    ap.add_argument("--install-root", default="/", help="root prefix for --verify-installed (default /)")
    ap.add_argument("--verify-source-commit", action="store_true",
                    help="verify qualified_release.source_commit matches packaged non-binary files in --repo")
    ap.add_argument("--repo", default=".", help="repository path for --verify-source-commit")
    args = ap.parse_args()

    try:
        manifest_raw = read_regular_nofollow(Path(args.manifest), MAX_METADATA_BYTES)
        manifest = json.loads(manifest_raw.decode("utf-8"), object_pairs_hook=unique_fields)
    except Exception as exc:
        fail(f"provenance manifest unreadable: {exc}")
    qual = manifest.get("qualified_release")
    if not isinstance(qual, dict):
        fail("provenance manifest has no qualified_release entry (fail-closed)")
    components = qual.get("components")
    disk_pin = components.get("disk") if isinstance(components, dict) else None
    if not isinstance(disk_pin, str) or not re.fullmatch(r"[0-9a-f]{64}", disk_pin):
        fail("qualified_release.components.disk missing/malformed")
    if args.qualification_admission is not None:
        try:
            pin = qualification_pin(args, qual)
        except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
            fail(f"candidate qualification evidence invalid: {exc}")
        if (args.env_pin and args.env_pin != pin) or (args.actual_sha256 and args.actual_sha256 != pin):
            fail("executable pin conflicts with the approved qualification candidate")
        print(pin)
        return 0
    if args.predecessor is not None or args.recovery is not None:
        fail("qualification checks require explicit candidate admission")
    if args.env_pin and args.env_pin != disk_pin:
        fail(f"explicit pin {args.env_pin} conflicts with canonical provenance pin {disk_pin}")
    if args.actual_sha256 and args.actual_sha256 != disk_pin:
        fail(f"actual executable {args.actual_sha256} != qualified pin {disk_pin}")
    if args.archive_dir:
        pkg = qual.get("package") or {}
        fname, want = pkg.get("file", ""), pkg.get("sha256", "")
        if not fname or len(want) != 64:
            fail("qualified_release.package missing file/sha256")
        found = False
        for d in args.archive_dir:
            cand = Path(d) / fname
            if os.path.lexists(cand):
                try:
                    raw = read_regular_nofollow(cand, MAX_ARCHIVE_BYTES)
                except OSError:
                    fail(f"archive {cand} is a symlink, oversized, or unreadable")
                if digest(raw) == want:
                    found = True
                    break
                fail(f"archive {cand} SHA-256 mismatch vs qualified provenance")
        if not found:
            fail(f"qualified archive {fname} not found in given archive dir(s)")
    if args.verify_installed:
        try:
            files = qual["regular_file_sha256"]
            if not files.get("usr/bin/omafaze-coordinator") or files.get("usr/bin/omafaze-disk") != disk_pin:
                fail("qualified payload inventory missing or conflicting")
            verify_installed(files, "qualified release", root=args.install_root)
        except (KeyError, OSError, TypeError, AttributeError) as exc:
            fail(f"qualified installed evidence invalid: {exc}")
    if args.verify_source_commit:
        verifier = Path(__file__).with_name("verify-build-source.py")
        try:
            vfd = os.open(verifier, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as exc:
            fail(f"source-commit verifier missing, symlinked, or unreadable ({verifier}): {exc}")
        try:
            vst = os.fstat(vfd)
            if not stat.S_ISREG(vst.st_mode) or vst.st_size > MAX_METADATA_BYTES:
                fail(f"source-commit verifier is not a bounded regular file: {verifier}")
            if not os.path.samestat(vst, os.lstat(verifier)):
                fail(f"source-commit verifier changed during open: {verifier}")
            with os.fdopen(vfd, "rb") as vfh:
                vfd = -1
                verifier_bytes = vfh.read(MAX_METADATA_BYTES + 1)
        finally:
            if vfd >= 0:
                os.close(vfd)
        if len(verifier_bytes) > MAX_METADATA_BYTES:
            fail(f"source-commit verifier oversized: {verifier}")
        # Execute the exact bytes read from the verified fd (no reopen TOCTOU).
        proc = subprocess.run(
            [sys.executable, "-I", "-", "--repo", args.repo, "--verify-manifest", args.manifest],
            input=verifier_bytes, capture_output=True,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).decode(errors="replace").strip()
            fail(err or "source-commit verification failed")
    print(disk_pin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
