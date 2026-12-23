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
import re
import subprocess
import sys
from pathlib import Path


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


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
        if not installed.is_file() or installed.is_symlink() or digest(installed.read_bytes()) != sha:
            fail(f"{release} installed payload mismatch: {member}")


def qualification_record_path(args):
    """Locate the candidate record without assuming a dev checkout.

    Order: explicit $OMAFAZE_QUALIFICATION_RECORD > sibling of the
    manifest (repo layout, and packaged layouts that ship the record
    beside release-provenance.json) > the single --archive-dir
    (packaged installs keep the retained archive + record together;
    the record SHA-256 pin still gates which file is accepted).
    """
    import os
    env_path = os.environ.get("OMAFAZE_QUALIFICATION_RECORD", "")
    if env_path:
        return Path(env_path)
    sibling = Path(args.manifest).with_name("qualification-candidate.json")
    if sibling.is_file():
        return sibling
    if len(getattr(args, "archive_dir", []) or []) == 1:
        cand = Path(args.archive_dir[0]) / "qualification-candidate.json"
        if cand.is_file():
            return cand
    return sibling


def qualification_pin(args, qualified):
    """Read-only review of the single versioned candidate record."""
    record_bytes = qualification_record_path(args).read_bytes()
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
    archive = (Path(args.archive_dir[0]) / filename).read_bytes()
    if digest(archive) != package["sha256"]:
        fail("qualification archive SHA-256 mismatch")

    def archive_output(*options):
        return subprocess.check_output(["bsdtar", *options], input=archive)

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
    ap.add_argument("--predecessor", help="qualification predecessor UKI SHA-256")
    ap.add_argument("--recovery", help="qualification fallback UKI SHA-256")
    ap.add_argument("--verify-installed", action="store_true", help="compare selected release payload under --install-root")
    ap.add_argument("--install-root", default="/", help="root prefix for --verify-installed (default /)")
    args = ap.parse_args()

    try:
        manifest = json.loads(Path(args.manifest).read_text(), object_pairs_hook=unique_fields)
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
            if cand.is_file() and hashlib.sha256(cand.read_bytes()).hexdigest() == want:
                found = True
                break
            if cand.is_file():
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
    print(disk_pin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
