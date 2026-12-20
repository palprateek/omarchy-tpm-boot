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
import sys
from pathlib import Path


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def main():
    ap = argparse.ArgumentParser(description="resolve canonical qualified-release disk pin")
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--env-pin", default="", help="explicit EXPECTED_DISK_SHA256 value (must match provenance)")
    ap.add_argument("--actual-sha256", default="", help="actual binary SHA-256 to validate against the pin")
    ap.add_argument("--archive-dir", action="append", default=[],
                    help="directory that may contain the qualified package archive (repeatable)")
    args = ap.parse_args()

    try:
        manifest = json.loads(Path(args.manifest).read_text())
    except Exception as exc:
        fail(f"provenance manifest unreadable: {exc}")
    qual = manifest.get("qualified_release")
    if not isinstance(qual, dict):
        fail("provenance manifest has no qualified_release entry (fail-closed)")
    disk_pin = (qual.get("components") or {}).get("disk", "")
    if len(disk_pin) != 64 or any(c not in "0123456789abcdef" for c in disk_pin):
        fail("qualified_release.components.disk missing/malformed")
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
    print(disk_pin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
