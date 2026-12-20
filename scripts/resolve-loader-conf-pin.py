#!/usr/bin/env python3
"""Resolve the expected finalized loader.conf SHA-256 for a predecessor UKI.

The finalized loader.conf is the deterministic render of sync's
render_loader_conf with default=<predecessor entry>. The expected
hash is therefore derived from the predecessor identity bound to
finalized-generation evidence (early-unlock handoff manifest), never
by hashing the live loader.conf being verified.

Binding rules (fail-closed):
  * --predecessor-sha256 must be a 64-hex UKI SHA-256.
  * Evidence (explicit --evidence-dir or --evidence-scan root) must
    contain raw/handoff.json whose manifest_sha256 equals the
    root-bound manifest of the predecessor and whose boot_id is a
    well-formed UUID. The newest matching evidence wins; its
    boot_id is reported on stderr.
  * --expected-pin, when given, must equal the derived pin.
Prints the derived loader.conf SHA-256.
"""
import argparse
import glob
import hashlib
import json
import sys
from pathlib import Path


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def bound_manifest(raw_sha_hex):
    return hashlib.sha256(b"omafaze-disk/rollout-manifest/v1\0" + bytes.fromhex(raw_sha_hex)).digest()


def render_loader_conf(entry):
    return (
        "# Managed by Omafaze Disk (prepare-before-advance). Previous generations remain selectable.\n"
        "timeout 2\n"
        "editor no\n"
        "auto-entries no\n"
        "auto-firmware no\n"
        "console-mode keep\n"
        f"default {entry}\n"
    ).encode()


def as_bytes(value):
    if isinstance(value, list):
        return bytes(value)
    if isinstance(value, str):
        return bytes.fromhex(value)
    raise ValueError("unsupported handoff field type")


def check_evidence_dir(d, want_bound):
    hand = Path(d) / "raw" / "handoff.json"
    if not hand.is_file():
        return None
    try:
        h = json.loads(hand.read_text())
        if as_bytes(h["manifest_sha256"]) != want_bound:
            return None
        boot = as_bytes(h["boot_id"])
        if len(boot) != 16:
            return None
    except Exception:
        return None
    return h


def main():
    ap = argparse.ArgumentParser(description="resolve finalized loader.conf pin from predecessor-bound evidence")
    ap.add_argument("--predecessor-sha256", required=True)
    ap.add_argument("--evidence-dir", help="specific evidence dir containing raw/handoff.json")
    ap.add_argument("--evidence-scan", help="root containing omafaze-g3-unlock-evidence-* dirs (newest first)")
    ap.add_argument("--expected-pin", default="", help="explicit EXPECTED_LOADER_CONF_SHA256 (must equal derived)")
    args = ap.parse_args()

    pred = args.predecessor_sha256.lower()
    if len(pred) != 64 or any(c not in "0123456789abcdef" for c in pred):
        fail("predecessor-sha256 malformed")
    derived = hashlib.sha256(render_loader_conf(f"omafaze-{pred}.efi")).hexdigest()
    want_bound = bound_manifest(pred)

    chosen = None
    if args.evidence_dir:
        chosen = check_evidence_dir(args.evidence_dir, want_bound)
        if chosen is None:
            fail(f"evidence dir {args.evidence_dir} does not bind predecessor {pred}")
    elif args.evidence_scan:
        cands = sorted(glob.glob(str(Path(args.evidence_scan) / "omafaze-g3-unlock-evidence-*")),
                       key=lambda p: Path(p).stat().st_mtime, reverse=True)
        for cand in cands:
            h = check_evidence_dir(cand, want_bound)
            if h is not None:
                chosen = h
                print(f"evidence: {cand} boot_id={as_bytes(h['boot_id']).hex()}", file=sys.stderr)
                break
        if chosen is None:
            fail(f"no finalized-generation evidence under {args.evidence_scan} binds predecessor {pred}")
    else:
        fail("evidence required: pass --evidence-dir or --evidence-scan")

    if args.expected_pin and args.expected_pin != derived:
        fail(f"explicit pin {args.expected_pin} conflicts with evidence-derived pin {derived}")
    print(derived)
    return 0


if __name__ == "__main__":
    sys.exit(main())
