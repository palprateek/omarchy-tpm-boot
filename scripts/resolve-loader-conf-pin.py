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
    root-bound manifest of the predecessor for the handoff's own
    RootBinding (uuid, slot, header_sha256; see Rust
    RootBinding::bind_manifest) and whose boot_id is a
    well-formed UUID. The newest matching evidence wins; its
    boot_id is reported on stderr.
  * Optional --expected-root-* pins, when given, must equal the
    handoff RootBinding fields.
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


def bound_manifest(raw_sha_hex, root_binding):
    uuid_bytes, slot, header_sha256 = root_binding
    return hashlib.sha256(
        b"omafaze-disk/rollout-manifest/v1\0"
        + bytes.fromhex(raw_sha_hex)
        + uuid_bytes
        + slot.to_bytes(4, "big")
        + header_sha256
    ).digest()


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
        if any(type(item) is not int or not 0 <= item <= 255 for item in value):
            raise ValueError("byte array field has non-byte entry")
        return bytes(value)
    if isinstance(value, str):
        return bytes.fromhex(value)
    raise ValueError("unsupported handoff field type")


def root_binding(handoff):
    root = handoff.get("root") if isinstance(handoff, dict) else None
    if not isinstance(root, dict) or set(root) != {"uuid", "slot", "header_sha256"}:
        raise ValueError("handoff root binding malformed")
    uuid_bytes = as_bytes(root["uuid"])
    header_sha256 = as_bytes(root["header_sha256"])
    slot = root["slot"]
    if len(uuid_bytes) != 16 or uuid_bytes == bytes(16):
        raise ValueError("handoff root uuid invalid")
    if type(slot) is not int or not 0 <= slot < 32:
        raise ValueError("handoff root slot invalid")
    if len(header_sha256) != 32 or header_sha256 == bytes(32):
        raise ValueError("handoff root header digest invalid")
    return uuid_bytes, slot, header_sha256


def expected_hex(value, label, nbytes):
    if value is None:
        return None
    text = value.replace("-", "").lower() if label == "root uuid" else value.lower()
    try:
        decoded = bytes.fromhex(text)
    except ValueError:
        fail(f"expected {label} malformed")
    if len(decoded) != nbytes or decoded == bytes(nbytes):
        fail(f"expected {label} malformed")
    return decoded


def expected_slot(value):
    if value is None:
        return None
    if not value.isdigit():
        fail("expected root slot malformed")
    slot = int(value, 10)
    if slot >= 32:
        fail("expected root slot malformed")
    return slot


def check_evidence_dir(d, pred, expected_root):
    hand = Path(d) / "raw" / "handoff.json"
    if not hand.is_file():
        return None
    try:
        h = json.loads(hand.read_text())
        if not isinstance(h, dict):
            return None
        binding = root_binding(h)
        exp_uuid, exp_slot, exp_header = expected_root
        if exp_uuid is not None and binding[0] != exp_uuid:
            return None
        if exp_slot is not None and binding[1] != exp_slot:
            return None
        if exp_header is not None and binding[2] != exp_header:
            return None
        if as_bytes(h["manifest_sha256"]) != bound_manifest(pred, binding):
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
    ap.add_argument("--expected-root-uuid", help="expected LUKS root UUID (hex, dashes optional)")
    ap.add_argument("--expected-root-slot", help="expected LUKS keyslot (decimal)")
    ap.add_argument("--expected-root-header-sha256", help="expected LUKS header SHA-256 (hex)")
    args = ap.parse_args()

    pred = args.predecessor_sha256.lower()
    if len(pred) != 64 or any(c not in "0123456789abcdef" for c in pred):
        fail("predecessor-sha256 malformed")
    expected_root = (
        expected_hex(args.expected_root_uuid, "root uuid", 16),
        expected_slot(args.expected_root_slot),
        expected_hex(args.expected_root_header_sha256, "root header sha256", 32),
    )
    derived = hashlib.sha256(render_loader_conf(f"omafaze-{pred}.efi")).hexdigest()

    chosen = None
    if args.evidence_dir:
        chosen = check_evidence_dir(args.evidence_dir, pred, expected_root)
        if chosen is None:
            fail(f"evidence dir {args.evidence_dir} does not bind predecessor {pred}")
    elif args.evidence_scan:
        cands = sorted(glob.glob(str(Path(args.evidence_scan) / "omafaze-g3-unlock-evidence-*")),
                       key=lambda p: Path(p).stat().st_mtime, reverse=True)
        for cand in cands:
            h = check_evidence_dir(cand, pred, expected_root)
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
