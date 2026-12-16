#!/usr/bin/env python3
"""Check a real guest approval against guest and production policy references.

Usage: test-g4-approval-domain.py APPROVAL_BUNDLE ANCHOR_NAME_HEX GUEST_PUBLIC_PEM
The same guest public key is used in both checks to isolate the domain
reference. No production signer is required.
"""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    bundle_path, name_hex, public_key = sys.argv[1:]
    helper = Path(__file__).with_name("native-production-bundle.py")
    spec = importlib.util.spec_from_file_location("bundle_builder", helper)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    bundle = json.loads(Path(bundle_path).read_bytes())
    record = json.loads(base64.b64decode(bundle["approval_json_b64"], validate=True))
    signature = base64.b64decode(bundle["policy_sig_b64"], validate=True)
    if signature[:4] != bytes.fromhex("0014000b") or int.from_bytes(signature[4:6], "big") != len(signature) - 6:
        raise SystemExit("unexpected RSA/SHA-256 TPM signature framing")
    old = builder.tuple_from_json(record["old"]) if record["old"] is not None else None
    policy = builder.approved_policy(
        old, builder.tuple_from_json(record["candidate"]),
        bytes.fromhex(name_hex), bytes(record["anchor"]),
    )
    with tempfile.TemporaryDirectory() as temp:
        signature_path = Path(temp) / "policy.sig"
        signature_path.write_bytes(signature[6:])
        for domain, expected in (("disposable", 0), ("production", 1)):
            ref = hashlib.sha256(f"omafaze-disk/{domain}/unseal-policy/v1".encode()).digest()
            result = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", public_key, "-signature", str(signature_path)],
                input=policy + ref, capture_output=True,
            )
            if result.returncode != expected:
                raise SystemExit(f"{domain}: expected rc={expected}, got {result.returncode}: {result.stderr.decode()}")
            print(f"{domain} approval reference: rc={result.returncode} (expected {expected})")


if __name__ == "__main__":
    main()
