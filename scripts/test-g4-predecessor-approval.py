#!/usr/bin/env python3
"""Offline regression of the committed-predecessor approval contract."""

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile


scripts = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("bundle_builder", scripts / "native-production-bundle.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


def run():
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        key = work / "test-key.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
             "-out", key], check=True, capture_output=True,
        )
        published = work / "published.bundle"
        context_file = work / "context.json"
        anchor_name = bytes.fromhex("000b" + "33" * 32)
        ref = hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()
        root = {"uuid": [2] * 16, "slot": 3, "header_sha256": [4] * 32}
        header_bytes = 16777216

        def finalized(marker):
            anchor = bytes([marker]) * 32
            tuple_values = [bytes([marker + offset]) * 32 for offset in range(4)]
            image_hash = bytes([marker + 4]) * 32
            raw, meta, policy = builder.make_epoch(
                key, anchor, None, tuple_values, image_hash, root, header_bytes,
                anchor_name, ref,
            )
            return builder.encode_bundle(raw, meta, policy), {
                "anchor_hex": anchor.hex(), "anchor_name_hex": anchor_name.hex(),
                "previous_tuple_values": [list(value) for value in tuple_values],
                "artifacts_sha256": image_hash.hex(), "root": root,
                "header_bytes": header_bytes, "unseal_ref_hex": ref.hex(),
            }

        def verify(label, envelope, context, accepted):
            published.write_bytes(envelope)
            context_file.write_text(json.dumps(context))
            result = subprocess.run(
                [sys.executable, scripts / "verify-predecessor-envelope.py", published, "-",
                 context_file, key, scripts], capture_output=True, text=True,
            )
            if (result.returncode == 0) != accepted:
                raise AssertionError(f"{label}: {result.stdout}{result.stderr}")
            if result.returncode != 0 and "SEMANTIC_MISMATCH" not in result.stderr:
                raise AssertionError(f"{label}: unexpected failure: {result.stderr}")
            print(f"PASS {label}")

        initial, initial_context = finalized(8)
        successor, successor_context = finalized(10)
        verify("first finalized predecessor", initial, initial_context, True)
        verify("finalized successor as predecessor", successor, successor_context, True)
        verify("replayed previous approval", initial, successor_context, False)
        for field, value in [
            ("anchor_name_hex", "000b" + "31" * 32),
            ("artifacts_sha256", "12" * 32),
            ("root", {**root, "slot": 5}),
            ("unseal_ref_hex", hashlib.sha256(b"omafaze-disk/disposable/unseal-policy/v1").hexdigest()),
        ]:
            changed = copy.deepcopy(successor_context)
            changed[field] = value
            verify(f"reject changed {field}", successor, changed, False)
        verify("reject truncated approval publication", successor[:20], successor_context, False)


if __name__ == "__main__":
    run()
