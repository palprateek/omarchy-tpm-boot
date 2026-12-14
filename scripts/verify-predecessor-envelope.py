#!/usr/bin/env python3
"""Semantic verification of a published predecessor approval envelope.

Used when an approval envelope already exists on the ESP (e.g. the
Rust-published forward-cancel approval) and assembly must decide
whether it is the same authorization record as the freshly
generated one. Outer JSON serialization (whitespace/key order) is
not significant; everything else is checked independently:

  * envelope schema (exact keys, schema_version=1, strict base64,
    size bounds mirroring the Rust SignedApprovalBundle decoder);
  * decoded (approval_json, metadata_sig, policy_sig) triple must
    equal the generated envelope's triple byte-for-byte;
  * decoded approval fields bind exactly: anchor, old=None,
    candidate == predecessor tuple, artifacts digest, root
    binding, header_bytes;
  * both signatures verify with openssl over the *published* raw
    bytes, with the policy signature checked against the approved
    policy independently recomputed from the published fields,
    the live anchor Name, and the unseal policy reference.

Exit 0 (prints SEMANTIC_MATCH) only if every check passes. The
published file is never modified by this tool.

Usage: verify-predecessor-envelope.py <published> <generated>
        <context.json> <signer-pem> <script-dir>
context.json keys: anchor_hex, previous_tuple_values,
artifacts_sha256, root {uuid, slot, header_sha256}, header_bytes,
anchor_name_hex, unseal_ref_hex.
"""
import base64
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

# Mirror Rust bounds (src/boot/approval.rs).
MAX_APPROVAL_METADATA = 16 * 1024
MAX_TPM_BLOB = 4096
MAX_APPROVAL_BUNDLE = 32 * 1024


def fail(msg):
    print(f"SEMANTIC_MISMATCH: {msg}", file=sys.stderr)
    raise SystemExit(1)


def decode_envelope(path, label):
    raw_file = Path(path).read_bytes()
    if len(raw_file) > MAX_APPROVAL_BUNDLE:
        fail(f"{label}: envelope exceeds MAX_APPROVAL_BUNDLE ({len(raw_file)})")
    try:
        env = json.loads(raw_file)
    except Exception as exc:
        fail(f"{label}: envelope is not valid JSON: {exc}")
    if not isinstance(env, dict) or set(env.keys()) != {
            "schema_version", "approval_json_b64",
            "metadata_sig_b64", "policy_sig_b64"}:
        fail(f"{label}: envelope keys are not exactly the Rust schema fields")
    if env["schema_version"] != 1:
        fail(f"{label}: schema_version != 1")
    out = []
    for key in ("approval_json_b64", "metadata_sig_b64", "policy_sig_b64"):
        try:
            out.append(base64.b64decode(env[key], validate=True))
        except Exception as exc:
            fail(f"{label}: {key} is not strict base64: {exc}")
    approval_json, meta_sig, policy_sig = out
    if len(approval_json) > MAX_APPROVAL_METADATA:
        fail(f"{label}: approval_json exceeds MAX_APPROVAL_METADATA")
    if len(meta_sig) > MAX_TPM_BLOB or len(policy_sig) > MAX_TPM_BLOB:
        fail(f"{label}: signature exceeds MAX_TPM_BLOB")
    return approval_json, meta_sig, policy_sig


def main(argv):
    if len(argv) != 6:
        print(__doc__, file=sys.stderr)
        return 2
    published_path, generated_path, context_path, pem, script_dir = argv[1:6]
    ctx = json.load(open(context_path))
    p_raw, p_meta, p_pol = decode_envelope(published_path, "published")
    g_raw, g_meta, g_pol = decode_envelope(generated_path, "generated")
    if (p_raw, p_meta, p_pol) != (g_raw, g_meta, g_pol):
        fail("decoded (approval_json, metadata_sig, policy_sig) of the "
             "published envelope differ from the generated envelope "
             "(genuinely different authorization record)")
    try:
        rec = json.loads(p_raw)
    except Exception as exc:
        fail(f"published approval_json is not valid JSON: {exc}")
    if bytes(rec["anchor"]).hex() != ctx["anchor_hex"]:
        fail(f"anchor {bytes(rec['anchor']).hex()} != expected {ctx['anchor_hex']}")
    if rec["old"] is not None:
        fail("predecessor approval must be old-only (old must be null)")
    if [list(v) for v in rec["candidate"]["values"]] != ctx["previous_tuple_values"]:
        fail("candidate tuple != expected predecessor tuple")
    if bytes(rec["artifacts_sha256"]).hex() != ctx["artifacts_sha256"]:
        fail("artifacts_sha256 != expected predecessor UKI digest")
    if rec["root"] != ctx["root"]:
        fail(f"root binding mismatch: {rec['root']} != {ctx['root']}")
    if rec["header_bytes"] != ctx["header_bytes"]:
        fail(f"header_bytes {rec['header_bytes']} != expected {ctx['header_bytes']}")
    if rec["schema_version"] != 1:
        fail("approval schema_version != 1")

    spec = importlib.util.spec_from_file_location(
        "bb", f"{script_dir}/native-production-bundle.py")
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    anchor_name = bytes.fromhex(ctx["anchor_name_hex"])
    unseal_ref = bytes.fromhex(ctx["unseal_ref_hex"])
    cand_tuple = b.tuple_from_json(rec["candidate"])
    approved = b.approved_policy(None, cand_tuple, anchor_name, bytes(rec["anchor"]))
    pub = subprocess.run(["openssl", "pkey", "-pubout", "-in", pem],
                         capture_output=True, check=True).stdout

    def verify(data, framed, label):
        if not (framed[:4] == b"\x00\x14\x00\x0b"
                and int.from_bytes(framed[4:6], "big") == len(framed) - 6):
            fail(f"bad signature frame: {label}")
        with tempfile.TemporaryDirectory() as td:
            Path(f"{td}/data").write_bytes(data)
            Path(f"{td}/sig").write_bytes(framed[6:])
            Path(f"{td}/pub").write_bytes(pub)
            r = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", f"{td}/pub",
                 "-signature", f"{td}/sig", f"{td}/data"],
                capture_output=True)
            if r.returncode != 0:
                fail(f"signature verification failed: {label}")

    verify(b"omafaze-disk/detached-approval/v1\0" + p_raw, p_meta, "metadata")
    verify(approved + unseal_ref, p_pol, "policy")
    print("SEMANTIC_MATCH published authorization record verified "
          "(outer envelope serialization may differ; committed bytes preserved)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
