#!/usr/bin/env python3
"""Strict anchor NV public derivation from tpm2_nvreadpublic output.

Usage: g3-anchor-name.py <nvreadpublic-output.txt> <expected-auth-policy-hex>

Parses the TPM-reported NV public block for index 0x01500141,
strictly validates index/algorithm/attributes/size/authPolicy
against the production contract (authPolicy must equal the
template-derived authorization policy), recomputes the NV Name
from the validated fields (and requires equality with the
TPM-reported Name when present), and prints the ACTIVE anchor
Name (34-byte hex). Any malformed, missing, or mismatched field
fails closed with a named error. No env override exists: the
live TPM-reported identity is the only input.
"""
import hashlib
import re
import struct
import sys

UNWRITTEN = 0x40040448
ACTIVE = 0x60040448
INDEX = 0x01500141


def derive_active_anchor_name(text, expected_policy_hex):
    expected_policy = expected_policy_hex.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected_policy):
        raise SystemExit("expected auth policy is not 64 hex chars")
    lines = text.splitlines()
    start = None
    for i, ln in enumerate(lines):
        if re.match(r"^\s*0x0*1500141\s*:", ln):
            start = i
            break
    if start is None:
        raise SystemExit("anchor index block 0x01500141 not found in tpm2_nvreadpublic output")
    block = []
    for ln in lines[start + 1:]:
        if re.match(r"^\s*0x[0-9a-fA-F]+\s*:", ln):
            break
        block.append(ln)

    def field(pattern):
        return [m.group(1) for ln in block for m in [re.search(pattern, ln)] if m]

    name_hits = field(r"(?i)^\s*name:\s*([0-9a-fA-F]{68})\s*$")
    attr_hits = field(r"(?i)^\s*attributes:\s*(0x[0-9a-fA-F]+)\s*$")
    if not attr_hits:
        for j, ln in enumerate(block):
            if re.match(r"(?i)^\s*attributes:\s*$", ln):
                for ln2 in block[j + 1:j + 4]:
                    m = re.search(r"(?i)value:\s*(0x[0-9a-fA-F]+)", ln2)
                    if m:
                        attr_hits.append(m.group(1))
                        break
    size_hits = field(r"(?i)^\s*size:\s*(\d+)\s*$")
    pol_hits = field(r"(?i)^\s*(?:authorization policy|authPolicy):\s*([0-9a-fA-F]{64})\s*$")
    if len(name_hits) > 1 or len(attr_hits) != 1 or len(size_hits) != 1 or len(pol_hits) != 1:
        raise SystemExit(
            f"anchor NV fields malformed: name={len(name_hits)} attrs={attr_hits} size={size_hits} policy={len(pol_hits)}")
    block_lower = "\n".join(block).lower()
    if "sha256" not in block_lower and "0xb" not in block_lower:
        raise SystemExit("anchor hash algorithm is not SHA256")
    attrs = int(attr_hits[0], 16)
    if attrs not in (UNWRITTEN, ACTIVE):
        raise SystemExit(f"anchor attributes {attrs:#x} != production contract (unwritten {UNWRITTEN:#x} / active {ACTIVE:#x})")
    if int(size_hits[0]) != 32:
        raise SystemExit(f"anchor data size {size_hits[0]} != 32")
    policy = pol_hits[0].lower()
    if policy != expected_policy:
        raise SystemExit("anchor authPolicy does not match template-derived authorization policy")

    def nv_name(attrs_value):
        pub = struct.pack(">IHI", INDEX, 0x000B, attrs_value) \
            + struct.pack(">H", 32) + bytes.fromhex(policy) + struct.pack(">H", 32)
        return "000b" + hashlib.sha256(pub).hexdigest()

    if name_hits and name_hits[0].lower() != nv_name(attrs):
        raise SystemExit(
            f"TPM-reported anchor Name {name_hits[0].lower()} != recomputed {nv_name(attrs)}")
    return nv_name(ACTIVE)


def main(argv):
    if len(argv) != 3:
        print("usage: g3-anchor-name.py <nvreadpublic-output> <expected-auth-policy-hex>",
              file=sys.stderr)
        return 2
    text = open(argv[1]).read()
    print(derive_active_anchor_name(text, argv[2]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
