#!/usr/bin/env python3
"""Generate the production issuer enrollment template (Gate G2).

Inputs are the writer/delete signer Names printed by
`omafaze-coordinator create-production-signer-keys`, the approval
signer Name (32-byte digest hex, as bound in RolloutAuthorities),
and the LUKS header size in bytes. Policy domain refs are derived
deterministically (sha256 domain separation) and are pairwise
distinct nonzero by construction/check. Proposed production
allocation is fixed: anchor 0x01500141, witness 0x01500142,
writer 0x81000141, delete 0x81000142 (overridable only with
--force-nonstandard-allocation, which the G2 plan discourages).

Writes template JSON (0600) for:
  omafaze-coordinator provision-production-issuer \
    --issuer-dir /var/lib/omafaze-disk/issuer --enrollment template.json

This generator performs no TPM, LUKS, or ESP access.
"""
import argparse
import hashlib
import json
import os
import stat
import sys

PROD = {
    "anchor_index": 0x01500141,
    "witness_index": 0x01500142,
    "writer_handle": 0x81000141,
    "delete_handle": 0x81000142,
}


def ref(domain: str) -> list:
    return list(hashlib.sha256(f"omafaze-disk/production/{domain}/v1".encode()).digest())


def policy(writer_name: bytes, delete_name: bytes, kind: str) -> dict:
    return {
        "writer_signer": list(writer_name),
        "delete_signer": list(delete_name),
        "genesis_ref": ref(f"{kind}-genesis"),
        "write_policy_ref": ref(f"{kind}-write"),
        "grant_ref": ref(f"{kind}-grant"),
        "delete_ref": ref(f"{kind}-delete"),
    }


def parse_hex32(value: str, label: str) -> bytes:
    try:
        b = bytes.fromhex(value)
    except ValueError:
        sys.exit(f"error: {label} is not hex: {value}")
    if len(b) != 32:
        sys.exit(f"error: {label} must be 32 bytes (64 hex), got {len(b)}")
    if b == bytes(32):
        sys.exit(f"error: {label} must be nonzero")
    return b


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--writer-name", required=True, help="32-byte hex writer signer Name digest")
    ap.add_argument("--delete-name", required=True, help="32-byte hex delete signer Name digest")
    ap.add_argument("--approval-signer-name", required=True,
                    help="32-byte hex approval signer Name digest (RolloutAuthorities.approval_signer)")
    ap.add_argument("--unseal-policy-ref", required=True, help="32-byte hex unseal policy ref")
    ap.add_argument("--header-bytes", required=True, type=int,
                    help="LUKS header size in bytes (e.g. 16777216 for 16 MiB LUKS2 header)")
    ap.add_argument("--out", required=True, help="output template JSON path (0600)")
    ap.add_argument("--anchor-index", type=lambda x: int(x, 0), default=PROD["anchor_index"])
    ap.add_argument("--witness-index", type=lambda x: int(x, 0), default=PROD["witness_index"])
    ap.add_argument("--writer-handle", type=lambda x: int(x, 0), default=PROD["writer_handle"])
    ap.add_argument("--delete-handle", type=lambda x: int(x, 0), default=PROD["delete_handle"])
    ap.add_argument("--force-nonstandard-allocation", action="store_true",
                    help="allow indices/handles different from the planned production allocation")
    args = ap.parse_args(argv)

    alloc = {
        "anchor_index": args.anchor_index,
        "witness_index": args.witness_index,
        "writer_handle": args.writer_handle,
        "delete_handle": args.delete_handle,
    }
    if alloc != PROD and not args.force_nonstandard_allocation:
        sys.exit(f"error: nonstandard allocation {alloc} != planned {PROD}; "
                 "pass --force-nonstandard-allocation only with a documented reason")

    writer_name = parse_hex32(args.writer_name, "--writer-name")
    delete_name = parse_hex32(args.delete_name, "--delete-name")
    approval = parse_hex32(args.approval_signer_name, "--approval-signer-name")
    unseal_ref = parse_hex32(args.unseal_policy_ref, "--unseal-policy-ref")
    if writer_name == delete_name:
        sys.exit("error: writer and delete signer Names must differ")
    if args.header_bytes <= 0:
        sys.exit("error: --header-bytes must be positive")

    anchor_policy = policy(writer_name, delete_name, "anchor")
    witness_policy = policy(writer_name, delete_name, "witness")
    all_refs = [anchor_policy[k] for k in ("genesis_ref", "write_policy_ref", "grant_ref", "delete_ref")] \
        + [witness_policy[k] for k in ("genesis_ref", "write_policy_ref", "grant_ref", "delete_ref")]
    if len({tuple(r) for r in all_refs}) != len(all_refs):
        sys.exit("error: derived policy refs are not pairwise distinct (bug)")

    template = {
        **alloc,
        "witness_policy": witness_policy,
        "authorities": {
            "schema_version": 1,
            "approval_signer": list(approval),
            "unseal_policy_ref": list(unseal_ref),
            "anchor_policy": anchor_policy,
            "header_bytes": args.header_bytes,
        },
    }
    data = json.dumps(template, indent=2).encode() + b"\n"
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(args.out, stat.S_IRUSR | stat.S_IWUSR)
    print(f"template written: {args.out} ({len(data)} bytes)")
    print(f"anchor=0x{alloc['anchor_index']:08x} witness=0x{alloc['witness_index']:08x} "
          f"writer=0x{alloc['writer_handle']:08x} delete=0x{alloc['delete_handle']:08x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
