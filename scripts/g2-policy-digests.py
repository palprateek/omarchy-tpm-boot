#!/usr/bin/env python3
"""Independent Python mirror of the Rust policy-digest algebra
(src/policy/mod.rs + src/policy/tuple.rs) for Gate G2 verification.

Computes anchor/witness authorization_policy digests and the
unseal policy from enrollment template fields, byte-for-byte as
the Rust issuer does, so the provisioning wrapper can verify
generated policies independently of the Rust code (and cross-check
them later against enrollment.json / TPM nvreadpublic output).

Constants and constructions mirror tuple.rs exactly:
  hash_parts = SHA256(concat)
  policy_or(branches) = H(ZERO || CC_POLICY_OR || branches...)
  genesis_branch = PolicyCommandCode(PolicySigned(PolicyNvWritten(ZERO,false), writer, genesis_ref), NV_EXTEND)
  extend_branch  = PolicyCommandCode(PolicySigned(PolicyAuthorize(writer, write_ref), writer, grant_ref), NV_EXTEND)
  delete_branch  = PolicyCommandCode(PolicySigned(ZERO, delete, delete_ref), NV_UNDEFINE_SPACE_SPECIAL)
  authorization_policy = PolicyOR(genesis, extend, delete)
  unseal_policy = PolicyCommandCode(PolicyAuthorize(approval_signer, unseal_ref), UNSEAL)

CLI: g2-policy-digests.py <template.json>
Prints key=value lines: anchor_auth_policy_hex, witness_auth_policy_hex,
unseal_policy_hex, unseal_policy_ref_hex.
"""
import hashlib
import json
import struct
import sys

ZERO = bytes(32)
CC_POLICY_OR = 0x00000171
CC_NV_UNDEFINE_SPACE_SPECIAL = 0x0000011F
CC_NV_EXTEND = 0x00000136
CC_UNSEAL = 0x0000015E
CC_POLICY_SIGNED = 0x00000160
CC_POLICY_AUTHORIZE = 0x0000016A
CC_POLICY_COMMAND_CODE = 0x0000016C
CC_POLICY_NV_WRITTEN = 0x0000018F
ALG_SHA256 = 0x000B


def H(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def name34(digest32: bytes) -> bytes:
    return struct.pack(">H", ALG_SHA256) + digest32


def policy_or(branches):
    return H(ZERO, struct.pack(">I", CC_POLICY_OR), *branches)


def policy_authorize(signer_digest32, ref):
    inner = H(ZERO, struct.pack(">I", CC_POLICY_AUTHORIZE), name34(signer_digest32))
    return H(inner, ref)


def policy_signed(prev, signer_digest32, ref):
    inner = H(prev, struct.pack(">I", CC_POLICY_SIGNED), name34(signer_digest32))
    return H(inner, ref)


def policy_command_code(prev, cc):
    return H(prev, struct.pack(">I", CC_POLICY_COMMAND_CODE), struct.pack(">I", cc))


def policy_nv_written(prev, written: bool):
    return H(prev, struct.pack(">I", CC_POLICY_NV_WRITTEN), bytes([1 if written else 0]))


def authorization_policy(pol: dict) -> bytes:
    writer = bytes(pol["writer_signer"])
    deleter = bytes(pol["delete_signer"])
    genesis = policy_command_code(
        policy_signed(policy_nv_written(ZERO, False), writer, bytes(pol["genesis_ref"])),
        CC_NV_EXTEND,
    )
    extend = policy_command_code(
        policy_signed(
            policy_authorize(writer, bytes(pol["write_policy_ref"])),
            writer,
            bytes(pol["grant_ref"]),
        ),
        CC_NV_EXTEND,
    )
    delete = policy_command_code(
        policy_signed(ZERO, deleter, bytes(pol["delete_ref"])),
        CC_NV_UNDEFINE_SPACE_SPECIAL,
    )
    return policy_or([genesis, extend, delete])


def unseal_policy(approval_digest32, unseal_ref):
    return policy_command_code(
        policy_authorize(approval_digest32, unseal_ref), CC_UNSEAL
    )


def unseal_policy_ref() -> bytes:
    """Canonical production unseal policy reference: deterministic
    domain-separated derivation, identical on every run/retry."""
    return hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()


def main(argv=None):
    if len(sys.argv) != 2:
        sys.exit("usage: g2-policy-digests.py <template.json>")
    t = json.load(open(sys.argv[1]))
    auth = t["authorities"]
    anchor_auth = authorization_policy(auth["anchor_policy"])
    witness_auth = authorization_policy(t["witness_policy"])
    unseal_ref = bytes(auth["unseal_policy_ref"])
    unseal = unseal_policy(bytes(auth["approval_signer"]), unseal_ref)
    print(f"anchor_auth_policy_hex={anchor_auth.hex()}")
    print(f"witness_auth_policy_hex={witness_auth.hex()}")
    print(f"unseal_policy_hex={unseal.hex()}")
    print(f"unseal_policy_ref_hex={unseal_ref.hex()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
