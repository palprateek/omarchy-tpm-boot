#!/usr/bin/env python3
"""Host-side production rollout bundle builder for the native guest.

Builds signed staged-rollout bundles (transition/finalization/
forward-cancel approvals + write-policy digests) on the host, where the
approval signer private key lives. Write-policy signatures are produced
inside the guest by the debug harness `sign-writer-digest` command over
the exact digests this builder emits (`write-digests.json`); run
`assemble` afterwards to drop the returned TPMT signatures into the
bundle. This mirrors scripts/guest-tuple-fixture.py for the legacy
fixture, but targets the production issuer enrollment (production
writer is TPM-resident; no external writer key exists).

Modes:
  initial   --work-dir D --anchor-name HEX34
      Writes approval.bundle (initial approval at the live genesis
      anchor for the candidate tuple) into D.
  rollout   --work-dir D --bundle-dir B --anchor-name HEX34
      Writes bundle files (except *-write.sig) into B plus
      B/write-digests.json. Previous tuple, live anchor, boot id and
      root binding are read from D/{handoff.json,live-anchor.bin,
      boot-id.bin}; candidate tuple from D/prospective-tuple.json.
  assemble  --bundle-dir B
      Reads B/write-digests.json sibling signature files
      (transition.sig/finalization.sig/cancel.sig in B) is a no-op
      placeholder: signatures are collected by the operator script
      into B as *-write.sig before staging; assemble validates all
      twelve approval/signature files exist and are non-empty.

Common env: SIGNER_PEM (approval signer private key),
WORK_DIR may also be passed positionally via --work-dir.
"""
import argparse
import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

ZERO = bytes(32)


def H(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def lists(data):
    # Serialize a tuple of 4 hashes as nested int lists.
    return [list(b) for b in data]


def hash_list(data):
    return list(data)


def pcr_branch(values):
    bitmap = bytearray(3)
    combined = b""
    for idx, val in zip((4, 7, 11, 12), values):
        bitmap[idx // 8] |= 1 << (idx % 8)
        combined += val
    return H(ZERO, struct.pack(">I", 0x17F), struct.pack(">I", 1),
             struct.pack(">H", 0x000B), bytes([3]), bytes(bitmap), H(combined))


def policy_nv_digest(prev, anchor_name34, anchor_value):
    args = H(anchor_value, struct.pack(">H", 0), struct.pack(">H", 0))
    return H(prev, struct.pack(">I", 0x149), args, anchor_name34)


def approved_policy(old, candidate, anchor_name34, anchor_value):
    cand = pcr_branch(candidate)
    if old is not None and old != candidate:
        pcr = H(ZERO, struct.pack(">I", 0x171), pcr_branch(old), cand)
    else:
        pcr = cand
    return policy_nv_digest(pcr, anchor_name34, anchor_value)


def approval_message(approved, ref):
    return H(approved, ref)


def extended_anchor(current, commitment):
    return H(current, commitment)


def commitment_for(label, nonce, manifest_bound, pub_boot, old, new):
    suffix = nonce + manifest_bound + pub_boot + b"".join(old) + b"".join(new)
    return H(b"omafaze-disk/anchor-intent/v1\0" + label + b"\0", suffix)


def closed_tuple(values):
    pcr4, pcr7, pcr11, pcr12 = values
    closed11 = H(pcr11, H(b"omafaze-disk/early-unlock-closed/v1"))
    return [pcr4, pcr7, closed11, pcr12]


def nv_extend_cphash(anchor_name34, commitment):
    return H(struct.pack(">I", 0x136), anchor_name34, anchor_name34,
             struct.pack(">H", len(commitment)), commitment)


def write_approved_policy(closed, anchor_name34, predecessor, commitment):
    pcr = pcr_branch(closed)
    nv = policy_nv_digest(pcr, anchor_name34, predecessor)
    return H(nv, struct.pack(">I", 0x16E), nv_extend_cphash(anchor_name34, commitment))


def sign_rsassa(pem, message):
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", pem],
                         input=message, capture_output=True, check=True).stdout
    return struct.pack(">HHH", 0x0014, 0x000B, len(sig)) + sig


def approval_record(anchor, old, candidate, artifacts, root, header_bytes):
    def tup(v):
        return None if v is None else {"values": lists(v)}
    return {
        "schema_version": 1,
        "anchor": hash_list(anchor),
        "old": tup(old),
        "candidate": {"values": lists(candidate)},
        "artifacts_sha256": hash_list(artifacts),
        "root": root,
        "header_bytes": header_bytes,
    }


def make_epoch(pem, anchor, old, candidate, artifacts, root, header_bytes,
               anchor_name34, unseal_ref):
    record = approval_record(anchor, old, candidate, artifacts, root, header_bytes)
    raw = json.dumps(record).encode()
    meta = sign_rsassa(pem, b"omafaze-disk/detached-approval/v1\0" + raw)
    pol = sign_rsassa(pem, approved_policy(old, candidate, anchor_name34, anchor) + unseal_ref)
    return raw, meta, pol


def encode_bundle(raw, meta, pol):
    # Compact separators byte-match the Rust SignedApprovalBundle
    # serializer (serde_json::to_vec); consumers must still verify
    # envelopes semantically, never by outer bytes alone.
    return json.dumps({
        "schema_version": 1,
        "approval_json_b64": base64.b64encode(raw).decode(),
        "metadata_sig_b64": base64.b64encode(meta).decode(),
        "policy_sig_b64": base64.b64encode(pol).decode(),
    }, separators=(",", ":")).encode()


def load_json(path):
    return json.loads(Path(path).read_bytes())


def tuple_from_json(obj):
    return [bytes(v) for v in obj["values"]] if isinstance(obj, dict) else [bytes(v) for v in obj]


def write_wd(bundle_dir, name, digest):
    (bundle_dir / f"{name}-write-digest.bin").write_bytes(digest)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["initial", "rollout", "assemble"])
    ap.add_argument("--work-dir", default=os.environ.get("WORK_DIR", ""))
    ap.add_argument("--bundle-dir", default="")
    ap.add_argument("--anchor-name", required=True, help="34-byte NV Name hex (000b...)")
    ap.add_argument("--anchor-index", type=lambda x: int(x, 0), default=0x01500141)
    ap.add_argument("--signer-pem", default=os.environ.get("SIGNER_PEM", ""))
    ap.add_argument("--nv-auth-policy", default="", help="production anchor authorization_policy hex")
    args = ap.parse_args()
    work = Path(args.work_dir)
    anchor_name = bytes.fromhex(args.anchor_name)
    require(len(anchor_name) == 34, "anchor name must be 34 bytes")
    pem = args.signer_pem
    if args.mode in ("initial", "rollout"):
        require(pem and Path(pem).is_file(), "SIGNER_PEM required")

    if args.mode == "assemble":
        bundle = Path(args.bundle_dir)
        required = ["intent.json", "authorities.json", "approval-signer.pub",
                    "writer-signer.pub", "candidate.efi", "target-baseline.json",
                    "target-loader.efi", "target-pk.esl", "target-kek.esl",
                    "target-db.esl", "target-authority.esl",
                    "transition-approval.json", "transition-metadata.sig",
                    "transition-policy.sig",
                    "final-approval.json", "final-metadata.sig",
                    "final-policy.sig",
                    "cancel-approval.json", "cancel-metadata.sig",
                    "cancel-policy.sig"]
        # *-write.sig files are optional fixture artifacts: production
        # execution recomputes writer signatures inside the issuer
        # session from the verified staged intent, so a production
        # bundle carries none. Fixture bundles may still supply them
        # (verified at stage when present).
        missing = [n for n in required if not (bundle / n).is_file() or (bundle / n).stat().st_size == 0]
        require(not missing, f"assemble: missing/empty {missing}")
        print("ASSEMBLE_OK bundle complete")
        return 0

    tpl = load_json(work / "prod-template.json")
    authorities = tpl["authorities"]
    unseal_ref = bytes(authorities["unseal_policy_ref"])
    header_bytes = authorities["header_bytes"]
    handoff = load_json(work / "handoff.json")
    root = handoff["root"]
    genesis = (work / "live-anchor.bin").read_bytes()
    require(len(genesis) == 32, "live-anchor.bin must be 32 bytes")
    prospective = load_json(work / "prospective-tuple.json")
    candidate = tuple_from_json(prospective["tuple"])
    manifest = bytes.fromhex(prospective["artifacts_sha256"])

    if args.mode == "initial":
        raw, meta, pol = make_epoch(pem, genesis, None, candidate, manifest,
                                    root, header_bytes, anchor_name, unseal_ref)
        (work / "approval.bundle").write_bytes(encode_bundle(raw, meta, pol))
        print(f"INITIAL_APPROVAL_WRITTEN anchor={genesis.hex()} manifest={manifest.hex()}")
        return 0

    # rollout mode
    bundle = Path(args.bundle_dir)
    bundle.mkdir(parents=True, exist_ok=True)
    old = tuple_from_json(handoff["unlock_tuple"])
    require(old != candidate, "candidate tuple must differ from previous")
    pub_boot = (work / "boot-id.bin").read_bytes()
    require(len(pub_boot) == 16, "boot-id.bin must be 16 bytes")
    migration = prospective.get("migration")
    migration_inputs = ["target-dbx-predecessor.esl", "target-dbx-update.bin", "target-dbx-recovery.efi"]
    if migration is not None:
        require(migration["mode"] == "ovmf-prospective-dbx-migration"
                and unseal_ref == H(b"omafaze-disk/disposable/unseal-policy/v1"),
                "dbx migration validation requires the disposable OVMF domain")
        nonce = H(b"omafaze-disk/ovmf-dbx-migration/v1\0", genesis, pub_boot,
                  H((work / migration_inputs[0]).read_bytes()),
                  H((work / migration_inputs[1]).read_bytes()),
                  H((work / "dbx.esl").read_bytes()))
    else:
        require(not any((work / name).exists() or (bundle / name).exists() for name in migration_inputs),
                "ordinary rollout cannot contain dbx migration inputs")
        nonce = (work / "nonce.bin").read_bytes() if (work / "nonce.bin").exists() else os.urandom(32)
    (work / "nonce.bin").write_bytes(nonce)
    bound = H(b"omafaze-disk/rollout-manifest/v1\0", manifest,
              bytes(root["uuid"]), struct.pack(">I", root["slot"]),
              bytes(root["header_sha256"]))
    tr_commit = commitment_for(b"transition", nonce, bound, pub_boot, old, candidate)
    fn_commit = commitment_for(b"finalization", nonce, bound, pub_boot, old, candidate)
    tr_anchor = extended_anchor(genesis, tr_commit)
    fn_anchor = extended_anchor(tr_anchor, fn_commit)
    ca_commit = H(b"omafaze-disk/anchor-cancel/v1\0", tr_commit, fn_commit)
    ca_anchor = extended_anchor(tr_anchor, ca_commit)
    predecessor_artifacts = hashlib.sha256((work / "target-current.efi").read_bytes()).digest()

    intent = {
        "schema_version": 2 if migration is not None else 1,
        "nv_index": args.anchor_index,
        "nv_auth_policy": _auth_policy_list(args.nv_auth_policy) if args.nv_auth_policy else _auth_policy_from_work(work),
        "predecessor": hash_list(genesis),
        "nonce": hash_list(nonce),
        "manifest": hash_list(manifest),
        "previous_boot_tuple": {"values": lists(old)},
        "candidate_tuple": {"values": lists(candidate)},
        "publication_boot": hash_list(pub_boot),
        "root": root,
    }
    (bundle / "intent.json").write_bytes(json.dumps(intent).encode())
    (bundle / "authorities.json").write_bytes(json.dumps(authorities).encode())
    for src, dst in [("candidate.efi", "candidate.efi"),
                     ("target-loader.efi", "target-loader.efi"),
                     ("target-current.efi", "target-current.efi"),
                     ("target-event-log.bin", "target-event-log.bin"),
                     ("target-credentials.bin", "target-credentials.bin"),
                     ("PK.esl", "target-pk.esl"), ("KEK.esl", "target-kek.esl"),
                     ("db.esl", "target-db.esl"), ("db.esl", "target-authority.esl"), ("dbx.esl", "target-dbx.esl"),
                     ("approval-signer.pub", "approval-signer.pub"),
                     ("writer-signer.pub", "writer-signer.pub"),
                     ("target-baseline.json", "target-baseline.json")]:
        data = (work / src).read_bytes() if (work / src).exists() else b""
        (bundle / dst).write_bytes(data)
    if migration is not None:
        for name in migration_inputs:
            (bundle / name).write_bytes((work / name).read_bytes())
    # Credentials are optional (absent on OVMF bundles): never emit
    # an empty blob the coordinator decoder would reject.
    _cred_src = work / "target-credentials.bin"
    if not _cred_src.exists() or _cred_src.stat().st_size == 0:
        (bundle / "target-credentials.bin").unlink(missing_ok=True)

    epochs = {
        "transition": (tr_anchor, old, candidate, manifest,
                       write_approved_policy(closed_tuple(old), anchor_name, genesis, tr_commit)),
        "final": (fn_anchor, None, candidate, manifest,
                  write_approved_policy(closed_tuple(candidate), anchor_name, tr_anchor, fn_commit)),
        "cancel": (ca_anchor, None, old, predecessor_artifacts,
                   write_approved_policy(closed_tuple(candidate), anchor_name, tr_anchor, ca_commit)),
    }
    write_ref = bytes(authorities["anchor_policy"]["write_policy_ref"])
    digests = {}
    for label, (anchor_v, old_v, cand_v, artifacts, wpol) in epochs.items():
        raw, meta, pol = make_epoch(pem, anchor_v, old_v, cand_v, artifacts,
                                    root, header_bytes, anchor_name, unseal_ref)
        (bundle / f"{label}-approval.json").write_bytes(raw)
        (bundle / f"{label}-metadata.sig").write_bytes(meta)
        (bundle / f"{label}-policy.sig").write_bytes(pol)
        dig = approval_message(wpol, write_ref)
        digests[label] = dig.hex()
        write_wd(bundle, label, dig)
    (work / "rollout-values.json").write_text(json.dumps({
        "transition_anchor": tr_anchor.hex(), "final_anchor": fn_anchor.hex(),
        "cancel_anchor": ca_anchor.hex(), "transition_commitment": tr_commit.hex(),
        "final_commitment": fn_commit.hex(), "cancel_commitment": ca_commit.hex(),
        "predecessor_artifacts": predecessor_artifacts.hex(),
        "write_digests": digests,
    }, indent=2))
    print(f"ROLLOUT_BUNDLE_PARTIAL transition={tr_anchor.hex()} cancel={ca_anchor.hex()}")
    print("write digests (sign in guest):", json.dumps(digests, indent=2))
    return 0


def _auth_policy_list(value):
    # Rust serde contract for Hash ([u8; 32]): a JSON array of 32
    # byte ints. Accept a strict 64-hex string (CLI convenience)
    # or the canonical int array; normalize to the array form.
    # Anything else fails closed -- never pass a string through.
    if isinstance(value, str):
        if len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value):
            require(False, "nv_auth_policy hex string malformed")
        return list(bytes.fromhex(value))
    if isinstance(value, list) and len(value) == 32 and all(
            type(x) is int and 0 <= x <= 255 for x in value):
        return list(value)
    require(False, "nv_auth_policy must be 64 hex chars or a 32-int array")


def _auth_policy_from_work(work):
    data = json.loads((work / "prod-auth-policy.json").read_text())
    return _auth_policy_list(data["nv_auth_policy"])


def require(cond, msg):
    if not cond:
        print(f"error: {msg}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    sys.exit(main())
