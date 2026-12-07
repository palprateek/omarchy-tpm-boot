"""Provision isolated test material and sign approvals for actual guest PCRs."""

import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, "/")
from test_tuple_lifecycle import (  # noqa: E402
    Lifecycle, ROOT, Simulator, command, content, digest, private_file, publish, require, write,
)


PARENT = "0x81005001"
VOLUME = ROOT / "recovery-volume.img"
ENROLLMENT = ROOT / "ramdisk/etc/omafaze-disk/enrollment"
EXTEND_INTENT = Path("fixture-extend.json")
EXTEND_RECEIPT = Path("fixture-extend.receipt")


def enroll():
    private_file(VOLUME)
    write("slot.key", os.urandom(32))
    command(["cryptsetup", "luksAddKey", "--batch-mode", "--pbkdf", "pbkdf2",
             "--pbkdf-force-iterations", "1000", "--key-file", "recovery.pass",
             "--new-key-slot", "1", str(VOLUME), "slot.key"])
    sim = Simulator()
    try:
        sim.start()
        lab = Lifecycle(sim)
        lab.init_anchor()
        lab.seal()
        lab.primary()
        sim.tpm("evictcontrol", "-C", "o", "-P", "file:o.auth", "-c", "primary.ctx", PARENT)
        sim.tpm("flushcontext", "-t")
        ENROLLMENT.mkdir(mode=0o700, parents=True)
        sim.tpm("readpublic", "-c", PARENT, "-n", "parent.name")
        sim.tpm("loadexternal", "-C", "o", "-G", "rsa", "-g", "sha256", "-u", "signer.pub",
                "-c", "signer.ctx")
        sim.tpm("readpublic", "-c", "signer.ctx", "-o", str(ENROLLMENT / "signer.pub"))
        sim.tpm("flushcontext", "-t")
        for name in ("sealed.pub", "sealed.priv"):
            write(ENROLLMENT / name, content(name))
        record = {
            "schema_version": 1,
            "nv_index": 0x01502001,
            "nv_auth_policy": list(content("admin.policy")),
            "parent_handle": int(PARENT, 16),
            "parent_name": list(content("parent.name")[2:]),
            "signer_name": list(content("signer.name")[2:]),
            "policy_ref": list(content("policy.ref")),
            "device": "/dev/vdb",
        }
        write(ENROLLMENT / "enrollment.json", json.dumps(record).encode())
        write("approval.anchor", lab.anchor())
        write("approval.name", lab.name_pinned)
        sim.tpm("shutdown", "-c")
    finally:
        sim.stop()


def sign(message, output):
    signature = command(["openssl", "dgst", "-sha256", "-sign", "signer.pem"], data=message)
    # TPMT_SIGNATURE: TPM_ALG_RSASSA, TPM_ALG_SHA256, TPM2B_PUBLIC_KEY_RSA.
    write(output, struct.pack(">HHH", 0x0014, 0x000B, len(signature)) + signature)


def measured(path):
    log = Path(path).read_text(errors="replace")
    return [bytes.fromhex(re.search(rf"GUEST_PCR_{pcr} 0x([0-9a-fA-F]{{64}})", log)[1])
            for pcr in (4, 7, 11, 12)]


def approval_record(image, candidate, anchor, old=None):
    private_file(VOLUME)
    parsed = json.loads(command(["cryptsetup", "luksDump", "--dump-json-metadata", str(VOLUME)]))
    header_bytes = int(parsed["segments"]["0"]["offset"])
    require(4096 <= header_bytes <= 64 * 1024 * 1024, "unexpected fixture LUKS header span")
    with VOLUME.open("rb") as disk:
        header_sha = hashlib.sha256(disk.read(header_bytes)).digest()
    uuid = command(["cryptsetup", "luksUUID", str(VOLUME)]).strip().replace(b"-", b"")
    return {
        "schema_version": 1,
        "anchor": list(anchor),
        "old": {"values": list(map(list, old))} if old is not None else None,
        "candidate": {"values": list(map(list, candidate))},
        "artifacts_sha256": list(hashlib.file_digest(Path(image).open("rb"), "sha256").digest()),
        "root": {"uuid": list(bytes.fromhex(uuid.decode())), "slot": 1, "header_sha256": list(header_sha)},
        "header_bytes": header_bytes,
    }


def approve(image, candidate, anchor, old=None):
    record = approval_record(image, candidate, anchor, old)
    metadata = json.dumps(record).encode()
    write("approval.json", metadata)
    sign(b"omafaze-disk/detached-approval/v1\0" + metadata, "metadata.sig")
    selection = bytes.fromhex("00000001000b03901800")
    pcr = digest(bytes(32), struct.pack(">I", 0x17F), selection, digest(*candidate))
    if old is not None and old != candidate:
        previous = digest(bytes(32), struct.pack(">I", 0x17F), selection, digest(*old))
        pcr = digest(bytes(32), struct.pack(">I", 0x171), previous, pcr)
    approved = digest(pcr, struct.pack(">I", 0x149), digest(anchor, bytes(4)), content("approval.name"))
    sign(approved + content("policy.ref"), "policy.sig")
    return record


def reconcile_extend(*, interrupt_after=False):
    private_file(ROOT / EXTEND_INTENT)
    raw = content(EXTEND_INTENT)
    before, commitment, after = map(bytes.fromhex, json.loads(raw))
    require(all(len(value) == 32 for value in (before, commitment, after))
            and digest(before, commitment) == after, "invalid fixture intent")
    sim = Simulator()
    try:
        sim.start()
        lab = Lifecycle(sim)
        live = lab.anchor()
        changed = live == before
        if changed:
            lab.extend(commitment)
            live = lab.anchor()
        require(live == after, "unknown live anchor during fixture recovery")
        sim.tpm("shutdown", "-c")
    finally:
        sim.stop()
    if interrupt_after:
        require(changed and not EXTEND_RECEIPT.exists(), "fixture did not lose the extend receipt")
        os._exit(75)
    publish(EXTEND_RECEIPT, live)
    print("fixture-extend: " + ("applied" if changed else "already committed"), flush=True)


def extend(previous, commitment, successor):
    publish(EXTEND_INTENT, json.dumps([value.hex() for value in (previous, commitment, successor)]).encode())
    EXTEND_RECEIPT.unlink(missing_ok=True)
    interrupt = os.environ.get("OMAFAZE_FIXTURE_INTERRUPT")
    if interrupt == "before":
        os._exit(75)
    reconcile_extend(interrupt_after=interrupt == "after")


def next_generation(finalize=False):
    old = measured("unlocked.log")
    candidate = measured("candidate-measured.log")
    require(old != candidate, "the update fixture did not change the measured tuple")
    if not finalize:
        previous = content("approval.anchor")
        log = Path("unlocked.log").read_text(errors="replace")
        before = bytes.fromhex(re.search(r"BOOT_ID ([0-9a-f\-]{36})", log)[1].replace("-", ""))
        nonce = os.urandom(32)
        staged = approval_record("candidate.efi", candidate, previous, old)
        root = staged["root"]
        artifacts = bytes(staged["artifacts_sha256"])
        bound = digest(b"omafaze-disk/rollout-manifest/v1\0", artifacts,
                       bytes(root["uuid"]), struct.pack(">I", root["slot"]),
                       bytes(root["header_sha256"]))
        suffix = b"".join([nonce, bound, before, *old, *candidate])
        transition = digest(b"omafaze-disk/anchor-intent/v1\0transition\0", suffix)
        final = digest(b"omafaze-disk/anchor-intent/v1\0finalization\0", suffix)
        successor = digest(previous, transition)
        final_value = digest(successor, final)
        intent = json.dumps({
            "schema_version": 1,
            "nv_index": 0x01502001,
            "nv_auth_policy": list(content("admin.policy")),
            "predecessor": list(previous),
            "nonce": list(nonce),
            "manifest": list(artifacts),
            "previous_boot_tuple": {"values": list(map(list, old))},
            "candidate_tuple": {"values": list(map(list, candidate))},
            "publication_boot": list(before),
            "root": root,
        }).encode()
        write("intent.json", intent)
        write("phase.json", json.dumps({
            "schema_version": 1, "intent_sha256": list(digest(intent)), "phase": "awaiting_boot",
        }).encode())
        write("transition.value", successor)
        write("final.commitment", final)
        write("final.value", final_value)
        approve("candidate.efi", candidate, successor, old)
        extend(previous, transition, successor)
    else:
        require('"handoff_consistent": true' in Path("candidate.log").read_text(errors="replace"),
                "the candidate did not pass the real closed handoff verification")
        value = content("final.value")
        approve("candidate.efi", candidate, value)
        extend(content("transition.value"), content("final.commitment"), value)


if __name__ == "__main__":
    os.umask(0o077)
    require(os.geteuid() != 0 and Path.cwd() == ROOT and not Path("/boot").exists()
            and not list(Path("/dev").glob("tpm*")), "unexpected guest fixture namespace")
    if sys.argv[1:] == ["enroll"]:
        enroll()
    elif sys.argv[1:] == ["approve"]:
        approve("enrolled.efi", measured("measured.log"), content("approval.anchor"))
    elif sys.argv[1:] == ["transition"]:
        next_generation()
    elif sys.argv[1:] == ["finalize"]:
        next_generation(finalize=True)
    elif sys.argv[1:] == ["reconcile"]:
        reconcile_extend()
    else:
        raise SystemExit("expected enroll or approve")
