"""Provision isolated test material, build transactional staged rollout
bundles from prospective UKI measurements, and serve nonce-bound writer
grants from an isolated host authority outside the guest."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import time

sys.path.insert(0, "/")
from test_tuple_lifecycle import (  # noqa: E402
    Lifecycle, ROOT, Simulator, command, content, digest, private_file, require, write,
)

PARENT = "0x81005001"
INDEX_INT = 0x01502001
INDEX = f"0x{INDEX_INT:08x}"
VOLUME = ROOT / "recovery-volume.img"
ENROLLMENT = ROOT / "ramdisk/etc/omafaze-disk/enrollment"
GENESIS_REF = bytes([0x11] * 32)
WRITE_POLICY_REF = bytes([0x22] * 32)
GRANT_REF = bytes([0x33] * 32)
DELETE_REF = bytes([0x44] * 32)
EARLY_UNLOCK_CLOSED_EVENT = b"omafaze-disk/early-unlock-closed/v1"


def sign_tpm_rsassa(pem: str, message: bytes) -> bytes:
    signature = command(["openssl", "dgst", "-sha256", "-sign", pem], data=message)
    return struct.pack(">HHH", 0x0014, 0x000B, len(signature)) + signature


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
        lab.begin_signer("writer")
        lab.begin_signer("delete")
        write("genesis.ref", GENESIS_REF)
        write("write.ref", WRITE_POLICY_REF)
        write("grant.ref", GRANT_REF)
        write("delete.ref", DELETE_REF)

        # Build the production-intended 3-branch AnchorPolicy:
        # 1. genesis_branch: PolicyNvWritten(clear) -> PolicySigned(writer, genesis_ref) -> NV_Extend
        with sim.session(trial=True) as ctx:
            sim.tpm("policynvwritten", "-S", ctx, "c")
            sim.tpm("policysigned", "-S", ctx, "-c", "writer.ctx", "-q", "genesis.ref")
            sim.tpm("flushcontext", "-t")
            sim.tpm("policycommandcode", "-S", ctx, "-L", "genesis.branch", "TPM2_CC_NV_Extend")
        # 2. extend_branch: PolicyAuthorize(writer, write_ref) -> PolicySigned(writer, grant_ref) -> NV_Extend
        with sim.session(trial=True) as ctx:
            sim.tpm("policyauthorize", "-S", ctx, "-n", "writer.name", "-q", "write.ref")
            sim.tpm("policysigned", "-S", ctx, "-c", "writer.ctx", "-q", "grant.ref")
            sim.tpm("flushcontext", "-t")
            sim.tpm("policycommandcode", "-S", ctx, "-L", "extend.branch", "TPM2_CC_NV_Extend")
        # 3. delete_branch: PolicySigned(delete, delete_ref) -> NV_UndefineSpaceSpecial
        with sim.session(trial=True) as ctx:
            sim.tpm("policysigned", "-S", ctx, "-c", "delete.ctx", "-q", "delete.ref")
            sim.tpm("flushcontext", "-t")
            sim.tpm("policycommandcode", "-S", ctx, "-L", "delete.branch", "TPM2_CC_NV_UndefineSpaceSpecial")
        with sim.session(trial=True) as ctx:
            sim.tpm("policyor", "-S", ctx,
                    "-l", "sha256:genesis.branch,extend.branch,delete.branch",
                    "-L", "admin.policy")

        write("p.auth", os.urandom(24))
        write("o.auth", os.urandom(24))
        sim.tpm("changeauth", "-c", "p", "file:p.auth")
        sim.tpm("changeauth", "-c", "o", "file:o.auth")
        lab.define_anchor()

        # Perform one-shot genesis extend under PolicyNvWritten(clear) + PolicySigned(writer).
        genesis = os.urandom(32)
        write("genesis.commit", genesis)
        sim.tpm("nvextend", "-C", INDEX, "-i", "genesis.commit", INDEX, "--cphash", "genesis.cphash")
        with sim.session() as ctx:
            sim.tpm("policynvwritten", "-S", ctx, "c")
            sim.tpm("policysigned", "-S", ctx, "-c", "writer.ctx", "-x", "-t", "30",
                    "--cphash-input", "genesis.cphash", "-q", "genesis.ref",
                    "--raw-data", "genesis.raw")
            sim.tpm("flushcontext", "-t")
            raw_sig = command(["openssl", "dgst", "-sha256", "-sign", "writer.pem"], data=content("genesis.raw"))
            write("genesis.sig", raw_sig)
            sim.tpm("policysigned", "-S", ctx, "-c", "writer.ctx", "-g", "sha256",
                    "-f", "rsassa", "-s", "genesis.sig", "-x", "-t", "30",
                    "--cphash-input", "genesis.cphash", "-q", "genesis.ref")
            sim.tpm("flushcontext", "-t")
            sim.tpm("policycommandcode", "-S", ctx, "TPM2_CC_NV_Extend")
            sim.tpm("policyor", "-S", ctx, "-l", "sha256:genesis.branch,extend.branch,delete.branch")
            sim.tpm("nvextend", "-C", INDEX, "-P", f"session:{ctx}", "-i", "genesis.commit", INDEX)

        lab.name_pinned = lab.name()
        require(lab.anchor() == digest(bytes(32), genesis), "incorrect genesis anchor")

        lab.seal()
        lab.primary()
        sim.tpm("evictcontrol", "-C", "o", "-P", "file:o.auth", "-c", "primary.ctx", PARENT)
        sim.tpm("flushcontext", "-t")
        ENROLLMENT.mkdir(mode=0o700, parents=True)
        sim.tpm("readpublic", "-c", PARENT, "-n", "parent.name")
        for key in ("signer", "writer"):
            sim.tpm("loadexternal", "-C", "o", "-G", "rsa", "-g", "sha256",
                    "-u", f"{key}.pub", "-c", f"{key}.ctx")
            sim.tpm("readpublic", "-c", f"{key}.ctx", "-o", f"{key}.tpmpub")
            sim.tpm("flushcontext", "-t")
        write(ENROLLMENT / "signer.pub", content("signer.tpmpub"))
        for name in ("sealed.pub", "sealed.priv"):
            write(ENROLLMENT / name, content(name))
        uuid = command(["cryptsetup", "luksUUID", str(VOLUME)]).strip().replace(b"-", b"")
        record = {
            "schema_version": 1,
            "nv_index": INDEX_INT,
            "nv_auth_policy": list(content("admin.policy")),
            "parent_handle": int(PARENT, 16),
            "parent_name": list(content("parent.name")[2:]),
            "signer_name": list(content("signer.name")[2:]),
            "policy_ref": list(content("policy.ref")),
            "device": "/dev/vdb",
            "root_uuid": list(bytes.fromhex(uuid.decode())),
        }
        write(ENROLLMENT / "enrollment.json", json.dumps(record).encode())
        write("approval.anchor", lab.anchor())
        write("approval.name", lab.name_pinned)
        sim.tpm("shutdown", "-c")
    finally:
        sim.stop()


def prospective_tuple(uki_path: str) -> tuple[list[bytes], bytes]:
    raw = command([
        "/early-unlock", "prospective-tuple",
        "--uki", uki_path,
        "--loader", "boot.efi",
        "--pk-esl", "guest.esl",
        "--kek-esl", "guest.esl",
        "--db-esl", "db.esl",
        "--authority-esl", "guest.esl",
    ])
    parsed = json.loads(raw)
    values = [bytes(v) for v in parsed["tuple"]["values"]]
    artifacts_sha = bytes.fromhex(parsed["artifacts_sha256"])
    return values, artifacts_sha


def closed_tuple(values: list[bytes]) -> list[bytes]:
    pcr4, pcr7, pcr11, pcr12 = values
    closed11 = digest(pcr11, digest(EARLY_UNLOCK_CLOSED_EVENT))
    return [pcr4, pcr7, closed11, pcr12]


def pcr_branch(values: list[bytes]) -> bytes:
    selection = bytes.fromhex("00000001000b03901800")
    return digest(bytes(32), struct.pack(">I", 0x17F), selection, digest(*values))


def approval_record(artifacts_sha: bytes, candidate: list[bytes], anchor: bytes, old=None):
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
        "artifacts_sha256": list(artifacts_sha),
        "root": {"uuid": list(bytes.fromhex(uuid.decode())), "slot": 1, "header_sha256": list(header_sha)},
        "header_bytes": header_bytes,
    }


def make_epoch_approval(
    artifacts_sha: bytes,
    candidate: list[bytes],
    anchor: bytes,
    old=None,
) -> tuple[bytes, bytes, bytes]:
    record = approval_record(artifacts_sha, candidate, anchor, old)
    metadata = json.dumps(record).encode()
    meta_sig = sign_tpm_rsassa("signer.pem", b"omafaze-disk/detached-approval/v1\0" + metadata)
    pcr = pcr_branch(candidate)
    if old is not None and old != candidate:
        pcr = digest(bytes(32), struct.pack(">I", 0x171), pcr_branch(old), pcr)
    approved = digest(pcr, struct.pack(">I", 0x149), digest(anchor, bytes(4)), content("approval.name"))
    pol_sig = sign_tpm_rsassa("signer.pem", approved + content("policy.ref"))
    return metadata, meta_sig, pol_sig


def sign_write_approval(closed_vals: list[bytes], predecessor: bytes, commitment: bytes) -> bytes:
    nv_name = content("approval.name")
    cp_hash = digest(
        struct.pack(">I", 0x136),
        nv_name,
        nv_name,
        struct.pack(">H", len(commitment)),
        commitment,
    )
    pcr = pcr_branch(closed_vals)
    nv = digest(pcr, struct.pack(">I", 0x149), digest(predecessor, bytes(4)), nv_name)
    approved = digest(nv, struct.pack(">I", 0x16E), cp_hash)
    return sign_tpm_rsassa("writer.pem", approved + WRITE_POLICY_REF)


def encode_approval_bundle(metadata: bytes, meta_sig: bytes, pol_sig: bytes) -> bytes:
    return json.dumps({
        "schema_version": 1,
        "approval_json_b64": base64.b64encode(metadata).decode("ascii"),
        "metadata_sig_b64": base64.b64encode(meta_sig).decode("ascii"),
        "policy_sig_b64": base64.b64encode(pol_sig).decode("ascii"),
    }).encode()


def approve_initial():
    candidate, artifacts_sha = prospective_tuple("enrolled.efi")
    metadata, meta_sig, pol_sig = make_epoch_approval(
        artifacts_sha, candidate, content("approval.anchor")
    )
    write("approval.bundle", encode_approval_bundle(metadata, meta_sig, pol_sig))
    write("enrolled.tuple.json", json.dumps([v.hex() for v in candidate]).encode())


def stage_bundle(out_dir: str):
    out = Path(out_dir)
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    old = [bytes.fromhex(h) for h in json.loads(content("enrolled.tuple.json"))]
    candidate, artifacts_sha = prospective_tuple("candidate.efi")
    require(old != candidate, "the update fixture did not change the measured tuple")
    previous = content("approval.anchor")
    log = Path("unlocked.log").read_text(errors="replace")
    pub_boot = bytes.fromhex(re.search(r"BOOT_ID ([0-9a-f\-]{36})", log)[1].replace("-", ""))
    nonce = os.urandom(32)

    rec = approval_record(artifacts_sha, candidate, previous, old)
    root = rec["root"]
    bound = digest(
        b"omafaze-disk/rollout-manifest/v1\0",
        artifacts_sha,
        bytes(root["uuid"]),
        struct.pack(">I", root["slot"]),
        bytes(root["header_sha256"]),
    )
    suffix = b"".join([nonce, bound, pub_boot, *old, *candidate])
    tr_commit = digest(b"omafaze-disk/anchor-intent/v1\0transition\0", suffix)
    fn_commit = digest(b"omafaze-disk/anchor-intent/v1\0finalization\0", suffix)
    transition_anchor = digest(previous, tr_commit)
    final_anchor = digest(transition_anchor, fn_commit)

    intent = {
        "schema_version": 1,
        "nv_index": INDEX_INT,
        "nv_auth_policy": list(content("admin.policy")),
        "predecessor": list(previous),
        "nonce": list(nonce),
        "manifest": list(artifacts_sha),
        "previous_boot_tuple": {"values": list(map(list, old))},
        "candidate_tuple": {"values": list(map(list, candidate))},
        "publication_boot": list(pub_boot),
        "root": root,
    }
    authorities = {
        "schema_version": 1,
        "approval_signer": list(content("signer.name")[2:]),
        "unseal_policy_ref": list(content("policy.ref")),
        "anchor_policy": {
            "writer_signer": list(content("writer.name")[2:]),
            "delete_signer": list(content("delete.name")[2:]),
            "genesis_ref": list(GENESIS_REF),
            "write_policy_ref": list(WRITE_POLICY_REF),
            "grant_ref": list(GRANT_REF),
            "delete_ref": list(DELETE_REF),
        },
        "header_bytes": rec["header_bytes"],
    }
    tr_json, tr_meta, tr_pol = make_epoch_approval(artifacts_sha, candidate, transition_anchor, old)
    fn_json, fn_meta, fn_pol = make_epoch_approval(artifacts_sha, candidate, final_anchor, None)
    tr_write = sign_write_approval(closed_tuple(old), previous, tr_commit)
    fn_write = sign_write_approval(closed_tuple(candidate), transition_anchor, fn_commit)
    # Forward-cancel bundle: deterministic cancel commitment/value, old-only
    # approval at the cancel anchor naming the predecessor UKI, and the
    # cancel write approval bound to the closed candidate phase.
    cancel_commit = digest(b"omafaze-disk/anchor-cancel/v1\0", tr_commit, fn_commit)
    cancel_anchor = digest(transition_anchor, cancel_commit)
    predecessor_artifacts = hashlib.sha256(content("enrolled.efi")).digest()
    ca_json, ca_meta, ca_pol = make_epoch_approval(predecessor_artifacts, old, cancel_anchor, None)
    ca_write = sign_write_approval(closed_tuple(candidate), transition_anchor, cancel_commit)

    write(out / "intent.json", json.dumps(intent).encode())
    write(out / "authorities.json", json.dumps(authorities).encode())
    write(out / "approval-signer.pub", content("signer.tpmpub"))
    write(out / "writer-signer.pub", content("writer.tpmpub"))
    write(out / "candidate.efi", content("candidate.efi"))
    write(
        out / "target-baseline.json",
        json.dumps({"schema_version": 1, "profile": "ovmf-systemd-stub-v1"}).encode(),
    )
    write(out / "target-loader.efi", content("boot.efi"))
    write(out / "target-pk.esl", content("guest.esl"))
    write(out / "target-kek.esl", content("guest.esl"))
    write(out / "target-db.esl", content("db.esl"))
    write(out / "target-dbx.esl", b"")
    write(out / "target-authority.esl", content("guest.esl"))
    write(out / "transition-approval.json", tr_json)
    write(out / "transition-metadata.sig", tr_meta)
    write(out / "transition-policy.sig", tr_pol)
    write(out / "transition-write.sig", tr_write)
    write(out / "final-approval.json", fn_json)
    write(out / "final-metadata.sig", fn_meta)
    write(out / "final-policy.sig", fn_pol)
    write(out / "final-write.sig", fn_write)
    write(out / "cancel-approval.json", ca_json)
    write(out / "cancel-metadata.sig", ca_meta)
    write(out / "cancel-policy.sig", ca_pol)
    write(out / "cancel-write.sig", ca_write)

    write("transition.value", transition_anchor)
    write("final.value", final_anchor)
    write("cancel.value", cancel_anchor)
    write("candidate.tuple.json", json.dumps([v.hex() for v in candidate]).encode())
    write("expected.grant_plan.json", json.dumps({
        "nv_index": INDEX_INT,
        "anchor_name": content("approval.name")[2:].hex(),
        "transition": {
            "predecessor": previous.hex(),
            "commitment": tr_commit.hex(),
            "closed_tuple": [v.hex() for v in closed_tuple(old)],
        },
        "finalization": {
            "predecessor": transition_anchor.hex(),
            "commitment": fn_commit.hex(),
            "closed_tuple": [v.hex() for v in closed_tuple(candidate)],
        },
        "cancel": {
            "predecessor": transition_anchor.hex(),
            "commitment": cancel_commit.hex(),
            "closed_tuple": [v.hex() for v in closed_tuple(candidate)],
        },
    }).encode())


def advance_epoch_markers():
    write("approval.anchor", content("final.value"))
    write("enrolled.tuple.json", content("candidate.tuple.json"))


def serve_grants(sock_path: str, *, expire_first_transition: bool = False):
    plan = json.loads(content("expected.grant_plan.json"))
    sock_file = Path(sock_path)
    sock_file.unlink(missing_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_file))
    os.chmod(sock_file, 0o600)
    server.listen(4)
    ready = sock_file.with_suffix(".ready")
    write(ready, b"listening\n")
    server.settimeout(150)
    expired_once = False

    try:
        while True:
            try:
                conn, _ = server.accept()
            except TimeoutError:
                break
            with conn:
                conn.settimeout(150)
                reader = conn.makefile("r", encoding="utf-8")
                writer = conn.makefile("w", encoding="utf-8")
                while line := reader.readline(8193):
                    require(len(line) <= 8192 and line.endswith("\n"), "Invalid fixture grant frame")
                    line = line.strip()
                    if not line:
                        continue
                    req = json.loads(line)
                    phase = req.get("phase")
                    print("FIXTURE_GRANT_REQUEST received", flush=True)
                    if phase not in ("transition", "finalization", "cancel"):
                        resp = {"schema_version": 1, "error": f"disallowed phase {phase}"}
                    else:
                        expected = plan[phase]
                        nv_name = struct.pack(">H", 0x000B) + bytes(req["anchor_name"])
                        expected_cphash = digest(
                            struct.pack(">I", 0x136),
                            nv_name,
                            nv_name,
                            struct.pack(">H", 32),
                            bytes(req["commitment"]),
                        )
                        ok = (
                            req["schema_version"] == 1
                            and req["nv_index"] == plan["nv_index"]
                            and bytes(req["anchor_name"]).hex() == plan["anchor_name"]
                            and bytes(req["predecessor"]).hex() == expected["predecessor"]
                            and bytes(req["commitment"]).hex() == expected["commitment"]
                            and [bytes(v).hex() for v in req["closed_tuple"]["values"]] == expected["closed_tuple"]
                            and bytes(req["grant_ref"]) == GRANT_REF
                            and req["cp_hash"] is not None
                            and bytes(req["cp_hash"]) == expected_cphash
                            and len(req["nonce_tpm"]) == 32
                        )
                        if not ok:
                            resp = {"schema_version": 1, "error": "request failed writer authority policy"}
                        else:
                            ttl = int(req.get("expiration_secs", 30))
                            if expire_first_transition and phase == "transition" and not expired_once:
                                ttl = 1
                                expired_once = True
                                tbs = (
                                    bytes(req["nonce_tpm"])
                                    + struct.pack(">i", ttl)
                                    + bytes(req["cp_hash"])
                                    + GRANT_REF
                                )
                                sig = sign_tpm_rsassa("writer.pem", tbs)
                                time.sleep(1.5)
                            else:
                                tbs = (
                                    bytes(req["nonce_tpm"])
                                    + struct.pack(">i", ttl)
                                    + bytes(req["cp_hash"])
                                    + GRANT_REF
                                )
                                sig = sign_tpm_rsassa("writer.pem", tbs)
                            resp = {
                                "schema_version": 1,
                                "expiration_secs": ttl,
                                "nonce_tpm": req["nonce_tpm"],
                                "signature_bytes": list(sig),
                            }
                    writer.write(json.dumps(resp) + "\n")
                    writer.flush()
            break
    finally:
        server.close()
        sock_file.unlink(missing_ok=True)
        ready.unlink(missing_ok=True)


if __name__ == "__main__":
    os.umask(0o077)
    require(os.geteuid() != 0 and Path.cwd() == ROOT and not Path("/boot").exists()
            and not list(Path("/dev").glob("tpm*")), "unexpected guest fixture namespace")
    cmd = sys.argv[1:]
    if cmd == ["enroll"]:
        enroll()
    elif cmd == ["approve-initial"]:
        approve_initial()
    elif len(cmd) == 2 and cmd[0] == "stage-bundle":
        stage_bundle(cmd[1])
    elif cmd == ["advance-epoch"]:
        advance_epoch_markers()
    elif len(cmd) >= 2 and cmd[0] == "serve-grants":
        serve_grants(cmd[1], expire_first_transition="--expire-first" in cmd[2:])
    else:
        raise SystemExit(f"unsupported fixture command: {cmd}")
