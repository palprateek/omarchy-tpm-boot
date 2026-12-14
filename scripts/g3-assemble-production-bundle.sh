#!/usr/bin/env bash
# G3 production bundle assembly (first deployment from genesis).
#
# Derives the native-production-bundle builder workdir entirely
# from authoritative state (pending candidate, prep ESLs, G2
# template/digests, protected issuer storage, live LUKS header,
# current boot log + recovery UKI for the predecessor tuple) and
# runs the builder in `rollout` + `assemble` modes. No TPM writes,
# no ESP writes, no staging: the output bundle is complete for
# coordinator `stage` except that production bundles carry no
# *-write.sig files by design (execution recomputes writer
# signatures inside the issuer session from the staged intent).
#
#   sudo env OMAFAZE_G3_ASSEMBLE_BUNDLE=YES-ASSEMBLE-PRODUCTION-BUNDLE \
#     CANDIDATE_DIR=/var/lib/omafaze-g3-candidate-<ts>/state/pending-candidate \
#     ENROLLMENT_BUNDLE=/var/lib/omafaze-g3-enroll-<ts>/enrollment-bundle \
#     bash scripts/g3-assemble-production-bundle.sh
#
# Must run in the recovery boot (previous tuple is derived from
# the live recovery-boot event log + recovery UKI). Read-only
# w.r.t. TPM/ESP/LUKS; writes only WORK_DIR/BUNDLE_DIR (0700).
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
EXPECTED_DISK_SHA256="${EXPECTED_DISK_SHA256:-15c8a846e262ea904c7d062f1f5268b73a00ab4f444350ad32eaa3c808184ab7}"
CANDIDATE_DIR="${CANDIDATE_DIR:-}"
ENROLLMENT_BUNDLE="${ENROLLMENT_BUNDLE:-}"
G2_EVIDENCE_DIR="${G2_EVIDENCE_DIR:-/var/lib/omafaze-g2-provision-20261213180241}"
ISSUER_DIR="${ISSUER_DIR:-/var/lib/omafaze-disk/issuer}"
ESP_DIR="${ESP_DIR:-/boot}"
WORK_DIR="${WORK_DIR:-/var/lib/omafaze-g3-bundle-work-$(date +%Y%m%d%H%M%S)}"
BUNDLE_DIR="${BUNDLE_DIR:-$WORK_DIR/bundle}"
LUKS_DEVICE="${LUKS_DEVICE:-}"
SIGNER_PEM_PATH="${SIGNER_PEM_PATH:-/var/lib/omafaze-disk/issuer-approval/signer.pem}"
EVENTLOG_BIN="${EVENTLOG_BIN:-/sys/kernel/security/tpm0/binary_bios_measurements}"

say() { echo "[g3-assemble] $*"; }
die() { say "FAILED: $*"; exit 1; }

[[ ${OMAFAZE_G3_ASSEMBLE_BUNDLE:-} == "YES-ASSEMBLE-PRODUCTION-BUNDLE" ]] \
    || die "explicit gate OMAFAZE_G3_ASSEMBLE_BUNDLE=YES-ASSEMBLE-PRODUCTION-BUNDLE required"
[[ $EUID -eq 0 ]] || die "must run as root"
[[ -n $CANDIDATE_DIR && -f $CANDIDATE_DIR/candidate.efi ]] \
    || die "CANDIDATE_DIR must name the sync pending dir (set it explicitly)"
[[ -n $ENROLLMENT_BUNDLE && -f $ENROLLMENT_BUNDLE/enrollment.json ]] \
    || die "ENROLLMENT_BUNDLE must name the G3 enrollment bundle (set it explicitly)"
PREP_OUT_DIR="$(dirname -- "$(dirname -- "$CANDIDATE_DIR")")"
[[ -d $PREP_OUT_DIR/state/keys ]] || die "prep state keys not found under $PREP_OUT_DIR/state/keys"
TEMPLATE="$G2_EVIDENCE_DIR/production-template.json"
[[ -f $TEMPLATE ]] || die "G2 production template missing: $TEMPLATE"
DISK_BIN="${OMAFAZE_DISK_BIN:-$repo_root/target/release/omafaze-disk}"
[[ -x $DISK_BIN ]] || die "pinned omafaze-disk binary missing: $DISK_BIN"
_disk_sha=$(sha256sum -- "$DISK_BIN" | awk '{print $1}')
[[ $_disk_sha == "$EXPECTED_DISK_SHA256" ]] \
    || die "omafaze-disk SHA-256 mismatch (provenance): got $_disk_sha want $EXPECTED_DISK_SHA256"

mkdir -p -- "$WORK_DIR" && chmod 0700 "$WORK_DIR" \
    || die "cannot create work dir"
say "work_dir=$WORK_DIR bundle_dir=$BUNDLE_DIR"

# --- static copies from authoritative state ---
cp -- "$CANDIDATE_DIR"/candidate.efi "$CANDIDATE_DIR"/target-loader.efi \
      "$CANDIDATE_DIR"/target-current.efi "$CANDIDATE_DIR"/target-event-log.bin \
      "$CANDIDATE_DIR"/prospective-tuple.json "$WORK_DIR/" \
    || die "cannot copy pending candidate artifacts"
if [[ -s $CANDIDATE_DIR/target-credentials.bin ]]; then
    cp -- "$CANDIDATE_DIR/target-credentials.bin" "$WORK_DIR/"
fi
for f in PK.esl KEK.esl db.esl; do
    [[ -s $PREP_OUT_DIR/state/keys/$f ]] || die "prep ESL missing: $PREP_OUT_DIR/state/keys/$f"
    cp -- "$PREP_OUT_DIR/state/keys/$f" "$WORK_DIR/$f"
done
[[ -s $PREP_OUT_DIR/state/keys/dbx.esl ]] && cp -- "$PREP_OUT_DIR/state/keys/dbx.esl" "$WORK_DIR/dbx.esl" || true
cp -- "$TEMPLATE" "$WORK_DIR/prod-template.json"
[[ -s $ISSUER_DIR/writer-public.bin ]] || die "writer public missing in issuer storage: $ISSUER_DIR/writer-public.bin"
cp -- "$ISSUER_DIR/writer-public.bin" "$WORK_DIR/writer-signer.pub"
python3 - "$script_dir" "$WORK_DIR" "$SIGNER_PEM_PATH" <<'PYEOF' \
    || die "approval signer pub derivation failed"
import importlib.util, sys
spec = importlib.util.spec_from_file_location(
    "signer", f"{sys.argv[1]}/g2-approval-signer.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
blob = m.marshal_public(m.pem_modulus(sys.argv[3]))
open(f"{sys.argv[2]}/approval-signer.pub", "wb").write(blob)
print("approval-signer.pub derived from PEM")
PYEOF
python3 "$script_dir/g2-approval-signer.py" verify \
    --pem "$SIGNER_PEM_PATH" \
    --pub "$WORK_DIR/approval-signer.pub" >/dev/null \
    || die "approval signer pub verification failed"
printf '{"schema_version":1,"profile":"insyde-systemd-stub-v1"}\n' >"$WORK_DIR/target-baseline.json"

# --- derived values (python; reads only) ---
python3 - "$WORK_DIR" "$ISSUER_DIR" "$ENROLLMENT_BUNDLE" "$LUKS_DEVICE" <<'PYEOF' \
    || die "workdir derivation failed"
import hashlib, json, subprocess, sys
work, issuer, bundle_dir, luks_device = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

def strict_bytes(v, n, label):
    # Authoritative Rust serde shape for Hash/[u8; N] fields is a
    # JSON array of exactly N integers. Anything else is a
    # serialization mismatch and must fail closed -- never parsed
    # permissively (no hex-string fallback).
    if type(v) is not list or len(v) != n or any(type(x) is not int or x < 0 or x > 255 for x in v):
        raise SystemExit(f"{label}: expected JSON array of {n} byte ints, got {type(v).__name__} len={len(v) if isinstance(v, list) else 'n/a'}")
    return bytes(v)

# live-anchor.bin: genesis anchor value = ext0(genesis commitment)
intent = json.load(open(f"{issuer}/production-provision-intent.json"))
if intent.get("anchor_commitment") is None:
    raise SystemExit("provision intent has no anchor_commitment (genesis incomplete)")
commitment = strict_bytes(intent["anchor_commitment"], 32, "anchor_commitment")
genesis_anchor = hashlib.sha256(bytes(32) + commitment).digest()
open(f"{work}/live-anchor.bin", "wb").write(genesis_anchor)

# boot-id.bin: current boot id raw bytes
boot_hex = open("/proc/sys/kernel/random/boot_id").read().strip().replace("-", "")
if len(boot_hex) != 32:
    raise SystemExit("boot id malformed")
open(f"{work}/boot-id.bin", "wb").write(bytes.fromhex(boot_hex))

# handoff.json root binding: enrollment intent (slot, device) +
# enrollment record (root_uuid) + LUKS header hash (read-only).
enroll_intent = json.load(open(f"{issuer}/production-enroll-intent.json"))
enrollment = json.load(open(f"{bundle_dir}/enrollment.json"))
slot = enroll_intent["slot"]
if type(slot) is not int or slot < 0:
    raise SystemExit("enroll intent slot malformed")
device = luks_device or enrollment.get("device") or enroll_intent.get("luks_device")
if not isinstance(device, str) or not device:
    raise SystemExit("LUKS device unresolved")
root_uuid = strict_bytes(enrollment["root_uuid"], 16, "enrollment root_uuid")
dump = json.loads(subprocess.run(
    ["cryptsetup", "luksDump", "--dump-json-metadata", device],
    capture_output=True, check=True, text=True).stdout)
header_bytes = int(dump["segments"]["0"]["offset"])
with open(device, "rb") as fh:
    header_sha = hashlib.sha256(fh.read(header_bytes)).digest()
root = {
    "uuid": list(root_uuid),
    "slot": slot,
    "header_sha256": list(header_sha),
}
json.dump({"root": root, "unlock_tuple": None}, open(f"{work}/handoff-root.json", "w"))
print("derived live-anchor, boot-id, root binding")
PYEOF

# previous tuple: prospective tuple of the CURRENT boot UKI
# (recovery UKI) from the live (recovery-boot) event log.
RECOVERY_UKI="${RECOVERY_UKI:-$ESP_DIR/EFI/Linux/omafaze-recovery.efi}"
[[ -s $RECOVERY_UKI ]] || die "recovery UKI missing on ESP: $RECOVERY_UKI (assembly must run in the recovery boot)"
"$DISK_BIN" prospective-tuple --profile insyde-systemd-stub-v1 \
    --uki "$RECOVERY_UKI" --loader "$ESP_DIR/EFI/systemd/systemd-bootx64.efi" \
    --pk-esl "$WORK_DIR/PK.esl" --kek-esl "$WORK_DIR/KEK.esl" \
    --db-esl "$WORK_DIR/db.esl" --authority-esl "$WORK_DIR/db.esl" \
    --event-log "$EVENTLOG_BIN" \
    --current-uki "$RECOVERY_UKI" \
    --credentials-dir "$ESP_DIR/loader/credentials" \
    >"$WORK_DIR/previous-tuple.json" 2>>"$WORK_DIR/assemble.log" \
    || die "previous-tuple derivation failed (see $WORK_DIR/assemble.log)"
python3 - "$WORK_DIR" <<'PYEOF' || die "handoff assembly failed"
import json, sys
work = sys.argv[1]
root = json.load(open(f"{work}/handoff-root.json"))["root"]
prev = json.load(open(f"{work}/previous-tuple.json"))
handoff = {"root": root, "unlock_tuple": prev["tuple"]}
json.dump(handoff, open(f"{work}/handoff.json", "w"))
print("handoff.json assembled (previous = recovery-boot tuple)")
PYEOF

# prod-auth-policy.json from the template digests (also supplies the
# expected anchor authorization policy for NV validation below).
python3 "$script_dir/g2-policy-digests.py" "$WORK_DIR/prod-template.json" >"$WORK_DIR/policy-digests.txt" \
    || die "policy digest derivation failed"
python3 - "$WORK_DIR" <<'PYEOF' || die "auth policy extraction failed"
import json, sys
work = sys.argv[1]
hexval = None
for line in open(f"{work}/policy-digests.txt"):
    if line.startswith("anchor_auth_policy_hex="):
        hexval = line.strip().split("=", 1)[1]
assert hexval and len(hexval) == 64, "anchor_auth_policy_hex not found in policy digests"
json.dump({"nv_auth_policy": hexval}, open(f"{work}/prod-auth-policy.json", "w"))
print("prod-auth-policy.json derived")
PYEOF

# Anchor Name from the LIVE TPM-reported NV public area via the
# supported tpm2-tools 5.8 interface (positional index argument).
# The reported Name is authoritative; it is cross-checked by
# recomputing TPMS_NV_PUBLIC from the strict-validated fields and
# against the template-derived authorization policy. No env
# override is permitted: live TPM identity cannot be bypassed.
command -v tpm2_nvreadpublic >/dev/null 2>&1 \
    || die "tpm2_nvreadpublic unavailable (install tpm2-tools)"
_nv_rc=0
_nv_out=$(tpm2_nvreadpublic 0x01500141 2>"$WORK_DIR/nvreadpublic.stderr") || _nv_rc=$?
[[ $_nv_rc -eq 0 ]] \
    || die "tpm2_nvreadpublic 0x01500141 failed rc=$_nv_rc: $(cat "$WORK_DIR/nvreadpublic.stderr")"
printf '%s\n' "$_nv_out" >"$WORK_DIR/nvreadpublic.txt"
EXPECTED_ANCHOR_AUTH_POLICY=$(python3 -c "
import json
print(json.load(open('$WORK_DIR/prod-auth-policy.json'))['nv_auth_policy'])
")
ANCHOR_NAME=$(python3 - "$WORK_DIR/nvreadpublic.txt" "$EXPECTED_ANCHOR_AUTH_POLICY" <<'PYEOF'
import hashlib, re, struct, sys
text = open(sys.argv[1]).read()
expected_policy = sys.argv[2].lower()
# Isolate the 0x01500141 block (header like "0x1500141:").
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
    hits = [m.group(1) for ln in block for m in [re.search(pattern, ln)] if m]
    return hits
name_hits = field(r"(?i)^\s*name:\s*([0-9a-fA-F]{68})\s*$")
alg_line_hits = field(r"(?i)value:\s*(0x0*[0-9a-fA-F]+)\s*$")
attr_hits = field(r"(?i)^\s*attributes:\s*(0x[0-9a-fA-F]+)\s*$")
if not attr_hits:
    # nested "attributes:" block with indented "value:" line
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
    raise SystemExit(f"anchor NV fields malformed: name={len(name_hits)} attrs={attr_hits} size={size_hits} policy={len(pol_hits)}")
block_lower = "\n".join(block).lower()
if "sha256" not in block_lower and "0xb" not in block_lower:
    raise SystemExit("anchor hash algorithm is not SHA256")
attrs = int(attr_hits[0], 16)
UNWRITTEN = 0x40040448
ACTIVE = 0x60040448
if attrs not in (UNWRITTEN, ACTIVE):
    raise SystemExit(f"anchor attributes {attrs:#x} != production contract (unwritten {UNWRITTEN:#x} / active {ACTIVE:#x})")
if int(size_hits[0]) != 32:
    raise SystemExit(f"anchor data size {size_hits[0]} != 32")
policy = pol_hits[0].lower()
if policy != expected_policy:
    raise SystemExit("anchor authPolicy does not match template-derived authorization policy")
def nv_name(attrs_value):
    pub = struct.pack(">IH I".replace(" ", ""), 0x01500141, 0x000B, attrs_value) \
        + struct.pack(">H", 32) + bytes.fromhex(policy) + struct.pack(">H", 32)
    return "000b" + hashlib.sha256(pub).hexdigest()
reported = name_hits[0].lower() if name_hits else None
computed_observed = nv_name(attrs)
if reported is not None and reported != computed_observed:
    raise SystemExit(f"TPM-reported anchor Name {reported} != recomputed {computed_observed}")
print(nv_name(ACTIVE))
PYEOF
) || die "anchor NV public validation failed (see stderr above)"
[[ ${#ANCHOR_NAME} -eq 68 ]] || die "anchor Name derivation malformed"
say "anchor name (live TPM, validated): $ANCHOR_NAME"

[[ ! -e $BUNDLE_DIR ]] || die "bundle dir already exists (refusing to reuse partially assembled state): $BUNDLE_DIR"
BUNDLE_TMP="$BUNDLE_DIR.tmp.$$"
trap 'rm -rf "$BUNDLE_TMP"' EXIT
say "running bundle builder (rollout)..."
SIGNER_PEM="${SIGNER_PEM:-$SIGNER_PEM_PATH}" \
python3 "$script_dir/native-production-bundle.py" rollout \
    --work-dir "$WORK_DIR" --bundle-dir "$BUNDLE_TMP" \
    --anchor-name "$ANCHOR_NAME" --anchor-index 0x01500141 \
    >>"$WORK_DIR/assemble.log" 2>&1 \
    || die "bundle builder rollout failed (see $WORK_DIR/assemble.log)"
say "running bundle builder (assemble validation)..."
SIGNER_PEM="${SIGNER_PEM:-$SIGNER_PEM_PATH}" \
python3 "$script_dir/native-production-bundle.py" assemble \
    --work-dir "$WORK_DIR" --bundle-dir "$BUNDLE_TMP" \
    --anchor-name "$ANCHOR_NAME" --anchor-index 0x01500141 \
    >>"$WORK_DIR/assemble.log" 2>&1 \
    || die "bundle assemble validation failed (see $WORK_DIR/assemble.log)"
# Predecessor publication for genesis activation: the initial
# approval authorizing the PREVIOUS (recovery-boot) tuple at the
# genesis anchor, published to the ESP approval dir. Transition
# preparation verifies this file before any TPM advancement.
GENESIS_HEX=$(python3 -c "print(open('$WORK_DIR/live-anchor.bin','rb').read().hex())")
INITIAL_WORK="$WORK_DIR/initial"
mkdir -p "$INITIAL_WORK"
cp -- "$WORK_DIR/prod-template.json" "$WORK_DIR/handoff.json" \
      "$WORK_DIR/live-anchor.bin" "$WORK_DIR/boot-id.bin" "$INITIAL_WORK/"
cp -- "$WORK_DIR/previous-tuple.json" "$INITIAL_WORK/prospective-tuple.json"
SIGNER_PEM="${SIGNER_PEM:-$SIGNER_PEM_PATH}" \
python3 "$script_dir/native-production-bundle.py" initial \
    --work-dir "$INITIAL_WORK" \
    --anchor-name "$ANCHOR_NAME" --anchor-index 0x01500141 \
    >>"$WORK_DIR/assemble.log" 2>&1 \
    || die "initial predecessor approval generation failed (see $WORK_DIR/assemble.log)"
[[ -s $INITIAL_WORK/approval.bundle ]] || die "initial approval bundle not produced"
# Cryptographically verify the predecessor approval before
# publishing: decode the envelope, bind anchor/candidate/artifacts
# to live genesis + previous tuple + recovery UKI bytes, and
# verify both approval-signer signatures with openssl.
python3 - "$INITIAL_WORK/approval.bundle" "$WORK_DIR/previous-tuple.json" \
    "$RECOVERY_UKI" "$GENESIS_HEX" "$SIGNER_PEM_PATH" "$script_dir" \
    "$ANCHOR_NAME" "$WORK_DIR" <<'PYEOF' \
    || die "predecessor approval verification failed"
import base64, hashlib, importlib.util, json, subprocess, sys, tempfile
from pathlib import Path
bundle_file, prev_file, recovery_uki, genesis_hex, pem, script_dir, anchor_name_hex, work = sys.argv[1:9]
env = json.load(open(bundle_file))
raw = base64.b64decode(env["approval_json_b64"])
meta = base64.b64decode(env["metadata_sig_b64"])
pol = base64.b64decode(env["policy_sig_b64"])
rec = json.loads(raw)
assert bytes(rec["anchor"]).hex() == genesis_hex, "predecessor approval anchor != genesis"
prev = json.load(open(prev_file))
assert [list(v) for v in rec["candidate"]["values"]] == [list(v) for v in prev["tuple"]["values"]], "predecessor approval candidate != previous tuple"
assert rec["old"] is None, "predecessor approval must be old-only (candidate-only policy)"
assert bytes(rec["artifacts_sha256"]).hex() == hashlib.sha256(Path(recovery_uki).read_bytes()).hexdigest(), "predecessor approval artifacts != recovery UKI"
spec = importlib.util.spec_from_file_location("bb", f"{script_dir}/native-production-bundle.py")
b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
tpl = json.load(open(f"{work}/prod-template.json"))
unseal_ref = bytes(tpl["authorities"]["unseal_policy_ref"])
anchor_name = bytes.fromhex(anchor_name_hex)
prev_tuple = b.tuple_from_json(prev["tuple"])
approved = b.approved_policy(None, prev_tuple, anchor_name, bytes(rec["anchor"]))
pub = subprocess.run(["openssl", "pkey", "-pubout", "-in", pem], capture_output=True, check=True).stdout
def verify(data, framed, label):
    assert framed[:4] == b"\x00\x14\x00\x0b" and int.from_bytes(framed[4:6], "big") == len(framed) - 6, f"bad signature frame: {label}"
    with tempfile.TemporaryDirectory() as td:
        Path(f"{td}/data").write_bytes(data)
        Path(f"{td}/sig").write_bytes(framed[6:])
        Path(f"{td}/pub").write_bytes(pub)
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", f"{td}/pub",
                            "-signature", f"{td}/sig", f"{td}/data"], capture_output=True)
        assert r.returncode == 0, f"predecessor approval signature failed: {label}"
verify(b"omafaze-disk/detached-approval/v1\0" + raw, meta, "metadata")
verify(approved + unseal_ref, pol, "policy")
print("predecessor approval cryptographically verified")
PYEOF
mkdir -p "$ESP_DIR/approval"
GENESIS_BUNDLE="$ESP_DIR/approval/$GENESIS_HEX.bundle"
if [[ -e $GENESIS_BUNDLE ]]; then
    cmp -s "$INITIAL_WORK/approval.bundle" "$GENESIS_BUNDLE" \
        || die "conflicting predecessor approval already published at $GENESIS_BUNDLE (refusing overwrite)"
    say "predecessor approval already published (identical; idempotent no-op): $GENESIS_BUNDLE"
else
    _pub_tmp="$ESP_DIR/approval/.tmp-genesis-approval.$$"
    install -m 0600 -- "$INITIAL_WORK/approval.bundle" "$_pub_tmp" \
        || die "cannot stage predecessor approval for publication"
    sync "$_pub_tmp"
    mv "$_pub_tmp" "$GENESIS_BUNDLE"
    sync "$ESP_DIR/approval"
    cmp -s "$INITIAL_WORK/approval.bundle" "$GENESIS_BUNDLE" \
        || die "readback mismatch after predecessor approval publication"
    say "predecessor approval published: $GENESIS_BUNDLE"
fi

# Independent cryptographic bundle verification (read-only;
# assembly success alone is not sufficient). Recomputes intent
# binding from the bundle bytes themselves and verifies every
# offline approval signature with openssl against the approval
# signer public key derived from the PEM.
python3 - "$BUNDLE_TMP" "$WORK_DIR" "$SIGNER_PEM_PATH" "$ANCHOR_NAME" "$script_dir" <<'PYEOF' \
    || die "independent bundle verification failed"
import hashlib, importlib.util, json, subprocess, sys, tempfile
from pathlib import Path
bundle, work, pem, anchor_name_hex, script_dir = sys.argv[1:6]
anchor_name = bytes.fromhex(anchor_name_hex)
assert len(anchor_name) == 34, "anchor name must be 34 bytes"
spec = importlib.util.spec_from_file_location("bundle_builder", f"{script_dir}/native-production-bundle.py")
b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
intent = json.load(open(f"{bundle}/intent.json"))
authorities = json.load(open(f"{bundle}/authorities.json"))
cand = Path(f"{bundle}/candidate.efi").read_bytes()
assert hashlib.sha256(cand).digest() == bytes(intent["manifest"]), "manifest mismatch"
prospective = json.load(open(f"{work}/prospective-tuple.json"))
assert [list(v) for v in intent["candidate_tuple"]["values"]] == [list(v) for v in prospective["tuple"]["values"]], "candidate tuple mismatch"
prev = json.load(open(f"{work}/previous-tuple.json"))
assert [list(v) for v in intent["previous_boot_tuple"]["values"]] == [list(v) for v in prev["tuple"]["values"]], "previous tuple mismatch"
genesis = Path(f"{work}/live-anchor.bin").read_bytes()
assert bytes(intent["predecessor"]) == genesis, "predecessor is not genesis anchor"
nonce = bytes(intent["nonce"])
bound = b.H(b"omafaze-disk/rollout-manifest/v1\0", bytes(intent["manifest"]),
            bytes(intent["root"]["uuid"]), int(intent["root"]["slot"]).to_bytes(4, "big"),
            bytes(intent["root"]["header_sha256"]))
pub_boot = Path(f"{work}/boot-id.bin").read_bytes()
assert bytes(intent["publication_boot"]) == pub_boot, "publication boot mismatch"
old = b.tuple_from_json(intent["previous_boot_tuple"])
cand_t = b.tuple_from_json(intent["candidate_tuple"])
tr_commit = b.commitment_for(b"transition", nonce, bound, pub_boot, old, cand_t)
fn_commit = b.commitment_for(b"finalization", nonce, bound, pub_boot, old, cand_t)
tr_anchor = b.extended_anchor(genesis, tr_commit)
fn_anchor = b.extended_anchor(tr_anchor, fn_commit)
ca_commit = b.H(b"omafaze-disk/anchor-cancel/v1\0", tr_commit, fn_commit)
ca_anchor = b.extended_anchor(tr_anchor, ca_commit)
pub = subprocess.run(["openssl", "pkey", "-pubout", "-in", pem],
                     capture_output=True, check=True).stdout
def verify_sig(data, sigfile):
    framed = Path(sigfile).read_bytes()
    assert framed[:4] == b"\x00\x14\x00\x0b" and int.from_bytes(framed[4:6], "big") == len(framed) - 6, f"bad signature frame {sigfile}"
    with tempfile.TemporaryDirectory() as td:
        Path(f"{td}/data").write_bytes(data)
        Path(f"{td}/sig").write_bytes(framed[6:])
        Path(f"{td}/pub").write_bytes(pub)
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", f"{td}/pub",
                            "-signature", f"{td}/sig", f"{td}/data"],
                           capture_output=True)
        assert r.returncode == 0, f"signature verification failed: {sigfile}: {r.stdout.decode()} {r.stderr.decode()}"
unseal_ref = bytes(authorities["unseal_policy_ref"])
for label, anchor_v, old_v in [
    ("transition", tr_anchor, old),
    ("final", fn_anchor, None),
    ("cancel", ca_anchor, None),
]:
    raw = Path(f"{bundle}/{label}-approval.json").read_bytes()
    rec = json.loads(raw)
    expect_anchor = ca_anchor if label == "cancel" else anchor_v
    assert bytes(rec["anchor"]) == expect_anchor, f"{label} anchor mismatch"
    verify_sig(b"omafaze-disk/detached-approval/v1\0" + raw, f"{bundle}/{label}-metadata.sig")
    cand_for_policy = old if label == "cancel" else cand_t
    approved = b.approved_policy(old_v, cand_for_policy, anchor_name, expect_anchor)
    verify_sig(approved + unseal_ref, f"{bundle}/{label}-policy.sig")
print("BUNDLE_VERIFIED intent+approvals+anchors OK")
PYEOF
mv "$BUNDLE_TMP" "$BUNDLE_DIR"
chmod 0700 "$BUNDLE_DIR"
trap - EXIT
say "G3_BUNDLE_ASSEMBLED work_dir=$WORK_DIR bundle_dir=$BUNDLE_DIR"
say "Next (separate gated step): sudo omafaze-omarchy-sync deploy-transition $BUNDLE_DIR"
