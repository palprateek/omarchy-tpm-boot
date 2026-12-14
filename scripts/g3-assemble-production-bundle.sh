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
EXPECTED_DISK_SHA256="${EXPECTED_DISK_SHA256:-add02c956329f363b9af28ee41940ed3d3ec0dc8c7f7c2390e5b6320235fe509}"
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

mkdir -p -- "$WORK_DIR" "$BUNDLE_DIR" && chmod 0700 "$WORK_DIR" "$BUNDLE_DIR" \
    || die "cannot create work/bundle dirs"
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

# live-anchor.bin: genesis anchor value = ext0(genesis commitment)
intent = json.load(open(f"{issuer}/production-provision-intent.json"))
commitment = bytes.fromhex(intent["anchor_commitment"])
genesis_anchor = hashlib.sha256(bytes(32) + commitment).digest()
open(f"{work}/live-anchor.bin", "wb").write(genesis_anchor)

# boot-id.bin: current boot id raw bytes
boot_hex = open("/proc/sys/kernel/random/boot_id").read().strip().replace("-", "")
open(f"{work}/boot-id.bin", "wb").write(bytes.fromhex(boot_hex))

# handoff.json root binding: enrollment intent (slot, uuid) + LUKS
# header hash from read-only luksDump metadata.
enroll_intent = json.load(open(f"{issuer}/production-enroll-intent.json"))
enrollment = json.load(open(f"{bundle_dir}/enrollment.json"))
device = luks_device or enrollment.get("device") or enroll_intent.get("luks_device")
dump = json.loads(subprocess.run(
    ["cryptsetup", "luksDump", "--dump-json-metadata", device],
    capture_output=True, check=True, text=True).stdout)
header_bytes = int(dump["segments"]["0"]["offset"])
with open(device, "rb") as fh:
    header_sha = hashlib.sha256(fh.read(header_bytes)).digest()
root = {
    "uuid": list(bytes.fromhex(enrollment["root_uuid"].replace("-", ""))) \
        if isinstance(enrollment["root_uuid"], str) else list(enrollment["root_uuid"]),
    "slot": int(enroll_intent["slot"]),
    "header_sha256": list(header_sha),
}
boot_id = bytes.fromhex(boot_hex)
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

# anchor Name (34-byte hex) from the live NV public area.
if [[ -n ${ANCHOR_NAME:-} ]]; then
    say "anchor name: $ANCHOR_NAME (from ANCHOR_NAME env)"
elif command -v tpm2_nvreadpublic >/dev/null 2>&1; then
    tpm2_nvreadpublic -c 0x01500141 -o "$WORK_DIR/anchor-public.bin" >/dev/null 2>&1 \
        || die "tpm2_nvreadpublic for anchor failed"
    ANCHOR_NAME=$(python3 -c "
import hashlib, sys
pub = open('$WORK_DIR/anchor-public.bin','rb').read()
print((b'\x00\x0b' + hashlib.sha256(pub).digest()).hex())
")
else
    die "ANCHOR_NAME env unset and tpm2_nvreadpublic unavailable"
fi
[[ ${#ANCHOR_NAME} -eq 68 ]] || die "anchor Name derivation malformed"
say "anchor name: $ANCHOR_NAME"

# prod-auth-policy.json from the template digests.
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

say "running bundle builder (rollout)..."
SIGNER_PEM="${SIGNER_PEM:-$SIGNER_PEM_PATH}" \
python3 "$script_dir/native-production-bundle.py" rollout \
    --work-dir "$WORK_DIR" --bundle-dir "$BUNDLE_DIR" \
    --anchor-name "$ANCHOR_NAME" --anchor-index 0x01500141 \
    >>"$WORK_DIR/assemble.log" 2>&1 \
    || die "bundle builder rollout failed (see $WORK_DIR/assemble.log)"
say "running bundle builder (assemble validation)..."
SIGNER_PEM="${SIGNER_PEM:-$SIGNER_PEM_PATH}" \
python3 "$script_dir/native-production-bundle.py" assemble \
    --work-dir "$WORK_DIR" --bundle-dir "$BUNDLE_DIR" \
    --anchor-name "$ANCHOR_NAME" --anchor-index 0x01500141 \
    >>"$WORK_DIR/assemble.log" 2>&1 \
    || die "bundle assemble validation failed (see $WORK_DIR/assemble.log)"
say "G3_BUNDLE_ASSEMBLED work_dir=$WORK_DIR bundle_dir=$BUNDLE_DIR"
say "Next (separate gated step): sudo omafaze-omarchy-sync deploy-transition $BUNDLE_DIR"
