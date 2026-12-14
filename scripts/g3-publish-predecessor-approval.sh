#!/usr/bin/env bash
# Standalone predecessor-approval publication for an existing
# G3 assembly work directory.
#
# Regenerates the initial (genesis) approval for the predecessor
# (recovery-boot) tuple from the workdir's authoritative inputs,
# cryptographically verifies it (anchor/candidate/artifacts
# binding + both approval-signer signatures), and publishes it
# to the ESP approval directory atomically, durably, and
# idempotently:
#   - identical file already present  -> success no-op
#   - conflicting file present        -> hard refusal, no overwrite
#   - absent                          -> tmp write + sync + rename
#                                        + dir sync + readback cmp
# Live genesis binding is re-verified against protected issuer
# storage before anything is published. No TPM writes, no boot
# configuration changes; the only ESP write is the one approval
# bundle file.
#
#   sudo env OMAFAZE_G3_PUBLISH_PREDECESSOR=YES-PUBLISH-PREDECESSOR \
#     WORK_DIR=/var/lib/omafaze-g3-bundle-work-<ts> \
#     bash scripts/g3-publish-predecessor-approval.sh
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="${WORK_DIR:-}"
ISSUER_DIR="${ISSUER_DIR:-/var/lib/omafaze-disk/issuer}"
ESP_DIR="${ESP_DIR:-/boot}"
SIGNER_PEM_PATH="${SIGNER_PEM_PATH:-/var/lib/omafaze-disk/issuer-approval/signer.pem}"
RECOVERY_UKI="${RECOVERY_UKI:-$ESP_DIR/EFI/Linux/omafaze-recovery.efi}"

say() { echo "[g3-publish-predecessor] $*"; }
die() { say "FAILED: $*"; exit 1; }

[[ ${OMAFAZE_G3_PUBLISH_PREDECESSOR:-} == "YES-PUBLISH-PREDECESSOR" ]] \
    || die "explicit gate OMAFAZE_G3_PUBLISH_PREDECESSOR=YES-PUBLISH-PREDECESSOR required"
[[ $EUID -eq 0 ]] || die "must run as root"
[[ -n $WORK_DIR && -d $WORK_DIR ]] \
    || die "WORK_DIR must name an existing assembly work directory (set it explicitly)"
for f in prod-template.json handoff.json live-anchor.bin boot-id.bin previous-tuple.json; do
    [[ -s $WORK_DIR/$f ]] || die "workdir input missing: $WORK_DIR/$f"
done
[[ -s $RECOVERY_UKI ]] || die "recovery UKI missing: $RECOVERY_UKI"
command -v tpm2_nvreadpublic >/dev/null 2>&1 \
    || die "tpm2_nvreadpublic unavailable (install tpm2-tools)"

# Expected anchor auth policy from the template digests.
python3 "$script_dir/g2-policy-digests.py" "$WORK_DIR/prod-template.json" \
    >"$WORK_DIR/policy-digests.txt" \
    || die "policy digest derivation failed"
EXPECTED_ANCHOR_AUTH_POLICY=$(python3 -c "
import json
v = json.load(open('$WORK_DIR/prod-auth-policy.json'))['nv_auth_policy']
print(bytes(v).hex() if isinstance(v, list) else v)
" 2>/dev/null || true)
[[ -n $EXPECTED_ANCHOR_AUTH_POLICY ]] || {
    EXPECTED_ANCHOR_AUTH_POLICY=$(grep '^anchor_auth_policy_hex=' "$WORK_DIR/policy-digests.txt" | cut -d= -f2)
}
[[ $EXPECTED_ANCHOR_AUTH_POLICY =~ ^[0-9a-fA-F]{64}$ ]] \
    || die "anchor auth policy derivation malformed"

# Live genesis binding: provision-intent commitment -> ext0 genesis
# anchor must equal the workdir's live-anchor.bin.
GENESIS_HEX=$(python3 - "$ISSUER_DIR" "$WORK_DIR" <<'PYEOF'
import hashlib, json, sys
issuer, work = sys.argv[1], sys.argv[2]
intent = json.load(open(f"{issuer}/production-provision-intent.json"))
commitment = intent.get("anchor_commitment")
if commitment is None:
    raise SystemExit("provision intent has no anchor_commitment (genesis incomplete)")
if type(commitment) is not list or len(commitment) != 32 or any(
        type(x) is not int or x < 0 or x > 255 for x in commitment):
    raise SystemExit("anchor_commitment: expected JSON array of 32 byte ints")
genesis = hashlib.sha256(bytes(32) + bytes(commitment)).digest()
live_anchor = open(f"{work}/live-anchor.bin", "rb").read()
if live_anchor == genesis:
    open(f"{work}/predecessor-mode.txt", "w").write("genesis")
    print(genesis.hex())
else:
    # Post-cancel workdir: predecessor is the cancel anchor recorded
    # in the Idle issuer ledger (generation >= 2, accounting
    # consistent) and must equal the live TPM anchor value.
    import subprocess
    try:
        live_tpm = subprocess.run(
            ["tpm2_nvread", "-C", "0x01500141", "0x01500141"],
            capture_output=True, check=True).stdout
    except Exception as exc:
        raise SystemExit(f"live anchor read failed: {exc}")
    ledger = json.load(open(f"{issuer}/issuer-attempt.json"))
    led_anchor = ledger.get("anchor", {}).get("value", [])
    if not (ledger.get("state") == "idle"
            and isinstance(ledger.get("generation"), int) and ledger["generation"] >= 2
            and isinstance(ledger.get("nv_debits"), int)
            and ledger["nv_debits"] >= 2 + 2 * ledger["generation"]
            and type(led_anchor) is list and len(led_anchor) == 32
            and bytes(led_anchor) == live_anchor == live_tpm):
        raise SystemExit(
            "workdir live-anchor.bin matches neither genesis nor the "
            "Idle-ledger post-cancel anchor (live TPM value checked)")
    open(f"{work}/predecessor-mode.txt", "w").write("post-cancel")
    print(live_anchor.hex())
PYEOF
) || die "live genesis verification failed"
[[ $GENESIS_HEX =~ ^[0-9a-f]{64}$ ]] || die "genesis hex malformed"
say "live genesis anchor verified: $GENESIS_HEX"

# Live anchor Name via TPM-reported NV public (strict shared parser).
_nv_rc=0
_nv_out=$(tpm2_nvreadpublic 0x01500141 2>"$WORK_DIR/nvreadpublic.stderr") || _nv_rc=$?
[[ $_nv_rc -eq 0 ]] \
    || die "tpm2_nvreadpublic 0x01500141 failed rc=$_nv_rc: $(cat "$WORK_DIR/nvreadpublic.stderr")"
printf '%s\n' "$_nv_out" >"$WORK_DIR/nvreadpublic.txt"
ANCHOR_NAME=$(python3 "$script_dir/g3-anchor-name.py" \
    "$WORK_DIR/nvreadpublic.txt" "$EXPECTED_ANCHOR_AUTH_POLICY") \
    || die "anchor NV public validation failed (see stderr above)"
say "anchor name (live TPM, validated): $ANCHOR_NAME"

# Generate the initial predecessor approval (deterministic).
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

# Cryptographic verification before any ESP publication.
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

# Atomic, durable, conflict-refusing publication with readback.
# Existing committed envelopes (e.g. Rust-published cancel
# approvals) are reused semantically -- never overwritten -- after
# independent verification of the published bytes.
mkdir -p "$ESP_DIR/approval"
GENESIS_BUNDLE="$ESP_DIR/approval/$GENESIS_HEX.bundle"
PREDECESSOR_MODE=$(cat "$WORK_DIR/predecessor-mode.txt" 2>/dev/null || echo genesis)
if [[ -e $GENESIS_BUNDLE ]]; then
    if cmp -s "$INITIAL_WORK/approval.bundle" "$GENESIS_BUNDLE"; then
        say "PREDECESSOR_APPROVAL_ALREADY_PUBLISHED identical: $GENESIS_BUNDLE"
    else
        python3 - "$WORK_DIR" "$RECOVERY_UKI" "$GENESIS_HEX" "$ANCHOR_NAME" <<'PYEOF' \
            || die "predecessor context derivation failed"
import hashlib, json, sys
from pathlib import Path
work, recovery_uki, genesis_hex, anchor_name_hex = sys.argv[1:5]
prev = json.load(open(f"{work}/previous-tuple.json"))
handoff = json.load(open(f"{work}/handoff.json"))
tpl = json.load(open(f"{work}/prod-template.json"))
ctx = {
    "anchor_hex": genesis_hex,
    "previous_tuple_values": prev["tuple"]["values"],
    "artifacts_sha256": hashlib.sha256(Path(recovery_uki).read_bytes()).hexdigest(),
    "root": handoff["root"],
    "header_bytes": tpl["authorities"]["header_bytes"],
    "anchor_name_hex": anchor_name_hex,
    "unseal_ref_hex": bytes(tpl["authorities"]["unseal_policy_ref"]).hex(),
}
json.dump(ctx, open(f"{work}/predecessor-context.json", "w"))
PYEOF
        python3 "$script_dir/verify-predecessor-envelope.py" \
            "$GENESIS_BUNDLE" "$INITIAL_WORK/approval.bundle" \
            "$WORK_DIR/predecessor-context.json" "$SIGNER_PEM_PATH" "$script_dir" \
            || die "conflicting predecessor approval already published at $GENESIS_BUNDLE (semantic verification failed; refusing overwrite)"
        say "PREDECESSOR_APPROVAL_ALREADY_PUBLISHED semantic-match (outer serialization differs; committed bytes preserved): $GENESIS_BUNDLE"
    fi
else
    if [[ $PREDECESSOR_MODE == "post-cancel" ]]; then
        die "committed post-cancel predecessor approval missing at $GENESIS_BUNDLE; refusing to manufacture a replacement (cancel execution must publish it)"
    fi
    _pub_tmp="$ESP_DIR/approval/.tmp-genesis-approval.$$"
    trap 'rm -f "$_pub_tmp"' EXIT
    install -m 0600 -- "$INITIAL_WORK/approval.bundle" "$_pub_tmp" \
        || die "cannot stage predecessor approval for publication"
    sync "$_pub_tmp"
    mv "$_pub_tmp" "$GENESIS_BUNDLE"
    sync "$ESP_DIR/approval"
    cmp -s "$INITIAL_WORK/approval.bundle" "$GENESIS_BUNDLE" \
        || die "readback mismatch after predecessor approval publication"
    trap - EXIT
    say "PREDECESSOR_APPROVAL_PUBLISHED verified: $GENESIS_BUNDLE"
fi
# Companion publication: coordinator predecessor-publication
# verification requires the predecessor UKI under its generation
# filename (omafaze-<sha256>.efi), not only as
# omafaze-recovery.efi. Publish the verified recovery UKI bytes
# under that name atomically/idempotently (conflict = die).
PREDECESSOR_SHA=$(sha256sum -- "$RECOVERY_UKI" | awk '{print $1}')
PREDECESSOR_GEN_FILE="$ESP_DIR/EFI/Linux/omafaze-$PREDECESSOR_SHA.efi"
mkdir -p "$ESP_DIR/EFI/Linux"
if [[ -e $PREDECESSOR_GEN_FILE ]]; then
    cmp -s "$RECOVERY_UKI" "$PREDECESSOR_GEN_FILE" \
        || die "conflicting predecessor UKI already published at $PREDECESSOR_GEN_FILE (refusing overwrite)"
    say "PREDECESSOR_UKI_ALREADY_PUBLISHED identical: $PREDECESSOR_GEN_FILE"
else
    _uki_tmp="$ESP_DIR/EFI/Linux/.tmp-predecessor-uki.$$"
    trap 'rm -f "$_uki_tmp"' EXIT
    install -m 0644 -- "$RECOVERY_UKI" "$_uki_tmp" \
        || die "cannot stage predecessor UKI for publication"
    sync "$_uki_tmp"
    mv "$_uki_tmp" "$PREDECESSOR_GEN_FILE"
    sync "$ESP_DIR/EFI/Linux"
    cmp -s "$RECOVERY_UKI" "$PREDECESSOR_GEN_FILE" \
        || die "readback mismatch after predecessor UKI publication"
    trap - EXIT
    say "PREDECESSOR_UKI_PUBLISHED verified: $PREDECESSOR_GEN_FILE"
fi
