#!/usr/bin/env bash
# G2 production provisioning workflow (Gate 8 Stage 2).
#
# Consolidated, fail-closed operator sequence for production issuer
# provisioning. STOPS at the first failed gate with the durable
# state identified; every step is resumable by re-running this
# same command (intents/adoptions in the Rust issuer make each
# boundary idempotent). No LUKS, ESP, firmware, or boot-default
# mutation is performed by this script.
#
#   sudo env G2_VERIFY_SLOT0=YES-VERIFY-SLOT0 \
#     OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP \
#     OMAFAZE_PRODUCTION_PROVISION=YES-PROVISION-PRODUCTION-ISSUER \
#     G2_APPROVAL_SIGNER_NAME=<64-hex> G2_UNSEAL_POLICY_REF=<64-hex> \
#     bash scripts/g2-provision-production.sh
#
# G2_APPROVAL_SIGNER_NAME / G2_UNSEAL_POLICY_REF are the operator's
# approval-material digests bound into the enrollment template
# (see docs/G2_PROVISIONING_PLAN.md); the script stops resumably
# before template generation if they are unset.
#
# G2_DRY_RUN=1 performs provenance + gates + collision/state
# classification and prints the exact planned mutations without
# executing any coordinator mutation (slot-0 prompt skipped).
#
# Provenance: the coordinator binary SHA-256 must equal
# EXPECTED_COORDINATOR_SHA256 (default: pinned release build from
# src@3fbfe8b; src/ is verified unchanged since that commit when
# git metadata is available). Debug-path binaries are refused
# outside G2_TEST_MODE=1 (isolated-test harness use only).
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
# shellcheck source=lib-efivar-db.sh
source "$script_dir/lib-efivar-db.sh" 2>/dev/null || {
    echo "FAILED: lib-efivar-db.sh not found beside script" >&2; exit 1; }

EXPECTED_COORDINATOR_SHA256="${EXPECTED_COORDINATOR_SHA256:-fbba456668f663255f0730e1066dc5327b23df072275de8f2572a9f5f4d1ad83}"
SRC_BASELINE_COMMIT="3fbfe8b"
DRY_RUN="${G2_DRY_RUN:-0}"
TEST_MODE="${G2_TEST_MODE:-0}"
OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g2-provision-$(date +%Y%m%d%H%M%S)}"
ISSUER_DIR="${ISSUER_DIR:-/var/lib/omafaze-disk/issuer}"
ESP_DIR="${ESP_DIR:-/boot}"
EXPECTED_LUKS_UUID="${EXPECTED_LUKS_UUID:-2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab}"
EXPECTED_LOADER_CONF_SHA256="${EXPECTED_LOADER_CONF_SHA256:-2e2fd891eea0bc9fc62f4440a153ac79e8486062e1ead39047d700650fa7c9bd}"
EXPECTED_NV_BASELINE_CSV="${EXPECTED_NV_BASELINE_CSV-0x01410001,0x01410002,0x01410003,0x01410005,0x0160c013,0x01800100,0x01810008,0x01820002,0x01820003,0x01880001,0x01880002,0x01880011,0x0197b6f9,0x01c00002,0x01c0000a,0x01c00016,0x01c00100,0x01c00101,0x01c10102,0x01c10104,0x01c10106,0x01c101c0,0x01d10200,0x01d10201,0x01d10202}"
EXPECTED_PERSISTENT_BASELINE_CSV="${EXPECTED_PERSISTENT_BASELINE_CSV-0x81000001,0x81000002,0x81000009,0x81010001,0x81800000,0x81800001}"
PROD_ANCHOR_INDEX="0x01500141"
PROD_WITNESS_INDEX="0x01500142"
PROD_WRITER_HANDLE="0x81000141"
PROD_DELETE_HANDLE="0x81000142"
# Coordinator CLI parses handles as decimal u32 (no 0x prefix).
PROD_WRITER_HANDLE_DEC=$((PROD_WRITER_HANDLE))
PROD_DELETE_HANDLE_DEC=$((PROD_DELETE_HANDLE))

mkdir -p -- "$OUT_DIR" && chmod 0700 "$OUT_DIR" \
    || { echo "FAILED: cannot create OUT_DIR=$OUT_DIR" >&2; exit 1; }
mkdir -p -- "$OUT_DIR/raw"
LOG="$OUT_DIR/provision.log"
say() { echo "$*" | tee -a "$LOG"; }
die() { say "FAILED: $*"; say "STOP: provisioning halted at the boundary above; on-disk intents/ledger (if any) describe the resumable state. Re-run this same command to resume after correcting the cause. No cleanup or deletion was performed by this script."; exit 1; }

say "g2_provision_production=1 dry_run=$DRY_RUN test_mode=$TEST_MODE"
say "out_dir=$OUT_DIR issuer_dir=$ISSUER_DIR"

[[ $EUID -eq 0 ]] || die "must run as root"
for tool in tpm2_getcap tpm2_pcrread tpm2_readpublic cryptsetup lsblk python3 openssl sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool missing: $tool"
done

# ---------- 1. executable provenance ----------
section() { say ""; say "== $* =="; }
section "1. release executable provenance"
coord_bin="${OMAFAZE_COORDINATOR_BIN:-}"
if [[ -z $coord_bin ]]; then
    for cand in "$repo_root/target/release/omafaze-coordinator" "/usr/bin/omafaze-coordinator" "$(command -v omafaze-coordinator || true)"; do
        if [[ -n $cand && -x $cand ]]; then coord_bin="$cand"; break; fi
    done
fi
[[ -n $coord_bin && -x $coord_bin ]] || die "omafaze-coordinator binary not found (set OMAFAZE_COORDINATOR_BIN; build: cargo build --release --locked --features production-issuer,tss-esapi --bin omafaze-coordinator)"
if [[ $TEST_MODE != "1" && $coord_bin == *"/target/debug/"* ]]; then
    die "refusing debug-build coordinator outside G2_TEST_MODE=1: $coord_bin"
fi
coord_sha=$(sha256sum -- "$coord_bin" | awk '{print $1}')
say "coordinator=$coord_bin sha256=$coord_sha expected=$EXPECTED_COORDINATOR_SHA256"
[[ $coord_sha == "$EXPECTED_COORDINATOR_SHA256" ]] \
    || die "coordinator SHA-256 mismatch (provenance failure; rebuild release from reviewed source and update EXPECTED_COORDINATOR_SHA256 only after reviewing the new hash)"
coord_help=$("$coord_bin" --help 2>&1) || die "coordinator --help failed"
printf '%s' "$coord_help" | grep -q "provision-production-issuer" || die "coordinator lacks provision-production-issuer (wrong feature set?)"
if printf '%s' "$coord_help" | grep -qE "sign-writer-digest|physical-provision|provision-disposable-issuer"; then
    die "coordinator exposes fixture/physical commands (wrong feature set; production-issuer only)"
fi
say "coordinator feature surface: production commands only (verified)"
if [[ -d $repo_root/.git ]] && command -v git >/dev/null 2>&1; then
    if git -C "$repo_root" rev-parse --verify "$SRC_BASELINE_COMMIT^{commit}" >/dev/null 2>&1; then
        if [[ -n $(git -C "$repo_root" diff --name-only "$SRC_BASELINE_COMMIT" HEAD -- src/ Cargo.toml Cargo.lock 2>/dev/null) ]]; then
            die "Rust sources changed since pinned binary build ($SRC_BASELINE_COMMIT); rebuild release and re-pin EXPECTED_COORDINATOR_SHA256"
        fi
        say "source provenance: src/ unchanged since $SRC_BASELINE_COMMIT (binary build commit)"
    else
        say "NOTE: git baseline $SRC_BASELINE_COMMIT unavailable; relying on binary SHA-256 pin only"
    fi
fi

# ---------- 2. authorization gates (this shell only) ----------
section "2. authorization gates"
[[ ${OMAFAZE_PRODUCTION_PROVISION:-} == "YES-PROVISION-PRODUCTION-ISSUER" ]] \
    || die "OMAFAZE_PRODUCTION_PROVISION gate not set to YES-PROVISION-PRODUCTION-ISSUER in this shell"
backup_ok=no
if [[ ${OMAFAZE_ACCEPT_NO_BACKUP_RISK:-} == "YES-ACCEPT-NO-CURRENT-BACKUP" ]]; then
    say "backup gate: explicit risk acceptance in THIS shell"
    backup_ok=yes
elif [[ -n ${GATE7_BACKUP_VERIFIED_DIR:-} && -s ${GATE7_BACKUP_VERIFIED_DIR}/manifest.txt ]] \
    && grep -qx "structure_match=yes" "${GATE7_BACKUP_VERIFIED_DIR}/manifest.txt" \
    && grep -qx "drill_attested=yes" "${GATE7_BACKUP_VERIFIED_DIR}/manifest.txt"; then
    say "backup gate: verified drill manifest in THIS shell env"
    backup_ok=yes
fi
[[ $backup_ok == "yes" ]] || die "backup gate unsatisfied in this shell (set OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP or GATE7_BACKUP_VERIFIED_DIR with a verified drill manifest)"

# LUKS device + pre-state capture (also used for slot-0 + post-compare)
luks_row=$(lsblk -nro UUID,NAME,FSTYPE 2>>"$LOG" | awk '$3=="crypto_LUKS"{print; exit}')
luks_uuid=$(printf '%s' "$luks_row" | awk '{print $1}')
luks_part=$(printf '%s' "$luks_row" | awk '{print $2}')
[[ $luks_uuid == "$EXPECTED_LUKS_UUID" && -n $luks_part ]] \
    || die "root LUKS UUID mismatch (found=${luks_uuid:-none} expected=$EXPECTED_LUKS_UUID)"
luks_dev="/dev/$luks_part"
say "luks_device=$luks_dev uuid=$luks_uuid"
cryptsetup luksDump --dump-json-metadata "$luks_dev" >"$OUT_DIR/pre-luks.json" 2>>"$LOG" \
    || die "cryptsetup luksDump failed (pre-state)"
[[ -s $OUT_DIR/pre-luks.json ]] || die "luksDump produced empty output"

if [[ $DRY_RUN == "1" ]]; then
    say "slot0 verification: SKIPPED (dry-run only; required for real provisioning)"
elif [[ ${G2_VERIFY_SLOT0:-} == "YES-VERIFY-SLOT0" ]]; then
    say "slot0 verification: RUNNING interactive test-passphrase (type slot-0 passphrase)"
    cryptsetup open --test-passphrase --key-slot 0 "$luks_dev" g2-prov-slot0 >>"$LOG" 2>&1 \
        || die "slot-0 passphrase verification failed"
    say "slot0 verification: PASS"
else
    die "slot-0 verification not authorized in this shell (set G2_VERIFY_SLOT0=YES-VERIFY-SLOT0 and run interactively)"
fi

# SecureBoot/SetupMode gates (allowlisted efivars, mirrors Rust issuer)
read_efivar_byte() {
    local name="$1" f guid v first="" found=0
    for f in "$EFIVARS_DIR/$name"-*; do
        [[ -f $f ]] || continue
        guid="${f##*/}"; guid="${guid#"$name"-}"
        guid=$(printf '%s' "$guid" | tr '[:upper:]' '[:lower:]')
        if [[ $guid == "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d" ]]; then :;
        elif [[ $guid == "8be4df61-93ca-11d2-aa0d-00e098032b8c" ]] && efivar_db_insyde_trusted; then :;
        else echo "efivar $name unallowlisted GUID $guid" >&2; return 1; fi
        v=$(tail -c +5 -- "$f" | od -An -tu1 | head -n1 | tr -d ' ')
        found=1
        if [[ -z $first ]]; then first="$v";
        elif [[ $first != "$v" ]]; then echo "efivar $name copies disagree" >&2; return 1; fi
    done
    [[ $found -eq 1 && -n $first ]] || return 1
    printf '%s' "$first"
}
sb=$(read_efivar_byte SecureBoot 2>>"$LOG") || die "SecureBoot efivar unreadable/unallowlisted"
sm=$(read_efivar_byte SetupMode 2>>"$LOG") || die "SetupMode efivar unreadable/unallowlisted"
[[ $sb == "1" ]] || die "Secure Boot not enabled (SecureBoot=$sb)"
[[ $sm == "0" ]] || die "Setup Mode not disabled (SetupMode=$sm)"
say "SecureBoot=1 SetupMode=0 verified"

# ---------- 3. fresh collision / state classification ----------
section "3. collision and state classification"
nv_now=$(tpm2_getcap handles-nv-index 2>>"$LOG") || die "tpm2_getcap handles-nv-index failed"
pers_now=$(tpm2_getcap handles-persistent 2>>"$LOG") || die "tpm2_getcap handles-persistent failed"
printf '%s\n' "$nv_now" >"$OUT_DIR/raw/pre-handles-nv-index.txt"
printf '%s\n' "$pers_now" >"$OUT_DIR/raw/pre-handles-persistent.txt"
state_class=$(python3 - "$OUT_DIR/raw/pre-handles-nv-index.txt" "$OUT_DIR/raw/pre-handles-persistent.txt" \
    "$EXPECTED_NV_BASELINE_CSV" "$EXPECTED_PERSISTENT_BASELINE_CSV" \
    "$PROD_ANCHOR_INDEX" "$PROD_WITNESS_INDEX" "$PROD_WRITER_HANDLE" "$PROD_DELETE_HANDLE" \
    "$ISSUER_DIR" <<'PYEOF' 2>>"$LOG"
import os, re, sys
def parse(p):
    return {int(t, 16) for t in re.findall(r"0x[0-9a-fA-F]+", open(p).read())}
nv, pers = parse(sys.argv[1]), parse(sys.argv[2])
def csv(s): return {int(t, 16) for t in s.split(",") if t.strip()}
nv_base, pers_base = csv(sys.argv[3]), csv(sys.argv[4])
want_nv = {int(sys.argv[5], 16), int(sys.argv[6], 16)}
want_pers = {int(sys.argv[7], 16), int(sys.argv[8], 16)}
issuer = sys.argv[9]
extra_nv = nv - nv_base - want_nv
extra_pers = pers - pers_base - want_pers
if extra_nv or extra_pers:
    print(f"DRIFT extra_nv={[hex(v) for v in sorted(extra_nv)]} extra_pers={[hex(v) for v in sorted(extra_pers)]}")
    sys.exit(1)
ledger = os.path.isfile(os.path.join(issuer, "issuer-attempt.json"))
present_nv = nv & want_nv
present_pers = pers & want_pers
if ledger:
    print("PROVISIONED")
elif present_nv or present_pers or os.path.isdir(issuer):
    print(f"PARTIAL present_nv={[hex(v) for v in sorted(present_nv)]} present_pers={[hex(v) for v in sorted(present_pers)]} issuer_dir={os.path.isdir(issuer)}")
else:
    print("FRESH")
PYEOF
) || die "inventory drift or parse failure (unexpected NV/persistent objects beyond baseline+proposed; investigate before provisioning)"
say "state_classification=$state_class"

loader_conf="$ESP_DIR/loader/loader.conf"
lc_pre=""
if [[ -f $loader_conf ]]; then
    lc_pre=$(sha256sum -- "$loader_conf" | awk '{print $1}')
    say "loader.conf sha256(pre)=$lc_pre"
    [[ $lc_pre == "$EXPECTED_LOADER_CONF_SHA256" ]] || die "loader.conf hash differs from G0R pin"
    printf '%s\n' "$lc_pre" >"$OUT_DIR/pre-loader-conf.sha256"
    (cd "$ESP_DIR/loader/entries" && sha256sum -- *.conf 2>/dev/null || true) >"$OUT_DIR/pre-entries.sha256"
else
    die "loader.conf missing at $loader_conf"
fi

# ---------- planned mutations summary ----------
section "planned mutations (no LUKS/ESP/firmware/boot-default changes)"
say "1. create/adopt persistent writer 0x81000141 (RSA-2048) + delete 0x81000142 (RSA-3072)"
say "2. generate template (anchor 0x01500141, witness 0x01500142) from TPM signer Names"
say "3. define anchor+witness NV indices (32B extend-only) and genesis both (expected debits: 2)"
say "4. verify ledger generation=0 debits=2, inventories baseline+2 (NV 27 / persistent 8 on Gate 8 host), LUKS/ESP unchanged"
if [[ $DRY_RUN == "1" ]]; then
    say "DRY_RUN: no coordinator mutations executed."
    say "G2_PROVISION_DRY_RUN_OK state=$state_class out_dir=$OUT_DIR"
    exit 0
fi

coord_env=(env)
if [[ $TEST_MODE != "1" ]]; then
    coord_env+=( -u OMAFAZE_TEST_TCTI )
fi
coord_env+=( OMAFAZE_PRODUCTION_PROVISION=YES-PROVISION-PRODUCTION-ISSUER )
run_coord() { # label, outfile, args... (no pipeline: die stays in main shell)
    local label="$1" outfile="$2"; shift 2
    say "coordinator: $label"
    local rc=0
    "${coord_env[@]}" "$coord_bin" "$@" >"$outfile" 2>&1 || rc=$?
    cat "$outfile" | tee -a "$LOG"
    [[ $rc -eq 0 ]] || die "coordinator $label failed rc=$rc (durable intents describe resumable state; re-run this script to resume)"
}

# ---------- 4. signer keys ----------
section "4. production signer keys (create-or-adopt)"
keys_out="$OUT_DIR/create-keys.log"
run_coord "create-production-signer-keys" "$keys_out" create-production-signer-keys \
    --issuer-dir "$ISSUER_DIR" \
    --writer-handle "$PROD_WRITER_HANDLE_DEC" \
    --delete-handle "$PROD_DELETE_HANDLE_DEC"
writer_name=$(grep -oE 'PRODUCTION_WRITER_CREATED handle=0x[0-9a-f]+ name=[0-9a-f]{64}' "$keys_out" | head -n1 | sed -E 's/.*name=//')
delete_name=$(grep -oE 'PRODUCTION_DELETE_CREATED handle=0x[0-9a-f]+ name=[0-9a-f]{64}' "$keys_out" | head -n1 | sed -E 's/.*name=//')
[[ $writer_name =~ ^[0-9a-f]{64}$ && $delete_name =~ ^[0-9a-f]{64}$ ]] \
    || die "could not parse signer Names from create-keys output"
say "writer_name=$writer_name delete_name=$delete_name"

# ---------- 5. template ----------
section "5. production template generation and independent verification"
[[ -n ${G2_APPROVAL_SIGNER_NAME:-} && -n ${G2_UNSEAL_POLICY_REF:-} ]] \
    || die "G2_APPROVAL_SIGNER_NAME and G2_UNSEAL_POLICY_REF (64-hex each) must be supplied in this shell (signer keys already created/adopted; re-run after setting them)"
header_bytes=$(python3 - "$OUT_DIR/pre-luks.json" <<'PYEOF' 2>>"$LOG"
import json, sys
d = json.load(open(sys.argv[1]))
try:
    off = int(d["config"]["segments"]["0"]["offset"])
except Exception:
    # segments may be a list in some cryptsetup versions
    try:
        off = int(d["config"]["segments"][0]["offset"])
    except Exception:
        sys.exit(1)
hb = off * 512
if not (4096 <= hb <= 64 * 1024 * 1024):
    sys.exit(1)
print(hb)
PYEOF
) || die "could not derive LUKS header_bytes from luksDump segments offset"
say "header_bytes=$header_bytes (derived from LUKS segments.0.offset)"
template="$OUT_DIR/production-template.json"
python3 "$script_dir/g2-production-template.py" \
    --writer-name "$writer_name" --delete-name "$delete_name" \
    --approval-signer-name "$G2_APPROVAL_SIGNER_NAME" \
    --unseal-policy-ref "$G2_UNSEAL_POLICY_REF" \
    --header-bytes "$header_bytes" --out "$template" >>"$LOG" 2>&1 \
    || die "template generation failed"
python3 - "$template" "$writer_name" "$delete_name" <<'PYEOF' >>"$LOG" 2>&1 || die "template independent verification failed"
import json, sys
t = json.load(open(sys.argv[1]))
def hx(v): return bytes(v).hex()
assert t["anchor_index"] == 0x01500141 and t["witness_index"] == 0x01500142, "indices"
assert t["writer_handle"] == 0x81000141 and t["delete_handle"] == 0x81000142, "handles"
ap, wp = t["authorities"]["anchor_policy"], t["witness_policy"]
assert hx(ap["writer_signer"]) == sys.argv[2] and hx(ap["delete_signer"]) == sys.argv[3], "anchor signer names"
assert hx(wp["writer_signer"]) == sys.argv[2] and hx(wp["delete_signer"]) == sys.argv[3], "witness signer names"
refs = [tuple(ap[k]) for k in ("genesis_ref","write_policy_ref","grant_ref","delete_ref")] + \
       [tuple(wp[k]) for k in ("genesis_ref","write_policy_ref","grant_ref","delete_ref")]
assert len(set(refs)) == 8 and all(any(r) for r in refs), "policy refs distinct/nonzero"
assert ap["writer_signer"] == wp["writer_signer"] and ap["delete_signer"] == wp["delete_signer"], "shared signers"
for k in ("genesis_ref","write_policy_ref","grant_ref","delete_ref"):
    assert ap[k] != wp[k], f"anchor/witness {k} must differ"
assert t["authorities"]["header_bytes"] > 0
print("template independent verification: PASS")
PYEOF
say "template_sha256=$(sha256sum -- "$template" | awk '{print $1}')"

# ---------- 6. provision ----------
section "6. production provisioning (genesis; resumable)"
prov_out="$OUT_DIR/provision-output.log"
run_coord "provision-production-issuer" "$prov_out" provision-production-issuer \
    --issuer-dir "$ISSUER_DIR" --enrollment "$template"
grep -qE "PRODUCTION_ISSUER_(ALREADY_)?PROVISIONED" "$prov_out" \
    || die "provision output missing expected marker (see $prov_out)"

# ---------- 7. final verification ----------
section "7. final verification"
ledger="$ISSUER_DIR/issuer-attempt.json"
intent="$ISSUER_DIR/production-provision-intent.json"
enroll="$ISSUER_DIR/issuer-enrollment.json"
for f in "$ledger" "$intent" "$enroll"; do
    [[ -s $f ]] || die "expected issuer artifact missing: $f"
done
python3 - "$ledger" "$intent" "$enroll" "$EXPECTED_NV_BASELINE_CSV" <<'PYEOF' >>"$LOG" 2>&1 || die "ledger/intent/enrollment verification failed"
import hashlib, json, sys
ledger = json.load(open(sys.argv[1]))
intent = json.load(open(sys.argv[2]))
enroll = json.load(open(sys.argv[3]))
assert ledger.get("state") == "idle", f"ledger state={ledger.get('state')}"
assert ledger.get("generation") == 0, f"generation={ledger.get('generation')}"
assert ledger.get("nv_debits") == 2, f"nv_debits={ledger.get('nv_debits')}"
assert intent["nv_debits"] == 2 and intent["anchor_genesis_done"] and intent["witness_genesis_done"] and intent["complete"], "intent genesis incomplete"
def ext0(c): return hashlib.sha256(bytes(32) + bytes(c)).digest()
def hv(x): return bytes(x)
assert hv(ledger["anchor"]["value"]) == ext0(intent["anchor_commitment"]), "anchor != extended genesis commitment"
assert hv(ledger["witness"]["value"]) == ext0(intent["witness_commitment"]), "witness != extended genesis commitment"
print("ledger/intent verification: PASS (idle, generation=0, debits=2, genesis values match commitments)")
PYEOF

# Idempotent Rust-side verification: enrollment fingerprint + live anchors.
run_coord "provision-production-issuer (verify/already-provisioned)" "$OUT_DIR/verify-output.log" provision-production-issuer \
    --issuer-dir "$ISSUER_DIR" --enrollment "$template"
grep -q "PRODUCTION_ISSUER_ALREADY_PROVISIONED" "$OUT_DIR/verify-output.log" \
    || die "post-provision verification rerun did not report already-provisioned"

nv_post=$(tpm2_getcap handles-nv-index 2>>"$LOG") || die "post handles-nv-index failed"
pers_post=$(tpm2_getcap handles-persistent 2>>"$LOG") || die "post handles-persistent failed"
printf '%s\n' "$nv_post" >"$OUT_DIR/raw/post-handles-nv-index.txt"
printf '%s\n' "$pers_post" >"$OUT_DIR/raw/post-handles-persistent.txt"
python3 - "$OUT_DIR/raw/post-handles-nv-index.txt" "$OUT_DIR/raw/post-handles-persistent.txt" \
    "$EXPECTED_NV_BASELINE_CSV" "$EXPECTED_PERSISTENT_BASELINE_CSV" \
    "$PROD_ANCHOR_INDEX" "$PROD_WITNESS_INDEX" "$PROD_WRITER_HANDLE" "$PROD_DELETE_HANDLE" \
    <<'PYEOF' >>"$LOG" 2>&1 || die "post-provision inventory mismatch"
import re, sys
def parse(p): return {int(t, 16) for t in re.findall(r"0x[0-9a-fA-F]+", open(p).read())}
def csv(s): return {int(t, 16) for t in s.split(",") if t.strip()}
nv, pers = parse(sys.argv[1]), parse(sys.argv[2])
want_nv = csv(sys.argv[3]) | {int(sys.argv[5], 16), int(sys.argv[6], 16)}
want_pers = csv(sys.argv[4]) | {int(sys.argv[7], 16), int(sys.argv[8], 16)}
assert nv == want_nv, f"NV inventory mismatch missing={sorted(want_nv-nv)} extra={sorted(nv-want_nv)}"
assert pers == want_pers, f"persistent inventory mismatch missing={sorted(want_pers-pers)} extra={sorted(pers-want_pers)}"
print(f"post inventory: NV={len(nv)} persistent={len(pers)} (exactly baseline + 2 + 2)")
PYEOF

# Public Names match TPM readpublic.
for pair in "writer:$PROD_WRITER_HANDLE:$writer_name" "delete:$PROD_DELETE_HANDLE:$delete_name"; do
    IFS=: read -r label handle want_name <<<"$pair"
    got=$(tpm2_readpublic -c "$handle" 2>>"$LOG" | grep -E "^name:" | awk '{print $2}') \
        || die "tpm2_readpublic failed for $label handle $handle"
    # tpm2_readpublic prints "name: 0x000b<64-hex-digest>" (alg prefix 000b).
    got_hex="${got#0x}"; got_hex=$(printf '%s' "$got_hex" | tr '[:upper:]' '[:lower:]')
    got_digest="${got_hex:4}"
    [[ $got_digest == "$want_name" ]] || die "$label Name mismatch (readpublic=$got want digest=$want_name)"
    say "$label Name verified against TPM readpublic"
done

# LUKS + ESP unchanged.
cryptsetup luksDump --dump-json-metadata "$luks_dev" >"$OUT_DIR/post-luks.json" 2>>"$LOG" \
    || die "post luksDump failed"
python3 - "$OUT_DIR/pre-luks.json" "$OUT_DIR/post-luks.json" <<'PYEOF' >>"$LOG" 2>&1 || die "LUKS slots/tokens changed during provisioning"
import json, sys
a = json.load(open(sys.argv[1])); b = json.load(open(sys.argv[2]))
for k in ("keyslots", "tokens"):
    assert a.get(k) == b.get(k), f"LUKS {k} changed"
print("LUKS keyslots/tokens unchanged: PASS")
PYEOF
lc_post=$(sha256sum -- "$loader_conf" | awk '{print $1}')
[[ $lc_post == "$lc_pre" ]] || die "loader.conf changed during provisioning"
(cd "$ESP_DIR/loader/entries" && sha256sum -- *.conf 2>/dev/null || true) >"$OUT_DIR/post-entries.sha256"
if ! cmp -s "$OUT_DIR/pre-entries.sha256" "$OUT_DIR/post-entries.sha256"; then
    die "loader entries changed during provisioning"
fi
say "ESP loader.conf + entries unchanged: PASS"
if ls "$ISSUER_DIR"/*.tmp* >/dev/null 2>&1; then
    die "pending temporary artifacts remain in issuer dir"
fi
say "no pending issuer artifacts: PASS"

say "G2_PROVISIONING_COMPLETE_VERIFIED state=provisioned generation=0 nv_debits=2"
say "Next gates (separate approvals): return-to-default verification boot, enrollment (G3). No enrollment, LUKS, ESP, firmware, or boot-default change was performed by this script beyond the production TPM objects above."
say "evidence_dir=$OUT_DIR"
