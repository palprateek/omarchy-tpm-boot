#!/usr/bin/env bash
# Gate 7 cleanup pre-deletion verification (READ-ONLY: no deletion,
# no NV writes, no evictions). Pins the exact post-C1/C2 terminal
# fixture state (generation 4, pending=0, writes 10, pinned anchor/
# witness/key Names, staged binary hash) and classifies live TPM
# presence into INTACT_READY_FOR_DELETE / ALREADY_DELETED /
# PARTIAL_KEYS_REMAINING / PARTIAL_DELETE_STOP / INCONSISTENT_STOP.
# Inventory equality (physical: 25 NV / 6 persistent) is recorded
# as handle-set equality only — it never proves pre-existing
# resource contents unchanged. Deletion itself is exclusively in
# gate7-cleanup-execute.sh behind its explicit gate.
#
# Physical mode: endpoint fixed device:/dev/tpmrm0, overrides
# rejected. OMAFAZE_PHASE_B_TEST_MODE=1 is the swtpm-only gate.
set -Eeuo pipefail
umask 077

TEST_MODE=0
if [ "${OMAFAZE_PHASE_B_TEST_MODE:-}" = "1" ]; then TEST_MODE=1;
elif [ -n "${OMAFAZE_PHASE_B_TEST_MODE:-}" ]; then
    echo "FAILED: OMAFAZE_PHASE_B_TEST_MODE must be unset or exactly 1" >&2; exit 1
fi
fail() { echo "FAILED: $1" >&2; exit 1; }

PHYSICAL_TCTI_FIXED="device:/dev/tpmrm0"

if [ "$TEST_MODE" -eq 1 ]; then
    [ -n "${PHYSICAL_TCTI:-}" ] || fail "test mode requires explicit PHYSICAL_TCTI"
    case "$PHYSICAL_TCTI" in swtpm:path=*) ;; *) fail "test mode PHYSICAL_TCTI must be swtpm:path=" ;; esac
    TCTI="$PHYSICAL_TCTI"
    [ -n "${GATE7_FIXTURE_DIR:-}" ] || fail "test mode requires GATE7_FIXTURE_DIR"
    for pin in EXPECTED_STAGED_SHA256 EXPECTED_LUKS_UUID EXPECTED_ANCHOR_CUR \
               EXPECTED_WITNESS_CUR EXPECTED_WRITER_NAME EXPECTED_DELETE_NAME \
               EXPECTED_GENERATION EXPECTED_WRITES; do
        [ -n "${!pin:-}" ] || fail "test mode requires $pin"
    done
else
    for var in PHYSICAL_TCTI GATE7_FIXTURE_DIR EXPECTED_STAGED_SHA256 EXPECTED_LUKS_UUID \
               EXPECTED_ANCHOR_CUR EXPECTED_WITNESS_CUR EXPECTED_WRITER_NAME \
               EXPECTED_DELETE_NAME EXPECTED_GENERATION EXPECTED_WRITES; do
        if [ -n "${!var:-}" ]; then fail "$var override rejected in physical mode"; fi
    done
    TCTI="$PHYSICAL_TCTI_FIXED"
    EXPECTED_STAGED_SHA256="5db9facf386628a977e191929214ff233cb12a0ff6244a32ff47bd6a00379364"
    EXPECTED_LUKS_UUID="a8eab599-ed0b-474f-aeba-254dab55b6d3"
    EXPECTED_ANCHOR_CUR="cc0b0fcc47d61e8bdd5705f8f539885fc40a65810d998a1b0f6a62cfc1fa2c27"
    EXPECTED_WITNESS_CUR="067a644d49cadf4015b1ff384547340563576d93f62383163404ab7a8474b8ba"
    EXPECTED_WRITER_NAME="dec52cbd9f881e653d0e5a4c8273f2e5ff166c2550179a65240acda1ce6ef6e6"
    EXPECTED_DELETE_NAME="9963342b480966b0fdf06b6cbaa70453b57d3c0ef3b0eebb7522e71af37998bd"
    EXPECTED_GENERATION="4"
    EXPECTED_WRITES="10"
fi

FIXTURE_DIR="${GATE7_FIXTURE_DIR:-/root/omafaze-physical-fixture}"
LUKS_FILE="$FIXTURE_DIR/disposable-luks.img"
STATE_FILE="$FIXTURE_DIR/physical-state.json"
SETUP_FILE="$FIXTURE_DIR/luks-setup.json"
STAGED="$FIXTURE_DIR/omafaze-coordinator"
ENV_CONFIRM="OMAFAZE_PHYSICAL_FIXTURE=DISPOSABLE-PHYSICAL-FIXTURE"
ANCHOR_INDEX="0x01500137"
WITNESS_INDEX="0x01500138"
WRITER_HANDLE="0x81000137"
DELETE_HANDLE="0x81000138"
EVIDENCE_DIR=""

on_err() {
    local rc=$?
    trap - ERR
    echo "FAILED: unhandled shell error line=${BASH_LINENO[0]:-unknown} status=$rc evidence_dir=${EVIDENCE_DIR:-none}" >&2
    exit "$rc"
}
on_interrupt() {
    local sig=$1
    trap - INT TERM ERR
    echo "FAILED: operator interruption ($sig); evidence preserved in ${EVIDENCE_DIR:-none}; no retry performed" >&2
    exit 130
}
trap on_err ERR

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else
    sudo -v || fail "sudo authentication failed"
    SUDO="sudo -n"
fi
trap 'on_interrupt INT' INT
trap 'on_interrupt TERM' TERM
# shellcheck disable=SC2086
run_sudo() { timeout 60 $SUDO "$@"; }

validate_directory() {
    local path=$1 label=$2 meta owner ftype mode
    $SUDO test -d "$path" || fail "$label is not a directory: $path"
    if $SUDO test -L "$path"; then fail "$label must not be a symlink: $path"; fi
    meta=$(run_sudo stat -c '%U|%F|%a' -- "$path") || fail "cannot stat $label"
    IFS='|' read -r owner ftype mode <<<"$meta" || fail "cannot parse stat for $label"
    [ "$owner" = "root" ] && [ "$ftype" = "directory" ] && [ "$mode" = "700" ] \
        || fail "$label ownership/type/mode mismatch (owner=$owner type=$ftype mode=$mode)"
}
validate_regular_file() {
    local path=$1 label=$2 want_exec=$3 meta owner ftype mode od gd xd
    $SUDO test -f "$path" || fail "$label is not a regular file: $path"
    if $SUDO test -L "$path"; then fail "$label must not be a symlink: $path"; fi
    meta=$(run_sudo stat -c '%U|%F|%a' -- "$path") || fail "cannot stat $label"
    IFS='|' read -r owner ftype mode <<<"$meta" || fail "cannot parse stat for $label"
    [ "$owner" = "root" ] && [ "$ftype" = "regular file" ] \
        || fail "$label ownership/type mismatch (owner=$owner type=$ftype)"
    [ "${#mode}" -eq 3 ] || fail "$label has unexpected mode/special bits: $mode"
    od=${mode:0:1}; gd=${mode:1:1}; xd=${mode:2:1}
    case "$gd" in 2|3|6|7) fail "$label is group-writable (mode=$mode)" ;; esac
    case "$xd" in 2|3|6|7) fail "$label is world-writable (mode=$mode)" ;; esac
    if [ "$want_exec" -eq 1 ]; then
        case "$od" in 1|3|5|7) ;; *) fail "$label is not owner-executable (mode=$mode)" ;; esac
    fi
}
validate_directory "$FIXTURE_DIR" "fixture directory"
validate_regular_file "$STAGED" "staged binary" 1
validate_regular_file "$LUKS_FILE" "disposable LUKS file" 0
validate_regular_file "$STATE_FILE" "fixture state" 0
validate_regular_file "$SETUP_FILE" "LUKS setup record" 0

luks_uuid=$(run_sudo cryptsetup luksUUID -- "$LUKS_FILE" 2>/dev/null) || fail "cannot read fixture LUKS UUID"
[ "$luks_uuid" = "$EXPECTED_LUKS_UUID" ] || fail "fixture LUKS UUID mismatch"
staged_file_type=$(run_sudo file -- "$STAGED") || fail "cannot file staged binary"
case "$staged_file_type" in
    *"ELF 64-bit LSB pie executable, x86-64"*) ;;
    *) fail "staged binary is not x86-64 ELF: $staged_file_type" ;;
esac
staged_sha=$(run_sudo sha256sum -- "$STAGED" | cut -d' ' -f1) || fail "cannot hash staged binary"
[ "$staged_sha" = "$EXPECTED_STAGED_SHA256" ] || fail "staged binary hash mismatch vs pinned Phase A/B binary"
cli_help=$($SUDO "$STAGED" --help 2>&1) || fail "staged binary --help failed"
for required in physical-verify physical-extend physical-reconcile physical-delete; do
    grep -q -- "$required" <<<"$cli_help" || fail "staged binary missing $required"
done
echo "staged pinned binary + CLI verified; endpoint=$TCTI"

save_text() {
    local path=$1 text=$2
    printf '%s' "$text" | run_sudo tee -- "$path" >/dev/null || fail "cannot save evidence file $path"
}
run_fixture() {
    $SUDO env -u OMAFAZE_ROLLOUT_CUT "PHYSICAL_TCTI=$TCTI" "$ENV_CONFIRM" "$STAGED" "$@"
}
is_hex64() {
    [ "${#1}" -eq 64 ] || return 1
    case "$1" in *[!0-9a-f]*) return 1 ;; esac
}
state_summary() {
    run_sudo python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
print("%s %s %s %s %s" % (d.get("stage"), d.get("generation"), d.get("nv_data_writes"),
    str(d.get("deleted")).lower(), 1 if d.get("pending") is not None else 0))
' "$STATE_FILE"
}
pending_summary() {
    run_sudo python3 -c '
import json, sys
def hx(v):
    if isinstance(v, dict) and "value" in v: v = v["value"]
    return bytes(v).hex() if isinstance(v, list) else str(v).lower()
d = json.load(open(sys.argv[1])); p = d.get("pending")
print("none" if p is None else "%s %s %s %s %s %s %s" % (
    p.get("generation"), p.get("phase"), hx(p.get("predecessor")), hx(p.get("successor")),
    hx(p.get("witness_before")), hx(p.get("witness_after")), p.get("reset_count")))
' "$STATE_FILE"
}
check_state() {
    local label=$1 wg=$2 ww=$3 wp=$4 s stage gen writes deleted pending
    s=$(state_summary) || fail "cannot read fixture state at $label"
    read -r stage gen writes deleted pending <<<"$s" || fail "cannot parse fixture state at $label"
    echo "state[$label]: stage=$stage generation=$gen nv_data_writes=$writes deleted=$deleted pending=$pending"
    [ "$stage" = "provisioned" ] && [ "$deleted" = "false" ] || fail "fixture stage/deleted mismatch at $label"
    [ "$gen" = "$wg" ] && [ "$writes" = "$ww" ] && [ "$pending" = "$wp" ] \
        || fail "fixture state mismatch at $label (want gen=$wg writes=$ww pending=$wp)"
}
check_pending() {
    local s pgen pphase ppred psucc pwb pwa preset
    s=$(pending_summary) || fail "cannot read pending attempt"
    [ "$s" != "none" ] || fail "expected pending generation-3 attempt, found none"
    read -r pgen pphase ppred psucc pwb pwa preset <<<"$s" || fail "cannot parse pending attempt"
    echo "pending: generation=$pgen phase=$pphase predecessor=$ppred successor=$psucc witness_before=$pwb witness_after=$pwa reset_count=$preset"
    [ "$pgen" = "3" ] && [ "$pphase" = "transition" ] || fail "pending generation/phase mismatch vs Phase B terminal"
    [ "$ppred" = "$EXPECTED_ANCHOR_CUR" ] || fail "pending predecessor mismatch vs Phase B terminal anchor"
    [ "$psucc" = "$EXPECTED_PENDING_SUCCESSOR" ] || fail "pending successor mismatch vs Phase B record"
    [ "$pwb" = "$EXPECTED_WITNESS_RECORDED" ] || fail "pending witness_before mismatch"
    [ "$pwa" = "$EXPECTED_PENDING_WITNESS_AFTER" ] || fail "pending witness_after mismatch"
    [ "$preset" = "$EXPECTED_RESET_COUNT" ] || fail "pending reset_count mismatch (want $EXPECTED_RESET_COUNT)"
}
tpm_epoch() {
    local out val
    out=$(run_sudo tpm2_readclock -T "$TCTI" 2>/dev/null) || return 1
    val=$(printf '%s\n' "$out" | grep -E '^[[:space:]]*(reset_count|resetCount):[[:space:]]*[0-9]+' \
        | head -n 1 | awk '{print $2}') || return 1
    case "$val" in ''|*[!0-9]*) return 1 ;; esac
    printf '%s\n' "$val"
}
nv_read_hex() {
    local idx=$1 hex
    hex=$(run_sudo tpm2_nvread -T "$TCTI" -C "$idx" -s 32 "$idx" 2>/dev/null \
        | od -An -tx1 | tr -d ' \n') || return 1
    is_hex64 "$hex" || return 1
    printf '%s' "$hex"
}
normalize_handles() {
    local raw canon dup
    raw=$(grep -oE '0x[0-9a-zA-Z]*' || true)
    [ -n "$raw" ] || return 3
    if printf '%s\n' "$raw" | grep -qvE '^0x[0-9a-fA-F]{1,8}$'; then return 2; fi
    canon=$(printf '%s\n' "$raw" | while read -r h; do printf '0x%08x\n' "$h"; done)
    dup=$(printf '%s\n' "$canon" | sort | uniq -d)
    [ -z "$dup" ] || return 2
    printf '%s\n' "$canon" | sort -u
}
canonical_handles() {
    local raw=$1
    [ -n "$raw" ] || return 0
    printf '%s' "$raw" | normalize_handles
}
getcap_canonical() {
    local cap=$1 raw
    raw=$(run_sudo tpm2_getcap -T "$TCTI" "$cap" 2>/dev/null) || return 1
    canonical_handles "$raw"
}
check_inventories() {
    local nv_live pers_live baseline_nv baseline_pers
    if [ "$TEST_MODE" -eq 1 ]; then
        baseline_nv="0x01500137 0x01500138"
        baseline_pers="0x81000137 0x81000138"
    else
        baseline_nv="0x01410001 0x01410002 0x01410003 0x01410005 0x0160c013 0x01800100 0x01810008 0x01820002 0x01820003 0x01880001 0x01880002 0x01880011 0x0197b6f9 0x01c00002 0x01c0000a 0x01c00016 0x01c00100 0x01c00101 0x01c10102 0x01c10104 0x01c10106 0x01c101c0 0x01d10200 0x01d10201 0x01d10202 0x01500137 0x01500138"
        baseline_pers="0x81000001 0x81000002 0x81000009 0x81010001 0x81800000 0x81800001 0x81000137 0x81000138"
    fi
    nv_live=$(getcap_canonical handles-nv-index) \
        || fail "cannot read/canonicalize NV inventory"
    [ "$nv_live" = "$(printf '%s\n' $baseline_nv | normalize_handles)" ] \
        || fail "NV inventory differs from Gate 7 baseline + fixture indices"
    pers_live=$(getcap_canonical handles-persistent) \
        || fail "cannot read/canonicalize persistent inventory"
    [ "$pers_live" = "$(printf '%s\n' $baseline_pers | normalize_handles)" ] \
        || fail "persistent inventory differs from Gate 7 baseline + fixture keys"
    echo "ok: NV/persistent inventories match expected sets (Gate 7 baseline + fixture in physical mode)"
}
key_name() {
    local handle=$1 out name
    out=$(run_sudo tpm2_readpublic -T "$TCTI" -c "$handle" 2>/dev/null) || return 1
    name=$(printf '%s\n' "$out" | grep -iE '^[[:space:]]*name:' | head -n 1 | awk '{print $2}') || return 1
    name=${name#0x}; name=${name#0X}
    name=$(printf '%s' "$name" | tr 'A-F' 'a-f')
    if [ "${#name}" -eq 68 ]; then name=${name:4}; fi
    is_hex64 "$name" || return 1
    printf '%s' "$name"
}

field() {
    printf '%s' "$1" | grep -oE "$2=[0-9a-f]{64}" | head -n 1 | cut -d= -f2
}
num_field() {
    printf '%s' "$1" | grep -oE "$2=[0-9]+" | head -n 1 | cut -d= -f2
}
classify_cleanup_state() {
    # classify_cleanup_state <anchor> <witness> <writer> <delete> <deleted_flag 0|1>
    # Prints one verdict token. Pure function of presence flags + flag.
    local a=$1 w=$2 wr=$3 d=$4 deleted=$5
    if [ "$a" = "1" ] && [ "$w" = "1" ] && [ "$wr" = "1" ] && [ "$d" = "1" ] && [ "$deleted" = "0" ]; then
        printf 'INTACT_READY_FOR_DELETE'
    elif [ "$a" = "0" ] && [ "$w" = "0" ] && [ "$wr" = "0" ] && [ "$d" = "0" ] && [ "$deleted" = "1" ]; then
        printf 'ALREADY_DELETED'
    elif [ "$a" = "0" ] && [ "$w" = "0" ] && [ "$deleted" = "0" ] && { [ "$wr" = "1" ] || [ "$d" = "1" ]; }; then
        printf 'PARTIAL_KEYS_REMAINING'
    elif [ "$a" = "0" ] && [ "$w" = "0" ] && [ "$wr" = "0" ] && [ "$d" = "0" ] && [ "$deleted" = "0" ]; then
        printf 'ALREADY_DELETED_UNMARKED'
    elif { [ "$a" = "1" ] && [ "$w" = "0" ]; } || { [ "$a" = "0" ] && [ "$w" = "1" ]; }; then
        printf 'PARTIAL_DELETE_STOP'
    else
        printf 'INCONSISTENT_STOP'
    fi
}

state_full_summary() {
    run_sudo python3 -c '
import json, sys
def hx(v):
    if isinstance(v, dict) and "value" in v: v = v["value"]
    return bytes(v).hex() if isinstance(v, list) else str(v).lower()
d = json.load(open(sys.argv[1]))
print("%s %s %s %s %s %s %s" % (d.get("stage"), d.get("generation"), d.get("nv_data_writes"),
    str(d.get("deleted")).lower(), 1 if d.get("pending") is not None else 0,
    hx(d.get("anchor") or {}), hx(d.get("witness") or {})))
' "$STATE_FILE"
}

EVIDENCE_DIR=$(run_sudo mktemp -d "$FIXTURE_DIR/cleanup-verify.XXXXXXXX") \
    || fail "cannot create cleanup verify evidence directory"
case "$EVIDENCE_DIR" in "$FIXTURE_DIR"/cleanup-verify.*) ;; *) fail "unexpected cleanup verify evidence path" ;; esac
validate_directory "$EVIDENCE_DIR" "cleanup verify evidence directory"
echo "evidence_dir=$EVIDENCE_DIR"

echo "== Cleanup verify: fixture state record (must be generation 4, writes 10, no pending)"
s_full=$(state_full_summary) || fail "cannot read fixture state"
read -r st_stage st_gen st_writes st_deleted_s st_pending st_anchor_rec st_witness_rec <<<"$s_full" \
    || fail "cannot parse fixture state"
echo "state: stage=$st_stage generation=$st_gen nv_data_writes=$st_writes deleted=$st_deleted_s pending=$st_pending"
[ "$st_stage" = "provisioned" ] && [ "$st_gen" = "$EXPECTED_GENERATION" ] \
    && [ "$st_writes" = "$EXPECTED_WRITES" ] && [ "$st_pending" = "0" ] \
    || fail "fixture state record is not the pinned post-C1/C2 terminal state (gen=$EXPECTED_GENERATION writes=$EXPECTED_WRITES pending=0)"
[ "$st_anchor_rec" = "$EXPECTED_ANCHOR_CUR" ] || fail "recorded anchor differs from pinned C1/C2 terminal anchor"
[ "$st_witness_rec" = "$EXPECTED_WITNESS_CUR" ] || fail "recorded witness differs from pinned C1/C2 terminal witness"
case "$st_deleted_s" in true) deleted_flag=1 ;; false) deleted_flag=0 ;; *) fail "state deleted flag malformed: $st_deleted_s" ;; esac

echo "== Cleanup verify: live presence + identities (read-only)"
nv_live=$(getcap_canonical handles-nv-index) \
    || fail "cannot read NV inventory"
pers_live=$(getcap_canonical handles-persistent) \
    || fail "cannot read persistent inventory"
save_text "$EVIDENCE_DIR/inventory-nv.txt" "$nv_live"
save_text "$EVIDENCE_DIR/inventory-persistent.txt" "$pers_live"
anchor_present=0; witness_present=0; writer_present=0; delete_present=0
printf '%s\n' "$nv_live" | grep -qx '0x01500137' && anchor_present=1 || true
printf '%s\n' "$nv_live" | grep -qx '0x01500138' && witness_present=1 || true
printf '%s\n' "$pers_live" | grep -qx '0x81000137' && writer_present=1 || true
printf '%s\n' "$pers_live" | grep -qx '0x81000138' && delete_present=1 || true
echo "presence: anchor=$anchor_present witness=$witness_present writer=$writer_present delete=$delete_present deleted_flag=$deleted_flag"
if [ "$anchor_present" -eq 1 ]; then
    av=$(nv_read_hex "$ANCHOR_INDEX") || fail "live anchor read is not exactly 32 bytes"
    [ "$av" = "$EXPECTED_ANCHOR_CUR" ] || fail "live anchor identity mismatch (unexpected identity; refusing)"
fi
if [ "$witness_present" -eq 1 ]; then
    wv=$(nv_read_hex "$WITNESS_INDEX") || fail "live witness read is not exactly 32 bytes"
    [ "$wv" = "$EXPECTED_WITNESS_CUR" ] || fail "live witness identity mismatch (unexpected identity; refusing)"
fi
if [ "$writer_present" -eq 1 ]; then
    wn=$(key_name "$WRITER_HANDLE") || fail "cannot read writer key Name"
    [ "$wn" = "$EXPECTED_WRITER_NAME" ] || fail "writer key Name mismatch (unexpected identity; refusing)"
fi
if [ "$delete_present" -eq 1 ]; then
    dn=$(key_name "$DELETE_HANDLE") || fail "cannot read delete key Name"
    [ "$dn" = "$EXPECTED_DELETE_NAME" ] || fail "delete key Name mismatch (unexpected identity; refusing)"
fi
epoch_now=$(tpm_epoch) || fail "cannot read TPM resetCount"
if [ "$TEST_MODE" -eq 0 ]; then
    [ "$epoch_now" -ge 353 ] || fail "epoch $epoch_now below post-C1 epoch 353"
fi
echo "ok: present-resource identities pinned; epoch=$epoch_now"

verdict=$(classify_cleanup_state "$anchor_present" "$witness_present" "$writer_present" "$delete_present" "$deleted_flag")
echo "verdict=$verdict"
# Inventory expectation per verdict (physical: Gate 7 baseline; test: empty baseline).
check_inventory_for_verdict() {
    local verdict=$1 exp_nv="" exp_pers=""
    if [ "$TEST_MODE" -eq 1 ]; then
        case "$verdict" in
            INTACT_READY_FOR_DELETE) exp_nv="0x01500137 0x01500138"; exp_pers="0x81000137 0x81000138" ;;
            PARTIAL_KEYS_REMAINING)
                [ "$writer_present" -eq 1 ] && exp_pers="$exp_pers 0x81000137"
                [ "$delete_present" -eq 1 ] && exp_pers="$exp_pers 0x81000138" ;;
            ALREADY_DELETED|ALREADY_DELETED_UNMARKED) exp_nv=""; exp_pers="" ;;
            *) return 1 ;;
        esac
    else
        local base_nv="0x01410001 0x01410002 0x01410003 0x01410005 0x0160c013 0x01800100 0x01810008 0x01820002 0x01820003 0x01880001 0x01880002 0x01880011 0x0197b6f9 0x01c00002 0x01c0000a 0x01c00016 0x01c00100 0x01c00101 0x01c10102 0x01c10104 0x01c10106 0x01c101c0 0x01d10200 0x01d10201 0x01d10202"
        local base_pers="0x81000001 0x81000002 0x81000009 0x81010001 0x81800000 0x81800001"
        case "$verdict" in
            INTACT_READY_FOR_DELETE) exp_nv="$base_nv 0x01500137 0x01500138"; exp_pers="$base_pers 0x81000137 0x81000138" ;;
            PARTIAL_KEYS_REMAINING)
                exp_nv="$base_nv"
                exp_pers="$base_pers"
                [ "$writer_present" -eq 1 ] && exp_pers="$exp_pers 0x81000137"
                [ "$delete_present" -eq 1 ] && exp_pers="$exp_pers 0x81000138" ;;
            ALREADY_DELETED|ALREADY_DELETED_UNMARKED) exp_nv="$base_nv"; exp_pers="$base_pers" ;;
            *) return 1 ;;
        esac
    fi
    [ "$nv_live" = "$(canonical_handles "$exp_nv")" ] || return 1
    [ "$pers_live" = "$(canonical_handles "$exp_pers")" ] || return 1
    return 0
}
inventory_ok=0
if check_inventory_for_verdict "$verdict"; then inventory_ok=1; fi

physical_verify_ok=0
if [ "$verdict" = "INTACT_READY_FOR_DELETE" ]; then
    verify_out=$(run_fixture physical-verify --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
        || fail "coordinator physical-verify failed for intact fixture (unexpected NV public/Name/policy identity)"
    save_text "$EVIDENCE_DIR/physical-verify.txt" "$verify_out"
    pv_gen=$(num_field "$verify_out" generation) || fail "cannot parse physical-verify generation"
    pv_writes=$(num_field "$verify_out" nv_data_writes) || fail "cannot parse physical-verify writes"
    pv_anchor=$(field "$verify_out" anchor) || fail "cannot parse physical-verify anchor"
    pv_witness=$(field "$verify_out" witness) || fail "cannot parse physical-verify witness"
    pv_writer=$(field "$verify_out" writer_name) || fail "cannot parse physical-verify writer_name"
    pv_delete=$(field "$verify_out" delete_name) || fail "cannot parse physical-verify delete_name"
    [ "$pv_gen" = "$EXPECTED_GENERATION" ] && [ "$pv_writes" = "$EXPECTED_WRITES" ] \
        && [ "$pv_anchor" = "$EXPECTED_ANCHOR_CUR" ] && [ "$pv_witness" = "$EXPECTED_WITNESS_CUR" ] \
        && [ "$pv_writer" = "$EXPECTED_WRITER_NAME" ] && [ "$pv_delete" = "$EXPECTED_DELETE_NAME" ] \
        || fail "physical-verify terminal identities mismatch (gen/writes/anchor/witness/key Names vs pins)"
    physical_verify_ok=1
    echo "ok: coordinator physical-verify exact terminal identities (NV definitions/Names/policies via coordinator)"
fi

manifest=$(printf '%s\n' \
    "verdict=$verdict" \
    "epoch=$epoch_now" \
    "anchor_present=$anchor_present" \
    "witness_present=$witness_present" \
    "writer_present=$writer_present" \
    "delete_present=$delete_present" \
    "deleted_flag=$deleted_flag" \
    "inventory_match=$inventory_ok" \
    "physical_verify_ok=$physical_verify_ok" \
    "anchor=$EXPECTED_ANCHOR_CUR" \
    "witness=$EXPECTED_WITNESS_CUR" \
    "generation=$EXPECTED_GENERATION" \
    "nv_data_writes=$EXPECTED_WRITES" \
    "inventory_caveat=inventory equality does not prove pre-existing resource contents unchanged")
save_text "$EVIDENCE_DIR/manifest.txt" "$manifest"

case "$verdict" in
    INTACT_READY_FOR_DELETE)
        [ "$inventory_ok" -eq 1 ] && [ "$physical_verify_ok" -eq 1 ] || { echo "FAILED: inventory/physical-verify mismatch for INTACT verdict; evidence in $EVIDENCE_DIR" >&2; exit 1; }
        echo "CLEANUP_VERIFY_OK verdict=INTACT_READY_FOR_DELETE epoch=$epoch_now evidence_dir=$EVIDENCE_DIR"
        echo "No deletion performed by this script. Execute only via gate7-cleanup-execute.sh with explicit authorization."
        exit 0 ;;
    ALREADY_DELETED|ALREADY_DELETED_UNMARKED)
        [ "$inventory_ok" -eq 1 ] || { echo "FAILED: inventory mismatch for ALREADY_DELETED verdict; evidence in $EVIDENCE_DIR" >&2; exit 1; }
        echo "CLEANUP_VERIFY_OK verdict=$verdict epoch=$epoch_now evidence_dir=$EVIDENCE_DIR"
        echo "Fixture resources already absent; nothing to delete. Inventory equality does not prove pre-existing contents unchanged."
        exit 0 ;;
    PARTIAL_KEYS_REMAINING)
        echo "CLEANUP_VERIFY_PARTIAL verdict=PARTIAL_KEYS_REMAINING epoch=$epoch_now evidence_dir=$EVIDENCE_DIR"
        echo "NV indices are gone; only fixture persistent keys remain. Resumable only via gated cleanup-execute eviction path; verify alone performs no deletion."
        exit 1 ;;
    *)
        echo "CLEANUP_VERIFY_STOP verdict=$verdict epoch=$epoch_now evidence_dir=$EVIDENCE_DIR"
        echo "Partial/inconsistent deletion state. STOP: do not rerun coordinator delete blindly; preserve evidence for manual review/new approval."
        exit 1 ;;
esac
