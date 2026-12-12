#!/usr/bin/env bash
# Gate 7 cleanup execution (EXPLICITLY GATED DELETION).
#
# Requires GATE7_CLEANUP_EXECUTE=YES plus a prior
# gate7-cleanup-verify.sh evidence dir with an authorizing verdict
# in the same TPM epoch; all live gates are re-run before any
# mutation. Intact state deletes ONLY fixture NV indices
# 0x01500137/0x01500138 via the coordinator's policy-authorized
# physical-delete path (delete-signer PolicySigned + platform
# NV_UndefineSpaceSpecial), then evicts ONLY fixture keys
# 0x81000137/0x81000138. If deletion stops after both NV indices
# are gone, the documented resume path evicts only the remaining
# verified fixture keys (EvictControl owner). Exactly one NV index
# remaining is a hard stop (current binary refuses partial state;
# no blind rerun). No TPM clear, no hierarchy changes, no other
# indices/keys, no production changes. Fixture state records and
# disposable LUKS artifacts are preserved as evidence.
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


# --- cleanup execute main (explicitly gated; verify script is read-only) ---
[ "${GATE7_CLEANUP_EXECUTE:-}" = "YES" ] \
    || fail "deletion requires explicit gate GATE7_CLEANUP_EXECUTE=YES (separate authorization)"
[ -n "${GATE7_CLEANUP_VERIFY_DIR:-}" ] \
    || fail "deletion requires GATE7_CLEANUP_VERIFY_DIR from a prior cleanup-verify run"
case "$GATE7_CLEANUP_VERIFY_DIR" in
    "$FIXTURE_DIR"/cleanup-verify.*) ;;
    *) fail "cleanup verify dir does not match expected pattern: $GATE7_CLEANUP_VERIFY_DIR" ;;
esac
validate_directory "$GATE7_CLEANUP_VERIFY_DIR" "cleanup verify evidence directory"
validate_regular_file "$GATE7_CLEANUP_VERIFY_DIR/manifest.txt" "cleanup verify manifest" 0
verify_manifest_text=$(run_sudo cat -- "$GATE7_CLEANUP_VERIFY_DIR/manifest.txt") \
    || fail "cannot read cleanup verify manifest"
verify_field() {
    local key=$1 val
    val=$(printf '%s\n' "$verify_manifest_text" | grep -E "^${key}=" | head -n 1 | cut -d= -f2-) \
        || fail "cleanup verify manifest missing $key"
    [ -n "$val" ] || fail "cleanup verify manifest field $key empty"
    printf '%s' "$val"
}
verify_verdict=$(verify_field verdict)
verify_epoch=$(verify_field epoch)
case "$verify_epoch" in ''|*[!0-9]*) fail "cleanup verify epoch malformed" ;; esac
[ "$(verify_field anchor)" = "$EXPECTED_ANCHOR_CUR" ] || fail "cleanup verify manifest anchor mismatch"
[ "$(verify_field witness)" = "$EXPECTED_WITNESS_CUR" ] || fail "cleanup verify manifest witness mismatch"
[ "$(verify_field inventory_match)" = "1" ] \
    || fail "cleanup verify manifest inventory_match is not 1; refusing execution (re-run cleanup-verify)"
[ "$(verify_field generation)" = "$EXPECTED_GENERATION" ] \
    || fail "cleanup verify manifest generation mismatch"
[ "$(verify_field nv_data_writes)" = "$EXPECTED_WRITES" ] \
    || fail "cleanup verify manifest write count mismatch"
v_anchor_p=$(verify_field anchor_present); v_witness_p=$(verify_field witness_present)
v_writer_p=$(verify_field writer_present); v_delete_p=$(verify_field delete_present)
v_deleted_f=$(verify_field deleted_flag)
case "$verify_verdict" in
    INTACT_READY_FOR_DELETE)
        [ "$v_anchor_p" = "1" ] && [ "$v_witness_p" = "1" ] && [ "$v_writer_p" = "1" ] && [ "$v_delete_p" = "1" ] && [ "$v_deleted_f" = "0" ] \
            || fail "verify manifest presence flags inconsistent with INTACT verdict" ;;
    PARTIAL_KEYS_REMAINING)
        [ "$v_anchor_p" = "0" ] && [ "$v_witness_p" = "0" ] && [ "$v_deleted_f" = "0" ] \
            && { [ "$v_writer_p" = "1" ] || [ "$v_delete_p" = "1" ]; } \
            || fail "verify manifest presence flags inconsistent with PARTIAL_KEYS verdict" ;;
    ALREADY_DELETED)
        [ "$v_anchor_p" = "0" ] && [ "$v_witness_p" = "0" ] && [ "$v_writer_p" = "0" ] && [ "$v_delete_p" = "0" ] && [ "$v_deleted_f" = "1" ] \
            || fail "verify manifest presence flags inconsistent with ALREADY_DELETED verdict" ;;
    ALREADY_DELETED_UNMARKED)
        [ "$v_anchor_p" = "0" ] && [ "$v_witness_p" = "0" ] && [ "$v_writer_p" = "0" ] && [ "$v_delete_p" = "0" ] && [ "$v_deleted_f" = "0" ] \
            || fail "verify manifest presence flags inconsistent with ALREADY_DELETED_UNMARKED verdict" ;;
esac
case "$verify_verdict" in
    INTACT_READY_FOR_DELETE|PARTIAL_KEYS_REMAINING|ALREADY_DELETED|ALREADY_DELETED_UNMARKED) ;;
    *) fail "cleanup verify verdict $verify_verdict does not authorize execution" ;;
esac
echo "ok: execution gate passed (verify verdict=$verify_verdict epoch=$verify_epoch)"

EVIDENCE_DIR=$(run_sudo mktemp -d "$FIXTURE_DIR/cleanup-execute.XXXXXXXX") \
    || fail "cannot create cleanup execute evidence directory"
case "$EVIDENCE_DIR" in "$FIXTURE_DIR"/cleanup-execute.*) ;; *) fail "unexpected cleanup execute evidence path" ;; esac
validate_directory "$EVIDENCE_DIR" "cleanup execute evidence directory"
echo "evidence_dir=$EVIDENCE_DIR"

expect_inventories_for_verdict() {
    local verdict=$1 exp_nv="" exp_pers=""
    if [ "$TEST_MODE" -eq 1 ]; then
        case "$verdict" in
            INTACT_READY_FOR_DELETE) exp_nv="0x01500137 0x01500138"; exp_pers="0x81000137 0x81000138" ;;
            PARTIAL_KEYS_REMAINING)
                [ "$writer_present" -eq 1 ] && exp_pers="$exp_pers 0x81000137"
                [ "$delete_present" -eq 1 ] && exp_pers="$exp_pers 0x81000138" ;;
            ALREADY_DELETED|ALREADY_DELETED_UNMARKED) exp_nv=""; exp_pers="" ;;
            *) fail "no inventory expectation for verdict $verdict" ;;
        esac
    else
        local base_nv="0x01410001 0x01410002 0x01410003 0x01410005 0x0160c013 0x01800100 0x01810008 0x01820002 0x01820003 0x01880001 0x01880002 0x01880011 0x0197b6f9 0x01c00002 0x01c0000a 0x01c00016 0x01c00100 0x01c00101 0x01c10102 0x01c10104 0x01c10106 0x01c101c0 0x01d10200 0x01d10201 0x01d10202"
        local base_pers="0x81000001 0x81000002 0x81000009 0x81010001 0x81800000 0x81800001"
        case "$verdict" in
            INTACT_READY_FOR_DELETE) exp_nv="$base_nv 0x01500137 0x01500138"; exp_pers="$base_pers 0x81000137 0x81000138" ;;
            PARTIAL_KEYS_REMAINING)
                exp_nv="$base_nv"; exp_pers="$base_pers"
                [ "$writer_present" -eq 1 ] && exp_pers="$exp_pers 0x81000137"
                [ "$delete_present" -eq 1 ] && exp_pers="$exp_pers 0x81000138" ;;
            ALREADY_DELETED|ALREADY_DELETED_UNMARKED) exp_nv="$base_nv"; exp_pers="$base_pers" ;;
            *) fail "no inventory expectation for verdict $verdict" ;;
        esac
    fi
    [ "$LIVE_NV" = "$(canonical_handles "$exp_nv")" ] \
        || fail "live NV inventory does not exactly match expected set for $verdict; refusing mutation"
    [ "$LIVE_PERS" = "$(canonical_handles "$exp_pers")" ] \
        || fail "live persistent inventory does not exactly match expected set for $verdict; refusing mutation"
}
require_epoch_same() {
    local label=$1 expected=$2
    local now; now=$(tpm_epoch) || fail "cannot re-read TPM resetCount at $label"
    [ "$now" = "$expected" ] \
        || fail "TPM epoch changed at $label (was $expected, now $now); refusing mutation"
    EPOCH_RECHECKED=$now
}

read_live_state() {
    # Sets globals: anchor_present witness_present writer_present delete_present deleted_flag epoch_now
    local s nv_live pers_live
    s=$(state_full_summary) || fail "cannot read fixture state"
    local st_stage st_gen st_writes st_deleted_s st_pending st_anchor_rec st_witness_rec
    read -r st_stage st_gen st_writes st_deleted_s st_pending st_anchor_rec st_witness_rec <<<"$s" \
        || fail "cannot parse fixture state"
    [ "$st_stage" = "provisioned" ] && [ "$st_gen" = "$EXPECTED_GENERATION" ] \
        && [ "$st_writes" = "$EXPECTED_WRITES" ] && [ "$st_pending" = "0" ] \
        || fail "fixture state record mismatch (want gen=$EXPECTED_GENERATION writes=$EXPECTED_WRITES pending=0)"
    [ "$st_anchor_rec" = "$EXPECTED_ANCHOR_CUR" ] || fail "recorded anchor mismatch"
    [ "$st_witness_rec" = "$EXPECTED_WITNESS_CUR" ] || fail "recorded witness mismatch"
    case "$st_deleted_s" in true) deleted_flag=1 ;; false) deleted_flag=0 ;; *) fail "deleted flag malformed" ;; esac
    nv_live=$(getcap_canonical handles-nv-index) \
        || fail "cannot read NV inventory"
    pers_live=$(getcap_canonical handles-persistent) \
        || fail "cannot read persistent inventory"
    LIVE_NV=$nv_live; LIVE_PERS=$pers_live
    anchor_present=0; witness_present=0; writer_present=0; delete_present=0
    printf '%s\n' "$nv_live" | grep -qx '0x01500137' && anchor_present=1 || true
    printf '%s\n' "$nv_live" | grep -qx '0x01500138' && witness_present=1 || true
    printf '%s\n' "$pers_live" | grep -qx '0x81000137' && writer_present=1 || true
    printf '%s\n' "$pers_live" | grep -qx '0x81000138' && delete_present=1 || true
    if [ "$anchor_present" -eq 1 ]; then
        local av; av=$(nv_read_hex "$ANCHOR_INDEX") || fail "live anchor read is not exactly 32 bytes"
        [ "$av" = "$EXPECTED_ANCHOR_CUR" ] || fail "live anchor identity mismatch; refusing deletion"
    fi
    if [ "$witness_present" -eq 1 ]; then
        local wv; wv=$(nv_read_hex "$WITNESS_INDEX") || fail "live witness read is not exactly 32 bytes"
        [ "$wv" = "$EXPECTED_WITNESS_CUR" ] || fail "live witness identity mismatch; refusing deletion"
    fi
    if [ "$writer_present" -eq 1 ]; then
        local wn; wn=$(key_name "$WRITER_HANDLE") || fail "cannot read writer key Name"
        [ "$wn" = "$EXPECTED_WRITER_NAME" ] || fail "writer key Name mismatch; refusing deletion"
    fi
    if [ "$delete_present" -eq 1 ]; then
        local dn; dn=$(key_name "$DELETE_HANDLE") || fail "cannot read delete key Name"
        [ "$dn" = "$EXPECTED_DELETE_NAME" ] || fail "delete key Name mismatch; refusing deletion"
    fi
    epoch_now=$(tpm_epoch) || fail "cannot read TPM resetCount"
}
expect_baseline_inventories() {
    local exp_nv="" exp_pers=""
    if [ "$TEST_MODE" -eq 0 ]; then
        exp_nv="0x01410001 0x01410002 0x01410003 0x01410005 0x0160c013 0x01800100 0x01810008 0x01820002 0x01820003 0x01880001 0x01880002 0x01880011 0x0197b6f9 0x01c00002 0x01c0000a 0x01c00016 0x01c00100 0x01c00101 0x01c10102 0x01c10104 0x01c10106 0x01c101c0 0x01d10200 0x01d10201 0x01d10202"
        exp_pers="0x81000001 0x81000002 0x81000009 0x81010001 0x81800000 0x81800001"
    fi
    [ "$LIVE_NV" = "$(printf '%s\n' $exp_nv | normalize_handles)" ] \
        || fail "post-deletion NV inventory is not the Gate 7 baseline (physical) / empty (test)"
    [ "$LIVE_PERS" = "$(printf '%s\n' $exp_pers | normalize_handles)" ] \
        || fail "post-deletion persistent inventory is not the Gate 7 baseline (physical) / empty (test)"
}
evict_remaining_keys() {
    # Only reached when both fixture NV indices are absent and every
    # remaining key's Name has been verified above. Uses the same
    # TPM EvictControl(owner) operation as the coordinator path.
    local handle name expected
    if [ "$writer_present" -eq 1 ]; then
        handle="$WRITER_HANDLE"; expected="$EXPECTED_WRITER_NAME"
        require_epoch_same "before writer eviction" "$verify_epoch"
        nv_now=$(getcap_canonical handles-nv-index) || fail "cannot re-read NV inventory before writer eviction"
        case "$nv_now" in *0x01500137*|*0x01500138*) fail "fixture NV index reappeared before writer eviction; refusing" ;; esac
        name=$(key_name "$handle") || fail "cannot read writer key Name before eviction"
        [ "$name" = "$expected" ] || fail "writer key Name mismatch before eviction; refusing"
        evict_out=$(run_sudo tpm2_evictcontrol -T "$TCTI" -C o -c "$handle" 2>&1) \
            || { printf '%s\n' "$evict_out" >&2; fail "eviction of writer key $handle failed"; }
        echo "ok: evicted writer key $handle"
    fi
    if [ "$delete_present" -eq 1 ]; then
        handle="$DELETE_HANDLE"; expected="$EXPECTED_DELETE_NAME"
        require_epoch_same "before delete-key eviction" "$verify_epoch"
        nv_now=$(getcap_canonical handles-nv-index) || fail "cannot re-read NV inventory before delete-key eviction"
        case "$nv_now" in *0x01500137*|*0x01500138*) fail "fixture NV index reappeared before delete-key eviction; refusing" ;; esac
        name=$(key_name "$handle") || fail "cannot read delete key Name before eviction"
        [ "$name" = "$expected" ] || fail "delete key Name mismatch before eviction; refusing"
        evict_out=$(run_sudo tpm2_evictcontrol -T "$TCTI" -C o -c "$handle" 2>&1) \
            || { printf '%s\n' "$evict_out" >&2; fail "eviction of delete key $handle failed"; }
        echo "ok: evicted delete key $handle"
    fi
}

echo "== Cleanup execute: fresh live-state verification (gate re-checked)"
read_live_state
current_verdict=$(classify_cleanup_state "$anchor_present" "$witness_present" "$writer_present" "$delete_present" "$deleted_flag")
echo "live verdict=$current_verdict epoch=$epoch_now (verify epoch=$verify_epoch)"
[ "$epoch_now" = "$verify_epoch" ] \
    || fail "epoch changed since cleanup verification (verify=$verify_epoch now=$epoch_now); re-run cleanup-verify first"
[ "$current_verdict" = "$verify_verdict" ] \
    || { case "$current_verdict" in
        ALREADY_DELETED|ALREADY_DELETED_UNMARKED) : ;;
        *) fail "live state verdict $current_verdict differs from verified verdict $verify_verdict; refusing execution" ;;
      esac; }

case "$current_verdict" in
    INTACT_READY_FOR_DELETE|PARTIAL_KEYS_REMAINING|ALREADY_DELETED|ALREADY_DELETED_UNMARKED)
        expect_inventories_for_verdict "$current_verdict" ;;
esac
echo "ok: live handle inventories exactly match expected sets for $current_verdict"

case "$current_verdict" in
    ALREADY_DELETED)
        expect_baseline_inventories
        echo "CLEANUP_ALREADY_DELETED inventory restored (physical Gate 7 baseline / test empty); no deletion commands issued"
        echo "Caveat: inventory equality does not prove pre-existing resource contents unchanged."
        exit 0 ;;
    ALREADY_DELETED_UNMARKED)
        expect_baseline_inventories
        echo "CLEANUP_ALREADY_DELETED_UNMARKED resources absent but fixture record deleted=false (incomplete deletion bookkeeping preserved unmodified as historical evidence; NOT a fully finalized coordinator deletion)"
        echo "Caveat: inventory equality does not prove pre-existing resource contents unchanged. This procedure does not rewrite the historical fixture record."
        exit 0 ;;
    PARTIAL_KEYS_REMAINING)
        require_epoch_same "immediately before resumed eviction" "$verify_epoch"
        echo "== Cleanup execute: NV already absent; resuming by evicting remaining fixture keys only (epoch rechecked=$EPOCH_RECHECKED)"
        evict_remaining_keys
        read_live_state
        [ "$anchor_present" -eq 0 ] && [ "$witness_present" -eq 0 ] && [ "$writer_present" -eq 0 ] && [ "$delete_present" -eq 0 ] \
            || fail "fixture keys remain after resumed eviction"
        [ "$epoch_now" = "$verify_epoch" ] || fail "TPM epoch changed during resumed eviction"
        expect_baseline_inventories
        save_text "$EVIDENCE_DIR/manifest.txt" "verdict=$current_verdict
result=CLEANUP_COMPLETE_RESUMED_EVICTION
epoch=$epoch_now"
        echo "CLEANUP_COMPLETE_RESUMED_EVICTION nv_indices_present=0 persistent_fixture_keys_present=0 inventory=baseline epoch=$epoch_now evidence_dir=$EVIDENCE_DIR"
        echo "Caveat: inventory equality does not prove pre-existing resource contents unchanged. Fixture state/LUKS artifacts preserved."
        exit 0 ;;
    INTACT_READY_FOR_DELETE)
        require_epoch_same "immediately before coordinator deletion" "$verify_epoch"
        echo "== Cleanup execute: coordinator physical-verify gate (exact terminal identities)"
        pv_out=$(run_fixture physical-verify --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
            || fail "coordinator physical-verify failed before deletion (unexpected NV public/Name/policy identity); refusing mutation"
        save_text "$EVIDENCE_DIR/physical-verify-pre-delete.txt" "$pv_out"
        echo "physical-verify: $pv_out"
        pv_gen=$(num_field "$pv_out" generation) || fail "cannot parse physical-verify generation"
        pv_writes=$(num_field "$pv_out" nv_data_writes) || fail "cannot parse physical-verify writes"
        pv_anchor=$(field "$pv_out" anchor) || fail "cannot parse physical-verify anchor"
        pv_witness=$(field "$pv_out" witness) || fail "cannot parse physical-verify witness"
        pv_writer=$(field "$pv_out" writer_name) || fail "cannot parse physical-verify writer_name"
        pv_delete=$(field "$pv_out" delete_name) || fail "cannot parse physical-verify delete_name"
        [ "$pv_gen" = "$EXPECTED_GENERATION" ] && [ "$pv_writes" = "$EXPECTED_WRITES" ] \
            && [ "$pv_anchor" = "$EXPECTED_ANCHOR_CUR" ] && [ "$pv_witness" = "$EXPECTED_WITNESS_CUR" ] \
            && [ "$pv_writer" = "$EXPECTED_WRITER_NAME" ] && [ "$pv_delete" = "$EXPECTED_DELETE_NAME" ] \
            || fail "physical-verify terminal identities mismatch; refusing mutation"
        echo "ok: physical-verify exact identities; epoch rechecked=$EPOCH_RECHECKED"
        echo "== Cleanup execute: coordinator policy-authorized deletion (witness NV, anchor NV, evict keys)"
        del_rc=0
        del_out=$($SUDO env -u OMAFAZE_ROLLOUT_CUT "PHYSICAL_TCTI=$TCTI" "$ENV_CONFIRM" \
            "OMAFAZE_PHYSICAL_DELETE=DELETE-DISPOSABLE-INDICES" "$STAGED" \
            physical-delete --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR" 2>&1) || del_rc=$?
        save_text "$EVIDENCE_DIR/coordinator-delete.out" "$del_out"
        printf '%s\n' "$del_out"
        read_live_state
        post_verdict=$(classify_cleanup_state "$anchor_present" "$witness_present" "$writer_present" "$delete_present" "$deleted_flag")
        echo "post-delete verdict=$post_verdict coordinator_rc=$del_rc"
        if [ "$del_rc" -eq 0 ] && grep -q 'PHYSICAL_FIXTURE_DELETED' <<<"$del_out"; then
            [ "$epoch_now" = "$verify_epoch" ] || fail "TPM epoch changed during coordinator deletion"
            [ "$post_verdict" = "ALREADY_DELETED" ] || fail "coordinator reported success but live state is $post_verdict"
            expect_baseline_inventories
            save_text "$EVIDENCE_DIR/manifest.txt" "verdict=$current_verdict
result=CLEANUP_COMPLETE
epoch=$epoch_now"
            echo "CLEANUP_COMPLETE nv_indices_deleted=0x01500137,0x01500138 persistent_evicted=0x81000137,0x81000138 inventory_nv=$( [ "$TEST_MODE" -eq 1 ] && echo 0 || echo 25 ) inventory_persistent=$( [ "$TEST_MODE" -eq 1 ] && echo 0 || echo 6 ) epoch=$epoch_now evidence_dir=$EVIDENCE_DIR"
            echo "Caveat: inventory equality does not prove pre-existing resource contents unchanged. Fixture state/LUKS artifacts preserved."
            exit 0
        fi
        case "$post_verdict" in
            PARTIAL_KEYS_REMAINING)
                save_text "$EVIDENCE_DIR/manifest.txt" "verdict=$current_verdict
result=CLEANUP_STOP_AFTER_COORDINATOR_FAILURE
coordinator_rc=$del_rc
post_verdict=$post_verdict
epoch=$epoch_now"
                echo "CLEANUP_STOP_AFTER_COORDINATOR_FAILURE coordinator_rc=$del_rc post_verdict=$post_verdict evidence_dir=$EVIDENCE_DIR"
                echo "STOP: coordinator deletion failed after NV removal but before key eviction completed. No eviction was attempted by this run. Preserve evidence; recovery requires fresh cleanup-verify (PARTIAL_KEYS_REMAINING) plus a separate gated cleanup-execute invocation."
                exit 1 ;;
            ALREADY_DELETED|ALREADY_DELETED_UNMARKED)
                expect_baseline_inventories
                echo "CLEANUP_COMPLETE_WITH_COORDINATOR_ERROR coordinator_rc=$del_rc (resources absent and inventories restored; see coordinator-delete.out)"
                echo "Caveat: inventory equality does not prove pre-existing resource contents unchanged. Fixture state/LUKS artifacts preserved."
                exit 1 ;;
            PARTIAL_DELETE_STOP)
                echo "CLEANUP_PARTIAL_STOP coordinator_rc=$del_rc post_verdict=$post_verdict evidence_dir=$EVIDENCE_DIR"
                echo "One fixture NV index remains. STOP: do not rerun coordinator delete (current binary refuses partial state at live-identity check); preserve evidence for manual review/new approval."
                exit 1 ;;
            *)
                echo "CLEANUP_STOP coordinator_rc=$del_rc post_verdict=$post_verdict evidence_dir=$EVIDENCE_DIR"
                echo "STOP: deletion did not complete cleanly; preserve evidence for manual review. Do not retry blindly."
                exit 1 ;;
        esac ;;
    *)
        echo "CLEANUP_STOP verdict=$current_verdict evidence_dir=$EVIDENCE_DIR"
        echo "Partial/inconsistent state at execution gate. STOP: no deletion commands issued by this run."
        exit 1 ;;
esac
