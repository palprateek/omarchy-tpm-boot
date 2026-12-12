#!/usr/bin/env bash
# Gate 7 Phase C2 suspend/session observation (separate from C1).
#
# Two-phase, read-only procedure. `prepare` pins the post-C1 idle
# fixture state (generation EXPECTED_GENERATION, writes
# EXPECTED_WRITES, no pending), records TPM epoch and loaded
# session/transient inventories, and creates control + test saved
# sessions (tpm2_startauthsession files; no NV writes anywhere in
# this script). The operator then suspends/resumes by the normal
# system method. `post` records the actual epoch class (same or
# advanced — neither is assumed), attempts reuse of the saved test
# session and records SESSION_SURVIVED_AFTER_SUSPEND or
# SESSION_INVALIDATED_AFTER_SUSPEND as an observation (timing/epoch/
# journal association, not causal proof by the attempt alone), and
# fails if the
# fixture verification output changed in any way across suspend.
# This script never suspends the machine itself and never calls
# extend/reconcile/provision/delete.
#
# Physical mode fixes endpoint device:/dev/tpmrm0 and rejects
# overrides; OMAFAZE_PHASE_B_TEST_MODE=1 is the explicit swtpm gate.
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
    for pin in EXPECTED_STAGED_SHA256 EXPECTED_LUKS_UUID EXPECTED_WRITER_NAME \
               EXPECTED_DELETE_NAME EXPECTED_GENERATION EXPECTED_WRITES \
               EXPECTED_ANCHOR_CUR EXPECTED_WITNESS_CUR; do
        [ -n "${!pin:-}" ] || fail "test mode requires $pin"
    done
else
    for var in PHYSICAL_TCTI GATE7_FIXTURE_DIR EXPECTED_STAGED_SHA256 EXPECTED_LUKS_UUID \
               EXPECTED_WRITER_NAME EXPECTED_DELETE_NAME EXPECTED_GENERATION EXPECTED_WRITES \
               EXPECTED_ANCHOR_CUR EXPECTED_WITNESS_CUR; do
        if [ -n "${!var:-}" ]; then fail "$var override rejected in physical mode"; fi
    done
    TCTI="$PHYSICAL_TCTI_FIXED"
    EXPECTED_STAGED_SHA256="5db9facf386628a977e191929214ff233cb12a0ff6244a32ff47bd6a00379364"
    EXPECTED_ANCHOR_CUR="cc0b0fcc47d61e8bdd5705f8f539885fc40a65810d998a1b0f6a62cfc1fa2c27"
    EXPECTED_WITNESS_CUR="067a644d49cadf4015b1ff384547340563576d93f62383163404ab7a8474b8ba"
    EXPECTED_LUKS_UUID="a8eab599-ed0b-474f-aeba-254dab55b6d3"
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
for required in physical-verify physical-extend physical-reconcile; do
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
check_inventories() {
    local nv_live pers_live baseline_nv baseline_pers
    if [ "$TEST_MODE" -eq 1 ]; then
        baseline_nv="0x01500137 0x01500138"
        baseline_pers="0x81000137 0x81000138"
    else
        baseline_nv="0x01410001 0x01410002 0x01410003 0x01410005 0x0160c013 0x01800100 0x01810008 0x01820002 0x01820003 0x01880001 0x01880002 0x01880011 0x0197b6f9 0x01c00002 0x01c0000a 0x01c00016 0x01c00100 0x01c00101 0x01c10102 0x01c10104 0x01c10106 0x01c101c0 0x01d10200 0x01d10201 0x01d10202 0x01500137 0x01500138"
        baseline_pers="0x81000001 0x81000002 0x81000009 0x81010001 0x81800000 0x81800001 0x81000137 0x81000138"
    fi
    nv_live=$(run_sudo tpm2_getcap -T "$TCTI" handles-nv-index 2>/dev/null | normalize_handles) \
        || fail "cannot read/canonicalize NV inventory"
    [ "$nv_live" = "$(printf '%s\n' $baseline_nv | normalize_handles)" ] \
        || fail "NV inventory differs from Gate 7 baseline + fixture indices"
    pers_live=$(run_sudo tpm2_getcap -T "$TCTI" handles-persistent 2>/dev/null | normalize_handles) \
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
read_boot_id() {
    local v=""
    if [ -r /proc/sys/kernel/random/boot_id ]; then
        v=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || v=""
    elif [ -r /sys/kernel/boot_id ]; then
        v=$(cat /sys/kernel/boot_id 2>/dev/null) || v=""
    fi
    printf '%s' "$v" | tr -d ' \n'
}
require_same_boot_id() {
    local pre=$1 cur=$2
    if [ "$TEST_MODE" -eq 0 ]; then
        [ -n "$pre" ] && [ -n "$cur" ] || fail "boot ID missing (refusing to treat reboot as suspend)"
        [ "$pre" = "$cur" ] \
            || fail "Linux boot ID changed (pre=$pre post=$cur): an OS reboot occurred, not a same-boot suspend"
    fi
}
require_epoch_unchanged() {
    local label=$1 expected=$2 actual=$3
    case "$expected$actual" in
        *[!0-9]*|'') fail "epoch value malformed at $label (expected=$expected actual=$actual)" ;;
    esac
    [ "$expected" = "$actual" ] \
        || fail "TPM resetCount changed unexpectedly within $label window (was $expected, now $actual); observation window contaminated"
}
journal_suspend_pair_mode() {
    # stdin: kernel journal text. Prints observed suspend mode and
    # returns 0 only if a suspend-entry line precedes a suspend-exit
    # line. Returns 1 otherwise (no evidence / stale / partial pair).
    local text entry_line exit_line mode
    text=$(cat)
    entry_line=$(printf '%s\n' "$text" | grep -inE 'PM: suspend entry' | head -n 1 | cut -d: -f1) || return 1
    exit_line=$(printf '%s\n' "$text" | grep -inE 'PM: suspend exit|suspend exit' | head -n 1 | cut -d: -f1) || return 1
    [ -n "$entry_line" ] && [ -n "$exit_line" ] || return 1
    [ "$entry_line" -lt "$exit_line" ] || return 1
    mode=$(printf '%s\n' "$text" | sed -n 's/.*PM: suspend entry (\([^)]*\)).*/\1/p' | head -n 1)
    [ -n "$mode" ] || mode="unspecified-in-journal"
    printf '%s' "$mode"
}

# --- C2 main ---
MODE="${1:-}"
if [ "$MODE" != "prepare" ] && [ "$MODE" != "post" ]; then
    echo "FAILED: usage: $0 prepare|post" >&2
    exit 2
fi

field() {
    printf '%s' "$1" | grep -oE "$2=[0-9a-f]{64}" | head -n 1 | cut -d= -f2
}
num_field() {
    printf '%s' "$1" | grep -oE "$2=[0-9]+" | head -n 1 | cut -d= -f2
}
session_handle_of() {
    local file=$1 out handle
    out=$(run_sudo tpm2_sessionconfig -T "$TCTI" "$file" 2>/dev/null) || return 1
    handle=$(printf '%s\n' "$out" | grep -iE 'Session-Handle:' | head -n 1 | awk '{print $2}') || return 1
    case "$handle" in 0x*) ;; *) return 1 ;; esac
    printf '0x%08x' "$handle"
}
classify_contextload_rejection() {
grep -q 'Esys_ContextLoad' <<<"$reuse_out" \
    || { printf '%s\n' "$reuse_out" >&2; fail "saved-session reuse did not fail at Esys_ContextLoad; attribution not established"; }
reuse_code=$(printf '%s' "$reuse_out" | grep -oE 'ErrorCode \(0x[0-9a-fA-F]+\)' | head -n 1 | grep -oE '0x[0-9a-fA-F]+' || true)
[ -n "$reuse_code" ] || fail "saved-session ContextLoad rejection has no exact TPM error code"
decode_out=$(run_sudo tpm2_rc_decode "$reuse_code" 2>&1) \
    || fail "tpm2_rc_decode failed for ContextLoad error $reuse_code"
save_text "$EVIDENCE_DIR/session-reuse-decode.out" "$decode_out"
reuse_code_num=$(printf '%d' "$reuse_code")
case "$reuse_code_num" in
    2305) grep -qi 'gap for context ID is too large' <<<"$decode_out" \
        || fail "code 0x901 decode mismatch (want context-gap meaning): $decode_out" ;;
    479) grep -qi 'integrity check failed' <<<"$decode_out" \
        || fail "code 0x1df decode mismatch (want integrity meaning): $decode_out" ;;
    459) grep -qi 'the handle is not correct for the use' <<<"$decode_out" \
        || fail "code 0x1cb decode mismatch (want handle-incorrect meaning): $decode_out" ;;
    *) fail "unexpected ContextLoad TPM error code $reuse_code (decoded: $decode_out); recovery stops (exact-code classification only)" ;;
esac
}

make_saved_sessions() {
    # Creates control (flushed same-epoch as positive control) and an
    # untouched test saved session in $EVIDENCE_DIR; echoes test handle.
    local ctrl_out flush_out start_out handle
    ctrl_out=$(run_sudo tpm2_startauthsession -T "$TCTI" --hmac-session -S "$EVIDENCE_DIR/control.session" 2>&1) \
        || { printf '%s\n' "$ctrl_out" >&2; fail "cannot create control saved session"; }
    run_sudo chmod 600 -- "$EVIDENCE_DIR/control.session" || fail "cannot chmod control session file"
validate_regular_file "$EVIDENCE_DIR/control.session" "control session file" 0
    flush_out=$(run_sudo tpm2_flushcontext -T "$TCTI" "$EVIDENCE_DIR/control.session" 2>&1) \
        || { printf '%s\n' "$flush_out" >&2; fail "same-epoch control saved-session load/flush failed"; }
    echo "ok: control saved session load/flush same-epoch succeeded" >&2
    start_out=$(run_sudo tpm2_startauthsession -T "$TCTI" --hmac-session -S "$EVIDENCE_DIR/test.session" 2>&1) \
        || { printf '%s\n' "$start_out" >&2; fail "cannot create test saved session"; }
    run_sudo chmod 600 -- "$EVIDENCE_DIR/test.session" || fail "cannot chmod test session file"
validate_regular_file "$EVIDENCE_DIR/test.session" "test session file" 0
    handle=$(session_handle_of "$EVIDENCE_DIR/test.session") || fail "cannot parse test session handle"
    printf '%s' "$handle"
}

if [ "$MODE" = "prepare" ]; then
    EVIDENCE_DIR=$(run_sudo mktemp -d "$FIXTURE_DIR/phase-c2-pre.XXXXXXXX") \
        || fail "cannot create C2 prepare evidence directory"
    case "$EVIDENCE_DIR" in "$FIXTURE_DIR"/phase-c2-pre.*) ;; *) fail "unexpected C2 evidence path" ;; esac
    validate_directory "$EVIDENCE_DIR" "C2 evidence directory"
    echo "evidence_dir=$EVIDENCE_DIR"

    echo "== C2 prepare: first TPM reads (loaded inventories)"
    loaded_before=$(run_sudo tpm2_getcap -T "$TCTI" handles-loaded-session 2>/dev/null) \
        || fail "cannot read loaded-session inventory"
    transient_before=$(run_sudo tpm2_getcap -T "$TCTI" handles-transient 2>/dev/null) \
        || fail "cannot read transient inventory"
    save_text "$EVIDENCE_DIR/loaded-sessions-before.txt" "$loaded_before"
    save_text "$EVIDENCE_DIR/transient-before.txt" "$transient_before"

    echo "== C2 prepare: fixture idle-state verification (read-only, no NV writes)"
    verify_out=$(run_fixture physical-verify --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
        || fail "physical-verify failed at C2 prepare"
    echo "verify: $verify_out"
    save_text "$EVIDENCE_DIR/verify-prepare.txt" "$verify_out"
    v_gen=$(num_field "$verify_out" generation) || fail "cannot parse generation"
    v_writes=$(num_field "$verify_out" nv_data_writes) || fail "cannot parse write count"
    v_writer=$(field "$verify_out" writer_name) || fail "cannot parse writer_name"
    v_delete=$(field "$verify_out" delete_name) || fail "cannot parse delete_name"
    [ "$v_gen" = "$EXPECTED_GENERATION" ] \
        || fail "generation is not the expected post-C1 generation $EXPECTED_GENERATION (run C2 only after C1 approval/completion)"
    [ "$v_writes" = "$EXPECTED_WRITES" ] || fail "write count is not the expected post-C1 count $EXPECTED_WRITES"
    [ "$v_writer" = "$EXPECTED_WRITER_NAME" ] || fail "writer key Name mismatch"
    [ "$v_delete" = "$EXPECTED_DELETE_NAME" ] || fail "delete key Name mismatch"
    v_anchor=$(field "$verify_out" anchor) || fail "cannot parse anchor"
    v_witness=$(field "$verify_out" witness) || fail "cannot parse witness"
    [ "$v_anchor" = "$EXPECTED_ANCHOR_CUR" ] \
        || fail "anchor differs from pinned physical C1 terminal anchor"
    [ "$v_witness" = "$EXPECTED_WITNESS_CUR" ] \
        || fail "witness differs from pinned physical C1 terminal witness"
    check_state c2-prepare "$EXPECTED_GENERATION" "$EXPECTED_WRITES" 0
    check_inventories
    epoch_before=$(tpm_epoch) || fail "cannot read TPM resetCount at C2 prepare"
    if [ "$TEST_MODE" -eq 0 ]; then
        [ "$epoch_before" -ge 353 ] \
            || fail "epoch_before=$epoch_before is below post-C1 physical epoch 353 (C2 prepare must run after C1 in epoch >= 353)"
    fi

    boot_id_pre=$(read_boot_id) || boot_id_pre=""
    if [ -z "$boot_id_pre" ] && [ "$TEST_MODE" -eq 1 ]; then boot_id_pre="unavailable-test-mode"; fi
    if [ "$boot_id_pre" != "unavailable-test-mode" ]; then
        grep -qE '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' <<<"$boot_id_pre" \
            || fail "Linux boot ID malformed at C2 prepare"
    fi

    echo "== C2 prepare: saved sessions (no NV writes)"
    test_handle=$(make_saved_sessions) || fail "saved-session preparation failed"
    test_session_sha=$(run_sudo sha256sum -- "$EVIDENCE_DIR/test.session" | cut -d' ' -f1) \
        || fail "cannot hash test session file"
    echo "ok: test saved session handle=$test_handle"

    epoch_prepare_end=$(tpm_epoch) || fail "cannot re-read TPM resetCount after saved-session preparation"
    require_epoch_unchanged "prepare (before/after saved-session creation)" "$epoch_before" "$epoch_prepare_end"
    echo "ok: epoch unchanged within prepare window (reset_count=$epoch_prepare_end)"

    journal_cursor_pre="skipped-test-mode"
    if [ "$TEST_MODE" -eq 0 ]; then
        cursor_line=$(run_sudo journalctl --no-pager -n 1 --show-cursor 2>/dev/null | tail -n 1) \
            || fail "cannot read journal cursor at C2 prepare"
        journal_cursor_pre=$(printf '%s' "$cursor_line" | awk '{print $3}')
        case "$journal_cursor_pre" in
            's='*';b='*';'*) ;;
            *) fail "journal cursor malformed at C2 prepare: $cursor_line" ;;
        esac
        echo "ok: journal cursor recorded immediately before suspend boundary"
    fi

    suspend_states="unavailable"
    if [ -r /sys/power/state ]; then
        suspend_states=$(cat /sys/power/state) || suspend_states="unavailable"
    fi
    suspend_mem_sleep="unavailable"
    if [ -r /sys/power/mem_sleep ]; then
        suspend_mem_sleep=$(cat /sys/power/mem_sleep) || suspend_mem_sleep="unavailable"
    fi
    uptime_before=$(cat /proc/uptime 2>/dev/null) || uptime_before="unavailable"
    manifest=$(printf '%s\n' \
        "verify_line=$verify_out" \
        "epoch_before=$epoch_before" \
        "test_session_handle=$test_handle" \
        "test_session_sha256=$test_session_sha" \
        "suspend_states=$suspend_states" \
        "suspend_mem_sleep=$suspend_mem_sleep" \
        "anchor=$v_anchor" \
        "witness=$v_witness" \
        "uptime_before=$uptime_before" \
        "boot_id_pre=$boot_id_pre" \
        "epoch_prepare_end=$epoch_prepare_end" \
        "journal_cursor_pre=$journal_cursor_pre")
    save_text "$EVIDENCE_DIR/manifest.txt" "$manifest"
    echo "PHASE_C2_PREPARED evidence_dir=$EVIDENCE_DIR epoch=$epoch_before generation=$v_gen writes=$v_writes"
    echo "Next (separate approval): suspend the machine by your normal method, resume, log in, then run:"
    echo "  GATE7_C2_PRE_EVIDENCE_DIR=$EVIDENCE_DIR bash scripts/gate7-phase-c2-execution.sh post"
    echo "This script does not suspend the machine itself."
    exit 0
fi

# --- post ---
[ -n "${GATE7_C2_PRE_EVIDENCE_DIR:-}" ] \
    || fail "GATE7_C2_PRE_EVIDENCE_DIR must name the phase-c2-pre evidence directory"
PRE_EVIDENCE_DIR="$GATE7_C2_PRE_EVIDENCE_DIR"
case "$PRE_EVIDENCE_DIR" in
    "$FIXTURE_DIR"/phase-c2-pre.*) ;;
    *) fail "pre-suspend evidence dir does not match expected pattern: $PRE_EVIDENCE_DIR" ;;
esac
validate_directory "$PRE_EVIDENCE_DIR" "C2 pre evidence directory"
validate_regular_file "$PRE_EVIDENCE_DIR/manifest.txt" "C2 manifest" 0
validate_regular_file "$PRE_EVIDENCE_DIR/test.session" "test session file" 0
manifest_text=$(run_sudo cat -- "$PRE_EVIDENCE_DIR/manifest.txt") || fail "cannot read C2 manifest"
manifest_field() {
    local key=$1 val
    val=$(printf '%s\n' "$manifest_text" | grep -E "^${key}=" | head -n 1 | cut -d= -f2-) \
        || fail "manifest missing $key"
    [ -n "$val" ] || fail "manifest field $key empty"
    printf '%s' "$val"
}
expected_verify=$(manifest_field verify_line)
epoch_before=$(manifest_field epoch_before)
test_handle=$(manifest_field test_session_handle)
test_sha=$(manifest_field test_session_sha256)
test_handle=$(printf '0x%08x' "$test_handle")
boot_id_pre=$(manifest_field boot_id_pre)
boot_id_post=$(read_boot_id) || boot_id_post=""
if [ -z "$boot_id_post" ] && [ "$TEST_MODE" -eq 1 ]; then boot_id_post="unavailable-test-mode"; fi
require_same_boot_id "$boot_id_pre" "$boot_id_post"
now_sha=$(run_sudo sha256sum -- "$PRE_EVIDENCE_DIR/test.session" | cut -d' ' -f1) \
    || fail "cannot hash test session file"
[ "$now_sha" = "$test_sha" ] || fail "test session file changed since C2 prepare"

EVIDENCE_DIR=$(run_sudo mktemp -d "$FIXTURE_DIR/phase-c2-post.XXXXXXXX") \
    || fail "cannot create C2 post evidence directory"
case "$EVIDENCE_DIR" in "$FIXTURE_DIR"/phase-c2-post.*) ;; *) fail "unexpected C2 post evidence path" ;; esac
validate_directory "$EVIDENCE_DIR" "C2 post evidence directory"
echo "evidence_dir=$EVIDENCE_DIR"

echo "== C2 post: first TPM reads (loaded inventories)"
loaded_after=$(run_sudo tpm2_getcap -T "$TCTI" handles-loaded-session 2>/dev/null) \
    || fail "cannot read loaded-session inventory post-suspend"
transient_after=$(run_sudo tpm2_getcap -T "$TCTI" handles-transient 2>/dev/null) \
    || fail "cannot read transient inventory post-suspend"
save_text "$EVIDENCE_DIR/loaded-sessions-after.txt" "$loaded_after"
save_text "$EVIDENCE_DIR/transient-after.txt" "$transient_after"
epoch_after=$(tpm_epoch) || fail "cannot read TPM resetCount post-suspend"
case "$epoch_after" in ''|*[!0-9]*) fail "post-suspend resetCount malformed" ;; esac
case "$epoch_before" in ''|*[!0-9]*) fail "manifest epoch_before malformed" ;; esac
if [ "$epoch_after" = "$epoch_before" ]; then epoch_class="same-epoch-observed";
elif [ "$epoch_after" -gt "$epoch_before" ]; then epoch_class="epoch-advanced-observed";
else fail "TPM resetCount decreased across suspend (impossible); stop"; fi
echo "ok: epoch before=$epoch_before after=$epoch_after class=$epoch_class (observed, not assumed)"

echo "== C2 post: saved-session outcome across suspend (observation; either outcome recorded)"
session_copy="$EVIDENCE_DIR/test-session-post.copy"
run_sudo cp -- "$PRE_EVIDENCE_DIR/test.session" "$session_copy" \
    || fail "cannot copy saved test session for post-suspend attempt"
run_sudo chmod 600 -- "$session_copy" || fail "cannot chmod session copy"
validate_regular_file "$session_copy" "saved-session attempt copy" 0
copy_sha=$(run_sudo sha256sum -- "$session_copy" | cut -d' ' -f1) || fail "cannot hash session copy"
[ "$copy_sha" = "$test_sha" ] || fail "session copy hash differs from original artifact"
reuse_rc=0
reuse_out=$(run_sudo tpm2_flushcontext -T "$TCTI" "$session_copy" 2>&1) || reuse_rc=$?
save_text "$EVIDENCE_DIR/session-reuse.out" "$reuse_out"
orig_sha_after=$(run_sudo sha256sum -- "$PRE_EVIDENCE_DIR/test.session" | cut -d' ' -f1) \
    || fail "cannot re-hash original test session after attempt"
[ "$orig_sha_after" = "$test_sha" ] \
    || fail "original saved test session artifact mutated during attempt"
if [ "$reuse_rc" -eq 0 ]; then
    session_outcome="SESSION_SURVIVED_AFTER_SUSPEND"
else
    classify_contextload_rejection
    session_outcome="SESSION_INVALIDATED_AFTER_SUSPEND"
    echo "note: ContextLoad rejection was observed on the first post-resume attempt; association with the suspend interval rests on boot-ID/epoch/journal evidence, not causal proof by this attempt alone"
fi
epoch_post_attempt=$(tpm_epoch) || fail "cannot re-read TPM resetCount after post-resume ContextLoad attempt"
require_epoch_unchanged "post (first read to post-attempt)" "$epoch_after" "$epoch_post_attempt"
echo "ok: session_outcome=$session_outcome (original artifact sha256 unchanged; epoch unchanged within post window at $epoch_post_attempt)"

echo "== C2 post: fixture must be unchanged (read-only verification)"
verify_now=$(run_fixture physical-verify --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
    || fail "physical-verify failed post-suspend"
echo "verify: $verify_now"
save_text "$EVIDENCE_DIR/verify-post.txt" "$verify_now"
[ "$verify_now" = "$expected_verify" ] \
    || fail "fixture verify output changed across suspend (generation/anchor/witness/names/writes differ)"
vn_anchor=$(field "$verify_now" anchor) || fail "cannot parse post-suspend anchor"
vn_witness=$(field "$verify_now" witness) || fail "cannot parse post-suspend witness"
[ "$vn_anchor" = "$EXPECTED_ANCHOR_CUR" ] || fail "anchor differs from pinned C1 terminal anchor post-suspend"
[ "$vn_witness" = "$EXPECTED_WITNESS_CUR" ] || fail "witness differs from pinned C1 terminal witness post-suspend"
check_state c2-post "$EXPECTED_GENERATION" "$EXPECTED_WRITES" 0
check_inventories

if [ "$TEST_MODE" -eq 0 ]; then
    suspend_mem_sleep_now="unavailable"
    if [ -r /sys/power/mem_sleep ]; then suspend_mem_sleep_now=$(cat /sys/power/mem_sleep) || suspend_mem_sleep_now="unavailable"; fi
    suspend_states_now="unavailable"
    if [ -r /sys/power/state ]; then suspend_states_now=$(cat /sys/power/state) || suspend_states_now="unavailable"; fi
    echo "suspend capabilities: state=[$suspend_states_now] mem_sleep=[$suspend_mem_sleep_now] (prepare manifest: state=$(manifest_field suspend_states) mem_sleep=$(manifest_field suspend_mem_sleep))"
    echo "== C2 post: journal suspend/resume pair after prepare cursor (required)"
    journal_cursor_pre=$(manifest_field journal_cursor_pre)
    case "$journal_cursor_pre" in
        's='*';b='*';'*) ;;
        *) fail "manifest journal cursor malformed" ;;
    esac
    journal_entries=$(run_sudo journalctl --no-pager -k --cursor="$journal_cursor_pre" -n 500 2>/dev/null) \
        || fail "cannot read journal entries after prepare cursor"
    [ -n "$journal_entries" ] \
        || fail "no journal entries after prepare cursor; suspend evidence missing (historical entries do not count)"
    save_text "$EVIDENCE_DIR/journal-suspend.txt" "$journal_entries"
    suspend_mode_observed=$(printf '%s\n' "$journal_entries" | journal_suspend_pair_mode) \
        || fail "no completed suspend-entry/resume-exit pair after prepare cursor within this boot; refusing PHASE_C2_OBSERVATION_COMPLETE"
    echo "ok: suspend/resume pair observed after cursor; suspend_mode_observed=$suspend_mode_observed"
else
    save_text "$EVIDENCE_DIR/journal-suspend.txt" "skipped=test-mode"
fi

echo "PHASE_C2_OBSERVATION_COMPLETE epoch_before=$epoch_before epoch_after=$epoch_after epoch_class=$epoch_class session_outcome=$session_outcome suspend_mode_observed=${suspend_mode_observed:-skipped-test-mode} boot_id_pre=$boot_id_pre boot_id_post=$boot_id_post fixture_unchanged=yes generation=$EXPECTED_GENERATION nv_data_writes=$EXPECTED_WRITES"
echo "evidence_dir=$EVIDENCE_DIR pre_evidence_dir=$PRE_EVIDENCE_DIR"
echo "Phase C2 observation complete. No NV writes were performed by this script."
exit 0
