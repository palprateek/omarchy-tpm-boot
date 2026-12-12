#!/usr/bin/env bash
# Gate 7 Phase B execution procedure (disposable physical validation).
#
# Preconditions: Phase A completed (fixture provisioned + genesis
# verified) with the staged binary from source dd32d38. Uses ONLY the
# staged binary in the fixture directory, pinned by SHA-256 below.
# Sequence: verify genesis -> transition extend -> finalization extend
# interrupted AFTER anchor submission (successor reconciliation without
# resubmission) -> next extend interrupted AFTER witness advancement
# (same-epoch predecessor retry MUST refuse). The procedure stops with
# PHASE_B_PREDECESSOR_PENDING_REBOOT_REQUIRED after the predecessor
# interruption: no further mutation is attempted in Phase B; retry
# requires a Phase C reboot (new TPM epoch) under separate approval.
#
# NV accounting (persisted counter in fixture state, debited when the
# pending attempt is persisted, before any TPM mutation):
#   genesis (Phase A)          generation 0, debited/actual 2
#   transition extend          generation 1, debited/actual 4
#   finalization extend        generation 2, debited/actual 6
#     (interrupted after anchor response, reconciled as successor;
#      reconciliation itself performs no NV writes)
#   predecessor attempt        generation 3 pending, debited 8,
#     actual 7 (witness submitted, anchor never submitted)
# Hard budget cap in the fixture implementation: 12.
#
# Endpoint discipline: every coordinator operation and every
# independent NV/clock read uses the single explicit TCTI selected
# below. In normal (physical) mode this is fixed to
# device:/dev/tpmrm0 and any PHYSICAL_TCTI / pin / fixture-dir
# environment override is rejected. The explicit offline gate
# OMAFAZE_PHASE_B_TEST_MODE=1 (swtpm only) exists solely so the
# complete launcher can be exercised against disposable swtpm;
# without it the physical pins and endpoint are immutable here.
set -Eeuo pipefail
umask 077

TEST_MODE=0
if [ "${OMAFAZE_PHASE_B_TEST_MODE:-}" = "1" ]; then
    TEST_MODE=1
elif [ -n "${OMAFAZE_PHASE_B_TEST_MODE:-}" ]; then
    echo "FAILED: OMAFAZE_PHASE_B_TEST_MODE must be unset or exactly 1" >&2
    exit 1
fi

fail() {
    echo "FAILED: $1" >&2
    exit 1
}

PHYSICAL_TCTI_FIXED="device:/dev/tpmrm0"
if [ "$TEST_MODE" -eq 1 ]; then
    [ -n "${PHYSICAL_TCTI:-}" ] || fail "test mode requires explicit PHYSICAL_TCTI"
    case "$PHYSICAL_TCTI" in
        swtpm:path=*) ;;
        *) fail "test mode PHYSICAL_TCTI must be a swtpm:path= endpoint" ;;
    esac
    TCTI="$PHYSICAL_TCTI"
    [ -n "${GATE7_FIXTURE_DIR:-}" ] || fail "test mode requires GATE7_FIXTURE_DIR"
    for pin in EXPECTED_STAGED_SHA256 EXPECTED_LUKS_UUID EXPECTED_GENESIS_ANCHOR \
               EXPECTED_GENESIS_WITNESS EXPECTED_WRITER_NAME EXPECTED_DELETE_NAME; do
        [ -n "${!pin:-}" ] || fail "test mode requires $pin pin override"
    done
else
    if [ -n "${PHYSICAL_TCTI:-}" ]; then
        fail "PHYSICAL_TCTI override rejected in physical mode (fixed endpoint $PHYSICAL_TCTI_FIXED)"
    fi
    if [ -n "${GATE7_FIXTURE_DIR:-}" ]; then
        fail "GATE7_FIXTURE_DIR override rejected in physical mode"
    fi
    for pin in EXPECTED_STAGED_SHA256 EXPECTED_LUKS_UUID EXPECTED_GENESIS_ANCHOR \
               EXPECTED_GENESIS_WITNESS EXPECTED_WRITER_NAME EXPECTED_DELETE_NAME; do
        if [ -n "${!pin:-}" ]; then
            fail "$pin override rejected in physical mode"
        fi
    done
    TCTI="$PHYSICAL_TCTI_FIXED"
    EXPECTED_STAGED_SHA256="5db9facf386628a977e191929214ff233cb12a0ff6244a32ff47bd6a00379364"
    EXPECTED_LUKS_UUID="a8eab599-ed0b-474f-aeba-254dab55b6d3"
    EXPECTED_GENESIS_ANCHOR="0fa19042682518e7f7a477f1c6d2dce06b39301c22d894b27f98de36de24ba60"
    EXPECTED_GENESIS_WITNESS="c155227f0795fdb4cde7cf60e387d97dc35475cc24704618090b61983bf7ecf7"
    EXPECTED_WRITER_NAME="dec52cbd9f881e653d0e5a4c8273f2e5ff166c2550179a65240acda1ce6ef6e6"
    EXPECTED_DELETE_NAME="9963342b480966b0fdf06b6cbaa70453b57d3c0ef3b0eebb7522e71af37998bd"
fi

FIXTURE_DIR="${GATE7_FIXTURE_DIR:-/root/omafaze-physical-fixture}"
LUKS_FILE="$FIXTURE_DIR/disposable-luks.img"
STATE_FILE="$FIXTURE_DIR/physical-state.json"
SETUP_FILE="$FIXTURE_DIR/luks-setup.json"
STAGED="$FIXTURE_DIR/omafaze-coordinator"
ENV_CONFIRM="OMAFAZE_PHYSICAL_FIXTURE=DISPOSABLE-PHYSICAL-FIXTURE"
ANCHOR_INDEX="0x01500137"
WITNESS_INDEX="0x01500138"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) \
    || fail "cannot resolve script directory"
SUPERVISOR="$SCRIPT_DIR/gate7-phase-b-supervisor.py"
[ -f "$SUPERVISOR" ] && [ ! -L "$SUPERVISOR" ] \
    || fail "supervisor helper missing or a symlink: $SUPERVISOR"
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
    echo "FAILED: operator interruption ($sig); no automatic retry or kill; evidence preserved" >&2
    if [ -n "$EVIDENCE_DIR" ]; then
        echo "evidence_dir=$EVIDENCE_DIR" >&2
        # shellcheck disable=SC2086
        $SUDO sh -c 'for f in "$1"/*.status.json; do [ -f "$f" ] || continue; echo "--- $f"; cat -- "$f"; done' \
            _ "$EVIDENCE_DIR" >&2 || true
        echo "check status files for any surviving coordinator PID before manual action" >&2
    fi
    exit 130
}
trap on_err ERR

# One interactive prompt up front; per-command non-interactive sudo after.
if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
else
    sudo -v || fail "sudo authentication failed"
    SUDO="sudo -n"
fi
trap 'on_interrupt INT' INT
trap 'on_interrupt TERM' TERM
# shellcheck disable=SC2086
run_sudo() { timeout 60 $SUDO "$@"; }

validate_directory() {
    # validate_directory <path> <label> — real dir, root, 0700, no symlink.
    local path=$1 label=$2 meta owner ftype mode
    $SUDO test -d "$path" || fail "$label is not a directory: $path"
    if $SUDO test -L "$path"; then fail "$label must not be a symlink: $path"; fi
    meta=$(run_sudo stat -c '%U|%F|%a' -- "$path") || fail "cannot stat $label $path"
    IFS='|' read -r owner ftype mode <<<"$meta" || fail "cannot parse stat for $label"
    [ "$owner" = "root" ] && [ "$ftype" = "directory" ] && [ "$mode" = "700" ] \
        || fail "$label ownership/type/mode mismatch (owner=$owner type=$ftype mode=$mode): $path"
}

validate_regular_file() {
    # validate_regular_file <path> <label> <want-exec:0|1>
    local path=$1 label=$2 want_exec=$3 meta owner ftype mode
    local owner_digit group_digit other_digit
    $SUDO test -f "$path" || fail "$label is not a regular file: $path"
    if $SUDO test -L "$path"; then fail "$label must not be a symlink: $path"; fi
    meta=$(run_sudo stat -c '%U|%F|%a' -- "$path") || fail "cannot stat $label $path"
    IFS='|' read -r owner ftype mode <<<"$meta" || fail "cannot parse stat for $label"
    [ "$owner" = "root" ] && [ "$ftype" = "regular file" ] \
        || fail "$label ownership/type mismatch (owner=$owner type=$ftype): $path"
    [ "${#mode}" -eq 3 ] || fail "$label has unexpected mode/special bits: $mode"
    owner_digit=${mode:0:1}
    group_digit=${mode:1:1}
    other_digit=${mode:2:1}
    case "$group_digit" in 2|3|6|7) fail "$label is group-writable (mode=$mode): $path" ;; esac
    case "$other_digit" in 2|3|6|7) fail "$label is world-writable (mode=$mode): $path" ;; esac
    if [ "$want_exec" -eq 1 ]; then
        case "$owner_digit" in 1|3|5|7) ;; *) fail "$label is not owner-executable (mode=$mode): $path" ;; esac
    fi
}

validate_fixture() {
    validate_directory "$FIXTURE_DIR" "fixture directory"
    validate_regular_file "$STAGED" "staged binary" 1
    validate_regular_file "$LUKS_FILE" "disposable LUKS file" 0
    validate_regular_file "$STATE_FILE" "fixture state" 0
    validate_regular_file "$SETUP_FILE" "LUKS setup record" 0
}
validate_fixture

luks_uuid=$(run_sudo cryptsetup luksUUID -- "$LUKS_FILE" 2>/dev/null) \
    || fail "cannot read disposable fixture LUKS UUID"
[ "$luks_uuid" = "$EXPECTED_LUKS_UUID" ] \
    || fail "fixture LUKS UUID mismatch (got $luks_uuid, expected $EXPECTED_LUKS_UUID)"

staged_file_type=$(run_sudo file -- "$STAGED") || fail "cannot file staged binary"
case "$staged_file_type" in
    *"ELF 64-bit LSB pie executable, x86-64"*) ;;
    *) fail "staged binary is not an x86-64 ELF executable: $staged_file_type" ;;
esac
staged_magic=$(run_sudo head -c 4 -- "$STAGED" | od -An -tx1 | tr -d ' \n') \
    || fail "cannot read staged binary magic"
[ "$staged_magic" = "7f454c46" ] || fail "staged binary is not an ELF executable (magic=$staged_magic)"
staged_sha=$(run_sudo sha256sum -- "$STAGED" | cut -d' ' -f1) \
    || fail "cannot hash staged binary"
[ "$staged_sha" = "$EXPECTED_STAGED_SHA256" ] \
    || fail "staged binary hash mismatch (got $staged_sha, expected pinned Phase A $EXPECTED_STAGED_SHA256); refusing to proceed"
cli_help=$($SUDO "$STAGED" --help 2>&1) || fail "staged binary --help failed"
for required in physical-verify physical-extend physical-reconcile; do
    grep -q -- "$required" <<<"$cli_help" || fail "staged binary is missing subcommand $required"
done
echo "staged x86-64 ELF binary (pinned sha256) + CLI surface verified"
echo "TPM endpoint: $TCTI"

# Unique protected evidence directory for this run; previous runs'
# evidence is never deleted or overwritten by this procedure.
EVIDENCE_DIR=$(run_sudo mktemp -d "$FIXTURE_DIR/phase-b-run.XXXXXXXX") \
    || fail "cannot create per-run evidence directory in fixture dir"
case "$EVIDENCE_DIR" in
    "$FIXTURE_DIR"/phase-b-run.*) ;;
    *) fail "unexpected evidence directory path: $EVIDENCE_DIR" ;;
esac
evidence_suffix=${EVIDENCE_DIR#"$FIXTURE_DIR"/phase-b-run.}
case "$evidence_suffix" in
    ''|*[!A-Za-z0-9]*) fail "unexpected evidence directory suffix: $EVIDENCE_DIR" ;;
esac
validate_directory "$EVIDENCE_DIR" "evidence directory"
echo "evidence_dir=$EVIDENCE_DIR"

run_fixture() {
    $SUDO env -u OMAFAZE_ROLLOUT_CUT "PHYSICAL_TCTI=$TCTI" "$ENV_CONFIRM" "$STAGED" "$@"
}

verify_state() {
    local label=$1 out
    out=$(run_fixture physical-verify --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
        || fail "physical-verify failed at $label"
    echo "$label: $out"
    printf '%s\n' "$out"
}

field() {
    # field <verify-output> <anchor|witness|writer_name|delete_name>
    printf '%s' "$1" | grep -oE "$2=[0-9a-f]{64}" | head -n 1 | cut -d= -f2
}

num_field() {
    # num_field <verify-output> <generation|nv_data_writes>
    printf '%s' "$1" | grep -oE "$2=[0-9]+" | head -n 1 | cut -d= -f2
}

is_hex64() {
    local v=$1
    [ "${#v}" -eq 64 ] || return 1
    case "$v" in
        *[!0-9a-f]*) return 1 ;;
    esac
    return 0
}

state_summary() {
    # Prints: stage generation nv_data_writes deleted pending(0|1)
    run_sudo python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
print("%s %s %s %s %s" % (
    d.get("stage"), d.get("generation"), d.get("nv_data_writes"),
    str(d.get("deleted")).lower(),
    1 if d.get("pending") is not None else 0))
' "$STATE_FILE"
}

check_state() {
    # check_state <label> <want-generation> <want-writes> <want-pending>
    local label=$1 want_gen=$2 want_writes=$3 want_pending=$4 summary
    local st_stage st_gen st_writes st_deleted st_pending
    summary=$(state_summary) || fail "cannot read fixture state summary at $label"
    read -r st_stage st_gen st_writes st_deleted st_pending <<<"$summary" \
        || fail "cannot parse fixture state summary at $label"
    case "$st_gen$st_writes$st_pending" in
        *[!0-9]*) fail "fixture state summary has non-numeric fields at $label: $summary" ;;
    esac
    echo "state[$label]: stage=$st_stage generation=$st_gen nv_data_writes=$st_writes deleted=$st_deleted pending=$st_pending"
    [ "$st_stage" = "provisioned" ] && [ "$st_deleted" = "false" ] \
        || fail "fixture state stage/deleted mismatch at $label"
    [ "$st_gen" = "$want_gen" ] && [ "$st_writes" = "$want_writes" ] && [ "$st_pending" = "$want_pending" ] \
        || fail "fixture state mismatch at $label (want generation=$want_gen writes=$want_writes pending=$want_pending)"
}

pending_summary() {
    # Prints: generation phase predecessor successor witness_before
    #         witness_after reset_count   (values lowercase hex)
    run_sudo python3 -c '
import json, sys
def hx(v):
    if isinstance(v, dict) and "value" in v:
        v = v["value"]
    if isinstance(v, list):
        return bytes(v).hex()
    return str(v).lower()
d = json.load(open(sys.argv[1]))
p = d.get("pending")
if p is None:
    print("none")
else:
    print("%s %s %s %s %s %s %s" % (
        p.get("generation"), p.get("phase"),
        hx(p.get("predecessor")), hx(p.get("successor")),
        hx(p.get("witness_before")), hx(p.get("witness_after")),
        p.get("reset_count")))
' "$STATE_FILE"
}

check_pending() {
    # check_pending <label> <gen> <phase> <pred> <succ|*> <wbefore> <wafter> <reset>
    local label=$1 want_gen=$2 want_phase=$3 want_pred=$4 want_succ=$5 \
          want_wb=$6 want_wa=$7 want_reset=$8 summary
    local p_gen p_phase p_pred p_succ p_wb p_wa p_reset
    summary=$(pending_summary) || fail "cannot read pending attempt at $label"
    [ "$summary" != "none" ] || fail "expected pending attempt at $label, found none"
    read -r p_gen p_phase p_pred p_succ p_wb p_wa p_reset <<<"$summary" \
        || fail "cannot parse pending attempt at $label"
    echo "pending[$label]: generation=$p_gen phase=$p_phase predecessor=$p_pred successor=$p_succ witness_before=$p_wb witness_after=$p_wa reset_count=$p_reset"
    is_hex64 "$p_pred" || fail "pending predecessor is not 32 bytes at $label"
    is_hex64 "$p_succ" || fail "pending successor is not 32 bytes at $label"
    is_hex64 "$p_wb" || fail "pending witness_before is not 32 bytes at $label"
    is_hex64 "$p_wa" || fail "pending witness_after is not 32 bytes at $label"
    case "$p_reset" in ''|*[!0-9]*) fail "pending reset_count non-numeric at $label" ;; esac
    [ "$p_gen" = "$want_gen" ] && [ "$p_phase" = "$want_phase" ] \
        || fail "pending generation/phase mismatch at $label"
    [ "$p_pred" = "$want_pred" ] || fail "pending predecessor mismatch at $label"
    if [ "$want_succ" = "*" ]; then
        [ "$p_succ" != "$p_pred" ] || fail "pending successor equals predecessor at $label"
    else
        [ "$p_succ" = "$want_succ" ] || fail "pending successor mismatch at $label"
    fi
    [ "$p_wb" = "$want_wb" ] || fail "pending witness_before mismatch at $label"
    [ "$p_wa" = "$want_wa" ] || fail "pending witness_after mismatch at $label"
    [ "$p_reset" = "$want_reset" ] \
        || fail "pending reset_count mismatch at $label (want $want_reset, recorded $p_reset)"
}

tpm_epoch() {
    # Prints resetCount from the selected TPM endpoint.
    local out val
    out=$(run_sudo tpm2_readclock -T "$TCTI" 2>/dev/null) || return 1
    val=$(printf '%s\n' "$out" | grep -E '^[[:space:]]*(reset_count|resetCount):[[:space:]]*[0-9]+' \
        | head -n 1 | awk '{print $2}') || return 1
    case "$val" in
        ''|*[!0-9]*) return 1 ;;
    esac
    printf '%s\n' "$val"
}

nv_read_hex() {
    # nv_read_hex <index> — live NV data value; requires exactly 32 bytes.
    local idx=$1 hex
    hex=$(run_sudo tpm2_nvread -T "$TCTI" -C "$idx" -s 32 "$idx" 2>/dev/null \
        | od -An -tx1 | tr -d ' \n') || return 1
    is_hex64 "$hex" || return 1
    printf '%s' "$hex"
}

# Supervised interrupted extend. The pidfd supervisor (root) launches
# the coordinator in its own session, validates exe/argv/starttime,
# opens a pidfd, waits for the exact fault marker, re-validates, then
# SIGKILLs only via that pidfd. Unique per-run evidence files are
# written under $EVIDENCE_DIR and never overwritten. Supervisor exit
# codes: 0 marker-killed, 3 exited-before-marker, 4 timeout-surviving,
# 130 operator-interrupted, 2 validation refused, 5 kill-not-reaped.
run_interrupted_extend() {
    local cut=$1 phase=$2 tag=$3 status_line status_outcome status_marker status_signaled
    $SUDO python3 "$SUPERVISOR" \
        --staged "$STAGED" \
        --evidence-dir "$EVIDENCE_DIR" \
        --tag "$tag" \
        --cut "$cut" \
        --phase "$phase" \
        --luks-file "$LUKS_FILE" \
        --fixture-dir "$FIXTURE_DIR" \
        --tcti "$TCTI" \
        --timeout-seconds 120 \
        || fail "interrupted extend supervisor failed (tag=$tag cut=$cut); evidence preserved in $EVIDENCE_DIR/$tag.status.json — check for a surviving coordinator there; no automatic retry"
    status_line=$(run_sudo python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
print("%s %s %s" % (d.get("outcome"), str(d.get("marker_seen")).lower(),
                    str(d.get("signaled_via_pidfd")).lower()))
' "$EVIDENCE_DIR/$tag.status.json") \
        || fail "cannot read supervisor status for $tag"
    read -r status_outcome status_marker status_signaled <<<"$status_line" \
        || fail "cannot parse supervisor status for $tag"
    [ "$status_outcome" = "marker-killed" ] && [ "$status_marker" = "true" ] \
        && [ "$status_signaled" = "true" ] \
        || fail "supervisor status is not a verified marker kill for $tag ($status_line)"
    echo "interrupted extend supervised kill verified: tag=$tag cut=$cut"
}

echo "== Phase B precondition: genesis verification (read-only)"
genesis_out=$(verify_state genesis) || fail "genesis verification failed"
anchor0=$(field "$genesis_out" anchor) || fail "could not parse genesis anchor"
witness0=$(field "$genesis_out" witness) || fail "could not parse genesis witness"
gen0=$(num_field "$genesis_out" generation) || fail "could not parse genesis generation"
writes0=$(num_field "$genesis_out" nv_data_writes) || fail "could not parse genesis write count"
writer_name0=$(field "$genesis_out" writer_name) || fail "could not parse writer_name"
delete_name0=$(field "$genesis_out" delete_name) || fail "could not parse delete_name"
[ "$anchor0" = "$EXPECTED_GENESIS_ANCHOR" ] || fail "genesis anchor mismatch vs Phase A record"
[ "$witness0" = "$EXPECTED_GENESIS_WITNESS" ] || fail "genesis witness mismatch vs Phase A record"
[ "$gen0" = "0" ] || fail "genesis generation is not 0"
[ "$writes0" = "2" ] || fail "genesis persisted write count is not 2"
[ "$writer_name0" = "$EXPECTED_WRITER_NAME" ] || fail "writer key Name mismatch vs Phase A record"
[ "$delete_name0" = "$EXPECTED_DELETE_NAME" ] || fail "delete key Name mismatch vs Phase A record"
check_state genesis 0 2 0
epoch_start=$(tpm_epoch) || fail "cannot read TPM resetCount at genesis"
echo "ok: starting state matches Phase A (generation=0 writes=2 pending=none reset_count=$epoch_start)"

echo "== Phase B: transition extend (uninterrupted)"
transition_out=$(run_fixture physical-extend \
    --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR" --phase transition) \
    || fail "transition extend failed"
echo "$transition_out"
anchor1=$(printf '%s' "$transition_out" | grep -oE 'PHYSICAL_FIXTURE_EXTENDED [0-9a-f]{64}' | awk '{print $2}') \
    || fail "could not parse transition anchor from extend output"
[ -n "$anchor1" ] && [ "$anchor1" != "$anchor0" ] || fail "transition anchor did not advance as reported"
trans_out=$(verify_state after-transition) || fail "post-transition verification failed"
anchor1v=$(field "$trans_out" anchor) || fail "could not parse post-transition anchor"
witness1v=$(field "$trans_out" witness) || fail "could not parse post-transition witness"
gen1=$(num_field "$trans_out" generation) || fail "could not parse post-transition generation"
writes1=$(num_field "$trans_out" nv_data_writes) || fail "could not parse post-transition write count"
[ "$anchor1v" = "$anchor1" ] || fail "post-transition anchor mismatch"
[ -n "$witness1v" ] && [ "$witness1v" != "$witness0" ] || fail "post-transition witness did not advance"
[ "$gen1" = "1" ] || fail "post-transition generation is not 1"
[ "$writes1" = "4" ] || fail "post-transition persisted write count is not 4"
# Explicit gate: no pending attempt may remain before finalization.
check_state after-transition 1 4 0

echo "== Phase B: finalization interrupted AFTER anchor advancement (successor case)"
epoch_successor_start=$(tpm_epoch) || fail "cannot read TPM resetCount before successor interruption"
run_interrupted_extend issuer-after-anchor-extend finalization successor
epoch_successor_after=$(tpm_epoch) || fail "cannot read TPM resetCount after successor interruption"
[ "$epoch_successor_after" = "$epoch_successor_start" ] \
    || fail "TPM resetCount changed during successor interruption (epoch evidence only; not session-retirement proof)"
anchor_live=$(nv_read_hex "$ANCHOR_INDEX") \
    || fail "anchor NV read did not return exactly 32 bytes after successor interruption"
witness_live=$(nv_read_hex "$WITNESS_INDEX") \
    || fail "witness NV read did not return exactly 32 bytes after successor interruption"
[ "$anchor_live" != "$anchor1v" ] || fail "successor anchor not observed live after interruption"
[ "$witness_live" != "$witness1v" ] || fail "successor witness not observed live after interruption"
check_state successor-pending 1 6 1
check_pending successor-pending 2 finalization "$anchor1v" "$anchor_live" \
    "$witness1v" "$witness_live" "$epoch_successor_start"
reconciled=$(run_fixture physical-reconcile \
    --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
    || fail "successor reconciliation failed"
echo "$reconciled"
case "$reconciled" in
    *reconciled-successor*) echo "ok: successor reconciled without resubmission" ;;
    *) fail "unexpected reconciliation outcome: $reconciled" ;;
esac
epoch_successor_reconciled=$(tpm_epoch) || fail "cannot read TPM resetCount after successor reconciliation"
[ "$epoch_successor_reconciled" = "$epoch_successor_start" ] \
    || fail "TPM resetCount changed during successor reconciliation"
after_rec_out=$(verify_state after-successor-reconcile) || fail "post-reconcile verification failed"
anchor2v=$(field "$after_rec_out" anchor) || fail "could not parse post-reconcile anchor"
witness2v=$(field "$after_rec_out" witness) || fail "could not parse post-reconcile witness"
gen2=$(num_field "$after_rec_out" generation) || fail "could not parse post-reconcile generation"
writes2=$(num_field "$after_rec_out" nv_data_writes) || fail "could not parse post-reconcile write count"
[ "$anchor2v" = "$anchor_live" ] && [ "$witness2v" = "$witness_live" ] \
    || fail "anchor/witness changed during successor reconciliation (resubmission suspected)"
[ "$gen2" = "2" ] || fail "post-reconcile generation is not 2"
[ "$writes2" = "6" ] \
    || fail "post-reconcile persisted write count changed (NV write during reconciliation suspected)"
check_state successor-reconciled 2 6 0
anchor2=$anchor_live
witness2=$witness_live

echo "== Phase B: next extend interrupted AFTER witness advancement (predecessor case)"
epoch_pre_start=$(tpm_epoch) || fail "cannot read TPM resetCount before predecessor interruption"
run_interrupted_extend issuer-after-witness-extend transition predecessor
epoch_pre_after=$(tpm_epoch) || fail "cannot read TPM resetCount after predecessor interruption"
[ "$epoch_pre_after" = "$epoch_pre_start" ] \
    || fail "TPM resetCount changed during predecessor interruption (epoch evidence only; not session-retirement proof)"
anchor_pre=$(nv_read_hex "$ANCHOR_INDEX") \
    || fail "anchor NV read did not return exactly 32 bytes after predecessor interruption"
witness_pre=$(nv_read_hex "$WITNESS_INDEX") \
    || fail "witness NV read did not return exactly 32 bytes after predecessor interruption"
[ "$anchor_pre" = "$anchor2" ] || fail "anchor changed during predecessor interruption (unexpected)"
[ "$witness_pre" != "$witness2" ] || fail "witness did not advance during predecessor interruption"
check_state predecessor-pending 2 8 1
check_pending predecessor-pending 3 transition "$anchor2" "*" \
    "$witness2" "$witness_pre" "$epoch_pre_start"
# Capture reconcile output inside the protected evidence directory
# (redirection performed by the root shell; no ambient /tmp reliance).
predecessor_out="$EVIDENCE_DIR/predecessor-reconcile.out"
predecessor_err="$EVIDENCE_DIR/predecessor-reconcile.err"
if $SUDO bash -c '
    exec >"$1" 2>"$2"
    shift 2
    exec env -u OMAFAZE_ROLLOUT_CUT "PHYSICAL_TCTI=$1" "$2" "$3" \
        physical-reconcile --luks-file "$4" --fixture-dir "$5"
' _ "$predecessor_out" "$predecessor_err" "$TCTI" "$ENV_CONFIRM" "$STAGED" \
    "$LUKS_FILE" "$FIXTURE_DIR"; then
    fail "same-epoch predecessor reconciliation unexpectedly succeeded (must refuse; requires Phase C reboot); evidence preserved in $EVIDENCE_DIR"
else
    echo "ok: same-epoch predecessor retry refused as required"
    run_sudo grep -q "cannot be recovered" "$predecessor_err" \
        || { run_sudo cat -- "$predecessor_err" >&2 || true; fail "predecessor refusal message mismatch (expected 'cannot be recovered'); evidence preserved in $EVIDENCE_DIR"; }
fi
epoch_pre_refused=$(tpm_epoch) || fail "cannot read TPM resetCount after predecessor refusal"
[ "$epoch_pre_refused" = "$epoch_pre_start" ] \
    || fail "TPM resetCount changed during predecessor refusal"
anchor_post=$(nv_read_hex "$ANCHOR_INDEX") \
    || fail "anchor NV read did not return exactly 32 bytes after predecessor refusal"
witness_post=$(nv_read_hex "$WITNESS_INDEX") \
    || fail "witness NV read did not return exactly 32 bytes after predecessor refusal"
[ "$anchor_post" = "$anchor2" ] || fail "anchor changed during refused reconciliation"
[ "$witness_post" = "$witness_pre" ] || fail "witness changed during refused reconciliation"
check_state predecessor-refused 2 8 1

echo "PHASE_B_PREDECESSOR_PENDING_REBOOT_REQUIRED anchor=$anchor2 generation=2 nv_data_writes_debited=8 pending_generation=3 reset_count=$epoch_pre_refused"
echo "evidence_dir=$EVIDENCE_DIR"
echo "Phase B stops here: retry requires Phase C reboot approval. Do not rerun extends."
exit 0
