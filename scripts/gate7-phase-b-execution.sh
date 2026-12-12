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
set -u
umask 077

FIXTURE_DIR="${GATE7_FIXTURE_DIR:-/root/omafaze-physical-fixture}"
LUKS_FILE="$FIXTURE_DIR/disposable-luks.img"
STAGED="$FIXTURE_DIR/omafaze-coordinator"
ENV_CONFIRM="OMAFAZE_PHYSICAL_FIXTURE=DISPOSABLE-PHYSICAL-FIXTURE"
TCTI="${PHYSICAL_TCTI:-device:/dev/tpmrm0}"
ANCHOR_INDEX="0x01500137"
WITNESS_INDEX="0x01500138"

# Pinned Phase A completion evidence (source dd32d38). Any drift is a
# stop condition before mutation.
EXPECTED_STAGED_SHA256="5db9facf386628a977e191929214ff233cb12a0ff6244a32ff47bd6a00379364"
EXPECTED_LUKS_UUID="a8eab599-ed0b-474f-aeba-254dab55b6d3"
EXPECTED_GENESIS_ANCHOR="0fa19042682518e7f7a477f1c6d2dce06b39301c22d894b27f98de36de24ba60"
EXPECTED_GENESIS_WITNESS="c155227f0795fdb4cde7cf60e387d97dc35475cc24704618090b61983bf7ecf7"
EXPECTED_WRITER_NAME="dec52cbd9f881e653d0e5a4c8273f2e5ff166c2550179a65240acda1ce6ef6e6"
EXPECTED_DELETE_NAME="9963342b480966b0fdf06b6cbaa70453b57d3c0ef3b0eebb7522e71af37998bd"

fail() {
    echo "FAILED: $1" >&2
    exit 1
}

# One interactive prompt up front; per-command non-interactive sudo after.
if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
else
    sudo -v || fail "sudo authentication failed"
    SUDO="sudo -n"
fi
# shellcheck disable=SC2086
run_sudo() { timeout 60 $SUDO "$@"; }

$SUDO test -f "$LUKS_FILE" || fail "disposable LUKS file missing; run Phase A first"
luks_uuid=$(run_sudo cryptsetup luksUUID -- "$LUKS_FILE" 2>/dev/null) \
    || fail "cannot read disposable fixture LUKS UUID"
[ "$luks_uuid" = "$EXPECTED_LUKS_UUID" ] \
    || fail "fixture LUKS UUID mismatch (got $luks_uuid, expected $EXPECTED_LUKS_UUID)"

staged_file_type=$(run_sudo file -- "$STAGED")
case "$staged_file_type" in
    *"ELF 64-bit LSB pie executable, x86-64"*) ;;
    *) fail "staged binary is not an x86-64 ELF executable: $staged_file_type" ;;
esac
staged_magic=$(run_sudo head -c 4 -- "$STAGED" | od -An -tx1 | tr -d ' \n')
[ "$staged_magic" = "7f454c46" ] || fail "staged binary is not an ELF executable (magic=$staged_magic)"
staged_sha=$(run_sudo sha256sum -- "$STAGED" | cut -d' ' -f1)
[ "$staged_sha" = "$EXPECTED_STAGED_SHA256" ] \
    || fail "staged binary hash mismatch (got $staged_sha, expected pinned Phase A $EXPECTED_STAGED_SHA256); refusing to proceed"
cli_help=$($SUDO "$STAGED" --help 2>&1) || fail "staged binary --help failed"
for required in physical-verify physical-extend physical-reconcile; do
    grep -q -- "$required" <<<"$cli_help" || fail "staged binary is missing subcommand $required"
done
echo "staged x86-64 ELF binary (pinned sha256) + CLI surface verified"

run_fixture() {
    $SUDO env "$ENV_CONFIRM" "$STAGED" "$@"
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

state_summary() {
    # Prints: stage generation nv_data_writes deleted pending(0|1)
    run_sudo python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
print("%s %s %s %s %s" % (
    d.get("stage"), d.get("generation"), d.get("nv_data_writes"),
    str(d.get("deleted")).lower(),
    1 if d.get("pending") is not None else 0))
' "$FIXTURE_DIR/physical-state.json"
}

check_state() {
    # check_state <label> <want-generation> <want-writes> <want-pending>
    local label=$1 want_gen=$2 want_writes=$3 want_pending=$4 summary
    summary=$(state_summary) || fail "cannot read fixture state summary at $label"
    local st_stage st_gen st_writes st_deleted st_pending
    read -r st_stage st_gen st_writes st_deleted st_pending <<<"$summary"
    echo "state[$label]: stage=$st_stage generation=$st_gen nv_data_writes=$st_writes deleted=$st_deleted pending=$st_pending"
    [ "$st_stage" = "provisioned" ] && [ "$st_deleted" = "false" ] \
        || fail "fixture state stage/deleted mismatch at $label"
    [ "$st_gen" = "$want_gen" ] && [ "$st_writes" = "$want_writes" ] && [ "$st_pending" = "$want_pending" ] \
        || fail "fixture state mismatch at $label (want generation=$want_gen writes=$want_writes pending=$want_pending)"
}

nv_read_hex() {
    # nv_read_hex <index> — live NV data value as lowercase hex.
    run_sudo tpm2_nvread -T "$TCTI" -C "$1" -s 32 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n'
}

# Run an extend in the background, wait for its fault marker on stderr,
# then SIGKILL exactly the coordinator process. Process identification:
# the background job PID is the sudo supervisor; the coordinator PID is
# written by the inner root shell ($$ before exec, preserved across the
# exec into the coordinator) to a pidfile. Before any kill, the
# coordinator PID is validated (numeric, distinct from this script;
# under real sudo it is also distinct from the supervisor PID) and
# its /proc cmdline must contain the
# staged binary path and "physical-extend". No process-group or pattern
# kills are used. Arguments: cut value, phase, tag.
run_interrupted_extend() {
    local cut=$1 phase=$2 tag=$3
    local err_file="$FIXTURE_DIR/phase-b-$tag.err"
    local out_file="$FIXTURE_DIR/phase-b-$tag.out"
    local pid_file="$FIXTURE_DIR/phase-b-$tag.pid"
    run_sudo rm -f -- "$err_file" "$out_file" "$pid_file"
    # shellcheck disable=SC2086
    $SUDO bash -c '
        printf "%s\n" "$$" >"$3" || exit 97
        exec >"$1" 2>"$2"
        shift 3
        exec env "$@"
    ' _ "$out_file" "$err_file" "$pid_file" \
        "$ENV_CONFIRM" "OMAFAZE_ROLLOUT_CUT=$cut" "$STAGED" physical-extend \
        --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR" --phase "$phase" &
    local sup_pid=$!
    local coord_pid="" i=0 seen=0
    while [ $i -lt 240 ]; do
        if run_sudo grep -q "OMAFAZE_ROLLOUT_CUT:$cut" "$err_file" 2>/dev/null; then
            seen=1
            break
        fi
        if [ -z "$coord_pid" ] && run_sudo test -f "$pid_file"; then
            coord_pid=$(run_sudo cat -- "$pid_file" 2>/dev/null || true)
        fi
        if [ -n "$coord_pid" ] && ! run_sudo kill -0 "$coord_pid" 2>/dev/null; then
            echo "FAILED: interrupted extend ($tag) exited before fault marker (coordinator_pid=$coord_pid supervisor_pid=$sup_pid)" >&2
            run_sudo cat -- "$err_file" >&2 || true
            wait "$sup_pid" 2>/dev/null || true
            exit 1
        fi
        sleep 0.5
        i=$((i + 1))
    done
    if [ "$seen" -ne 1 ]; then
        echo "FAILED: timed out waiting for fault marker $cut ($tag); NOT killing any process on timing alone (coordinator_pid=${coord_pid:-unknown} supervisor_pid=$sup_pid); inspect before any manual action" >&2
        exit 1
    fi
    coord_pid=$(run_sudo cat -- "$pid_file" 2>/dev/null || true)
    case "$coord_pid" in
        ''|*[!0-9]*) fail "invalid coordinator pid '$coord_pid' for $tag; refusing to kill" ;;
    esac
    if [ "$coord_pid" = "$$" ]; then
        fail "coordinator pid collision with this script for $tag (pid=$coord_pid); refusing to kill"
    fi
    local coord_cmdline
    coord_cmdline=$(run_sudo sh -c 'tr "\0" " " <"$1"' _ "/proc/$coord_pid/cmdline" 2>/dev/null) \
        || fail "cannot read cmdline of coordinator pid $coord_pid for $tag; refusing to kill"
    case "$coord_cmdline" in
        *"$STAGED"*physical-extend*) ;;
        *) fail "coordinator pid $coord_pid cmdline does not match staged extend ($coord_cmdline); refusing to kill" ;;
    esac
    run_sudo kill -9 "$coord_pid" || fail "failed to SIGKILL verified coordinator pid $coord_pid ($tag)"
    wait "$sup_pid" 2>/dev/null || true
    if run_sudo kill -0 "$coord_pid" 2>/dev/null; then
        fail "coordinator pid $coord_pid still alive after SIGKILL ($tag)"
    fi
    echo "interrupted extend parked then killed: tag=$tag cut=$cut coordinator_pid=$coord_pid supervisor_pid=$sup_pid"
}

echo "== Phase B precondition: genesis verification (read-only)"
genesis_out=$(verify_state genesis)
anchor0=$(field "$genesis_out" anchor)
witness0=$(field "$genesis_out" witness)
[ -n "$anchor0" ] && [ -n "$witness0" ] || fail "could not parse genesis anchor/witness"
[ "$anchor0" = "$EXPECTED_GENESIS_ANCHOR" ] || fail "genesis anchor mismatch vs Phase A record"
[ "$witness0" = "$EXPECTED_GENESIS_WITNESS" ] || fail "genesis witness mismatch vs Phase A record"
[ "$(num_field "$genesis_out" generation)" = "0" ] || fail "genesis generation is not 0"
[ "$(num_field "$genesis_out" nv_data_writes)" = "2" ] || fail "genesis persisted write count is not 2"
[ "$(field "$genesis_out" writer_name)" = "$EXPECTED_WRITER_NAME" ] || fail "writer key Name mismatch vs Phase A record"
[ "$(field "$genesis_out" delete_name)" = "$EXPECTED_DELETE_NAME" ] || fail "delete key Name mismatch vs Phase A record"
check_state genesis 0 2 0
echo "ok: starting state matches Phase A (generation=0 writes=2 pending=none)"

echo "== Phase B: transition extend (uninterrupted)"
transition_out=$(run_fixture physical-extend \
    --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR" --phase transition) \
    || fail "transition extend failed"
echo "$transition_out"
anchor1=$(printf '%s' "$transition_out" | grep -oE 'PHYSICAL_FIXTURE_EXTENDED [0-9a-f]{64}' | awk '{print $2}')
[ -n "$anchor1" ] && [ "$anchor1" != "$anchor0" ] || fail "transition anchor did not advance as reported"
trans_out=$(verify_state after-transition)
anchor1v=$(field "$trans_out" anchor)
witness1v=$(field "$trans_out" witness)
[ "$anchor1v" = "$anchor1" ] || fail "post-transition anchor mismatch"
[ -n "$witness1v" ] && [ "$witness1v" != "$witness0" ] || fail "post-transition witness did not advance"
[ "$(num_field "$trans_out" generation)" = "1" ] || fail "post-transition generation is not 1"
[ "$(num_field "$trans_out" nv_data_writes)" = "4" ] || fail "post-transition persisted write count is not 4"

echo "== Phase B: finalization interrupted AFTER anchor advancement (successor case)"
run_interrupted_extend issuer-after-anchor-extend finalization successor
anchor_live=$(nv_read_hex "$ANCHOR_INDEX")
witness_live=$(nv_read_hex "$WITNESS_INDEX")
[ -n "$anchor_live" ] && [ "$anchor_live" != "$anchor1v" ] \
    || fail "successor anchor not observed live after interruption"
[ -n "$witness_live" ] && [ "$witness_live" != "$witness1v" ] \
    || fail "successor witness not observed live after interruption"
check_state successor-pending 1 6 1
reconciled=$(run_fixture physical-reconcile \
    --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
    || fail "successor reconciliation failed"
echo "$reconciled"
case "$reconciled" in
    *reconciled-successor*) echo "ok: successor reconciled without resubmission" ;;
    *) fail "unexpected reconciliation outcome: $reconciled" ;;
esac
after_rec_out=$(verify_state after-successor-reconcile)
[ "$(field "$after_rec_out" anchor)" = "$anchor_live" ] \
    && [ "$(field "$after_rec_out" witness)" = "$witness_live" ] \
    || fail "anchor/witness changed during successor reconciliation (resubmission suspected)"
[ "$(num_field "$after_rec_out" generation)" = "2" ] || fail "post-reconcile generation is not 2"
[ "$(num_field "$after_rec_out" nv_data_writes)" = "6" ] \
    || fail "post-reconcile persisted write count changed (NV write during reconciliation suspected)"
check_state successor-reconciled 2 6 0
anchor2=$anchor_live
witness2=$witness_live

echo "== Phase B: next extend interrupted AFTER witness advancement (predecessor case)"
run_interrupted_extend issuer-after-witness-extend transition predecessor
anchor_pre=$(nv_read_hex "$ANCHOR_INDEX")
witness_pre=$(nv_read_hex "$WITNESS_INDEX")
[ "$anchor_pre" = "$anchor2" ] || fail "anchor changed during predecessor interruption (unexpected)"
[ -n "$witness_pre" ] && [ "$witness_pre" != "$witness2" ] \
    || fail "witness did not advance during predecessor interruption"
check_state predecessor-pending 2 8 1
predecessor_err=$(mktemp)
if run_fixture physical-reconcile \
    --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR" 2>"$predecessor_err"; then
    rm -f -- "$predecessor_err"
    fail "same-epoch predecessor reconciliation unexpectedly succeeded (must refuse; requires Phase C reboot)"
else
    echo "ok: same-epoch predecessor retry refused as required"
    grep -q "cannot be recovered" "$predecessor_err" \
        || { cat "$predecessor_err" >&2; rm -f -- "$predecessor_err"; fail "predecessor refusal message mismatch (expected 'cannot be recovered')"; }
    rm -f -- "$predecessor_err"
fi
anchor_post=$(nv_read_hex "$ANCHOR_INDEX")
witness_post=$(nv_read_hex "$WITNESS_INDEX")
[ "$anchor_post" = "$anchor2" ] || fail "anchor changed during refused reconciliation"
[ "$witness_post" = "$witness_pre" ] || fail "witness changed during refused reconciliation"
check_state predecessor-refused 2 8 1

echo "PHASE_B_PREDECESSOR_PENDING_REBOOT_REQUIRED anchor=$anchor2 generation=2 nv_data_writes_debited=8 pending_generation=3"
echo "Phase B stops here: retry requires Phase C reboot approval. Do not rerun extends."
