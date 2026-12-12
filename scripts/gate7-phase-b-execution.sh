#!/usr/bin/env bash
# Gate 7 Phase B execution procedure (disposable physical validation).
#
# Preconditions: Phase A completed (fixture provisioned + genesis
# verified). Uses ONLY the staged ELF binary in the fixture directory.
# Sequence: verify genesis -> transition extend -> finalization extend
# interrupted AFTER anchor submission (successor reconciliation without
# resubmission) -> next extend interrupted AFTER witness advancement
# (same-epoch predecessor retry MUST refuse). The procedure stops with
# PHASE_B_PREDECESSOR_PENDING_REBOOT_REQUIRED after the predecessor
# interruption: no further mutation is attempted in Phase B; retry
# requires a Phase C reboot (new TPM epoch) under separate approval.
#
# NV write budget (persisted counter in fixture state): genesis 2 (Phase A)
# + transition 2 + finalization 2 + predecessor attempt debits 2 = 8 of 12.
# Actual physical data writes are fewer when an attempt parks before the
# anchor submit (witness write only).
set -u
umask 077

FIXTURE_DIR="${GATE7_FIXTURE_DIR:-/root/omafaze-physical-fixture}"
LUKS_FILE="$FIXTURE_DIR/disposable-luks.img"
STAGED="$FIXTURE_DIR/omafaze-coordinator"
ENV_CONFIRM="OMAFAZE_PHYSICAL_FIXTURE=DISPOSABLE-PHYSICAL-FIXTURE"
TCTI="${PHYSICAL_TCTI:-device:/dev/tpmrm0}"
ANCHOR_INDEX="0x01500137"
WITNESS_INDEX="0x01500138"

fail() {
    echo "FAILED: $1" >&2
    exit 1
}

[ -f "$LUKS_FILE" ] || fail "disposable LUKS file missing; run Phase A first"
staged_magic=$(sudo head -c 4 -- "$STAGED" | od -An -tx1 | tr -d ' \n')
[ "$staged_magic" = "7f454c46" ] || fail "staged binary is not an ELF executable (magic=$staged_magic); restage via the Phase A procedure"
cli_help=$(sudo "$STAGED" --help 2>&1) || fail "staged binary --help failed"
for required in physical-verify physical-extend physical-reconcile; do
    grep -q -- "$required" <<<"$cli_help" || fail "staged binary is missing subcommand $required"
done
echo "staged ELF binary + CLI surface verified"

run_fixture() {
    sudo env "$ENV_CONFIRM" "$STAGED" "$@"
}

verify_state() {
    local label=$1 out
    out=$(run_fixture physical-verify --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
        || fail "physical-verify failed at $label"
    echo "$label: $out"
    printf '%s\n' "$out"
}

field() {
    # field <verify-output> <anchor|witness>
    printf '%s' "$1" | grep -oE "$2=[0-9a-f]{64}" | head -n 1 | cut -d= -f2
}

nv_read_hex() {
    # nv_read_hex <index> — live NV data value as lowercase hex.
    sudo tpm2_nvread -T "$TCTI" -C "$1" -s 32 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n'
}

# Run an extend in the background, wait for its fault marker on stderr,
# then SIGKILL it. Arguments: cut value, phase, tag.
run_interrupted_extend() {
    local cut=$1 phase=$2 tag=$3
    local err_file="$FIXTURE_DIR/phase-b-$tag.err"
    local out_file="$FIXTURE_DIR/phase-b-$tag.out"
    sudo rm -f -- "$err_file" "$out_file"
    sudo env "$ENV_CONFIRM" OMAFAZE_ROLLOUT_CUT="$cut" "$STAGED" physical-extend \
        --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR" --phase "$phase" \
        >"$out_file" 2>"$err_file" &
    local pid=$!
    local i=0
    while [ $i -lt 240 ]; do
        if grep -q "OMAFAZE_ROLLOUT_CUT:$cut" "$err_file" 2>/dev/null; then
            break
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "FAILED: interrupted extend ($tag) exited before fault marker" >&2
            cat "$err_file" >&2
            exit 1
        fi
        sleep 0.5
        i=$((i + 1))
    done
    grep -q "OMAFAZE_ROLLOUT_CUT:$cut" "$err_file" 2>/dev/null \
        || fail "timed out waiting for fault marker $cut ($tag)"
    sudo kill -9 "$pid" 2>/dev/null || kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    echo "interrupted extend parked then killed: tag=$tag cut=$cut"
}

echo "== Phase B precondition: genesis verification"
genesis_out=$(verify_state genesis)
anchor0=$(field "$genesis_out" anchor)
witness0=$(field "$genesis_out" witness)
[ -n "$anchor0" ] && [ -n "$witness0" ] || fail "could not parse genesis anchor/witness"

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

echo "== Phase B: finalization interrupted AFTER anchor advancement (successor case)"
run_interrupted_extend issuer-after-anchor-extend finalization successor
anchor_live=$(nv_read_hex "$ANCHOR_INDEX")
witness_live=$(nv_read_hex "$WITNESS_INDEX")
[ -n "$anchor_live" ] && [ "$anchor_live" != "$anchor1v" ] \
    || fail "successor anchor not observed live after interruption"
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
anchor2=$anchor_live
witness2=$witness_live

echo "== Phase B: next extend interrupted AFTER witness advancement (predecessor case)"
run_interrupted_extend issuer-after-witness-extend transition predecessor
anchor_pre=$(nv_read_hex "$ANCHOR_INDEX")
witness_pre=$(nv_read_hex "$WITNESS_INDEX")
[ "$anchor_pre" = "$anchor2" ] || fail "anchor changed during predecessor interruption (unexpected)"
[ -n "$witness_pre" ] && [ "$witness_pre" != "$witness2" ] \
    || fail "witness did not advance during predecessor interruption"
if run_fixture physical-reconcile \
    --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR" >"$FIXTURE_DIR/phase-b-predecessor-reconcile.out" 2>"$FIXTURE_DIR/phase-b-predecessor-reconcile.err"; then
    fail "same-epoch predecessor reconciliation unexpectedly succeeded (must refuse; requires Phase C reboot)"
else
    echo "ok: same-epoch predecessor retry refused as required"
    grep -q "cannot be recovered" "$FIXTURE_DIR/phase-b-predecessor-reconcile.err" \
        || echo "note: refusal message differed; inspect phase-b-predecessor-reconcile.err"
fi
anchor_post=$(nv_read_hex "$ANCHOR_INDEX")
[ "$anchor_post" = "$anchor2" ] || fail "anchor changed during refused reconciliation"

echo "PHASE_B_PREDECESSOR_PENDING_REBOOT_REQUIRED anchor=$anchor2"
echo "Phase B stops here: retry requires Phase C reboot approval. Do not rerun extends."
