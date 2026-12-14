#!/usr/bin/env bash
# Guarded archival of a superseded canonical pending-candidate dir.
#
# The canonical pending dir (/var/lib/omafaze-disk/pending-candidate)
# may contain state imported for a candidate that has since been
# superseded (e.g. regenerated after a producer defect). Before a
# replacement candidate can be genesis-imported, the superseded
# state must leave the canonical path -- but never by unconditional
# deletion. This tool:
#   * requires an explicit gate env,
#   * confirms idle/phase-consistent rollout status,
#   * confirms issuer ledger generation/debits accounting,
#   * confirms the live genesis anchor value on the TPM,
#   * confirms there is no active/unresolved transaction,
#   * confirms the pending receipt + candidate bytes are exactly
#     the expected superseded candidate,
#   * archives (renames, never overwrites/deletes) the directory
#     under $STATE/archive/ with a timestamped name, preserving
#     contents, permissions and durability (syncs).
# Any unexpected state refuses with a named error; nothing is
# repaired, deleted, or overwritten automatically. After archival
# the canonical pending path is absent and the guarded genesis
# import in omafaze-omarchy-sync may import the replacement.
#
#   sudo env OMAFAZE_G3_ARCHIVE_PENDING=YES-ARCHIVE-SUPERSEDED-PENDING \
#     EXPECTED_SUPERSEDED_CANDIDATE_SHA256=<sha256> \
#     EXPECTED_GENESIS_SHA256=<genesis anchor value> \
#     EXPECTED_GENERATION=0 EXPECTED_NV_DEBITS=2 \
#     bash scripts/g3-archive-superseded-pending.sh
#
# G3_TEST_MODE=1 skips only the live-TPM anchor read (isolated
# fixtures without a TPM); every other check still runs.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

STATE_DIR="${OMAFAZE_STATE_DIR:-/var/lib/omafaze-disk}"
PENDING_DIR="$STATE_DIR/pending-candidate"
ACTIVE_DIR="$STATE_DIR/active"
ISSUER_DIR="$STATE_DIR/issuer"
ARCHIVE_DIR="$STATE_DIR/archive"
DISK_BIN="${OMAFAZE_DISK_BIN:-/usr/bin/omafaze-disk}"
TEST_MODE="${G3_TEST_MODE:-0}"

say() { echo "[g3-archive-pending] $*"; }
die() { say "FAILED: $*"; exit 1; }

[[ ${OMAFAZE_G3_ARCHIVE_PENDING:-} == "YES-ARCHIVE-SUPERSEDED-PENDING" ]] \
    || die "explicit gate OMAFAZE_G3_ARCHIVE_PENDING=YES-ARCHIVE-SUPERSEDED-PENDING required"
[[ ${EXPECTED_SUPERSEDED_CANDIDATE_SHA256:-} =~ ^[0-9a-f]{64}$ ]] \
    || die "EXPECTED_SUPERSEDED_CANDIDATE_SHA256 (64 lowercase hex) required"
[[ ${EXPECTED_GENESIS_SHA256:-} =~ ^[0-9a-f]{64}$ ]] \
    || die "EXPECTED_GENESIS_SHA256 (64 lowercase hex) required"
[[ ${EXPECTED_GENERATION:-} =~ ^[0-9]+$ ]] \
    || die "EXPECTED_GENERATION (nonnegative integer) required"
[[ ${EXPECTED_NV_DEBITS:-} =~ ^[0-9]+$ ]] \
    || die "EXPECTED_NV_DEBITS (nonnegative integer) required"
[[ -d $PENDING_DIR ]] || die "canonical pending dir missing: $PENDING_DIR (nothing to archive)"
[[ -x $DISK_BIN ]] || die "omafaze-disk binary missing: $DISK_BIN"

# --- pending receipt + candidate identity (exact superseded match) ---
receipt="$PENDING_DIR/generation-receipt.json"
[[ -s $receipt ]] || die "pending generation receipt missing: $receipt"
_receipt_check=$(python3 - "$receipt" "$EXPECTED_SUPERSEDED_CANDIDATE_SHA256" <<'PYEOF'
import json, sys
r = json.load(open(sys.argv[1]))
assert r.get("schema_version") == 1, "receipt schema_version != 1"
assert r.get("candidate_manifest_sha256") == sys.argv[2], \
    f"receipt candidate_manifest_sha256={r.get('candidate_manifest_sha256')} != expected superseded {sys.argv[2]}"
print("receipt-ok")
PYEOF
) || die "pending receipt does not confirm the expected superseded candidate: $_receipt_check"
[[ -s $PENDING_DIR/candidate.efi ]] || die "pending candidate.efi missing"
_cand_sha=$(sha256sum -- "$PENDING_DIR/candidate.efi" | awk '{print $1}')
[[ $_cand_sha == "$EXPECTED_SUPERSEDED_CANDIDATE_SHA256" ]] \
    || die "pending candidate.efi sha256=$_cand_sha != expected superseded $EXPECTED_SUPERSEDED_CANDIDATE_SHA256"
say "superseded candidate confirmed: receipt+candidate sha256=$EXPECTED_SUPERSEDED_CANDIDATE_SHA256"

# --- no active/unresolved transaction ---
if [[ -e $ACTIVE_DIR/phase.json ]]; then
    die "active rollout phase journal present ($ACTIVE_DIR/phase.json); refusing to archive pending state during an active transaction"
fi
if [[ -d $ACTIVE_DIR ]]; then
    _extra=$(find "$ACTIVE_DIR" -mindepth 1 -maxdepth 1 ! -name ".omafaze-transaction.lock" -print -quit)
    [[ -z $_extra ]] || die "unexpected entry in canonical active dir: $_extra (refusing)"
fi
say "no active transaction: OK"

# --- rollout status idle + phase-consistent ---
_status=$("$DISK_BIN" rollout-status 2>/dev/null) || die "rollout-status failed"
python3 -c '
import json, sys
s = json.loads(sys.argv[1])
assert s.get("phase") == "idle", f"phase={s.get('phase')}"
assert s.get("phase_consistent") is True, "phase_consistent is not true"
' "$_status" || die "rollout status is not idle/phase-consistent: $_status"
say "rollout status idle/consistent: OK"

# --- issuer ledger accounting (generation + cumulative debits) ---
ledger="$ISSUER_DIR/issuer-attempt.json"
[[ -s $ledger ]] || die "issuer ledger missing: $ledger"
python3 - "$ledger" "$EXPECTED_GENERATION" "$EXPECTED_NV_DEBITS" <<'PYEOF' \
    || die "issuer ledger genesis accounting mismatch (generation/debits/state)"
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("state") == "idle", f"ledger state={d.get('state')!r} != idle"
assert d.get("generation") == int(sys.argv[2]), f"generation={d.get('generation')} != {sys.argv[2]}"
assert d.get("nv_debits") == int(sys.argv[3]), f"nv_debits={d.get('nv_debits')} != {sys.argv[3]}"
print("ledger-ok")
PYEOF
say "issuer ledger accounting gen=$EXPECTED_GENERATION debits=$EXPECTED_NV_DEBITS: OK"

# --- live genesis anchor (skipped only in isolated test mode) ---
if [[ $TEST_MODE != "1" ]]; then
    command -v tpm2_nvread >/dev/null 2>&1 || die "tpm2_nvread unavailable for live genesis anchor confirmation"
    _live=$(tpm2_nvread -C 0x01500141 0x01500141 2>/dev/null | od -An -tx1 | tr -d ' \n') \
        || die "live anchor read failed"
    [[ $_live == "$EXPECTED_GENESIS_SHA256" ]] \
        || die "live genesis anchor=$_live != expected $EXPECTED_GENESIS_SHA256"
    say "live genesis anchor confirmed: $EXPECTED_GENESIS_SHA256"
else
    say "live genesis anchor check SKIPPED (G3_TEST_MODE=1 isolated fixture only)"
fi

# --- refuse double-archival of the same superseded candidate ---
if [[ -d $ARCHIVE_DIR ]]; then
    for _old in "$ARCHIVE_DIR"/pending-candidate-*/generation-receipt.json; do
        [[ -e $_old ]] || continue
        if grep -q "$EXPECTED_SUPERSEDED_CANDIDATE_SHA256" "$_old" 2>/dev/null; then
            die "superseded candidate already archived at ${_old%/generation-receipt.json}; refusing duplicate archival"
        fi
    done
fi

# --- atomic rename archive (no overwrite, no deletion) ---
mkdir -p -- "$ARCHIVE_DIR" && chmod 0700 "$ARCHIVE_DIR" || die "cannot create archive dir $ARCHIVE_DIR"
_ts=$(date +%Y%m%d%H%M%S)
dest="$ARCHIVE_DIR/pending-candidate-$_ts-${EXPECTED_SUPERSEDED_CANDIDATE_SHA256:0:8}"
[[ ! -e $dest ]] || die "archive destination already exists: $dest (refusing)"
mv -- "$PENDING_DIR" "$dest" || die "archive rename failed"
sync "$ARCHIVE_DIR"
sync "$STATE_DIR"
[[ ! -e $PENDING_DIR ]] || die "canonical pending still present after rename (unexpected)"
[[ -s $dest/generation-receipt.json && -s $dest/candidate.efi ]] \
    || die "archived pending state incomplete at $dest"
say "ARCHIVED_SUPERSEDED_PENDING dest=$dest"
say "canonical pending path is now absent; genesis import of the replacement candidate may proceed (separate gated step)"
