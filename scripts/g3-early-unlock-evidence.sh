#!/usr/bin/env bash
# Early-unlock evidence collection (Gate G3 acceptance support).
# READ-ONLY. Run in the enrolled production boot after login:
#
#   sudo bash scripts/g3-early-unlock-evidence.sh
#
# Acceptance policy (fail-closed on authoritative evidence):
#   REQUIRED (any failure blocks):
#     - current boot is an Omafaze UKI entry with Secure Boot enabled
#     - trusted tmpfs handoff from THIS boot: boot_id bound to the
#       current boot, root-bound manifest bound to the expected raw
#       candidate UKI SHA-256 (when pinned), enrolled root UUID
#       bound (when pinned), and live PCR4/7/11/12 exactly equal to
#       the handoff tuple's closed form (decoded-byte compares)
#     - rollout-status --check-handoff in the production verifier:
#       phase-consistent, handoff-consistent, anchor at transition
#     - live root backed by /dev/mapper/omafaze-root[/@] over the
#       enrolled LUKS device (UUID bound when pinned)
#     - no explicit early-unlock failure evidence in journal/hook log
#   CORROBORATION ONLY (absence never blocks, presence never
#   substitutes for the required bindings above; explicit failure
#   markers DO block):
#     - journal OMAFAZE_EARLY_UNLOCK_OK / cryptsetup lines
#     - hook log presence/marker lines
# Journal timing and reconstructed PCR folds are corroboration;
# direct unlock-time PCR sampling does not exist by design.
# Writes only OUT_DIR. Exit 0 iff EARLY_UNLOCK_EVIDENCE_OK.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g3-unlock-evidence-$(date +%Y%m%d%H%M%S)}"
JOURNALCTL_BIN="${JOURNALCTL_BIN:-journalctl}"
BOOTCTL_BIN="${BOOTCTL_BIN:-bootctl}"
CRYPTSETUP_BIN="${CRYPTSETUP_BIN:-cryptsetup}"
FINDMNT_BIN="${FINDMNT_BIN:-findmnt}"
BLKID_BIN="${BLKID_BIN:-blkid}"
STAT_BIN="${STAT_BIN:-stat}"
DISK_BIN="${DISK_BIN:-/usr/bin/omafaze-disk}"
TPM2_NVREAD_BIN="${TPM2_NVREAD_BIN:-tpm2_nvread}"
ANCHOR_INDEX="${ANCHOR_INDEX:-0x01500141}"
WITNESS_INDEX="${WITNESS_INDEX:-0x01500142}"
BOOT_ID_FILE="${BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
PCR_SYSFS_DIR="${PCR_SYSFS_DIR:-/sys/class/tpm/tpm0/pcr-sha256}"
SYS_DEV_BLOCK_DIR="${SYS_DEV_BLOCK_DIR:-/sys/dev/block}"
MAPPER_DEV="${MAPPER_DEV:-/dev/mapper/omafaze-root}"
ESP_DIR="${ESP_DIR:-/boot}"
EXPECTED_MANIFEST="${EXPECTED_CANDIDATE_MANIFEST_SHA256:-}"
EXPECTED_LUKS_UUID="${EXPECTED_LUKS_UUID:-}"
mkdir -p -- "$OUT_DIR/raw" && chmod 0700 "$OUT_DIR" || { echo "FAILED: cannot create OUT_DIR/raw" >&2; exit 1; }
REPORT="$OUT_DIR/evidence-report.txt"
ERRLOG="$OUT_DIR/evidence-stderr.log"
: >"$REPORT"; : >>"$ERRLOG"
BLOCKERS=()
say() { echo "$*" | tee -a "$REPORT"; }
block() { say "BLOCKER: $*"; BLOCKERS+=("$1"); }

say "g3_early_unlock_evidence=1 out_dir=$OUT_DIR"
# Production acceptance requires both identity pins; omitting them
# silently downgrades manifest/root binding checks. Diagnostic
# unpinned runs require the explicit allow override and are
# labeled as such in the report.
if [[ -z $EXPECTED_MANIFEST && ${G3_EVIDENCE_ALLOW_UNPINNED:-0} != "1" ]]; then
    block "EXPECTED_CANDIDATE_MANIFEST_SHA256 required for production evidence acceptance (set G3_EVIDENCE_ALLOW_UNPINNED=1 only for diagnostic runs)"
fi
if [[ -z $EXPECTED_LUKS_UUID && ${G3_EVIDENCE_ALLOW_UNPINNED:-0} != "1" ]]; then
    block "EXPECTED_LUKS_UUID required for production evidence acceptance (set G3_EVIDENCE_ALLOW_UNPINNED=1 only for diagnostic runs)"
fi
if [[ -z $EXPECTED_MANIFEST || -z $EXPECTED_LUKS_UUID ]]; then
    say "NOTE: unpinned diagnostic mode (identity pins absent; acceptance bindings reduced)"
fi
boot_id=$(cat -- "$BOOT_ID_FILE" 2>>"$ERRLOG" || true)
say "boot_id=$boot_id"
[[ -n $boot_id ]] || block "boot ID unreadable"

boot_out=$("$BOOTCTL_BIN" status --no-pager 2>>"$ERRLOG" || true)
printf '%s\n' "$boot_out" >"$OUT_DIR/raw-bootctl.txt"
current_entry=$(printf '%s' "$boot_out" | awk -F': ' '/^[[:space:]]*Current Entry:/{v=$2; gsub(/^[ \t]+|[ \t]+$/,"",v); print v; exit}')
say "current_entry=${current_entry:-UNRESOLVED}"
case "$current_entry" in
    omafaze-*.efi) ;;
    *) block "current entry is not an Omafaze UKI (got: ${current_entry:-unresolved})" ;;
esac
printf '%s' "$boot_out" | grep -qiE "Secure Boot:.*enabled" \
    || block "bootctl does not report Secure Boot enabled"

# --- corroborative journal evidence ---
# Absence (unavailable journal, missing OK marker) is NOT a blocker:
# it neither substitutes for nor invalidates the authoritative
# bindings below. Explicit failure evidence DOES block.
journal_rc=0
journal_out=$("$JOURNALCTL_BIN" -b -o short-iso --no-pager 2>>"$ERRLOG") || journal_rc=$?
if [[ $journal_rc -ne 0 ]]; then
    say "journal: unavailable (journalctl rc=$journal_rc); corroboration absent (not a blocker; authoritative bindings below are primary)"
    journal_out=""
fi
printf '%s\n' "$journal_out" >"$OUT_DIR/raw/journal.txt" \
    || block "cannot write journal evidence file"
say "journal_sha256=$(sha256sum -- "$OUT_DIR/raw/journal.txt" | awk '{print $1}')"
if printf '%s' "$journal_out" | grep -q "OMAFAZE_EARLY_UNLOCK_OK"; then
    say "journal: OMAFAZE_EARLY_UNLOCK_OK present (corroboration)"
    printf '%s' "$journal_out" | grep "OMAFAZE_EARLY_UNLOCK_OK" | head -n 3 | tee -a "$REPORT" >/dev/null
else
    say "journal: no OMAFAZE_EARLY_UNLOCK_OK marker (corroboration absent; not a blocker)"
fi
if printf '%s' "$journal_out" | grep -qE "OMAFAZE_FB_FAIL|OMAFAZE_EARLY_UNLOCK_FAILED|No key available with this passphrase"; then
    block "journal shows explicit early-unlock failure/rejection evidence"
    printf '%s' "$journal_out" | grep -E "OMAFAZE_FB_FAIL|OMAFAZE_EARLY_UNLOCK_FAILED|No key available" | head -n 5 | tee -a "$REPORT" >/dev/null
fi
if printf '%s' "$journal_out" | grep -qiE "cryptsetup.*(successfully|Set up|activated)|Set up successfully.*doas|activated.*luks"; then
    say "journal: cryptsetup activation evidence present (corroboration)"
else
    say "journal: no cryptsetup activation line (corroboration only)"
fi

hook_log="${HOOK_LOG_FILE:-/run/omafaze-disk/early-unlock.log}"
if [[ -s $hook_log ]]; then
    say "hook_log_sha256=$(sha256sum -- "$hook_log" | awk '{print $1}') size=$("$STAT_BIN" -Lc%s -- "$hook_log")"
    cp -- "$hook_log" "$OUT_DIR/raw/early-unlock.log" 2>>"$ERRLOG" || true
    if grep -qE "OMAFAZE|activat|success|mapper" "$hook_log" 2>/dev/null; then
        say "hook_log: marker lines present (see evidence dir copy)"
    else
        say "hook_log: no marker lines found (corroboration absent; not a blocker)"
    fi
    if grep -qE "omafaze-diag-failure code=|OMAFAZE_EARLY_UNLOCK_FAILED|OMAFAZE_FB_FAIL" "$hook_log" 2>/dev/null; then
        block "hook log shows explicit early-unlock failure evidence"
        grep -E "omafaze-diag-failure code=|OMAFAZE_EARLY_UNLOCK_FAILED|OMAFAZE_FB_FAIL" "$hook_log" 2>/dev/null | head -n 5 | tee -a "$REPORT" >/dev/null
    fi
else
    say "hook_log: absent at $hook_log (corroboration absent; initramfs /run may have been cleaned)"
fi

status_out=$("$CRYPTSETUP_BIN" status omafaze-root 2>>"$ERRLOG" || true)
printf '%s\n' "$status_out" >"$OUT_DIR/raw/cryptsetup-status.txt" \
    || block "cannot write cryptsetup status evidence file"
say "mapper_status_first_line=$(printf '%s' "$status_out" | head -n1)"
printf '%s' "$status_out" | grep -q "is active" \
    || block "omafaze-root mapper is not active"
findmnt_out=$("$FINDMNT_BIN" -n -o SOURCE,OPTIONS / 2>>"$ERRLOG" || true)
say "root_findmnt: $findmnt_out"
printf '%s' "$findmnt_out" | grep -q "subvol=/@" \
    || block "root is not mounted from subvol=/@"

# --- authoritative bindings: trusted handoff, live anchor, PCRs ---
# Journal/hook-log markers above are corroboration only. The proof
# requires the tmpfs handoff from THIS boot (written by early-unlock
# before switch-root), bound to the expected candidate manifest and
# enrolled root, live PCRs exactly equal to the handoff tuple's
# closed form (decoded-byte compares), and production-verifier
# rollout-status --check-handoff (anchor at transition). Recovery/
# Type #1 boots have no handoff and cannot pass.
HANDOFF_FILE="${HANDOFF_FILE:-/run/omafaze-disk/boot/handoff.json}"
if [[ -s $HANDOFF_FILE ]]; then
    cp -- "$HANDOFF_FILE" "$OUT_DIR/raw/handoff.json" 2>>"$ERRLOG" \
        || block "cannot copy handoff evidence file"
    python3 - "$HANDOFF_FILE" "$boot_id" "$EXPECTED_MANIFEST" "${EXPECTED_LUKS_UUID:-}" "$PCR_SYSFS_DIR" <<'PYEOF' >>"$REPORT" 2>>"$ERRLOG" \
        || block "handoff binding validation failed (see above)"
import hashlib, json, sys
handoff_file, boot_id, expected_manifest, expected_luks_uuid, pcr_dir = sys.argv[1:6]
h = json.load(open(handoff_file))

def _bytes(v):
    return bytes(v)

def _hexbytes(s, what):
    s = s.strip()
    try:
        return bytes.fromhex(s)
    except ValueError:
        raise AssertionError(f"{what} is not hex: {s!r}")

# Boot identity: decoded-byte compare (case-insensitive by construction).
assert _bytes(h["boot_id"]) == _hexbytes(boot_id.replace("-", ""), "boot_id"), \
    f"handoff boot_id={_bytes(h['boot_id']).hex()} != current boot_id={boot_id}"
# Root binding (authoritative when pinned): handoff root UUID bytes.
if expected_luks_uuid:
    want_uuid = _hexbytes(expected_luks_uuid.replace("-", ""), "EXPECTED_LUKS_UUID")
    assert _bytes(h["root"]["uuid"]) == want_uuid, \
        f"handoff root uuid={_bytes(h['root']['uuid']).hex()} != expected LUKS {want_uuid.hex()}"
# Manifest binding: handoff.manifest_sha256 is the ROOT-BOUND
# manifest (Rust bind_manifest), not the raw UKI SHA-256:
#   bound = SHA256("omafaze-disk/rollout-manifest/v1\0" || raw_uki_sha
#                  || root_uuid || slot_be32 || header_sha256)
root = h["root"]
def _bound_manifest(raw_sha):
    return hashlib.sha256(
        b"omafaze-disk/rollout-manifest/v1\0" + raw_sha
        + _bytes(root["uuid"]) + int(root["slot"]).to_bytes(4, "big")
        + _bytes(root["header_sha256"])
    ).digest()
if expected_manifest:
    raw_want = _hexbytes(expected_manifest, "EXPECTED_CANDIDATE_MANIFEST_SHA256")
    assert _bound_manifest(raw_want) == _bytes(h["manifest_sha256"]), \
        f"handoff bound manifest={_bytes(h['manifest_sha256']).hex()} != bound(expected raw {raw_want.hex()})"
    print(f"handoff: boot_id bound, raw manifest={raw_want.hex()}, bound manifest={_bytes(h['manifest_sha256']).hex()}")
else:
    print(f"handoff: boot_id bound, bound manifest={_bytes(h['manifest_sha256']).hex()} (no raw expectation pinned)")
# Live PCRs (sysfs) must equal the handoff tuple's closed form
# exactly, compared as decoded bytes (sysfs presents uppercase hex).
def _read_pcr(n):
    return _hexbytes(open(f"{pcr_dir}/{n}").read(), f"PCR{n} sysfs value")
vals = h["unlock_tuple"]["values"]
closed11 = hashlib.sha256(
    _bytes(vals[2]) + hashlib.sha256(b"omafaze-disk/early-unlock-closed/v1").digest()
).digest()
expected_live = {4: _bytes(vals[0]), 7: _bytes(vals[1]), 11: closed11, 12: _bytes(vals[3])}
for n, want in expected_live.items():
    got = _read_pcr(n)
    assert got == want, f"PCR{n} live={got.hex()} != handoff closed expected={want.hex()}"
print("handoff: live PCR4/7/11/12 == closed tuple exactly (byte compare)")
PYEOF
    # ESP candidate file must hash to the RAW expected UKI SHA-256
    # (distinct from the root-bound manifest in handoff.json).
    if [[ -n $EXPECTED_MANIFEST ]]; then
        _cand_file="$ESP_DIR/EFI/Linux/omafaze-$EXPECTED_MANIFEST.efi"
        if [[ -s $_cand_file ]]; then
            [[ $(sha256sum -- "$_cand_file" | awk '{print $1}') == "$EXPECTED_MANIFEST" ]] \
                || block "ESP candidate file $_cand_file hash != expected raw UKI sha256"
        else
            say "note: ESP candidate file $_cand_file not readable from userspace (ESP may be unmounted); raw->bound manifest binding verified above"
        fi
    fi
else
    block "trusted handoff missing at $HANDOFF_FILE (recovery/Type #1 boots cannot pass enrolled proof)"
fi

# Anchor binding via the production verifier, in two modes:
#  * Transition boot (pre-finalize): rollout-status --check-handoff
#    re-verifies phase/anchor/handoff consistency against the live
#    TPM and protected repository; anchor_position must be
#    "transition". This is the G3 proof-boot acceptance path.
#  * Finalized boot (idle): --check-handoff is inapplicable by
#    design (no active rollout; real cleared status reports
#    phase=idle + anchor_position=idle), and transition validation
#    is NOT weakened to accommodate it. Instead require plain
#    rollout-status idle/idle/consistent, an idle issuer ledger
#    with consistent generation/debit accounting, live TPM
#    anchor+witness byte-equal to the ledger, and a FRESH
#    finalized boot: ledger anchor == this boot's handoff
#    unlock_anchor (byte compare). The handoff is this boot's
#    tmpfs record, boot-id/PCR/manifest/root bound above, so
#    equality proves the manifest-bound candidate itself booted
#    unattended AFTER finalization advanced the anchor to the
#    ledger terminal value.
#    Same-boot post-finalize acceptance is deliberately NOT
#    offered: in that boot the handoff records the pre-finalize
#    transition anchor, and ledger advancement + an advanced
#    loader default do not cryptographically bind the live
#    terminal anchor to this candidate's completed transition
#    (an unrelated terminal ledger state plus a manually
#    advanced default would satisfy those signals). Reboot and
#    collect evidence in the fresh finalized boot instead.
LEDGER_FILE="${LEDGER_FILE:-/var/lib/omafaze-disk/issuer/issuer-attempt.json}"
status_plain=$("$DISK_BIN" rollout-status 2>>"$ERRLOG") \
    || block "rollout-status failed (see stderr log)"
printf '%s\n' "$status_plain" >"$OUT_DIR/raw/rollout-status.json"
_status_pos=$(printf '%s' "$status_plain" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("anchor_position",""))' 2>/dev/null || true)
_status_phase=$(printf '%s' "$status_plain" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("phase",""))' 2>/dev/null || true)
if [[ $_status_pos == "transition" ]]; then
    status_json=$("$DISK_BIN" rollout-status --check-handoff 2>>"$ERRLOG") \
        || block "rollout-status --check-handoff failed (see stderr log)"
    printf '%s\n' "$status_json" >"$OUT_DIR/raw/rollout-status-check.json"
    if [[ -n $status_json ]]; then
        python3 - "$OUT_DIR/raw/rollout-status-check.json" <<'PYEOF' >>"$REPORT" 2>>"$ERRLOG" \
            || block "rollout-status anchor/phase binding validation failed (see above)"
import json, sys
st = json.load(open(sys.argv[1]))
assert st.get("phase_consistent") is True, f"phase_consistent != true: {st!r}"
assert st.get("handoff_consistent") is True, f"handoff_consistent != true: {st!r}"
assert str(st.get("anchor_position", "")).lower() == "transition", \
    f"anchor_position != transition: {st.get('anchor_position')!r}"
print("rollout-status: phase/handoff consistent, anchor at transition")
PYEOF
    fi
elif [[ $_status_pos == "idle" && $_status_phase == "idle" ]]; then
    # Live TPM anchor/witness must match the issuer ledger exactly
    # (rollout-status idle shortcut does not read the TPM, so this
    # is the independent live binding for finalized acceptance).
    _default_entry=$(printf '%s' "$boot_out" | awk -F': ' '/^[[:space:]]*Default Entry:/{v=$2; gsub(/^[ \t]+|[ \t]+$/,"",v); print v; exit}')
    python3 - "$OUT_DIR/raw/rollout-status.json" "$LEDGER_FILE" "$HANDOFF_FILE" "$_default_entry" "$EXPECTED_MANIFEST" "$current_entry" "$TPM2_NVREAD_BIN" "$ANCHOR_INDEX" "$WITNESS_INDEX" "$ERRLOG" <<'PYEOF' >>"$REPORT" 2>>"$ERRLOG" \
        || block "finalized-boot anchor binding validation failed (see above)"
import json, subprocess, sys
st = json.load(open(sys.argv[1]))
default_entry, expected_manifest, current_entry = sys.argv[4:7]
nvread_bin, anchor_index, witness_index, errlog_path = sys.argv[7:11]

def _nv_read(index):
    # NV data goes to stdout; diagnostics to stderr (captured to errlog).
    with open(errlog_path, "ab") as ef:
        for auth in (index, "o"):
            p = subprocess.run([nvread_bin, "-C", auth, index], capture_output=True)
            ef.write(p.stderr or b"")
            if p.returncode == 0 and len(p.stdout) == 32:
                return p.stdout
    raise AssertionError(f"live TPM NV read failed for index {index} (tpm2_nvread unavailable/denied)")
assert st.get("phase_consistent") is True, f"phase_consistent != true: {st!r}"
assert str(st.get("anchor_position", "")).lower() == "idle", \
    f"anchor_position != idle: {st.get('anchor_position')!r}"
assert str(st.get("phase", "")).lower() == "idle", f"phase != idle: {st.get('phase')!r}"
ledger = json.load(open(sys.argv[2]))
h = json.load(open(sys.argv[3]))
assert ledger.get("state") == "idle", f"issuer ledger state != idle: {ledger.get('state')!r}"
_gen = ledger.get("generation"); _deb = ledger.get("nv_debits")
assert isinstance(_gen, int) and _gen >= 2, f"issuer ledger generation invalid for a finalized state: {_gen!r}"
# Rust minimum-debits invariant (minimum_nv_debits): debits may exceed
# 2+2*generation after interrupted attempts (reservations are never
# refunded) but must never fall below it (rollback detection).
assert isinstance(_deb, int) and _deb >= 2 + 2 * _gen, f"issuer ledger NV accounting inconsistent (generation={_gen!r} nv_debits={_deb!r}, want debits>=2+2*generation)"
ledger_anchor = bytes(ledger["anchor"]["value"])
ledger_witness = bytes(ledger["witness"]["value"])
live_anchor = _nv_read(anchor_index)
live_witness = _nv_read(witness_index)
assert live_anchor == ledger_anchor, \
    f"live TPM anchor={live_anchor.hex()} != ledger anchor={ledger_anchor.hex()}"
assert live_witness == ledger_witness, \
    f"live TPM witness={live_witness.hex()} != ledger witness={ledger_witness.hex()}"
print("rollout-status: live TPM anchor+witness == issuer ledger (byte compare)")
handoff_anchor = bytes(h["unlock_anchor"]["value"])
assert ledger_anchor == handoff_anchor, \
    "finalized acceptance requires a fresh finalized boot (ledger anchor != this boot's handoff unlock_anchor; same-boot post-finalize evidence is not accepted -- reboot and recollect)"
print("rollout-status: finalized idle boot; ledger anchor == handoff unlock_anchor (byte compare, fresh finalized boot)")
PYEOF
    say "NOTE: finalized-boot mode - transition --check-handoff is inapplicable by design; acceptance rests on idle consistency + live-TPM/ledger equality + fresh-boot ledger==handoff anchor binding + the PCR/manifest/root bindings above (same-boot post-finalize evidence is rejected by design: reboot and recollect)"
else
    block "rollout-status phase/anchor ('$_status_phase'/'$_status_pos') is neither transition proof boot nor finalized idle boot; collector acceptance paths do not cover this state"
fi

# Live root must be backed by the omafaze-root mapper specifically.
# findmnt SOURCE for btrfs dm roots may carry subvolume notation
# (/dev/mapper/omafaze-root[/@]); strip any trailing [...] suffix.
_root_src=$("$FINDMNT_BIN" -n -o SOURCE / 2>>"$ERRLOG" || true)
_root_src_base="${_root_src%%\[*}"
case "$_root_src_base" in
    /dev/mapper/omafaze-root) say "root backing mapper: $_root_src" ;;
    *) block "live root is not backed by /dev/mapper/omafaze-root (source: ${_root_src:-unresolved})" ;;
esac
if [[ -n ${EXPECTED_LUKS_UUID:-} ]]; then
    # stat %t:%T prints HEX major:minor; /sys/dev/block/<dev> uses
    # DECIMAL major:minor. Convert explicitly (hex letters in the
    # major, e.g. fd=253, otherwise silently miss every slave).
    _root_dev_hex=$("$STAT_BIN" -Lc '%t:%T' "$MAPPER_DEV" 2>/dev/null || true)
    _maj_hex="${_root_dev_hex%%:*}"; _min_hex="${_root_dev_hex##*:}"
    _root_dev=$(printf '%d:%d' "0x$_maj_hex" "0x$_min_hex" 2>/dev/null || true)
    _slave_uuid=""
    for _slave in "$SYS_DEV_BLOCK_DIR/$_root_dev/slaves"/*; do
        [[ -e $_slave ]] || continue
        _slave_uuid=$("$BLKID_BIN" -s UUID -o value "/dev/${_slave##*/}" 2>/dev/null || true)
        [[ -n $_slave_uuid ]] && break
    done
    [[ ${_slave_uuid,,} == "${EXPECTED_LUKS_UUID,,}" ]] \
        || block "LUKS backing device UUID mismatch (expected $EXPECTED_LUKS_UUID, got ${_slave_uuid:-unresolved})"
fi

if [[ ${#BLOCKERS[@]} -gt 0 ]]; then
    say "EARLY_UNLOCK_EVIDENCE_BLOCKED blockers=${#BLOCKERS[@]}"
    for b in "${BLOCKERS[@]}"; do say "  - $b"; done
    say "report=$REPORT"
    exit 1
fi
say "EARLY_UNLOCK_EVIDENCE_OK boot_id=$boot_id entry=$current_entry"
say "NOTE: journal/hook-log markers are corroboration only; this evidence proves policy-authorized unseal + dm-crypt activation in this boot via authoritative handoff/PCR/anchor/root bindings. No secret material was collected."
say "report=$REPORT"
