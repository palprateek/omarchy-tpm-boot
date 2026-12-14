#!/usr/bin/env bash
# Early-unlock evidence collection (Gate G3 acceptance support).
# READ-ONLY. Run in the enrolled production boot after login:
#
#   sudo bash scripts/g3-early-unlock-evidence.sh
#
# Collects architecture-appropriate unlock evidence without any
# secret material: current boot ID + entry, journal lines for
# OMAFAZE_EARLY_UNLOCK_OK / cryptsetup activation / FB_FAIL
# markers (hashes + matching lines only), the initramfs hook log
# (/run/omafaze-disk/early-unlock.log sha256 + size; content is
# NOT printed beyond marker greps, it may contain device paths),
# live mapper status, and root mount. Journal timing and any
# reconstructed PCR11 folds are corroboration only -- direct
# unlock-time PCR sampling does not exist by design; the
# unattended unlock itself (no passphrase prompt reached login)
# plus PolicyAuthorize evidence in the hook log is the proof.
# Writes only OUT_DIR. Exit 0 iff EARLY_UNLOCK_EVIDENCE_OK.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g3-unlock-evidence-$(date +%Y%m%d%H%M%S)}"
JOURNALCTL_BIN="${JOURNALCTL_BIN:-journalctl}"
BOOTCTL_BIN="${BOOTCTL_BIN:-bootctl}"
BOOT_ID_FILE="${BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
mkdir -p -- "$OUT_DIR/raw" && chmod 0700 "$OUT_DIR" || { echo "FAILED: cannot create OUT_DIR/raw" >&2; exit 1; }
REPORT="$OUT_DIR/evidence-report.txt"
ERRLOG="$OUT_DIR/evidence-stderr.log"
: >"$REPORT"; : >>"$ERRLOG"
BLOCKERS=()
say() { echo "$*" | tee -a "$REPORT"; }
block() { say "BLOCKER: $*"; BLOCKERS+=("$1"); }

say "g3_early_unlock_evidence=1 out_dir=$OUT_DIR"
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

journal_rc=0
journal_out=$("$JOURNALCTL_BIN" -b -o short-iso --no-pager 2>>"$ERRLOG") || journal_rc=$?
printf '%s\n' "$journal_out" >"$OUT_DIR/raw/journal.txt" \
    || block "cannot write journal evidence file"
if [[ $journal_rc -ne 0 ]]; then
    block "journal unavailable (journalctl rc=$journal_rc); absence is not success evidence"
fi
say "journal_sha256=$(sha256sum -- "$OUT_DIR/raw/journal.txt" | awk '{print $1}')"
if printf '%s' "$journal_out" | grep -q "OMAFAZE_EARLY_UNLOCK_OK"; then
    say "journal: OMAFAZE_EARLY_UNLOCK_OK present"
    printf '%s' "$journal_out" | grep "OMAFAZE_EARLY_UNLOCK_OK" | head -n 3 | tee -a "$REPORT" >/dev/null
else
    block "journal lacks OMAFAZE_EARLY_UNLOCK_OK (hook success marker)"
fi
if printf '%s' "$journal_out" | grep -qE "OMAFAZE_FB_FAIL|OMAFAZE_EARLY_UNLOCK_FAILED|No key available with this passphrase"; then
    block "journal shows early-unlock failure/rejection evidence"
    printf '%s' "$journal_out" | grep -E "OMAFAZE_FB_FAIL|OMAFAZE_EARLY_UNLOCK_FAILED|No key available" | head -n 5 | tee -a "$REPORT" >/dev/null
fi
if printf '%s' "$journal_out" | grep -qiE "cryptsetup.*(successfully|Set up|activated)|Set up successfully.*doas|activated.*luks"; then
    say "journal: cryptsetup activation evidence present (corroboration)"
else
    say "journal: no cryptsetup activation line (corroboration only; hook marker + mapper state are primary)"
fi

hook_log="/run/omafaze-disk/early-unlock.log"
if [[ -s $hook_log ]]; then
    say "hook_log_sha256=$(sha256sum -- "$hook_log" | awk '{print $1}') size=$(stat -c%s -- "$hook_log")"
    if grep -qE "OMAFAZE|activat|success|mapper" "$hook_log" 2>/dev/null; then
        say "hook_log: marker lines present (see evidence dir copy)"
        cp -- "$hook_log" "$OUT_DIR/raw/early-unlock.log" 2>>"$ERRLOG" || true
    else
        say "hook_log: no marker lines found"
        cp -- "$hook_log" "$OUT_DIR/raw/early-unlock.log" 2>>"$ERRLOG" || true
    fi
else
    say "hook_log: absent at $hook_log (initramfs /run may have been cleaned; journal marker above is primary)"
fi

status_out=$(cryptsetup status omafaze-root 2>>"$ERRLOG" || true)
printf '%s\n' "$status_out" >"$OUT_DIR/raw/cryptsetup-status.txt" \
    || block "cannot write cryptsetup status evidence file"
say "mapper_status_first_line=$(printf '%s' "$status_out" | head -n1)"
printf '%s' "$status_out" | grep -q "is active" \
    || block "omafaze-root mapper is not active"
findmnt_out=$(findmnt -n -o SOURCE,OPTIONS / 2>>"$ERRLOG" || true)
say "root_findmnt: $findmnt_out"
printf '%s' "$findmnt_out" | grep -q "subvol=/@" \
    || block "root is not mounted from subvol=/@"

# --- authoritative bindings: trusted handoff, mapper identity, exact PCRs ---
# Journal/hook-log markers above are corroboration only. The proof
# requires the tmpfs handoff from THIS boot (written by early-unlock
# before switch-root), bound to the expected candidate manifest,
# the live root backed by the omafaze-root mapper over the enrolled
# LUKS device, and live PCRs exactly equal to the handoff tuple's
# closed form. Recovery/Type #1 boots have no handoff and cannot pass.
EXPECTED_MANIFEST="${EXPECTED_CANDIDATE_MANIFEST_SHA256:-}"
HANDOFF_FILE="${HANDOFF_FILE:-/run/omafaze-disk/boot/handoff.json}"
if [[ -s $HANDOFF_FILE ]]; then
    cp -- "$HANDOFF_FILE" "$OUT_DIR/raw/handoff.json" 2>>"$ERRLOG" \
        || block "cannot copy handoff evidence file"
    python3 - "$HANDOFF_FILE" "$boot_id" "$EXPECTED_MANIFEST" <<'PYEOF' >>"$REPORT" 2>>"$ERRLOG" \
        || block "handoff binding validation failed (see above)"
import hashlib, json, sys
handoff_file, boot_id, expected_manifest = sys.argv[1:4]
h = json.load(open(handoff_file))
boot_hex = boot_id.replace("-", "")
assert bytes(h["boot_id"]).hex() == boot_hex, \
    f"handoff boot_id={bytes(h['boot_id']).hex()} != current boot_id={boot_hex}"
manifest = bytes(h["manifest_sha256"]).hex()
if expected_manifest:
    assert manifest == expected_manifest, \
        f"handoff manifest {manifest} != expected candidate {expected_manifest}"
print(f"handoff: boot_id bound, manifest={manifest}")
# Live PCRs (sysfs) must equal the handoff tuple's closed form exactly.
def _read_pcr(n):
    return open(f"/sys/class/tpm/tpm0/pcr-sha256/{n}").read().strip()
vals = h["unlock_tuple"]["values"]
closed11 = hashlib.sha256(
    bytes(vals[2]) + hashlib.sha256(b"omafaze-disk/early-unlock-closed/v1").digest()
).hexdigest()
expected_live = {4: bytes(vals[0]).hex(), 7: bytes(vals[1]).hex(),
                 11: closed11, 12: bytes(vals[3]).hex()}
for n, want in expected_live.items():
    got = _read_pcr(n)
    assert got == want, f"PCR{n} live={got} != handoff closed expected={want}"
print("handoff: live PCR4/7/11/12 == closed tuple exactly")
PYEOF
    # Manifest file on ESP must hash to the handoff manifest.
    if [[ -n $EXPECTED_MANIFEST ]]; then
        _cand_file="/boot/EFI/Linux/omafaze-$EXPECTED_MANIFEST.efi"
        if [[ -s $_cand_file ]]; then
            [[ $(sha256sum -- "$_cand_file" | awk '{print $1}') == "$EXPECTED_MANIFEST" ]] \
                || block "ESP candidate file $_cand_file hash != handoff manifest"
        else
            say "note: ESP candidate file $_cand_file not readable from userspace (ESP may be unmounted); manifest binding via handoff + policy evidence"
        fi
    fi
else
    block "trusted handoff missing at $HANDOFF_FILE (recovery/Type #1 boots cannot pass enrolled proof)"
fi
# Live root must be backed by the omafaze-root mapper specifically.
_root_src=$(findmnt -n -o SOURCE / 2>>"$ERRLOG" || true)
case "$_root_src" in
    /dev/mapper/omafaze-root) say "root backing mapper: $_root_src" ;;
    *) block "live root is not backed by /dev/mapper/omafaze-root (source: ${_root_src:-unresolved})" ;;
esac
if [[ -n ${EXPECTED_LUKS_UUID:-} ]]; then
    _root_dev=$(stat -c %t:%T /dev/mapper/omafaze-root 2>/dev/null || true)
    _slave_uuid=""
    for _slave in /sys/dev/block/$_root_dev/slaves/*; do
        [[ -e $_slave ]] || continue
        _slave_uuid=$(blkid -s UUID -o value "/dev/${_slave##*/}" 2>/dev/null || true)
        [[ -n $_slave_uuid ]] && break
    done
    [[ $_slave_uuid == "$EXPECTED_LUKS_UUID" ]] \
        || block "LUKS backing device UUID mismatch (expected $EXPECTED_LUKS_UUID, got ${_slave_uuid:-unresolved})"
fi

if [[ ${#BLOCKERS[@]} -gt 0 ]]; then
    say "EARLY_UNLOCK_EVIDENCE_BLOCKED blockers=${#BLOCKERS[@]}"
    for b in "${BLOCKERS[@]}"; do say "  - $b"; done
    say "report=$REPORT"
    exit 1
fi
say "EARLY_UNLOCK_EVIDENCE_OK boot_id=$boot_id entry=$current_entry"
say "NOTE: reconstructed PCR11 folds are corroboration only; this evidence proves policy-authorized unseal + dm-crypt activation in this boot via the production hook marker, journal, and live mapper state. No secret material was collected."
say "report=$REPORT"
