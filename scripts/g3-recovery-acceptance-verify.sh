#!/usr/bin/env bash
# Post-recovery-boot acceptance verification (Gate G3 prerequisite).
# READ-ONLY except for the acceptance marker it writes on success.
# Run inside the boot that started from the recovery UKI:
#
#   sudo bash scripts/g3-recovery-acceptance-verify.sh
#
# Verifies: current kernel cmdline is the recovery UKI's (marker +
# cryptdevice for the pinned LUKS UUID + rootflags=subvol=@),
# journal shows the encrypt unlock succeeded in this boot, root
# is mounted from the @ subvolume, loader.conf pin unchanged,
# inventories still exactly baseline+production (27 NV / 8
# persistent before enrollment), ledger idle/gen0/debits2.
# On success writes $STATE_DIR/recovery-accepted.json (0600)
# binding this boot ID; the enrollment wrapper requires a marker
# whose boot_id matches the current boot. Writes only OUT_DIR +
# the marker. Exit 0 iff G3_RECOVERY_ACCEPTED.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g3-recovery-accept-$(date +%Y%m%d%H%M%S)}"
STATE_DIR="${STATE_DIR:-/var/lib/omafaze-disk}"
ISSUER_DIR="${ISSUER_DIR:-$STATE_DIR/issuer}"
ESP_DIR="${ESP_DIR:-/boot}"
BOOTCTL_BIN="${BOOTCTL_BIN:-bootctl}"
JOURNALCTL_BIN="${JOURNALCTL_BIN:-journalctl}"
FINDMNT_BIN="${FINDMNT_BIN:-findmnt}"
CMDLINE_FILE="${CMDLINE_FILE:-/proc/cmdline}"
BOOT_ID_FILE="${BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
EXPECTED_LUKS_UUID="${EXPECTED_LUKS_UUID:-2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab}"
EXPECTED_LOADER_CONF_SHA256="${EXPECTED_LOADER_CONF_SHA256:-2e2fd891eea0bc9fc62f4440a153ac79e8486062e1ead39047d700650fa7c9bd}"
EXPECTED_NV_BASELINE_CSV="${EXPECTED_NV_BASELINE_CSV-0x01410001,0x01410002,0x01410003,0x01410005,0x0160c013,0x01800100,0x01810008,0x01820002,0x01820003,0x01880001,0x01880002,0x01880011,0x0197b6f9,0x01c00002,0x01c0000a,0x01c00016,0x01c00100,0x01c00101,0x01c10102,0x01c10104,0x01c10106,0x01c101c0,0x01d10200,0x01d10201,0x01d10202}"
EXPECTED_PERSISTENT_BASELINE_CSV="${EXPECTED_PERSISTENT_BASELINE_CSV-0x81000001,0x81000002,0x81000009,0x81010001,0x81800000,0x81800001}"

mkdir -p -- "$OUT_DIR" && chmod 0700 "$OUT_DIR" || { echo "FAILED: cannot create OUT_DIR" >&2; exit 1; }
mkdir -p -- "$OUT_DIR/raw"
REPORT="$OUT_DIR/acceptance-report.txt"
ERRLOG="$OUT_DIR/acceptance-stderr.log"
: >"$REPORT"; : >>"$ERRLOG"
BLOCKERS=()
say() { echo "$*" | tee -a "$REPORT"; }
block() { say "BLOCKER: $*"; BLOCKERS+=("$1"); }

say "g3_recovery_acceptance_verify=1 out_dir=$OUT_DIR"
[[ $EUID -eq 0 ]] || say "NOTE: not running as root; journal/TPM reads may be incomplete"

boot_id=$(cat -- "$BOOT_ID_FILE" 2>>"$ERRLOG" || true)
[[ -n $boot_id ]] || block "boot ID unreadable ($BOOT_ID_FILE)"
say "boot_id=$boot_id"

# cmdline must be the recovery UKI's for THIS boot
cmdline=$(cat -- "$CMDLINE_FILE" 2>>"$ERRLOG" || true)
say "kernel_cmdline_sha256=$(printf '%s' "$cmdline" | sha256sum | awk '{print $1}')"
case "$cmdline" in
    *"omafaze.recovery=1"*) say "cmdline marker: omafaze.recovery=1 present" ;;
    *) block "kernel cmdline lacks omafaze.recovery=1 (not running the recovery UKI)" ;;
esac
case "$cmdline" in
    *"cryptdevice=UUID=$EXPECTED_LUKS_UUID"*) say "cmdline cryptdevice UUID matches pinned LUKS UUID" ;;
    *) block "cmdline cryptdevice UUID does not match pinned LUKS UUID" ;;
esac
case "$cmdline" in
    *"rootflags=subvol=@"*) say "cmdline rootflags=subvol=@ present" ;;
    *) block "cmdline lacks rootflags=subvol=@ (would mount top-level, not installed @)" ;;
esac
case "$cmdline" in
    *"console=ttyS0"*) say "NOTE: console=ttyS0 present (serial console； physical prompt expects it to be absent)" ;;
esac

# current entry via bootctl (must be the recovery UKI this boot)
boot_out=$("$BOOTCTL_BIN" status --no-pager 2>>"$ERRLOG" || true)
printf '%s\n' "$boot_out" >"$OUT_DIR/raw/bootctl-status.txt"
current_entry=$(printf '%s' "$boot_out" | awk -F': ' '/^[[:space:]]*Current Entry:/{v=$2; gsub(/^[ \t]+|[ \t]+$/,"",v); print v; exit}')
say "current_entry=${current_entry:-UNRESOLVED}"
[[ $current_entry == "omafaze-recovery.efi" ]] \
    || block "current boot entry is not omafaze-recovery.efi (got: ${current_entry:-unresolved})"

# journal: cryptsetup unlock succeeded this boot
journal_out=$("$JOURNALCTL_BIN" -b -o short-iso --no-pager 2>>"$ERRLOG" || true)
printf '%s\n' "$journal_out" >"$OUT_DIR/raw/journal.txt"
if printf '%s' "$journal_out" | grep -qiE "cryptsetup.*(success|Set up|activated|unlocked)|omafaze-recovery-root.*(activated|success)"; then
    say "journal: cryptsetup unlock evidence present this boot"
else
    block "journal lacks cryptsetup unlock-success evidence for this boot"
fi
if printf '%s' "$journal_out" | grep -qi "No key available with this passphrase"; then
    block "journal shows passphrase rejection this boot"
fi

# root mounted from @ subvolume
findmnt_out=$("$FINDMNT_BIN" -n -o SOURCE,OPTIONS / 2>>"$ERRLOG" || true)
say "findmnt_root: $findmnt_out"
printf '%s' "$findmnt_out" | grep -q "subvol=/@" \
    || block "root filesystem is not the @ subvolume (findmnt: $findmnt_out)"

# loader pin + staged artifacts still absent (recovery was one-shot/manual)
loader_conf="$ESP_DIR/loader/loader.conf"
if [[ -f $loader_conf ]]; then
    lc=$(sha256sum -- "$loader_conf" | awk '{print $1}')
    [[ $lc == "$EXPECTED_LOADER_CONF_SHA256" ]] || block "loader.conf hash differs from pin"
    say "loader.conf pin verified"
else
    block "loader.conf missing"
fi
for staged in "$ESP_DIR/EFI/Linux/omafaze-calibration.efi" "$ESP_DIR/loader/entries/omafaze-calibration.conf"; do
    [[ ! -e $staged ]] || block "staged calibration artifact present: $staged"
done

# inventories + ledger (read-only; must still be exact G2 state before enrollment)
nv_raw="$OUT_DIR/raw/handles-nv-index.txt"
pers_raw="$OUT_DIR/raw/handles-persistent.txt"
tpm2_getcap handles-nv-index >"$nv_raw" 2>>"$ERRLOG" || block "getcap handles-nv-index failed"
tpm2_getcap handles-persistent >"$pers_raw" 2>>"$ERRLOG" || block "getcap handles-persistent failed"
python3 - "$nv_raw" "$pers_raw" "$EXPECTED_NV_BASELINE_CSV" "$EXPECTED_PERSISTENT_BASELINE_CSV" \
    <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT"
import re, sys
def parse(p): return {int(t, 16) for t in re.findall(r"0x[0-9a-fA-F]+", open(p).read())}
def csv(s): return {int(t, 16) for t in s.split(",") if t.strip()}
nv, pers = parse(sys.argv[1]), parse(sys.argv[2])
want_nv = csv(sys.argv[3]) | {0x01500141, 0x01500142}
want_pers = csv(sys.argv[4]) | {0x81000141, 0x81000142}
print(f"nv_index_count={len(nv)} persistent_handle_count={len(pers)}")
assert nv == want_nv, f"NV drift missing={sorted(want_nv-nv)} extra={sorted(nv-want_nv)}"
assert pers == want_pers, f"persistent drift missing={sorted(want_pers-pers)} extra={sorted(pers-want_pers)}"
print("inventories exactly baseline+production (pre-enrollment): PASS")
PYEOF
[[ ${PIPESTATUS[0]} -eq 0 ]] || block "inventory check failed"

ledger="$ISSUER_DIR/issuer-attempt.json"
if [[ -s $ledger ]]; then
    python3 - "$ledger" <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT"
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("state") == "idle" and d.get("generation") == 0 and d.get("nv_debits") == 2, d
print("ledger idle gen0 debits2: PASS")
PYEOF
    [[ ${PIPESTATUS[0]} -eq 0 ]] || block "ledger check failed"
else
    block "issuer ledger missing"
fi

if [[ ${#BLOCKERS[@]} -gt 0 ]]; then
    say "G3_RECOVERY_ACCEPTANCE_BLOCKED blockers=${#BLOCKERS[@]}"
    for b in "${BLOCKERS[@]}"; do say "  - $b"; done
    say "report=$REPORT"
    exit 1
fi
mkdir -p -- "$STATE_DIR" && chmod 0700 "$STATE_DIR"
marker="$STATE_DIR/recovery-accepted.json"
printf '{"boot_id": "%s", "accepted_utc": "%s", "cmdline_sha256": "%s"}\n' \
    "$boot_id" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    "$(printf '%s' "$cmdline" | sha256sum | awk '{print $1}')" >"$marker" \
    || { say "FAILED: cannot write acceptance marker $marker"; exit 1; }
chmod 0600 "$marker"
say "acceptance marker written: $marker"
say "G3_RECOVERY_ACCEPTED boot_id=$boot_id"
say "report=$REPORT"
