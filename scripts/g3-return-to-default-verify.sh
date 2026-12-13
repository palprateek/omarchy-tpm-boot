#!/usr/bin/env bash
# Post-reboot return-to-default verification (Gate G3 prep).
# READ-ONLY. Run AFTER a normal reboot from the preserved default:
#
#   sudo bash scripts/g3-return-to-default-verify.sh
#
# Verifies: current boot entry is the original Omarchy Type #1
# entry (not a calibration/recovery UKI), no calibration marker
# in the kernel cmdline, loader.conf hash == G0R pin, staged
# calibration artifacts absent, SecureBoot on, TPM inventories
# still exactly baseline+production (27 NV / 8 persistent on the
# Gate 8 host), issuer ledger idle/gen0/debits2, and captures the
# Type #1 pre-boot event log (binary + YAML) plus live PCRs into
# OUT_DIR for enrollment derivation. Writes only OUT_DIR.
# Exit 0 iff G3_RETURN_TO_DEFAULT_VERIFIED.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g3-return-$(date +%Y%m%d%H%M%S)}"
ESP_DIR="${ESP_DIR:-/boot}"
ISSUER_DIR="${ISSUER_DIR:-/var/lib/omafaze-disk/issuer}"
BOOTCTL_BIN="${BOOTCTL_BIN:-bootctl}"
CMDLINE_FILE="${CMDLINE_FILE:-/proc/cmdline}"
EXPECTED_LOADER_CONF_SHA256="${EXPECTED_LOADER_CONF_SHA256:-2e2fd891eea0bc9fc62f4440a153ac79e8486062e1ead39047d700650fa7c9bd}"
EXPECTED_NV_BASELINE_CSV="${EXPECTED_NV_BASELINE_CSV-0x01410001,0x01410002,0x01410003,0x01410005,0x0160c013,0x01800100,0x01810008,0x01820002,0x01820003,0x01880001,0x01880002,0x01880011,0x0197b6f9,0x01c00002,0x01c0000a,0x01c00016,0x01c00100,0x01c00101,0x01c10102,0x01c10104,0x01c10106,0x01c101c0,0x01d10200,0x01d10201,0x01d10202}"
EXPECTED_PERSISTENT_BASELINE_CSV="${EXPECTED_PERSISTENT_BASELINE_CSV-0x81000001,0x81000002,0x81000009,0x81010001,0x81800000,0x81800001}"

mkdir -p -- "$OUT_DIR" && chmod 0700 "$OUT_DIR" || { echo "FAILED: cannot create OUT_DIR" >&2; exit 1; }
mkdir -p -- "$OUT_DIR/raw"
REPORT="$OUT_DIR/return-verify-report.txt"
ERRLOG="$OUT_DIR/return-verify-stderr.log"
: >"$REPORT"; : >>"$ERRLOG"
BLOCKERS=()
say() { echo "$*" | tee -a "$REPORT"; }
block() { say "BLOCKER: $*"; BLOCKERS+=("$1"); }

say "g3_return_to_default_verify=1 out_dir=$OUT_DIR"
[[ $EUID -eq 0 ]] || say "NOTE: not running as root; TPM/issuer reads may be incomplete"

# loader.conf pin + default entry identity
loader_conf="$ESP_DIR/loader/loader.conf"
default_entry=""
if [[ -f $loader_conf ]]; then
    lc=$(sha256sum -- "$loader_conf" | awk '{print $1}')
    say "loader.conf sha256=$lc"
    [[ $lc == "$EXPECTED_LOADER_CONF_SHA256" ]] || block "loader.conf hash differs from G0R pin"
    default_entry=$(awk '$1=="default"{print $2; exit}' "$loader_conf")
    say "loader.conf default=$default_entry"
    case "$default_entry" in
        omafaze-*.efi)
            block "default entry is an Omafaze UKI, not the preserved original Type #1 entry: $default_entry" ;;
        *.conf)
            [[ -f $ESP_DIR/loader/entries/$default_entry ]] \
                || block "default Type #1 entry file missing: $ESP_DIR/loader/entries/$default_entry" ;;
        *) block "unexpected default entry form: $default_entry" ;;
    esac
else
    block "loader.conf missing"
fi

# current boot entry (bootctl) must equal configured default
boot_out=$("$BOOTCTL_BIN" status --no-pager 2>>"$ERRLOG") || boot_out=""
printf '%s\n' "$boot_out" >"$OUT_DIR/raw/bootctl-status.txt"
current_entry=$(printf '%s' "$boot_out" | awk -F': ' '/^[[:space:]]*(Current Entry):/{v=$2; gsub(/^[ \t]+|[ \t]+$/,"",v); print v; exit}')
say "current_entry=${current_entry:-UNRESOLVED}"
if [[ -z $current_entry ]]; then
    block "bootctl did not report a current entry"
elif [[ $current_entry == omafaze-calibration.efi || $current_entry == omafaze-recovery.efi ]]; then
    block "still booted from calibration/recovery UKI (expected preserved default): $current_entry"
elif [[ -n $default_entry && $current_entry != "$default_entry" ]]; then
    say "NOTE: current entry ($current_entry) differs from configured default ($default_entry) -- acceptable only if the current entry is the preserved original Type #1 entry selected manually; investigate before enrollment"
    case "$current_entry" in
        *.conf) : ;;
        *) block "current entry is not a Type #1 .conf entry: $current_entry" ;;
    esac
fi

# marker must be absent (calibration UKI not running)
if [[ -r $CMDLINE_FILE ]]; then
    if grep -q "omafaze.stage1_marker=" "$CMDLINE_FILE"; then
        block "calibration marker present in kernel cmdline (still running prospective calibration UKI)"
    else
        say "kernel cmdline: no calibration marker (original boot confirmed)"
    fi
    say "kernel_cmdline_sha256=$(sha256sum -- "$CMDLINE_FILE" | awk '{print $1}')"
else
    block "kernel cmdline unreadable: $CMDLINE_FILE"
fi

for staged in "$ESP_DIR/EFI/Linux/omafaze-calibration.efi" "$ESP_DIR/loader/entries/omafaze-calibration.conf"; do
    [[ ! -e $staged ]] || block "staged calibration artifact present: $staged"
done
say "staged calibration artifacts absent: checked"

# SecureBoot via bootctl output (full efivar policy lives in preflight)
printf '%s' "$boot_out" | grep -qi "Secure Boot:.*enabled" \
    || block "bootctl does not report Secure Boot enabled"

# Inventories + ledger state (must still be exactly provisioned state)
nv_raw="$OUT_DIR/raw/handles-nv-index.txt"
pers_raw="$OUT_DIR/raw/handles-persistent.txt"
tpm2_getcap handles-nv-index >"$nv_raw" 2>>"$ERRLOG" || block "tpm2_getcap handles-nv-index failed"
tpm2_getcap handles-persistent >"$pers_raw" 2>>"$ERRLOG" || block "tpm2_getcap handles-persistent failed"
python3 - "$nv_raw" "$pers_raw" "$EXPECTED_NV_BASELINE_CSV" "$EXPECTED_PERSISTENT_BASELINE_CSV" \
    <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT"
import re, sys
def parse(p):
    try: return {int(t, 16) for t in re.findall(r"0x[0-9a-fA-F]+", open(p).read())}
    except OSError: return set()
def csv(s): return {int(t, 16) for t in s.split(",") if t.strip()}
nv, pers = parse(sys.argv[1]), parse(sys.argv[2])
want_nv = csv(sys.argv[3]) | {0x01500141, 0x01500142}
want_pers = csv(sys.argv[4]) | {0x81000141, 0x81000142}
print(f"nv_index_count={len(nv)} persistent_handle_count={len(pers)}")
assert nv == want_nv, f"NV inventory drift missing={sorted(want_nv-nv)} extra={sorted(nv-want_nv)}"
assert pers == want_pers, f"persistent drift missing={sorted(want_pers-pers)} extra={sorted(pers-want_pers)}"
print("inventories exactly baseline+production: PASS")
PYEOF
[[ ${PIPESTATUS[0]} -eq 0 ]] || block "inventory check failed (drift or parse failure; see report)"

ledger="$ISSUER_DIR/issuer-attempt.json"
if [[ -s $ledger ]]; then
    python3 - "$ledger" <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT"
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("state") == "idle", d.get("state")
assert d.get("generation") == 0, d.get("generation")
assert d.get("nv_debits") == 2, d.get("nv_debits")
print("ledger idle generation=0 debits=2: PASS")
PYEOF
    [[ ${PIPESTATUS[0]} -eq 0 ]] || block "ledger state check failed"
else
    block "issuer ledger missing: $ledger"
fi

# Capture Type #1 pre-boot log + live PCRs for enrollment derivation.
EVENTLOG_SRC="${EVENTLOG_SRC:-/sys/kernel/security/tpm0/binary_bios_measurements}"
if [[ -r $EVENTLOG_SRC ]]; then
    cat -- "$EVENTLOG_SRC" >"$OUT_DIR/eventlog.bin" 2>>"$ERRLOG" \
        && tpm2_eventlog "$OUT_DIR/eventlog.bin" >"$OUT_DIR/eventlog.yaml" 2>>"$ERRLOG" \
        || block "eventlog capture/conversion failed"
    [[ -s $OUT_DIR/eventlog.yaml ]] || block "eventlog.yaml empty after capture"
    say "eventlog captured: bin_sha256=$(sha256sum -- "$OUT_DIR/eventlog.bin" | awk '{print $1}') yaml_sha256=$(sha256sum -- "$OUT_DIR/eventlog.yaml" | awk '{print $1}')"
else
    block "binary bios measurements unreadable"
fi
if tpm2_pcrread sha256:4,7,11,12 >"$OUT_DIR/raw/pcrread.txt" 2>>"$ERRLOG"; then
    cat "$OUT_DIR/raw/pcrread.txt" | tee -a "$REPORT" >/dev/null
else
    block "tpm2_pcrread failed"
fi

if [[ ${#BLOCKERS[@]} -gt 0 ]]; then
    say "G3_RETURN_TO_DEFAULT_BLOCKED blockers=${#BLOCKERS[@]}"
    for b in "${BLOCKERS[@]}"; do say "  - $b"; done
    say "report=$REPORT"
    exit 1
fi
say "G3_RETURN_TO_DEFAULT_VERIFIED current_entry=${current_entry:-unknown} default_entry=$default_entry"
say "Next (separate approvals): build/stage recovery UKI, Insyde sync prepare, enrollment (G3). See docs/G3_ENROLLMENT_PLAN.md."
say "report=$REPORT"
