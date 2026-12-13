#!/usr/bin/env bash
# G2 production preflight (READ-ONLY). One operator command:
#
#   sudo bash scripts/g2-production-preflight.sh
#
# Verifies every precondition for production issuer provisioning
# (Gate G2) without mutating anything: Secure Boot/SetupMode,
# physical TPM identity/inventory/collisions for the proposed
# production NV indices and persistent handles, root LUKS identity
# and token/slot inventory, recovery slot-0 status, backup risk
# acceptance state, preserved boot entry + ESP integrity, firmware
# db/dbx trust state, issuer directory state, and current-boot
# state (calibration UKI vs original default). Writes only its
# report under OUT_DIR (default: timestamped dir under
# /var/lib/omafaze-g2-preflight-*). Exit 0 iff no blockers.
#
# Proposed production allocation (must be free; see
# docs/G2_PROVISIONING_PLAN.md):
#   anchor NV 0x01500141, witness NV 0x01500142,
#   writer persistent 0x81000141 (RSA-2048),
#   delete persistent 0x81000142 (RSA-3072).
#
# Optional env: OUT_DIR, ESP_DIR (/boot), ISSUER_DIR
# (/var/lib/omafaze-disk/issuer), EFIVARS_DIR, DMI_DIR,
# EXPECTED_LUKS_UUID (pinned Gate 8 UUID by default),
# EXPECTED_LOADER_CONF_SHA256 (pinned G0R value by default),
# SIGNING_CERT (db binding check), G2_VERIFY_SLOT0
# (=YES-VERIFY-SLOT0 enables one interactive slot-0 passphrase
# test; default NOT re-verified here -- G0R interactive
# verification is the recorded evidence), OMAFAZE_ACCEPT_NO_BACKUP_RISK
# / GATE7_BACKUP_VERIFIED_DIR (reported, not consumed as proof).
set -UO pipefail
umask 077

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-efivar-db.sh
source "$script_dir/lib-efivar-db.sh" 2>/dev/null || {
    echo "FAILED: lib-efivar-db.sh not found beside script" >&2; exit 1; }

OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g2-preflight-$(date +%Y%m%d%H%M%S)}"
ESP_DIR="${ESP_DIR:-/boot}"
ISSUER_DIR="${ISSUER_DIR:-/var/lib/omafaze-disk/issuer}"
EXPECTED_LUKS_UUID="${EXPECTED_LUKS_UUID:-2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab}"
EXPECTED_LOADER_CONF_SHA256="${EXPECTED_LOADER_CONF_SHA256:-2e2fd891eea0bc9fc62f4440a153ac79e8486062e1ead39047d700650fa7c9bd}"
PROD_ANCHOR_INDEX="0x01500141"
PROD_WITNESS_INDEX="0x01500142"
PROD_WRITER_HANDLE="0x81000141"
PROD_DELETE_HANDLE="0x81000142"

mkdir -p -- "$OUT_DIR" && chmod 0700 "$OUT_DIR"
REPORT="$OUT_DIR/preflight-report.txt"
BLOCKERS=()

say() { echo "$*" | tee -a "$REPORT"; }
block() { say "BLOCKER: $*"; BLOCKERS+=("$1"); }
section() { say ""; say "== $* =="; }

say "g2_production_preflight=1"
say "out_dir=$OUT_DIR"
say "timestamp_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if [[ $EUID -ne 0 ]]; then
    say "NOTE: not running as root; LUKS/TPM reads may be incomplete (run with sudo for the authoritative preflight)"
fi

# ---------- Secure Boot / SetupMode (allowlisted efivar GUIDs) ----------
section "secure boot state"
read_efivar_byte() { # $1=name -> prints value byte (5th byte) or fails;
    # diagnostics go to stderr (stdout is the captured value) and
    # BLOCKER state is recorded by the caller on nonzero return.
    local name="$1" f guid v first=""
    local found=0
    for f in "$EFIVARS_DIR/$name"-*; do
        [[ -f $f ]] || continue
        guid="${f##*/}"; guid="${guid#"$name"-}"
        guid=$(printf '%s' "$guid" | tr '[:upper:]' '[:lower:]')
        if [[ $guid == "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d" ]]; then
            :
        elif [[ $guid == "8be4df61-93ca-11d2-aa0d-00e098032b8c" ]] && efivar_db_insyde_trusted; then
            :
        else
            echo "efivar $name present under unallowlisted GUID $guid ($f); refusing to trust prefix match" >&2
            return 1
        fi
        v=$(tail -c +5 -- "$f" | od -An -tu1 | head -n1 | tr -d ' ')
        found=1
        if [[ -z $first ]]; then
            first="$v"
        elif [[ $first != "$v" ]]; then
            echo "efivar $name allowlisted GUID copies disagree ($first vs $v)" >&2
            return 1
        fi
    done
    [[ $found -eq 1 && -n $first ]] || return 1
    printf '%s' "$first"
}

sb=""; sm=""
if sb=$(read_efivar_byte SecureBoot); then say "SecureBoot=$sb"; else block "SecureBoot efivar unreadable or unallowlisted"; fi
if sm=$(read_efivar_byte SetupMode); then say "SetupMode=$sm"; else block "SetupMode efivar unreadable or unallowlisted"; fi
[[ $sb == "1" ]] || block "Secure Boot is not enabled (SecureBoot=$sb)"
[[ $sm == "0" ]] || block "Setup Mode is not disabled (SetupMode=$sm)"

# ---------- TPM identity / capabilities / inventory / collisions ----------
section "tpm identity"
say "--- tpm2_getcap properties^{-} (selected) ---"
tpm2_getcap properties-variable 2>/dev/null | grep -E "TPM_PROP_(MANUFACTURER|FIRMWARE|REVISION)|NV_INDEX_SIZE|MAX_NV" | tee -a "$REPORT" || say "(tpm2_getcap properties-variable unavailable)"
tpm2_getcap pcrs 2>/dev/null | head -n 5 | tee -a "$REPORT" || true

nv_list=$(tpm2_getcap handles-nv-index 2>/dev/null || true)
pers_list=$(tpm2_getcap handles-persistent 2>/dev/null || true)
say "--- NV indices (count=$(printf '%s' "$nv_list" | grep -c 0x || true)) ---"
printf '%s\n' "$nv_list" | tee -a "$REPORT" || true
say "--- persistent handles ---"
printf '%s\n' "$pers_list" | tee -a "$REPORT" || true

for want in "$PROD_ANCHOR_INDEX" "$PROD_WITNESS_INDEX"; do
    if printf '%s' "$nv_list" | grep -qi -- "$want"; then
        block "proposed NV index $want already present (collision or prior provisioning)"
    else
        say "NV index $want: free"
    fi
done
for want in "$PROD_WRITER_HANDLE" "$PROD_DELETE_HANDLE"; do
    if printf '%s' "$pers_list" | grep -qi -- "$want"; then
        block "proposed persistent handle $want already present (collision or prior provisioning)"
    else
        say "persistent handle $want: free"
    fi
done

say "--- live PCRs (current boot) ---"
tpm2_pcrread sha256:4,7,11,12 2>/dev/null | tee -a "$REPORT" || block "tpm2_pcrread failed"

# ---------- LUKS identity / slots / tokens ----------
section "root LUKS"
luks_dev=""
row=$(lsblk -nro UUID,NAME,FSTYPE 2>/dev/null | awk '$3=="crypto_LUKS"{print; exit}')
luks_uuid_found=$(printf '%s' "$row" | awk '{print $1}')
luks_part=$(printf '%s' "$row" | awk '{print $2}')
say "luks_uuid=$luks_uuid_found luks_partition=$luks_part expected=$EXPECTED_LUKS_UUID"
if [[ $luks_uuid_found == "$EXPECTED_LUKS_UUID" && -n $luks_part ]]; then
    luks_dev="/dev/$luks_part"
else
    block "root LUKS UUID mismatch or not found (found=${luks_uuid_found:-none})"
fi

if [[ -n $luks_dev ]]; then
    cryptsetup luksDump --dump-json-metadata "$luks_dev" >"$OUT_DIR/luks-dump.json" 2>/dev/null \
        || block "cryptsetup luksDump failed for $luks_dev"
    if [[ -s $OUT_DIR/luks-dump.json ]]; then
        python3 - "$OUT_DIR/luks-dump.json" "$EXPECTED_LUKS_UUID" <<'PYEOF' | tee -a "$REPORT"
import json, sys
d = json.load(open(sys.argv[1]))
ks = d.get("keyslots", {})
toks = d.get("tokens", {})
print(f"luks keyslots: {sorted(ks.keys(), key=lambda x: int(x))}")
for tid, t in sorted(toks.items(), key=lambda kv: int(kv[0])):
    print(f"token {tid}: type={t.get('type')} keyslots={t.get('keyslots')}")
hdr = d.get("config", {}).get("keyslot", {})
# LUKS2 header size estimate from metadata is not authoritative;
# provisioning template header_bytes uses the on-disk header area.
PYEOF
        slot0=$(python3 - "$OUT_DIR/luks-dump.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
ids = sorted(int(k) for k in d.get("keyslots", {}))
print("yes" if 0 in ids else "no")
PYEOF
)
        say "slot0_present=$slot0"
        [[ $slot0 == "yes" ]] || block "LUKS slot 0 (passphrase recovery) missing"
    fi
    # Slot 0 verification status (interactive, never fabricated).
    if [[ ${G2_VERIFY_SLOT0:-} == "YES-VERIFY-SLOT0" ]]; then
        say "slot0 verification: RUNNING interactive test-passphrase (type the slot-0 passphrase when prompted)"
        if cryptsetup open --test-passphrase --key-slot 0 "$luks_dev" g2-slot0-check; then
            say "slot0 verification: PASS (operator-entered passphrase unlocked slot 0 in test mode)"
        else
            say "slot0 verification: FAIL"
            block "slot 0 passphrase verification failed"
        fi
    else
        say "slot0 verification: NOT RE-RUN by this preflight (set G2_VERIFY_SLOT0=YES-VERIFY-SLOT0 for an interactive test; recorded G0R interactive verification is the existing evidence)"
    fi
fi

# ---------- Backup risk acceptance state ----------
section "backup risk"
risk_env="${OMAFAZE_ACCEPT_NO_BACKUP_RISK:-unset}"
drill_dir="${GATE7_BACKUP_VERIFIED_DIR:-unset}"
say "OMAFAZE_ACCEPT_NO_BACKUP_RISK=$risk_env"
say "GATE7_BACKUP_VERIFIED_DIR=$drill_dir"
if [[ $risk_env == "YES-ACCEPT-NO-CURRENT-BACKUP" ]]; then
    say "backup gate path: explicit operator risk acceptance (no drill claimed)"
elif [[ $drill_dir != "unset" && -s $drill_dir/manifest.txt ]] \
    && grep -qx "structure_match=yes" "$drill_dir/manifest.txt" \
    && grep -qx "drill_attested=yes" "$drill_dir/manifest.txt"; then
    say "backup gate path: completed restore drill manifest present"
else
    block "backup gate unsatisfied: provisioning requires either a verified drill manifest or OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP in the provisioning shell"
fi

# ---------- Boot entry / ESP integrity ----------
section "boot entry and ESP"
loader_conf="$ESP_DIR/loader/loader.conf"
if [[ -f $loader_conf ]]; then
    lc_sha=$(sha256sum -- "$loader_conf" | awk '{print $1}')
    say "loader.conf sha256=$lc_sha expected=$EXPECTED_LOADER_CONF_SHA256"
    [[ $lc_sha == "$EXPECTED_LOADER_CONF_SHA256" ]] || block "loader.conf hash differs from G0R pin (default entry may have changed)"
    default_entry=$(awk '$1=="default"{print $2; exit}' "$loader_conf")
    say "loader.conf default=$default_entry"
    entry_path="$ESP_DIR/loader/entries/$default_entry"
    if [[ -f $entry_path ]]; then
        say "default entry file present: $entry_path sha256=$(sha256sum -- "$entry_path" | awk '{print $1}')"
        grep -E "^(linux|initrd|options)" "$entry_path" | cut -c1-80 | tee -a "$REPORT" || true
    else
        block "configured default entry file missing: $entry_path"
    fi
else
    block "loader.conf missing at $loader_conf"
fi
for staged in "$ESP_DIR/EFI/Linux/omafaze-calibration.efi" "$ESP_DIR/loader/entries/omafaze-calibration.conf"; do
    if [[ -e $staged ]]; then
        say "staged calibration artifact PRESENT (expected absent after G1 cleanup): $staged sha256=$(sha256sum -- "$staged" 2>/dev/null | awk '{print $1}')"
        block "staged calibration artifact still present: $staged"
    else
        say "staged calibration artifact absent (post-cleanup): $staged"
    fi
done
say "esp_partuuid=$(lsblk -nro PARTUUID "${ESP_PARTDEV:-/dev/nvme0n1p1}" 2>/dev/null | head -n1 || echo unknown)"

# ---------- Firmware trust databases ----------
section "firmware trust databases"
for v in PK KEK db dbx dbxDefault; do
    f=$(ls "$EFIVARS_DIR/$v"-* 2>/dev/null | head -n1 || true)
    if [[ -n $f && -f $f ]]; then
        say "$v: present size=$(stat -c%s -- "$f") sha256=$(sha256sum -- "$f" | awk '{print $1}') file=$(basename -- "$f")"
    else
        say "$v: absent"
    fi
done
say "NOTE: dbx/dbxDefault presence does not prove firmware revocation enforcement on Insyde (G3/cutover gate; see G2 plan)."
if [[ -n ${SIGNING_CERT:-} && -f ${SIGNING_CERT:-} ]]; then
    db_src=$(resolve_firmware_db_var "$OUT_DIR/db-var.bin" 2>>"$REPORT") || db_src=""
    say "db_var_resolved_source=${db_src:-UNRESOLVED}"
    tmp_der="$OUT_DIR/signing-cert-check.der"
    if openssl x509 -in "$SIGNING_CERT" -outform DER -out "$tmp_der" 2>/dev/null \
        || openssl x509 -inform DER -in "$SIGNING_CERT" -outform DER -out "$tmp_der" 2>/dev/null; then
        if python3 - "$script_dir/predict-physical-uki-pcr.py" "$OUT_DIR/db-var.bin" "$tmp_der" <<'PYEOF' 2>/dev/null
import importlib.util, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
sys.exit(0 if mod.find_db_entry(open(sys.argv[2],"rb").read(), open(sys.argv[3],"rb").read()) else 1)
PYEOF
        then
            say "signing cert: enrolled in firmware db"
        else
            block "SIGNING_CERT is not enrolled in firmware db"
        fi
    fi
fi

# ---------- Issuer state directories ----------
section "issuer state"
if [[ -d $ISSUER_DIR ]]; then
    say "issuer_dir=$ISSUER_DIR mode=$(stat -c%a -- "$ISSUER_DIR")"
    ls -la -- "$ISSUER_DIR" 2>/dev/null | tee -a "$REPORT" || true
    if [[ -f $ISSUER_DIR/issuer-attempt.json ]]; then
        say "BLOCKER: issuer ledger already exists (provisioning may already have run; investigate before any G2 attempt)"
        BLOCKERS+=("issuer ledger exists")
    fi
    if [[ -f $ISSUER_DIR/issuer-enrollment.json ]]; then
        say "BLOCKER: issuer enrollment already exists"
        BLOCKERS+=("issuer enrollment exists")
    fi
else
    say "issuer_dir absent (expected before G2 provisioning): $ISSUER_DIR"
fi
say "state_dir=/var/lib/omafaze-disk (sync state; provisioning does not require it pre-existing): $(ls -ld /var/lib/omafaze-disk 2>/dev/null || echo absent)"

# ---------- Current boot state ----------
section "current boot state"
bootctl status --no-pager 2>/dev/null | grep -E "Current Entry|LoaderEntrySelected|Secure Boot|Measured" | tee -a "$REPORT" || true
if grep -q "omafaze.stage1_marker=" /proc/cmdline 2>/dev/null; then
    marker_seen=$(tr ' ' '\n' </proc/cmdline | grep '^omafaze.stage1_marker=' || true)
    say "current_boot=prospective-calibration-uki marker=$marker_seen"
    say "NOTE: running kernel is the prospective calibration UKI with staged ESP files removed (cleanup complete); next reboot returns to the preserved default. Provisioning is not PCR/boot-entry dependent (see G2 plan req4 analysis); enrollment/boot acceptance still requires a return-to-default verification boot."
else
    say "current_boot=original-default-or-other"
fi
say "kernel_cmdline_sha256=$(sha256sum -- /proc/cmdline 2>/dev/null | awk '{print $1}')"

# ---------- Backup drill manifest content (if any) ----------
section "verdict"
if [[ ${#BLOCKERS[@]} -gt 0 ]]; then
    say "G2_PREFLIGHT_BLOCKED blockers=${#BLOCKERS[@]}"
    for b in "${BLOCKERS[@]}"; do say "  - $b"; done
    say "report=$REPORT"
    exit 1
fi
say "G2_PREFLIGHT_PASS (read-only; no provisioning performed)"
say "Next step requires explicit G2 provisioning approval (see docs/G2_PROVISIONING_PLAN.md)."
say "report=$REPORT"
