#!/usr/bin/env bash
# G2 production preflight (READ-ONLY). One operator command:
#
#   sudo env G2_VERIFY_SLOT0=YES-VERIFY-SLOT0 \
#     OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP \
#     bash scripts/g2-production-preflight.sh
#
# Verifies every precondition for production issuer provisioning
# (Gate G2) without mutating anything: Secure Boot/SetupMode,
# physical TPM identity/capabilities/inventory and collisions for
# the proposed production allocation, root LUKS identity and
# token/slot inventory, interactive slot-0 verification (REQUIRED
# in this run for PASS -- historical G0R evidence never substitutes),
# backup-gate state in THIS shell environment (historical G0R
# acceptance is not inferred), preserved boot entry + ESP
# integrity, firmware db/dbx trust state, issuer directory state,
# and current-boot state. Writes only its report under OUT_DIR
# (default: timestamped dir under /var/lib/omafaze-g2-preflight-*).
#
# Exit 0 (G2_PREFLIGHT_PASS) iff zero blockers AND slot0 verified
# in this run AND backup gate satisfied in this shell. Every
# mandatory command's exit status and output are checked; empty
# output, missing fields, parse failures, and tool failures are
# blockers, never silent skips.
#
# Execution model: `set -u` + `set -o pipefail`, deliberately NOT
# `-e`: the script accumulates named blockers and reports them all,
# but every mandatory external command is captured and checked
# explicitly (see capture_cmd). An unexpected unbound variable or
# pipeline failure therefore cannot produce a PASS.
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
# SIGNING_CERT (db binding check).
set -uo pipefail
umask 077

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-efivar-db.sh
source "$script_dir/lib-efivar-db.sh" 2>/dev/null || {
    echo "FAILED: lib-efivar-db.sh not found beside script" >&2; exit 1; }

OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g2-preflight-$(date +%Y%m%d%H%M%S)}"
ESP_DIR="${ESP_DIR:-/boot}"
ISSUER_DIR="${ISSUER_DIR:-/var/lib/omafaze-disk/issuer}"
EXPECTED_LUKS_UUID="${EXPECTED_LUKS_UUID:-2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab}"
[[ -n ${EXPECTED_LOADER_CONF_SHA256:-} ]] || { echo "FAILED: EXPECTED_LOADER_CONF_SHA256 must be set explicitly (generation-specific pin; no stale default)" >&2; exit 1; }
PROD_ANCHOR_INDEX="0x01500141"
PROD_WITNESS_INDEX="0x01500142"
PROD_WRITER_HANDLE="0x81000141"
PROD_DELETE_HANDLE="0x81000142"
# Exact preserved NV inventory (Gate 7 post-cleanup baseline, as
# re-confirmed by both physical preflights). TPM2_PT_HR_NV_INDEX
# counts only a subset (20 of these 25; it excludes TPM-defined /
# platform indices), so the property is NOT required to equal the
# enumerated count -- the enumerated set must equal this baseline
# exactly, and any drift blocks for investigation.
EXPECTED_NV_BASELINE_CSV="${EXPECTED_NV_BASELINE_CSV:-0x01410001,0x01410002,0x01410003,0x01410005,0x0160c013,0x01800100,0x01810008,0x01820002,0x01820003,0x01880001,0x01880002,0x01880011,0x0197b6f9,0x01c00002,0x01c0000a,0x01c00016,0x01c00100,0x01c00101,0x01c10102,0x01c10104,0x01c10106,0x01c101c0,0x01d10200,0x01d10201,0x01d10202}"

mkdir -p -- "$OUT_DIR" && chmod 0700 "$OUT_DIR" \
    || { echo "FAILED: cannot create OUT_DIR=$OUT_DIR" >&2; exit 1; }
REPORT="$OUT_DIR/preflight-report.txt"
touch -- "$REPORT" 2>/dev/null \
    || { echo "FAILED: report file not writable: $REPORT" >&2; exit 1; }
ERRLOG="$OUT_DIR/preflight-stderr.log"
: >"$REPORT"; : >>"$ERRLOG"
BLOCKERS=()
SLOT0_OK=no
BACKUP_OK=no

say() { echo "$*" | tee -a "$REPORT"; }
block() { say "BLOCKER: $*"; BLOCKERS+=("$1"); }
section() { say ""; say "== $* =="; }

# capture_cmd <label> <cmd...> : runs cmd, requires rc==0 and
# non-empty stdout. On success CAP_OUT holds stdout and it is
# appended to the report. On failure records a blocker.
CAP_OUT=""
capture_cmd() {
    local label="$1"; shift
    CAP_OUT=$("$@" 2>>"$ERRLOG")
    local rc=$?
    if [[ $rc -ne 0 ]]; then
        block "$label command failed rc=$rc ($*)"
        CAP_OUT=""
        return 1
    fi
    if [[ -z $CAP_OUT ]]; then
        block "$label produced empty output ($*)"
        return 1
    fi
    # Preserve raw mandatory output as evidence and mirror it to
    # stdout+report (later validation re-parses the raw file, so a
    # variable-scope or parsing slip cannot silently PASS).
    local slug
    slug=$(printf '%s' "$label" | tr ' ' '-' | tr -cd 'a-zA-Z0-9._-')
    mkdir -p -- "$OUT_DIR/raw"
    printf '%s\n' "$CAP_OUT" >"$OUT_DIR/raw/$slug.txt"
    printf '%s\n' "$CAP_OUT" | tee -a "$REPORT" >/dev/null
    return 0
}

say "g2_production_preflight=1"
say "out_dir=$OUT_DIR"
say "timestamp_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [[ $EUID -ne 0 ]]; then
    say "NOTE: not running as root; LUKS/TPM reads may be incomplete (run with sudo for the authoritative preflight)"
fi

# ---------- required tools ----------
section "required tools"
for tool in tpm2_getcap tpm2_pcrread cryptsetup lsblk python3 openssl bootctl sha256sum; do
    if command -v "$tool" >/dev/null 2>&1; then
        say "tool present: $tool ($(command -v "$tool"))"
    else
        block "required tool missing: $tool"
    fi
done

# ---------- Secure Boot / SetupMode (allowlisted efivar GUIDs) ----------
section "secure boot state"
read_efivar_byte() { # $1=name -> prints value byte (5th byte) or fails;
    # diagnostics go to stderr (stdout is the captured value) and
    # BLOCKER state is recorded by the caller on nonzero return.
    python3 - "$EFIVARS_DIR" "$1" <<'PYEFI'
import os, stat, sys

efivars_dir, name = sys.argv[1], sys.argv[2]
spec_guid = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
prefix = f"{name}-"
try:
    entries = list(os.scandir(efivars_dir))
except OSError as exc:
    sys.exit(f"efivar dir unreadable ({efivars_dir}): {exc}")
values = []
for entry in entries:
    if not entry.name.startswith(prefix):
        continue
    guid = entry.name[len(prefix):].lower()
    if guid != spec_guid:
        print(f"NOTE: ignoring non-spec GUID {guid} for efivar {name} ({entry.path})", file=sys.stderr)
        continue
    try:
        fd = os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        sys.exit(f"efivar {name} ({entry.path}) is not readable or is a symlink: {exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            sys.exit(f"efivar {name} ({entry.path}) is not a regular file")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(6)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) != 5:
        sys.exit(f"efivar {name} ({entry.path}) has invalid length {len(raw)} (expected 5)")
    values.append(raw[4])
if not values:
    sys.exit(f"efivar {name} not found under spec GUID {spec_guid}")
if any(v != values[0] for v in values[1:]):
    sys.exit(f"efivar {name} spec GUID copies disagree ({values})")
print(values[0], end="")
PYEFI
}

sb=""; sm=""
if sb=$(read_efivar_byte SecureBoot 2>>"$ERRLOG"); then say "SecureBoot=$sb"; else block "SecureBoot efivar unreadable or unallowlisted"; fi
if sm=$(read_efivar_byte SetupMode 2>>"$ERRLOG"); then say "SetupMode=$sm"; else block "SetupMode efivar unreadable or unallowlisted"; fi
[[ $sb == "1" ]] || block "Secure Boot is not enabled (SecureBoot=$sb)"
[[ $sm == "0" ]] || block "Setup Mode is not disabled (SetupMode=$sm)"

# ---------- TPM identity / capabilities / inventory / collisions ----------
section "tpm identity and capabilities"
props_fixed_file="$OUT_DIR/tpm-properties-fixed.txt"
props_var_file="$OUT_DIR/tpm-properties-variable.txt"
if capture_cmd "tpm2_getcap properties-fixed" tpm2_getcap properties-fixed; then
    printf '%s\n' "$CAP_OUT" >"$props_fixed_file"
fi
if capture_cmd "tpm2_getcap properties-variable" tpm2_getcap properties-variable; then
    printf '%s\n' "$CAP_OUT" >"$props_var_file"
fi
if capture_cmd "tpm2_getcap pcrs" tpm2_getcap pcrs; then
    true
fi

# Mandatory identity/capacity fields. Missing file (capture failed
# above) or missing field is a blocker.
if [[ -s $props_fixed_file && -s $props_var_file ]]; then
    tpm_fields_file="$OUT_DIR/tpm-fields.txt"
    : >"$tpm_fields_file"
    if python3 - "$props_fixed_file" "$props_var_file" "$tpm_fields_file" <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT"
import re, sys
fixed = open(sys.argv[1]).read()
var = open(sys.argv[2]).read()
def field(text, name):
    m = re.search(rf"^{re.escape(name)}:\s*\n\s+raw:\s*(\S+)", text, re.M)
    if m:
        return m.group(1)
    m = re.search(rf"^{re.escape(name)}:\s*(\S+)\s*$", text, re.M)
    return m.group(1) if m else None
def field_value(text, name):
    m = re.search(rf"^{re.escape(name)}:\s*\n(?:\s+raw:\s*\S+\s*\n)?\s+value:\s*(.*)$", text, re.M)
    return m.group(1).strip() if m else None
missing = []
manuf = field(fixed, "TPM2_PT_MANUFACTURER")
manuf_s = field_value(fixed, "TPM2_PT_MANUFACTURER")
if not manuf: missing.append("TPM2_PT_MANUFACTURER")
if not manuf_s: missing.append("TPM2_PT_MANUFACTURER value string")
rev = field(fixed, "TPM2_PT_REVISION")
if not rev: missing.append("TPM2_PT_REVISION")
fw1 = field(fixed, "TPM2_PT_FIRMWARE_VERSION_1")
if not fw1: missing.append("TPM2_PT_FIRMWARE_VERSION_1")
pers_avail = field(var, "TPM2_PT_HR_PERSISTENT_AVAIL")
if pers_avail is None: missing.append("TPM2_PT_HR_PERSISTENT_AVAIL")
pers_used = field(var, "TPM2_PT_HR_PERSISTENT")
if pers_used is None: missing.append("TPM2_PT_HR_PERSISTENT")
nv_used = field(var, "TPM2_PT_HR_NV_INDEX")
if nv_used is None: missing.append("TPM2_PT_HR_NV_INDEX")
_fields = []
for label, val in (("manufacturer", manuf_s), ("revision_raw", rev),
                   ("firmware_version_1_raw", fw1),
                   ("persistent_avail", pers_avail),
                   ("persistent_in_use", pers_used),
                   ("nv_index_in_use", nv_used)):
    if val is not None:
        _fields.append(f"tpm_{label}={val}")
open(sys.argv[3], "w").write("\n".join(_fields) + "\n")
for _line in _fields:
    print(_line)
if manuf: print(f"tpm_manufacturer_raw={manuf}")
if missing:
    print("tpm_missing_fields=" + ",".join(missing))
    sys.exit(1)
# Capacity requirements for the proposed allocation.
try:
    avail = int(pers_avail, 0)
except ValueError:
    print(f"tpm_persistent_avail_unparseable={pers_avail}")
    sys.exit(1)
if avail < 2:
    print(f"tpm_persistent_avail_insufficient={avail} (need >=2 for writer+delete)")
    sys.exit(1)
print("tpm_persistent_capacity_ok=yes")
PYEOF
    then
        say "tpm identity fields: present (manufacturer/revision/firmware/persistent capacity)"
    else
        block "TPM identity/capability fields missing or insufficient (see tpm_missing_fields in report)"
    fi
else
    block "TPM properties files missing (getcap capture failed above)"
fi

nv_raw="$OUT_DIR/raw/tpm2_getcap-handles-nv-index.txt"
pers_raw="$OUT_DIR/raw/tpm2_getcap-handles-persistent.txt"
hr_persistent=""; hr_nv=""
if [[ -s ${tpm_fields_file:-} ]]; then
    hr_persistent=$(awk -F= '$1=="tpm_persistent_in_use"{print $2}' "$tpm_fields_file")
    hr_nv=$(awk -F= '$1=="tpm_nv_index_in_use"{print $2}' "$tpm_fields_file")
fi
say "tpm_property_counts persistent_in_use=${hr_persistent:-missing} nv_index_in_use=${hr_nv:-missing}"
nv_ok=0
if capture_cmd "tpm2_getcap handles-nv-index" tpm2_getcap handles-nv-index; then nv_ok=1; fi
pers_ok=0
if capture_cmd "tpm2_getcap handles-persistent" tpm2_getcap handles-persistent; then pers_ok=1; fi
if [[ $nv_ok -eq 1 && $pers_ok -eq 1 && -s $nv_raw && -s $pers_raw ]]; then
    if python3 - "$nv_raw" "$pers_raw" "$hr_persistent" "$hr_nv" \
        "$PROD_ANCHOR_INDEX" "$PROD_WITNESS_INDEX" \
        "$PROD_WRITER_HANDLE" "$PROD_DELETE_HANDLE" "$EXPECTED_NV_BASELINE_CSV" \
        <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT" "$OUT_DIR/parsed-inventory.txt"
import re, sys
def parse(path):
    text = open(path).read()
    return sorted({int(t, 16) for t in re.findall(r"0x[0-9a-fA-F]+", text)})
nv = parse(sys.argv[1])
pers = parse(sys.argv[2])
print(f"nv_index_count={len(nv)}")
print("nv_indices=" + ",".join(f"0x{v:08x}" for v in nv))
print(f"persistent_handle_count={len(pers)}")
print("persistent_handles=" + ",".join(f"0x{v:08x}" for v in pers))
ok = True
if not nv:
    print("inventory_parse_error=empty NV index parse from raw getcap output"); ok = False
if not pers:
    print("inventory_parse_error=empty persistent handle parse from raw getcap output"); ok = False
def as_int(v):
    try: return int(v, 0)
    except (ValueError, TypeError): return None
hr_pers = as_int(sys.argv[3]); hr_nv_v = as_int(sys.argv[4])
if hr_pers is None or hr_nv_v is None:
    print(f"inventory_crosscheck_error=unparseable TPM property counts (persistent={sys.argv[3]!r} nv={sys.argv[4]!r})"); ok = False
else:
    if len(pers) != hr_pers:
        print(f"inventory_crosscheck_error=persistent parsed={len(pers)} TPM2_PT_HR_PERSISTENT={hr_pers}"); ok = False
    # TPM2_PT_HR_NV_INDEX excludes TPM-defined/platform indices
    # (physical host: property=20, enumerated=25), so equality is
    # NOT required. Parsed < property means enumeration is
    # incomplete (parser failure); parsed > property is the
    # expected physical shape and is reported, not blocked.
    print(f"nv_property_count={hr_nv_v} nv_enumerated_count={len(nv)}")
    if len(nv) < hr_nv_v:
        print(f"inventory_crosscheck_error=nv parsed={len(nv)} < TPM2_PT_HR_NV_INDEX={hr_nv_v} (enumeration incomplete)")
        ok = False
    elif len(nv) > hr_nv_v:
        print(f"nv_property_semantics_note=HR_NV_INDEX excludes TPM-defined indices; enumerated handles-nv-index is authoritative for collisions (parsed={len(nv)} property={hr_nv_v})")
    # Exact baseline set validation (drift requires investigation).
    baseline = {int(t, 16) for t in sys.argv[9].split(",") if t.strip()}
    missing = sorted(baseline - set(nv))
    extra = sorted(set(nv) - baseline)
    if missing or extra:
        print("nv_baseline_drift=missing:" + ",".join(f"0x{v:08x}" for v in missing)
              + " extra:" + ",".join(f"0x{v:08x}" for v in extra))
        ok = False
    else:
        print(f"nv_baseline_match=yes count={len(nv)}")
for label, raw, pool in (("anchor NV", sys.argv[5], nv), ("witness NV", sys.argv[6], nv),
                         ("writer persistent", sys.argv[7], pers), ("delete persistent", sys.argv[8], pers)):
    want = int(raw, 16)
    if want in pool:
        print(f"collision {label} 0x{want:08x} PRESENT in inventory"); ok = False
    else:
        print(f"{label} 0x{want:08x}: free")
sys.exit(0 if ok else 1)
PYEOF
    then
        say "inventory parsing: counts/cross-checks/collisions validated against raw evidence"
    else
        block "TPM inventory parse/cross-check/collision validation failed (see parsed-inventory.txt in report)"
    fi
else
    block "TPM inventory raw evidence missing (getcap capture failed above)"
fi

say "NV capacity note: TPM2_PT_HR_NV_INDEX (20 on the Gate 8 host) excludes TPM-defined/platform indices, so it is not required to equal the enumerated count (25); the enumerated set must match the preserved baseline exactly (drift blocks above). No standard property exposes total NV-index capacity. Allocation guarantee for G2 is the numeric free-handle check above plus the provisioning tool's own GetCapability recheck at mutation time."
say "--- live PCRs (current boot) ---"
pcr_raw="$OUT_DIR/raw/tpm2_pcrread.txt"
if capture_cmd "tpm2_pcrread" tpm2_pcrread sha256:4,7,11,12; then
    if [[ -s $pcr_raw ]] && python3 - "$pcr_raw" <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT" "$OUT_DIR/parsed-pcrs.txt"
import re, sys
vals = {}
for line in open(sys.argv[1]):
    m = re.match(r"\s*(4|7|11|12)\s*:\s*0x([0-9a-fA-F]+)\s*$", line.strip())
    if m:
        vals[int(m.group(1))] = m.group(2).lower()
bad = []
for pcr in (4, 7, 11, 12):
    v = vals.get(pcr)
    if v is None:
        bad.append(f"PCR{pcr} missing")
    elif len(v) != 64:
        bad.append(f"PCR{pcr} malformed length {len(v)} (want 64 hex chars)")
    else:
        print(f"PCR{pcr}={v}")
if bad:
    print("pcr_parse_error=" + "; ".join(bad))
    sys.exit(1)
PYEOF
    then
        say "live PCR validation: PCR4/7/11/12 present, exactly 32 bytes each"
    else
        block "live PCR validation failed (missing/malformed PCR values; see parsed-pcrs.txt)"
    fi
else
    block "live PCR raw evidence missing (tpm2_pcrread capture failed above)"
fi

# ---------- LUKS identity / slots / tokens ----------
section "root LUKS"
luks_dev=""
row=""
if capture_cmd "lsblk LUKS discovery" lsblk -nro UUID,NAME,FSTYPE; then
    row=$(printf '%s\n' "$CAP_OUT" | awk '$3=="crypto_LUKS"{print; exit}')
fi
luks_uuid_found=$(printf '%s' "$row" | awk '{print $1}')
luks_part=$(printf '%s' "$row" | awk '{print $2}')
say "luks_uuid=$luks_uuid_found luks_partition=$luks_part expected=$EXPECTED_LUKS_UUID"
if [[ $luks_uuid_found == "$EXPECTED_LUKS_UUID" && -n $luks_part ]]; then
    luks_dev="/dev/$luks_part"
else
    block "root LUKS UUID mismatch or not found (found=${luks_uuid_found:-none})"
fi

if [[ -n $luks_dev ]]; then
    if cryptsetup luksDump --dump-json-metadata "$luks_dev" >"$OUT_DIR/luks-dump.json" 2>>"$ERRLOG" && [[ -s $OUT_DIR/luks-dump.json ]]; then
        if python3 - "$OUT_DIR/luks-dump.json" <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT"
import json, sys
d = json.load(open(sys.argv[1]))
ks = d.get("keyslots", {})
toks = d.get("tokens", {})
print(f"luks keyslots: {sorted(ks.keys(), key=lambda x: int(x))}")
for tid, t in sorted(toks.items(), key=lambda kv: int(kv[0])):
    print(f"token {tid}: type={t.get('type')} keyslots={t.get('keyslots')}")
print("slot0_present=" + ("yes" if "0" in ks else "no"))
PYEOF
        then
            slot0=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("yes" if "0" in d.get("keyslots",{}) else "no")' "$OUT_DIR/luks-dump.json" 2>>"$ERRLOG" || echo "")
            if [[ $slot0 != "yes" ]]; then
                block "LUKS slot 0 (passphrase recovery) missing or unparsable (slot0=$slot0)"
            fi
        else
            block "LUKS metadata JSON parse failed"
        fi
    else
        block "cryptsetup luksDump failed or produced empty output for $luks_dev"
    fi

    # Slot-0 verification is a hard PASS requirement in THIS run.
    if [[ ${G2_VERIFY_SLOT0:-} == "YES-VERIFY-SLOT0" ]]; then
        say "slot0 verification: RUNNING interactive test-passphrase (type the slot-0 passphrase when prompted)"
        if cryptsetup open --test-passphrase --key-slot 0 "$luks_dev" g2-slot0-check >>"$REPORT" 2>>"$ERRLOG"; then
            say "slot0 verification: PASS (operator-entered passphrase unlocked slot 0 in test mode)"
            SLOT0_OK=yes
        else
            block "slot 0 passphrase verification failed"
        fi
    else
        block "slot0 verification NOT performed in this run (set G2_VERIFY_SLOT0=YES-VERIFY-SLOT0 and run interactively; historical G0R evidence does not substitute for the provisioning authorization gate)"
    fi
else
    block "slot0 verification NOT performed (LUKS device unresolved)"
fi

# ---------- Backup risk acceptance state (this shell only) ----------
section "backup risk"
risk_env="${OMAFAZE_ACCEPT_NO_BACKUP_RISK:-unset}"
drill_dir="${GATE7_BACKUP_VERIFIED_DIR:-unset}"
say "OMAFAZE_ACCEPT_NO_BACKUP_RISK=$risk_env (current shell only)"
say "GATE7_BACKUP_VERIFIED_DIR=$drill_dir (current shell only)"
say "NOTE: historical G0R acceptance is not inferred; the actual provisioning invocation shell must carry the gate identically."
if [[ $risk_env == "YES-ACCEPT-NO-CURRENT-BACKUP" ]]; then
    say "backup gate path: explicit operator risk acceptance supplied in THIS shell (no drill claimed)"
    BACKUP_OK=yes
elif [[ $drill_dir != "unset" && -s $drill_dir/manifest.txt ]] \
    && grep -qx "structure_match=yes" "$drill_dir/manifest.txt" \
    && grep -qx "drill_attested=yes" "$drill_dir/manifest.txt"; then
    say "backup gate path: completed restore drill manifest present in THIS shell env"
    BACKUP_OK=yes
else
    block "backup gate unsatisfied in this shell: set OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP (or a verified GATE7_BACKUP_VERIFIED_DIR) in the preflight AND provisioning shells"
fi

# ---------- Boot entry / ESP integrity ----------
section "boot entry and ESP"
loader_conf="$ESP_DIR/loader/loader.conf"
if [[ -f $loader_conf ]]; then
    if capture_cmd "loader.conf sha256sum" sha256sum -- "$loader_conf"; then
        lc_sha=$(printf '%s' "$CAP_OUT" | awk '{print $1}')
        say "loader.conf sha256=$lc_sha expected=$EXPECTED_LOADER_CONF_SHA256"
        [[ $lc_sha == "$EXPECTED_LOADER_CONF_SHA256" ]] || block "loader.conf hash differs from G0R pin (default entry may have changed)"
    fi
    default_entry=$(awk '$1=="default"{print $2; exit}' "$loader_conf")
    say "loader.conf default=$default_entry"
    if [[ $default_entry == *.efi ]]; then
        uki_path="$ESP_DIR/EFI/Linux/$default_entry"
        if [[ -f $uki_path ]]; then
            say "default entry is Type #2 UKI present: $uki_path sha256=$(sha256sum -- "$uki_path" | awk '{print $1}')"
        else
            block "configured Type #2 default UKI missing: $uki_path"
        fi
    else
        entry_path="$ESP_DIR/loader/entries/$default_entry"
        if [[ -f $entry_path ]]; then
            say "default entry file present: $entry_path sha256=$(sha256sum -- "$entry_path" | awk '{print $1}')"
            grep -E "^(linux|initrd)" "$entry_path" | tee -a "$REPORT" || block "default entry has no linux/initrd lines"
        else
            block "configured default entry file missing: $entry_path"
        fi
    fi
else
    block "loader.conf missing at $loader_conf"
fi
for staged in "$ESP_DIR/EFI/Linux/omafaze-calibration.efi" "$ESP_DIR/loader/entries/omafaze-calibration.conf"; do
    if [[ -e $staged ]]; then
        say "staged calibration artifact PRESENT (expected absent after G1 cleanup): $staged"
        block "staged calibration artifact still present: $staged"
    else
        say "staged calibration artifact absent (post-cleanup): $staged"
    fi
done
esp_part=""
ESP_PARTDEV="${ESP_PARTDEV:-/dev/nvme0n1p1}"
if capture_cmd "lsblk ESP PARTUUID" lsblk -nro PARTUUID "$ESP_PARTDEV"; then
    esp_part=$(printf '%s' "$CAP_OUT" | head -n1)
    say "esp_partuuid=$esp_part"
fi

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
    db_src=$(resolve_firmware_db_var "$OUT_DIR/db-var.bin" 2>>"$ERRLOG") || db_src=""
    if [[ -z $db_src ]]; then
        block "firmware db variable unresolved for SIGNING_CERT binding check"
    else
        say "db_var_resolved_source=$db_src"
        tmp_der="$OUT_DIR/signing-cert-check.der"
        if openssl x509 -in "$SIGNING_CERT" -outform DER -out "$tmp_der" 2>>"$ERRLOG" \
            || openssl x509 -inform DER -in "$SIGNING_CERT" -outform DER -out "$tmp_der" 2>>"$ERRLOG"; then
            if python3 - "$script_dir/predict-physical-uki-pcr.py" "$OUT_DIR/db-var.bin" "$tmp_der" <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
found = mod.find_db_entry(open(sys.argv[2],"rb").read(), open(sys.argv[3],"rb").read())
print("signing_cert_in_db=" + ("yes" if found else "no"))
sys.exit(0 if found else 1)
PYEOF
            then
                say "signing cert: enrolled in firmware db"
            else
                block "SIGNING_CERT is not enrolled in firmware db"
            fi
        else
            block "SIGNING_CERT could not be converted to DER for db binding check"
        fi
    fi
fi

# ---------- Issuer state directories ----------
section "issuer state"
if [[ -d $ISSUER_DIR ]]; then
    say "issuer_dir=$ISSUER_DIR mode=$(stat -c%a -- "$ISSUER_DIR")"
    ls -la -- "$ISSUER_DIR" 2>>"$ERRLOG" | tee -a "$REPORT" || block "cannot list issuer dir $ISSUER_DIR"
    if [[ -f $ISSUER_DIR/issuer-attempt.json ]]; then
        block "issuer ledger already exists (provisioning may already have run; investigate before any G2 attempt)"
    fi
    if [[ -f $ISSUER_DIR/issuer-enrollment.json ]]; then
        block "issuer enrollment already exists"
    fi
else
    say "issuer_dir absent (expected before G2 provisioning): $ISSUER_DIR"
fi
say "state_dir=/var/lib/omafaze-disk: $(ls -ld /var/lib/omafaze-disk 2>/dev/null || echo absent)"

# ---------- Current boot state ----------
section "current boot state"
bootctl_ok=0
if capture_cmd "bootctl status" bootctl status --no-pager; then
    bootctl_ok=1
    printf '%s\n' "$CAP_OUT" | grep -E "Current Entry|LoaderEntrySelected|Secure Boot|Measured" | tee -a "$REPORT" || true
fi
cmdline_ok=0
if [[ -r /proc/cmdline ]]; then cmdline_ok=1; fi
if [[ $bootctl_ok -eq 0 && $cmdline_ok -eq 0 ]]; then
    block "current boot state undeterminable (bootctl failed and /proc/cmdline unreadable)"
fi
if [[ $cmdline_ok -eq 1 ]] && grep -q "omafaze.stage1_marker=" /proc/cmdline 2>/dev/null; then
    marker_seen=$(tr ' ' '\n' </proc/cmdline | grep '^omafaze.stage1_marker=' || true)
    say "current_boot=prospective-calibration-uki marker=$marker_seen"
    say "NOTE: running kernel is the prospective calibration UKI with staged ESP files removed (cleanup complete); next reboot returns to the preserved default. Provisioning is not PCR/boot-entry dependent (see G2 plan); enrollment/boot acceptance still requires a return-to-default verification boot."
else
    say "current_boot=original-default-or-other"
fi
if [[ $cmdline_ok -eq 1 ]]; then
    say "kernel_cmdline_sha256=$(sha256sum -- /proc/cmdline | awk '{print $1}')"
fi

# ---------- Verdict ----------
# Defense in depth: PASS is impossible without the mandatory raw
# evidence files and parsed artifacts from this run.
for req_file in "$OUT_DIR/raw/tpm2_getcap-properties-fixed.txt" \
    "$OUT_DIR/raw/tpm2_getcap-properties-variable.txt" \
    "$OUT_DIR/raw/tpm2_getcap-handles-nv-index.txt" \
    "$OUT_DIR/raw/tpm2_getcap-handles-persistent.txt" \
    "$OUT_DIR/raw/tpm2_pcrread.txt" \
    "$OUT_DIR/parsed-inventory.txt" "$OUT_DIR/parsed-pcrs.txt" \
    "$OUT_DIR/tpm-fields.txt" "$OUT_DIR/luks-dump.json"; do
    if [[ ! -s $req_file ]]; then
        block "mandatory evidence missing at verdict: $req_file"
    fi
done

section "verdict"
say "slot0_verified_this_run=$SLOT0_OK"
say "backup_gate_satisfied_this_shell=$BACKUP_OK"
if [[ ${#BLOCKERS[@]} -gt 0 ]]; then
    say "G2_PREFLIGHT_BLOCKED blockers=${#BLOCKERS[@]}"
    for b in "${BLOCKERS[@]}"; do say "  - $b"; done
    say "report=$REPORT"
    exit 1
fi
if [[ $SLOT0_OK != "yes" || $BACKUP_OK != "yes" ]]; then
    say "G2_PREFLIGHT_BLOCKED slot0/backup gate flags incomplete (slot0=$SLOT0_OK backup=$BACKUP_OK)"
    say "report=$REPORT"
    exit 1
fi
say "G2_PREFLIGHT_PASS (read-only; no provisioning performed)"
say "Next step requires explicit G2 provisioning approval (see docs/G2_PROVISIONING_PLAN.md)."
say "report=$REPORT"
