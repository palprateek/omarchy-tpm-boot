#!/usr/bin/env bash
# Stage 1 calibration UKI preparation (Gate 8).
#
# Builds a candidate UKI from the ACTIVE loader entry's kernel/initrd
# (auto-resolved), signs it with operator-supplied Omarchy db material,
# verifies it, and records a measurement transcript (predictor output
# + hashes) for comparison against one observed one-shot boot. This
# script never writes to the ESP, never changes boot entries or Secure
# Boot keys, and never enrolls anything. Installing the candidate and
# booting it one-shot are separate, explicitly approved operator steps
# (printed at the end). Root is required to read the ESP entry files.
#
# Usage:
#   sudo bash scripts/prepare-stage1-calibration.sh --dry-run
#   sudo env OUT_DIR=/path/off-esp \
#     bash scripts/prepare-stage1-calibration.sh --build
# Optional env overrides: KERNEL_PATH INITRD_PATH STUB_PATH CMDLINE_FILE
# SIGNING_KEY SIGNING_CERT EVENTLOG_YAML UKI_AUTHENTICODE_SHA256
# (cross-checked against the computed authenticode when supplied).
# DB_VAR_FILE=<copy of firmware db variable>; when unset the variable
# is auto-discovered under allowlisted GUIDs (canonical
# EFI_IMAGE_SECURITY_DATABASE_GUID, plus the Insyde namespace only
# when DMI-bound to the Gate 7 host identity; see lib-efivar-db.sh)
# and read sequentially with cat (efivarfs is not seekable, so GNU
# cp fails on it). EFIVARS_DIR/DMI_DIR override discovery roots for
# isolated tests only.
# CANDIDATE_MARKER=<token>: appends the inert kernel cmdline token
# omafaze.stage1_marker=<token> (validated [A-Za-z0-9][A-Za-z0-9._-]*,
# max 64 chars) to the candidate cmdline, guaranteeing a genuinely
# distinct signed payload (changed .cmdline section -> changed
# Authenticode, PCR 4/9/11) rather than a mere re-signature of
# identical contents. The source cmdline is never mutated; the
# marked copy lives in OUT_DIR/cmdline.marked.txt (always distinct
# from the source path, including when the source is the
# entry-derived OUT_DIR/cmdline.txt).
# Readiness: the build FAILS CLOSED (nonzero, no staging
# instructions) unless the predictor reports PREDICTION_READY=yes
# for the mandatory policy PCRs 4/7/11/12. A successfully built UKI
# with incomplete prediction is distinguished in the output/manifest
# as CALIBRATION_UKI_BUILT ... prediction_ready=no.
# Source-entry resolution (first match wins):
#   1. SOURCE_ENTRY=<entry filename in $ESP_DIR/loader/entries/>
#   2. loader.conf `default` entry (configured default; correct when
#      the current boot is a Type #2 UKI such as the calibration UKI)
#   3. bootctl-selected entry (only if it names a loader/entries file)
# ESP_DIR (default /boot) prefixes loader paths; override only for
# isolated tests. KERNEL_PATH/INITRD_PATH override the entry's
# linux/initrd lines; specifying both SOURCE_ENTRY and a disagreeing
# KERNEL_PATH/INITRD_PATH is rejected as ambiguous.
set -Eeuo pipefail
umask 077

MODE="${1:-}"
case "$MODE" in
    --dry-run|--build) ;;
    *) echo "FAILED: usage: $0 --dry-run|--build" >&2; exit 2 ;;
esac

for tool in ukify sbverify sbsign python3 bootctl; do
    command -v "$tool" >/dev/null 2>&1 || { echo "FAILED: required tool not found: $tool" >&2; exit 1; }
done

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
predictor="$script_dir/predict-physical-uki-pcr.py"
[[ -f $predictor ]] || { echo "FAILED: predictor not found beside script: $predictor" >&2; exit 1; }
[[ -f $script_dir/lib-efivar-db.sh ]] \
    || { echo "FAILED: efivar db library not found beside script: $script_dir/lib-efivar-db.sh" >&2; exit 1; }
# shellcheck source=lib-efivar-db.sh
source "$script_dir/lib-efivar-db.sh"

# --- resolve source entry (explicit > configured default > selected) ---
ESP_DIR="${ESP_DIR:-/boot}"
LOADER_CONF="$ESP_DIR/loader/loader.conf"
ENTRIES_DIR="$ESP_DIR/loader/entries"
SOURCE_ENTRY="${SOURCE_ENTRY:-}"

selected_entry=$(bootctl status --no-pager 2>/dev/null \
    | awk -F': ' '/^[[:space:]]*(LoaderEntrySelected|Current Entry):/{v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v; exit}' || true)
configured_default=""
if [[ -r $LOADER_CONF ]]; then
    configured_default=$(awk '$1=="default"{print $2; exit}' "$LOADER_CONF")
fi

entry_file=""; entry_source=""
if [[ -n $SOURCE_ENTRY ]]; then
    case "$SOURCE_ENTRY" in
        */*|.*|"") echo "FAILED: SOURCE_ENTRY must be a plain entry filename, got: $SOURCE_ENTRY" >&2; exit 1 ;;
    esac
    entry_file="$ENTRIES_DIR/$SOURCE_ENTRY"
    [[ -f $entry_file ]] || { echo "FAILED: SOURCE_ENTRY file missing: $entry_file (SOURCE_ENTRY=$SOURCE_ENTRY)" >&2; exit 1; }
    entry_source="env:SOURCE_ENTRY"
elif [[ -n $configured_default && -f $ENTRIES_DIR/$configured_default ]]; then
    entry_file="$ENTRIES_DIR/$configured_default"
    entry_source="loader.conf default"
elif [[ -n $selected_entry && -f $ENTRIES_DIR/$selected_entry ]]; then
    entry_file="$ENTRIES_DIR/$selected_entry"
    entry_source="bootctl selected"
fi

entry_linux=""; entry_initrd=""; entry_options=""; entry_version=""
if [[ -n $entry_file ]]; then
    entry_linux=$(awk '$1=="linux"{print $2; exit}' "$entry_file")
    entry_initrd=$(awk '$1=="initrd"{print $2; exit}' "$entry_file")
    entry_options=$(awk '$1=="options"{sub(/^options[ \t]+/, ""); print; exit}' "$entry_file")
    entry_version=$(awk '$1=="version"{print $2; exit}' "$entry_file")
fi

KERNEL_PATH="${KERNEL_PATH:-}"
[[ -n $KERNEL_PATH ]] || { [[ -n $entry_linux ]] && KERNEL_PATH="$ESP_DIR${entry_linux}"; true; }
INITRD_PATH="${INITRD_PATH:-}"
[[ -n $INITRD_PATH ]] || { [[ -n $entry_initrd ]] && INITRD_PATH="$ESP_DIR${entry_initrd}"; true; }

# Ambiguity: explicit paths must agree with an explicit SOURCE_ENTRY.
if [[ -n $SOURCE_ENTRY ]]; then
    if [[ -n ${KERNEL_PATH:-} && -n $entry_linux && $KERNEL_PATH != "$ESP_DIR${entry_linux}" ]]; then
        echo "FAILED: ambiguous inputs: KERNEL_PATH=$KERNEL_PATH disagrees with SOURCE_ENTRY linux=$ESP_DIR$entry_linux" >&2; exit 1
    fi
    if [[ -n ${INITRD_PATH:-} && -n $entry_initrd && $INITRD_PATH != "$ESP_DIR${entry_initrd}" ]]; then
        echo "FAILED: ambiguous inputs: INITRD_PATH=$INITRD_PATH disagrees with SOURCE_ENTRY initrd=$ESP_DIR$entry_initrd" >&2; exit 1
    fi
fi

STUB_PATH="${STUB_PATH:-/usr/lib/systemd/boot/efi/linuxx64.efi.stub}"
# Omarchy db signing material location used by omafaze-omarchy-sync.
# (On the physical host the key may live under /var/lib/sbctl/keys/db/;
# override SIGNING_KEY/SIGNING_CERT explicitly there.)
SIGNING_KEY="${SIGNING_KEY:-/var/lib/omarchy/boot/keys/db.key}"
SIGNING_CERT="${SIGNING_CERT:-/var/lib/omarchy/boot/keys/db.crt}"
OUT_DIR="${OUT_DIR:-}"
DB_VAR_FILE="${DB_VAR_FILE:-}"
CANDIDATE_MARKER="${CANDIDATE_MARKER:-}"
CMDLINE_FILE="${CMDLINE_FILE:-}"
EVENTLOG_YAML="${EVENTLOG_YAML:-}"
UKI_AUTHENTICODE_SHA256="${UKI_AUTHENTICODE_SHA256:-}"

require_named_file() {
    # $1 = variable name, $2 = path (may be empty)
    if [[ -z $2 ]]; then
        echo "FAILED: $1 is unset/empty (set $1, or SOURCE_ENTRY=$configured_default entry file)" >&2
        exit 1
    fi
    [[ -f $2 ]] || { echo "FAILED: $1 file missing: $2" >&2; exit 1; }
}

plan() {
    cat <<PLAN
Stage 1 calibration plan (no ESP/boot writes by this script):
  selected entry : ${selected_entry:-NOT-RESOLVED}
  configured default: ${configured_default:-NOT-RESOLVED}
  entry source   : ${entry_source:-NOT-RESOLVED}
  entry file     : ${entry_file:-NOT-RESOLVED}
  linux          : $KERNEL_PATH
  initrd         : $INITRD_PATH
  stub           : $STUB_PATH
  signing key    : $SIGNING_KEY
  signing cert   : $SIGNING_CERT
  firmware db var: ${DB_VAR_FILE:-auto-discover (allowlisted GUIDs in $EFIVARS_DIR)}
  1. ukify build candidate UKI (kernel+initrd+cmdline+stub)
  2. sbsign with operator db material; sbverify
  3. predictor transcript (authenticode computed from the built UKI;
     mandatory PCRs 4/7/11/12 must all predict or the build fails
     closed with no staging instructions)
  4. operator (separate approval): copy candidate to ESP, create
     one-shot entry, `bootctl set-oneshot`, reboot once, capture
     PCRs + event log, compare against prediction transcript
  5. rollback: one-shot entry expires; default entry unchanged
PLAN
}

if [[ $MODE == "--dry-run" ]]; then
    plan
    for spec in "KERNEL_PATH=$KERNEL_PATH" "INITRD_PATH=$INITRD_PATH" "STUB_PATH=$STUB_PATH" "SIGNING_KEY=$SIGNING_KEY" "SIGNING_CERT=$SIGNING_CERT"; do
        vname="${spec%%=*}"; f="${spec#*=}"
        if [[ -n $f && -f $f ]]; then echo "present: $vname=$f"; else echo "MISSING (build would fail): $vname=${f:-<unset>}"; fi
    done
    if [[ -n $DB_VAR_FILE ]]; then
        if [[ -f $DB_VAR_FILE ]]; then echo "present: DB_VAR_FILE=$DB_VAR_FILE (env override)"; else echo "MISSING (build would fail): DB_VAR_FILE=$DB_VAR_FILE"; fi
    else
        db_candidates=$(efivar_db_candidates || true)
        if [[ -n $db_candidates ]]; then
            while IFS= read -r c; do echo "present: firmware db candidate $c"; done <<<"$db_candidates"
        else
            echo "MISSING (build would fail): firmware db variable under allowlisted GUIDs in $EFIVARS_DIR"
        fi
    fi
    [[ -n $entry_options ]] && echo "entry options resolved (${#entry_options} chars)" || echo "entry options: NOT-RESOLVED"
    [[ -n $OUT_DIR ]] && echo "OUT_DIR=$OUT_DIR" || echo "OUT_DIR: unset (required for --build, must be off-ESP)"
    echo "DRY_RUN_OK (nothing built)"
    exit 0
fi

# --build mode validations (named diagnostics before the root check,
# so missing-input failures are identifiable unprivileged too)
[[ -n ${OUT_DIR:-} ]] || { echo "FAILED: --build requires env OUT_DIR" >&2; exit 1; }
case "$OUT_DIR" in
    "$ESP_DIR"|"$ESP_DIR"/*) echo "FAILED: OUT_DIR must not be on the ESP (ESP_DIR=$ESP_DIR)" >&2; exit 1 ;;
esac
if [[ -z $entry_file ]]; then
    echo "NOTE: no source entry resolved (selected=${selected_entry:-none} configured_default=${configured_default:-none}); relying on operator-supplied KERNEL_PATH/INITRD_PATH"
fi
require_named_file KERNEL_PATH "$KERNEL_PATH"
require_named_file INITRD_PATH "$INITRD_PATH"
require_named_file STUB_PATH "$STUB_PATH"
require_named_file SIGNING_KEY "$SIGNING_KEY"
require_named_file SIGNING_CERT "$SIGNING_CERT"
# Firmware db availability is a mandatory PCR 7 input; validate it
# (read-only) before the root check so the failure is named
# unprivileged too. The copy itself happens after mkdir below.
if [[ -n $DB_VAR_FILE ]]; then
    require_named_file DB_VAR_FILE "$DB_VAR_FILE"
elif [[ -z $(efivar_db_candidates || true) ]]; then
    echo "FAILED: firmware db EFI variable not found under an allowlisted GUID in $EFIVARS_DIR (canonical db-$EFI_SECURITY_DB_GUID); set DB_VAR_FILE explicitly to override discovery" >&2
    exit 1
fi
if [[ -n $CANDIDATE_MARKER && ! $CANDIDATE_MARKER =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]; then
    echo "FAILED: CANDIDATE_MARKER must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\$, got: $CANDIDATE_MARKER" >&2
    exit 1
fi
if [[ $EUID -ne 0 ]]; then
    echo "FAILED: --build must run as root (reads ESP loader entries)" >&2
    exit 1
fi
mkdir -p -- "$OUT_DIR"

# Firmware db variable resolution (fail fast, before the expensive
# build): explicit DB_VAR_FILE copy, else allowlisted efivarfs
# discovery read sequentially with cat (GNU cp cannot lseek on
# efivarfs and silently produced an empty file previously).
db_var_source=""
if [[ -n $DB_VAR_FILE ]]; then
    require_named_file DB_VAR_FILE "$DB_VAR_FILE"
    if [[ $DB_VAR_FILE != "$OUT_DIR/db-var.bin" ]]; then
        cat -- "$DB_VAR_FILE" >"$OUT_DIR/db-var.bin" \
            || { echo "FAILED: reading DB_VAR_FILE=$DB_VAR_FILE failed" >&2; exit 1; }
    fi
    db_var_source="env:DB_VAR_FILE=$DB_VAR_FILE"
else
    db_var_source=$(resolve_firmware_db_var "$OUT_DIR/db-var.bin") \
        || { echo "FAILED: firmware db variable unavailable; PCR 7 cannot be predicted (set DB_VAR_FILE explicitly to override discovery)" >&2; exit 1; }
fi
[[ $(stat -c%s -- "$OUT_DIR/db-var.bin") -gt 4 ]] \
    || { echo "FAILED: firmware db variable copy truncated: $OUT_DIR/db-var.bin (source: $db_var_source)" >&2; exit 1; }
echo "firmware db variable: source=$db_var_source sha256=$(sha256sum -- "$OUT_DIR/db-var.bin" | awk '{print $1}')"

# Fail fast when the signing cert is not enrolled in firmware db:
# PCR 7 would be unpredictable. Conversion failures only warn here;
# the predictor's post-build binding check remains authoritative
# and fail-closed.
signing_cert_der="$OUT_DIR/signing-cert.der"
if openssl x509 -in "$SIGNING_CERT" -outform DER -out "$signing_cert_der" 2>/dev/null \
    || openssl x509 -inform DER -in "$SIGNING_CERT" -outform DER -out "$signing_cert_der" 2>/dev/null; then
    if ! python3 - "$predictor" "$OUT_DIR/db-var.bin" "$signing_cert_der" <<'PYEOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
db = open(sys.argv[2], "rb").read()
cert = open(sys.argv[3], "rb").read()
sys.exit(0 if mod.find_db_entry(db, cert) is not None else 1)
PYEOF
    then
        echo "FAILED: signing cert ($SIGNING_CERT) is not enrolled in the firmware db variable (source: $db_var_source); PCR 7 authority event cannot be predicted" >&2
        exit 1
    fi
else
    echo "NOTE: SIGNING_CERT could not be converted to DER for the pre-build db binding check; predictor post-build check remains authoritative"
    rm -f -- "$signing_cert_der"
fi

# cmdline: operator file if supplied, else the active entry options
if [[ -z $CMDLINE_FILE ]]; then
    [[ -n $entry_options ]] || { echo "FAILED: no entry options and CMDLINE_FILE unset" >&2; exit 1; }
    CMDLINE_FILE="$OUT_DIR/cmdline.txt"
    printf '%s' "$entry_options" >"$CMDLINE_FILE"
fi
[[ -f $CMDLINE_FILE ]] || { echo "FAILED: cmdline file missing: $CMDLINE_FILE" >&2; exit 1; }

if [[ -n $CANDIDATE_MARKER ]]; then
    if [[ ! $CANDIDATE_MARKER =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]; then
        echo "FAILED: CANDIDATE_MARKER must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\$, got: $CANDIDATE_MARKER" >&2
        exit 1
    fi
    marker_token="omafaze.stage1_marker=$CANDIDATE_MARKER"
    if grep -qF "$marker_token" "$CMDLINE_FILE"; then
        echo "FAILED: CANDIDATE_MARKER=$CANDIDATE_MARKER already present in cmdline; choose a distinct marker" >&2
        exit 1
    fi
    # Distinct destination from the source cmdline (which may itself
    # be $OUT_DIR/cmdline.txt when derived from entry options):
    # cp to the same path fails and would risk mutating the source.
    marked_cmdline="$OUT_DIR/cmdline.marked.txt"
    while [[ $marked_cmdline == "$CMDLINE_FILE" ]]; do
        marked_cmdline="${marked_cmdline}.2"
    done
    cp -- "$CMDLINE_FILE" "$marked_cmdline"
    python3 - "$marked_cmdline" "$marker_token" <<'PYEOF'
import sys
p, token = sys.argv[1], sys.argv[2]
data = open(p, "rb").read().rstrip(b"\r\n")
open(p, "wb").write(data + b" " + token.encode() + b"\n")
PYEOF
    CMDLINE_FILE="$marked_cmdline"
    echo "candidate marker applied: $marker_token (cmdline_file=$CMDLINE_FILE)"
fi

# event log capture if not supplied
if [[ -z $EVENTLOG_YAML ]]; then
    EVENTLOG_YAML="$OUT_DIR/eventlog.yaml"
    tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements >"$EVENTLOG_YAML" \
        || { echo "FAILED: tpm2_eventlog capture failed" >&2; exit 1; }
fi
[[ -f $EVENTLOG_YAML ]] || { echo "FAILED: eventlog yaml missing: $EVENTLOG_YAML" >&2; exit 1; }

ukify_args=(build --linux="$KERNEL_PATH" --initrd="$INITRD_PATH" --cmdline="@$CMDLINE_FILE" --stub="$STUB_PATH" --output="$OUT_DIR/candidate.unsigned.efi")
if [[ -n ${UNAME:-} ]]; then
    ukify_args+=(--uname="$UNAME")
elif [[ -n ${entry_version:-} ]]; then
    ukify_args+=(--uname="$entry_version")
fi
ukify "${ukify_args[@]}"

sbsign --key "$SIGNING_KEY" --cert "$SIGNING_CERT" \
    --output "$OUT_DIR/candidate.efi" "$OUT_DIR/candidate.unsigned.efi"
sbverify --cert "$SIGNING_CERT" "$OUT_DIR/candidate.efi" >/dev/null

predictor_args=(--eventlog-yaml "$EVENTLOG_YAML" --uki "$OUT_DIR/candidate.efi" --cmdline-file "$CMDLINE_FILE")
# PCR7 authority inputs: extract signer cert DER from the signed UKI
# PKCS7 and copy the firmware db variable (both public data).
if python3 - "$OUT_DIR/candidate.efi" "$OUT_DIR/candidate.p7" <<'PYEOF'
import struct, sys
data = open(sys.argv[1], "rb").read()
pe = struct.unpack_from("<I", data, 0x3C)[0]
opt = pe + 4 + 20
certva, certsz = struct.unpack_from("<II", data, opt + 112 + 32)
if certva and certsz >= 8:
    dwlen = struct.unpack_from("<I", data, certva)[0]
    open(sys.argv[2], "wb").write(data[certva + 8:certva + dwlen])
else:
    sys.exit(1)
PYEOF
then
    if openssl pkcs7 -inform DER -in "$OUT_DIR/candidate.p7" -print_certs -out "$OUT_DIR/signer.pem" 2>/dev/null \
        && openssl x509 -in "$OUT_DIR/signer.pem" -outform DER -out "$OUT_DIR/signer.der" 2>/dev/null; then
        predictor_args+=(--signing-cert-der "$OUT_DIR/signer.der")
    fi
fi
# Firmware db variable was resolved (and cert-binding prechecked)
# before the build above; always propagate it to the predictor.
predictor_args+=(--db-var-file "$OUT_DIR/db-var.bin")
if [[ -d $ESP_DIR/loader/credentials ]]; then
    predictor_args+=(--credentials-dir "$ESP_DIR/loader/credentials")
fi
if [[ -f $ESP_DIR/loader/boot-secret-mixin ]]; then
    predictor_args+=(--boot-secret-present)
fi
if [[ -n $UKI_AUTHENTICODE_SHA256 ]]; then
    predictor_args+=(--uki-authenticode-sha256 "$UKI_AUTHENTICODE_SHA256")
fi
predictor_rc=0
python3 "$predictor" "${predictor_args[@]}" >"$OUT_DIR/prediction.txt" || predictor_rc=$?
cat "$OUT_DIR/prediction.txt"
auth_line=$(grep '^UKI_authenticode_sha256=' "$OUT_DIR/prediction.txt" | head -n 1 | cut -d= -f2 | awk '{print $1}' || true)
prediction_ready="no"
prediction_missing=""
ready_line=$(grep '^PREDICTION_READY=' "$OUT_DIR/prediction.txt" | tail -n 1 || true)
case "$ready_line" in
    PREDICTION_READY=yes) prediction_ready="yes" ;;
    "PREDICTION_READY=no "*) prediction_missing="${ready_line#PREDICTION_READY=no missing=}" ;;
    *) prediction_missing="unknown (predictor rc=$predictor_rc, no readiness line)" ;;
esac
if [[ $predictor_rc -ne 0 && $prediction_ready != "yes" ]]; then
    : # incomplete prediction handled fail-closed below, after manifest
elif [[ $predictor_rc -ne 0 ]]; then
    prediction_ready="no"
    prediction_missing="predictor rc=$predictor_rc despite readiness line"
fi

{
    echo "selected_entry=$selected_entry"
    echo "configured_default=$configured_default"
    echo "source_entry=${SOURCE_ENTRY:-}"
    echo "entry_source=$entry_source"
    echo "entry_file=$entry_file"
    echo "kernel=$KERNEL_PATH"
    echo "initrd=$INITRD_PATH"
    echo "stub=$STUB_PATH"
    echo "cmdline_file=$CMDLINE_FILE"
    echo "candidate_marker=${CANDIDATE_MARKER:-none}"
    echo "candidate_authenticode_sha256=$auth_line"
    echo "db_var_source=$db_var_source"
    echo "db_var_file=$OUT_DIR/db-var.bin"
    echo "db_var_sha256=$(sha256sum -- "$OUT_DIR/db-var.bin" | awk '{print $1}')"
    echo "prediction_ready=$prediction_ready"
    echo "prediction_missing=${prediction_missing:-}"
    echo "predictor_rc=$predictor_rc"
    echo "prediction_file=prediction.txt"
    echo "eventlog_yaml=$EVENTLOG_YAML"
    sha256sum -- "$OUT_DIR/candidate.efi" "$OUT_DIR/prediction.txt" "$EVENTLOG_YAML"
} >"$OUT_DIR/calibration-manifest.txt"
chmod 0600 "$OUT_DIR/calibration-manifest.txt" "$OUT_DIR/prediction.txt" 2>/dev/null || true

echo "CALIBRATION_UKI_BUILT candidate=$OUT_DIR/candidate.efi authenticode=$auth_line prediction_ready=$prediction_ready"
if [[ $prediction_ready != "yes" ]]; then
    echo "FAILED: calibration NOT ready: mandatory PCR prediction incomplete (missing=${prediction_missing:-unknown}, predictor_rc=$predictor_rc)" >&2
    echo "UKI construction succeeded but prediction readiness failed; candidate retained at $OUT_DIR/candidate.efi for diagnosis only." >&2
    echo "No staging instructions emitted. Do not stage or boot this candidate for calibration until PREDICTION_READY=yes." >&2
    exit 1
fi
echo "Next steps require separate approval:"
echo "  1. OMAFAZE_STAGE1_CALIBRATION=YES-STAGE1-CALIBRATION CALIB_DIR=$OUT_DIR sudo -E bash scripts/stage1-calibration-stage.sh"
echo "  2. bootctl set-oneshot omafaze-calibration.efi && reboot once"
echo "  3. CALIB_DIR=$OUT_DIR OBSERVE_DIR=<off-esp> bash scripts/stage1-calibration-observe.sh"
echo "  4. OMAFAZE_STAGE1_CALIBRATION=YES-STAGE1-CALIBRATION CALIB_DIR=$OUT_DIR sudo -E bash scripts/stage1-calibration-cleanup.sh"
echo "Default boot entry was NOT changed by this script."
