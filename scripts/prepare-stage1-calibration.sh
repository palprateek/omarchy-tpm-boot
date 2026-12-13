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

predictor="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/predict-physical-uki-pcr.py"
[[ -f $predictor ]] || { echo "FAILED: predictor not found beside script: $predictor" >&2; exit 1; }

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
  1. ukify build candidate UKI (kernel+initrd+cmdline+stub)
  2. sbsign with operator db material; sbverify
  3. predictor transcript (authenticode computed from the built UKI;
     PCR 4/12 hypotheses remain diagnostic until a one-shot boot)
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
if [[ $EUID -ne 0 ]]; then
    echo "FAILED: --build must run as root (reads ESP loader entries)" >&2
    exit 1
fi
mkdir -p -- "$OUT_DIR"

# cmdline: operator file if supplied, else the active entry options
if [[ -z $CMDLINE_FILE ]]; then
    [[ -n $entry_options ]] || { echo "FAILED: no entry options and CMDLINE_FILE unset" >&2; exit 1; }
    CMDLINE_FILE="$OUT_DIR/cmdline.txt"
    printf '%s' "$entry_options" >"$CMDLINE_FILE"
fi
[[ -f $CMDLINE_FILE ]] || { echo "FAILED: cmdline file missing: $CMDLINE_FILE" >&2; exit 1; }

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
for dbvar in /sys/firmware/efi/efivars/db-*; do
    if [[ -f $dbvar ]]; then
        cp -- "$dbvar" "$OUT_DIR/db-var.bin" 2>/dev/null && predictor_args+=(--db-var-file "$OUT_DIR/db-var.bin")
        break
    fi
done
if [[ -d $ESP_DIR/loader/credentials ]]; then
    predictor_args+=(--credentials-dir "$ESP_DIR/loader/credentials")
fi
if [[ -f $ESP_DIR/loader/boot-secret-mixin ]]; then
    predictor_args+=(--boot-secret-present)
fi
if [[ -n $UKI_AUTHENTICODE_SHA256 ]]; then
    predictor_args+=(--uki-authenticode-sha256 "$UKI_AUTHENTICODE_SHA256")
fi
python3 "$predictor" "${predictor_args[@]}" >"$OUT_DIR/prediction.txt" \
    || { echo "FAILED: predictor failed (see above)" >&2; exit 1; }
cat "$OUT_DIR/prediction.txt"
auth_line=$(grep '^UKI_authenticode_sha256=' "$OUT_DIR/prediction.txt" | head -n 1 | cut -d= -f2 | awk '{print $1}')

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
    echo "candidate_authenticode_sha256=$auth_line"
    echo "prediction_file=prediction.txt"
    echo "eventlog_yaml=$EVENTLOG_YAML"
    sha256sum -- "$OUT_DIR/candidate.efi" "$OUT_DIR/prediction.txt" "$EVENTLOG_YAML"
} >"$OUT_DIR/calibration-manifest.txt"
chmod 0600 "$OUT_DIR/calibration-manifest.txt" "$OUT_DIR/prediction.txt" 2>/dev/null || true

echo "CALIBRATION_UKI_BUILT candidate=$OUT_DIR/candidate.efi authenticode=$auth_line"
echo "Next steps require separate approval:"
echo "  1. OMAFAZE_STAGE1_CALIBRATION=YES-STAGE1-CALIBRATION CALIB_DIR=$OUT_DIR sudo -E bash scripts/stage1-calibration-stage.sh"
echo "  2. bootctl set-oneshot omafaze-calibration.efi && reboot once"
echo "  3. CALIB_DIR=$OUT_DIR OBSERVE_DIR=<off-esp> bash scripts/stage1-calibration-observe.sh"
echo "  4. OMAFAZE_STAGE1_CALIBRATION=YES-STAGE1-CALIBRATION CALIB_DIR=$OUT_DIR sudo -E bash scripts/stage1-calibration-cleanup.sh"
echo "Default boot entry was NOT changed by this script."
