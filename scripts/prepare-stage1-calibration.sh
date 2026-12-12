#!/usr/bin/env bash
# Stage 1 calibration UKI preparation (Gate 8).
#
# Builds a candidate UKI from operator-supplied kernel/initrd/stub and
# signing key paths, verifies it with sbverify, and records a
# measurement transcript (predictor output + hashes) for comparison
# against one observed one-shot boot. This script never writes to the
# ESP, never changes boot entries or Secure Boot keys, and never
# enrolls anything. Installing the candidate and booting it one-shot
# are separate, explicitly approved operator steps (printed at end).
#
# Usage:
#   scripts/prepare-stage1-calibration.sh --dry-run
#   KERNEL_PATH=... INITRD_PATH=... STUB_PATH=... CMDLINE_FILE=... \
#   OUT_DIR=... SIGNING_KEY=... SIGNING_CERT=... \
#   UKI_AUTHENTICODE_SHA256=<from omafaze-disk prospective-tuple> \
#   EVENTLOG_YAML=<tpm2_eventlog output of current boot> \
#   scripts/prepare-stage1-calibration.sh --build
set -Eeuo pipefail
umask 077

MODE="${1:-}"
case "$MODE" in
    --dry-run|--build) ;;
    *) echo "FAILED: usage: $0 --dry-run|--build" >&2; exit 2 ;;
esac

for tool in ukify sbverify sbsign python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "FAILED: required tool not found: $tool" >&2; exit 1; }
done

predictor="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/predict-physical-uki-pcr.py"
[[ -f $predictor ]] || { echo "FAILED: predictor not found beside script: $predictor" >&2; exit 1; }

plan() {
    cat <<'PLAN'
Stage 1 calibration plan (no ESP/boot writes by this script):
  1. ukify build candidate UKI (kernel+initrd+cmdline+stub)
  2. sbsign with operator-supplied db key/cert; sbverify
  3. authenticode SHA-256 from `omafaze-disk prospective-tuple` output
     (env UKI_AUTHENTICODE_SHA256) -- predictor input, never re-enrollment
  4. predictor transcript vs current-boot event log (PCR 4/7/11/12 hypotheses)
  5. operator (separate approval): copy candidate.efi to ESP EFI/Linux/,
     create one-shot loader entry, `bootctl set-oneshot`, reboot once,
     capture PCRs + event log, compare against prediction transcript
  6. rollback: one-shot entry expires; default entry unchanged throughout
PLAN
}

if [[ $MODE == "--dry-run" ]]; then
    plan
    echo "dry-run: tools ukify/sbverify/sbsign/python3 present; predictor at $predictor"
    echo "DRY_RUN_OK (nothing built)"
    exit 0
fi

# --build mode: validate operator-supplied paths (existence only; the
# signing key content is read only by sbsign itself, never by this script)
for var in KERNEL_PATH INITRD_PATH STUB_PATH CMDLINE_FILE OUT_DIR SIGNING_KEY SIGNING_CERT UKI_AUTHENTICODE_SHA256 EVENTLOG_YAML; do
    [[ -n ${!var:-} ]] || { echo "FAILED: --build requires env $var" >&2; exit 1; }
done
for f in "$KERNEL_PATH" "$INITRD_PATH" "$STUB_PATH" "$CMDLINE_FILE" "$SIGNING_KEY" "$SIGNING_CERT" "$EVENTLOG_YAML"; do
    [[ -f $f ]] || { echo "FAILED: input file missing: $f" >&2; exit 1; }
done
case "$UKI_AUTHENTICODE_SHA256" in
    *[!0-9a-fA-F]*|'') echo "FAILED: UKI_AUTHENTICODE_SHA256 must be 64 hex chars" >&2; exit 1 ;;
esac
[[ ${#UKI_AUTHENTICODE_SHA256} -eq 64 ]] || { echo "FAILED: UKI_AUTHENTICODE_SHA256 must be 64 hex chars" >&2; exit 1; }
case "$OUT_DIR" in
    /boot|/boot/*) echo "FAILED: OUT_DIR must not be on the ESP; calibration artifacts are staged off-ESP" >&2; exit 1 ;;
esac
mkdir -p -- "$OUT_DIR"
chmod 0700 "$OUT_DIR" 2>/dev/null || true

ukify build \
    --linux="$KERNEL_PATH" \
    --initrd="$INITRD_PATH" \
    --cmdline="@$CMDLINE_FILE" \
    --stub="$STUB_PATH" \
    --output="$OUT_DIR/candidate.unsigned.efi"

sbsign --key "$SIGNING_KEY" --cert "$SIGNING_CERT" \
    --output "$OUT_DIR/candidate.efi" "$OUT_DIR/candidate.unsigned.efi"
sbverify --cert "$SIGNING_CERT" "$OUT_DIR/candidate.efi" >/dev/null

ukify_sha=$(sha256sum -- "$OUT_DIR/candidate.efi" | awk '{print $1}')
python3 "$predictor" \
    --eventlog-yaml "$EVENTLOG_YAML" \
    --uki-authenticode-sha256 "$UKI_AUTHENTICODE_SHA256" \
    --uki "$OUT_DIR/candidate.efi" \
    --cmdline-file "$CMDLINE_FILE" >"$OUT_DIR/prediction.txt" \
    || { echo "FAILED: predictor failed (see above)" >&2; exit 1; }

cat "$OUT_DIR/prediction.txt"
{
    echo "candidate_sha256=$ukify_sha"
    echo "candidate_authenticode_sha256=$UKI_AUTHENTICODE_SHA256"
    echo "prediction_file=prediction.txt"
    echo "eventlog_yaml=$EVENTLOG_YAML"
    sha256sum -- "$EVENTLOG_YAML" "$OUT_DIR/candidate.efi" "$OUT_DIR/prediction.txt"
} >"$OUT_DIR/calibration-manifest.txt"
chmod 0600 "$OUT_DIR/calibration-manifest.txt" "$OUT_DIR/prediction.txt" 2>/dev/null || true

echo "CALIBRATION_UKI_BUILT candidate=$OUT_DIR/candidate.efi sha256=$ukify_sha"
echo "Next steps require separate approval (ESP copy + one-shot boot + reboot):"
echo "  1. copy $OUT_DIR/candidate.efi to ESP EFI/Linux/ as omafaze-<manifest>.efi (operator step)"
echo "  2. bootctl set-oneshot <entry> and reboot once"
echo "  3. capture PCRs + event log; compare with $OUT_DIR/prediction.txt"
echo "Default boot entry was NOT changed by this script."
