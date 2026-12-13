#!/usr/bin/env bash
# Stage 1 calibration: observe one-shot boot PCRs and compare with the
# prediction transcript. Read-only against the TPM (pcrread/eventlog);
# writes only under OBSERVE_DIR (off-ESP).
#
# Env: CALIB_DIR (required; contains prediction.txt),
#      OBSERVE_DIR (required; off-ESP, created 0700),
#      PCRS_FILE / EVENTLOG_FILE: isolated-test overrides naming a
#        pre-captured `tpm2_pcrread` output / eventlog YAML. Unset in
#        production (live TPM reads are used).
# Exit 0 (CALIBRATION_MATCH) iff PCR 7 and PCR 11 match predictions and
# PCR 4 / PCR 12 each match one documented hypothesis. PCR 9 is
# reported informationally (firmware replay may legitimately drift).
set -Eeuo pipefail
umask 077

[[ -n ${CALIB_DIR:-} && -f ${CALIB_DIR:-}/prediction.txt ]] \
    || { echo "FAILED: CALIB_DIR must contain prediction.txt" >&2; exit 1; }
[[ -n ${OBSERVE_DIR:-} ]] || { echo "FAILED: OBSERVE_DIR required (off-ESP evidence dir)" >&2; exit 1; }
case "$OBSERVE_DIR" in
    /boot|/boot/*) echo "FAILED: OBSERVE_DIR must be off-ESP" >&2; exit 1 ;;
esac
mkdir -p -- "$OBSERVE_DIR"
chmod 0700 "$OBSERVE_DIR"

pred() { awk -F= -v k="$1" '$1==k{print $2; exit}' "$CALIB_DIR/prediction.txt" | awk '{print $1}'; }

if [[ -n ${PCRS_FILE:-} ]]; then
    [[ -f $PCRS_FILE ]] || { echo "FAILED: PCRS_FILE missing: $PCRS_FILE" >&2; exit 1; }
    cp -- "$PCRS_FILE" "$OBSERVE_DIR/pcrread.txt"
else
    command -v tpm2_pcrread >/dev/null 2>&1 || { echo "FAILED: tpm2_pcrread not found" >&2; exit 1; }
    tpm2_pcrread sha256:4,7,9,11,12 >"$OBSERVE_DIR/pcrread.txt"
fi

observed_pcr() {
    # tpm2_pcrread output: "  4 : 0xAB..." lines (hex may be lower/upper).
    awk -v idx="$1" '$1==idx":" || $1==idx {gsub(/^0x/,"",$NF); print tolower($NF); exit}' "$OBSERVE_DIR/pcrread.txt"
}

if [[ -n ${EVENTLOG_FILE:-} ]]; then
    [[ -f $EVENTLOG_FILE ]] || { echo "FAILED: EVENTLOG_FILE missing: $EVENTLOG_FILE" >&2; exit 1; }
    cp -- "$EVENTLOG_FILE" "$OBSERVE_DIR/eventlog.yaml"
else
    command -v tpm2_eventlog >/dev/null 2>&1 || { echo "FAILED: tpm2_eventlog not found" >&2; exit 1; }
    tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements >"$OBSERVE_DIR/eventlog.yaml"
fi

failures=0
check() { # label observed expected_a expected_b(or -)
    local label="$1" obs="$2" expa="$3" expb="${4:--}"
    if [[ -z $obs ]]; then
        echo "MISSING $label observed PCR value"
        failures=$((failures + 1))
    elif [[ $obs == "$expa" ]]; then
        echo "MATCH $label (hypothesis A)"
    elif [[ $expb != "-" && $obs == "$expb" ]]; then
        echo "MATCH $label (hypothesis B)"
    else
        echo "MISMATCH $label observed=$obs expected_A=$expa expected_B=$expb"
        failures=$((failures + 1))
    fi
}

{
    echo "observed:"
    for i in 4 7 9 11 12; do echo "PCR$i=$(observed_pcr "$i")"; done
    echo "comparison:"
} >"$OBSERVE_DIR/comparison.txt"

check PCR7 "$(observed_pcr 7)" "$(pred PCR7_pred)" >>"$OBSERVE_DIR/comparison.txt"
# PCR11 observed after userspace startup includes systemd-pcrphase
# extensions (sysinit+ready); accept either the unlock-time stub value
# or the predicted live value, labelled accordingly.
p11_obs=$(observed_pcr 11); p11_stub=$(pred PCR11_pred); p11_live=$(pred PCR11_live_pred)
if [[ -n $p11_obs && $p11_obs == "$p11_stub" && -n $p11_stub ]]; then
    echo "MATCH PCR11 (unlock-time stub value)" >>"$OBSERVE_DIR/comparison.txt"
elif [[ -n $p11_obs && $p11_obs == "$p11_live" && -n $p11_live ]]; then
    echo "MATCH PCR11 (live after pcrphase sysinit+ready)" >>"$OBSERVE_DIR/comparison.txt"
else
    echo "MISMATCH PCR11 observed=$p11_obs stub_pred=$p11_stub live_pred=$p11_live" >>"$OBSERVE_DIR/comparison.txt"
    failures=$((failures + 1))
fi
check PCR4 "$(observed_pcr 4)" "$(pred PCR4_pred)" >>"$OBSERVE_DIR/comparison.txt"
check PCR12 "$(observed_pcr 12)" "$(pred PCR12_pred)" >>"$OBSERVE_DIR/comparison.txt"
echo "INFO PCR9 observed=$(observed_pcr 9) replay_pred=$(pred PCR9_replay)" >>"$OBSERVE_DIR/comparison.txt"

cat "$OBSERVE_DIR/comparison.txt"
sha256sum -- "$OBSERVE_DIR/pcrread.txt" "$OBSERVE_DIR/eventlog.yaml" "$OBSERVE_DIR/comparison.txt" \
    >"$OBSERVE_DIR/observed-sha256.txt" 2>/dev/null || true

if [[ $failures -eq 0 ]]; then
    echo "CALIBRATION_MATCH evidence=$OBSERVE_DIR/comparison.txt"
    exit 0
fi
echo "CALIBRATION_MISMATCH failures=$failures evidence=$OBSERVE_DIR/comparison.txt" >&2
exit 1
