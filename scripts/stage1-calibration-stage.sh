#!/usr/bin/env bash
# Stage 1 calibration: stage candidate UKI + one-shot entry on the ESP.
#
# Copies the prepared candidate ($CALIB_DIR/candidate.efi built by
# prepare-stage1-calibration.sh) to EFI/Linux/omafaze-calibration.efi and
# writes loader/entries/omafaze-calibration.conf (Type #1 pointer at
# the UKI; systemd-boot also auto-generates a Type #2 entry whose ID
# is the UKI filename $UKI_NAME -- operators must set-oneshot the
# .efi ID, not the .conf filename). It NEVER changes
# loader.conf's default entry, Secure Boot keys, or the one-shot
# selection: `bootctl set-oneshot` + reboot remain separate operator
# steps printed at the end. loader.conf SHA-256 is recorded before and
# verified unchanged after staging (default-entry preservation proof).
# Safe interruption: a failure trap removes a partially written entry
# file created by this run; a fully copied UKI is left for the gated
# cleanup script (harmless: no entry points at it after entry removal).
#
# Requires root and gate OMAFAZE_STAGE1_CALIBRATION=YES-STAGE1-CALIBRATION.
# Env: CALIB_DIR (required, off-ESP prepare output),
#      CMDLINE_FILE (optional override),
#      ESP_DIR (default /boot; override only with
#               OMAFAZE_CALIBRATION_TEST_MODE=1, for isolated tests).
set -Eeuo pipefail
umask 077

[[ ${OMAFAZE_STAGE1_CALIBRATION:-} == "YES-STAGE1-CALIBRATION" ]] || {
    echo "FAILED: staging requires OMAFAZE_STAGE1_CALIBRATION=YES-STAGE1-CALIBRATION" >&2; exit 1; }
[[ $EUID -eq 0 ]] || { echo "FAILED: must run as root (ESP writes)" >&2; exit 1; }
[[ -n ${CALIB_DIR:-} && -f ${CALIB_DIR:-}/candidate.efi ]] \
    || { echo "FAILED: CALIB_DIR must name prepare output containing candidate.efi" >&2; exit 1; }
case "$CALIB_DIR" in
    /boot|/boot/*) echo "FAILED: CALIB_DIR must be off-ESP" >&2; exit 1 ;;
esac

ESP_DIR="${ESP_DIR:-/boot}"
if [[ $ESP_DIR != "/boot" && ${OMAFAZE_CALIBRATION_TEST_MODE:-} != "1" ]]; then
    echo "FAILED: ESP_DIR override rejected outside isolated test mode" >&2; exit 1
fi
UKI_DIR="$ESP_DIR/EFI/Linux"
ENTRY_DIR="$ESP_DIR/loader/entries"
LOADER_CONF="$ESP_DIR/loader/loader.conf"
UKI_NAME="omafaze-calibration.efi"
ENTRY_NAME="omafaze-calibration.conf"
STAGED_MANIFEST="$CALIB_DIR/staged-manifest.txt"

[[ -d $UKI_DIR && -d $ENTRY_DIR ]] || { echo "FAILED: ESP layout missing ($UKI_DIR / $ENTRY_DIR)" >&2; exit 1; }
[[ -f $LOADER_CONF ]] || { echo "FAILED: loader.conf missing at $LOADER_CONF" >&2; exit 1; }

# Resolve cmdline: env override, then prepare output, then manifest record.
CMDLINE_FILE="${CMDLINE_FILE:-}"
if [[ -z $CMDLINE_FILE && -f $CALIB_DIR/cmdline.txt ]]; then CMDLINE_FILE="$CALIB_DIR/cmdline.txt"; fi
if [[ -z $CMDLINE_FILE && -f $CALIB_DIR/calibration-manifest.txt ]]; then
    CMDLINE_FILE=$(awk -F= '$1=="cmdline_file"{print $2}' "$CALIB_DIR/calibration-manifest.txt" | head -n 1)
fi
[[ -n $CMDLINE_FILE && -f $CMDLINE_FILE ]] || { echo "FAILED: cmdline file not resolved (set CMDLINE_FILE)" >&2; exit 1; }

loader_sha=$(sha256sum -- "$LOADER_CONF" | awk '{print $1}')
default_entry=$(awk '$1=="default"{print $2; exit}' "$LOADER_CONF")
candidate_sha=$(sha256sum -- "$CALIB_DIR/candidate.efi" | awk '{print $1}')

entry_created=0
on_failure() {
    local rc=$?
    if [[ $entry_created -eq 1 && -f $ENTRY_DIR/$ENTRY_NAME ]]; then
        rm -f -- "$ENTRY_DIR/$ENTRY_NAME" 2>/dev/null || true
        echo "NOTE: removed partially staged entry $ENTRY_DIR/$ENTRY_NAME after failure" >&2
    fi
    exit "$rc"
}
trap on_failure ERR

if [[ -e $UKI_DIR/$UKI_NAME ]]; then
    existing_sha=$(sha256sum -- "$UKI_DIR/$UKI_NAME" | awk '{print $1}')
    [[ $existing_sha == "$candidate_sha" ]] || {
        echo "FAILED: $UKI_DIR/$UKI_NAME already exists with different contents; run cleanup first" >&2; exit 1; }
    echo "NOTE: calibration UKI already staged with identical hash; reusing"
else
    tmp_uki="$UKI_DIR/.${UKI_NAME}.tmp.$$"
    install -m 0600 -- "$CALIB_DIR/candidate.efi" "$tmp_uki"
    sync "$tmp_uki"
    mv -f -- "$tmp_uki" "$UKI_DIR/$UKI_NAME"
    sync "$UKI_DIR"
    [[ $(sha256sum -- "$UKI_DIR/$UKI_NAME" | awk '{print $1}') == "$candidate_sha" ]] \
        || { echo "FAILED: staged UKI hash mismatch after copy" >&2; exit 1; }
fi

if [[ -e $ENTRY_DIR/$ENTRY_NAME ]]; then
    echo "NOTE: calibration entry already exists; verifying it names the staged UKI"
    grep -qx "linux /EFI/Linux/$UKI_NAME" "$ENTRY_DIR/$ENTRY_NAME" \
        || { echo "FAILED: existing calibration entry does not point at $UKI_NAME; refusing" >&2; exit 1; }
else
    tmp_entry="$ENTRY_DIR/.${ENTRY_NAME}.tmp.$$"
    {
        echo "title Omafaze Stage 1 calibration (one-shot)"
        echo "linux /EFI/Linux/$UKI_NAME"
        printf 'options %s\n' "$(tr -d '\n' <"$CMDLINE_FILE")"
    } >"$tmp_entry"
    entry_created=1
    sync "$tmp_entry"
    mv -f -- "$tmp_entry" "$ENTRY_DIR/$ENTRY_NAME"
    sync "$ENTRY_DIR"
fi
trap - ERR

[[ $(sha256sum -- "$LOADER_CONF" | awk '{print $1}') == "$loader_sha" ]] \
    || { echo "FAILED: loader.conf changed during staging; refusing (default entry must be preserved)" >&2; exit 1; }

{
    echo "loader_conf_sha256_before=$loader_sha"
    echo "loader_conf_sha256_after=$(sha256sum -- "$LOADER_CONF" | awk '{print $1}')"
    echo "default_entry_before=$default_entry"
    echo "default_entry_after=$(awk '$1=="default"{print $2; exit}' "$LOADER_CONF")"
    echo "candidate_sha256=$candidate_sha"
    echo "staged_uki=$UKI_DIR/$UKI_NAME"
    echo "staged_entry=$ENTRY_DIR/$ENTRY_NAME"
} >>"$STAGED_MANIFEST"
chmod 0600 "$STAGED_MANIFEST" 2>/dev/null || true

echo "CALIBRATION_STAGED uki=$UKI_DIR/$UKI_NAME entry=$ENTRY_NAME default_entry=$default_entry (unchanged)"
echo "Next operator steps (separate approval): bootctl set-oneshot $UKI_NAME && reboot once"
echo "Then observe with scripts/stage1-calibration-observe.sh and clean up with scripts/stage1-calibration-cleanup.sh"
