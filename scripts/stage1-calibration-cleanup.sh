#!/usr/bin/env bash
# Stage 1 calibration cleanup: remove the staged calibration UKI and
# one-shot entry, proving the default boot entry was preserved.
#
# Removal order is entry-first, UKI-second, so an interruption can never
# leave an entry pointing at a deleted UKI (the reverse order could).
# loader.conf SHA-256 recorded by the stage script must still match;
# a mismatch refuses cleanup (operator must inspect first).
#
# Requires root and gate OMAFAZE_STAGE1_CALIBRATION=YES-STAGE1-CALIBRATION.
# Env: CALIB_DIR (required), ESP_DIR (default /boot; override only with
#      OMAFAZE_CALIBRATION_TEST_MODE=1).
set -Eeuo pipefail
umask 077

[[ ${OMAFAZE_STAGE1_CALIBRATION:-} == "YES-STAGE1-CALIBRATION" ]] || {
    echo "FAILED: cleanup requires OMAFAZE_STAGE1_CALIBRATION=YES-STAGE1-CALIBRATION" >&2; exit 1; }
[[ $EUID -eq 0 ]] || { echo "FAILED: must run as root (ESP writes)" >&2; exit 1; }
[[ -n ${CALIB_DIR:-} && -f ${CALIB_DIR:-}/staged-manifest.txt ]] \
    || { echo "FAILED: CALIB_DIR must contain staged-manifest.txt from staging" >&2; exit 1; }

ESP_DIR="${ESP_DIR:-/boot}"
if [[ $ESP_DIR != "/boot" && ${OMAFAZE_CALIBRATION_TEST_MODE:-} != "1" ]]; then
    echo "FAILED: ESP_DIR override rejected outside isolated test mode" >&2; exit 1
fi
UKI_DIR="$ESP_DIR/EFI/Linux"
ENTRY_DIR="$ESP_DIR/loader/entries"
LOADER_CONF="$ESP_DIR/loader/loader.conf"
UKI_NAME="omafaze-calibration.efi"
ENTRY_NAME="omafaze-calibration.conf"

recorded_sha=$(awk -F= '$1=="loader_conf_sha256_before"{v=$2} END{print v}' "$CALIB_DIR/staged-manifest.txt")
recorded_default=$(awk -F= '$1=="default_entry_before"{v=$2} END{print v}' "$CALIB_DIR/staged-manifest.txt")
[[ -n $recorded_sha ]] || { echo "FAILED: staged-manifest.txt has no loader_conf_sha256_before; refusing" >&2; exit 1; }
[[ -f $LOADER_CONF ]] || { echo "FAILED: loader.conf missing at $LOADER_CONF" >&2; exit 1; }
current_sha=$(sha256sum -- "$LOADER_CONF" | awk '{print $1}')
[[ $current_sha == "$recorded_sha" ]] || {
    echo "FAILED: loader.conf changed since staging (expected $recorded_sha, current $current_sha); refusing cleanup until inspected" >&2; exit 1; }

rm -f -- "$ENTRY_DIR/$ENTRY_NAME"
sync "$ENTRY_DIR"
rm -f -- "$UKI_DIR/$UKI_NAME"
sync "$UKI_DIR"
# Remove any stale staging temporaries from interrupted stage runs.
rm -f -- "$UKI_DIR"/."$UKI_NAME".tmp.* "$ENTRY_DIR"/."$ENTRY_NAME".tmp.* 2>/dev/null || true
sync "$UKI_DIR" "$ENTRY_DIR"

[[ ! -e $ENTRY_DIR/$ENTRY_NAME && ! -e $UKI_DIR/$UKI_NAME ]] \
    || { echo "FAILED: calibration artifacts remain after cleanup" >&2; exit 1; }
[[ $(sha256sum -- "$LOADER_CONF" | awk '{print $1}') == "$recorded_sha" ]] \
    || { echo "FAILED: loader.conf changed during cleanup" >&2; exit 1; }
current_default=$(awk '$1=="default"{print $2; exit}' "$LOADER_CONF")
if [[ -n $recorded_default && $current_default != "$recorded_default" ]]; then
    echo "FAILED: default entry changed (recorded $recorded_default, current $current_default)" >&2; exit 1
fi

{
    echo "cleanup_complete=1"
    echo "loader_conf_sha256_after_cleanup=$(sha256sum -- "$LOADER_CONF" | awk '{print $1}')"
    echo "default_entry_after_cleanup=$current_default"
} >>"$CALIB_DIR/staged-manifest.txt"
chmod 0600 "$CALIB_DIR/staged-manifest.txt" 2>/dev/null || true

echo "CALIBRATION_CLEANED entry+uki removed default_entry=$current_default (preserved, sha256 unchanged)"
