#!/usr/bin/env bash
# Stage the recovery UKI onto the ESP (Gate G3, separately approved).
#
# Copies a BUILT recovery UKI (build-recovery-uki.sh output) to
# $ESP_DIR/EFI/Linux/omafaze-recovery.efi via temp+rename+sync with
# hash verification. NEVER touches loader.conf or any boot default:
# the recovery UKI is reachable only by manual one-shot selection
# (`bootctl set-oneshot omafaze-recovery.efi`) under separate
# approval. Refuses to overwrite an existing staged file with
# different contents. Removal is via the gated cleanup path only
# (not this script).
#
#   sudo env OMAFAZE_STAGE_RECOVERY=YES-STAGE-RECOVERY \
#     RECOVERY_UKI=<built omafaze-recovery.efi> \
#     bash scripts/g3-stage-recovery.sh
set -uo pipefail
umask 077

ESP_DIR="${ESP_DIR:-/boot}"
if [[ $ESP_DIR != "/boot" && ${G3_TEST_MODE:-0} != "1" ]]; then
    echo "FAILED: ESP_DIR override rejected outside test mode" >&2; exit 1
fi
UKI_DIR="$ESP_DIR/EFI/Linux"
UKI_NAME="omafaze-recovery.efi"
RECOVERY_UKI="${RECOVERY_UKI:-}"

if [[ ${G3_TEST_MODE:-0} != "1" ]]; then
    [[ $EUID -eq 0 ]] || { echo "FAILED: must run as root (ESP writes)" >&2; exit 1; }
    [[ ${OMAFAZE_STAGE_RECOVERY:-} == "YES-STAGE-RECOVERY" ]] \
        || { echo "FAILED: staging requires OMAFAZE_STAGE_RECOVERY=YES-STAGE-RECOVERY" >&2; exit 1; }
fi
[[ -n $RECOVERY_UKI && -f $RECOVERY_UKI ]] \
    || { echo "FAILED: RECOVERY_UKI must name a built recovery UKI file" >&2; exit 1; }
[[ -d $UKI_DIR ]] || { echo "FAILED: ESP UKI dir missing: $UKI_DIR" >&2; exit 1; }

loader_conf="$ESP_DIR/loader/loader.conf"
lc_before=""
[[ -f $loader_conf ]] && lc_before=$(sha256sum -- "$loader_conf" | awk '{print $1}')
src_sha=$(sha256sum -- "$RECOVERY_UKI" | awk '{print $1}')
dest="$UKI_DIR/$UKI_NAME"

if [[ -e $dest ]]; then
    dest_sha=$(sha256sum -- "$dest" | awk '{print $1}')
    [[ $dest_sha == "$src_sha" ]] \
        || { echo "FAILED: $dest already exists with different contents (sha256 $dest_sha != $src_sha); refusing to overwrite -- gated cleanup must remove it first" >&2; exit 1; }
    echo "NOTE: recovery UKI already staged with identical hash; reusing"
else
    tmp="$UKI_DIR/.${UKI_NAME}.tmp.$$"
    trap 'rm -f -- "$tmp" 2>/dev/null || true' EXIT INT TERM
    install -m 0600 -- "$RECOVERY_UKI" "$tmp" || { echo "FAILED: copy to temp staged UKI failed" >&2; exit 1; }
    sync -- "$tmp" 2>/dev/null || sync "$tmp"
    mv -- "$tmp" "$dest" || { echo "FAILED: rename staged UKI failed" >&2; exit 1; }
    sync -- "$UKI_DIR" 2>/dev/null || sync "$UKI_DIR"
    trap - EXIT INT TERM
    dest_sha=$(sha256sum -- "$dest" | awk '{print $1}')
    [[ $dest_sha == "$src_sha" ]] || { echo "FAILED: staged UKI hash mismatch after copy" >&2; exit 1; }
fi

if [[ -n $lc_before ]]; then
    lc_after=$(sha256sum -- "$loader_conf" | awk '{print $1}')
    [[ $lc_after == "$lc_before" ]] \
        || { echo "FAILED: loader.conf changed during staging; refusing (default must be preserved)" >&2; exit 1; }
fi
echo "RECOVERY_STAGED uki=$dest sha256=$src_sha"
echo "Default boot entry was NOT changed. Manual one-shot selection only (separate approval): bootctl set-oneshot $UKI_NAME"
