#!/usr/bin/env bash
# Gate 7 remaining privileged READ-ONLY inspection.
#
# Derived from docs/HARDWARE_VALIDATION.md (Gate 7 collection approval).
# Every command below was reviewed for non-mutation:
#   bootctl status/list        read ESP + EFI variables, writes nothing
#   tpm2_getcap/readclock      TPM2_GetCapability/ReadClock, no auth state change
#   tpm2_pcrread               TPM2_PCR_Read, returns values only
#   cat securityfs event log   read-only copy out
#   tpm2_eventlog (offline)    parses the local copy, no TPM access
#   cryptsetup luksDump        reads LUKS header; output awk-filtered to
#                              slot/token numbers and types only
#   ls / cp-from-ESP via cat   read-only copies into the evidence dir
#   sha256sum / ukify inspect  local analysis of evidence copies only
# No NV definition/extension, key creation, LUKS modification, Secure Boot
# variable writes, package installs, mounts, or reboots are performed.
# Run as the owning user (not root); the script prompts via `sudo -v` once
# and elevates individual commands. EVIDENCE_DIR must already exist.
set -u
umask 077

EVIDENCE_DIR="${EVIDENCE_DIR:?Set EVIDENCE_DIR to the existing private evidence directory}"
STATUS_LOG="$EVIDENCE_DIR/privileged-status.log"
ok=0
failed=0

record() {
    printf '%s exit=%s\n' "$1" "$2" >>"$STATUS_LOG"
    if [ "$2" -eq 0 ]; then ok=$((ok + 1)); else failed=$((failed + 1)); fi
}

abort() {
    printf 'ABORT: %s\n' "$1" >>"$STATUS_LOG"
    echo "Gate 7 inspection aborted: $1" >&2
    exit 2
}

# --- Identity validation (unprivileged reads only, before any sudo) ---
[ -d "$EVIDENCE_DIR" ] || abort "evidence directory missing: $EVIDENCE_DIR"
owner_uid=$(stat -c %u -- "$EVIDENCE_DIR")
mode=$(stat -c %a -- "$EVIDENCE_DIR")
invoking_uid=$(id -u)
case "$owner_uid" in
    "$invoking_uid" | 0) ;;
    *) abort "evidence directory owned by unexpected uid $owner_uid" ;;
esac
[ "$mode" = "700" ] || chmod 700 -- "$EVIDENCE_DIR"

product_name=$(cat /sys/class/dmi/id/product_name 2>/dev/null)
product_version=$(cat /sys/class/dmi/id/product_version 2>/dev/null)
case "$product_name/$product_version" in
    *83UR*15IPH11* | *15IPH11*83UR*) ;;
    *) abort "unexpected DMI identity: $product_name / $product_version" ;;
esac
luks_fstype=$(lsblk -nro FSTYPE /dev/nvme0n1p2 2>/dev/null | head -n 1)
[ "$luks_fstype" = "crypto_LUKS" ] || abort "/dev/nvme0n1p2 is not crypto_LUKS (got ${luks_fstype:-none})"
esp_fstype=$(lsblk -nro FSTYPE /dev/nvme0n1p1 2>/dev/null | head -n 1)
esp_mount=$(findmnt -nro TARGET /dev/nvme0n1p1 2>/dev/null)
[ "$esp_fstype" = "vfat" ] && [ "$esp_mount" = "/boot" ] || abort "ESP identity mismatch (${esp_fstype:-none} at ${esp_mount:-none})"

printf 'Gate 7 identity check passed (product=%s/%s, LUKS=/dev/nvme0n1p2, ESP=/dev/nvme0n1p1 at /boot)\n' "$product_name" "$product_version"
printf 'identity-check exit=0\n' >>"$STATUS_LOG"

# --- Elevation setup ---
if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
else
    sudo -v || abort "sudo authentication failed"
    SUDO="sudo -n"
fi

run() {
    local label=$1 out=$2 rc
    shift 2
    timeout 60 "$@" >"$out" 2>"$out.err"
    rc=$?
    record "$label" "$rc"
}

run_sudo() {
    local label=$1 out=$2 rc
    shift 2
    # shellcheck disable=SC2086
    timeout 60 $SUDO "$@" >"$out" 2>"$out.err"
    rc=$?
    record "$label" "$rc"
}

# --- Bootloader / Secure Boot state (read-only) ---
run_sudo bootctl-status "$EVIDENCE_DIR/bootctl-status.txt" bootctl --no-pager status
run_sudo bootctl-list "$EVIDENCE_DIR/bootctl-list.txt" bootctl --no-pager list

# --- TPM capabilities, clock, PCRs (read-only TPM commands) ---
for cap in properties-fixed properties-variable pcrs handles-nv-index; do
    run_sudo "tpm-getcap-$cap" "$EVIDENCE_DIR/tpm-getcap-$cap.txt" \
        tpm2_getcap -T device:/dev/tpmrm0 "$cap"
done
run_sudo tpm-readclock "$EVIDENCE_DIR/tpm-readclock.txt" \
    tpm2_readclock -T device:/dev/tpmrm0
run_sudo tpm-pcr-before "$EVIDENCE_DIR/pcr-before.txt" \
    tpm2_pcrread -T device:/dev/tpmrm0 sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,23

# Event log copy (read-only securityfs read).
# shellcheck disable=SC2086
timeout 60 $SUDO cat /sys/kernel/security/tpm0/binary_bios_measurements \
    >"$EVIDENCE_DIR/eventlog.bin" 2>"$EVIDENCE_DIR/eventlog.err"
record eventlog-copy $?

run_sudo tpm-pcr-after "$EVIDENCE_DIR/pcr-after.txt" \
    tpm2_pcrread -T device:/dev/tpmrm0 sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,23

if cmp -s "$EVIDENCE_DIR/pcr-before.txt" "$EVIDENCE_DIR/pcr-after.txt"; then
    record pcr-before-after-match 0
else
    record pcr-before-after-match 1
fi
run tpm2-eventlog-replay "$EVIDENCE_DIR/eventlog.yaml" \
    tpm2_eventlog "$EVIDENCE_DIR/eventlog.bin"

# --- Filtered LUKS inventory (slot/token numbers and types only) ---
# shellcheck disable=SC2086
timeout 30 $SUDO env LC_ALL=C cryptsetup luksDump /dev/nvme0n1p2 2>"$EVIDENCE_DIR/luks-slots.err" |
    awk '/^Keyslots:/{s="keyslot";next} /^Tokens:/{s="token";next} /^Digests:/{s="";next} s && /^  [0-9]+: [[:alnum:]_-]+$/{print s, $1, $2}' \
    >"$EVIDENCE_DIR/luks-slots.txt"
record luks-slots-filtered "${PIPESTATUS[0]}"

# --- ESP and Omarchy store listings (names/sizes only; no key reads) ---
run_sudo esp-listings "$EVIDENCE_DIR/esp-listings.txt" \
    ls -lR /boot/EFI/Linux /boot/loader/entries
run_sudo omarchy-keys-listing "$EVIDENCE_DIR/omarchy-keys-listing.txt" \
    ls -l /var/lib/omarchy/boot/keys

# --- Read-only artifact copies into the evidence directory ---
# shellcheck disable=SC2086
timeout 60 $SUDO cat /boot/EFI/systemd/systemd-bootx64.efi \
    >"$EVIDENCE_DIR/loader.efi" 2>"$EVIDENCE_DIR/loader-copy.err"
record loader-copy $?

efi_list=$(timeout 30 $SUDO find /boot/EFI/Linux -maxdepth 1 -name '*.efi' -print 2>/dev/null)
if [ -n "$efi_list" ]; then
    while IFS= read -r f; do
        base=$(basename -- "$f")
        # shellcheck disable=SC2086
        if timeout 60 $SUDO cat -- "$f" >"$EVIDENCE_DIR/$base" 2>"$EVIDENCE_DIR/$base.err"; then
            printf 'uki-copy:%s exit=0\n' "$base" >>"$STATUS_LOG"
        else
            printf 'uki-copy:%s exit=1\n' "$base" >>"$STATUS_LOG"
            failed=$((failed + 1))
        fi
    done <<<"$efi_list"
else
    record uki-list 1
fi

# --- Local analysis of evidence copies only ---
run artifact-hashes "$EVIDENCE_DIR/artifact-hashes.txt" \
    sha256sum "$EVIDENCE_DIR"/loader.efi "$EVIDENCE_DIR"/*.efi
for f in "$EVIDENCE_DIR"/*.efi; do
    [ -f "$f" ] || continue
    run "ukify-inspect-$(basename -- "$f")" "$f.ukify.txt" ukify inspect "$f"
done

printf 'Gate 7 privileged inspection finished: %s ok, %s failed. Status log: %s\n' "$ok" "$failed" "$STATUS_LOG"
[ "$failed" -eq 0 ]
