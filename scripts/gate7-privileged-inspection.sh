#!/usr/bin/env bash
# Gate 7 remaining privileged READ-ONLY inspection (amended).
#
# Derived from docs/HARDWARE_VALIDATION.md (Gate 7 approval, as amended).
# Non-mutation review, per command:
#   bootctl status/list          reads ESP + EFI variables; writes nothing
#   tpm2_getcap / readclock      TPM2_GetCapability / ReadClock; no state change
#   tpm2_pcrread                 TPM2_PCR_Read; values only
#   tpm2_nvreadpublic            TPM2_NV_ReadPublic; public metadata only
#   cat securityfs event log     read-only copy out
#   tpm2_eventlog (offline)      parses the local copy; no TPM access
#   cryptsetup luksDump          reads LUKS header; output awk-filtered to
#                                slot/token numbers and types only
#   ls / grep / awk filters      names and selected non-secret fields only
#   sha256sum (privileged)       hashes ESP/boot artifacts in place; no
#                                raw boot artifacts are copied into user
#                                evidence storage (they may embed sealed
#                                enrollment material)
# No TPM/LUKS/Secure Boot/boot-entry/package/configuration mutation, no
# installs, no mounts, no reboot. Run as the owning user in a terminal;
# the script prompts via `sudo -v` once and elevates individual commands.
set -u
umask 077

EVIDENCE_DIR="${EVIDENCE_DIR:?Set EVIDENCE_DIR to the existing private evidence directory}"
STATUS_LOG="$EVIDENCE_DIR/privileged-status.log"
ok=0
failed=0

# Recorded at the unprivileged Gate 7 collection (2026-12-12). Any drift
# aborts before privileged reads. Device UUIDs are identifiers, not secrets.
EXPECTED_LUKS_UUID="2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab"
EXPECTED_ESP_PARTUUID="8bea67a7-4a79-4847-995b-59b8b9cb7f4e"
EXPECTED_BTRFS_UUID="7039500c-76f5-48de-95a3-fc627a347d3b"
EXPECTED_LUKS_PARENT="nvme0n1p2"
EXPECTED_ESP_DEVICE="nvme0n1p1"

record() {
    printf '%s exit=%s\n' "$1" "$2" >>"$STATUS_LOG"
    if [ "$2" -eq 0 ]; then ok=$((ok + 1)); else failed=$((failed + 1)); fi
}

abort() {
    printf 'ABORT: %s\n' "$1" >>"$STATUS_LOG" 2>/dev/null || true
    echo "Gate 7 inspection aborted: $1" >&2
    exit 2
}

check_output_path() {
    local p=$1
    if [ -L "$p" ]; then abort "output path is a symlink: $p"; fi
    if [ -e "$p" ] && [ ! -f "$p" ]; then abort "output path exists and is not a regular file: $p"; fi
}

# --- Evidence directory validation (no silent repair) ---
[ -d "$EVIDENCE_DIR" ] || abort "evidence directory missing (expected an existing private dir)"
[ ! -L "$EVIDENCE_DIR" ] || abort "evidence directory is a symlink"
evidence_real=$(realpath -- "$EVIDENCE_DIR") || abort "cannot resolve evidence directory"
[ "$evidence_real" = "$EVIDENCE_DIR" ] || abort "evidence directory path is not canonical: $EVIDENCE_DIR"
owner_uid=$(stat -c %u -- "$EVIDENCE_DIR")
mode=$(stat -c %a -- "$EVIDENCE_DIR")
invoking_uid=$(id -u)
case "$owner_uid" in
    "$invoking_uid" | 0) ;;
    *) abort "evidence directory owned by unexpected uid $owner_uid" ;;
esac
[ "$mode" = "700" ] || abort "evidence directory mode is $mode, expected exactly 700 (refusing to repair)"
[ ! -e "$STATUS_LOG" ] || abort "stale evidence: $STATUS_LOG already exists; use a fresh private directory"
check_output_path "$STATUS_LOG"

# --- Device identity validation (unprivileged reads, before any sudo) ---
product_name=$(cat /sys/class/dmi/id/product_name 2>/dev/null)
product_version=$(cat /sys/class/dmi/id/product_version 2>/dev/null)
case "$product_name/$product_version" in
    *83UR*15IPH11* | *15IPH11*83UR*) ;;
    *) abort "unexpected DMI identity: $product_name / $product_version" ;;
esac
luks_fstype=$(lsblk -nro FSTYPE /dev/nvme0n1p2 2>/dev/null | head -n 1)
[ "$luks_fstype" = "crypto_LUKS" ] || abort "/dev/nvme0n1p2 is not crypto_LUKS (got ${luks_fstype:-none})"
luks_uuid=$(lsblk -nro UUID /dev/nvme0n1p2 2>/dev/null | head -n 1)
[ "$luks_uuid" = "$EXPECTED_LUKS_UUID" ] || abort "LUKS UUID mismatch for /dev/nvme0n1p2"
cmdline_luks_uuid=$(grep -o 'cryptdevice=UUID=[^: ]*' /proc/cmdline 2>/dev/null | head -n 1 | cut -d= -f3)
[ "$cmdline_luks_uuid" = "$EXPECTED_LUKS_UUID" ] || abort "kernel cmdline LUKS UUID does not match recorded device"
esp_fstype=$(lsblk -nro FSTYPE /dev/nvme0n1p1 2>/dev/null | head -n 1)
esp_mount=$(findmnt -nro TARGET /dev/nvme0n1p1 2>/dev/null)
esp_partuuid=$(lsblk -nro PARTUUID /dev/nvme0n1p1 2>/dev/null | head -n 1)
[ "$esp_fstype" = "vfat" ] && [ "$esp_mount" = "/boot" ] || abort "ESP identity mismatch (${esp_fstype:-none} at ${esp_mount:-none})"
[ "$esp_partuuid" = "$EXPECTED_ESP_PARTUUID" ] || abort "ESP PARTUUID mismatch"
root_source=$(findmnt -nro SOURCE / 2>/dev/null)
case "$root_source" in
    "/dev/mapper/root" | "/dev/mapper/root[/@]") ;;
    *) abort "unexpected root source: $root_source" ;;
esac
dm_name=$(basename -- "$(readlink /dev/mapper/root 2>/dev/null)")
slaves=$(ls /sys/class/block/"$dm_name"/slaves 2>/dev/null)
[ "$slaves" = "$EXPECTED_LUKS_PARENT" ] || abort "mapper $dm_name slaves mismatch (got ${slaves:-none})"
btrfs_uuid=$(findmnt -nro UUID / 2>/dev/null | head -n 1)
[ "$btrfs_uuid" = "$EXPECTED_BTRFS_UUID" ] || abort "mounted Btrfs UUID mismatch (got ${btrfs_uuid:-none})"

printf 'Gate 7 identity check passed (product=%s/%s, LUKS %s on /dev/%s, ESP PARTUUID ok, mapper %s slaves ok, Btrfs UUID ok)\n' \
    "$product_name" "$product_version" "$EXPECTED_LUKS_UUID" "$EXPECTED_LUKS_PARENT" "$dm_name"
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
    check_output_path "$out"
    check_output_path "$out.err"
    timeout 60 "$@" >"$out" 2>"$out.err"
    rc=$?
    record "$label" "$rc"
    return "$rc"
}

run_sudo() {
    local label=$1 out=$2 rc
    shift 2
    check_output_path "$out"
    check_output_path "$out.err"
    # shellcheck disable=SC2086
    timeout 60 $SUDO "$@" >"$out" 2>"$out.err"
    rc=$?
    record "$label" "$rc"
    return "$rc"
}

run_sudo_sh() {
    local label=$1 out=$2 rc
    shift 2
    check_output_path "$out"
    check_output_path "$out.err"
    # shellcheck disable=SC2086
    timeout 60 $SUDO bash -c "$1" >"$out" 2>"$out.err"
    rc=$?
    record "$label" "$rc"
    return "$rc"
}

count_valid_pcrs() {
    grep -E -c '^  [0-9]+ : 0x[0-9A-Fa-f]{64}$' "$1" 2>/dev/null || true
}

# --- Bootloader / Secure Boot state (read-only) ---
run_sudo bootctl-status "$EVIDENCE_DIR/bootctl-status.txt" bootctl --no-pager status
run_sudo bootctl-list "$EVIDENCE_DIR/bootctl-list.txt" bootctl --no-pager list
run_sudo_sh dbx-vars-listing "$EVIDENCE_DIR/dbx-vars-listing.txt" \
    'ls -l /sys/firmware/efi/efivars | grep -E "dbx|db-|PK-|KEK-"'

# --- TPM inventory (read-only commands only) ---
for cap in properties-fixed properties-variable pcrs algorithms \
           handles-nv-index handles-persistent handles-active-session \
           handles-loaded-session handles-saved-session; do
    run_sudo "tpm-getcap-$cap" "$EVIDENCE_DIR/tpm-getcap-$cap.txt" \
        tpm2_getcap -T device:/dev/tpmrm0 "$cap"
done
run_sudo tpm-readclock "$EVIDENCE_DIR/tpm-readclock.txt" \
    tpm2_readclock -T device:/dev/tpmrm0

# NV public metadata for each allocated index (read-only NV_ReadPublic).
nv_count=0
for idx in $(grep -oE '0x[0-9a-fA-F]+' "$EVIDENCE_DIR/tpm-getcap-handles-nv-index.txt" 2>/dev/null | sort -u | head -n 64); do
    nv_count=$((nv_count + 1))
    run_sudo "tpm-nvpublic-${idx#0x}" "$EVIDENCE_DIR/tpm-nvpublic-${idx#0x}.txt" \
        tpm2_nvreadpublic -T device:/dev/tpmrm0 -C "$idx"
done
if [ "$nv_count" -eq 0 ]; then
    printf 'tpm-nvpublic-enumeration exit=1 (no NV indices parsed from handles output)\n' >>"$STATUS_LOG"
    failed=$((failed + 1))
fi
printf 'tpm-nv-endurance UNVERIFIED (no manufacturer endurance data collected by design)\n' >>"$STATUS_LOG"

# --- PCR reads with parsed validation (empty/malformed never passes) ---
before_rc=0; after_rc=0
run_sudo tpm-pcr-before "$EVIDENCE_DIR/pcr-before.txt" \
    tpm2_pcrread -T device:/dev/tpmrm0 sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,23 || before_rc=$?

check_output_path "$EVIDENCE_DIR/eventlog.bin"
# shellcheck disable=SC2086
timeout 60 $SUDO cat /sys/kernel/security/tpm0/binary_bios_measurements \
    >"$EVIDENCE_DIR/eventlog.bin" 2>"$EVIDENCE_DIR/eventlog.err"
record eventlog-copy $?

run_sudo tpm-pcr-after "$EVIDENCE_DIR/pcr-after.txt" \
    tpm2_pcrread -T device:/dev/tpmrm0 sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,23 || after_rc=$?

before_count=$(count_valid_pcrs "$EVIDENCE_DIR/pcr-before.txt")
after_count=$(count_valid_pcrs "$EVIDENCE_DIR/pcr-after.txt")
if [ "$before_rc" -eq 0 ] && [ "$after_rc" -eq 0 ] \
    && [ "$before_count" = "24" ] && [ "$after_count" = "24" ] \
    && cmp -s "$EVIDENCE_DIR/pcr-before.txt" "$EVIDENCE_DIR/pcr-after.txt"; then
    record pcr-before-after-match 0
else
    record pcr-before-after-match 1
fi
run tpm2-eventlog-replay "$EVIDENCE_DIR/eventlog.yaml" \
    tpm2_eventlog "$EVIDENCE_DIR/eventlog.bin"

# --- Filtered LUKS inventory (slot/token numbers and types only) ---
check_output_path "$EVIDENCE_DIR/luks-slots.txt"
check_output_path "$EVIDENCE_DIR/luks-slots.err"
# shellcheck disable=SC2086
timeout 30 $SUDO env LC_ALL=C cryptsetup luksDump /dev/nvme0n1p2 2>"$EVIDENCE_DIR/luks-slots.err" |
    awk '/^Keyslots:/{s="keyslot";next} /^Tokens:/{s="token";next} /^Digests:/{s="";next} s && /^ +[0-9]+: [[:alnum:]_-]+$/{print s, $1, $2}' \
    >"$EVIDENCE_DIR/luks-slots.txt"
record luks-slots-filtered "${PIPESTATUS[0]}"

# --- ESP / loader entry / Omarchy recovery listings (names only) ---
run_sudo esp-listings "$EVIDENCE_DIR/esp-listings.txt" \
    ls -lR /boot/EFI/Linux /boot/loader/entries
run_sudo recovery-inventory "$EVIDENCE_DIR/recovery-inventory.txt" \
    ls -l /var/lib/omarchy/boot/backup /var/lib/omarchy/boot/previous /var/lib/omarchy/boot/current
run_sudo omarchy-keys-listing "$EVIDENCE_DIR/omarchy-keys-listing.txt" \
    ls -l /var/lib/omarchy/boot/keys

# --- Type #1 resolution: filtered entry fields + privileged in-place hashes ---
# Entry *paths* and selected cmdline tokens only; no credential material.
run_sudo_sh entries-filtered "$EVIDENCE_DIR/entries-filtered.txt" \
    'awk "/^linux |^initrd /{print} /^options/{for(i=1;i<=NF;i++) if(\$i ~ /^(cryptdevice|root|rootflags)=/) print \$i}" /boot/loader/entries/*.conf'
run_sudo loader-hash "$EVIDENCE_DIR/loader-hash.txt" \
    sha256sum /boot/EFI/systemd/systemd-bootx64.efi
run_sudo_sh entry-artifact-hashes "$EVIDENCE_DIR/entry-artifact-hashes.txt" \
    'awk "/^(linux|initrd) /{print \$2}" /boot/loader/entries/*.conf | sort -u | xargs -r sha256sum'
run_sudo_sh esp-uki-hashes "$EVIDENCE_DIR/esp-uki-hashes.txt" \
    'find /boot/EFI/Linux -maxdepth 1 -name "*.efi" -print0 | sort -z | xargs -0 -r sha256sum'
run_sudo btrfs-show "$EVIDENCE_DIR/btrfs-show.txt" btrfs filesystem show /

printf 'Gate 7 privileged inspection finished: %s ok, %s failed. Status log: %s\n' "$ok" "$failed" "$STATUS_LOG"
[ "$failed" -eq 0 ]
