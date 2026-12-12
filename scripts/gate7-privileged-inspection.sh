#!/usr/bin/env bash
# Gate 7 remaining privileged READ-ONLY inspection (amended revision 3).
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
# Outputs go to a fresh mktemp subdirectory of EVIDENCE_DIR per run.
set -u
umask 077

EVIDENCE_DIR="${EVIDENCE_DIR:?Set EVIDENCE_DIR to the existing private evidence directory}"
ok=0
failed=0
validated=0
STATUS_LOG=""

record() {
    if [ "$validated" -eq 1 ]; then
        printf '%s exit=%s\n' "$1" "$2" >>"$STATUS_LOG"
    fi
    if [ "$2" -eq 0 ]; then ok=$((ok + 1)); else failed=$((failed + 1)); fi
}

abort() {
    # Until the evidence directory is validated, write only to stderr.
    if [ "$validated" -eq 1 ]; then
        printf 'ABORT: %s\n' "$1" >>"$STATUS_LOG" 2>/dev/null || true
    fi
    echo "Gate 7 inspection aborted: $1" >&2
    exit 2
}

check_output_path() {
    local p=$1 st
    if [ -L "$p" ]; then abort "output path is a symlink: $p"; fi
    if [ -e "$p" ]; then
        [ -f "$p" ] || abort "output path exists and is not a regular file: $p"
        st=$(stat -c %h -- "$p")
        [ "$st" = "1" ] || abort "output path has multiple hardlinks: $p"
    fi
}

# --- Evidence directory validation (abort, never repair) ---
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

RUN_DIR=$(mktemp -d -- "$EVIDENCE_DIR/run.XXXXXXXX") || abort "cannot create run subdirectory"
chmod 700 -- "$RUN_DIR" || abort "cannot secure run subdirectory"
STATUS_LOG="$RUN_DIR/privileged-status.log"
validated=1
check_output_path "$STATUS_LOG"

# --- Dependency check (record, do not install) ---
missing_deps=""
for cmd in bootctl tpm2_getcap tpm2_readclock tpm2_pcrread tpm2_nvreadpublic \
           tpm2_eventlog cryptsetup lsblk findmnt sha256sum awk gawk grep sed \
           sort head timeout realpath stat cmp basename readlink mktemp; do
    if ! command -v -- "$cmd" >/dev/null 2>&1; then
        missing_deps="$missing_deps $cmd"
        record "missing-dependency:$cmd" 127
    fi
done
[ -z "$missing_deps" ] || abort "missing required tools:${missing_deps} (not installing)"

# --- Device identity validation (unprivileged reads, before any sudo) ---
# Recorded at the unprivileged Gate 7 collection (2026-12-12). Any drift
# aborts before privileged reads. Device UUIDs are identifiers, not secrets.
EXPECTED_LUKS_UUID="2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab"
EXPECTED_ESP_PARTUUID="8bea67a7-4a79-4847-995b-59b8b9cb7f4e"
EXPECTED_BTRFS_UUID="7039500c-76f5-48de-95a3-fc627a347d3b"
EXPECTED_LUKS_PARENT="nvme0n1p2"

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
record identity-check 0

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

# Validate exact PCR selection: sha256 bank, unique indices {0..16,23},
# each digest exactly 64 hex chars. Prints nothing; exit 0 iff valid.
validate_pcr_file() {
    gawk '
        /^ *sha256:/ { bank=1; next }
        /^$/ { next }
        {
            if (!match($0, /^ *([0-9]+) *: *0x([0-9A-Fa-f]+) *$/, m)) { bad=1; next }
            if (length(m[2]) != 64) bad=1
            seen[m[1]]++
            n++
        }
        END {
            if (!bank || bad || n != 18) exit 1
            c=0; for (k in seen) { c++; if (seen[k] != 1) exit 1 }
            if (c != 18) exit 1
            for (i=0; i<=16; i++) if (!(i in seen)) exit 1
            if (!(23 in seen)) exit 1
            exit 0
        }' "$1" >/dev/null 2>&1
}

# --- Bootloader / Secure Boot state (read-only) ---
run_sudo bootctl-status "$RUN_DIR/bootctl-status.txt" bootctl --no-pager status
run_sudo bootctl-list "$RUN_DIR/bootctl-list.txt" bootctl --no-pager list
run_sudo_sh dbx-vars-listing "$RUN_DIR/dbx-vars-listing.txt" \
    'ls -l /sys/firmware/efi/efivars | grep -E "dbx|db-|PK-|KEK-"'

# --- TPM inventory (read-only commands; names verified against tpm2-tools 5.8) ---
handles_rc=0
for cap in properties-fixed properties-variable pcrs algorithms ecc-curves \
           handles-nv-index handles-persistent handles-permanent \
           handles-transient handles-loaded-session handles-saved-session; do
    if [ "$cap" = "handles-nv-index" ]; then
        run_sudo "tpm-getcap-$cap" "$RUN_DIR/tpm-getcap-$cap.txt" \
            tpm2_getcap -T device:/dev/tpmrm0 "$cap" || handles_rc=$?
    else
        run_sudo "tpm-getcap-$cap" "$RUN_DIR/tpm-getcap-$cap.txt" \
            tpm2_getcap -T device:/dev/tpmrm0 "$cap"
    fi
done
run_sudo tpm-readclock "$RUN_DIR/tpm-readclock.txt" \
    tpm2_readclock -T device:/dev/tpmrm0
run_sudo tpm-nvreadpublic-all "$RUN_DIR/tpm-nvreadpublic-all.txt" \
    tpm2_nvreadpublic -T device:/dev/tpmrm0

# Distinguish zero allocated indices (valid) from failed enumeration/truncation.
if [ "$handles_rc" -ne 0 ]; then
    record tpm-nv-inventory-enumeration 1
else
    nv_raw=$(grep -oE '0x[0-9a-fA-F]+' "$RUN_DIR/tpm-getcap-handles-nv-index.txt" 2>/dev/null | sort -u)
    nv_count=$(printf '%s' "$nv_raw" | grep -c . || true)
    [ -n "$nv_raw" ] || nv_count=0
    if [ "$nv_count" -gt 64 ]; then
        record tpm-nv-inventory-truncated 1
    else
        record tpm-nv-inventory-enumeration 0
    fi
    printf 'tpm-nv-indices-parsed count=%s\n' "$nv_count" >>"$STATUS_LOG"
fi
printf 'tpm-nv-endurance UNVERIFIED (no manufacturer endurance data collected by design)\n' >>"$STATUS_LOG"

# --- PCR reads with parsed validation (empty/malformed never passes) ---
before_rc=0; after_rc=0
run_sudo tpm-pcr-before "$RUN_DIR/pcr-before.txt" \
    tpm2_pcrread -T device:/dev/tpmrm0 sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,23 || before_rc=$?

check_output_path "$RUN_DIR/eventlog.bin"
check_output_path "$RUN_DIR/eventlog.err"
# shellcheck disable=SC2086
timeout 60 $SUDO cat /sys/kernel/security/tpm0/binary_bios_measurements \
    >"$RUN_DIR/eventlog.bin" 2>"$RUN_DIR/eventlog.err"
eventlog_rc=$?
record eventlog-copy "$eventlog_rc"

run_sudo tpm-pcr-after "$RUN_DIR/pcr-after.txt" \
    tpm2_pcrread -T device:/dev/tpmrm0 sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,23 || after_rc=$?

before_parse_rc=0; after_parse_rc=0
validate_pcr_file "$RUN_DIR/pcr-before.txt" || before_parse_rc=$?
validate_pcr_file "$RUN_DIR/pcr-after.txt" || after_parse_rc=$?
record tpm-pcr-parse-before "$before_parse_rc"
record tpm-pcr-parse-after "$after_parse_rc"
if [ "$before_rc" -eq 0 ] && [ "$after_rc" -eq 0 ] \
    && [ "$before_parse_rc" -eq 0 ] && [ "$after_parse_rc" -eq 0 ] \
    && cmp -s "$RUN_DIR/pcr-before.txt" "$RUN_DIR/pcr-after.txt"; then
    record pcr-before-after-match 0
else
    record pcr-before-after-match 1
fi

# Event-log parse is distinct from PCR comparison: only attempted on a
# successfully acquired, non-empty copy.
if [ "$eventlog_rc" -eq 0 ] && [ -s "$RUN_DIR/eventlog.bin" ]; then
    run tpm2-eventlog-parse "$RUN_DIR/eventlog.yaml" \
        tpm2_eventlog "$RUN_DIR/eventlog.bin"
else
    record tpm2-eventlog-parse 1
fi

# --- Filtered LUKS inventory (slot/token numbers and types only) ---
check_output_path "$RUN_DIR/luks-slots.txt"
check_output_path "$RUN_DIR/luks-slots.err"
set -o pipefail
# shellcheck disable=SC2086
timeout 30 $SUDO env LC_ALL=C cryptsetup luksDump /dev/nvme0n1p2 2>"$RUN_DIR/luks-slots.err" |
    awk '/^Keyslots:/{s="keyslot";next} /^Tokens:/{s="token";next} /^Digests:/{s="";next} s && /^ +[0-9]+: [[:alnum:]_-]+$/{print s, $1, $2}' \
    >"$RUN_DIR/luks-slots.txt"
pipe_status=("${PIPESTATUS[@]}")
set +o pipefail
crypt_rc=${pipe_status[0]:-1}
awk_rc=${pipe_status[1]:-1}
printf 'luks-slots-filtered cryptsetup_rc=%s awk_rc=%s\n' "$crypt_rc" "$awk_rc" >>"$STATUS_LOG"
if [ "$crypt_rc" -eq 0 ] && [ "$awk_rc" -eq 0 ]; then
    record luks-slots-filtered 0
else
    record luks-slots-filtered 1
fi

# --- ESP / loader entry / recovery listings (names only) ---
run_sudo esp-listings "$RUN_DIR/esp-listings.txt" \
    ls -lR /boot/EFI/Linux /boot/loader/entries
run_sudo recovery-omarchy "$RUN_DIR/recovery-omarchy.txt" \
    ls -l /var/lib/omarchy/boot/backup /var/lib/omarchy/boot/previous /var/lib/omarchy/boot/current
run_sudo recovery-boot-migration "$RUN_DIR/recovery-boot-migration.txt" \
    ls -lR /root/boot-migration-backup
run_sudo omarchy-keys-listing "$RUN_DIR/omarchy-keys-listing.txt" \
    ls -l /var/lib/omarchy/boot/keys

# --- Type #1 resolution: selected entry, actual loader, in-place hashes ---
# Identify the selected entry and loader from collected bootctl output;
# validate shapes before using them in privileged commands.
current_entry=$(grep 'Current Entry:' "$RUN_DIR/bootctl-status.txt" 2>/dev/null | awk '{print $NF}' | head -n 1)
loader_rel=$(grep 'Loader:' "$RUN_DIR/bootctl-status.txt" 2>/dev/null | grep -o '/boot[^ ]*\.efi' | head -n 1 | sed 's|//|/|g')
if printf '%s' "$current_entry" | grep -qE '^[A-Za-z0-9._-]+$' && [ -n "$current_entry" ]; then
    run_sudo selected-entry-hash "$RUN_DIR/selected-entry-hash.txt" \
        sha256sum "/boot/loader/entries/$current_entry"
else
    record selected-entry-parse 1
fi
case "$loader_rel" in
    /boot/EFI/*.efi)
        run_sudo loader-hash "$RUN_DIR/loader-hash.txt" sha256sum "$loader_rel"
        ;;
    *)
        record loader-parse 1
        run_sudo loader-hash "$RUN_DIR/loader-hash.txt" \
            sha256sum /boot/EFI/systemd/systemd-bootx64.efi
        ;;
esac

# Entry *paths* and selected cmdline tokens only; no credential material.
run_sudo_sh entries-filtered "$RUN_DIR/entries-filtered.txt" \
    'awk "/^linux |^initrd /{print} /^options/{for(i=1;i<=NF;i++) if(\$i ~ /^(cryptdevice|root|rootflags)=/) print \$i}" /boot/loader/entries/*.conf'
# Resolve entry linux/initrd values relative to the ESP root (/boot),
# reject anything escaping /boot or containing .., hash in place.
run_sudo_sh entry-artifact-hashes "$RUN_DIR/entry-artifact-hashes.txt" \
    'boot_root=${GATE7_BOOT_ROOT:-/boot}; set -o pipefail; for f in "$boot_root"/loader/entries/*.conf; do awk "/^(linux|initrd) /{print \$2}" "$f"; done | sort -u | while IFS= read -r p; do [ -n "$p" ] || continue; stripped=${p#/}; case "$stripped" in boot/*) fp="/$stripped";; *) fp="$boot_root/$stripped";; esac; case "$fp" in "$boot_root"/*) ;; *) echo "SKIP outside boot root: $p" >&2; continue;; esac; case "$fp" in *".."*|*//*) echo "SKIP unsafe component: $p" >&2; continue;; esac; sha256sum -- "$fp"; done'
run_sudo_sh esp-uki-hashes "$RUN_DIR/esp-uki-hashes.txt" \
    'find /boot/EFI/Linux -maxdepth 1 -name "*.efi" -print0 | sort -z | xargs -0 -r sha256sum'
run_sudo btrfs-show "$RUN_DIR/btrfs-show.txt" btrfs filesystem show /

printf 'Gate 7 privileged inspection finished: %s ok, %s failed. Run dir: %s\n' "$ok" "$failed" "$RUN_DIR"
[ "$failed" -eq 0 ]
