#!/usr/bin/env bash
# Read-only diagnosis of production passwordless (TPM) LUKS boot failure.
#
# Evidence gathered (no mutations: no re-enrollment, no keyslot changes,
# no initramfs rebuild, no boot-config changes, no TPM clear):
#   - production LUKS2 keyslot/token summary (no salts/digests printed)
#   - systemd-cryptenroll TPM2 device/token listing (PCR policy summary)
#   - Secure Boot + active boot entry + kernel cmdline + loader files
#   - initramfs contents relevant to cryptsetup/TPM unlock
#   - current PCRs and event-log replay comparison
#   - previous-boot journal cryptsetup evidence
#   - token-only test unlock attempt WITHOUT activation
#     (cryptsetup open --test-passphrase --token-only; does not mount)
#   - backup/recovery inventory (names/sizes only, contents untouched)
#
# Run interactively:  sudo bash scripts/diagnose-passwordless-boot.sh
# Share the full output to determine root cause. This script changes
# no system, TPM, LUKS, or boot state.
set -u
umask 077

PROD_LUKS=/dev/nvme0n1p2
EXPECTED_LUKS_UUID="2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab"
EXPECTED_ESP_PARTUUID="8bea67a7-4a79-4847-995b-59b8b9cb7f4e"
EXPECTED_BTRFS_UUID="7039500c-76f5-48de-95a3-fc627a347d3b"

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else
    sudo -v || { echo "FAILED: sudo authentication failed" >&2; exit 1; }
    SUDO="sudo -n"
fi
# shellcheck disable=SC2086
run_sudo() { timeout 120 $SUDO "$@"; }

echo "===== identity / boot (read-only)"
printf 'boot_id: '; cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unavailable
printf 'cmdline: '; cat /proc/cmdline 2>/dev/null || echo unavailable
echo
run_sudo bootctl status --no-pager 2>&1 | sed -n '1,45p'
echo "--- efibootmgr:"
run_sudo efibootmgr 2>&1 | head -15
echo "--- loader fingerprints (per-file):"
run_sudo sh -c '
    set -eu
    test -f /boot/loader/loader.conf
    sha256sum -- /boot/loader/loader.conf
    cat /boot/loader/loader.conf
    for f in /boot/loader/entries/*.conf; do test -f "$f"; sha256sum -- "$f"; done
' 2>&1 | head -60
echo "--- device identities:"
lsblk -nro NAME,UUID,PARTUUID,FSTYPE /dev/nvme0n1 2>/dev/null || true
findmnt -nro SOURCE,OPTIONS / 2>/dev/null || true
esp_now=$(lsblk -nro PARTUUID /dev/nvme0n1p1 2>/dev/null | head -n 1)
btrfs_now=$(findmnt -nro UUID / 2>/dev/null | head -n 1)
[ "$esp_now" = "$EXPECTED_ESP_PARTUUID" ] && echo "ESP PARTUUID matches record" || echo "WARNING: ESP PARTUUID differs from record ($esp_now)"
[ "$btrfs_now" = "$EXPECTED_BTRFS_UUID" ] && echo "root Btrfs UUID matches record" || echo "WARNING: root Btrfs UUID differs from record ($btrfs_now)"

echo "===== production LUKS2 summary (no salts/digests printed)"
luks_uuid=$(run_sudo cryptsetup luksUUID -- "$PROD_LUKS" 2>/dev/null) || luks_uuid="READ-FAILED"
echo "LUKS UUID: $luks_uuid (expected $EXPECTED_LUKS_UUID)"
run_sudo cryptsetup luksDump -- "$PROD_LUKS" 2>/dev/null | python3 -c '
import re, sys
text = sys.stdin.read()
slots = re.findall(r"^\\s*(\\d+): luks2$", text, re.M)
print("keyslot ids (luks2):", ",".join(slots) if slots else "none-parsed")
# token section
m = re.search(r"^Tokens:\\s*$", text, re.M)
if m:
    print("tokens section:")
    for line in text[m.end():].splitlines()[1:12]:
        if re.match(r"\\s*\\d+:", line) or "Type:" in line or "Keyslot:" in line:
            print(" ", line.strip())
else:
    print("tokens section: not found in dump")
for pat in [r"^\t?\\s*Keyslot\\s+\\d+:.*$", r"ENABLED"]:
    hits = re.findall(pat, text, re.M)
    if hits: print("enabled markers:", len(hits))
print("digest count:", len(re.findall(r"^Digests:", text, re.M)))
'
echo "--- systemd-cryptenroll TPM2 listing:"
run_sudo systemd-cryptenroll --tpm2-device=list "$PROD_LUKS" 2>&1 | head -60

echo "===== token-only test (no activation; TPM policy/unseal attempt only)"
token_rc=0
token_out=$(run_sudo cryptsetup open --test-passphrase --token-only "$PROD_LUKS" 2>&1) || token_rc=$?
printf '%s\n' "$token_out"
echo "token-only-test exit: $token_rc"

echo "===== initramfs / crypt config"
printf 'crypttab: '; run_sudo cat /etc/crypttab 2>&1 | head -5
printf 'HOOKS: '; grep -E '^HOOKS' /etc/mkinitcpio.conf 2>/dev/null || echo unreadable
initrd_path=$(sed -n 's/.*initrd=\\([^ ]*\\).*/\\1/p' /proc/cmdline 2>/dev/null | head -n 1 | tr '\\' '/')
echo "initrd= param: $initrd_path"
if [ -n "$initrd_path" ] && run_sudo test -f "/boot$initrd_path"; then
    echo "--- lsinitcpio relevant contents:"
    run_sudo lsinitcpio "/boot$initrd_path" 2>&1 \
        | grep -iE 'cryptsetup|sd-encrypt|tpm2|libcryptsetup|systemd-crypt|fido2|pkcs11' | head -50
    echo "--- initramfs crypttab/cmdline if present:"
    run_sudo sh -c 'lsinitcpio "/boot'"$initrd_path"'" 2>/dev/null | grep -E "etc/crypttab|cmdline" | head -5' 2>&1 | head -10
else
    echo "initramfs file not directly readable at /boot$initrd_path (UKI-embedded?)"
    run_sudo sh -c 'for f in /boot/loader/entries/*.conf; do echo "== $f"; cat "$f"; done' 2>&1 | head -40
fi

echo "===== PCRs current vs event-log replay"
run_sudo tpm2_pcrread -T device:/dev/tpmrm0 sha256:0,1,2,3,4,5,6,7,9,11,12 2>&1 | head -30 || \
    for f in /sys/class/tpm/tpm0/pcr-sha256/*; do printf '%s %s\n' "$(basename "$f")" "$(cat "$f")"; done 2>&1 | head -25
echo "--- event-log replay (sha256 PCRs from binary_bios_measurements):"
run_sudo python3 -c '
import hashlib, struct, sys
data = open("/sys/kernel/security/tpm0/binary_bios_measurements", "rb").read()
off = 16
off += 4 + 3 + 1  # platformClass + specVersion(3) + uintnSize
nalg = struct.unpack_from("<I", data, off)[0]; off += 4
algs = {}
for _ in range(nalg):
    alg, hlen = struct.unpack_from("<HH", data, off); off += 4
    algs[alg] = hlen; off += hlen if False else 0
    # digest sizes table entry is algId+hashLen only (no digest bytes)
vsz = data[off]; off += 1 + vsz
pcrs = {i: (b"\\xff"*32 if 17 <= i <= 22 else b"\\x00"*32) for i in range(24)}
counts = {}
while off + 4 <= len(data):
    pcr, etype = struct.unpack_from("<II", data, off); off += 8
    if off + 4 > len(data): break
    ndig = struct.unpack_from("<I", data, off)[0]; off += 4
    dig = None
    for _ in range(ndig):
        if off + 2 > len(data): break
        alg = struct.unpack_from("<H", data, off)[0]; off += 2
        hlen = algs.get(alg, 32)
        d = data[off:off+hlen]; off += hlen
        if alg == 0x000B: dig = d
    if off + 4 > len(data): break
    esz = struct.unpack_from("<I", data, off)[0]; off += 4 + esz
    counts[pcr] = counts.get(pcr, 0) + 1
    if dig is not None and len(dig) == 32 and 0 <= pcr < 24:
        pcrs[pcr] = hashlib.sha256(pcrs[pcr] + dig).digest()
for i in sorted(pcrs):
    print("PCR %2d replay %s events %d" % (i, pcrs[i].hex().upper(), counts.get(i, 0)))
' 2>&1 | head -30
echo "--- sysfs PCRs for comparison:"
for f in /sys/class/tpm/tpm0/pcr-sha256/*; do printf '%s %s\n' "$(basename "$f")" "$(cat "$f" 2>/dev/null)"; done 2>&1 | head -25

echo "===== previous-boot journal cryptsetup evidence"
for b in -1 -2 -3; do
    echo "--- boot $b:"
    run_sudo journalctl -b "$b" --no-pager 2>&1 \
        | grep -iE 'cryptsetup|failed to unlock|tpm2.token|enter passphrase|unlocking.*failed|password.*incorrect' \
        | grep -viE 'libcryptsetup|listening on|credential|enrollment service|sudo\[' | head -20
done

echo "===== enrollment/update history (pacman)"
grep -E 'upgraded (systemd|linux|mkinitcpio)' /var/log/pacman.log 2>/dev/null | tail -10 || echo unavailable
run_sudo sh -c 'ls -la /root/boot-migration-backup/ 2>/dev/null | head -15' 2>&1
echo "--- LUKS header backup presence (names/sizes only):"
run_sudo sh -c 'ls -l /root/boot-migration-backup/luks-header.img 2>/dev/null || echo "no luks-header.img in boot-migration-backup"' 2>&1

echo "===== done (read-only; no changes made)"
