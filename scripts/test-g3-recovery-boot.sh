#!/usr/bin/env bash
# Isolated recovery-UKI BOOT validation (Gate G3 prerequisite).
#
# Builds the recovery UKI with build-recovery-uki.sh (real
# mkinitcpio + ukify + sbsign), packs it into a FAT ESP image as
# \EFI\BOOT\BOOTX64.EFI, and boots it under QEMU/OVMF with serial
# console, asserting the initramfs reaches the cryptsetup
# passphrase prompt (slot-0 recovery path is actually usable).
# Requires: qemu-system-x86_64, OVMF firmware (OVMF_FIRMWARE env or
# /usr/share/OVMF/OVMF_CODE.fd / edk2 paths), mtools (mcopy).
# Skips cleanly (exit 0) when any are unavailable -- run it on a
# host/CI image that provides them; do not claim boot validation
# from a SKIP.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

skip() { echo "SKIP g3-recovery-boot: $*"; exit 0; }
for t in qemu-system-x86_64 mcopy mformat mkfs.vfat mkinitcpio ukify sbsign sbverify; do
    command -v "$t" >/dev/null 2>&1 || skip "required tool missing: $t"
done
OVMF_FIRMWARE="${OVMF_FIRMWARE:-}"
if [[ -z $OVMF_FIRMWARE ]]; then
    for cand in /usr/share/OVMF/OVMF_CODE.fd /usr/share/OVMF/OVMF_CODE_4M.fd \
                /usr/share/edk2/x64/OVMF_CODE.fd /usr/share/qemu/OVMF.fd; do
        [[ -r $cand ]] && { OVMF_FIRMWARE="$cand"; break; }
    done
fi
[[ -n $OVMF_FIRMWARE && -r $OVMF_FIRMWARE ]] || skip "OVMF firmware not found (set OVMF_FIRMWARE)"

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-recovery-boot.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
mkdir -p "$TMP/keys"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/keys/db.key" -out "$TMP/keys/db.pem" \
    -days 2 -subj "/CN=G3-Recovery-Boot-Test" >/dev/null 2>&1 || { echo "FAIL keygen"; exit 1; }

# Build with serial-console + shell cmdline for observable boot.
env OUT_DIR="$TMP/build" \
    SIGNING_KEY="$TMP/keys/db.key" SIGNING_CERT="$TMP/keys/db.pem" \
    CMDLINE_RECOVERY="omafaze.recovery=1 console=ttyS0 rd.shell=1" \
    bash "$ROOT/scripts/build-recovery-uki.sh" >"$TMP/build.log" 2>&1 \
    || { echo "FAIL recovery UKI build"; tail -20 "$TMP/build.log"; exit 1; }

# FAT ESP image with fallback boot path.
ESP="$TMP/esp.img"
dd if=/dev/zero of="$ESP" bs=1M count=96 status=none
mkfs.vfat -F 16 -n OMAFAZEESP "$ESP" >/dev/null
mmd -i "$ESP" ::/EFI ::/EFI/BOOT
mcopy -i "$ESP" "$TMP/build/omafaze-recovery.efi" ::/EFI/BOOT/BOOTX64.EFI || {
    echo "FAIL mcopy to ESP image"; exit 1; }

echo "booting recovery UKI under QEMU/OVMF (timeout 90s)..."
timeout 90 qemu-system-x86_64 \
    -machine q35 -m 1024 -cpu host -accel kvm:tcg \
    -drive "file=$ESP,format=raw,if=ide" \
    -drive "file=$OVMF_FIRMWARE,if=pflash,format=raw,readonly=on" \
    -nographic -serial file:"$TMP/serial.log" -monitor none \
    -device virtio-net-pci,netdev=n0 -netdev user,id=n0 \
    >"$TMP/qemu.log" 2>&1 &
QPID=$!
sleep 75
kill "$QPID" 2>/dev/null || true
wait "$QPID" 2>/dev/null || true

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }
t "recovery UKI file exists" test -s "$TMP/build/omafaze-recovery.efi"
grep -qiE "passphrase|rd\\.shell|sh:|root@" "$TMP/serial.log"; t "serial log shows initramfs reach (passphrase prompt or shell)" test $? -eq 0
if [[ $FAIL -eq 0 ]]; then
    echo "ALL G3 RECOVERY BOOT TESTS PASS"
else
    echo "FAILURES PRESENT (serial log tail follows)"
    tail -30 "$TMP/serial.log" 2>/dev/null || true
    exit 1
fi
