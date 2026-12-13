#!/usr/bin/env bash
# Actual-guest-boot evidence test (Gate G3, narrow): boots a signed
# UKI under QEMU/OVMF with a BusyBox initramfs. Stage 1 mirrors the
# production hook order (unlock-success point -> emit
# OMAFAZE_EARLY_UNLOCK_OK to console + /run evidence file -> move
# /run -> BusyBox switch_root). Stage 2 (post-switch-root, in the
# new root) asserts the evidence file survived and prints it.
# Host asserts both markers in the serial log. This proves the
# pre-switch-root evidence crosses the real BusyBox switch-root
# boundary in a booted guest; it does not emulate systemd journal
# forwarding (the full guest harness in test-secure-boot-guest.sh
# covers the enrolled-unlock path when swtpm is available).
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

TOOLS_ROOT="${OMAFAZE_GUEST_TOOLS3:-$ROOT/target/test-tmp/guest-tools3/root}"
QEMU_BIN="${QEMU_BIN:-$TOOLS_ROOT/usr/bin/qemu-system-x86_64}"
MCOPY_BIN="${MCOPY_BIN:-$TOOLS_ROOT/usr/bin/mcopy}"
BUSYBOX_BIN="${BUSYBOX_BIN:-}"
# Prefer a BusyBox with mount + switch_root applets (mkinitcpio's
# trimmed busybox lacks them and is rejected below).
if [[ -z $BUSYBOX_BIN ]]; then
    for _cand in "$TOOLS_ROOT/usr/bin/busybox" /usr/bin/busybox \
                 "$ROOT/target/test-tmp/busybox-pkg/usr/bin/busybox" \
                 /usr/lib/initcpio/busybox; do
        if [[ -x $_cand ]] && "$_cand" --list 2>/dev/null | grep -qx mount \
           && "$_cand" --list 2>/dev/null | grep -qx switch_root; then
            BUSYBOX_BIN="$_cand"
            break
        fi
    done
fi
OVMF_CODE="${OVMF_CODE:-$TOOLS_ROOT/usr/share/edk2/x64/OVMF_CODE.4m.fd}"
OVMF_VARS="${OVMF_VARS:-$TOOLS_ROOT/usr/share/edk2/x64/OVMF_VARS.4m.fd}"
KERNEL_BIN="${OMAFAZE_GUEST_KERNEL:-}"
if [[ -z $KERNEL_BIN ]]; then
    KERNEL_BIN=$(ls /usr/lib/modules/*/vmlinuz 2>/dev/null | head -n1 || true)
fi

# ukify needs pefile; prefer the verified extraction when present.
for _sp in "$TOOLS_ROOT"/usr/lib/python*/site-packages; do
    [[ -f "$_sp/pefile.py" ]] && export PYTHONPATH="${PYTHONPATH:+$PYTHONPATH:}$_sp"
done
skip() { echo "SKIP switchroot-evidence: $*"; exit 0; }
python3 -c 'import pefile' >/dev/null 2>&1 || skip "pefile unavailable for ukify"
for t in ukify sbsign sbverify openssl cpio mkfs.fat; do
    command -v "$t" >/dev/null 2>&1 || skip "host tool missing: $t"
done
[[ -x $QEMU_BIN ]] || skip "qemu missing at $QEMU_BIN"
[[ -x $MCOPY_BIN ]] || skip "mcopy missing at $MCOPY_BIN"
[[ -n $BUSYBOX_BIN && -x $BUSYBOX_BIN ]] || skip "no busybox with mount+switch_root applets found (set BUSYBOX_BIN)"
[[ -f $OVMF_CODE && -f $OVMF_VARS ]] || skip "OVMF missing under $TOOLS_ROOT"
[[ -n $KERNEL_BIN && -f $KERNEL_BIN ]] || skip "guest kernel missing"

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-switchroot.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

mkdir -p "$TMP/ramdisk/bin" "$TMP/ramdisk/newroot"
cp -- "$BUSYBOX_BIN" "$TMP/ramdisk/bin/busybox"
chmod 0755 "$TMP/ramdisk/bin/busybox"
# mkinitcpio-busybox is dynamically linked; copy loader + libs (as
# the full guest harness does for its binaries).
ldd "$BUSYBOX_BIN" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' |
while IFS= read -r library; do
    mkdir -p "$TMP/ramdisk$(dirname -- "$library")"
    cp -L -- "$library" "$TMP/ramdisk$library"
done

cat >"$TMP/ramdisk/init" <<'EOF'
#!/bin/busybox sh
set -eu
b=/bin/busybox
"$b" mkdir -p /dev /proc /sys /run
"$b" mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
"$b" mount -t proc proc /proc
"$b" mount -t sysfs sysfs /sys
"$b" mount -t tmpfs -o mode=0755 tmpfs /run
"$b" mkdir -m 0700 /run/omafaze-disk
# Production-hook order: evidence emitted after the unlock-success
# point (mapper verified), before switch-root.
printf 'OMAFAZE_EARLY_UNLOCK_OK mapper=/dev/mapper/omafaze-root\n' >/dev/console
printf 'OMAFAZE_EARLY_UNLOCK_OK mapper=/dev/mapper/omafaze-root\n' >/run/omafaze-disk/early-unlock.ok
"$b" mkdir -p /newroot/bin /newroot/run /newroot/proc /newroot/sys /newroot/dev
"$b" mount -t tmpfs -o mode=0755 tmpfs /newroot
"$b" mkdir -p /newroot/bin /newroot/run
"$b" cp /bin/busybox /newroot/bin/busybox
for lib in /lib64/ld-linux-x86-64.so.2 /usr/lib/libc.so.6 /lib/libc.so.6; do
    if test -e "$lib"; then
        "$b" mkdir -p "/newroot$(dirname "$lib")"
        "$b" cp "$lib" "/newroot$lib"
    fi
done
"$b" cat >/newroot/init <<'INNER'
#!/bin/busybox sh
set -eu
b=/bin/busybox
test -s /run/omafaze-disk/early-unlock.ok
printf 'OMAFAZE_EARLY_UNLOCK_OK_SURVIVED_SWITCH_ROOT '
"$b" cat /run/omafaze-disk/early-unlock.ok
printf 'OMAFAZE_SWITCHROOT_STAGE2_OK\n'
"$b" poweroff -f
INNER
"$b" chmod 0755 /newroot/init
"$b" mount --move /run /newroot/run
exec "$b" switch_root /newroot /init
EOF
chmod 0755 "$TMP/ramdisk/init"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/guest.key" \
    -out "$TMP/guest.crt" -days 2 -subj "/CN=Omafaze-Switchroot-Test" >/dev/null 2>&1 \
    || { echo "FAIL keygen"; exit 1; }
(cd "$TMP/ramdisk" && find . -print0 | cpio --null --owner 0:0 -o -H newc) >"$TMP/initrd.cpio" 2>/dev/null
ukify build --linux="$KERNEL_BIN" --initrd="$TMP/initrd.cpio" \
    --cmdline='console=ttyS0 quiet panic=1' \
    --os-release='ID=omafaze-switchroot-test' \
    --output="$TMP/test.efi" --signtool=sbsign \
    --secureboot-private-key="$TMP/guest.key" \
    --secureboot-certificate="$TMP/guest.crt" --no-sign-kernel >/dev/null 2>&1 \
    || { echo "FAIL ukify build"; cp "$TMP"/ramdisk/init "$TMP/stage1.sh" 2>/dev/null; exit 1; }
sbverify --cert "$TMP/guest.crt" "$TMP/test.efi" >/dev/null 2>&1
t "UKI signed and host-verified" test $? -eq 0

truncate -s 64M "$TMP/esp.img"
mkfs.fat -F32 "$TMP/esp.img" >/dev/null 2>&1
MMD_BIN="$(dirname -- "$MCOPY_BIN")/mmd"
[[ -x $MMD_BIN ]] && "$MMD_BIN" -i "$TMP/esp.img" ::/EFI ::/EFI/BOOT >/dev/null 2>&1
"$MCOPY_BIN" -i "$TMP/esp.img" "$TMP/test.efi" ::/EFI/BOOT/BOOTX64.EFI >/dev/null 2>&1 \
    || "$MCOPY_BIN" -o -i "$TMP/esp.img" "$TMP/test.efi" ::/EFI/BOOT/BOOTX64.EFI >/dev/null 2>&1
t "ESP image created with BOOTX64.EFI" test $? -eq 0
cp -- "$OVMF_VARS" "$TMP/vars.fd"

LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
timeout 120 "$QEMU_BIN" \
    -L "$TOOLS_ROOT/usr/share/qemu" \
    -machine q35,smm=on,accel=tcg \
    -m 512 -nodefaults -display none -nic none -monitor none \
    -serial "file:$TMP/serial.log" -no-reboot \
    -drive "if=pflash,unit=0,format=raw,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,unit=1,format=raw,file=$TMP/vars.fd" \
    -drive "if=none,id=esp,format=raw,file=$TMP/esp.img,readonly=on" \
    -device virtio-blk-pci,drive=esp \
    >/dev/null 2>&1; rc=$?
t "guest powered off cleanly (qemu rc=$rc)" test "$rc" -eq 0
grep -q '^OMAFAZE_EARLY_UNLOCK_OK mapper=/dev/mapper/omafaze-root' "$TMP/serial.log"
t "console evidence emitted pre-switch-root" test $? -eq 0
grep -q '^OMAFAZE_EARLY_UNLOCK_OK_SURVIVED_SWITCH_ROOT OMAFAZE_EARLY_UNLOCK_OK mapper=/dev/mapper/omafaze-root' "$TMP/serial.log"
t "evidence survived BusyBox switch-root (stage2)" test $? -eq 0
grep -q '^OMAFAZE_SWITCHROOT_STAGE2_OK' "$TMP/serial.log"
t "stage2 completed in new root" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL GUEST SWITCHROOT EVIDENCE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
