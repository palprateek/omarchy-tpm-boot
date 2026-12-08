#!/usr/bin/env bash
# Exercise the Rust storage harness on Linux vfat without host loop mounts.
set -euo pipefail
umask 077

[[ "$EUID" != 0 ]] || { echo "Run unprivileged." >&2; exit 1; }
: "${OMAFAZE_GUEST_TOOLS:?Path to verified QEMU and BusyBox extraction}"
: "${OMAFAZE_GUEST_MODULE_RELEASE:?Installed disposable guest kernel release}"
: "${OMAFAZE_STORAGE_TEST:?Path to cargo-built storage test executable}"
: "${OMAFAZE_CRASH_TEST:?Path to fault-injection crash_recovery test executable}"

tools=$(realpath -e -- "$OMAFAZE_GUEST_TOOLS")
storage=$(realpath -e -- "$OMAFAZE_STORAGE_TEST")
crash=$(realpath -e -- "$OMAFAZE_CRASH_TEST")
release=$OMAFAZE_GUEST_MODULE_RELEASE
[[ "$release" =~ ^[a-zA-Z0-9._+-]+$ && -f "/usr/lib/modules/$release/vmlinuz" ]]
[[ "$tools" == /tmp/opencode/* && -x "$storage" && -x "$crash" ]]
work=$(mktemp -d /tmp/opencode/omafaze-fat32-guest.XXXXXXXX)
printf 'FAT32 fixture: %s\n' "$work"

bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
    --symlink usr/lib /lib64 --proc /proc --dev /dev \
    --ro-bind "$tools" /guest-tools --ro-bind "$storage" /storage-test \
    --ro-bind "$crash" /crash-test --bind "$work" /fixture --chdir /fixture \
    --setenv PATH /usr/bin --setenv HOME /fixture --setenv TMPDIR /fixture \
    --setenv KERNEL_RELEASE "$release" \
    /usr/bin/timeout 300 /usr/bin/prlimit --as=3221225472 --cpu=120 --fsize=268435456 -- \
    /usr/bin/bash -s <<'BUILD_GUEST'
set -euo pipefail
mkdir -p root/{bin,dev,etc,proc,sys,test,volume}
cp -L /guest-tools/usr/bin/busybox root/bin/busybox
cp /storage-test /crash-test root/test/
for binary in /storage-test /crash-test; do
    ldd "$binary" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' |
        while IFS= read -r library; do
            mkdir -p "root$(dirname "$library")"
            cp -L "$library" "root$library"
        done
done

modprobe -a -S "$KERNEL_RELEASE" --show-depends vfat nls_cp437 nls_iso8859-1 virtio_pci virtio_blk \
    >module-dependencies
while read -r action module _; do
    [[ "$action" == insmod ]] || continue
    name=$(basename "${module%.zst}")
    [[ ! -f "root/test/$name" ]] || continue
    case "$module" in
        *.zst) zstd -dc -- "$module" >"root/test/$name" ;;
        *.ko) cp -- "$module" "root/test/$name" ;;
        *) exit 1 ;;
    esac
    printf '%s\n' "$name" >>root/test/modules
done <module-dependencies
touch root/test/modules
printf 'fixture:x:1000:1000:fixture:/volume:/bin/busybox\n' >root/etc/passwd
printf 'fixture:x:1000:\n' >root/etc/group

cat >root/init <<'GUEST_INIT'
#!/bin/busybox sh
set -eu
b=/bin/busybox
trap 'status=$?; echo "OMAFAZE_FAT32_GUEST_EXIT:$status"; $b poweroff -f' EXIT
$b mount -t devtmpfs devtmpfs /dev
$b mount -t proc proc /proc
while read -r module; do
    $b insmod "/test/$module"
done </test/modules
$b mount -t vfat -o nodev,nosuid,noexec,uid=1000,gid=1000,umask=0077 /dev/vda /volume
export TMPDIR=/volume HOME=/volume
$b chpst -u fixture:fixture /test/storage-test \
    --skip symlink_destination_rejected --skip hardlink_destination_rejected \
    --skip symlink_lock_rejected --skip orphan_recovery_rejects_symlink \
    --skip orphan_recovery_rejects_hardlink --test-threads=1
$b chpst -u fixture:fixture /test/crash-test --exact sigkill_publication_recovery
$b sync
$b umount /volume
GUEST_INIT
chmod 755 root/init
# The guest tests run as uid 1000 after mounting the disposable volume.
chmod 755 root root/{bin,dev,etc,proc,sys,test,volume} root/test/{storage-test,crash-test}
chmod 644 root/etc/{passwd,group}
(cd root && find . -print0 | cpio --quiet -o --null -H newc) >initrd.img
truncate -s 128M esp.img
mkfs.fat -F32 esp.img

LD_LIBRARY_PATH=/guest-tools/usr/lib /guest-tools/usr/bin/qemu-system-x86_64 \
    -L /guest-tools/usr/share/qemu -machine q35,accel=tcg -m 512 -smp 1 \
    -bios /guest-tools/usr/share/edk2/x64/OVMF.4m.fd \
    -nodefaults -display none -nic none -monitor none -serial file:guest.log -no-reboot \
    -kernel "/usr/lib/modules/$KERNEL_RELEASE/vmlinuz" -initrd initrd.img \
    -append 'console=ttyS0 rdinit=/init panic=-1' \
    -drive if=none,id=esp,format=raw,file=esp.img -device virtio-blk-pci,drive=esp
tr -d '\r' <guest.log >serial.log
grep -qx 'OMAFAZE_FAT32_GUEST_EXIT:0' serial.log
grep -q '15 passed; 0 failed' serial.log
grep -q '1 passed; 0 failed' serial.log
fsck.fat -n esp.img
printf 'PASS: guest vfat storage, process interruption and clean filesystem check.\n'
BUILD_GUEST
