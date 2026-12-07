#!/usr/bin/env bash
# Offline Secure Boot guest lifecycle. Does not use the host TPM, firmware
# variables, block devices, or production signing material.
set -euo pipefail
umask 077

if [[ "$EUID" == 0 ]]; then
    echo "Run this fixture as an unprivileged user." >&2
    exit 1
fi

: "${OMAFAZE_GUEST_TOOLS:?Path to verified QEMU/OVMF/BusyBox/mtools/efitools extraction}"
: "${OMAFAZE_SWTPM_BUNDLE:?Path to verified swtpm extraction}"
: "${OMAFAZE_PEFILE_SITE:?Path to verified pefile Python site-packages}"
: "${OMAFAZE_GUEST_KERNEL:?Path to a disposable guest kernel outside /boot}"
: "${OMAFAZE_INITRAMFS_HELPER:?Path to omafaze-disk built with the initramfs feature}"

guest_tools=$(realpath -e -- "$OMAFAZE_GUEST_TOOLS")
tpm_tools=$(realpath -e -- "$OMAFAZE_SWTPM_BUNDLE")
pefile=$(realpath -e -- "$OMAFAZE_PEFILE_SITE")
kernel=$(realpath -e -- "$OMAFAZE_GUEST_KERNEL")
helper=$(realpath -e -- "$OMAFAZE_INITRAMFS_HELPER")
[[ "$guest_tools" == /tmp/opencode/* && "$tpm_tools" == /tmp/opencode/* && "$pefile" == /tmp/opencode/* ]]
[[ "$kernel" == /usr/lib/modules/*/vmlinuz || "$kernel" == /tmp/opencode/* ]]
[[ -f "$kernel" ]]
kernel_release=${OMAFAZE_GUEST_MODULE_RELEASE:-$(basename "$(dirname "$kernel")")}
[[ "$kernel_release" =~ ^[a-zA-Z0-9._+-]+$ && -d /usr/lib/modules/"$kernel_release" ]]
[[ -f "$helper" && -x "$helper" ]]
work=$(mktemp -d /tmp/opencode/omafaze-secure-boot.XXXXXXXX)
script_dir=$(dirname "$(realpath "$0")")
accel=${OMAFAZE_GUEST_ACCEL:-tcg}
accel_devices=()
case "$accel" in
    tcg) ;;
    kvm)
        [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]
        accel_devices=(--dev-bind /dev/kvm /dev/kvm)
        ;;
    *) echo "Guest accelerator must be tcg or kvm." >&2; exit 1 ;;
esac
printf 'Guest fixture: %s\n' "$work"

bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --dir /run --bind "$work" /fixture \
    "${accel_devices[@]}" \
    --ro-bind "$guest_tools" /guest-tools --ro-bind "$tpm_tools" /tpm-tools \
    --ro-bind "$pefile" /pefile --ro-bind "$kernel" /kernel \
    --ro-bind "$helper" /early-unlock \
    --ro-bind "$script_dir/test-tuple-lifecycle.py" /test_tuple_lifecycle.py \
    --ro-bind "$script_dir/guest-tuple-fixture.py" /guest-tuple-fixture.py \
    --ro-bind "$script_dir/guest-recovery-init.sh" /guest-recovery-init.sh \
    --chdir /fixture --setenv HOME /fixture --setenv TMPDIR /fixture \
    --setenv PATH /guest-tools/usr/bin:/tpm-tools/usr/bin:/usr/bin \
    --setenv LD_LIBRARY_PATH /guest-tools/usr/lib:/tpm-tools/usr/lib:/tpm-tools/usr/lib/swtpm \
    --setenv PYTHONPATH /pefile --setenv FIXTURE_KERNEL_RELEASE "$kernel_release" \
    --setenv FIXTURE_ACCEL "$accel" \
    /usr/bin/bash -s <<'EOF'
set -euo pipefail
umask 077
[[ ! -e /boot && ! -e /dev/tpmrm0 && ! -e /dev/tpm0 ]]

cat >openssl.cnf <<'CONF'
[req]
distinguished_name=dn
[dn]
CONF
openssl req -config openssl.cnf -new -x509 -newkey rsa:2048 -nodes \
    -subj /CN=Omafaze-isolated-guest -keyout guest.key -out guest.crt -days 1 \
    >keygen.log 2>&1
openssl req -config openssl.cnf -new -x509 -newkey rsa:2048 -nodes \
    -subj /CN=Omafaze-independent-recovery -keyout recovery.key -out recovery.crt -days 1 \
    >>keygen.log 2>&1
cert-to-efi-sig-list guest.crt guest.esl
cert-to-efi-sig-list recovery.crt recovery.esl
for variable in PK KEK; do
    sign-efi-sig-list -k guest.key -c guest.crt "$variable" guest.esl "$variable.auth"
done
cat guest.esl recovery.esl >db.esl
sign-efi-sig-list -k guest.key -c guest.crt db db.esl db.auth

mkdir -p ramdisk/bin ramdisk/{dev,proc,sys}
cp /guest-tools/usr/bin/busybox ramdisk/bin/busybox
copy_guest_binary() {
    cp -L "$1" "ramdisk$2"
    ldd "$1" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' |
        while IFS= read -r library; do
            mkdir -p "ramdisk$(dirname "$library")"
            cp -L "$library" "ramdisk$library"
        done
}
copy_guest_binary /early-unlock /bin/omafaze-disk
# tpm2-tools multicall binary plus the device TCTI loaded lazily by ESAPI.
copy_guest_binary /usr/bin/tpm2 /bin/tpm2
mkdir -p ramdisk/usr/lib
copy_guest_binary /usr/lib/libtss2-tcti-device.so.0 /usr/lib/libtss2-tcti-device.so.0
cat >ramdisk/init <<'INIT'
#!/bin/busybox sh
set -eu
/bin/busybox mount -t devtmpfs devtmpfs /dev
exec >/dev/ttyS0 2>&1
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t efivarfs efivarfs /sys/firmware/efi/efivars
set -- $(/bin/busybox od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-*)
secure=$5
set -- $(/bin/busybox od -An -tu1 /sys/firmware/efi/efivars/SetupMode-*)
setup=$5
printf 'Guest EFI state: SecureBoot=%s SetupMode=%s\n' "$secure" "$setup"
test "$secure" -eq 1
test "$setup" -eq 0
if test -c /dev/tpmrm0; then
    /bin/tpm2 pcrread -T device:/dev/tpmrm0 sha256:11 > /before
    if /bin/omafaze-disk early-unlock >/error 2>&1; then
        printf 'Unexpected unlock without enrollment\n'
        /bin/busybox poweroff -f
    fi
    /bin/busybox cat /error
    /bin/tpm2 pcrread -T device:/dev/tpmrm0 sha256:11 > /after
    printf 'PCR_PHASE_BEFORE %s\n' "$(/bin/busybox awk '/0x/ {print $NF}' /before)"
    printf 'PCR_PHASE_AFTER %s\n' "$(/bin/busybox awk '/0x/ {print $NF}' /after)"
else
    /bin/omafaze-disk early-unlock >/error 2>&1 && /bin/busybox poweroff -f
    printf 'OMAFAZE_TPM_UNAVAILABLE_NO_UNLOCK\n'
fi
test ! -e /dev/mapper/omafaze-root
test ! -e /run/omafaze-disk/boot/handoff.json
printf 'OMAFAZE_SIGNED_UKI_SECURE_BOOT\n'
/bin/busybox poweroff -f
INIT
chmod +x ramdisk/init
(cd ramdisk && find . -print0 | cpio --null --owner 0:0 -o -H newc) >fixture.initrd
: >ukify.conf
ukify build --config=ukify.conf --linux=/kernel --initrd=fixture.initrd \
    --cmdline='console=ttyS0 quiet panic=1' --os-release='ID=omafaze-guest' \
    --output=guest.efi --signtool=sbsign --secureboot-private-key=guest.key \
    --secureboot-certificate=guest.crt --no-sign-kernel
sbsign --key guest.key --cert guest.crt --output boot.efi /usr/lib/systemd/boot/efi/systemd-bootx64.efi
sbverify --cert guest.crt guest.efi

cat >loader.conf <<'CONF'
default guest.efi
timeout 0
secure-boot-enroll force
editor no
CONF
truncate -s 128M esp.img
mkfs.fat -F32 esp.img
mmd -i esp.img ::/EFI ::/EFI/BOOT ::/EFI/Linux ::/loader ::/loader/keys ::/loader/keys/auto
mcopy -i esp.img boot.efi ::/EFI/BOOT/BOOTX64.EFI
mcopy -i esp.img guest.efi ::/EFI/Linux/guest.efi
mcopy -i esp.img loader.conf ::/loader/loader.conf
for variable in PK KEK db; do
    mcopy -i esp.img "$variable.auth" "::/loader/keys/auto/$variable.auth"
done

firmware=/guest-tools/usr/share/edk2/x64
cp "$firmware/OVMF_VARS.4m.fd" vars.fd
mkdir state
tpm_pid=
stop_tpm() {
    if [[ -n "$tpm_pid" ]]; then
        kill "$tpm_pid" 2>/dev/null || true
        wait "$tpm_pid" 2>/dev/null || true
        tpm_pid=
    fi
}
trap stop_tpm EXIT
boot() {
    local status=0
    local -a root_disk=()
    local -a tpm_args=()
    if [[ -n ${ROOT_IMAGE:-} ]]; then
        [[ "$ROOT_IMAGE" == recovery-volume.img && -f "$ROOT_IMAGE" && ! -L "$ROOT_IMAGE" ]] || return 1
        root_disk=(-drive "if=none,id=root,format=raw,file=$ROOT_IMAGE" -device virtio-blk-pci,drive=root)
    fi
    if [[ "${TPM_OFF:-0}" != 1 ]]; then
        [[ ! -e /fixture/tpm.ctrl ]]
        swtpm socket --tpm2 --tpmstate dir=/fixture/state \
            --ctrl type=unixio,path=/fixture/tpm.ctrl,mode=0600 \
            --flags not-need-init >>tpm.log 2>&1 &
        tpm_pid=$!
        for ((i=0; i<100; i++)); do
            [[ ! -S /fixture/tpm.ctrl ]] || break
            kill -0 "$tpm_pid" || return 1
            sleep .05
        done
        [[ -S /fixture/tpm.ctrl && -O /fixture/tpm.ctrl ]] || return 1
        tpm_args=(-chardev socket,id=vtpm,path=/fixture/tpm.ctrl
            -tpmdev emulator,id=tpm0,chardev=vtpm -device tpm-tis,tpmdev=tpm0)
    fi
    timeout "$2" qemu-system-x86_64 -L /guest-tools/usr/share/qemu \
        -machine "q35,smm=on,accel=$FIXTURE_ACCEL" -global driver=cfi.pflash01,property=secure,value=on \
        -m 768 -nodefaults -display none -nic none -monitor none -serial "file:$1" -no-reboot \
        -drive "if=pflash,unit=0,format=raw,readonly=on,file=$firmware/OVMF_CODE.secboot.4m.fd" \
        -drive if=pflash,unit=1,format=raw,file=vars.fd \
        -drive if=none,id=esp,format=raw,file=esp.img -device virtio-blk-pci,drive=esp \
        "${root_disk[@]}" \
        "${tpm_args[@]}" || status=$?
    stop_tpm
    return "$status"
}
boot enrollment.log 75
boot signed.log 75
grep -q '^OMAFAZE_SIGNED_UKI_SECURE_BOOT' signed.log
python3 - <<'PY'
from hashlib import sha256
from pathlib import Path
import re

log = Path("signed.log").read_text(errors="replace")
values = [bytes.fromhex(re.search(r"PCR_PHASE_" + phase + r" 0x([0-9a-fA-F]{64})", log)[1])
          for phase in ("BEFORE", "AFTER")]
assert values[1] == sha256(values[0] + sha256(b"omafaze-disk/early-unlock-closed/v1").digest()).digest()
PY

python3 - <<'PY'
from pathlib import Path
import pefile

data = bytearray(Path("guest.efi").read_bytes())
sections = pefile.PE(data=bytes(data)).sections
initrd = next(section for section in sections if section.Name.rstrip(b"\0") == b".initrd")
data[initrd.PointerToRawData + 16] ^= 1
Path("tampered.efi").write_bytes(data)
PY
if sbverify --cert guest.crt tampered.efi; then
    echo "Tampered image retained a valid signature" >&2
    exit 1
fi
mcopy -o -i esp.img tampered.efi ::/EFI/Linux/guest.efi
if boot tampered.log 35; then
    :
else
    test "$?" -eq 124
fi
! grep -q '^OMAFAZE_SIGNED_UKI_SECURE_BOOT' tampered.log
grep -Eiq 'security violation|access denied|image failed to verify' tampered.log
echo 'PASS: signed UKI reached guest init with Secure Boot enabled; firmware rejected the modified UKI.'

# Build a fixture-only provisioning image. The real read-only recovery image
# is signed and written to separate media below. Neither boots with a TPM.
release=$FIXTURE_KERNEL_RELEASE
mkdir -p ramdisk/modules
for module in dm_mod dm_crypt; do
    module_path=$(modinfo -k "$release" -n "$module")
    [[ "$module_path" == /usr/lib/modules/"$release"/* || "$module_path" == /lib/modules/"$release"/* ]]
    zstd -d -q -c "$module_path" >"ramdisk/modules/$module.ko"
done
copy_guest_binary /usr/bin/cryptsetup /bin/cryptsetup
copy_guest_binary /usr/bin/mke2fs /bin/mke2fs
truncate -s 160M recovery-volume.img
openssl rand -hex 24 >recovery.line
tr -d '\n' <recovery.line >recovery.pass
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 \
    --pbkdf-force-iterations 1000 --key-file recovery.pass recovery-volume.img
cryptsetup luksUUID recovery-volume.img >ramdisk/recovery.uuid
cat >ramdisk/init <<'RECOVERY'
#!/bin/busybox sh
set -eu
b=/bin/busybox
"$b" mount -t devtmpfs devtmpfs /dev
exec </dev/ttyS0 >/dev/ttyS0 2>&1
"$b" mount -t proc proc /proc
"$b" mount -t sysfs sysfs /sys
"$b" mkdir -p /run
"$b" mount -t tmpfs tmpfs /run
"$b" mkdir -m 0700 /run/cryptsetup
"$b" mount -t efivarfs efivarfs /sys/firmware/efi/efivars
set -- $("$b" od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-*)
test "$5" -eq 1
test ! -e /dev/tpmrm0 && test ! -e /dev/tpm0
"$b" insmod /modules/dm_mod.ko
"$b" insmod /modules/dm_crypt.ko
test "$(/bin/cryptsetup luksUUID /dev/vdb)" = "$("$b" cat /recovery.uuid)"
"$b" stty -echo
printf 'OMAFAZE_RECOVERY_READY\n'
IFS= read -r recovery
printf '%s' "$recovery" | /bin/cryptsetup open --type luks2 --key-file=- /dev/vdb omafaze-recovery
unset recovery
test -b /dev/mapper/omafaze-recovery
# Fixture provisioning only: the host runner created this exact, empty
# regular-file volume and the signed recovery initrd pins its LUKS UUID.
/bin/mke2fs -q -F -t ext4 /dev/mapper/omafaze-recovery
"$b" mkdir /newroot
"$b" mount -t ext4 /dev/mapper/omafaze-recovery /newroot
"$b" mkdir -p /newroot/bin /newroot/dev /newroot/proc /newroot/sys /newroot/run
"$b" cp "$b" /newroot/bin/busybox
"$b" cp /bin/omafaze-disk /newroot/bin/omafaze-disk
for library_dir in /lib /lib64 /usr; do
    if test -d "$library_dir"; then
        "$b" cp -a "$library_dir" /newroot/
    fi
done
"$b" cat >/newroot/init <<'ROOT_INIT'
#!/bin/busybox sh
set -eu
test -f /omafaze-root-marker
test -s /run/omafaze-disk/boot/handoff.json
if test -f /var/lib/omafaze-disk/active/intent.json; then
    /bin/omafaze-disk rollout-status --check-handoff
fi
printf 'BOOT_ID %s\n' "$(/bin/busybox cat /proc/sys/kernel/random/boot_id)"
printf 'OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF\n'
/bin/busybox poweroff -f
ROOT_INIT
"$b" chmod 0700 /newroot/init
"$b" touch /newroot/omafaze-root-marker
"$b" umount /newroot
/bin/cryptsetup close omafaze-recovery
printf 'OMAFAZE_RECOVERY_UNLOCK_NO_TPM\n'
"$b" poweroff -f
RECOVERY
sign_recovery_media() {
    local purpose=$1
    (cd ramdisk && find . -print0 | cpio --null --owner 0:0 -o -H newc) >"$purpose.initrd"
    ukify build --config=ukify.conf --linux=/kernel --initrd="$purpose.initrd" \
        --cmdline='console=ttyS0 quiet panic=1' --os-release="ID=omafaze-$purpose" \
        --output="$purpose.efi" --signtool=sbsign --secureboot-private-key=recovery.key \
        --secureboot-certificate=recovery.crt --no-sign-kernel
    sbverify --cert recovery.crt "$purpose.efi"
    truncate -s 128M "$purpose-esp.img"
    mkfs.fat -F32 "$purpose-esp.img"
    mmd -i "$purpose-esp.img" ::/EFI ::/EFI/BOOT
    mcopy -i "$purpose-esp.img" "$purpose.efi" ::/EFI/BOOT/BOOTX64.EFI
}

run_recovery_media() {
python3 - "$firmware" "$1" "$FIXTURE_ACCEL" <<'PY'
from pathlib import Path
import os
import selectors
import subprocess
import sys
import time

firmware, purpose, accel = sys.argv[1:]
assert purpose in {"provision", "recovery"} and accel in {"tcg", "kvm"}
args = [
    "qemu-system-x86_64", "-L", "/guest-tools/usr/share/qemu",
    "-machine", f"q35,smm=on,accel={accel}", "-global", "driver=cfi.pflash01,property=secure,value=on",
    "-m", "768", "-nodefaults", "-display", "none", "-nic", "none", "-monitor", "none",
    "-serial", "stdio", "-no-reboot",
    "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={firmware}/OVMF_CODE.secboot.4m.fd",
    "-drive", "if=pflash,unit=1,format=raw,file=vars.fd",
    "-drive", f"if=none,id=esp,format=raw,file={purpose}-esp.img,readonly=on",
    "-device", "virtio-blk-pci,drive=esp",
    "-drive", "if=none,id=root,format=raw,file=recovery-volume.img"
              + (",readonly=on" if purpose == "recovery" else ""),
    "-device", "virtio-blk-pci,drive=root",
]
with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as guest, \
     selectors.DefaultSelector() as selector, open(f"{purpose}.log", "wb") as log:
    try:
        selector.register(guest.stdout, selectors.EVENT_READ)
        output = b""
        deadline = time.monotonic() + 75
        sent = False
        while events := selector.select(max(0, deadline - time.monotonic())):
            chunk = os.read(events[0][0].fd, 4096)
            if not chunk:
                break
            log.write(chunk)
            output = (output + chunk)[-16384:]
            if not sent and b"OMAFAZE_RECOVERY_READY" in output:
                guest.stdin.write(Path("recovery.line").read_bytes())
                guest.stdin.flush()
                sent = True
        if not sent or b"OMAFAZE_RECOVERY_UNLOCK_NO_TPM" not in output:
            raise SystemExit(f"Guest {purpose} did not unlock; see {purpose}.log")
        if guest.wait(timeout=3) != 0:
            raise SystemExit("Recovery guest did not shut down cleanly")
    finally:
        if guest.poll() is None:
            guest.kill()
            guest.wait()
print(f"PASS: independently signed {purpose} media activated the disposable LUKS2 volume without TPM")
PY
}

sign_recovery_media provision
run_recovery_media provision
cp /guest-recovery-init.sh ramdisk/init
chmod 0755 ramdisk/init
rm -- ramdisk/bin/mke2fs
sign_recovery_media recovery

# Provision the isolated TPM from a control socket between guest boots. The
# same state directory is used when OVMF next starts the vTPM.
rm -- ramdisk/bin/cryptsetup ramdisk/recovery.uuid
PYTHONDONTWRITEBYTECODE=1 python3 /guest-tuple-fixture.py enroll
for module in fat vfat nls_cp437 nls_iso8859-1; do
    path=$(modinfo -k "$release" -n "$module")
    [[ "$path" != '(builtin)' ]] || continue
    zstd -d -q -c "$path" >"ramdisk/modules/$module.ko"
done
cat >ramdisk/init <<'NORMAL'
#!/bin/busybox sh
set -eu
b=/bin/busybox
"$b" mount -t devtmpfs devtmpfs /dev
exec </dev/ttyS0 >/dev/ttyS0 2>&1
"$b" mount -t proc proc /proc
"$b" mount -t sysfs sysfs /sys
"$b" mount -t efivarfs efivarfs /sys/firmware/efi/efivars
"$b" mkdir -p /run /esp
"$b" mount -t tmpfs -o mode=0755 tmpfs /run
"$b" mkdir -m 0700 /run/cryptsetup
"$b" mkdir -m 0700 /run/omafaze-disk
"$b" mkdir -m 0700 /run/omafaze-disk/approval
for module in dm_mod dm_crypt fat vfat nls_cp437 nls_iso8859-1; do
    if test -f "/modules/$module.ko"; then
        "$b" insmod "/modules/$module.ko"
    fi
done
"$b" mount -t vfat -o ro,codepage=437,iocharset=iso8859-1 /dev/vda /esp
if test -f /esp/approval/approval.json; then
    "$b" cp /esp/approval/* /run/omafaze-disk/approval/
fi
if test -f /esp/coord/intent.json; then
    "$b" mkdir -m 0700 /run/coord
    "$b" cp /esp/coord/intent.json /esp/coord/phase.json /run/coord/
fi
"$b" umount /esp
if test -c /dev/tpmrm0; then
    /bin/tpm2 pcrread -T device:/dev/tpmrm0 sha256:4,7,11,12 |
        "$b" awk '/0x/ {sub(":", "", $1); print "GUEST_PCR_" $1 " " $NF}'
else
    printf 'OMAFAZE_GUEST_HAS_NO_TPM\n'
fi
if /bin/omafaze-disk early-unlock >/error 2>&1; then
    test -b /dev/mapper/omafaze-root
    test -s /run/omafaze-disk/boot/handoff.json
    "$b" mkdir /newroot
    "$b" mount -t ext4 /dev/mapper/omafaze-root /newroot
    if test -f /run/coord/intent.json; then
        "$b" mkdir -p /newroot/var/lib
        "$b" mkdir -m 0700 -p /newroot/var/lib/omafaze-disk/active
        "$b" cp /run/coord/intent.json /run/coord/phase.json /newroot/var/lib/omafaze-disk/active/
        "$b" chmod 0600 /newroot/var/lib/omafaze-disk/active/*.json
    else
        "$b" rm -f /newroot/var/lib/omafaze-disk/active/intent.json \
            /newroot/var/lib/omafaze-disk/active/phase.json
    fi
    for mountpoint in dev proc sys run; do
        "$b" mount --move "/$mountpoint" "/newroot/$mountpoint"
    done
    exec "$b" switch_root /newroot /init
else
    "$b" cat /error
    test ! -e /dev/mapper/omafaze-root
    test ! -e /run/omafaze-disk/boot/handoff.json
    printf 'OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT\n'
fi
"$b" poweroff -f
NORMAL
(cd ramdisk && find . -print0 | cpio --null --owner 0:0 -o -H newc) >enrolled.initrd
ukify build --config=ukify.conf --linux=/kernel --initrd=enrolled.initrd \
    --cmdline='console=ttyS0 quiet panic=1' --os-release='ID=omafaze-enrolled' \
    --output=enrolled.efi --signtool=sbsign --secureboot-private-key=guest.key \
    --secureboot-certificate=guest.crt --no-sign-kernel
mcopy -o -i esp.img enrolled.efi ::/EFI/Linux/guest.efi
ROOT_IMAGE=recovery-volume.img
boot measured.log 75
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' measured.log
PYTHONDONTWRITEBYTECODE=1 python3 /guest-tuple-fixture.py approve
mmd -i esp.img ::/approval
for file in approval.json metadata.sig policy.sig; do
    mcopy -i esp.img "$file" "::/approval/$file"
done
boot unlocked.log 75
grep -q '^OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF' unlocked.log
mkdir oldest
cp approval.json metadata.sig policy.sig oldest/
cp enrolled.efi oldest/boot.efi
cryptsetup luksHeaderBackup --header-backup-file oldest/root.header recovery-volume.img
printf ' ' >>approval.json
mcopy -o -i esp.img approval.json ::/approval/approval.json
boot rejected-approval.log 75
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' rejected-approval.log
echo 'PASS: measured signed guest UKI activated its TPM-bound LUKS2 slot, then rejected tampered approvals.'

for epoch in 2 3; do
ukify build --config=ukify.conf --linux=/kernel --initrd=enrolled.initrd \
    --cmdline="console=ttyS0 quiet panic=1 omafaze_fixture_generation=$epoch" --os-release='ID=omafaze-candidate' \
    --output=candidate.efi --signtool=sbsign --secureboot-private-key=guest.key \
    --secureboot-certificate=guest.crt --no-sign-kernel
sbverify --cert guest.crt candidate.efi
mcopy -o -i esp.img candidate.efi ::/EFI/Linux/guest.efi
boot candidate-measured.log 75
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' candidate-measured.log
PYTHONDONTWRITEBYTECODE=1 python3 /guest-tuple-fixture.py transition
for file in approval.json metadata.sig policy.sig; do
    mcopy -o -i esp.img "$file" "::/approval/$file"
done
mcopy -o -i esp.img enrolled.efi ::/EFI/Linux/guest.efi
boot previous-during-transition.log 75
grep -q '^OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF' previous-during-transition.log

mmd -i esp.img ::/coord
mcopy -i esp.img intent.json phase.json ::/coord/
mcopy -o -i esp.img candidate.efi ::/EFI/Linux/guest.efi
boot candidate.log 75
grep -q '"handoff_consistent": true' candidate.log
grep -q '^OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF' candidate.log
PYTHONDONTWRITEBYTECODE=1 python3 /guest-tuple-fixture.py finalize
mdel -i esp.img ::/coord/intent.json ::/coord/phase.json
mrd -i esp.img ::/coord
for file in approval.json metadata.sig policy.sig; do
    mcopy -o -i esp.img "$file" "::/approval/$file"
done
boot final-guest.log 75
grep -q '^OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF' final-guest.log
cp final-guest.log "final-guest-$epoch.log"
mv candidate.efi enrolled.efi
cp final-guest.log unlocked.log
cp final.value approval.anchor
done
mmd -i esp.img ::/loader/credentials
printf 'disposable guest companion resource\n' >guest-extra.cred
mcopy -i esp.img guest-extra.cred ::/loader/credentials/
boot unexpected-companion.log 75
grep -q 'Unexpected UKI companion resource' unexpected-companion.log
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' unexpected-companion.log
mdel -i esp.img ::/loader/credentials/guest-extra.cred
TPM_OFF=1 boot missing-tpm.log 75
grep -q '^OMAFAZE_GUEST_HAS_NO_TPM' missing-tpm.log
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' missing-tpm.log
for file in approval.json metadata.sig policy.sig; do
    mcopy -o -i esp.img "oldest/$file" "::/approval/$file"
done
mcopy -o -i esp.img oldest/boot.efi ::/EFI/Linux/guest.efi
cryptsetup luksHeaderRestore --batch-mode --header-backup-file oldest/root.header recovery-volume.img
boot revoked-guest.log 75
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' revoked-guest.log
echo 'PASS: previous/candidate transition, post-boot handoff, finalization and obsolete authorization rejection.'
run_recovery_media recovery
EOF
