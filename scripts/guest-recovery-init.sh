#!/bin/busybox sh
# Disposable read-only recovery image entry point. The caller must select
# independently authenticated recovery media before typing a passphrase.
set -eu
b=/bin/busybox
"$b" mount -t devtmpfs devtmpfs /dev
exec </dev/ttyS0 >/dev/ttyS0 2>&1
"$b" mount -t proc proc /proc
"$b" mount -t sysfs sysfs /sys
"$b" mkdir -p /run
"$b" mount -t tmpfs -o mode=0755 tmpfs /run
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
printf '%s' "$recovery" |
    /bin/cryptsetup open --type luks2 --readonly --key-file=- /dev/vdb omafaze-recovery
unset recovery
"$b" mkdir /newroot
"$b" mount -t ext4 -o ro,noload /dev/mapper/omafaze-recovery /newroot
test -f /newroot/omafaze-root-marker
"$b" umount /newroot
/bin/cryptsetup close omafaze-recovery
printf 'OMAFAZE_RECOVERY_UNLOCK_NO_TPM\n'
"$b" poweroff -f
