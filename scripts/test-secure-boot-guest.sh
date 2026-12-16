#!/usr/bin/env bash
# Offline Secure Boot guest lifecycle exercising prospective UKI measurement,
# close-gated TPM anchor extension via virtio-serial writer authority,
# transactional staged approvals, negative paths, and independent recovery.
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
: "${OMAFAZE_COORDINATOR_HELPER:?Path to omafaze-coordinator built with the guest-coordinator feature}"

guest_tools=$(realpath -e -- "$OMAFAZE_GUEST_TOOLS")
tpm_tools=$(realpath -e -- "$OMAFAZE_SWTPM_BUNDLE")
pefile=$(realpath -e -- "$OMAFAZE_PEFILE_SITE")
kernel=$(realpath -e -- "$OMAFAZE_GUEST_KERNEL")
helper=$(realpath -e -- "$OMAFAZE_INITRAMFS_HELPER")
coordinator=$(realpath -e -- "$OMAFAZE_COORDINATOR_HELPER")
[[ "$guest_tools" == /tmp/opencode/* && "$tpm_tools" == /tmp/opencode/* && "$pefile" == /tmp/opencode/* ]]
[[ "$kernel" == /usr/lib/modules/*/vmlinuz || "$kernel" == /tmp/opencode/* ]]
[[ -f "$kernel" ]]
kernel_release=${OMAFAZE_GUEST_MODULE_RELEASE:-$(basename "$(dirname "$kernel")")}
[[ "$kernel_release" =~ ^[a-zA-Z0-9._+-]+$ && -d /usr/lib/modules/"$kernel_release" ]]
[[ -f "$helper" && -x "$helper" ]]
[[ -f "$coordinator" && -x "$coordinator" ]]
work_parent=${OMAFAZE_GUEST_WORK_PARENT:-/tmp/opencode}
if [[ "$work_parent" != /tmp/opencode ]]; then
    work_parent=$(realpath -e -- "$work_parent")
    [[ -d "$work_parent" && "$(stat -c '%u:%a' -- "$work_parent")" == "$EUID:700" ]] || {
        echo 'Guest fixture parent must be a private directory owned by the caller.' >&2
        exit 1
    }
fi
work=$(mktemp -d "$work_parent/omafaze-secure-boot.XXXXXXXX")
script_dir=$(dirname "$(realpath "$0")")
accel=${OMAFAZE_GUEST_ACCEL:-tcg}
vm_cuts=${OMAFAZE_VM_CUTS:-0}
case "$vm_cuts" in
    0|1|matrix|final-matrix) ;;
    *) echo 'Invalid OMAFAZE_VM_CUTS mode' >&2; exit 1 ;;
esac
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
    --ro-bind "$helper" /early-unlock --ro-bind "$coordinator" /coordinator \
    --ro-bind "$script_dir/test-tuple-lifecycle.py" /test_tuple_lifecycle.py \
    --ro-bind "$script_dir/guest-tuple-fixture.py" /guest-tuple-fixture.py \
    --ro-bind "$script_dir/guest-recovery-init.sh" /guest-recovery-init.sh \
    --chdir /fixture --setenv HOME /fixture --setenv TMPDIR /fixture \
    --setenv PATH /guest-tools/usr/bin:/tpm-tools/usr/bin:/usr/bin \
    --setenv LD_LIBRARY_PATH /guest-tools/usr/lib:/tpm-tools/usr/lib:/tpm-tools/usr/lib/swtpm \
    --setenv PYTHONPATH /pefile --setenv FIXTURE_KERNEL_RELEASE "$kernel_release" \
    --setenv FIXTURE_ACCEL "$accel" \
    --setenv FIXTURE_VM_CUTS "$vm_cuts" \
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
copy_guest_binary /coordinator /bin/omafaze-coordinator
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
truncate -s 256M esp.img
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
grant_pid=
stop_fixture_process() {
    local pid=$1 label=$2 attempt
    kill "$pid" 2>/dev/null || true
    for ((attempt=0; attempt<100; attempt++)); do
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid" 2>/dev/null || true
            return 0
        fi
        sleep .05
    done
    echo "Fixture $label process did not stop" >&2
    return 1
}
stop_background() {
    if [[ -n "$grant_pid" ]]; then
        stop_fixture_process "$grant_pid" grant-authority
        grant_pid=
    fi
    if [[ -n "$tpm_pid" ]]; then
        stop_fixture_process "$tpm_pid" swtpm
        tpm_pid=
        if [[ -e /fixture/tpm.ctrl ]]; then
            echo "Simulator control socket remained after shutdown" >&2
            return 1
        fi
    fi
    rm -f /fixture/grant.sock /fixture/grant.ready
}
trap stop_background EXIT

boot() {
    local status=0
    local -a root_disk=()
    local -a tpm_args=()
    local -a grant_args=()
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
    if [[ -n ${GRANT_MODE:-} ]]; then
        rm -f /fixture/grant.sock
        local -a extra_args=()
        if [[ "$GRANT_MODE" == "expire-first" ]]; then
            extra_args=(--expire-first)
        fi
        PYTHONDONTWRITEBYTECODE=1 python3 -u /guest-tuple-fixture.py serve-grants /fixture/grant.sock "${extra_args[@]}" >>grant.log 2>&1 &
        grant_pid=$!
        for ((i=0; i<100; i++)); do
            [[ ! -f /fixture/grant.ready ]] || break
            kill -0 "$grant_pid" || return 1
            sleep .05
        done
        [[ -S /fixture/grant.sock && -O /fixture/grant.sock && -O /fixture/grant.ready ]] || return 1
        grant_args=(
            -device virtio-serial-pci
            -chardev socket,id=grant,path=/fixture/grant.sock
            -device virtserialport,chardev=grant,name=omafaze.grant,nr=1
        )
    fi
    local -a machine_opts=("q35,smm=on,accel=$FIXTURE_ACCEL")
    local -a cpu_args=()
    if [[ "$FIXTURE_ACCEL" == kvm ]]; then
        machine_opts=("q35,smm=on,accel=kvm,kernel-irqchip=split")
        cpu_args=(-cpu host)
    fi
    local -a qemu=(qemu-system-x86_64 -L /guest-tools/usr/share/qemu
        -machine "${machine_opts[@]}" "${cpu_args[@]}" -global driver=cfi.pflash01,property=secure,value=on \
        -m 768 -nodefaults -display none -nic none -monitor none -serial "file:$1" -no-reboot \
        -drive "if=pflash,unit=0,format=raw,readonly=on,file=$firmware/OVMF_CODE.secboot.4m.fd" \
        -drive if=pflash,unit=1,format=raw,file=vars.fd \
        -drive if=none,id=esp,format=raw,file=esp.img -device virtio-blk-pci,drive=esp \
        "${root_disk[@]}" \
        "${tpm_args[@]}" \
        "${grant_args[@]}")
    if [[ -n ${3:-} ]]; then
        local guest_pid wrapper marker=$3 cut_status=0
        rm -f qemu.pid
        timeout "$2" "${qemu[@]}" -pidfile qemu.pid &
        wrapper=$!
        for ((i=0; i<$2*20; i++)); do
            if [[ -s qemu.pid && -s "$1" ]] && grep -q "^OMAFAZE_ROLLOUT_CUT:$marker" "$1"; then
                read -r guest_pid <qemu.pid
                kill -KILL "$guest_pid"
                wait "$wrapper" || cut_status=$?
                stop_background
                if ((cut_status != 137)); then
                    echo "Expected QEMU SIGKILL at $marker, got exit $cut_status" >&2
                    return 1
                fi
                return 0
            fi
            kill -0 "$wrapper" 2>/dev/null || break
            sleep .05
        done
        wait "$wrapper" || true
        stop_background
        echo "Guest never reached cut boundary $marker ($1)" >&2
        if [[ -f "$1" ]]; then
            tail -n 30 -- "$1" >&2
        fi
        return 1
    fi
    timeout "$2" "${qemu[@]}" || status=$?
    stop_background
    if ((status != 0)) && [[ -f "$1" ]]; then
        tail -n 30 -- "$1" >&2
    fi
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

# Provision encrypted root volume with omafaze-coordinator stored ONLY in /newroot/bin.
release=$FIXTURE_KERNEL_RELEASE
mkdir -p ramdisk/modules
for module in dm_mod dm_crypt; do
    module_path=$(modinfo -k "$release" -n "$module")
    [[ "$module_path" == /usr/lib/modules/"$release"/* || "$module_path" == /lib/modules/"$release"/* ]]
    zstd -d -q -c "$module_path" >"ramdisk/modules/$module.ko"
done
copy_guest_binary /usr/bin/cryptsetup /bin/cryptsetup
copy_guest_binary /usr/bin/mke2fs /bin/mke2fs
truncate -s 256M recovery-volume.img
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
/bin/mke2fs -q -F -t ext4 /dev/mapper/omafaze-recovery
"$b" mkdir /newroot
"$b" mount -t ext4 /dev/mapper/omafaze-recovery /newroot
"$b" mkdir -p /newroot/bin /newroot/dev /newroot/proc /newroot/sys /newroot/run
"$b" mkdir -m 0755 -p /newroot/var /newroot/var/lib /newroot/var/lib/omafaze-disk
"$b" mkdir -m 0700 -p /newroot/var/lib/omafaze-disk/active
"$b" cp "$b" /newroot/bin/busybox
"$b" cp /bin/omafaze-disk /newroot/bin/omafaze-disk
"$b" cp /bin/omafaze-coordinator /newroot/bin/omafaze-coordinator
for library_dir in /lib /lib64 /usr; do
    if test -d "$library_dir"; then
        "$b" cp -a "$library_dir" /newroot/
    fi
done
"$b" cat >/newroot/init <<'ROOT_INIT'
#!/bin/busybox sh
set -eu
b=/bin/busybox
test -f /omafaze-root-marker
test -s /run/omafaze-disk/boot/handoff.json
test -s /run/omafaze-disk/early-unlock.ok
printf 'OMAFAZE_EARLY_UNLOCK_OK_SURVIVED_SWITCH_ROOT '
"$b" cat /run/omafaze-disk/early-unlock.ok
printf 'OMAFAZE_HANDOFF '
"$b" cat /run/omafaze-disk/boot/handoff.json
printf '\n'
"$b" mkdir -p /esp
"$b" mount -o remount,rw /esp

find_grant_device() {
    for port in /sys/class/virtio-ports/vport*; do
        test -e "$port/name" || continue
        if test "$("$b" cat "$port/name")" = "omafaze.grant"; then
            dev="/dev/$("$b" basename "$port")"
            test -c "$dev" || continue
            printf '%s\n' "$dev"
            return 0
        fi
    done
    return 1
}

if test -f /esp/rollout-cut; then
    OMAFAZE_ROLLOUT_CUT=$("$b" cat /esp/rollout-cut)
    export OMAFAZE_ROLLOUT_CUT
fi
if test -f /esp/process-cut; then
    grant_dev=$(find_grant_device)
    /bin/omafaze-coordinator stage --bundle-dir /esp/staged
    OMAFAZE_ROLLOUT_CUT=before-grant /bin/omafaze-coordinator reconcile \
        --grant-device "$grant_dev" --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval \
        >/coord.out 2>/coord.err &
    coord_pid=$!
    for attempt in $("$b" seq 1 60); do
        "$b" grep -q '^OMAFAZE_ROLLOUT_CUT:before-grant' /coord.err && break
        "$b" kill -0 "$coord_pid" || break
        "$b" sleep 1
    done
    if ! "$b" grep -q '^OMAFAZE_ROLLOUT_CUT:before-grant' /coord.err; then
        "$b" cat /coord.err
        echo "Coordinator did not reach before-grant"
        exit 1
    fi
    if /bin/omafaze-coordinator reconcile --grant-device "$grant_dev" \
        --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval; then
        echo "Concurrent coordinator unexpectedly succeeded"
        exit 1
    fi
    "$b" kill -KILL "$coord_pid"
    wait "$coord_pid" && exit 1
    /bin/omafaze-disk rollout-status | "$b" grep -q '"anchor_position": "predecessor"'
    printf 'OMAFAZE_COORDINATOR_KILLED_BEFORE_GRANT\n'
    "$b" umount /esp
    "$b" poweroff -f
fi
if test -f /esp/boot-only; then
    :
elif test -f /esp/uncertain-preparation; then
    if /bin/omafaze-coordinator reconcile --grant-device /dev/omafaze-grant-unavailable \
        --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval >/coord.err 2>&1; then
        echo "Uncertain ESP preparation unexpectedly resumed"
        exit 1
    fi
    "$b" grep -q 'Unresolved ESP preparation' /coord.err
    expected=$("$b" cat /esp/uncertain-preparation)
    /bin/omafaze-disk rollout-status | "$b" grep -q "\"anchor_position\": \"$expected\""
    printf 'OMAFAZE_UNCERTAIN_PREPARATION_BLOCKED\n'
elif test -f /esp/staged/intent.json; then
    grant_dev=$(find_grant_device || printf '/dev/omafaze-grant-unavailable')
    if ! test -f /var/lib/omafaze-disk/active/phase.json; then
        printf 'OMAFAZE_FIXTURE_STAGING\n'
        /bin/omafaze-coordinator stage --bundle-dir /esp/staged
    fi
    if test -f /esp/staged/test-expire; then
        if /bin/omafaze-coordinator reconcile --grant-device "$grant_dev" \
            --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval >/coord.err 2>&1; then
            echo "Expired grant unexpectedly succeeded"
            "$b" umount /esp
            "$b" poweroff -f
        fi
        # PolicySigned reports the format-one TPM_RC_EXPIRED with parameter 4.
        if ! "$b" grep -Eiq '0x000004e3|TPM_RC_EXPIRED' /coord.err; then
            "$b" cat /coord.err
            echo "The first grant did not fail with TPM_RC_EXPIRED"
            exit 1
        fi
        /bin/omafaze-disk rollout-status | "$b" grep -q '"anchor_position": "predecessor"'
        printf 'OMAFAZE_EXPIRED_GRANT_REJECTED\n'
    fi
    if test -f /esp/staged/test-publish-fault; then
        if "$b" dd if=/dev/zero of=/esp/test-fill bs=1048576 count=512 2>/dev/null; then
            echo "Test did not fill the disposable ESP"
            exit 1
        fi
        if /bin/omafaze-coordinator reconcile --grant-device "$grant_dev" \
            --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval >/coord.err 2>&1; then
            echo "Full ESP unexpectedly permitted an extend"
            exit 1
        fi
        /bin/omafaze-disk rollout-status | "$b" grep -q '"anchor_position": "predecessor"'
        printf 'OMAFAZE_FULL_ESP_BEFORE_EXTEND\n'
        "$b" rm /esp/test-fill
        "$b" mount -o remount,ro /esp
        if /bin/omafaze-coordinator reconcile --grant-device "$grant_dev" \
            --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval >/coord.err 2>&1; then
            echo "Read-only ESP publish unexpectedly succeeded"
            "$b" umount /esp
            "$b" poweroff -f
        fi
        /bin/omafaze-disk rollout-status | "$b" grep -q '"anchor_position": "predecessor"'
        printf 'OMAFAZE_READ_ONLY_BEFORE_EXTEND\n'
        "$b" mount -o remount,rw /esp
        "$b" rm -f /esp/staged/test-publish-fault
        # Reopen and reconcile after the ESP becomes writable.
        out=$(/bin/omafaze-coordinator reconcile --grant-device "$grant_dev" \
            --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval)
        test "$out" = "AWAITING_CANDIDATE_BOOT"
        printf 'OMAFAZE_RECONCILED_AFTER_PUBLISH_FAILURE\n'
    else
        out=$(/bin/omafaze-coordinator reconcile --grant-device "$grant_dev" \
            --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval)
        test "$out" = "AWAITING_CANDIDATE_BOOT"
    fi
    # Same-boot finalization must stay blocked at AWAITING_CANDIDATE_BOOT.
    out2=$(/bin/omafaze-coordinator reconcile --grant-device "$grant_dev" \
        --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval)
    test "$out2" = "AWAITING_CANDIDATE_BOOT"
    printf 'OMAFAZE_TRANSITION_COMMITTED\n'
elif test -f /var/lib/omafaze-disk/active/phase.json; then
    grant_dev=$(find_grant_device || printf '/dev/omafaze-grant-unavailable')
    if test -f /esp/fallback-check; then
        # Fallback boot into old UKI during AwaitingBoot: rollout-status --check-handoff must fail,
        # and coordinator must refuse finalization.
        if /bin/omafaze-disk rollout-status --check-handoff >/dev/null 2>&1; then
            echo "Fallback boot unexpectedly matched candidate handoff"
            "$b" umount /esp
            "$b" poweroff -f
        fi
        out=$(/bin/omafaze-coordinator reconcile --grant-device "$grant_dev" \
            --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval)
        test "$out" = "AWAITING_CANDIDATE_BOOT"
        printf 'OMAFAZE_FALLBACK_REFUSED_FINALIZATION\n'
    else
        if /bin/omafaze-disk rollout-status | "$b" grep -q '"anchor_position": "final"'; then
            printf 'OMAFAZE_RESUMED_FINAL_ANCHOR\n'
        else
            /bin/omafaze-disk rollout-status --check-handoff
        fi
        out=$(/bin/omafaze-coordinator reconcile --grant-device "$grant_dev" \
            --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval)
        test "$out" = "COMPLETE"
        /bin/omafaze-coordinator clear-complete --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval
        printf 'OMAFAZE_FINALIZATION_COMPLETE\n'
    fi
fi

"$b" sync
"$b" umount /esp
printf 'BOOT_ID %s\n' "$("$b" cat /proc/sys/kernel/random/boot_id)"
printf 'OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF\n'
"$b" poweroff -f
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
    # 512M: the provision/recovery UKIs (ramdisk with coordinator
    # and libraries) outgrew the historical 128M ESP image.
    truncate -s 512M "$purpose-esp.img"
    if ! mkfs.fat -F32 "$purpose-esp.img"; then
        echo "MKFS_FAT_FAILED purpose=$purpose cwd=$(pwd)" >&2
        df -h . >&2 2>&1 | head -3
        stat "$purpose-esp.img" >&2 2>&1
        return 1
    fi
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
    "-machine",
    f"q35,smm=on,accel={accel},kernel-irqchip=split" if accel == "kvm" else f"q35,smm=on,accel={accel}",
    *(["-cpu", "host"] if accel == "kvm" else []),
    "-global", "driver=cfi.pflash01,property=secure,value=on",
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

# Remove coordinator and recovery tools from the UKI initramfs before enrollment.
rm -- ramdisk/bin/cryptsetup ramdisk/bin/omafaze-coordinator ramdisk/recovery.uuid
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
"$b" mount --bind /esp/approval /run/omafaze-disk/approval
if test -c /dev/tpmrm0; then
    /bin/tpm2 pcrread -T device:/dev/tpmrm0 sha256:4,7,11,12 |
        "$b" awk '/0x/ {sub(":", "", $1); print "GUEST_PCR_" $1 " " $NF}'
else
    printf 'OMAFAZE_GUEST_HAS_NO_TPM\n'
fi
if /bin/omafaze-disk early-unlock >/error 2>&1; then
    test -b /dev/mapper/omafaze-root
    test -s /run/omafaze-disk/boot/handoff.json
    # Mirror the production hook: success evidence is emitted only
    # after early-unlock succeeds and the mapper exists, before
    # switch-root. The /run copy must survive the BusyBox
    # switch-root boundary (ROOT_INIT asserts it post-switch).
    printf 'OMAFAZE_EARLY_UNLOCK_OK mapper=/dev/mapper/omafaze-root\n' >/dev/console
    printf 'OMAFAZE_EARLY_UNLOCK_OK mapper=/dev/mapper/omafaze-root\n' > /run/omafaze-disk/early-unlock.ok
    "$b" mkdir /newroot
    "$b" mount -t ext4 /dev/mapper/omafaze-root /newroot
    "$b" mkdir -p /newroot/esp
    for mountpoint in dev proc sys run esp; do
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
entry_name() {
    digest=$(sha256sum "$1")
    printf 'omafaze-%s.efi\n' "${digest%% *}"
}
select_entry() {
    printf 'default %s\ntimeout 0\neditor no\n' "$1" >loader.conf
    mcopy -o -i esp.img loader.conf ::/loader/loader.conf
}
vm_cut() {
    printf '%s\n' "$2" >cut.tmp
    mcopy -o -i esp.img cut.tmp ::/rollout-cut
    GRANT_MODE=${3-normal} boot "$1" 120 "$2"
    mdel -i esp.img ::/rollout-cut
}
grant_count() {
    awk '/^FIXTURE_GRANT_REQUEST / {n++} END {print n+0}' grant.log
}
verify_normal_boot() {
    local marker=boot-only
    if [[ -n ${4:-} ]]; then
        marker=uncertain-preparation
        printf '%s\n' "$4" >flag.tmp
    else
        : >flag.tmp
    fi
    mcopy -o -i esp.img flag.tmp "::/$marker"
    GRANT_MODE= boot "$1" 75
    grep -q '^OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF' "$1"
    grep -qE $'^OMAFAZE_EARLY_UNLOCK_OK mapper=/dev/mapper/omafaze-root\r?$' "$1"
    grep -qE $'^OMAFAZE_EARLY_UNLOCK_OK_SURVIVED_SWITCH_ROOT OMAFAZE_EARLY_UNLOCK_OK mapper=/dev/mapper/omafaze-root\r?$' "$1"
    if [[ "$marker" == uncertain-preparation ]]; then
        grep -q '^OMAFAZE_UNCERTAIN_PREPARATION_BLOCKED' "$1"
    fi
    python3 - "$1" "$2" "$3" <<'PY'
import json
import sys
from pathlib import Path

log, anchor, tuple_path = map(Path, sys.argv[1:])
prefix = "OMAFAZE_HANDOFF "
handoffs = [json.loads(line[len(prefix):]) for line in log.read_text().splitlines()
            if line.startswith(prefix)]
assert len(handoffs) == 1, "Missing or ambiguous boot handoff"
handoff = handoffs[0]
assert bytes(handoff["unlock_anchor"]["value"]) == anchor.read_bytes(), "Wrong live NV generation"
assert [bytes(v).hex() for v in handoff["unlock_tuple"]["values"]] == json.loads(tuple_path.read_text()), "Wrong boot tuple"
PY
    mdel -i esp.img "::/$marker"
}
pre_advance_cut_matrix() {
    local epoch_label=$1 point anchor tuple position uncertain before after delta
    shift
    if [[ "$epoch_label" == transition-* ]]; then
        anchor=approval.anchor
        tuple=enrolled.tuple.json
        position=predecessor
    else
        anchor=transition.value
        tuple=candidate.tuple.json
        position=transition
    fi
    for point in "$@"; do
        # Restore only the two disks between pre-advance trials. The next
        # operation must still observe the expected live TPM predecessor.
        cp --sparse=always esp.img cut-matrix.esp
        cp --sparse=always "$ROOT_IMAGE" cut-matrix.root
        before=$(grant_count)
        vm_cut "cut-$epoch_label-$point.log" "$point"
        after=$(grant_count)
        delta=0
        if [[ "$point" == after-grant || "$point" == before-nv-submit ]]; then
            delta=1
        fi
        test "$((after-before))" -eq "$delta"
        uncertain=
        if [[ "$point" == esp-* || "$point" == after-candidate-entry ]]; then
            uncertain=$position
        fi
        verify_normal_boot "reboot-$epoch_label-$point.log" "$anchor" "$tuple" "$uncertain"
        mv cut-matrix.esp esp.img
        mv cut-matrix.root "$ROOT_IMAGE"
    done
}
previous_entry=$(entry_name enrolled.efi)
oldest_entry=$previous_entry
mcopy -i esp.img enrolled.efi "::/EFI/Linux/$previous_entry"
select_entry "$previous_entry"
mdel -i esp.img ::/EFI/Linux/guest.efi
ROOT_IMAGE=recovery-volume.img

# Compute prospective approval from final signed UKI bytes (zero unapproved observation boot!).
PYTHONDONTWRITEBYTECODE=1 python3 /guest-tuple-fixture.py approve-initial
mmd -i esp.img ::/approval
initial_approval=$(python3 -c 'from pathlib import Path; print(Path("approval.anchor").read_bytes().hex())').bundle
mcopy -i esp.img approval.bundle "::/approval/$initial_approval"
boot unlocked.log 75
grep -q '^OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF' unlocked.log
mkdir oldest
cp approval.bundle oldest/
cp enrolled.efi oldest/boot.efi
cryptsetup luksHeaderBackup --header-backup-file oldest/root.header recovery-volume.img
python3 - <<'PY'
import base64, json
from pathlib import Path
b = json.loads(Path("approval.bundle").read_text())
raw = base64.b64decode(b["approval_json_b64"]) + b" "
b["approval_json_b64"] = base64.b64encode(raw).decode("ascii")
Path("approval.bundle").write_text(json.dumps(b))
PY
mcopy -o -i esp.img approval.bundle "::/approval/$initial_approval"
boot rejected-approval.log 75
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' rejected-approval.log
cp oldest/approval.bundle approval.bundle
mcopy -o -i esp.img approval.bundle "::/approval/$initial_approval"
echo 'PASS: prospective signed UKI activated LUKS2 on first authorized boot, then rejected tampered approvals.'

for epoch in 2 3; do
    ukify build --config=ukify.conf --linux=/kernel --initrd=enrolled.initrd \
        --cmdline="console=ttyS0 quiet panic=1 omafaze_fixture_generation=$epoch" --os-release='ID=omafaze-candidate' \
        --output=candidate.efi --signtool=sbsign --secureboot-private-key=guest.key \
        --secureboot-certificate=guest.crt --no-sign-kernel
    sbverify --cert guest.crt candidate.efi
    candidate_entry=$(entry_name candidate.efi)

    # Stage transactional rollout bundle from prospective final UKI bytes (never booting candidate unapproved).
    rm -rf staged_bundle
    PYTHONDONTWRITEBYTECODE=1 python3 /guest-tuple-fixture.py stage-bundle staged_bundle
    mmd -i esp.img ::/staged
    for f in staged_bundle/*; do
        mcopy -o -i esp.img "$f" "::/staged/$(basename "$f")"
    done
    if [[ "$epoch" == 2 ]]; then
        : >flag.tmp
        mcopy -o -i esp.img flag.tmp ::/staged/test-expire
        GRANT_MODE=expire-first boot "transition-$epoch.log" 120
        grep -q '^OMAFAZE_EXPIRED_GRANT_REJECTED' "transition-$epoch.log"
    elif [[ "$FIXTURE_VM_CUTS" != 0 ]]; then
        if [[ "$FIXTURE_VM_CUTS" == matrix ]]; then
            pre_advance_cut_matrix "transition-$epoch" \
                before-stage-verification before-journal after-journal after-stage-verification \
                esp-before-create esp-after-create esp-before-temp-sync esp-after-temp-sync \
                esp-before-rename esp-after-rename esp-before-directory-sync \
                esp-after-directory-sync esp-after-readback after-candidate-entry \
                before-grant after-grant before-nv-submit
            # Install only the exact candidate bytes so that the common
            # publication hooks now stop on the transition approval files.
            mcopy -i esp.img candidate.efi "::/EFI/Linux/$candidate_entry"
            pre_advance_cut_matrix "transition-approval-$epoch" \
                esp-before-create esp-after-create esp-before-temp-sync esp-after-temp-sync \
                esp-before-rename esp-after-rename esp-before-directory-sync \
                esp-after-directory-sync esp-after-readback
            mdel -i esp.img "::/EFI/Linux/$candidate_entry"
        fi
        # Roll back both disposable disks to an exact pre-preparation copy
        # after checking the unresolved marker. Never copy or restore state/.
        cp --sparse=always esp.img before-preparation.esp
        cp --sparse=always "$ROOT_IMAGE" before-preparation.root
        vm_cut "cut-esp-rename-$epoch.log" esp-after-rename
        verify_normal_boot "uncertain-preparation-$epoch.log" approval.anchor enrolled.tuple.json predecessor
        mv before-preparation.esp esp.img
        mv before-preparation.root "$ROOT_IMAGE"
        : >flag.tmp
        mcopy -o -i esp.img flag.tmp ::/process-cut
        GRANT_MODE=normal boot "process-cut-$epoch.log" 120
        grep -q '^OMAFAZE_COORDINATOR_KILLED_BEFORE_GRANT' "process-cut-$epoch.log"
        mdel -i esp.img ::/process-cut
        verify_normal_boot "reboot-after-process-cut-$epoch.log" approval.anchor enrolled.tuple.json
        vm_cut "cut-before-transition-$epoch.log" after-transition-approval
        select_entry "$candidate_entry"
        GRANT_MODE= boot "future-approval-rejected-$epoch.log" 75
        grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' "future-approval-rejected-$epoch.log"
        select_entry "$previous_entry"
        verify_normal_boot "reboot-before-transition-$epoch.log" approval.anchor enrolled.tuple.json
        vm_cut "cut-after-transition-$epoch.log" after-nv-response
        grants_after_cut=$(grant_count)
        verify_normal_boot "reboot-after-transition-$epoch.log" transition.value enrolled.tuple.json
        GRANT_MODE= boot "transition-$epoch.log" 120
        test "$(grant_count)" = "$grants_after_cut"
    else
        : >flag.tmp
        mcopy -o -i esp.img flag.tmp ::/staged/test-publish-fault
        GRANT_MODE=normal boot "transition-$epoch.log" 240
        grep -q '^OMAFAZE_READ_ONLY_BEFORE_EXTEND' "transition-$epoch.log"
        grep -q '^OMAFAZE_FULL_ESP_BEFORE_EXTEND' "transition-$epoch.log"
        grep -q '^OMAFAZE_RECONCILED_AFTER_PUBLISH_FAILURE' "transition-$epoch.log"
    fi
    grep -q '^OMAFAZE_TRANSITION_COMMITTED' "transition-$epoch.log"
    mdeltree -i esp.img ::/staged

    if [[ "$epoch" == 2 ]]; then
        # Verify fallback boot of old UKI during AwaitingBoot still unlocks old UKI,
        # passes handoff mismatch check, and refuses finalization.
        select_entry "$previous_entry"
        : >flag.tmp
        mcopy -o -i esp.img flag.tmp ::/fallback-check
        GRANT_MODE=normal boot previous-during-transition.log 75
        grep -q '^OMAFAZE_FALLBACK_REFUSED_FINALIZATION' previous-during-transition.log
        grep -q '^OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF' previous-during-transition.log
        mdel -i esp.img ::/fallback-check
    fi

    # Boot candidate UKI -> verify live closed handoff -> close-gated finalization inside guest!
    select_entry "$candidate_entry"
    if [[ "$FIXTURE_VM_CUTS" != 0 && "$epoch" == 3 ]]; then
        if [[ "$FIXTURE_VM_CUTS" == matrix || "$FIXTURE_VM_CUTS" == final-matrix ]]; then
            pre_advance_cut_matrix "final-$epoch" \
                before-journal after-journal esp-before-create esp-after-create \
                esp-before-temp-sync esp-after-temp-sync esp-before-rename esp-after-rename \
                esp-before-directory-sync esp-after-directory-sync esp-after-readback \
                before-grant after-grant before-nv-submit
        fi
        vm_cut "cut-before-final-$epoch.log" after-final-approval
        verify_normal_boot "reboot-before-final-$epoch.log" transition.value candidate.tuple.json
        vm_cut "cut-after-final-$epoch.log" after-nv-response
        grants_after_cut=$(grant_count)
        verify_normal_boot "reboot-after-final-$epoch.log" final.value candidate.tuple.json
        GRANT_MODE= boot "candidate-$epoch.log" 120
        test "$(grant_count)" = "$grants_after_cut"
        grep -q '^OMAFAZE_RESUMED_FINAL_ANCHOR' "candidate-$epoch.log"
        grep -q '^OMAFAZE_FINALIZATION_COMPLETE' "candidate-$epoch.log"
        grep -q '^OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF' "candidate-$epoch.log"
    elif [[ "$FIXTURE_VM_CUTS" != 0 ]]; then
        vm_cut "candidate-$epoch.log" after-cleanup-journal
        grep -q '"handoff_consistent": true' "candidate-$epoch.log"
        GRANT_MODE= boot "reboot-after-cleanup-$epoch.log" 75
        grep -q '^OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF' "reboot-after-cleanup-$epoch.log"
    else
        GRANT_MODE=normal boot "candidate-$epoch.log" 120
        grep -q '"handoff_consistent": true' "candidate-$epoch.log"
        grep -q '^OMAFAZE_FINALIZATION_COMPLETE' "candidate-$epoch.log"
        grep -q '^OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF' "candidate-$epoch.log"
    fi
    GRANT_MODE=

    # Reboot candidate with final candidate-only approval.
    boot "final-guest-$epoch.log" 75
    grep -q '^OMAFAZE_TPM_ROOT_UNLOCK_AND_HANDOFF' "final-guest-$epoch.log"
    mv candidate.efi enrolled.efi
    previous_entry=$candidate_entry
    cp "final-guest-$epoch.log" unlocked.log
    PYTHONDONTWRITEBYTECODE=1 python3 /guest-tuple-fixture.py advance-epoch
done

# Real attached ESP sidecar rejections (global credentials, UKI-specific credential, global extension).
# Global credentials added AFTER preparation are unauthorized: the
# extracted archive no longer matches the authorized PCR 12, so
# early-unlock fails closed with the PCR12-mismatch diagnostic
# (credentials present at preparation and measured into the
# authorized tuple are accepted; see test-g3-enrolled-boot.sh).
mmd -i esp.img ::/loader/credentials ::/loader/extensions "::/EFI/Linux/$previous_entry.extra.d"
printf 'disposable guest companion resource\n' >guest-extra.cred
mcopy -i esp.img guest-extra.cred ::/loader/credentials/
boot unexpected-global-cred.log 75
grep -qE 'Global credential archive does not match authorized PCR12|code=global-credentials-pcr12-mismatch|code=approval-tuple-mismatch|Observed PCR tuple matches neither' unexpected-global-cred.log
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' unexpected-global-cred.log
mdel -i esp.img ::/loader/credentials/guest-extra.cred

mcopy -i esp.img guest-extra.cred "::/EFI/Linux/$previous_entry.extra.d/sidecar.cred"
boot unexpected-uki-cred.log 75
grep -q 'Unexpected UKI companion resource' unexpected-uki-cred.log
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' unexpected-uki-cred.log
mdel -i esp.img "::/EFI/Linux/$previous_entry.extra.d/sidecar.cred"

printf 'disposable extension sidecar\n' >guest-extra.raw
mcopy -i esp.img guest-extra.raw ::/loader/extensions/sidecar.raw
boot unexpected-global-ext.log 75
grep -q 'Unexpected UKI companion resource' unexpected-global-ext.log
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' unexpected-global-ext.log
mdel -i esp.img ::/loader/extensions/sidecar.raw

TPM_OFF=1 boot missing-tpm.log 75
grep -q '^OMAFAZE_GUEST_HAS_NO_TPM' missing-tpm.log
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' missing-tpm.log

mcopy -o -i esp.img oldest/approval.bundle "::/approval/$initial_approval"
mcopy -o -i esp.img oldest/boot.efi "::/EFI/Linux/$oldest_entry"
select_entry "$oldest_entry"
cryptsetup luksHeaderRestore --batch-mode --header-backup-file oldest/root.header recovery-volume.img
boot revoked-guest.log 75
grep -q '^OMAFAZE_TPM_UNLOCK_FAILED_WITHOUT_PROMPT' revoked-guest.log
echo 'PASS: prospective approvals, close-gated guest writer, clock/publish faults, sidecars, and rollback rejection verified.'
run_recovery_media recovery
EOF
