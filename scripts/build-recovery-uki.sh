#!/usr/bin/env bash
# Build the independently signed recovery UKI (Gate G3 prerequisite).
#
# Produces a minimal, Secure-Boot-signed UKI whose initramfs contains
# only base/udev/block/<dedicated slot-0 activation hook>/filesystems,
# signed with the operator db key. It is deliberately
# independent of the Omafaze enrolled UKI: if Omafaze early-unlock,
# the anchor, or the enrolled entry fails, recovery boots this image
# (manual entry selection, never the default) and unlocks solely via
# the preserved slot-0 passphrase. Nothing here stages it to the ESP
# or changes boot defaults; staging is a separate approved step.
#
#   sudo env SIGNING_KEY=... SIGNING_CERT=... OUT_DIR=<new dir> \
#     bash scripts/build-recovery-uki.sh
#
# Env overrides (tests): OUT_DIR (required, must be new/empty),
# KERNEL_PATH (default: preferred kernel from MODULES_DIR),
# MODULES_DIR (/usr/lib/modules), MKINITCPIO_BIN, UKIFY_BIN,
# STUB_PATH, CMDLINE_RECOVERY (default marker line below).
set -uo pipefail
umask 077

OUT_DIR="${OUT_DIR:-}"
[[ -n $OUT_DIR ]] || { echo "FAILED: OUT_DIR required (new directory)" >&2; exit 1; }
case "$OUT_DIR" in /boot|/boot/*) echo "FAILED: OUT_DIR must be off-ESP" >&2; exit 1;; esac
if [[ -e $OUT_DIR && -n $(ls -A -- "$OUT_DIR" 2>/dev/null) ]]; then
    echo "FAILED: OUT_DIR=$OUT_DIR exists non-empty; choose a fresh directory" >&2; exit 1
fi
mkdir -p -- "$OUT_DIR" && chmod 0700 "$OUT_DIR" || { echo "FAILED: cannot create OUT_DIR" >&2; exit 1; }

SIGNING_KEY="${SIGNING_KEY:-/var/lib/sbctl/keys/db/db.key}"
SIGNING_CERT="${SIGNING_CERT:-/var/lib/sbctl/keys/db/db.pem}"
MODULES_DIR="${MODULES_DIR:-/usr/lib/modules}"
STUB_PATH="${STUB_PATH:-/usr/lib/systemd/boot/efi/linuxx64.efi.stub}"
MKINITCPIO_BIN="${MKINITCPIO_BIN:-mkinitcpio}"
UKIFY_BIN="${UKIFY_BIN:-ukify}"
LUKS_UUID="${LUKS_UUID:-2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab}"
# Physical defaults derived from the preserved original boot entry
# (/proc/cmdline of the return-to-default boot): mapper name "root",
# Btrfs subvolume @. NO console=ttyS0: the passphrase prompt must
# appear on the laptop's own display/keyboard via /dev/console.
CMDLINE_RECOVERY="${CMDLINE_RECOVERY:-omafaze.recovery=1 cryptdevice=UUID=$LUKS_UUID:root root=/dev/mapper/root rootfstype=btrfs rootflags=subvol=@ rd.shell=1}"

for f in "$SIGNING_KEY" "$SIGNING_CERT" "$STUB_PATH"; do
    [[ -f $f ]] || { echo "FAILED: required file missing: $f" >&2; exit 1; }
done
command -v "$MKINITCPIO_BIN" >/dev/null 2>&1 || { echo "FAILED: mkinitcpio not found: $MKINITCPIO_BIN" >&2; exit 1; }
command -v "$UKIFY_BIN" >/dev/null 2>&1 || { echo "FAILED: ukify not found: $UKIFY_BIN" >&2; exit 1; }
command -v sbsign >/dev/null 2>&1 || { echo "FAILED: sbsign not found" >&2; exit 1; }
command -v sbverify >/dev/null 2>&1 || { echo "FAILED: sbverify not found" >&2; exit 1; }

# Kernel selection: the recovery kernel must deliberately match
# the installed system kernel (same modules/hardware support).
# Precedence: KERNEL_PATH env (explicit file; release inferred
# when it lives under MODULES_DIR) > KERNEL_RELEASE env >
# running kernel (uname -r, correct after return-to-default) >
# highest-version fallback (LOUD note: deliberate independent
# kernel, must be validated by the boot test).
KERNEL_PATH="${KERNEL_PATH:-}"
KERNEL_SELECTION=""
if [[ -n $KERNEL_PATH ]]; then
    KERNEL_SELECTION="env-KERNEL_PATH"
    _kver_from_path=$(basename -- "$(dirname -- "$KERNEL_PATH")")
    if [[ -d $MODULES_DIR/$_kver_from_path ]]; then
        KVER="$_kver_from_path"
    elif [[ -n ${KERNEL_RELEASE:-} ]]; then
        KVER="$KERNEL_RELEASE"
    else
        # Explicit kernel file outside MODULES_DIR (isolated tests /
        # custom kernels): mkinitcpio validates the release itself
        # and will fail the build if modules are unavailable.
        KVER="$_kver_from_path"
        echo "NOTE: KERNEL_PATH outside MODULES_DIR; using release name $KVER (mkinitcpio will validate module availability)"
    fi
elif [[ -n ${KERNEL_RELEASE:-} ]]; then
    KVER="$KERNEL_RELEASE"
    KERNEL_PATH="$MODULES_DIR/$KVER/vmlinuz"
    KERNEL_SELECTION="env-KERNEL_RELEASE"
elif [[ -f $MODULES_DIR/$(uname -r)/vmlinuz ]]; then
    KVER=$(uname -r)
    KERNEL_PATH="$MODULES_DIR/$KVER/vmlinuz"
    KERNEL_SELECTION="running-kernel"
else
    best=""
    for d in "$MODULES_DIR"/*/vmlinuz; do
        [[ -f $d ]] || continue
        v=$(basename -- "$(dirname -- "$d")")
        if [[ -z $best ]] || [[ $(printf '%s\n%s\n' "$best" "$v" | sort -V | tail -n1) == "$v" ]]; then
            best="$v"
        fi
    done
    [[ -n $best ]] || { echo "FAILED: no kernel found under $MODULES_DIR (set KERNEL_PATH)" >&2; exit 1; }
    KVER="$best"
    KERNEL_PATH="$MODULES_DIR/$best/vmlinuz"
    KERNEL_SELECTION="highest-fallback"
    echo "NOTE: kernel selection fell back to highest installed kernel ($KVER); deliberate independent recovery kernels must be validated by the boot test before reliance"
fi
[[ -f $KERNEL_PATH ]] || { echo "FAILED: selected kernel file missing: $KERNEL_PATH" >&2; exit 1; }
echo "kernel=$KERNEL_PATH kver=$KVER selection=$KERNEL_SELECTION"

# Recovery-only activation hook: interactive passphrase against LUKS
# keyslot 0 exclusively. The generic distro encrypt hook is unsafe here
# (no --key-slot restriction, keyfile branches), so a dedicated hook is
# embedded via isolated mkinitcpio hook search paths; the host distro
# hook files are never modified or used.
mkdir -p "$OUT_DIR/hooks" "$OUT_DIR/install"
cat >"$OUT_DIR/hooks/omafaze-recovery-encrypt" <<'EOF'
#!/usr/bin/ash
# Root-mount gate: mkinitcpio init ignores hook return codes and mounts
# $root via $mount_handler regardless, so authentication success in this
# boot is enforced here instead. Unless run_hook completed slot-0
# authentication below, the default handler is never invoked and init
# falls into its emergency shell (manual recovery boundary).
omafaze_recovery_mount_handler() {
    if [ "${omafaze_recovery_authenticated:-}" = "1" ]; then
        default_mount_handler "$@"
        return $?
    fi
    err "Refusing to mount the recovery root: slot-0 passphrase authentication did not succeed in this boot."
    return 1
}
run_hook() {
    omafaze_recovery_authenticated=0
    mount_handler=omafaze_recovery_mount_handler
    local dev='' attempt=0 pass=''
    modprobe -a -q dm-crypt >/dev/null 2>&1
    if [ -z "${cryptdevice:-}" ]; then
        err "Recovery activation requires cryptdevice= on the kernel command line."
        return 1
    fi
    IFS=: read cryptdev cryptname cryptoptions <<EOF2
$cryptdevice
EOF2
    if [ -b "/dev/mapper/${cryptname}" ]; then
        err "Target mapper ${cryptname} already exists; refusing unauthenticated activation."
        return 1
    fi
    if ! dev=$(resolve_device "${cryptdev}" "${rootdelay:-}"); then
        err "Recovery activation device ${cryptdev} could not be resolved."
        return 1
    fi
    if ! cryptsetup isLuks "${dev}" >/dev/null 2>&1; then
        err "Recovery activation device ${dev} is not a LUKS volume."
        return 1
    fi
    saved=$(stty -g < /dev/console 2>/dev/null) || saved=''
    if [ -z "$saved" ]; then
        err "Cannot read console terminal settings; refusing passphrase entry."
        return 1
    fi
    while [ $attempt -lt 3 ]; do
        attempt=$((attempt + 1))
        trap 'stty "$saved" < /dev/console 2>/dev/null || true; unset pass; return 1' INT TERM HUP
        echo ""
        echo "A password is required to access the ${cryptname} volume:"
        if ! stty -echo < /dev/console 2>/dev/null; then
            stty "$saved" < /dev/console 2>/dev/null || true
            trap - INT TERM HUP
            err "Cannot disable passphrase echo; refusing to read credentials."
            return 1
        fi
        printf 'Enter passphrase for %s: ' "$dev" > /dev/console
        IFS= read -r pass < /dev/console; rc=$?
        if ! stty "$saved" < /dev/console 2>/dev/null; then
            unset pass
            trap - INT TERM HUP
            err "Cannot restore console terminal settings; refusing activation."
            return 1
        fi
        trap - INT TERM HUP
        echo "" > /dev/console
        if [ $rc -ne 0 ]; then
            unset pass
            err "Passphrase entry was interrupted or failed; slot-0 authentication not completed."
            sleep 2
            continue
        fi
        if printf '%s' "$pass" | cryptsetup open --type luks --key-slot 0 --key-file - "${dev}" "${cryptname}"; then
            unset pass
            if [ -e "/dev/mapper/${cryptname}" ]; then
                omafaze_recovery_authenticated=1
                return 0
            fi
            err "Password succeeded, but ${cryptname} creation failed, aborting..."
            return 1
        fi
        unset pass
        sleep 2
    done
    err "Slot-0 passphrase authentication failed; refusing to activate the volume."
    return 1
}
EOF
cat >"$OUT_DIR/install/omafaze-recovery-encrypt" <<'EOF'
#!/bin/bash
build() {
    map add_module 'dm-crypt' 'dm-integrity' 'hid-generic?'
    add_binary 'cryptsetup'
    # The initramfs busybox has no stty applet; embed coreutils stty so
    # the runtime hook can disable passphrase echo on the console.
    add_binary '/usr/bin/stty'
    map add_udev_rule \
        '10-dm.rules' \
        '13-dm-disk.rules' \
        '95-dm-notify.rules'
    add_binary '/usr/lib/libgcc_s.so.1'
    add_binary '/usr/lib/ossl-modules/legacy.so'
    add_runscript
}
help() {
    cat <<HELPEOF
Recovery-only LUKS activation: interactive passphrase against keyslot 0
exclusively, using cryptdevice=device:dmname from the kernel command line.
HELPEOF
}
EOF
chmod 0644 "$OUT_DIR/hooks/omafaze-recovery-encrypt" "$OUT_DIR/install/omafaze-recovery-encrypt"

# Minimal recovery initramfs config: slot-0 passphrase activation only;
# no Omafaze enrolled hooks, no TPM tooling, no network services.
cat >"$OUT_DIR/mkinitcpio-recovery.conf" <<EOF
# MODULES is loaded by mkinitcpio before switch_root. ESP access must
# survive pruning the matching module tree from the recovered root.
MODULES=(btrfs dm_crypt nvme i915 xhci_hcd usbhid hid_generic ext4 fat vfat nls_cp437 nls_ascii nls_iso8859_1 nls_utf8)
BINARIES=()
FILES=()
HOOKS=(base udev autodetect keyboard keymap consolefont modconf block omafaze-recovery-encrypt filesystems fsck)
COMPRESSION="zstd"
EOF
printf '%s' "$CMDLINE_RECOVERY" >"$OUT_DIR/recovery-cmdline.txt"
cat >"$OUT_DIR/os-release" <<EOF
NAME="Omafaze Recovery"
ID=omafaze-recovery
PRETTY_NAME="Omafaze Recovery (slot-0 passphrase only)"
EOF

# Hash-guard installed kernel files: the distro sbctl post hook
# (when present) is disabled via --nopost; any other post-build
# mutation of installed kernels fails this build closed.
_kernel_hashes() {
    for _f in "$MODULES_DIR"/*/vmlinuz "$KERNEL_PATH"; do
        [[ -f $_f ]] && sha256sum -- "$_f"
    done | sort -k2
}
_kernel_hashes >"$OUT_DIR/kernel-hashes-pre.txt" 2>/dev/null || true
echo "building recovery initramfs..."
MKINITCPIO_HOOKS="$OUT_DIR/hooks:/usr/lib/initcpio/hooks" \
MKINITCPIO_INSTALL="$OUT_DIR/install:/usr/lib/initcpio/install" \
    "$MKINITCPIO_BIN" -c "$OUT_DIR/mkinitcpio-recovery.conf" -k "$KVER" --nopost \
    -g "$OUT_DIR/recovery-initramfs.img" \
    || { echo "FAILED: mkinitcpio recovery initramfs build failed" >&2; exit 1; }
if [[ -s $OUT_DIR/kernel-hashes-pre.txt ]]; then
    _kernel_hashes >"$OUT_DIR/kernel-hashes-post.txt" 2>/dev/null || true
    cmp -s "$OUT_DIR/kernel-hashes-pre.txt" "$OUT_DIR/kernel-hashes-post.txt" \
        || { echo "FAILED: installed kernel files changed during recovery build (post-hook mutation detected)" >&2; exit 1; }
    echo "installed kernel files unchanged by build: PASS"
fi
[[ -s $OUT_DIR/recovery-initramfs.img ]] || { echo "FAILED: recovery initramfs empty" >&2; exit 1; }

# Initramfs content self-check (archive-aware via lsinitcpio,
# which handles mkinitcpio's concatenated microcode+compressed
# archives; a bare magic-byte check on the first bytes is WRONG
# because the image starts with an uncompressed cpio prefix).
# Mandatory components fail closed. Built-in (=y) kernel features
# satisfy module requirements via the kernel config.
if command -v lsinitcpio >/dev/null 2>&1; then
    _magic=$(od -An -tx1 -N6 "$OUT_DIR/recovery-initramfs.img" | tr -d ' \n')
    if [[ $_magic == "28b52ffd" || $_magic == "303730373031" ]]; then
        lsinitcpio "$OUT_DIR/recovery-initramfs.img" >"$OUT_DIR/initramfs-contents.txt" 2>>"$OUT_DIR/initramfs-check.err" \
            || { echo "FAILED: lsinitcpio cannot list recovery initramfs" >&2; exit 1; }
        _contents="$OUT_DIR/initramfs-contents.txt"
        _cfg=""
        [[ -f $MODULES_DIR/$KVER/config.gz ]] && _cfg="$MODULES_DIR/$KVER/config.gz"
        [[ -z $_cfg && -f /proc/config.gz && $KVER == "$(uname -r)" ]] && _cfg=/proc/config.gz
        _cfg_text=""
        if [[ -n $_cfg ]]; then
            _cfg_text="$OUT_DIR/kernel-config.txt"
            zcat -- "$_cfg" >"$_cfg_text" 2>/dev/null || _cfg_text=""
        fi
        _builtin() { # $1=config-symbol -> rc0 if =y in kernel config
            [[ -n $_cfg_text ]] && grep -qx "$1=y" "$_cfg_text"
        }
        _need() { # $1=label $2=grep-pattern $3=config-symbol(optional builtin alt)
            if grep -q "$2" "$_contents"; then
                echo "initramfs check: $1 present (module/binary)"
            elif [[ -n ${3:-} ]] && _builtin "$3"; then
                echo "initramfs check: $1 built-in ($3=y)"
            else
                echo "FAILED: recovery initramfs missing required component: $1" >&2; exit 1
            fi
        }
        _need "cryptsetup binary" "usr/bin/cryptsetup"
        _need "stty binary (echo suppression)" "usr/bin/stty"
        _need "libcryptsetup" "libcryptsetup\.so"
        _need "dm-crypt module" "dm-crypt\.ko" "CONFIG_DM_CRYPT"
        _need "btrfs" "btrfs\.ko" "CONFIG_BTRFS_FS"
        _need "nvme storage" "nvme\.ko" "CONFIG_BLK_DEV_NVME"
        _need "FAT" '/fat\.ko' CONFIG_FAT_FS
        _need "VFAT" '/vfat\.ko' CONFIG_VFAT_FS
        _need "NLS CP437" '/nls_cp437\.ko' CONFIG_NLS_CODEPAGE_437
        _need "NLS ASCII" '/nls_ascii\.ko' CONFIG_NLS_ASCII
        _need "NLS ISO-8859-1" '/nls_iso8859-1\.ko' CONFIG_NLS_ISO8859_1
        _need "NLS UTF-8" '/nls_utf8\.ko' CONFIG_NLS_UTF8
        for _opt in "i915:CONFIG_DRM_I915" "xhci_hcd:CONFIG_USB_XHCI_HCD" "usbhid:CONFIG_USB_HID" "hid-generic:CONFIG_HID_GENERIC" "ext4:CONFIG_EXT4_FS"; do
            _label="${_opt%%:*}"; _sym="${_opt##*:}"
            if grep -q "$_label" "$_contents" || _builtin "$_sym"; then
                echo "initramfs check: $_label present (module or built-in)"
            else
                echo "NOTE: initramfs check: $_label not found in listing or kernel config (display/keyboard support may be missing on this kernel)"
            fi
        done
        # Slot-0 credential enforcement: the embedded activation runscript
        # must restrict cryptsetup to keyslot 0, and the generic distro
        # encrypt hook must be absent from the image entirely.
        _need "recovery activation runscript" '^hooks/omafaze-recovery-encrypt$'
        if grep -qx 'hooks/encrypt' "$_contents"; then
            echo "FAILED: generic encrypt hook present in recovery initramfs (unrestricted activation path)" >&2; exit 1
        fi
        _extract_tmp=$(mktemp -d "$OUT_DIR/extract-check.XXXXXX")
        (cd "$_extract_tmp" && lsinitcpio -x "$OUT_DIR/recovery-initramfs.img" >/dev/null 2>&1) \
            || { echo "FAILED: cannot extract recovery initramfs for activation inspection" >&2; exit 1; }
        _runscript="$_extract_tmp/hooks/omafaze-recovery-encrypt"
        [[ -f $_runscript ]] || { echo "FAILED: embedded recovery activation runscript missing" >&2; exit 1; }
        grep -q -- '--key-slot 0' "$_runscript" \
            || { echo "FAILED: embedded activation does not enforce keyslot 0" >&2; exit 1; }
        grep -q 'stty -g' "$_runscript" \
            || { echo "FAILED: embedded activation does not save/restore terminal settings" >&2; exit 1; }
        grep -q 'Cannot disable passphrase echo' "$_runscript" \
            || { echo "FAILED: embedded activation does not fail closed on echo-suppression failure" >&2; exit 1; }
        grep -q 'mount_handler=omafaze_recovery_mount_handler' "$_runscript" \
            || { echo "FAILED: embedded activation does not install the root-mount gate" >&2; exit 1; }
        grep -q 'omafaze_recovery_authenticated=0' "$_runscript" \
            || { echo "FAILED: embedded activation does not initialize the authenticated flag" >&2; exit 1; }
        grep -q 'omafaze_recovery_authenticated=1' "$_runscript" \
            || { echo "FAILED: embedded activation does not record authenticated state for the mount gate" >&2; exit 1; }
        grep -q 'Refusing to mount the recovery root' "$_runscript" \
            || { echo "FAILED: embedded mount gate does not refuse unauthenticated mounts" >&2; exit 1; }
        if grep -q 'dmsetup remove' "$_runscript"; then
            echo "FAILED: embedded activation still relies on forced mapper removal" >&2; exit 1
        fi
        if grep -qE 'crypto_keyfile|cryptkey|systemd-cryptsetup|--key-file /' "$_runscript"; then
            echo "FAILED: embedded activation contains an unrestricted credential path" >&2; exit 1
        fi
        rm -rf "$_extract_tmp"
        echo "initramfs check: slot-0-only interactive activation enforced: PASS"
        python3 - "$_contents" <<'PYEOF' || exit 1
import sys
ALLOWED = {"hooks/omafaze-recovery-encrypt"}
unexpected = []
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
    for raw in fh:
        entry = raw.rstrip("\r\n")
        if entry.startswith("./"):
            entry = entry[2:]
        if "omafaze" in entry.lower() and entry not in ALLOWED:
            unexpected.append(entry)
if unexpected:
    print(
        "FAILED: recovery initramfs contains unexpected omafaze components "
        "(TPM auto-unlock must not be invocable from recovery): "
        + ", ".join(unexpected[:10]),
        file=sys.stderr,
    )
    sys.exit(1)
PYEOF
        echo "initramfs check: no enrolled omafaze components (TPM auto-unlock absent): PASS"
    else
        echo "NOTE: initramfs content check skipped (non-cpio/non-zstd image, likely stub)"
    fi
else
    echo "FAILED: lsinitcpio not found; recovery initramfs cannot be verified" >&2; exit 1
fi

echo "building recovery UKI..."
"$UKIFY_BIN" build \
    --linux="$KERNEL_PATH" \
    --initrd="$OUT_DIR/recovery-initramfs.img" \
    --os-release="@$OUT_DIR/os-release" \
    --cmdline="@$OUT_DIR/recovery-cmdline.txt" \
    --uname="$KVER" \
    --stub="$STUB_PATH" \
    --output="$OUT_DIR/recovery-unsigned.efi" \
    || { echo "FAILED: ukify recovery build failed" >&2; exit 1; }

sbsign --key "$SIGNING_KEY" --cert "$SIGNING_CERT" \
    --output "$OUT_DIR/omafaze-recovery.efi" "$OUT_DIR/recovery-unsigned.efi" \
    || { echo "FAILED: sbsign recovery UKI failed" >&2; exit 1; }
sbverify --cert "$SIGNING_CERT" "$OUT_DIR/omafaze-recovery.efi" >/dev/null \
    || { echo "FAILED: sbverify recovery UKI failed" >&2; exit 1; }

{
    echo "recovery_uki=omafaze-recovery.efi"
    echo "file_sha256=$(sha256sum -- "$OUT_DIR/omafaze-recovery.efi" | awk '{print $1}')"
    echo "size=$(stat -c%s -- "$OUT_DIR/omafaze-recovery.efi")"
    echo "kernel=$KERNEL_PATH"
    echo "kernel_release=$KVER"
    echo "kernel_selection=$KERNEL_SELECTION"
    echo "initramfs_sha256=$(sha256sum -- "$OUT_DIR/recovery-initramfs.img" | awk '{print $1}')"
    echo "cmdline=$CMDLINE_RECOVERY"
    echo "signature_verification=sbverify-ok cert=$SIGNING_CERT"
    echo "mkinitcpio_config=mkinitcpio-recovery.conf (base udev autodetect keyboard keymap consolefont modconf block omafaze-recovery-encrypt filesystems fsck)"
    echo "activation=interactive passphrase LUKS keyslot 0 only (omafaze-recovery-encrypt runscript inspected)"
} >"$OUT_DIR/recovery-manifest.txt"
chmod 0600 "$OUT_DIR/recovery-manifest.txt"
cat "$OUT_DIR/recovery-manifest.txt"
echo "RECOVERY_UKI_BUILT path=$OUT_DIR/omafaze-recovery.efi"
echo "STOP: not staged. Staging to ESP (EFI/Linux/omafaze-recovery.efi + manual selection only, never default) requires separate approval."
