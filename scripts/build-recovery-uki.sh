#!/usr/bin/env bash
# Build the independently signed recovery UKI (Gate G3 prerequisite).
#
# Produces a minimal, Secure-Boot-signed UKI whose initramfs contains
# only base/udev/block/encrypt/filesystems hooks (slot-0 passphrase
# prompt path), signed with the operator db key. It is deliberately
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

KERNEL_PATH="${KERNEL_PATH:-}"
if [[ -z $KERNEL_PATH ]]; then
    # Highest-version installed kernel with a vmlinuz (same selection
    # rule family as omafaze-omarchy-sync preferred_kver).
    best=""
    for d in "$MODULES_DIR"/*/vmlinuz; do
        [[ -f $d ]] || continue
        v=$(basename -- "$(dirname -- "$d")")
        if [[ -z $best || $v == "$best" ]]; then :; fi
        if [[ -z $best ]] || [[ $(printf '%s\n%s\n' "$best" "$v" | sort -V | tail -n1) == "$v" ]]; then
            best="$v"
        fi
    done
    [[ -n $best ]] || { echo "FAILED: no kernel found under $MODULES_DIR (set KERNEL_PATH)" >&2; exit 1; }
    KERNEL_PATH="$MODULES_DIR/$best/vmlinuz"
    KVER="$best"
else
    KVER=$(basename -- "$(dirname -- "$KERNEL_PATH")")
fi
echo "kernel=$KERNEL_PATH kver=$KVER"

# Minimal recovery initramfs config: passphrase prompt via cryptsetup
# hook only; no Omafaze hooks, no TPM tooling, no network services.
cat >"$OUT_DIR/mkinitcpio-recovery.conf" <<EOF
MODULES=()
BINARIES=()
FILES=()
HOOKS=(base udev autodetect keyboard keymap consolefont modconf block encrypt filesystems fsck)
COMPRESSION="zstd"
EOF
printf '%s' "$CMDLINE_RECOVERY" >"$OUT_DIR/recovery-cmdline.txt"
cat >"$OUT_DIR/os-release" <<EOF
NAME="Omafaze Recovery"
ID=omafaze-recovery
PRETTY_NAME="Omafaze Recovery (slot-0 passphrase only)"
EOF

echo "building recovery initramfs..."
"$MKINITCPIO_BIN" -c "$OUT_DIR/mkinitcpio-recovery.conf" -k "$KVER" \
    -g "$OUT_DIR/recovery-initramfs.img" \
    || { echo "FAILED: mkinitcpio recovery initramfs build failed" >&2; exit 1; }
[[ -s $OUT_DIR/recovery-initramfs.img ]] || { echo "FAILED: recovery initramfs empty" >&2; exit 1; }

# Initramfs content self-check (skipped for stub/non-zstd images in
# isolated tests): cryptsetup + dm-crypt + btrfs are mandatory;
# display/keyboard/storage drivers are reported.
if command -v lsinitcpio >/dev/null 2>&1; then
    _magic=$(od -An -tx1 -N4 "$OUT_DIR/recovery-initramfs.img" | tr -d ' \n')
    if [[ $_magic == "28b52ffd" ]]; then
        lsinitcpio "$OUT_DIR/recovery-initramfs.img" >"$OUT_DIR/initramfs-contents.txt" 2>/dev/null || true
        for need in "systemd-cryptsetup" "cryptsetup" "dm-crypt" "btrfs"; do
            grep -q "$need" "$OUT_DIR/initramfs-contents.txt" \
                || { echo "FAILED: recovery initramfs missing required component: $need" >&2; exit 1; }
            echo "initramfs check: $need present"
        done
        for opt in "i915" "xhci_hcd" "usbhid" "hid-generic" "ext4"; do
            if grep -q "$opt" "$OUT_DIR/initramfs-contents.txt"; then
                echo "initramfs check: $opt present"
            else
                echo "NOTE: initramfs check: $opt NOT FOUND (physical display/keyboard/storage may rely on autodetect at build time)"
            fi
        done
    else
        echo "NOTE: initramfs content check skipped (non-zstd image, likely stub)"
    fi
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
    echo "initramfs_sha256=$(sha256sum -- "$OUT_DIR/recovery-initramfs.img" | awk '{print $1}')"
    echo "cmdline=$CMDLINE_RECOVERY"
    echo "signature_verification=sbverify-ok cert=$SIGNING_CERT"
    echo "mkinitcpio_config=mkinitcpio-recovery.conf (base udev autodetect keyboard keymap consolefont modconf block encrypt filesystems fsck)"
} >"$OUT_DIR/recovery-manifest.txt"
chmod 0600 "$OUT_DIR/recovery-manifest.txt"
cat "$OUT_DIR/recovery-manifest.txt"
echo "RECOVERY_UKI_BUILT path=$OUT_DIR/omafaze-recovery.efi"
echo "STOP: not staged. Staging to ESP (EFI/Linux/omafaze-recovery.efi + manual selection only, never default) requires separate approval."
