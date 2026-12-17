#!/usr/bin/env bash
# Offline unprivileged dry-run packaging, feature-boundary, and recovery-preserving uninstall check.
set -euo pipefail

if [[ $EUID == 0 ]]; then
    echo "Run packaging dry-run as an unprivileged user." >&2
    exit 1
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/omafaze-pkg-dryrun.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

export PKGDEST="$work/pkgs"
export SRCDEST="$work/srcdest"
mkdir -p "$PKGDEST" "$SRCDEST" "$work/diag-build" "$work/int-build" "$work/dryrun-root/boot/EFI/Linux"
: > "$work/dryrun-root/boot/EFI/Linux/omafaze-recovery.efi"

# 1. Build & validate omafaze-disk-diagnostics (--no-default-features)
cp "$repo/packaging/arch/PKGBUILD" "$work/diag-build/PKGBUILD"
sed -i "s|\$startdir/\.\./\.\.|$repo|g" "$work/diag-build/PKGBUILD"
(cd "$work/diag-build" && BUILDDIR="$work/diag-build" makepkg --nodeps --noconfirm -f)

diag_pkg=$(ls "$PKGDEST"/omafaze-disk-diagnostics-*.pkg.tar.zst)
diag_list=$(bsdtar -tf "$diag_pkg")
grep -q '^usr/bin/omafaze-disk$' <<<"$diag_list"
if grep -q 'omafaze-coordinator' <<<"$diag_list"; then
    echo "ERROR: diagnostics package unexpectedly contains coordinator" >&2
    exit 1
fi

# 2. Build & validate omafaze-disk-guest-integration (initramfs + guest-coordinator feature split)
cp "$repo/packaging/arch/integration/PKGBUILD" "$repo/packaging/arch/integration/omafaze-disk-integration.install" "$work/int-build/"
sed -i "s|\$startdir/\.\./\.\./\.\.|$repo|g" "$work/int-build/PKGBUILD"
(cd "$work/int-build" && BUILDDIR="$work/int-build" makepkg --nodeps --noconfirm -f)

int_pkg=$(ls "$PKGDEST"/omafaze-disk-guest-integration-*.pkg.tar.zst)
int_list=$(bsdtar -tf "$int_pkg")
for req in usr/bin/omafaze-disk usr/bin/omafaze-coordinator usr/bin/omafaze-omarchy-sync \
    usr/local/bin/omarchy-boot-sync \
    usr/lib/systemd/system/omarchy-boot-sync.service.d/10-omafaze-defer.conf \
    usr/lib/systemd/system/omarchy-boot-confirm.service.d/10-omafaze-defer.conf \
    etc/initcpio/install/omafaze-disk etc/initcpio/hooks/omafaze-disk \
    etc/mkinitcpio.conf.d/01-omafaze-disk.conf etc/pacman.d/hooks/90-omarchy-omafaze-rebuild.hook; do
    grep -q "^${req}$" <<<"$int_list"
done

# 3. Verify unenrolled install leaves legacy hooks intact, opt-in enrollment backs up and masks
#    ALPM hooks while unmasking only Omafaze's older systemd-unit masks (leaving administrator masks
#    untouched and deferring native boot sync via drop-ins/wrapper), and uninstall restores
#    backed-up hooks + preserves recovery artifacts and admin masks cleanly.
bsdtar -xpf "$int_pkg" -C "$work/dryrun-root"
mkdir -p "$work/dryrun-root/etc/pacman.d/hooks" \
    "$work/dryrun-root/etc/systemd/system" \
    "$work/dryrun-root/var/lib/omafaze-disk/hook-backups/units"
printf '[Trigger]\nDescription = original omarchy hook\n' > "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
OMAFAZE_DRYRUN_ROOT="$work/dryrun-root" bash -c "source '$repo/packaging/arch/integration/omafaze-disk-integration.install'; post_install"
test -f "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
test ! -L "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"

printf '[Unit]\nDescription=restored omarchy unit\n' > "$work/dryrun-root/var/lib/omafaze-disk/hook-backups/units/omarchy-boot-sync.service"
printf 'omarchy-boot-sync.service\n' > "$work/dryrun-root/var/lib/omafaze-disk/hook-backups/masked-units.list"
ln -sfn /dev/null "$work/dryrun-root/etc/systemd/system/omarchy-boot-sync.service"
ln -sfn /dev/null "$work/dryrun-root/etc/systemd/system/omarchy-boot-confirm.service"

touch "$work/dryrun-root/etc/omafaze-disk/enrolled"
OMAFAZE_DRYRUN_ROOT="$work/dryrun-root" bash -c "source '$repo/packaging/arch/integration/omafaze-disk-integration.install'; post_upgrade"
test -L "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
test "$(readlink "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook")" = "/dev/null"
test -f "$work/dryrun-root/etc/systemd/system/omarchy-boot-sync.service"
test ! -L "$work/dryrun-root/etc/systemd/system/omarchy-boot-sync.service"
grep -q 'restored omarchy unit' "$work/dryrun-root/etc/systemd/system/omarchy-boot-sync.service"
test -L "$work/dryrun-root/etc/systemd/system/omarchy-boot-confirm.service"
test "$(readlink "$work/dryrun-root/etc/systemd/system/omarchy-boot-confirm.service")" = "/dev/null"

OMAFAZE_DRYRUN_ROOT="$work/dryrun-root" bash -c "source '$repo/packaging/arch/integration/omafaze-disk-integration.install'; pre_remove; post_remove"
test -f "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
test ! -L "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
grep -q 'original omarchy hook' "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
test -L "$work/dryrun-root/etc/systemd/system/omarchy-boot-confirm.service"
test "$(readlink "$work/dryrun-root/etc/systemd/system/omarchy-boot-confirm.service")" = "/dev/null"
test ! -e "$work/dryrun-root/etc/omafaze-disk/enrolled"
test -f "$work/dryrun-root/boot/EFI/Linux/omafaze-recovery.efi"

echo "PASS: offline packaging dry-run, feature boundaries, and recovery-preserving uninstall verified."
