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

# 2a. Build & validate the versioned native boot-protection package (upstream
# payload + reviewed patches + helper files).
mkdir -p "$work/native-build"
cp "$repo/packaging/arch/native/PKGBUILD" "$work/native-build/PKGBUILD"
sed -i "s|\$startdir/\.\./\.\./\.\.|$repo|g" "$work/native-build/PKGBUILD"
(cd "$work/native-build" && makepkg --nodeps --noconfirm -f)
native_pkg=$(ls "$PKGDEST"/omarchy-4.6.1-*.pkg.tar.zst)
native_list=$(bsdtar -tf "$native_pkg")
for req in usr/bin/omarchy-boot-rebuild usr/bin/omarchy-boot-sync \
    usr/bin/omarchy-boot-switch usr/bin/omarchy-boot-sync-initcpio \
    usr/bin/omarchy-boot-coordination \
    usr/lib/omarchy/boot-protection/lib.sh \
    usr/lib/omarchy/boot-protection/adapter-mkinitcpio \
    usr/lib/omarchy/boot-protection/validate-initramfs.py \
    usr/lib/omarchy/boot-protection/verify-efi-policy.py \
    usr/lib/omarchy/boot-protection/qualified-recovery.py \
    usr/share/libalpm/hooks/01-omarchy-boot-coordination.hook \
    usr/share/libalpm/hooks/02-omafaze-ownership-removal-guard.hook; do
    grep -q "^${req}$" <<<"$native_list"
done
grep -q '^usr/share/omarchy/bin/omarchy-boot-sync$' <<<"$native_list"

# 2a2. Build & validate the omafaze-boot-systemd provider (no build;
# no competing ALPM publisher hooks by design).
mkdir -p "$work/provider-build"
cp "$repo/packaging/arch/boot-systemd/PKGBUILD" "$repo/packaging/arch/boot-systemd/omafaze-boot-systemd.provider" "$work/provider-build/"
(cd "$work/provider-build" && makepkg --nodeps --noconfirm -f)
provider_pkg=$(ls "$PKGDEST"/omafaze-boot-systemd-*.pkg.tar.zst)
provider_list=$(bsdtar -tf "$provider_pkg")
grep -q '^usr/lib/omafaze-disk/omafaze-boot-systemd.provider$' <<<"$provider_list"
if grep -q '^etc/pacman.d/hooks/' <<<"$provider_list"; then
    echo "ERROR: boot-systemd provider ships competing ALPM hooks" >&2
    exit 1
fi
bsdtar -xOf "$provider_pkg" .PKGINFO | grep -qx 'provides = omarchy-boot'
bsdtar -xOf "$provider_pkg" .PKGINFO | grep -qx 'conflict = omarchy-boot-systemd'
bsdtar -xOf "$provider_pkg" .PKGINFO | grep -qx 'replaces = omarchy-boot-systemd'

# 2b. Build & validate omafaze-disk-guest-integration (initramfs + guest-coordinator feature split)
cp "$repo/packaging/arch/integration/PKGBUILD" "$repo/packaging/arch/integration/omafaze-disk-integration.install" "$work/int-build/"
sed -i "s|\$startdir/\.\./\.\./\.\.|$repo|g" "$work/int-build/PKGBUILD"
(cd "$work/int-build" && BUILDDIR="$work/int-build" makepkg --nodeps --noconfirm -f)

int_pkg=$(ls "$PKGDEST"/omafaze-disk-guest-integration-*.pkg.tar.zst)
int_list=$(bsdtar -tf "$int_pkg")
for req in usr/bin/omafaze-disk usr/bin/omafaze-coordinator usr/bin/omafaze-omarchy-sync \
    usr/lib/omafaze-disk/mkinitcpio-production.conf \
    usr/lib/omafaze-disk/validate-initramfs.py \
    etc/initcpio/install/omafaze-disk etc/initcpio/hooks/omafaze-disk \
    etc/pacman.d/hooks/90-omarchy-omafaze-rebuild.hook; do
    grep -q "^${req}$" <<<"$int_list"
done
if grep -q '^etc/mkinitcpio.conf.d/01-omafaze-disk.conf$' <<<"$int_list"; then
    echo "ERROR: package still installs the global mkinitcpio drop-in" >&2
    exit 1
fi
for forbidden in usr/local/bin/omarchy-boot-sync \
    usr/lib/systemd/system/omarchy-boot-sync.service.d/10-omafaze-defer.conf \
    usr/lib/systemd/system/omarchy-boot-confirm.service.d/10-omafaze-defer.conf; do
    if grep -qx "$forbidden" <<<"$int_list"; then
        echo "ERROR: package still ships obsolete native defer path: $forbidden" >&2
        exit 1
    fi
done

# 3. Verify native dependency admission, unenrolled inertness, protected
#    ownership activation on enrollment/upgrade, restoration of only
#    Omafaze-owned legacy hook masks (admin masks preserved), obsolete global
#    fragment cleanup/refusal, handback-gated uninstall, and recovery
#    artifact preservation.
bsdtar -xpf "$native_pkg" -C "$work/dryrun-root"
bsdtar -xpf "$int_pkg" -C "$work/dryrun-root"
mkdir -p "$work/dryrun-root/usr/share/omarchy/default/boot"
cp /usr/share/omarchy/default/boot/omarchy-secure-boot-ca.pem \
    "$work/dryrun-root/usr/share/omarchy/default/boot/omarchy-secure-boot-ca.pem"
mkdir -p "$work/dryrun-root/etc/pacman.d/hooks" \
    "$work/dryrun-root/etc/systemd/system" \
    "$work/dryrun-root/var/lib/omafaze-disk/hook-backups/units"
printf '[Trigger]\nDescription = original omarchy hook\n' > "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
OMAFAZE_DRYRUN_ROOT="$work/dryrun-root" bash -c "source '$repo/packaging/arch/integration/omafaze-disk-integration.install'; post_install"
test -f "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
test ! -L "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
test ! -e "$work/dryrun-root/var/lib/omarchy/boot/omafaze-ownership.conf"

# Prior Omafaze-owned mask (manifest+backup) is restored; admin mask is kept.
cp "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook" \
   "$work/dryrun-root/var/lib/omafaze-disk/hook-backups/90-mkinitcpio-install.hook"
printf '90-mkinitcpio-install.hook\n' > "$work/dryrun-root/var/lib/omafaze-disk/hook-backups/masked-hooks.list"
ln -sfn /dev/null "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
ln -sfn /dev/null "$work/dryrun-root/etc/pacman.d/hooks/90-omarchy-boot-splash.hook"

printf '[Unit]\nDescription=restored omarchy unit\n' > "$work/dryrun-root/var/lib/omafaze-disk/hook-backups/units/omarchy-boot-sync.service"
printf 'omarchy-boot-sync.service\n' > "$work/dryrun-root/var/lib/omafaze-disk/hook-backups/masked-units.list"
ln -sfn /dev/null "$work/dryrun-root/etc/systemd/system/omarchy-boot-sync.service"
ln -sfn /dev/null "$work/dryrun-root/etc/systemd/system/omarchy-boot-confirm.service"

touch "$work/dryrun-root/etc/omafaze-disk/enrolled"
OMAFAZE_DRYRUN_ROOT="$work/dryrun-root" bash -c "source '$repo/packaging/arch/integration/omafaze-disk-integration.install'; post_upgrade"
test -f "$work/dryrun-root/var/lib/omarchy/boot/omafaze-ownership.conf"
test "$(stat -c%a "$work/dryrun-root/var/lib/omarchy/boot/omafaze-ownership.conf")" = "600"
grep -qx 'MODE=protected' "$work/dryrun-root/var/lib/omarchy/boot/omafaze-ownership.conf"
grep -qx 'CA_SHA256=b9b3aef73dd1b80336f2ecd768a96d7697decbc1e22e23c6f9311c069c997307' \
    "$work/dryrun-root/var/lib/omarchy/boot/omafaze-ownership.conf"
test -f "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
test ! -L "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
grep -q 'original omarchy hook' "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
test -L "$work/dryrun-root/etc/pacman.d/hooks/90-omarchy-boot-splash.hook"
test "$(readlink "$work/dryrun-root/etc/pacman.d/hooks/90-omarchy-boot-splash.hook")" = "/dev/null"
test -f "$work/dryrun-root/etc/systemd/system/omarchy-boot-sync.service"
test ! -L "$work/dryrun-root/etc/systemd/system/omarchy-boot-sync.service"
grep -q 'restored omarchy unit' "$work/dryrun-root/etc/systemd/system/omarchy-boot-sync.service"
test -L "$work/dryrun-root/etc/systemd/system/omarchy-boot-confirm.service"
test "$(readlink "$work/dryrun-root/etc/systemd/system/omarchy-boot-confirm.service")" = "/dev/null"

# Package upgrade removes exactly the known obsolete global fragment and
# refuses a foreign residual instead of deleting it.
mkdir -p "$work/dryrun-root/etc/mkinitcpio.conf.d"
cat > "$work/dryrun-root/etc/mkinitcpio.conf.d/01-omafaze-disk.conf" <<'OLDEOF'
# Insert the Omafaze Disk early-unlock hook immediately before `encrypt`.
# When enrolled with Omafaze Disk (/etc/omafaze-disk/enrolled), omit `encrypt`
# from normal UKIs so automatic unlock fails closed without prompting for the
# reusable recovery passphrase (THREAT_MODEL.md).
_omf_hooks=()
for _h in "${HOOKS[@]}"; do
  if [[ $_h == "encrypt" ]]; then
    if [[ -f /etc/omafaze-disk/enrolled ]]; then
      _omf_hooks+=(omafaze-disk)
    else
      _omf_hooks+=(omafaze-disk "$_h")
    fi
  else
    _omf_hooks+=("$_h")
  fi
done
HOOKS=("${_omf_hooks[@]}")
unset _omf_hooks _h
OLDEOF
OMAFAZE_DRYRUN_ROOT="$work/dryrun-root" bash -c "source '$repo/packaging/arch/integration/omafaze-disk-integration.install'; post_upgrade"
test ! -e "$work/dryrun-root/etc/mkinitcpio.conf.d/01-omafaze-disk.conf"
printf '# foreign admin drop-in\n' > "$work/dryrun-root/etc/mkinitcpio.conf.d/01-omafaze-disk.conf"
if OMAFAZE_DRYRUN_ROOT="$work/dryrun-root" bash -c "source '$repo/packaging/arch/integration/omafaze-disk-integration.install'; post_upgrade" >/dev/null 2>&1; then
    echo "ERROR: foreign residual global fragment was not refused" >&2
    exit 1
fi
grep -q 'foreign admin drop-in' "$work/dryrun-root/etc/mkinitcpio.conf.d/01-omafaze-disk.conf"
rm -f "$work/dryrun-root/etc/mkinitcpio.conf.d/01-omafaze-disk.conf"

if OMAFAZE_DRYRUN_ROOT="$work/dryrun-root" bash -c "source '$repo/packaging/arch/integration/omafaze-disk-integration.install'; pre_remove" >/dev/null 2>&1; then
    echo "ERROR: uninstall while protected ownership is active was not refused" >&2
    exit 1
fi
test -e "$work/dryrun-root/var/lib/omarchy/boot/omafaze-ownership.conf"
# Explicit handback removes ownership config; uninstall then proceeds.
rm -f "$work/dryrun-root/var/lib/omarchy/boot/omafaze-ownership.conf"
OMAFAZE_DRYRUN_ROOT="$work/dryrun-root" bash -c "source '$repo/packaging/arch/integration/omafaze-disk-integration.install'; pre_remove; post_remove"
test -f "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
test ! -L "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
grep -q 'original omarchy hook' "$work/dryrun-root/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
test -L "$work/dryrun-root/etc/systemd/system/omarchy-boot-confirm.service"
test "$(readlink "$work/dryrun-root/etc/systemd/system/omarchy-boot-confirm.service")" = "/dev/null"
test ! -e "$work/dryrun-root/etc/omafaze-disk/enrolled"
test -f "$work/dryrun-root/boot/EFI/Linux/omafaze-recovery.efi"

echo "PASS: offline packaging dry-run, feature boundaries, and recovery-preserving uninstall verified."
