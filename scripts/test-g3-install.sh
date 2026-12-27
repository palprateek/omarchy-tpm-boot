#!/usr/bin/env bash
# Isolated production integration package test (Gate G3):
# builds packaging/arch/production via makepkg from a copied tree
# (or tests the exact archive passed as PRODUCTION_PACKAGE),
# installs into a fake pacman root inside a sandbox, and verifies:
# exact file list, NO enrolled marker/cmdline auto-created,
# legacy hooks untouched while unenrolled, state dirs 0700,
# enrolled-marker masking on reinstall, and rollback on removal
# (hooks restored, issuer state preserved). No host changes.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

skip() { echo "SKIP g3-install test: $*"; exit 0; }
for t in makepkg pacman cargo bsdtar bwrap; do
    command -v "$t" >/dev/null 2>&1 || skip "required tool missing: $t"
done

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-install.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

if [[ -n ${PRODUCTION_PACKAGE:-} ]]; then
    PKG=$(realpath -e -- "$PRODUCTION_PACKAGE") || exit 1
else
    echo "== staging minimal source tree =="
    mkdir -p "$TMP/tree/repo"
    tar --exclude='./target' --exclude='./.git' --exclude='*.pkg.tar.zst' \
        -cf - . | tar -xf - -C "$TMP/tree/repo"

    echo "== makepkg build (production integration) =="
    (cd "$TMP/tree/repo/packaging/arch/production" && OMAFAZE_ALLOW_DIRTY_BUILD=1 makepkg --force --nodeps --noconfirm >"$TMP/makepkg.log" 2>&1); rc=$?
    t "makepkg exits 0 (rc=$rc)" test "$rc" -eq 0
    PKG=$(ls "$TMP/tree/repo/packaging/arch/production/"*.pkg.tar.zst 2>/dev/null | head -n1)
fi
t "package file produced" test -n "$PKG" -a -f "$PKG"
PKG_SHA=$(sha256sum -- "$PKG" | awk '{print $1}')
echo "package: $(basename -- "$PKG") sha256=$PKG_SHA"
bsdtar -tf "$PKG" | sort >"$TMP/pkg-files.txt"
for want in \
    "usr/bin/omafaze-disk" \
    "usr/bin/omafaze-coordinator" \
    "usr/bin/omafaze-omarchy-sync" \
    "etc/initcpio/install/omafaze-disk" \
    "etc/initcpio/hooks/omafaze-disk" \
    "usr/lib/omafaze-disk/mkinitcpio-production.conf" \
    "usr/lib/omafaze-disk/validate-initramfs.py" \
    "etc/pacman.d/hooks/90-omarchy-omafaze-rebuild.hook" \
    "usr/lib/omafaze-disk/scripts/esp-cleanup-dryrun.py" \
    "usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup" \
    "usr/lib/systemd/system/omafaze-esp-cleanup.service" \
    "usr/lib/systemd/system/omafaze-esp-cleanup.timer" \
    ".INSTALL" ".PKGINFO"
do
    grep -qx "$want" "$TMP/pkg-files.txt"; t "package contains $want" test $? -eq 0
done
if grep -q "etc/mkinitcpio.conf.d/01-omafaze-disk.conf" "$TMP/pkg-files.txt"; then
    echo "FAIL package still ships the global mkinitcpio fragment"; FAIL=1
else
    echo "PASS package ships no global mkinitcpio fragment"
fi
for forbidden in \
    "usr/local/bin/omarchy-boot-sync" \
    "usr/lib/systemd/system/omarchy-boot-sync.service.d/10-omafaze-defer.conf" \
    "usr/lib/systemd/system/omarchy-boot-confirm.service.d/10-omafaze-defer.conf"
do
    if grep -qx "$forbidden" "$TMP/pkg-files.txt"; then
        echo "FAIL package still ships obsolete native defer path: $forbidden"; FAIL=1
    else
        echo "PASS package omits obsolete native defer path: $forbidden"
    fi
done
if grep -q "etc/omafaze-disk/enrolled" "$TMP/pkg-files.txt"; then
    echo "FAIL package ships enrolled marker"; FAIL=1
else
    echo "PASS package ships no enrolled marker"
fi
if grep -q "etc/omafaze-disk/cmdline" "$TMP/pkg-files.txt"; then
    echo "FAIL package ships cmdline"; FAIL=1
else
    echo "PASS package ships no cmdline"
fi

stage_native_fixture() { # $1=root
    local root=$1
    mkdir -p "$root/usr/lib/omarchy/boot-protection" "$root/usr/bin" \
        "$root/usr/share/omarchy/default/boot"
    cp "$ROOT/packaging/arch/native/files/lib.sh" \
       "$ROOT/packaging/arch/native/files/adapter-mkinitcpio" \
       "$ROOT/packaging/arch/native/files/verify-efi-policy.py" \
       "$ROOT/packaging/arch/native/files/qualified-recovery.py" \
       "$ROOT/integrations/omarchy/validate-initramfs.py" \
       "$root/usr/lib/omarchy/boot-protection/"
    chmod 0755 "$root/usr/lib/omarchy/boot-protection/adapter-mkinitcpio"
    local b
    for b in omarchy-boot-sync omarchy-boot-rebuild omarchy-boot-switch omarchy-boot-sync-initcpio; do
        printf '#!/bin/sh\n# omarchy-boot-protection fixture\n' > "$root/usr/bin/$b"
        chmod 0755 "$root/usr/bin/$b"
    done
    cp /usr/share/omarchy/default/boot/omarchy-secure-boot-ca.pem \
       "$root/usr/share/omarchy/default/boot/omarchy-secure-boot-ca.pem"
}

FAKEROOT="$TMP/fakeroot"
stage_native_fixture "$FAKEROOT"
mkdir -p "$FAKEROOT/etc/pacman.d/hooks" "$FAKEROOT/etc/systemd/system" \
    "$FAKEROOT/var/lib/omafaze-disk/issuer"
printf '# legacy omarchy hook (fake)\n' >"$FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
printf '# fake preserved unit\n' >"$FAKEROOT/etc/systemd/system/omarchy-boot-sync.service"
printf 'sentinel-ledger' >"$FAKEROOT/var/lib/omafaze-disk/issuer/issuer-attempt.json"
SENTINEL_SHA=$(sha256sum -- "$FAKEROOT/var/lib/omafaze-disk/issuer/issuer-attempt.json" | awk '{print $1}')
bsdtar -xpf "$PKG" -C "$FAKEROOT" || { echo "FAIL package extraction"; exit 1; }
SCRIPTLET="$FAKEROOT/.INSTALL"
t "scriptlet extracted" test -f "$SCRIPTLET"
grep -q "^NeedsTargets =" "$FAKEROOT/etc/pacman.d/hooks/90-omarchy-omafaze-rebuild.hook" && r=1 || r=0
t "ALPM hook has no valued NeedsTargets directive" test "$r" -eq 0

run_scriptlet() { # $1=function
    OMAFAZE_DRYRUN_ROOT="$FAKEROOT" bash -c "source '$SCRIPTLET'; $1" >/dev/null 2>&1
}

echo "== post_install (unenrolled: inactive) =="
run_scriptlet post_install; rc=$?
t "post_install exits 0 (rc=$rc)" test "$rc" -eq 0
t "binaries installed executable" test -x "$FAKEROOT/usr/bin/omafaze-disk" -a -x "$FAKEROOT/usr/bin/omafaze-coordinator" -a -x "$FAKEROOT/usr/bin/omafaze-omarchy-sync"
t "no enrolled marker auto-created" test ! -e "$FAKEROOT/etc/omafaze-disk/enrolled"
t "no cmdline auto-created" test ! -e "$FAKEROOT/etc/omafaze-disk/cmdline"
t "state dir created 0700" test -d "$FAKEROOT/var/lib/omafaze-disk" -a "$(stat -c%a -- "$FAKEROOT/var/lib/omafaze-disk")" = "700"
t "legacy hook NOT masked while unenrolled" test ! -L "$FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
"$FAKEROOT/usr/bin/omafaze-coordinator" --help 2>/dev/null | grep -q "enroll-production"
t "installed coordinator has enroll-production" test $? -eq 0
"$FAKEROOT/usr/bin/omafaze-coordinator" --help 2>/dev/null | grep -q "sign-writer-digest" && r=1 || r=0
t "installed coordinator has no fixture signing" test "$r" -eq 0
"$FAKEROOT/usr/bin/omafaze-disk" --help 2>/dev/null | grep -q "early-unlock"
t "installed disk binary has early-unlock" test $? -eq 0

echo "== post_upgrade with enrolled marker activates protected ownership and restores owned masks =="
touch "$FAKEROOT/etc/omafaze-disk/enrolled"
# Simulate a previously Omafaze-owned mask on another legacy hook.
mkdir -p "$FAKEROOT/var/lib/omafaze-disk/hook-backups"
printf '# prior splash hook\n' >"$FAKEROOT/var/lib/omafaze-disk/hook-backups/90-omarchy-boot-splash.hook"
printf '90-omarchy-boot-splash.hook\n' >"$FAKEROOT/var/lib/omafaze-disk/hook-backups/masked-hooks.list"
ln -sfn /dev/null "$FAKEROOT/etc/pacman.d/hooks/90-omarchy-boot-splash.hook"
run_scriptlet post_upgrade; rc=$?
t "post_upgrade exits 0 (rc=$rc)" test "$rc" -eq 0
t "protected ownership config written" test -f "$FAKEROOT/var/lib/omarchy/boot/omafaze-ownership.conf"
t "ownership config mode 0600" test "$(stat -c%a "$FAKEROOT/var/lib/omarchy/boot/omafaze-ownership.conf")" = "600"
t "stock mkinitcpio hook shadowed while protected (8.7)" test -L "$FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook" -a "$(readlink "$FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook")" = "/dev/null"
grep -q "legacy omarchy hook (fake)" "$FAKEROOT/var/lib/omafaze-disk/hook-backups/90-mkinitcpio-install.hook"
t "stock mkinitcpio hook content preserved in backup" test $? -eq 0
# 8.6+: the restored splash hook is immediately re-shadowed while
# protected (stock splash hook would rebuild+sync without defer);
# its prior content stays in the owned backup for handback restore.
t "prior splash hook re-shadowed while protected" test -L "$FAKEROOT/etc/pacman.d/hooks/90-omarchy-boot-splash.hook" -a "$(readlink "$FAKEROOT/etc/pacman.d/hooks/90-omarchy-boot-splash.hook")" = "/dev/null"
grep -q 'prior splash hook' "$FAKEROOT/var/lib/omafaze-disk/hook-backups/90-omarchy-boot-splash.hook"
t "prior splash hook content preserved in backup" test $? -eq 0
grep -qx '90-omarchy-boot-splash.hook' "$FAKEROOT/var/lib/omafaze-disk/hook-backups/masked-hooks.list"
t "splash shadow recorded in owned mask manifest" test $? -eq 0
grep -qx '91-omarchy-initcpio-rebuild.hook' "$FAKEROOT/var/lib/omafaze-disk/hook-backups/masked-hooks.list"
t "91 shadow recorded in owned mask manifest" test $? -eq 0

echo "== upgrade removes package-owned obsolete global fragment; foreign residual refused =="
mkdir -p "$FAKEROOT/etc/mkinitcpio.conf.d"
cat >"$FAKEROOT/etc/mkinitcpio.conf.d/01-omafaze-disk.conf" <<'OLDEOF'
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
run_scriptlet post_upgrade; rc=$?
t "upgrade with package-owned global fragment exits 0 (rc=$rc)" test "$rc" -eq 0
t "package-owned obsolete global fragment removed" test ! -e "$FAKEROOT/etc/mkinitcpio.conf.d/01-omafaze-disk.conf"
printf '# foreign residual\n' >"$FAKEROOT/etc/mkinitcpio.conf.d/01-omafaze-disk.conf"
if OMAFAZE_DRYRUN_ROOT="$FAKEROOT" bash -c "source '$SCRIPTLET'; post_upgrade" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "foreign residual global fragment refused (rc=$rc)" test "$rc" -ne 0
grep -q 'foreign residual' "$FAKEROOT/etc/mkinitcpio.conf.d/01-omafaze-disk.conf"
t "foreign residual content preserved" test $? -eq 0
rm -f "$FAKEROOT/etc/mkinitcpio.conf.d/01-omafaze-disk.conf"

echo "== rollback: handback-gated pre_remove + post_remove preserves state, restores hooks =="
if OMAFAZE_DRYRUN_ROOT="$FAKEROOT" bash -c "source '$SCRIPTLET'; pre_remove" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "pre_remove refused while protected ownership active (rc=$rc)" test "$rc" -ne 0
test -e "$FAKEROOT/var/lib/omarchy/boot/omafaze-ownership.conf"
t "ownership config preserved by refused removal" test $? -eq 0
rm -f "$FAKEROOT/var/lib/omarchy/boot/omafaze-ownership.conf"
OMAFAZE_DRYRUN_ROOT="$FAKEROOT" bash -c "source '$SCRIPTLET'; pre_remove; post_remove" >/dev/null 2>&1; rc=$?
t "pre/post_remove after handback exits 0 (rc=$rc)" test "$rc" -eq 0
t "legacy hook restored (not symlink)" test -f "$FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook" -a ! -L "$FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
grep -q "legacy omarchy hook (fake)" "$FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
t "restored hook content preserved" test $? -eq 0
t "enrolled marker removed by pre_remove" test ! -e "$FAKEROOT/etc/omafaze-disk/enrolled"
t "issuer state sentinel preserved through install+remove" test "$(sha256sum -- "$FAKEROOT/var/lib/omafaze-disk/issuer/issuer-attempt.json" | awk '{print $1}')" = "$SENTINEL_SHA"

echo "== mask ownership: pre-existing admin masks (unenrolled install/remove) =="
ROOTA="$TMP/rootA"
stage_native_fixture "$ROOTA"
mkdir -p "$ROOTA/etc/pacman.d/hooks" "$ROOTA/etc/systemd/system"
ln -s /dev/null "$ROOTA/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
ln -s /dev/null "$ROOTA/etc/systemd/system/omarchy-boot-sync.service"
run_scriptlet_at() { OMAFAZE_DRYRUN_ROOT="$2" bash -c "source '$SCRIPTLET'; $1" >/dev/null 2>&1; }
run_scriptlet_at post_install "$ROOTA"; rc=$?
t "unenrolled post_install exits 0 (rc=$rc)" test "$rc" -eq 0
OMAFAZE_DRYRUN_ROOT="$ROOTA" bash -c "source '$SCRIPTLET'; pre_remove; post_remove" >/dev/null 2>&1; rc=$?
t "unenrolled pre/post_remove exits 0 (rc=$rc)" test "$rc" -eq 0
t "admin hook mask preserved after unenrolled remove" test -L "$ROOTA/etc/pacman.d/hooks/90-mkinitcpio-install.hook" -a "$(readlink "$ROOTA/etc/pacman.d/hooks/90-mkinitcpio-install.hook")" = "/dev/null"
t "admin unit mask preserved after unenrolled remove" test -L "$ROOTA/etc/systemd/system/omarchy-boot-sync.service" -a "$(readlink "$ROOTA/etc/systemd/system/omarchy-boot-sync.service")" = "/dev/null"

echo "== mask ownership: enrolled activation with pre-existing masks + unit override =="
ROOTB="$TMP/rootB"
stage_native_fixture "$ROOTB"
mkdir -p "$ROOTB/etc/pacman.d/hooks" "$ROOTB/etc/systemd/system" "$ROOTB/etc/omafaze-disk"
printf 'orig-60-hook\n' >"$ROOTB/etc/pacman.d/hooks/60-mkinitcpio-remove.hook"
ln -s /dev/null "$ROOTB/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
printf 'custom-unit-content\n' >"$ROOTB/etc/systemd/system/omarchy-boot-sync.service"
ln -s /dev/null "$ROOTB/etc/systemd/system/omarchy-boot-confirm.service"
: >"$ROOTB/etc/omafaze-disk/enrolled"
run_scriptlet_at post_install "$ROOTB"; rc=$?
t "enrolled post_install exits 0 (rc=$rc)" test "$rc" -eq 0
t "60 mkinitcpio hook shadowed while protected (8.7)" test -L "$ROOTB/etc/pacman.d/hooks/60-mkinitcpio-remove.hook" -a "$(readlink "$ROOTB/etc/pacman.d/hooks/60-mkinitcpio-remove.hook")" = "/dev/null"
grep -qx 'orig-60-hook' "$ROOTB/var/lib/omafaze-disk/hook-backups/60-mkinitcpio-remove.hook"
t "60 hook content preserved in backup" test $? -eq 0
t "custom unit left unmasked (defer drop-in replaces masking)" test -f "$ROOTB/etc/systemd/system/omarchy-boot-sync.service" -a ! -L "$ROOTB/etc/systemd/system/omarchy-boot-sync.service"
t "custom unit not claimed in backup" test ! -e "$ROOTB/var/lib/omafaze-disk/hook-backups/units/omarchy-boot-sync.service"
rm -f "$ROOTB/var/lib/omarchy/boot/omafaze-ownership.conf"
OMAFAZE_DRYRUN_ROOT="$ROOTB" bash -c "source '$SCRIPTLET'; pre_remove; post_remove" >/dev/null 2>&1; rc=$?
t "enrolled pre/post_remove exits 0 (rc=$rc)" test "$rc" -eq 0
t "our hook remains with content" test -f "$ROOTB/etc/pacman.d/hooks/60-mkinitcpio-remove.hook" -a ! -L "$ROOTB/etc/pacman.d/hooks/60-mkinitcpio-remove.hook" -a "$(cat "$ROOTB/etc/pacman.d/hooks/60-mkinitcpio-remove.hook")" = "orig-60-hook"
t "admin hook mask still preserved" test -L "$ROOTB/etc/pacman.d/hooks/90-mkinitcpio-install.hook" -a "$(readlink "$ROOTB/etc/pacman.d/hooks/90-mkinitcpio-install.hook")" = "/dev/null"
t "custom unit restored exactly" test -f "$ROOTB/etc/systemd/system/omarchy-boot-sync.service" -a ! -L "$ROOTB/etc/systemd/system/omarchy-boot-sync.service" -a "$(cat "$ROOTB/etc/systemd/system/omarchy-boot-sync.service")" = "custom-unit-content"
t "admin unit mask still preserved" test -L "$ROOTB/etc/systemd/system/omarchy-boot-confirm.service" -a "$(readlink "$ROOTB/etc/systemd/system/omarchy-boot-confirm.service")" = "/dev/null"

echo "== old-style unit masks restored on upgrade (defer replaces masking) =="
ROOTE="$TMP/rootE"
stage_native_fixture "$ROOTE"
mkdir -p "$ROOTE/etc/systemd/system" "$ROOTE/etc/omafaze-disk" "$ROOTE/var/lib/omafaze-disk/hook-backups/units"
ln -s /dev/null "$ROOTE/etc/systemd/system/omarchy-boot-sync.service"
printf 'prior-custom-unit\n' >"$ROOTE/var/lib/omafaze-disk/hook-backups/units/omarchy-boot-sync.service"
printf 'omarchy-boot-sync.service\n' >"$ROOTE/var/lib/omafaze-disk/hook-backups/masked-units.list"
ln -s /dev/null "$ROOTE/etc/systemd/system/omarchy-boot-confirm.service"
: >"$ROOTE/etc/omafaze-disk/enrolled"
run_scriptlet_at post_upgrade "$ROOTE"; rc=$?
t "upgrade exits 0 (rc=$rc)" test "$rc" -eq 0
t "previously masked unit unmasked with backup restored" test -f "$ROOTE/etc/systemd/system/omarchy-boot-sync.service" -a ! -L "$ROOTE/etc/systemd/system/omarchy-boot-sync.service" -a "$(cat "$ROOTE/etc/systemd/system/omarchy-boot-sync.service")" = "prior-custom-unit"
t "unit mask manifest consumed" test ! -e "$ROOTE/var/lib/omafaze-disk/hook-backups/masked-units.list"
t "unrecorded admin unit mask preserved" test -L "$ROOTE/etc/systemd/system/omarchy-boot-confirm.service" -a "$(readlink "$ROOTE/etc/systemd/system/omarchy-boot-confirm.service")" = "/dev/null"
t "no /usr/local/bin/omarchy-boot-sync shim installed" test ! -e "$FAKEROOT/usr/local/bin/omarchy-boot-sync"
t "no sync service defer drop-in installed" test ! -e "$FAKEROOT/usr/lib/systemd/system/omarchy-boot-sync.service.d/10-omafaze-defer.conf"
t "no confirm service defer drop-in installed" test ! -e "$FAKEROOT/usr/lib/systemd/system/omarchy-boot-confirm.service.d/10-omafaze-defer.conf"

echo "== shared directory permissions preserved by scriptlet =="
mode_of() { stat -c%a -- "$1"; }
# ROOTF: hooks dir standard 0755 present, systemd dir missing, enrolled.
ROOTF="$TMP/rootF"
stage_native_fixture "$ROOTF"
mkdir -p "$ROOTF/etc/pacman.d/hooks" "$ROOTF/etc/omafaze-disk"
printf '# legacy\n' >"$ROOTF/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
chmod 0755 "$ROOTF/etc/pacman.d/hooks"
: >"$ROOTF/etc/omafaze-disk/enrolled"
run_scriptlet_at post_install "$ROOTF"; rc=$?
t "enrolled post_install exits 0 (rc=$rc)" test "$rc" -eq 0
t "standard hooks dir mode preserved" test "$(mode_of "$ROOTF/etc/pacman.d/hooks")" = "755"
t "missing systemd dir created 0755" test "$(mode_of "$ROOTF/etc/systemd/system")" = "755"
t "stock mkinitcpio hook shadowed in existing dir (8.7)" test -L "$ROOTF/etc/pacman.d/hooks/90-mkinitcpio-install.hook" -a "$(readlink "$ROOTF/etc/pacman.d/hooks/90-mkinitcpio-install.hook")" = "/dev/null"
t "private backup dir 0700" test "$(mode_of "$ROOTF/var/lib/omafaze-disk/hook-backups")" = "700"
t "private units backup dir 0700" test "$(mode_of "$ROOTF/var/lib/omafaze-disk/hook-backups/units")" = "700"
run_scriptlet_at post_upgrade "$ROOTF"; rc=$?
t "repeated enrolled upgrade exits 0 (rc=$rc)" test "$rc" -eq 0
t "hooks dir mode preserved on reinstall" test "$(mode_of "$ROOTF/etc/pacman.d/hooks")" = "755"
t "systemd dir mode preserved on reinstall" test "$(mode_of "$ROOTF/etc/systemd/system")" = "755"
rm -f "$ROOTF/var/lib/omarchy/boot/omafaze-ownership.conf"
OMAFAZE_DRYRUN_ROOT="$ROOTF" bash -c "source '$SCRIPTLET'; pre_remove" >/dev/null 2>&1; rc=$?
t "pre_remove exits 0 (rc=$rc)" test "$rc" -eq 0
t "hook unmasked on removal" test ! -L "$ROOTF/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
t "hooks dir mode still preserved after removal" test "$(mode_of "$ROOTF/etc/pacman.d/hooks")" = "755"
# ROOTG: administrator-selected custom modes on both shared dirs.
ROOTG="$TMP/rootG"
stage_native_fixture "$ROOTG"
mkdir -p "$ROOTG/etc/pacman.d/hooks" "$ROOTG/etc/systemd/system" "$ROOTG/etc/omafaze-disk"
printf '# legacy\n' >"$ROOTG/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
chmod 0750 "$ROOTG/etc/pacman.d/hooks"
chmod 0775 "$ROOTG/etc/systemd/system"
: >"$ROOTG/etc/omafaze-disk/enrolled"
run_scriptlet_at post_upgrade "$ROOTG"; rc=$?
t "custom-mode post_upgrade exits 0 (rc=$rc)" test "$rc" -eq 0
t "custom hooks dir mode preserved" test "$(mode_of "$ROOTG/etc/pacman.d/hooks")" = "750"
t "custom systemd dir mode preserved" test "$(mode_of "$ROOTG/etc/systemd/system")" = "775"
run_scriptlet_at post_upgrade "$ROOTG"; rc=$?
t "custom-mode reinstall exits 0 (rc=$rc)" test "$rc" -eq 0
t "custom hooks dir mode preserved on reinstall" test "$(mode_of "$ROOTG/etc/pacman.d/hooks")" = "750"
t "custom systemd dir mode preserved on reinstall" test "$(mode_of "$ROOTG/etc/systemd/system")" = "775"
# ROOTU: unenrolled with missing shared dirs -> nothing created/masked.
ROOTU="$TMP/rootU"
stage_native_fixture "$ROOTU"
mkdir -p "$ROOTU/etc/omafaze-disk"
run_scriptlet_at post_install "$ROOTU"; rc=$?
t "unenrolled post_install exits 0 (rc=$rc)" test "$rc" -eq 0
t "unenrolled does not create hooks dir" test ! -e "$ROOTU/etc/pacman.d/hooks"
t "unenrolled does not create systemd system dir" test ! -e "$ROOTU/etc/systemd/system"
t "unenrolled private state dir 0700" test "$(mode_of "$ROOTU/var/lib/omafaze-disk")" = "700"

echo "== ALPM hook parsed by a real pacman/libalpm transaction =="
HOOKTEST="$TMP/hooktest"
mkdir -p "$HOOKTEST/pkg" "$HOOKTEST/root/etc/pacman.d/hooks" \
    "$HOOKTEST/root/var/lib/pacman/local" "$HOOKTEST/root/var/cache/pacman/pkg" \
    "$HOOKTEST/root/usr/bin"
cat >"$HOOKTEST/pkg/PKGBUILD" <<'EOF'
pkgname=dummy-omafaze-hook-test
pkgver=1
pkgrel=1
pkgdesc='dummy'
arch=('any')
license=('MIT')
package() {
    install -Dm644 /dev/null "$pkgdir/etc/initcpio/install/omafaze-disk"
    if [[ $pkgver == 2 ]]; then
        install -Dm644 /dev/null "$pkgdir/usr/lib/modules/test-kernel/vmlinuz"
    fi
}
EOF
(cd "$HOOKTEST/pkg" && makepkg --nodeps --noconfirm >"$HOOKTEST/makepkg.log" 2>&1)
sed -i 's/^pkgver=1$/pkgver=2/' "$HOOKTEST/pkg/PKGBUILD"
(cd "$HOOKTEST/pkg" && makepkg --nodeps --noconfirm >>"$HOOKTEST/makepkg.log" 2>&1)
cp "$FAKEROOT/etc/pacman.d/hooks/90-omarchy-omafaze-rebuild.hook" "$HOOKTEST/root/etc/pacman.d/hooks/"
printf '#!/bin/sh\necho SYNC-STUB-RAN\n' >"$HOOKTEST/root/usr/bin/omafaze-omarchy-sync"
chmod +x "$HOOKTEST/root/usr/bin/omafaze-omarchy-sync"
mkdir -p "$HOOKTEST/root/usr/lib"
ln -s usr/bin "$HOOKTEST/root/bin"
ln -s usr/lib "$HOOKTEST/root/lib64"
cp -L /bin/sh "$HOOKTEST/root/usr/bin/sh"
while read -r library; do
    cp -L -- "$library" "$HOOKTEST/root/usr/lib/"
done < <(ldd /bin/sh | awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}')
printf '[options]\nRootDir = /w/root/\nDBPath = /w/root/var/lib/pacman/\nCacheDir = /w/root/var/cache/pacman/pkg/\nHookDir = /w/root/etc/pacman.d/hooks/\nSigLevel = Never\n' >"$HOOKTEST/pacman.conf"
hook_transaction() {
    bwrap --unshare-all --uid 0 --gid 0 --cap-add CAP_SYS_CHROOT --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp --bind "$HOOKTEST" /w \
    --setenv PATH /usr/bin:/bin --setenv HOME /tmp \
    /usr/bin/pacman --config /w/pacman.conf -U --noconfirm --nodeps \
    "/w/pkg/dummy-omafaze-hook-test-$1-1-any.pkg.tar.zst"
}
hook_transaction 1 >"$TMP/hook-package-only.log" 2>&1
t "package-only transaction exits 0" test "$?" -eq 0
if grep -q "Preparing Omafaze candidate UKI" "$TMP/hook-package-only.log"; then
    echo "FAIL package-only transaction ran candidate preparation"; FAIL=1
else
    echo "PASS package-only transaction excluded its own install hook"
fi
hook_transaction 2 >"$TMP/hookparse.log" 2>&1
t "combined transaction exits 0" test "$?" -eq 0
grep -q "Running post-transaction hooks" "$TMP/hookparse.log"; t "libalpm ran post-transaction hooks" test $? -eq 0
grep -q "Preparing Omafaze candidate UKI" "$TMP/hookparse.log"; t "packaged hook triggered and parsed" test $? -eq 0
grep -q '^SYNC-STUB-RAN$' "$TMP/hookparse.log"; t "packaged hook executed inside transaction root" test $? -eq 0
if grep -qi "failed to parse.*hook\|hook.*parse.*error" "$TMP/hookparse.log"; then
    echo "FAIL libalpm hook parse error"; FAIL=1
else
    echo "PASS no libalpm hook parse error"
fi

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 INSTALL TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
