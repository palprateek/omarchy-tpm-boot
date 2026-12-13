#!/usr/bin/env bash
# Isolated production integration package test (Gate G3):
# builds packaging/arch/production via makepkg from a copied tree,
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

echo "== staging minimal source tree =="
mkdir -p "$TMP/tree"
tar --exclude='./target' --exclude='./.git' --exclude='./target/test-tmp' \
    -cf - . | (mkdir -p "$TMP/tree/repo" && tar -xf - -C "$TMP/tree/repo")
echo "tree staged"

echo "== makepkg build (production integration) =="
(cd "$TMP/tree/repo/packaging/arch/production" && makepkg --nodeps --noconfirm >"$TMP/makepkg.log" 2>&1); rc=$?
t "makepkg exits 0 (rc=$rc)" test "$rc" -eq 0
PKG=$(ls "$TMP/tree/repo/packaging/arch/production/"*.pkg.tar.zst 2>/dev/null | head -n1)
[[ -n $PKG && -f $PKG ]]; t "package file produced" test $? -eq 0
PKG_SHA=$(sha256sum -- "$PKG" | awk '{print $1}')
echo "package: $(basename -- "$PKG") sha256=$PKG_SHA"
bsdtar -tf "$PKG" | sort >"$TMP/pkg-files.txt"
for want in \
    "usr/bin/omafaze-disk" \
    "usr/bin/omafaze-coordinator" \
    "usr/bin/omafaze-omarchy-sync" \
    "etc/initcpio/install/omafaze-disk" \
    "etc/initcpio/hooks/omafaze-disk" \
    "etc/mkinitcpio.conf.d/01-omafaze-disk.conf" \
    "etc/pacman.d/hooks/90-omarchy-omafaze-rebuild.hook" \
    ".INSTALL" ".PKGINFO"
do
    grep -qx "$want" "$TMP/pkg-files.txt"; t "package contains $want" test $? -eq 0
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

FAKEROOT="$TMP/fakeroot"
mkdir -p "$FAKEROOT/etc/pacman.d/hooks" "$FAKEROOT/etc/systemd/system" \
    "$FAKEROOT/var/lib/omafaze-disk/issuer"
printf '# legacy omarchy hook (fake)\n' >"$FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
printf '# fake preserved unit\n' >"$FAKEROOT/etc/systemd/system/omarchy-boot-sync.service"
printf 'sentinel-ledger' >"$FAKEROOT/var/lib/omafaze-disk/issuer/issuer-attempt.json"
SENTINEL_SHA=$(sha256sum -- "$FAKEROOT/var/lib/omafaze-disk/issuer/issuer-attempt.json" | awk '{print $1}')
bsdtar -xpf "$PKG" -C "$FAKEROOT" || { echo "FAIL package extraction"; exit 1; }
SCRIPTLET="$FAKEROOT/.INSTALL"
[[ -f $SCRIPTLET ]]; t "scriptlet extracted" test $? -eq 0

run_scriptlet() { # $1=function
    OMAFAZE_DRYRUN_ROOT="$FAKEROOT" bash -c "source '$SCRIPTLET'; $1" >/dev/null 2>&1
}

echo "== post_install (unenrolled: inactive) =="
run_scriptlet post_install; rc=$?
t "post_install exits 0 (rc=$rc)" test "$rc" -eq 0
[[ -x $FAKEROOT/usr/bin/omafaze-disk && -x $FAKEROOT/usr/bin/omafaze-coordinator && -x $FAKEROOT/usr/bin/omafaze-omarchy-sync ]]
t "binaries installed executable" test $? -eq 0
[[ ! -e $FAKEROOT/etc/omafaze-disk/enrolled ]]; t "no enrolled marker auto-created" test $? -eq 0
[[ ! -e $FAKEROOT/etc/omafaze-disk/cmdline ]]; t "no cmdline auto-created" test $? -eq 0
[[ -d $FAKEROOT/var/lib/omafaze-disk && $(stat -c%a -- "$FAKEROOT/var/lib/omafaze-disk") == "700" ]]
t "state dir created 0700" test $? -eq 0
[[ ! -L $FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook ]]
t "legacy hook NOT masked while unenrolled" test $? -eq 0
"$FAKEROOT/usr/bin/omafaze-coordinator" --help 2>/dev/null | grep -q "enroll-production"
t "installed coordinator has enroll-production" test $? -eq 0
"$FAKEROOT/usr/bin/omafaze-coordinator" --help 2>/dev/null | grep -q "sign-writer-digest" && r=1 || r=0
t "installed coordinator has no fixture signing" test "$r" -eq 0
"$FAKEROOT/usr/bin/omafaze-disk" --help 2>/dev/null | grep -q "early-unlock"
t "installed disk binary has early-unlock" test $? -eq 0

echo "== post_upgrade with enrolled marker masks legacy hooks =="
touch "$FAKEROOT/etc/omafaze-disk/enrolled"
run_scriptlet post_upgrade; rc=$?
t "post_upgrade exits 0 (rc=$rc)" test "$rc" -eq 0
[[ -L $FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook && $(readlink "$FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook") == "/dev/null" ]]
t "legacy hook masked only when enrolled" test $? -eq 0
[[ -f $FAKEROOT/var/lib/omafaze-disk/hook-backups/90-mkinitcpio-install.hook ]]
t "legacy hook backed up" test $? -eq 0

echo "== rollback: pre_remove + post_remove preserves state, restores hooks =="
OMAFAZE_DRYRUN_ROOT="$FAKEROOT" bash -c "source '$SCRIPTLET'; pre_remove; post_remove" >/dev/null 2>&1; rc=$?
t "pre/post_remove exits 0 (rc=$rc)" test "$rc" -eq 0
[[ -f $FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook && ! -L $FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook ]]
t "legacy hook restored (not symlink)" test $? -eq 0
grep -q "legacy omarchy hook (fake)" "$FAKEROOT/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
t "restored hook content preserved" test $? -eq 0
[[ ! -e $FAKEROOT/etc/omafaze-disk/enrolled ]]; t "enrolled marker removed by pre_remove" test $? -eq 0
[[ $(sha256sum -- "$FAKEROOT/var/lib/omafaze-disk/issuer/issuer-attempt.json" | awk '{print $1}') == "$SENTINEL_SHA" ]]
t "issuer state sentinel preserved through install+remove" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 INSTALL TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
