#!/usr/bin/env bash
# Offline real-pacman dependency-resolution regression for the G5-3 native
# boot-protection capability contract. Builds mock packages only; never
# installs or mutates the host package database.
set -uo pipefail
umask 077
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

for t in makepkg pacman bsdtar bwrap; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP dependency-contract: missing $t"; exit 0; }
done

TMP=$(mktemp -d "$ROOT/target/test-tmp/g5-3-dependency.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

echo "== source contract declarations =="
grep -q "^provides=('omarchy-boot-protection=1')$" "$ROOT/packaging/arch/native/PKGBUILD"
t "native PKGBUILD declares provides=('omarchy-boot-protection=1')" test $? -eq 0
grep -q "'omarchy-boot-protection=1'" "$ROOT/packaging/arch/production/PKGBUILD"
t "production integration PKGBUILD requires omarchy-boot-protection=1" test $? -eq 0
grep -q "'omarchy-boot-protection=1'" "$ROOT/packaging/arch/integration/PKGBUILD"
t "guest integration PKGBUILD requires omarchy-boot-protection=1" test $? -eq 0

mkdir -p "$TMP/build" "$TMP/pkgs" "$TMP/root/var/lib/pacman/local" \
    "$TMP/root/var/cache/pacman/pkg" "$TMP/root/etc/pacman.d/hooks" \
    "$TMP/root/usr/bin" "$TMP/root/usr/lib"
ln -s usr/bin "$TMP/root/bin"
ln -s usr/lib "$TMP/root/lib64"
cp /bin/sh "$TMP/root/usr/bin/sh"
while read -r library; do
    cp -L -- "$library" "$TMP/root/usr/lib/"
done < <(ldd /bin/sh | awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}')

build_mock() { # dir pkgname pkgver pkgrel extra_pkgbuild_lines marker
    local dir=$1 name=$2 ver=$3 rel=$4 extra=$5 marker=$6
    mkdir -p "$dir"
    cat >"$dir/PKGBUILD" <<EOF
pkgname=$name
pkgver=$ver
pkgrel=$rel
pkgdesc='offline dependency-contract fixture'
arch=('x86_64')
license=('MIT')
$extra
package() {
    install -Dm644 <(printf '%s\\n' '$marker') "\$pkgdir/usr/share/$name-marker"
}
EOF
    (cd "$dir" && PKGDEST="$dir/out" SRCDEST="$dir/src" makepkg --nodeps --noconfirm -f >"$dir/makepkg.log" 2>&1)
}

echo "== build mock packages =="
build_mock "$TMP/build/omarchy-4.6.1-1.4" omarchy 4.6.1 1.4 "provides=('omarchy-boot-protection=1')" "patched-4.6.1-1.4"
t "mock patched omarchy 4.6.1-1.4 built" test -f "$TMP/build/omarchy-4.6.1-1.4/out/omarchy-4.6.1-1.4-x86_64.pkg.tar.zst"
build_mock "$TMP/build/integration-8.4" omafaze-disk-integration 0.1.0 8.4 "depends=('omarchy-boot-protection=1')" "integration-8.4"
t "mock integration 0.1.0-8.4 built" test -f "$TMP/build/integration-8.4/out/omafaze-disk-integration-0.1.0-8.4-x86_64.pkg.tar.zst"
build_mock "$TMP/build/omarchy-4.6.2-unpatched" omarchy 4.6.2 1 "" "unpatched-4.6.2"
t "mock unpatched omarchy 4.6.2-1 built" test -f "$TMP/build/omarchy-4.6.2-unpatched/out/omarchy-4.6.2-1-x86_64.pkg.tar.zst"
build_mock "$TMP/build/omarchy-4.6.2-patched" omarchy 4.6.2 1 "provides=('omarchy-boot-protection=1')" "patched-4.6.2"
t "mock patched omarchy 4.6.2-1 built" test -f "$TMP/build/omarchy-4.6.2-patched/out/omarchy-4.6.2-1-x86_64.pkg.tar.zst"

mkdir -p "$TMP/pkgs/patched461" "$TMP/pkgs/integration" "$TMP/pkgs/unpatched462" "$TMP/pkgs/patched462"
cp "$TMP/build/omarchy-4.6.1-1.4/out/"*.pkg.tar.zst "$TMP/pkgs/patched461/"
cp "$TMP/build/integration-8.4/out/"*.pkg.tar.zst "$TMP/pkgs/integration/"
cp "$TMP/build/omarchy-4.6.2-unpatched/out/"*.pkg.tar.zst "$TMP/pkgs/unpatched462/"
cp "$TMP/build/omarchy-4.6.2-patched/out/"*.pkg.tar.zst "$TMP/pkgs/patched462/"

cat >"$TMP/pacman.conf" <<'EOF'
[options]
RootDir = /w/root/
DBPath = /w/root/var/lib/pacman/
CacheDir = /w/root/var/cache/pacman/pkg/
HookDir = /w/root/etc/pacman.d/hooks/
SigLevel = Never
LocalFileSigLevel = Never
EOF

run_pacman() {
    bwrap --unshare-all --uid 0 --gid 0 --cap-add CAP_SYS_CHROOT --die-with-parent --clearenv \
        --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
        --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
        --proc /proc --dev /dev --tmpfs /tmp --bind "$TMP" /w \
        --setenv PATH /usr/bin:/bin --setenv HOME /tmp \
        /usr/bin/pacman --config /w/pacman.conf "$@"
}

echo "== install patched omarchy + integration into isolated root =="
run_pacman -U --noconfirm /w/pkgs/patched461/omarchy-4.6.1-1.4-x86_64.pkg.tar.zst \
    >"$TMP/install-omarchy.log" 2>&1; rc=$?
t "initial patched omarchy install exits 0 (rc=$rc)" test "$rc" -eq 0
run_pacman -U --noconfirm /w/pkgs/integration/omafaze-disk-integration-0.1.0-8.4-x86_64.pkg.tar.zst \
    >"$TMP/install-integration.log" 2>&1; rc=$?
t "integration install resolves capability (rc=$rc)" test "$rc" -eq 0
grep -q '^omarchy 4.6.1-1.4$' <(run_pacman -Q omarchy 2>/dev/null)
t "installed omarchy is 4.6.1-1.4" test $? -eq 0
grep -q '^omafaze-disk-integration 0.1.0-8.4$' <(run_pacman -Q omafaze-disk-integration 2>/dev/null)
t "installed integration is 0.1.0-8.4" test $? -eq 0
grep -qx 'patched-4.6.1-1.4' "$TMP/root/usr/share/omarchy-marker"
t "initial patched marker present" test $? -eq 0

echo "== reject unpatched omarchy 4.6.2-1 upgrade =="
before_marker=$(sha256sum "$TMP/root/usr/share/omarchy-marker" | awk '{print $1}')
run_pacman -U --noconfirm /w/pkgs/unpatched462/omarchy-4.6.2-1-x86_64.pkg.tar.zst \
    >"$TMP/upgrade-unpatched.log" 2>&1; rc=$?
t "unpatched omarchy 4.6.2-1 upgrade rejected (rc=$rc)" test "$rc" -ne 0
grep -qi 'breaks dependency.*omarchy-boot-protection=1' "$TMP/upgrade-unpatched.log"
t "refusal names omarchy-boot-protection=1 dependency" test $? -eq 0
grep -q '^omarchy 4.6.1-1.4$' <(run_pacman -Q omarchy 2>/dev/null)
t "omarchy remains 4.6.1-1.4 after refusal" test $? -eq 0
grep -qx 'patched-4.6.1-1.4' "$TMP/root/usr/share/omarchy-marker"
t "patched marker unchanged after refusal" test $? -eq 0
test "$(sha256sum "$TMP/root/usr/share/omarchy-marker" | awk '{print $1}')" = "$before_marker"
t "marker digest unchanged after refusal" test $? -eq 0

echo "== accept patched omarchy 4.6.2-1 upgrade providing capability =="
run_pacman -U --noconfirm /w/pkgs/patched462/omarchy-4.6.2-1-x86_64.pkg.tar.zst \
    >"$TMP/upgrade-patched.log" 2>&1; rc=$?
t "patched omarchy 4.6.2-1 upgrade succeeds (rc=$rc)" test "$rc" -eq 0
grep -q '^omarchy 4.6.2-1$' <(run_pacman -Q omarchy 2>/dev/null)
t "installed omarchy is 4.6.2-1" test $? -eq 0
grep -qx 'patched-4.6.2' "$TMP/root/usr/share/omarchy-marker"
t "patched 4.6.2 marker present" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G5-3 DEPENDENCY CONTRACT TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
