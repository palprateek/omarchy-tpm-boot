#!/usr/bin/env bash
# Offline real-pacman dependency-resolution regression for the decoupled
# boot-provider contract (docs/OMARCHY_DECOUPLING.md):
#   * production omafaze-disk-integration requires only the unversioned
#     virtual `omarchy-boot` (no patched-omarchy capability dep);
#   * omafaze-boot-systemd provides `omarchy-boot` and conflicts with the
#     stock omarchy-boot-systemd publisher package;
#   * stock omarchy installs/upgrades cleanly against the provider, with
#     no IgnorePkg and no rebase of a locally patched omarchy.
# Builds mock packages only; never installs into the host database.
# (The guest edition intentionally keeps the patched-native dependency
# for disposable qualification; see packaging/arch/integration.)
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
grep -q "^provides=('omarchy-boot')$" "$ROOT/packaging/arch/boot-systemd/PKGBUILD"
t "provider PKGBUILD declares provides=('omarchy-boot')" test $? -eq 0
grep -q "conflicts=('omarchy-boot' 'omarchy-boot-systemd'" "$ROOT/packaging/arch/boot-systemd/PKGBUILD"
t "provider PKGBUILD conflicts stock publisher packages" test $? -eq 0
grep -q "'omarchy-boot'" "$ROOT/packaging/arch/production/PKGBUILD"
t "production integration requires omarchy-boot" test $? -eq 0
if grep '^depends=' "$ROOT/packaging/arch/production/PKGBUILD" | grep -q 'omarchy-boot-protection'; then rc=1; else rc=0; fi
t "production integration no longer requires patched omarchy capability" test "$rc" -eq 0
grep -q "'omarchy-boot-protection=1'" "$ROOT/packaging/arch/integration/PKGBUILD"
t "guest integration still requires omarchy-boot-protection=1 (disposable only)" test $? -eq 0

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
build_mock "$TMP/build/provider" omafaze-boot-systemd 0.1.0 1 \
    "provides=('omarchy-boot') conflicts=('omarchy-boot' 'omarchy-boot-systemd' 'limine-mkinitcpio-hook' 'limine-snapper-sync' 'limine')" "provider"
t "mock omafaze-boot-systemd built" test -f "$TMP/build/provider/out/omafaze-boot-systemd-0.1.0-1-x86_64.pkg.tar.zst"
build_mock "$TMP/build/stock-publisher" omarchy-boot-systemd 4.6.2 1 \
    "provides=('omarchy-boot')" "stock-publisher"
t "mock stock omarchy-boot-systemd built" test -f "$TMP/build/stock-publisher/out/omarchy-boot-systemd-4.6.2-1-x86_64.pkg.tar.zst"
build_mock "$TMP/build/omarchy462" omarchy 4.6.2 1 "depends=('omarchy-boot')" "stock-omarchy-4.6.2"
t "mock stock omarchy 4.6.2-1 built" test -f "$TMP/build/omarchy462/out/omarchy-4.6.2-1-x86_64.pkg.tar.zst"
build_mock "$TMP/build/omarchy463" omarchy 4.6.3 1 "depends=('omarchy-boot')" "stock-omarchy-4.6.3"
t "mock stock omarchy 4.6.3-1 built" test -f "$TMP/build/omarchy463/out/omarchy-4.6.3-1-x86_64.pkg.tar.zst"
build_mock "$TMP/build/integration" omafaze-disk-integration 0.1.0 8.6 \
    "depends=('omarchy-boot')" "integration-8.6"
t "mock integration 0.1.0-8.6 built" test -f "$TMP/build/integration/out/omafaze-disk-integration-0.1.0-8.6-x86_64.pkg.tar.zst"

mkdir -p "$TMP/pkgs"
cp "$TMP/build/provider/out/"*.pkg.tar.zst "$TMP/pkgs/"
cp "$TMP/build/stock-publisher/out/"*.pkg.tar.zst "$TMP/pkgs/"
cp "$TMP/build/omarchy462/out/"*.pkg.tar.zst "$TMP/pkgs/"
cp "$TMP/build/omarchy463/out/"*.pkg.tar.zst "$TMP/pkgs/"
cp "$TMP/build/integration/out/"*.pkg.tar.zst "$TMP/pkgs/"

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

echo "== stock omarchy alone is refused (provider required) =="
run_pacman -U --noconfirm /w/pkgs/omarchy-4.6.2-1-x86_64.pkg.tar.zst \
    >"$TMP/omarchy-alone.log" 2>&1; rc=$?
t "stock omarchy without any omarchy-boot provider rejected (rc=$rc)" test "$rc" -ne 0
grep -qi "omarchy-boot.*dependency\|dependency.*omarchy-boot\|satisfy dependency 'omarchy-boot'" "$TMP/omarchy-alone.log"
t "refusal names omarchy-boot dependency" test $? -eq 0

echo "== provider + stock omarchy + integration install cleanly =="
run_pacman -U --noconfirm /w/pkgs/omafaze-boot-systemd-0.1.0-1-x86_64.pkg.tar.zst \
    >"$TMP/install-provider.log" 2>&1; rc=$?
t "provider install exits 0 (rc=$rc)" test "$rc" -eq 0
run_pacman -U --noconfirm /w/pkgs/omarchy-4.6.2-1-x86_64.pkg.tar.zst \
    >"$TMP/install-omarchy.log" 2>&1; rc=$?
t "stock omarchy 4.6.2 install resolves provider (rc=$rc)" test "$rc" -eq 0
run_pacman -U --noconfirm /w/pkgs/omafaze-disk-integration-0.1.0-8.6-x86_64.pkg.tar.zst \
    >"$TMP/install-integration.log" 2>&1; rc=$?
t "integration install resolves omarchy-boot (rc=$rc)" test "$rc" -eq 0
grep -q '^omarchy 4.6.2-1$' <(run_pacman -Q omarchy 2>/dev/null)
t "installed omarchy is stock 4.6.2-1" test $? -eq 0
grep -q '^omafaze-boot-systemd 0.1.0-1$' <(run_pacman -Q omafaze-boot-systemd 2>/dev/null)
t "installed provider recorded" test $? -eq 0
grep -qx 'provider' "$TMP/root/usr/share/omafaze-boot-systemd-marker"
t "provider marker present" test $? -eq 0

echo "== competing stock publisher is refused by provider conflicts =="
run_pacman -U --noconfirm /w/pkgs/omarchy-boot-systemd-4.6.2-1-x86_64.pkg.tar.zst \
    >"$TMP/install-stock-publisher.log" 2>&1; rc=$?
t "stock omarchy-boot-systemd install rejected (rc=$rc)" test "$rc" -ne 0
grep -qi 'conflict.*omarchy-boot-systemd\|omarchy-boot-systemd.*conflict' "$TMP/install-stock-publisher.log"
t "refusal names the publisher conflict" test $? -eq 0
if run_pacman -Q omarchy-boot-systemd >/dev/null 2>&1; then rc=1; else rc=0; fi
t "stock publisher not installed after refusal" test "$rc" -eq 0

echo "== upstream omarchy upgrade applies with provider (no IgnorePkg) =="
run_pacman -U --noconfirm /w/pkgs/omarchy-4.6.3-1-x86_64.pkg.tar.zst \
    >"$TMP/upgrade-omarchy.log" 2>&1; rc=$?
t "stock omarchy 4.6.3 upgrade succeeds (rc=$rc)" test "$rc" -eq 0
grep -q '^omarchy 4.6.3-1$' <(run_pacman -Q omarchy 2>/dev/null)
t "installed omarchy is 4.6.3-1" test $? -eq 0
grep -qx 'stock-omarchy-4.6.3' "$TMP/root/usr/share/omarchy-marker"
t "upgraded stock marker present" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G5-3 DEPENDENCY CONTRACT TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
