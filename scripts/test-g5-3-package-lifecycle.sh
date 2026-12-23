#!/usr/bin/env bash
# Real .pkg.tar.zst upgrade / handback / uninstall scriptlet regression in an
# isolated pacman root. Requires the canonical -7.1 baseline archive, the
# rebuilt native candidate archive, and the rebuilt production integration
# candidate archive. No host package database or filesystem is modified.
set -uo pipefail
umask 077
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

for t in pacman makepkg bsdtar bwrap openssl; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP package-lifecycle: missing $t"; exit 0; }
done

find_latest() { # glob
    ls -t $1 2>/dev/null | head -n1 || true
}
NATIVE_PACKAGE="${OMAFAZE_NATIVE_PACKAGE:-$(find_latest "$ROOT/target/test-tmp/g5-3-*/pkgs/omarchy-4.6.1-1.4-*.pkg.tar.zst")}"
PRODUCTION_PACKAGE="${PRODUCTION_PACKAGE:-$(find_latest "$ROOT/target/test-tmp/g5-3-*/pkgs/omafaze-disk-integration-0.1.0-8.*-*.pkg.tar.zst")}"
BASELINE_PACKAGE="${OMAFAZE_BASELINE_PACKAGE:-$HOME/.local/state/m6-candidate-0.1.0-7.1/omafaze-disk-integration-0.1.0-7.1-x86_64.pkg.tar.zst}"
for p in "$NATIVE_PACKAGE" "$PRODUCTION_PACKAGE" "$BASELINE_PACKAGE"; do
    [[ -n $p && -f $p ]] || { echo "SKIP package-lifecycle: package archive missing: ${p:-unset}"; exit 0; }
done

TMP=$(mktemp -d "$ROOT/target/test-tmp/g5-3-pkg-lifecycle.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

R="$TMP/root"
mkdir -p "$R/var/lib/pacman/local" "$R/var/cache/pacman/pkg" \
    "$R/etc/pacman.d/hooks" "$R/usr/bin" "$R/usr/lib" "$R/etc/omafaze-disk" \
    "$R/boot/EFI/Linux" "$R/var/lib/omafaze-disk/issuer" "$R/run" "$R/tmp" "$R/dev"
ln -s usr/bin "$R/bin"
ln -s usr/lib "$R/lib"
ln -s usr/lib "$R/lib64"

copy_bin() {
    local src=$1 base real lib
    base=$(basename -- "$src")
    real=$(readlink -f -- "$src")
    cp -L -- "$real" "$R/usr/bin/$base" || return 1
    chmod 0755 "$R/usr/bin/$base"
    while read -r lib; do
        [[ -n $lib ]] || continue
        cp -L -- "$lib" "$R/usr/lib/$(basename -- "$lib")" || return 1
    done < <(ldd "$real" 2>/dev/null | awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}')
}
for b in bash install stat sha256sum mktemp mv rm cp chmod ln sync cat tr \
         readlink basename dirname mkdir grep awk sed find openssl flock date; do
    copy_bin "$(command -v "$b")" || { echo "FAIL copy_bin $b"; exit 1; }
done
ln -s bash "$R/usr/bin/sh"
# CA certificate comes from the native candidate payload at runtime.

mkdir -p "$TMP/pkgs"
cp -- "$NATIVE_PACKAGE" "$TMP/pkgs/native.pkg.tar.zst"
cp -- "$PRODUCTION_PACKAGE" "$TMP/pkgs/candidate.pkg.tar.zst"
cp -- "$BASELINE_PACKAGE" "$TMP/pkgs/baseline.pkg.tar.zst"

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

# Sentinels that must survive install/upgrade/uninstall.
printf 'recovery-uki-sentinel' >"$R/boot/EFI/Linux/omafaze-recovery.efi"
printf 'issuer-sentinel' >"$R/var/lib/omafaze-disk/issuer/issuer-attempt.json"
REC_SHA=$(sha256sum "$R/boot/EFI/Linux/omafaze-recovery.efi" | awk '{print $1}')
ISS_SHA=$(sha256sum "$R/var/lib/omafaze-disk/issuer/issuer-attempt.json" | awk '{print $1}')
# Native omarchy-boot-systemd publisher hooks override the stock mkinitcpio
# hooks of the same names. Simulate the -7.1 mask set on an enrolled host.
cat >"$R/etc/pacman.d/hooks/90-mkinitcpio-install.hook" <<'HOOKEOF'
[Trigger]
Operation = Install
Type = Path
Target = usr/share/never-match/*
[Action]
Description = native omarchy-boot mkinitcpio install hook
When = PostTransaction
Exec = /bin/true
HOOKEOF
cat >"$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook" <<'HOOKEOF'
[Trigger]
Operation = Remove
Type = Path
Target = usr/share/never-match/*
[Action]
Description = native omarchy-boot mkinitcpio remove hook
When = PostTransaction
Exec = /bin/true
HOOKEOF
ln -sfn /dev/null "$R/etc/pacman.d/hooks/90-omarchy-boot-splash.hook"

echo "== install native candidate package via real pacman =="
run_pacman -U --noconfirm --nodeps --nodeps /w/pkgs/native.pkg.tar.zst >"$TMP/native-install.log" 2>&1; rc=$?
t "native candidate package installs via pacman (rc=$rc)" test "$rc" -eq 0
t "native protection helpers installed" test -f "$R/usr/lib/omarchy/boot-protection/lib.sh" -a -f "$R/usr/lib/omarchy/boot-protection/adapter-mkinitcpio"
t "native capability recorded in pacman db" grep -q '^%PROVIDES%$' "$R/var/lib/pacman/local/omarchy-4.6.1-1.4/desc"
grep -q '^omarchy-boot-protection=1$' "$R/var/lib/pacman/local/omarchy-4.6.1-1.4/desc"
t "pacman db provides omarchy-boot-protection=1" test $? -eq 0

echo "== install canonical -7.1 baseline integration via real pacman =="
run_pacman -U --noconfirm --nodeps --nodeps /w/pkgs/baseline.pkg.tar.zst >"$TMP/baseline-install.log" 2>&1; rc=$?
t "baseline -7.1 package installs via pacman (rc=$rc)" test "$rc" -eq 0
t "baseline global fragment installed" test -f "$R/etc/mkinitcpio.conf.d/01-omafaze-disk.conf"
t "baseline defer wrapper installed" test -f "$R/usr/local/bin/omarchy-boot-sync"
t "baseline defer drop-ins installed" test -f "$R/usr/lib/systemd/system/omarchy-boot-sync.service.d/10-omafaze-defer.conf" -a -f "$R/usr/lib/systemd/system/omarchy-boot-confirm.service.d/10-omafaze-defer.conf"
grep -q '^omafaze-disk-integration 0.1.0-7.1$' <(run_pacman -Q omafaze-disk-integration 2>/dev/null)
t "installed baseline version is 0.1.0-7.1" test $? -eq 0

# Enrolled marker + prior Omafaze-owned mask (for upgrade restoration).
mkdir -p "$R/usr/share/omarchy/default/boot"
cp /usr/share/omarchy/default/boot/omarchy-secure-boot-ca.pem \
   "$R/usr/share/omarchy/default/boot/omarchy-secure-boot-ca.pem"
: >"$R/etc/omafaze-disk/enrolled"
mkdir -p "$R/var/lib/omafaze-disk/hook-backups/units"
cat >"$R/var/lib/omafaze-disk/hook-backups/90-omarchy-boot-splash.hook" <<'HOOKEOF'
[Trigger]
Operation = Install
Type = Path
Target = usr/share/never-match/*
[Action]
Description = prior splash hook
When = PostTransaction
Exec = /bin/true
HOOKEOF
cp -a "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook" \
    "$R/var/lib/omafaze-disk/hook-backups/60-mkinitcpio-remove.hook"
cp -a "$R/etc/pacman.d/hooks/90-mkinitcpio-install.hook" \
    "$R/var/lib/omafaze-disk/hook-backups/90-mkinitcpio-install.hook"
printf '90-omarchy-boot-splash.hook\n60-mkinitcpio-remove.hook\n90-mkinitcpio-install.hook\n' \
    >"$R/var/lib/omafaze-disk/hook-backups/masked-hooks.list"
ln -sfn /dev/null "$R/etc/pacman.d/hooks/90-omarchy-boot-splash.hook"
ln -sfn /dev/null "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook"
ln -sfn /dev/null "$R/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
printf 'prior sync unit\n' >"$R/var/lib/omafaze-disk/hook-backups/units/omarchy-boot-sync.service"
printf 'omarchy-boot-sync.service\n' >"$R/var/lib/omafaze-disk/hook-backups/masked-units.list"
ln -sfn /dev/null "$R/etc/systemd/system/omarchy-boot-sync.service" 2>/dev/null || {
    mkdir -p "$R/etc/systemd/system"; ln -sfn /dev/null "$R/etc/systemd/system/omarchy-boot-sync.service";
}
# Keep an unrecorded administrator unit mask that must survive.
mkdir -p "$R/etc/systemd/system"
ln -sfn /dev/null "$R/etc/systemd/system/omarchy-boot-confirm.service"

echo "== real pacman upgrade -7.1 -> candidate (0.1.0-8.x) =="
run_pacman -U --noconfirm --nodeps --nodeps /w/pkgs/candidate.pkg.tar.zst >"$TMP/upgrade.log" 2>&1; rc=$?
t "candidate upgrade exits 0 (rc=$rc)" test "$rc" -eq 0
grep -qE '^omafaze-disk-integration 0.1.0-8\.[0-9]+$' <(run_pacman -Q omafaze-disk-integration 2>/dev/null)
t "installed integration version is 0.1.0-8.x" test $? -eq 0
# 8.6+ decoupling additions (present only in newer candidates).
_CANDIDATE_86=0
if bsdtar -tf "$PRODUCTION_PACKAGE" | grep -qx 'usr/bin/omafaze-auto-reconcile'; then
    _CANDIDATE_86=1
    t "8.6 auto-reconcile binary installed" test -f "$R/usr/bin/omafaze-auto-reconcile"
    t "8.6 auto-stage hook installed" test -f "$R/etc/pacman.d/hooks/95-omarchy-omafaze-auto-stage.hook"
    t "8.6 coordination hooks installed" test -f "$R/etc/pacman.d/hooks/01-omarchy-boot-coordination.hook" -a -f "$R/etc/pacman.d/hooks/02-omafaze-ownership-removal-guard.hook"
    t "8.6 boot-sync defer guard installed" test -f "$R/usr/lib/systemd/system/omarchy-boot-sync.service.d/10-omafaze-guard.conf"
    t "8.6 boot-confirm guard installed" test -f "$R/usr/lib/systemd/system/omarchy-boot-confirm.service.d/10-omafaze-guard.conf"
    t "8.6 packaged assembler scripts installed" test -f "$R/usr/lib/omafaze-disk/scripts/g4-assemble-production-successor.sh"
    t "8.6 stock 91 initcpio hook shadowed while protected" test -L "$R/etc/pacman.d/hooks/91-omarchy-initcpio-rebuild.hook" -a "$(readlink "$R/etc/pacman.d/hooks/91-omarchy-initcpio-rebuild.hook")" = "/dev/null"
    t "8.6 stock 90 boot-splash hook shadowed while protected" test -L "$R/etc/pacman.d/hooks/90-omarchy-boot-splash.hook" -a "$(readlink "$R/etc/pacman.d/hooks/90-omarchy-boot-splash.hook")" = "/dev/null"
fi
t "obsolete global fragment removed on upgrade" test ! -e "$R/etc/mkinitcpio.conf.d/01-omafaze-disk.conf"
t "obsolete defer wrapper removed on upgrade" test ! -e "$R/usr/local/bin/omarchy-boot-sync"
t "obsolete defer drop-ins removed on upgrade" test ! -e "$R/usr/lib/systemd/system/omarchy-boot-sync.service.d/10-omafaze-defer.conf" -a ! -e "$R/usr/lib/systemd/system/omarchy-boot-confirm.service.d/10-omafaze-defer.conf"
t "private production config/validator installed" test -f "$R/usr/lib/omafaze-disk/mkinitcpio-production.conf" -a -f "$R/usr/lib/omafaze-disk/validate-initramfs.py"
t "ownership config activated root-owned 0600" test -f "$R/var/lib/omarchy/boot/omafaze-ownership.conf" -a "$(stat -c%a "$R/var/lib/omarchy/boot/omafaze-ownership.conf")" = "600"
grep -qx 'MODE=protected' "$R/var/lib/omarchy/boot/omafaze-ownership.conf"
t "ownership config MODE=protected" test $? -eq 0
grep -qx 'NATIVE_VERSION=4.6.1-1.4' "$R/var/lib/omarchy/boot/omafaze-ownership.conf"
t "ownership config records native version 4.6.1-1.4" test $? -eq 0
if [[ $_CANDIDATE_86 -eq 1 ]]; then
    # 8.6+: legacy masks restored, then stock hooks re-shadowed while
    # protected; prior content preserved in owned backups.
    t "prior splash hook re-shadowed while protected" test -L "$R/etc/pacman.d/hooks/90-omarchy-boot-splash.hook" -a "$(readlink "$R/etc/pacman.d/hooks/90-omarchy-boot-splash.hook")" = "/dev/null"
    grep -q 'prior splash hook' "$R/var/lib/omafaze-disk/hook-backups/90-omarchy-boot-splash.hook"
    t "prior splash hook content preserved in backup" test $? -eq 0
else
    t "prior Omafaze-owned hook mask restored" test -f "$R/etc/pacman.d/hooks/90-omarchy-boot-splash.hook" -a ! -L "$R/etc/pacman.d/hooks/90-omarchy-boot-splash.hook"
    grep -q 'prior splash hook' "$R/etc/pacman.d/hooks/90-omarchy-boot-splash.hook"
    t "restored hook content preserved" test $? -eq 0
fi
t "prior Omafaze-owned unit mask restored" test -f "$R/etc/systemd/system/omarchy-boot-sync.service" -a ! -L "$R/etc/systemd/system/omarchy-boot-sync.service"
t "admin unit mask preserved" test -L "$R/etc/systemd/system/omarchy-boot-confirm.service" -a "$(readlink "$R/etc/systemd/system/omarchy-boot-confirm.service")" = "/dev/null"
if [[ $_CANDIDATE_86 -eq 1 ]]; then
    t "stock 60-mkinitcpio-remove hook shadowed while protected" test -L "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook" -a "$(readlink "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook")" = "/dev/null"
    grep -q 'native omarchy-boot mkinitcpio remove hook' "$R/var/lib/omafaze-disk/hook-backups/60-mkinitcpio-remove.hook"
    t "60 hook content preserved in backup" test $? -eq 0
    t "stock 90-mkinitcpio-install hook shadowed while protected" test -L "$R/etc/pacman.d/hooks/90-mkinitcpio-install.hook" -a "$(readlink "$R/etc/pacman.d/hooks/90-mkinitcpio-install.hook")" = "/dev/null"
    grep -q 'native omarchy-boot mkinitcpio install hook' "$R/var/lib/omafaze-disk/hook-backups/90-mkinitcpio-install.hook"
    t "90 hook content preserved in backup" test $? -eq 0
else
    t "native 60-mkinitcpio-remove hook restored unmasked on upgrade" test -f "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook" -a ! -L "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook"
    grep -q 'native omarchy-boot mkinitcpio remove hook' "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook"
    t "restored 60-mkinitcpio-remove hook content preserved" test $? -eq 0
    t "native 90-mkinitcpio-install hook restored unmasked on upgrade" test -f "$R/etc/pacman.d/hooks/90-mkinitcpio-install.hook" -a ! -L "$R/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
    grep -q 'native omarchy-boot mkinitcpio install hook' "$R/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
    t "restored 90-mkinitcpio-install hook content preserved" test $? -eq 0
fi
if [[ -e "$R/var/lib/omafaze-disk/hook-backups/masked-hooks.list" ]]; then
    # Legacy masks are restored on upgrade; only the stock-hook
    # shadow recordings may remain.
    t "legacy mask manifest cleared (stock shadows may remain)" \
        test "$(sort "$R/var/lib/omafaze-disk/hook-backups/masked-hooks.list" | tr '\n' ' ')" = \
             "60-mkinitcpio-remove.hook 90-mkinitcpio-install.hook 90-omarchy-boot-splash.hook 91-omarchy-initcpio-rebuild.hook "
else
    t "legacy mask manifest cleared after upgrade" test ! -e "$R/var/lib/omafaze-disk/hook-backups/masked-hooks.list"
fi
t "recovery UKI sentinel preserved" test "$(sha256sum "$R/boot/EFI/Linux/omafaze-recovery.efi" | awk '{print $1}')" = "$REC_SHA"
t "issuer sentinel preserved" test "$(sha256sum "$R/var/lib/omafaze-disk/issuer/issuer-attempt.json" | awk '{print $1}')" = "$ISS_SHA"

echo "== handback-gated uninstall and rollback restoration =="
# Add another Omafaze-owned hook mask after upgrade for pre_remove restoration.
cat >"$R/var/lib/omafaze-disk/hook-backups/60-mkinitcpio-remove.hook" <<'HOOKEOF'
[Trigger]
Operation = Install
Type = Path
Target = usr/share/never-match/*
[Action]
Description = post-upgrade owned mask
When = PostTransaction
Exec = /bin/true
HOOKEOF
printf '60-mkinitcpio-remove.hook\n' >"$R/var/lib/omafaze-disk/hook-backups/masked-hooks.list"
ln -sfn /dev/null "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook"
if run_pacman -R --noconfirm --nodeps --nodeps omafaze-disk-integration >"$TMP/remove-refused.log" 2>&1; then
    rc=0
else
    rc=$?
fi
t "pacman removal refused while protected ownership active (rc=$rc)" test "$rc" -ne 0
grep -q '^omafaze-disk-integration 0.1.0-8.4$' <(run_pacman -Q omafaze-disk-integration 2>/dev/null)
t "package remains installed after refused removal" test $? -eq 0
t "ownership config preserved after refused removal" test -f "$R/var/lib/omarchy/boot/omafaze-ownership.conf"
t "owned mask remains while removal refused" test -L "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook"
# Explicit operator handback.
rm -f "$R/var/lib/omarchy/boot/omafaze-ownership.conf"
run_pacman -R --noconfirm --nodeps --nodeps omafaze-disk-integration >"$TMP/remove.log" 2>&1; rc=$?
t "pacman removal succeeds after explicit handback (rc=$rc)" test "$rc" -eq 0
t "package db entry removed" test ! -e "$R/var/lib/pacman/local/omafaze-disk-integration-0.1.0-8.4"
t "owned hook restored on uninstall" test -f "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook" -a ! -L "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook"
grep -q 'post-upgrade owned mask' "$R/etc/pacman.d/hooks/60-mkinitcpio-remove.hook"
t "restored uninstall hook content preserved" test $? -eq 0
t "enrolled marker removed on uninstall" test ! -e "$R/etc/omafaze-disk/enrolled"
t "restored 90-mkinitcpio-install hook untouched on uninstall" test -f "$R/etc/pacman.d/hooks/90-mkinitcpio-install.hook" -a ! -L "$R/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
grep -q 'native omarchy-boot mkinitcpio install hook' "$R/etc/pacman.d/hooks/90-mkinitcpio-install.hook"
t "restored 90-mkinitcpio-install hook content preserved through uninstall" test $? -eq 0
t "admin unit mask preserved on uninstall" test -L "$R/etc/systemd/system/omarchy-boot-confirm.service" -a "$(readlink "$R/etc/systemd/system/omarchy-boot-confirm.service")" = "/dev/null"
t "recovery UKI sentinel preserved through uninstall" test "$(sha256sum "$R/boot/EFI/Linux/omafaze-recovery.efi" | awk '{print $1}')" = "$REC_SHA"
t "issuer sentinel preserved through uninstall" test "$(sha256sum "$R/var/lib/omafaze-disk/issuer/issuer-attempt.json" | awk '{print $1}')" = "$ISS_SHA"
t "integration binaries removed on uninstall" test ! -e "$R/usr/bin/omafaze-omarchy-sync" -a ! -e "$R/usr/lib/omafaze-disk/mkinitcpio-production.conf"

if [[ $FAIL -eq 0 ]]; then echo "ALL G5-3 PACKAGE LIFECYCLE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
