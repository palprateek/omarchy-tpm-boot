#!/usr/bin/env bash
# Regression tests for scripts/verify-initrd-elf-closure.py (the
# filesystem-aware ELF closure check used by g3-verify-candidate.sh).
#
# Covers: merged-/usr and conventional layouts, relative/absolute
# in-root symlinks, missing interpreter, dangling/cyclic links,
# host-escape rejection, missing direct/transitive dependencies,
# misleading substring filenames, missing mandatory helpers,
# missing TPM TCTI backend, missing readelf, static busybox, and
# a real mkinitcpio-generated initrd extracted and verified.
# Extracted binaries are never executed.
set -uo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
HELPER="$ROOT/scripts/verify-initrd-elf-closure.py"
TMP="$(mktemp -d "$ROOT/target/test-tmp/g3-verify-closure.XXXXXX")" || exit 1
FAIL=0
t() { if "$@" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; FAIL=1; fi; }
note() { echo "NOTE $*"; }

command -v readelf >/dev/null 2>&1 || { echo "SKIP: readelf unavailable on test host"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP: python3 unavailable"; exit 0; }
PY="$(command -v python3)"

# ldd-resolved library paths for a host binary (excluding interpreter).
libs_for() {
    ldd "$1" 2>/dev/null | awk '/=> \//{print $3}' | sort -u
}

# copy_lib_closure ROOT LIBDIR HOSTBIN...
copy_closure() {
    local root="$1" libdir="$2"; shift 2
    local bin lib base
    for bin in "$@"; do
        for lib in $(libs_for "$bin"); do
            base="$(basename "$lib")"
            # libtss2 libs etc: copy dereferenced content at soname path
            cp -L -- "$lib" "$root/$libdir/$base" 2>/dev/null || true
        done
    done
}

HOST_BINS=()
for b in /usr/bin/tr /usr/bin/dmsetup /usr/bin/mount /usr/bin/umount /usr/bin/blkid; do
    [[ -x $b ]] && HOST_BINS+=("$b")
done
for cand in /usr/bin/modprobe /bin/modprobe /sbin/modprobe; do
    if [[ -x $cand ]]; then HOST_BINS+=("$cand"); MODPROBE_SRC="$cand"; break; fi
done
[[ -n ${MODPROBE_SRC:-} ]] || { echo "SKIP: modprobe not found on test host"; exit 0; }
OMAFAZE_SRC="/usr/bin/omafaze-disk"
[[ -x $OMAFAZE_SRC ]] || OMAFAZE_SRC="/usr/bin/tr"
BUSYBOX_SRC="/usr/lib/initcpio/busybox"
[[ -x $BUSYBOX_SRC ]] || { echo "SKIP: mkinitcpio busybox not found"; exit 0; }

build_tree() {
    # $1=root $2=layout(merged|conventional)
    local root="$1" layout="$2" libdir
    mkdir -p "$root/usr/bin" "$root/usr/lib"
    if [[ $layout == merged ]]; then
        libdir="usr/lib"
        mkdir -p "$root/usr/lib"
        ln -sfn usr/lib "$root/lib"
        ln -sfn usr/lib "$root/lib64"
        ln -sfn lib "$root/usr/lib64"
        cp -L -- /usr/lib64/ld-linux-x86-64.so.2 "$root/usr/lib/ld-linux-x86-64.so.2" || return 1
    else
        libdir="lib"
        mkdir -p "$root/lib" "$root/lib64" "$root/usr/lib"
        cp -L -- /usr/lib64/ld-linux-x86-64.so.2 "$root/lib64/ld-linux-x86-64.so.2" || return 1
    fi
    local b
    for b in "${HOST_BINS[@]}" "$OMAFAZE_SRC" "$BUSYBOX_SRC"; do
        cp -L -- "$b" "$root/usr/bin/$(basename "$b")" || return 1
    done
    cp -L -- "$OMAFAZE_SRC" "$root/usr/bin/omafaze-disk" || return 1
    cp -L -- "$BUSYBOX_SRC" "$root/usr/bin/busybox" || return 1
    ln -sfn busybox "$root/usr/bin/sh"
    copy_closure "$root" "$libdir" "${HOST_BINS[@]}" "$OMAFAZE_SRC" "$BUSYBOX_SRC"
    # TCTI device backend + closure
    if [[ -e /usr/lib/libtss2-tcti-device.so.0 ]]; then
        cp -L -- /usr/lib/libtss2-tcti-device.so.0 "$root/$libdir/libtss2-tcti-device.so.0" || return 1
        copy_closure "$root" "$libdir" /usr/lib/libtss2-tcti-device.so.0
    fi
    # Exercise symlink forms on libc:
    if [[ $layout == merged ]]; then
        # relative soname symlink: libc.so.6 -> libc-2.40.so (relative)
        if [[ -f $root/usr/lib/libc.so.6 && ! -L $root/usr/lib/libc.so.6 ]]; then
            mv "$root/usr/lib/libc.so.6" "$root/usr/lib/libc-2.40.so"
            ln -s libc-2.40.so "$root/usr/lib/libc.so.6"
        fi
    else
        # absolute in-root symlink: /lib/libc.so.6 -> /usr/lib/libc.so.6.real
        if [[ -f $root/lib/libc.so.6 && ! -L $root/lib/libc.so.6 ]]; then
            mv "$root/lib/libc.so.6" "$root/usr/lib/libc.so.6.real"
            ln -s /usr/lib/libc.so.6.real "$root/lib/libc.so.6"
        fi
    fi
}

run_helper() { # root [extra args...]
    local root="$1"; shift
    "$PY" "$HELPER" "$root" "$@"
}

expect_pass() { # label root [args]
    local label="$1" root="$2"; shift 2
    if run_helper "$root" "$@" >"$TMP/last.log" 2>&1; then
        echo "PASS $label"
    else
        echo "FAIL $label"; sed 's/^/    /' "$TMP/last.log" | head -5; FAIL=1
    fi
}
expect_fail() { # label root pattern [args]
    local label="$1" root="$2" pat="$3"; shift 3
    if run_helper "$root" "$@" >"$TMP/last.log" 2>&1; then
        echo "FAIL $label (unexpectedly passed)"; FAIL=1
    elif grep -qiE "$pat" "$TMP/last.log"; then
        echo "PASS $label"
    else
        echo "FAIL $label (wrong failure):"; sed 's/^/    /' "$TMP/last.log" | head -5; FAIL=1
    fi
}

echo "== positive layouts =="
build_tree "$TMP/merged" merged || { echo "FAIL build merged tree"; exit 1; }
expect_pass "merged-/usr layout (physical form)" "$TMP/merged"
build_tree "$TMP/conventional" conventional || { echo "FAIL build conventional tree"; exit 1; }
expect_pass "conventional layout + absolute symlink" "$TMP/conventional"

echo "== negative mutations on merged tree =="
clone() { rm -rf "$TMP/$1"; cp -a "$TMP/merged" "$TMP/$1"; }

clone neg-interp; rm -f "$TMP/neg-interp/usr/lib/ld-linux-x86-64.so.2"
expect_fail "missing interpreter rejected" "$TMP/neg-interp" "interpreter"

clone neg-dangling; rm -f "$TMP/neg-dangling/usr/lib/libc-2.40.so"; ln -sfn ./nonexistent-libc.so "$TMP/neg-dangling/usr/lib/libc.so.6"
expect_fail "dangling symlink rejected" "$TMP/neg-dangling" "dangling"

clone neg-cycle
ln -sfn libc-cycle2.so.1 "$TMP/neg-cycle/usr/lib/libc.so.6"
ln -sfn libc.so.6 "$TMP/neg-cycle/usr/lib/libc-cycle2.so.1"
expect_fail "cyclic symlink rejected" "$TMP/neg-cycle" "cycle"

clone neg-escape-abs
ln -sfn /etc/hostname "$TMP/neg-escape-abs/usr/lib/libc.so.6"
expect_fail "absolute symlink to host path not resolved against host" "$TMP/neg-escape-abs" "missing|dangling"

clone neg-escape-rel
ln -sfn ../../../etc/passwd "$TMP/neg-escape-rel/usr/lib/libc.so.6"
expect_fail "relative symlink escaping root rejected" "$TMP/neg-escape-rel" "escape"

clone neg-direct
rm -f "$TMP/neg-direct/usr/lib/libc.so.6" "$TMP/neg-direct/usr/lib/libc-2.40.so"
expect_fail "missing direct dependency rejected" "$TMP/neg-direct" "libc.so.6"

# transitive: pick a soname needed by a staged library (not by any exe)
TRANS=""
for lib in "$TMP"/merged/usr/lib/libdevmapper.so.1.02 "$TMP"/merged/usr/lib/libcryptsetup.so.12; do
    [[ -e $lib ]] || continue
    for need in $(readelf -d "$lib" 2>/dev/null | awk '/NEEDED/{gsub(/[\[\]]/,"",$NF); print $NF}'); do
        skip=0
        for b in "${HOST_BINS[@]}" "$OMAFAZE_SRC" "$BUSYBOX_SRC"; do
            readelf -d "$b" 2>/dev/null | grep -qF "[$need]" && skip=1
        done
        [[ $skip -eq 0 ]] && { TRANS="$need"; break 2; }
    done
done
if [[ -n $TRANS ]]; then
    clone neg-transitive; rm -f "$TMP/neg-transitive/usr/lib/$TRANS"
    expect_fail "missing transitive dependency rejected ($TRANS)" "$TMP/neg-transitive" "$TRANS"
else
    note "SKIP transitive subcase (no library-only dependency found on this host)"
fi

clone neg-substring
cp -L -- /usr/lib/libc.so.6 "$TMP/neg-substring/usr/lib/libc.so.6.evil" 2>/dev/null || true
rm -f "$TMP/neg-substring/usr/lib/libc.so.6" "$TMP/neg-substring/usr/lib/libc-2.40.so"
expect_fail "misleading substring filename does not satisfy soname" "$TMP/neg-substring" "libc.so.6"

clone neg-helper; rm -f "$TMP/neg-helper/usr/bin/tr"
expect_fail "missing mandatory helper tr rejected" "$TMP/neg-helper" "tr"

clone neg-tcti; rm -f "$TMP/neg-tcti/usr/lib/libtss2-tcti-device.so.0"*
expect_fail "missing TPM TCTI device backend rejected" "$TMP/neg-tcti" "TCTI"

clone neg-cache; mkdir -p "$TMP/neg-cache/etc"; : > "$TMP/neg-cache/etc/ld.so.cache"
expect_fail "ld.so.cache presence rejected" "$TMP/neg-cache" "ld.so.cache"

echo "== tooling / static =="
mkdir -p "$TMP/empty-path"
if env -i PATH="$TMP/empty-path" "$PY" "$HELPER" "$TMP/merged" >"$TMP/last.log" 2>&1; then
    echo "FAIL missing readelf unexpectedly passed"; FAIL=1
elif grep -qi "readelf" "$TMP/last.log"; then
    echo "PASS missing readelf fails closed"
else
    echo "FAIL missing readelf wrong failure:"; sed 's/^/    /' "$TMP/last.log" | head -5; FAIL=1
fi

STATIC_BB=""
if [[ -x $ROOT/target/test-tmp/busybox-pkg/usr/bin/busybox ]]; then
    STATIC_BB="$ROOT/target/test-tmp/busybox-pkg/usr/bin/busybox"
elif command -v gcc >/dev/null 2>&1 && echo 'int main(void){return 0;}' | gcc -static -x c - -o "$TMP/static-probe" 2>/dev/null; then
    STATIC_BB="$TMP/static-probe"
fi
if [[ -n $STATIC_BB ]]; then
    mkdir -p "$TMP/static/usr/bin"
    cp -- "$STATIC_BB" "$TMP/static/usr/bin/busybox"; chmod +x "$TMP/static/usr/bin/busybox"
    ln -sfn busybox "$TMP/static/usr/bin/sh"
    expect_pass "static busybox (no interp/deps)" "$TMP/static" --exe /usr/bin/busybox --exe /usr/bin/sh --tcti-soname ""
else
    note "SKIP static busybox subcase (no static binary available)"
fi

echo "== real mkinitcpio fixture =="
mkdir -p "$TMP/mkinit"
cat >"$TMP/mkinit/mkinitcpio.conf" <<EOF
MODULES=(btrfs)
BINARIES=()
FILES=()
HOOKS=(base udev microcode block omafaze-disk filesystems)
COMPRESSION="zstd"
EOF
cat >"$TMP/mkinit/inner.sh" <<EOF
#!/usr/bin/env bash
set -uo pipefail
mount -t tmpfs tmpfs /etc/initcpio
mount -t tmpfs tmpfs /etc/mkinitcpio.conf.d
mount -t tmpfs tmpfs /etc/omafaze-disk
mount -t tmpfs tmpfs /var/lib/omafaze-disk
mount --bind "$TMP/mkinit/mkinitcpio.conf" /etc/mkinitcpio.conf
mkdir -p /etc/initcpio/install /etc/initcpio/hooks /var/lib/omafaze-disk/enrollment
cp "$ROOT/integrations/omarchy/mkinitcpio-install-omafaze-disk" /etc/initcpio/install/omafaze-disk
cp "$ROOT/integrations/omarchy/mkinitcpio-hook-omafaze-disk" /etc/initcpio/hooks/omafaze-disk
touch /etc/omafaze-disk/enrolled
for f in enrollment.json signer.pub sealed.pub sealed.priv; do printf 'x' > /var/lib/omafaze-disk/enrollment/\$f; done
mkinitcpio -k "\$(uname -r)" -g "$TMP/mkinit/initrd.img"
EOF
KVER="$(uname -r)"
unshare -Urm bash "$TMP/mkinit/inner.sh" >"$TMP/mkinit/build.log" 2>&1 || true
if [[ -s $TMP/mkinit/initrd.img ]]; then
    mkdir -p "$TMP/mkinit/root"
    (cd "$TMP/mkinit/root" && lsinitcpio -x "$TMP/mkinit/initrd.img" >>"$TMP/mkinit/build.log" 2>&1)
    expect_pass "real mkinitcpio initrd (extracted tree)" "$TMP/mkinit/root"
else
    echo "FAIL real mkinitcpio fixture build"; tail -15 "$TMP/mkinit/build.log"; FAIL=1
fi

if [[ $FAIL -eq 0 ]]; then
    echo "ALL G3 VERIFY CLOSURE TESTS PASS"
    rm -rf "$TMP"
else
    echo "FAILURES PRESENT (tree kept: $TMP)"
    exit 1
fi
