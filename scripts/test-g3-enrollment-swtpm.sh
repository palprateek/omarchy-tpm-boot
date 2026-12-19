#!/usr/bin/env bash
# Real-swtpm enrollment chain test (Gate G3 step 0).
#
# Builds the ignored production_enrollment_seal_unseal_swtpm test
# (production-issuer + isolated-production-test + initramfs) and
# runs it inside a bubblewrap sandbox against a disposable swtpm:
# provision -> approval signer generation -> enroll (sealed
# object + LUKS slot 3 on a disposable LUKS file) -> approval
# signatures -> early unseal -> LUKS test-unlock with the
# unsealed secret -> idempotent rerun. Skips cleanly when
# bwrap/swtpm/cryptsetup are unavailable.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

skip() { echo "SKIP g3-enrollment-swtpm: $*"; exit 0; }
for t in bwrap cargo cryptsetup openssl python3; do
    command -v "$t" >/dev/null 2>&1 || skip "required tool missing: $t"
done
SWTPM=""
SWTPM_LIB=""
if command -v swtpm >/dev/null 2>&1; then SWTPM=$(command -v swtpm);
elif [[ -x $ROOT/target/test-tmp/verified-tools2/usr/bin/swtpm ]]; then
    SWTPM="$ROOT/target/test-tmp/verified-tools2/usr/bin/swtpm"
    SWTPM_LIB="$ROOT/target/test-tmp/verified-tools2/usr/lib:$ROOT/target/test-tmp/verified-tools2/usr/lib/swtpm"
    export LD_LIBRARY_PATH="$SWTPM_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
else skip "swtpm unavailable"; fi

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-enrollment.XXXXXXXX")
trap 'kill "$SWPID" 2>/dev/null || true; if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
mkdir -p "$TMP/state"

echo "== building enrollment test binary =="
cargo test --locked --features production-issuer,isolated-production-test,initramfs \
    --lib production_enrollment_seal_unseal_swtpm --no-run >"$TMP/build.log" 2>&1 \
    || { echo "FAIL test binary build"; tail -20 "$TMP/build.log"; exit 1; }
TESTBIN=""
# Parse the exact lib-test binary Cargo just built; newest-by-mtime is
# unreliable when other feature profiles were built afterwards.
TESTBIN=$(sed -n 's/.*Executable unittests src\/lib.rs (\(.*\))/\1/p' "$TMP/build.log" | head -n1)
if [[ -z $TESTBIN || ! -x $TESTBIN ]]; then
    TESTBIN=$(find "$ROOT/target/debug/build/omafaze-disk" -path '*/out/omafaze_disk-*' -type f -executable -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n1 | cut -d' ' -f2-)
fi
[[ -n $TESTBIN && -x $TESTBIN ]] || TESTBIN="$ROOT/$TESTBIN"
[[ -n $TESTBIN && -x $TESTBIN ]] || { echo "FAIL test binary not found"; exit 1; }
echo "test binary: $TESTBIN sha256=$(sha256sum -- "$TESTBIN" | awk '{print $1}')"

truncate -s 64M "$TMP/volume.img"
"$SWTPM" socket --tpm2 --tpmstate "dir=$TMP/state,lock" \
    --server "type=unixio,path=$TMP/tpm.sock,mode=0666" \
    --ctrl "type=unixio,path=$TMP/tpm.sock.ctrl,mode=0600" \
    --flags not-need-init,startup-clear >"$TMP/swtpm.log" 2>&1 &
SWPID=$!
for _ in $(seq 1 50); do [[ -S $TMP/tpm.sock ]] && break; sleep 0.1; done
[[ -S $TMP/tpm.sock ]] || { echo "FAIL swtpm start"; cat "$TMP/swtpm.log"; exit 1; }
chmod 0666 "$TMP/tpm.sock" 2>/dev/null || true

echo "== running enrollment chain in sandbox (uid 0) =="
bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp \
    --bind "$TMP" /w \
    --bind "$TMP/volume.img" /dev/omafaze-volume \
    --ro-bind "$TESTBIN" /testbin \
    --ro-bind "$ROOT" /repo \
    --setenv PATH /usr/bin:/bin \
    --setenv LD_LIBRARY_PATH "$SWTPM_LIB" \
    --setenv OMAFAZE_TEST_TCTI "swtpm:path=/w/tpm.sock" \
    --setenv HOME /tmp \
    --setenv G3_TEST_LUKS_DEVICE /dev/omafaze-volume \
    --setenv G3_REPO_ROOT /repo \
    /testbin --ignored --exact tpm::native::issuer::tests::production_enrollment_seal_unseal_swtpm \
        --test-threads=1 --nocapture >"$TMP/run.log" 2>&1
rc=$?
tail -20 "$TMP/run.log"

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }
t "enrollment chain test-binary exited 0 (rc=$rc)" test "$rc" -eq 0
grep -q "production_enrollment_seal_unseal_swtpm" "$TMP/run.log"; t "test ran by name" test $? -eq 0
if grep -q "FAILED\|panicked" "$TMP/run.log"; then
    echo "FAIL chain errors present"; FAIL=1
else
    echo "PASS no chain errors"
fi

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 ENROLLMENT SWTMP TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
