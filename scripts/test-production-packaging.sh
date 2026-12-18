#!/usr/bin/env bash
# Packaging regression: production-issuer release binaries expose the
# production provisioning surface WITHOUT debug/disposable fixture
# interfaces, and refuse swtpm TCTI overrides in release builds.
set -Eeuo pipefail
umask 077

cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
BUILD_DIR=$(mktemp -d "$PWD/target/test-tmp/prod-pkg-build.XXXXXXXX")
trap 'rm -rf "$BUILD_DIR"' EXIT

echo "== building release production binaries into $BUILD_DIR"
CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=false cargo build --locked --release \
    --features production-issuer,initramfs \
    --bin omafaze-coordinator --bin omafaze-disk \
    --target-dir "$BUILD_DIR" 2>&1 | tail -2

COORD="$BUILD_DIR/release/omafaze-coordinator"
DISK="$BUILD_DIR/release/omafaze-disk"
[[ -x $COORD && -x $DISK ]] || { echo "FAIL: release binaries missing" >&2; exit 1; }
echo "release sha256 coordinator=$(sha256sum -- "$COORD" | cut -d' ' -f1)"
echo "release sha256 disk=$(sha256sum -- "$DISK" | cut -d' ' -f1)"

help_out=$("$COORD" --help 2>&1)
for want in create-production-signer-keys provision-production-issuer reconcile-protected; do
    grep -q -- "$want" <<<"$help_out" || { echo "FAIL: production command missing from release help: $want" >&2; exit 1; }
    echo "PASS production command present: $want"
done
for forbidden in sign-writer-digest physical-init-luks physical-provision physical-delete provision-disposable-issuer create-disposable-writer provision-fixture-simulator commit-migration-firmware-update apply-migration-dbx recover-issuer-pending; do
    if grep -q -- "$forbidden" <<<"$help_out"; then
        echo "FAIL: debug/disposable interface exposed in production release: $forbidden" >&2
        exit 1
    fi
    echo "PASS debug/disposable interface absent: $forbidden"
done

if ! command -v bwrap >/dev/null 2>&1; then
    echo "NOTE: bwrap unavailable; release TCTI-override refusal not exercised live"
    echo "PRODUCTION_PACKAGING_PASS (help surface only)"
    exit 0
fi

echo "== release TCTI override refusal (bwrap root, no TPM access needed)"
mkdir -p "$BUILD_DIR/issuer"
chmod 700 "$BUILD_DIR/issuer"
set +e
bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev \
    --bind "$BUILD_DIR/issuer" /omafaze-production-issuer \
    --ro-bind "$COORD" /coord \
    --setenv PATH /usr/bin:/bin \
    --setenv OMAFAZE_PRODUCTION_PROVISION YES-PROVISION-PRODUCTION-ISSUER \
    --setenv OMAFAZE_TEST_TCTI 'swtpm:path=/nonexistent/tpm.sock' \
    /coord create-production-signer-keys \
        --issuer-dir /omafaze-production-issuer \
        --writer-handle 2164261177 --delete-handle 2164261178 \
    >"$BUILD_DIR/override-test.log" 2>&1
rc=$?
set -e
cat "$BUILD_DIR/override-test.log"
if [[ $rc -ne 0 ]] && grep -q 'refused in release build' "$BUILD_DIR/override-test.log"; then
    echo "PASS release build refuses OMAFAZE_TEST_TCTI override"
else
    echo "FAIL release override refusal not observed (rc=$rc)" >&2
    exit 1
fi
for f in production-signer-intent.json production-provision-intent.json issuer-enrollment.json issuer-attempt.json writer-public.bin delete-public.bin; do
    [[ ! -e "$BUILD_DIR/issuer/$f" ]] || { echo "FAIL: override attempt created $f in issuer dir" >&2; exit 1; }
done
echo "PASS override attempt created no issuer provisioning state (signer intent is published only after connect)"

echo "PRODUCTION_PACKAGING_PASS"
