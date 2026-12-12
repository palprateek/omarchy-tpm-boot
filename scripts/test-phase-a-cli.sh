#!/usr/bin/env bash
# Regression test: every physical-* subcommand invoked by the Phase A
# execution procedure must exist in the release binary built with the
# exact Phase A feature flags, in an isolated temporary build directory
# (never a shared/reused Cargo target dir, so no stale or stub artifact
# can be picked up). Guards against execution-script/CLI drift (the
# revision-3 incident where physical-init-luks was never registered).
set -euo pipefail
umask 077

cd "$(dirname -- "$0")/.."
BIN="${COORDINATOR_BIN:-}"

cleanup() {
    if [ -n "${TEST_BUILD_DIR:-}" ]; then
        rm -rf -- "$TEST_BUILD_DIR"
    fi
}
trap cleanup EXIT

if [ -z "$BIN" ]; then
    TEST_BUILD_DIR=$(mktemp -d "$PWD/target/phase-a-cli-test.XXXXXXXX")
    CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true cargo build --locked --release \
        --features physical-fixture,fault-injection \
        --bin omafaze-coordinator --target-dir "$TEST_BUILD_DIR"
    BIN="$TEST_BUILD_DIR/release/omafaze-coordinator"
fi

# The artifact under test must be a real x86-64 ELF executable.
file_type=$(file -- "$BIN")
case "$file_type" in
    *"ELF 64-bit LSB pie executable, x86-64"*) echo "ok: ELF verified: $file_type" ;;
    *) echo "FAILED: $BIN is not an x86-64 ELF executable: $file_type" >&2; exit 1 ;;
esac

help=$("$BIN" --help)
status=0
required_cmds=$({
    grep -oE '\$STAGED" physical-[a-z-]+' scripts/gate7-phase-a-execution.sh | awk '{print $2}'
    grep -oE '^for required in .*' scripts/gate7-phase-a-execution.sh | grep -oE 'physical-[a-z-]+'
} | sort -u)
for cmd in $required_cmds; do
    if grep -q -- "$cmd" <<<"$help"; then
        echo "ok: $cmd present in CLI"
    else
        echo "MISSING CLI subcommand used by execution script: $cmd" >&2
        status=1
    fi
done
for cmd in $(grep -oE 'physical-[a-z-]+' <<<"$help" | sort -u); do
    if ! grep -q -- "$cmd" scripts/gate7-phase-a-execution.sh; then
        echo "note: CLI subcommand $cmd is not invoked by the Phase A procedure (intentional if Phase B/C-only)"
    fi
done
if [ "$status" -eq 0 ]; then
    echo "PASS: Phase A execution script and release CLI are in sync ($BIN)"
fi
exit "$status"
