#!/usr/bin/env bash
# Regression test: every physical-* subcommand invoked by the Phase A
# execution procedure must exist in the release binary built with the
# exact Phase A feature flags. Guards against execution-script/CLI drift
# (the revision-3 incident where physical-init-luks was never registered).
set -euo pipefail
umask 077

cd "$(dirname -- "$0")/.."
BIN="${COORDINATOR_BIN:-target/physical-fixture-build/release/omafaze-coordinator}"

if [ ! -x "$BIN" ]; then
    CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true cargo build --locked --release \
        --features physical-fixture,fault-injection \
        --bin omafaze-coordinator --target-dir target/physical-fixture-build
fi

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
