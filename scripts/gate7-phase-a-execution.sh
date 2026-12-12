#!/usr/bin/env bash
# Gate 7 Phase A execution procedure (disposable physical validation).
#
# Reviewed scope (see docs/HARDWARE_VALIDATION.md, proposal section):
# build and stage the physical-fixture binary in a root-owned protected
# directory with SHA-256 verification, create and recovery-verify a
# disposable regular-file LUKS2 volume, recheck exact handle
# availability, provision four disposable TPM resources with staged
# resumable persistence, genesis both NV indices, and verify genesis
# state read-only. Phase B/C (extends, interruption, reboot, deletion)
# are NOT performed by this script.
#
# Run interactively from the repository root as the owning user. The
# script prompts for sudo (at most a few cached authentications) and
# for the disposable LUKS passphrase (luksFormat, header backup,
# test-passphrase, header restore, test-passphrase). It stops on the
# first failure; provisioning is resumable by rerunning it.
set -u
umask 077

cd "$(dirname -- "$0")/.." || exit 2
FIXTURE_DIR="${GATE7_FIXTURE_DIR:-/root/omafaze-physical-fixture}"
LUKS_FILE="$FIXTURE_DIR/disposable-luks.img"
STAGED="$FIXTURE_DIR/omafaze-coordinator"
# Fresh unique build directory per run (never a shared/reused target dir,
# so no stale or stub artifact can be staged). GATE7_TARGET_DIR exists
# only as an offline-test override.
BUILD_DIR="${GATE7_TARGET_DIR:-$(mktemp -d "$PWD/target/physical-fixture-build.XXXXXXXX")}"
mkdir -p -- "$BUILD_DIR"
BUILT="$BUILD_DIR/release/omafaze-coordinator"
ENV_CONFIRM="OMAFAZE_PHYSICAL_FIXTURE=DISPOSABLE-PHYSICAL-FIXTURE"

step() {
    local label=$1
    shift
    echo "== $label"
    if "$@"; then
        echo "ok: $label"
    else
        echo "FAILED: $label (fix the cause and rerun; provisioning stages resume)" >&2
        exit 1
    fi
}

echo "Gate 7 Phase A: build physical-fixture binary"
SOURCE_REV=$(git rev-parse HEAD)
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "FAILED: source tree has uncommitted tracked changes; commit the reviewed revision first" >&2
    exit 1
fi
echo "source revision: $SOURCE_REV"
echo "build dir: $BUILD_DIR"
CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true cargo build --locked --release \
    --features physical-fixture,fault-injection \
    --bin omafaze-coordinator --target-dir "$BUILD_DIR" \
    || { echo "FAILED: cargo build" >&2; exit 1; }
printf '%s\n' "$SOURCE_REV" >"$BUILD_DIR/source-revision.txt"
built_sha=$(sha256sum -- "$BUILT" | cut -d' ' -f1)
echo "built sha256: $built_sha"
# Guard against stale/stub artifacts: the built file must be an ELF binary.
built_file_type=$(file -- "$BUILT")
case "$built_file_type" in
    *"ELF 64-bit LSB pie executable, x86-64"*) echo "built ELF verified: $built_file_type" ;;
    *) echo "FAILED: built artifact is not an x86-64 ELF executable: $built_file_type" >&2; exit 1 ;;
esac
built_magic=$(head -c 4 -- "$BUILT" | od -An -tx1 | tr -d ' \n')
if [ "$built_magic" != "7f454c46" ]; then
    echo "FAILED: built artifact is not an ELF binary (magic=$built_magic); refusing to stage" >&2
    exit 1
fi

echo "Gate 7 Phase A: stage binary in root-owned protected directory"
sudo install -d -m 0700 -- "$FIXTURE_DIR" || { echo "FAILED: fixture dir install" >&2; exit 1; }
sudo install -m 0755 -- "$BUILT" "$STAGED" || { echo "FAILED: binary staging" >&2; exit 1; }
staged_sha=$(sudo sha256sum -- "$STAGED" | cut -d' ' -f1)
if [ "$staged_sha" != "$built_sha" ]; then
    echo "FAILED: staged binary hash mismatch (built=$built_sha staged=$staged_sha)" >&2
    exit 1
fi
staged_magic=$(sudo head -c 4 -- "$STAGED" | od -An -tx1 | tr -d ' \n')
if [ "$staged_magic" != "7f454c46" ]; then
    echo "FAILED: staged binary is not an ELF binary (magic=$staged_magic)" >&2
    exit 1
fi
echo "staged sha256 verified: $staged_sha"

echo "Gate 7 Phase A: existing fixture directory inventory (names/sizes only)"
sudo ls -la -- "$FIXTURE_DIR" || { echo "FAILED: cannot list fixture directory" >&2; exit 1; }

# Fail fast if the staged binary's CLI surface does not cover every
# subcommand this procedure invokes (regression guard for revision 3).
cli_help=$(sudo "$STAGED" --help 2>&1) || { echo "FAILED: staged binary --help" >&2; exit 1; }
for required in physical-init-luks physical-preflight physical-provision physical-verify; do
    if ! grep -q -- "$required" <<<"$cli_help"; then
        echo "FAILED: staged binary is missing subcommand $required" >&2
        exit 1
    fi
done
echo "staged CLI surface verified"

if sudo test -f "$FIXTURE_DIR/luks-setup.json"; then
    echo "ok: disposable LUKS already initialized (skipping init; existing fixture state is preserved)"
else
    # No completed setup record: any fixture LUKS files present are
    # unverified partial artifacts. This procedure never deletes them
    # automatically; run scripts/gate7-phase-a-precheck.sh first, review,
    # remove only the listed disposable paths manually if appropriate,
    # then rerun this procedure.
    partial_found=0
    for stale in "$LUKS_FILE" "$FIXTURE_DIR/disposable-luks.header" "$FIXTURE_DIR/restore-test.img"; do
        if sudo test -e "$stale"; then
            partial_found=1
            sudo ls -l -- "$stale" || true
        fi
    done
    if [ "$partial_found" -eq 1 ]; then
        echo "FAILED: unverified partial disposable LUKS files present (listed above)." >&2
        echo "Run scripts/gate7-phase-a-precheck.sh, review the inventory, remove only the listed disposable paths manually if you confirm they are partial fixture artifacts, then rerun this procedure." >&2
        exit 1
    fi
    step "disposable LUKS create + header backup + restore verification" \
        sudo env "$ENV_CONFIRM" "$STAGED" physical-init-luks \
        --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR"
fi

step "handle availability preflight (anchor 0x01500137, witness 0x01500138, writer 0x81000137, delete 0x81000138)" \
    sudo env "$ENV_CONFIRM" "$STAGED" physical-preflight \
    --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR"

step "provision four disposable resources + genesis (budget: 2 NV genesis writes)" \
    sudo env "$ENV_CONFIRM" "$STAGED" physical-provision \
    --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR"

verify_out=$(sudo env "$ENV_CONFIRM" "$STAGED" physical-verify \
    --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
    || { echo "FAILED: verify genesis state" >&2; exit 1; }
echo "ok: verify genesis state (read-only)"
echo "PHASE_A_EVIDENCE staged_sha256=$staged_sha source_revision=$SOURCE_REV $verify_out"
echo "PHASE_A_COMPLETE staged_sha256=$staged_sha fixture_dir=$FIXTURE_DIR build_dir=$BUILD_DIR"
