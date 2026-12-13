#!/usr/bin/env bash
# Regression tests for prepare-stage1-calibration.sh source-entry
# resolution, including invocation from a Type #2 (UKI) boot whose
# configured default is a Type #1 entry. Uses a fake ESP tree and a
# stub `bootctl` on PATH; runs --dry-run (no writes) plus one
# unprivileged --build missing-input check. No TPM/ESP access.
set -uo pipefail
umask 077
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1

TMP=$(mktemp -d "$PWD/target/test-tmp/stage1-resolution.XXXXXXXX")
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/esp/loader/entries" "$TMP/esp/omarchy-test" "$TMP/bin" "$TMP/out"
printf 'x' >"$TMP/esp/omarchy-test/vmlinuz"
printf 'y' >"$TMP/esp/omarchy-test/initramfs.img"
printf 'default omarchy-test.conf\ntimeout 0\n' >"$TMP/esp/loader/loader.conf"
cat >"$TMP/esp/loader/entries/omarchy-test.conf" <<'EOF'
title Test
linux /omarchy-test/vmlinuz
initrd /omarchy-test/initramfs.img
options root=/dev/mapper/root rw omafaze.fallback=omarchy-test.conf
version 6.0-test
EOF
printf 'key' >"$TMP/db.key"
printf 'crt' >"$TMP/db.crt"
cat >"$TMP/bin/bootctl" <<'EOF'
#!/bin/sh
# Simulate booted-from-Type#2-UKI state.
echo "           Current Entry: omafaze-calibration.efi"
exit 0
EOF
chmod +x "$TMP/bin/bootctl"

FAIL=0
run_case() {
    # $1 label, $2 expected-substring, rest: env assignments + mode
    local label="$1" expect="$2"; shift 2
    local out rc=0
    out=$(env -i PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP" ESP_DIR="$TMP/esp" \
        SIGNING_KEY="$TMP/db.key" SIGNING_CERT="$TMP/db.crt" "$@" \
        bash scripts/prepare-stage1-calibration.sh "${MODE:-}" 2>&1) || rc=$?
    if [[ $out == *"$expect"* ]]; then
        echo "PASS $label"
    else
        echo "FAIL $label (rc=$rc): expected substring: $expect"
        echo "$out" | head -20
        FAIL=1
    fi
}

echo "== A: Type#2 boot, configured Type#1 default resolves =="
MODE=--dry-run run_case "configured-default resolution" "entry source   : loader.conf default"
MODE=--dry-run run_case "kernel from Type1 entry" "present: KERNEL_PATH=$TMP/esp/omarchy-test/vmlinuz"
MODE=--dry-run run_case "initrd from Type1 entry" "present: INITRD_PATH=$TMP/esp/omarchy-test/initramfs.img"

echo "== B: explicit SOURCE_ENTRY =="
MODE=--dry-run run_case "SOURCE_ENTRY resolution" "entry source   : env:SOURCE_ENTRY" SOURCE_ENTRY=omarchy-test.conf

echo "== C: ambiguous KERNEL_PATH vs SOURCE_ENTRY rejected =="
MODE=--dry-run run_case "ambiguity rejected" "FAILED: ambiguous inputs: KERNEL_PATH=" SOURCE_ENTRY=omarchy-test.conf KERNEL_PATH=/nonexistent/other-vmlinuz

echo "== D: SOURCE_ENTRY missing file named =="
MODE=--dry-run run_case "SOURCE_ENTRY missing named" "FAILED: SOURCE_ENTRY file missing:" SOURCE_ENTRY=nope.conf

echo "== E: explicit KERNEL_PATH/INITRD_PATH without entry (dry-run ok) =="
MODE=--dry-run run_case "explicit paths dry-run" "present: KERNEL_PATH=$TMP/esp/omarchy-test/vmlinuz" \
    KERNEL_PATH="$TMP/esp/omarchy-test/vmlinuz" INITRD_PATH="$TMP/esp/omarchy-test/initramfs.img" ESP_DIR="$TMP/esp-empty"

echo "== F: build mode missing KERNEL_PATH named (unprivileged) =="
MODE=--build run_case "named missing KERNEL_PATH" "FAILED: KERNEL_PATH is unset/empty" \
    OUT_DIR="$TMP/out" ESP_DIR="$TMP/esp-empty"

echo "== G: build mode missing SIGNING_KEY named =="
MODE=--build run_case "named missing SIGNING_KEY" "FAILED: SIGNING_KEY file missing:" \
    OUT_DIR="$TMP/out" KERNEL_PATH="$TMP/esp/omarchy-test/vmlinuz" INITRD_PATH="$TMP/esp/omarchy-test/initramfs.img" SIGNING_KEY="$TMP/nope.key"

if [[ $FAIL -eq 0 ]]; then echo "ALL STAGE1 RESOLUTION TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
