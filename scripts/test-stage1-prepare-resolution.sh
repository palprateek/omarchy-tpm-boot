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
mkdir -p "$TMP/efivars" "$TMP/efivars-insyde-only" "$TMP/efivars-empty" \
    "$TMP/dmi-untrusted" "$TMP/dmi-trusted"
printf '\x07\x00\x00\x00fake-db-variable-bytes' >"$TMP/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
printf '\x07\x00\x00\x00insyde-db-variable-bytes' >"$TMP/efivars-insyde-only/db-8be4df61-93ca-11d2-aa0d-00e098032b8c"
printf 'QEMU\n' >"$TMP/dmi-untrusted/sys_vendor"
printf 'QEMU\n' >"$TMP/dmi-untrusted/product_name"
printf 'QEMU\n' >"$TMP/dmi-untrusted/bios_vendor"
printf '1.0\n' >"$TMP/dmi-untrusted/bios_version"
printf 'LENOVO\n' >"$TMP/dmi-trusted/sys_vendor"
printf 'IdeaPad Slim 3 15IPH11\n' >"$TMP/dmi-trusted/product_name"
printf 'LENOVO\n' >"$TMP/dmi-trusted/bios_vendor"
printf 'TTCN19WW\n' >"$TMP/dmi-trusted/bios_version"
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

echo "== H: firmware db variable discovery (dry-run) =="
MODE=--dry-run run_case "canonical db candidate present" "present: firmware db candidate $TMP/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f" \
    EFIVARS_DIR="$TMP/efivars" DMI_DIR="$TMP/dmi-untrusted"
MODE=--dry-run run_case "Insyde db rejected when DMI untrusted" "MISSING (build would fail): firmware db variable" \
    EFIVARS_DIR="$TMP/efivars-insyde-only" DMI_DIR="$TMP/dmi-untrusted"
MODE=--dry-run run_case "Insyde db accepted when DMI trusted" "present: firmware db candidate $TMP/efivars-insyde-only/db-8be4df61-93ca-11d2-aa0d-00e098032b8c" \
    EFIVARS_DIR="$TMP/efivars-insyde-only" DMI_DIR="$TMP/dmi-trusted"
MODE=--dry-run run_case "DB_VAR_FILE override present" "present: DB_VAR_FILE=$TMP/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f (env override)" \
    DB_VAR_FILE="$TMP/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"

echo "== I: build mode missing firmware db named (unprivileged) =="
MODE=--build run_case "named missing firmware db" "FAILED: firmware db EFI variable not found" \
    OUT_DIR="$TMP/out" KERNEL_PATH="$TMP/esp/omarchy-test/vmlinuz" INITRD_PATH="$TMP/esp/omarchy-test/initramfs.img" \
    EFIVARS_DIR="$TMP/efivars-empty" DMI_DIR="$TMP/dmi-untrusted"
MODE=--build run_case "named missing DB_VAR_FILE" "FAILED: DB_VAR_FILE file missing:" \
    OUT_DIR="$TMP/out" KERNEL_PATH="$TMP/esp/omarchy-test/vmlinuz" INITRD_PATH="$TMP/esp/omarchy-test/initramfs.img" \
    DB_VAR_FILE="$TMP/nope-db.bin"

echo "== J: CANDIDATE_MARKER validation (unprivileged) =="
MODE=--build run_case "invalid marker rejected" "FAILED: CANDIDATE_MARKER must match" \
    OUT_DIR="$TMP/out" KERNEL_PATH="$TMP/esp/omarchy-test/vmlinuz" INITRD_PATH="$TMP/esp/omarchy-test/initramfs.img" \
    EFIVARS_DIR="$TMP/efivars" CANDIDATE_MARKER='bad marker!'
MODE=--build run_case "valid marker reaches root check" "FAILED: --build must run as root" \
    OUT_DIR="$TMP/out" KERNEL_PATH="$TMP/esp/omarchy-test/vmlinuz" INITRD_PATH="$TMP/esp/omarchy-test/initramfs.img" \
    EFIVARS_DIR="$TMP/efivars" CANDIDATE_MARKER='stage1-prospective-1'

if [[ $FAIL -eq 0 ]]; then echo "ALL STAGE1 RESOLUTION TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
