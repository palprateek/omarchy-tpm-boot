#!/usr/bin/env bash
# Gate 7 Phase A precheck (READ-ONLY).
#
# Verifies, before any Phase A rerun:
#   - device identities still match the Gate 7 recorded values;
#   - the four reserved fixture handles are free;
#   - the Gate 7 baseline NV/persistent inventories are preserved exactly;
#   - fixture directory contents (names, sizes, owners, modes, types,
#     hashes) — the staged binary is identified by `file` type and
#     SHA-256 only and is NEVER executed by this script;
#   - whether partial LUKS files exist that require manual removal.
# This script deletes nothing and changes no TPM/host state. Elevated
# reads go through per-command sudo after one interactive prompt.
set -u
umask 077

FIXTURE_DIR="${GATE7_FIXTURE_DIR:-/root/omafaze-physical-fixture}"
EXPECTED_LUKS_UUID="2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab"
EXPECTED_ESP_PARTUUID="8bea67a7-4a79-4847-995b-59b8b9cb7f4e"
EXPECTED_BTRFS_UUID="7039500c-76f5-48de-95a3-fc627a347d3b"
BASELINE_NV="0x01410001 0x01410002 0x01410003 0x01410005 0x0160c013 0x01800100 0x01810008 0x01820002 0x01820003 0x01880001 0x01880002 0x01880011 0x0197b6f9 0x01c00002 0x01c0000a 0x01c00016 0x01c00100 0x01c00101 0x01c10102 0x01c10104 0x01c10106 0x01c101c0 0x01d10200 0x01d10201 0x01d10202"
BASELINE_PERSISTENT="0x81000001 0x81000002 0x81000009 0x81010001 0x81800000 0x81800001"
failures=0

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1"; failures=$((failures + 1)); }
note() { printf 'NOTE: %s\n' "$1"; }

# --- Device identity (unprivileged reads) ---
product_name=$(cat /sys/class/dmi/id/product_name 2>/dev/null)
product_version=$(cat /sys/class/dmi/id/product_version 2>/dev/null)
case "$product_name/$product_version" in
    *83UR*15IPH11*) pass "DMI identity $product_name / $product_version" ;;
    *) fail "DMI identity mismatch: $product_name / $product_version" ;;
esac
luks_uuid=$(lsblk -nro UUID /dev/nvme0n1p2 2>/dev/null | head -n 1)
[ "$luks_uuid" = "$EXPECTED_LUKS_UUID" ] && pass "LUKS UUID matches record" || fail "LUKS UUID mismatch"
esp_partuuid=$(lsblk -nro PARTUUID /dev/nvme0n1p1 2>/dev/null | head -n 1)
[ "$esp_partuuid" = "$EXPECTED_ESP_PARTUUID" ] && pass "ESP PARTUUID matches record" || fail "ESP PARTUUID mismatch"
btrfs_uuid=$(findmnt -nro UUID / 2>/dev/null | head -n 1)
[ "$btrfs_uuid" = "$EXPECTED_BTRFS_UUID" ] && pass "Btrfs UUID matches record" || fail "Btrfs UUID mismatch"

# --- Elevation (one prompt; per-command sudo afterwards) ---
if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
else
    sudo -v || { echo "ABORT: sudo authentication failed" >&2; exit 2; }
    SUDO="sudo -n"
fi
# shellcheck disable=SC2086
run_sudo() { timeout 60 $SUDO "$@"; }

# --- TPM handle inventory vs baseline + reservations ---
nv_live=$(run_sudo tpm2_getcap -T device:/dev/tpmrm0 handles-nv-index 2>/dev/null | grep -oE '0x[0-9a-fA-F]+' | tr 'A-F' 'a-f' | sort -u)
if [ -z "$nv_live" ]; then
    fail "could not read NV handles (tpm2_getcap failed or empty)"
else
    for reserved in 0x01500137 0x01500138; do
        if printf '%s\n' "$nv_live" | grep -qx "$reserved"; then
            fail "reserved NV index $reserved is allocated"
        else
            pass "reserved NV index $reserved is free"
        fi
    done
    baseline_set=$(printf '%s\n' $BASELINE_NV | sort -u)
    if [ "$nv_live" = "$baseline_set" ]; then
        pass "NV inventory exactly matches Gate 7 baseline (25 indices, none added/removed)"
    else
        fail "NV inventory differs from Gate 7 baseline (diff below)"
        diff <(printf '%s\n' "$baseline_set") <(printf '%s\n' "$nv_live") || true
    fi
fi

persistent_live=$(run_sudo tpm2_getcap -T device:/dev/tpmrm0 handles-persistent 2>/dev/null | grep -oE '0x[0-9a-fA-F]+' | tr 'A-F' 'a-f' | sort -u)
if [ -z "$persistent_live" ]; then
    fail "could not read persistent handles (tpm2_getcap failed or empty)"
else
    for reserved in 0x81000137 0x81000138; do
        if printf '%s\n' "$persistent_live" | grep -qx "$reserved"; then
            fail "reserved persistent handle $reserved is allocated"
        else
            pass "reserved persistent handle $reserved is free"
        fi
    done
    baseline_persistent_set=$(printf '%s\n' $BASELINE_PERSISTENT | sort -u)
    if [ "$persistent_live" = "$baseline_persistent_set" ]; then
        pass "persistent inventory exactly matches Gate 7 baseline (6 handles)"
    else
        fail "persistent inventory differs from Gate 7 baseline (diff below)"
        diff <(printf '%s\n' "$baseline_persistent_set") <(printf '%s\n' "$persistent_live") || true
    fi
fi

# --- Fixture directory inventory (metadata + hashes; never executes files) ---
if run_sudo test -d "$FIXTURE_DIR"; then
    echo "--- fixture directory: $FIXTURE_DIR"
    run_sudo ls -la -- "$FIXTURE_DIR" || fail "cannot list fixture directory"
    echo "--- fixture file identities (stat + sha256 of regular files)"
    run_sudo sh -c '
        for f in "$1"/* "$1"/.*.omafaze-*; do
            [ -f "$f" ] || continue
            stat -c "file=%n type=%F mode=%a owner=%U size=%s links=%h" -- "$f"
            sha256sum -- "$f"
            file -- "$f"
        done
    ' _ "$FIXTURE_DIR" || fail "fixture file inventory failed"
    staged="$FIXTURE_DIR/omafaze-coordinator"
    if run_sudo test -f "$staged"; then
        staged_type=$(run_sudo file -- "$staged")
        case "$staged_type" in
            *"ELF 64-bit"*) note "staged binary is an ELF executable (will be overwritten by hash-verified staging in Phase A procedure)" ;;
            *"shell script"*) note "staged binary is a shell script (stale stub/dummy artifact; Phase A procedure will overwrite it after hash verification)" ;;
            *) note "staged binary type: $staged_type" ;;
        esac
    else
        note "no staged binary present"
    fi
    if run_sudo test -f "$FIXTURE_DIR/luks-setup.json"; then
        pass "completed LUKS setup record present (init will be skipped; state preserved)"
        run_sudo cat -- "$FIXTURE_DIR/luks-setup.json" || true
    else
        note "no completed LUKS setup record"
        partial_found=0
        for known in disposable-luks.img disposable-luks.header restore-test.img; do
            if run_sudo test -e "$FIXTURE_DIR/$known"; then
                partial_found=1
                run_sudo ls -l -- "$FIXTURE_DIR/$known" || true
                if [ "$known" = "disposable-luks.img" ]; then
                    run_sudo cryptsetup luksUUID -- "$FIXTURE_DIR/$known" || true
                fi
            fi
        done
        if [ "$partial_found" -eq 1 ]; then
            echo "ACTION_REQUIRED: partial disposable LUKS files listed above have no setup record."
            echo "Review them, then remove ONLY those exact paths manually, e.g.:"
            echo "  sudo rm -- $FIXTURE_DIR/disposable-luks.img $FIXTURE_DIR/disposable-luks.header $FIXTURE_DIR/restore-test.img"
            echo "This precheck deletes nothing."
            failures=$((failures + 1))
        else
            pass "no partial LUKS files present (clean init expected)"
        fi
    fi
    if run_sudo test -f "$FIXTURE_DIR/physical-state.json"; then
        note "physical-state.json present; summary (stage/generation/writes/deleted only):"
        run_sudo python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
print("stage=%s generation=%s nv_data_writes=%s deleted=%s pending=%s" % (
    d.get("stage"), d.get("generation"), d.get("nv_data_writes"),
    d.get("deleted"), d.get("pending") is not None))
' "$FIXTURE_DIR/physical-state.json" || fail "cannot parse physical-state.json summary"
    fi
else
    fail "fixture directory $FIXTURE_DIR missing or unreadable"
fi

if [ "$failures" -eq 0 ]; then
    echo "PRECHECK_PASS"
    exit 0
fi
echo "PRECHECK_DONE_WITH_FAILURES count=$failures"
exit 1
