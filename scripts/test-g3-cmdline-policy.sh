#!/usr/bin/env bash
# Unit tests for the semantic embedded-cmdline policy
# (scripts/g3-cmdline-policy.py as used by g3-verify-candidate.sh).
# Positive: subvol=@ and subvol=/@ (equivalent representations),
# extra rootflags items. Negative: wrong/snapshot subvolumes,
# duplicate/conflicting rootflags, enrollment-token defects,
# mapper defects, quoted tokens.
set -uo pipefail
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
POLICY="$PWD/scripts/g3-cmdline-policy.py"
BASE="cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:omafaze-root root=/dev/mapper/omafaze-root rw omafaze.esp=PARTUUID=8bea67a7-4a79-4847-995b-59b8b9cb7f4e"

FAIL=0
pass_case() { # $1=label $2=cmdline
    if python3 "$POLICY" "$2" >/dev/null 2>&1; then
        echo "PASS accept: $1"
    else
        echo "FAIL accept: $1"; python3 "$POLICY" "$2" || true; FAIL=1
    fi
}
fail_case() { # $1=label $2=cmdline $3=expected-substring
    out=$(python3 "$POLICY" "$2" 2>&1); rc=$?
    if [[ $rc -ne 0 ]] && grep -qF "$3" <<<"$out"; then
        echo "PASS reject: $1"
    else
        echo "FAIL reject: $1 (rc=$rc out=$out)"; FAIL=1
    fi
}

pass_case "subvol=@ (native Omarchy physical form)" \
    "$BASE rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf"
pass_case "subvol=/@ (equivalent form)" \
    "$BASE rootflags=subvol=/@ omafaze.unlock=1 omafaze.fallback=omarchy.conf"
pass_case "rootflags with extra items, subvol=@ second" \
    "$BASE rootflags=compress=zstd,subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy-x.conf"
pass_case "no cryptdevice token" \
    "root=/dev/mapper/omafaze-root rw rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf omafaze.esp=PARTUUID=8bea67a7-4a79-4847-995b-59b8b9cb7f4e"

fail_case "snapshot subvolume (slash form)" \
    "$BASE rootflags=subvol=/@/.snapshots/137/snapshot omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "incorrect subvol"
fail_case "snapshot subvolume (relative form)" \
    "$BASE rootflags=subvol=@/.snapshots/137/snapshot omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "incorrect subvol"
fail_case "wrong subvolume" \
    "$BASE rootflags=subvol=/home omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "incorrect subvol"
fail_case "duplicate rootflags tokens" \
    "$BASE rootflags=subvol=@ rootflags=subvol=/@ omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "rootflags must appear exactly once"
fail_case "rootflags without subvol" \
    "$BASE rootflags=compress=zstd omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "exactly one subvol="
fail_case "duplicate subvol items in one rootflags" \
    "$BASE rootflags=subvol=@,subvol=/@ omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "exactly one subvol="
fail_case "unlock=10 substring trap" \
    "$BASE rootflags=subvol=@ omafaze.unlock=10 omafaze.fallback=omarchy.conf" \
    "omafaze.unlock must be exactly"
fail_case "unlock missing" \
    "$BASE rootflags=subvol=@ omafaze.fallback=omarchy.conf" \
    "omafaze.unlock must be exactly"
fail_case "unlock duplicated" \
    "$BASE rootflags=subvol=@ omafaze.unlock=1 omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "omafaze.unlock must be exactly"
fail_case "fallback empty" \
    "$BASE rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=" \
    "omafaze.fallback must be exactly"
fail_case "fallback duplicated" \
    "$BASE rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=a.conf omafaze.fallback=b.conf" \
    "omafaze.fallback must be exactly"
fail_case "recovery marker leaked" \
    "$BASE rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf omafaze.recovery=1" \
    "forbidden token"
fail_case "calibration marker leaked" \
    "$BASE rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf omafaze.stage1_marker=x" \
    "forbidden token"
fail_case "bare Type #1 root mapper" \
    "cryptdevice=UUID=x:omafaze-root root=/dev/mapper/root rw rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "root= must be exactly"
fail_case "mapper substring trap (omafaze-root2)" \
    "root=/dev/mapper/omafaze-root2 rw rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "root= must be exactly"
fail_case "cryptdevice bare :root mapper" \
    "cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:root root=/dev/mapper/omafaze-root rw rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "cryptdevice mapper is not omafaze-root"
fail_case "subvolid restore token" \
    "$BASE rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf subvolid=137" \
    "restore/subvolid"
fail_case "omarchy.restore token" \
    "$BASE rootflags=subvol=@ omarchy.restore=137 omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "restore/subvolid"
fail_case "quoted token" \
    "$BASE rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf foo=\"bar\"" \
    "quoted cmdline token"

fail_case "missing omafaze.esp" \
    "cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:omafaze-root root=/dev/mapper/omafaze-root rw rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf" \
    "omafaze.esp must appear exactly once"
fail_case "duplicate omafaze.esp" \
    "$BASE rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf omafaze.esp=PARTUUID=8bea67a7-4a79-4847-995b-59b8b9cb7f4e" \
    "omafaze.esp must appear exactly once"
fail_case "malformed omafaze.esp selector" \
    "cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:omafaze-root root=/dev/mapper/omafaze-root rw rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf omafaze.esp=/dev/vda1" \
    "omafaze.esp must be omafaze.esp=PARTUUID=<uuid>"
fail_case "omafaze.esp UUID= selector rejected" \
    "cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:omafaze-root root=/dev/mapper/omafaze-root rw rootflags=subvol=@ omafaze.unlock=1 omafaze.fallback=omarchy.conf omafaze.esp=UUID=8bea67a7-4a79-4847-995b-59b8b9cb7f4e" \
    "omafaze.esp must be omafaze.esp=PARTUUID=<uuid>"

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 CMDLINE POLICY TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
