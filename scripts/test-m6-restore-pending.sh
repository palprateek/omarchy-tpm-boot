#!/usr/bin/env bash
# Regression fixtures for scripts/m6-restore-pending.py lock policies:
# native 0644 Omarchy lock accepted, absent sync lock created,
# group/other-writable lock rejected, contention refused fail-closed.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
TMP=$(mktemp -d /tmp/opencode/m6-restore-test.XXXXXXXX)
trap 'rm -rf "$TMP"' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

setup() { # $1=dir $2=present|absent
    local d=$1 kind=$2
    mkdir -p "$d/state/archive" "$d/run/omafaze-disk" "$d/backup/pending-before" "$d/state/pending-candidate"
    printf 'drill-candidate' >"$d/state/pending-candidate/candidate.efi"
    if [[ $kind == present ]]; then
        printf 'backup-candidate' >"$d/backup/pending-before/candidate.efi"
        printf 'backup-receipt' >"$d/backup/pending-before/receipt.json"
        (cd "$d/backup/pending-before" && find . -type f -print0 | sort -z | xargs -0 sha256sum) \
            >"$d/backup/pending-before.sha256"
    else
        : >"$d/backup/pending-before.sha256"
        rmdir "$d/backup/pending-before"
    fi
    # Native shell-created boot lock: root-owned (here: test uid) 0644.
    : >"$d/run/omarchy-boot.lock"; chmod 0644 "$d/run/omarchy-boot.lock"
    # Global transaction lock: strict 0600.
    : >"$d/run/omafaze-disk/transaction.lock"; chmod 0600 "$d/run/omafaze-disk/transaction.lock"
    # Sync lock intentionally absent (helper must create it securely).
}

run_helper() { # $1=dir
    OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES=1 \
    M6_STATE_DIR="$1/state" M6_RUN_DIR="$1/run" M6_BACKUP_DIR="$1/backup" \
    M6_TEST_MODE=1 M6_EXPECTED_UID=$(id -u) \
    python3 "$ROOT/scripts/m6-restore-pending.py"
}

echo "== present backup, 0644 boot lock, absent sync lock =="
D1="$TMP/case1"; setup "$D1" present
run_helper "$D1" >"$TMP/case1.log" 2>&1; rc=$?
t "restore exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q PENDING_RESTORED_VERIFIED "$TMP/case1.log"; t "restored marker" test $? -eq 0
grep -q backup-candidate "$D1/state/pending-candidate/candidate.efi"; t "pending content restored" test $? -eq 0
[[ -e "$D1/run/omafaze-omarchy-sync.lock" ]]; t "absent sync lock created" test $? -eq 0
test "$(stat -c %a "$D1/run/omarchy-boot.lock")" = "644"; t "existing 0644 boot lock not chmodded" test $? -eq 0
grep -rq drill-candidate "$D1/state/archive"; t "drill pending preserved in archive" test $? -eq 0

echo "== absent backup =="
D2="$TMP/case2"; setup "$D2" absent
run_helper "$D2" >"$TMP/case2.log" 2>&1; rc=$?
t "absent restore exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q PENDING_REMOVED_TO_ORIGINAL_ABSENT_STATE "$TMP/case2.log"; t "absent marker" test $? -eq 0
[[ ! -e "$D2/state/pending-candidate" ]]; t "pending absent after restore" test $? -eq 0

echo "== group-writable sync lock rejected =="
D3="$TMP/case3"; setup "$D3" present
: >"$D3/run/omafaze-omarchy-sync.lock"; chmod 0660 "$D3/run/omafaze-omarchy-sync.lock"
if run_helper "$D3" >"$TMP/case3.log" 2>&1; then rc=0; else rc=1; fi
t "group-writable lock refused (rc=$rc)" test "$rc" -ne 0
grep -q drill-candidate "$D3/state/pending-candidate/candidate.efi"; t "pending unchanged on refusal" test $? -eq 0

echo "== contention on sync lock refused fail-closed =="
D4="$TMP/case4"; setup "$D4" present
( flock -x "$D4/run/omafaze-omarchy-sync.lock" sleep 5 ) &
holder=$!
sleep 0.7
if run_helper "$D4" >"$TMP/case4.log" 2>&1; then rc=0; else rc=1; fi
kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null
t "contended lock refused (rc=$rc)" test "$rc" -ne 0
grep -q drill-candidate "$D4/state/pending-candidate/candidate.efi"; t "pending unchanged on contention" test $? -eq 0

echo "== AUD-02: M6_* overrides ignored without opt-in =="
D5="$TMP/case5"; setup "$D5" present
if M6_STATE_DIR="$D5/state" M6_RUN_DIR="$D5/run" M6_BACKUP_DIR="$D5/backup" \
    M6_TEST_MODE=1 M6_EXPECTED_UID=$(id -u) \
    python3 "$ROOT/scripts/m6-restore-pending.py" >"$TMP/case5.log" 2>&1; then rc=0; else rc=1; fi
t "AUD-02 ungated M6_* overrides refused (rc=$rc)" test "$rc" -ne 0
grep -q "must run as root" "$TMP/case5.log"; t "AUD-02 M6_TEST_MODE stayed disabled" test $? -eq 0
grep -q drill-candidate "$D5/state/pending-candidate/candidate.efi"; t "AUD-02 fixture untouched" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL M6 RESTORE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
