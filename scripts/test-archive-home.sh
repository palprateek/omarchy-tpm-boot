#!/usr/bin/env bash
# Focused test for scripts/archive-home.sh under a mapped-root userns
# (EUID=0 without real root): SUDO_USER resolution, invalid-user and
# missing-user rejection, and $HOME fallback precedence.
set -uo pipefail
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
FAIL=0
t() { local label="$1" want="$2" got="$3"
    if [[ $want == "$got" ]]; then echo "PASS $label"; else echo "FAIL $label want=$want got=$got"; FAIL=1; fi; }

command -v unshare >/dev/null || { echo "SKIP archive-home: unshare missing"; exit 0; }
CALLER=$(id -un)
CALLER_HOME=$(getent passwd "$CALLER" | cut -d: -f6)
[[ -n $CALLER_HOME && -d $CALLER_HOME ]] || { echo "SKIP archive-home: caller home unresolved"; exit 0; }

run_case() { # $1=SUDO_USER-or-empty $2=HOME
    unshare --user --map-root-user bash -c '
        . "$1"
        SUDO_USER=$2 HOME=$3 archive_home
    ' _ "$ROOT/scripts/archive-home.sh" "$1" "$2" 2>/dev/null
}

t "sudo caller home wins over HOME=/root" "$CALLER_HOME" "$(run_case "$CALLER" /root)"
t "invalid username rejected" "/root" "$(run_case 'bad;rm -rf /' /root)"
t "uppercase-start username rejected" "/root" "$(run_case 'Root' /root)"
t "missing user falls back" "/root" "$(run_case omafaze-no-such-user-999 /root)"
t "root SUDO_USER falls back" "/root" "$(run_case root /root)"
t "no SUDO_USER uses HOME" "/custom-home" "$(run_case '' /custom-home)"
t "no SUDO_USER no HOME falls back to /root" "/root" \
    "$(unshare --user --map-root-user bash -c '. "$1"; unset HOME SUDO_USER; archive_home' _ "$ROOT/scripts/archive-home.sh" 2>/dev/null)"

# Wiring: test-g3-prepare-real-e2e.sh uses archive_home; the production
# successor assembler must NOT hardcode a stale ~/.local/state/m6-candidate-*
# fallback (packaged installs with ARCHIVE_DIR= empty verify installed payload).
if grep -q 'archive_home()' "$ROOT/scripts/test-g3-prepare-real-e2e.sh" || grep -q 'archive-home.sh' "$ROOT/scripts/test-g3-prepare-real-e2e.sh"; then
    echo "PASS scripts/test-g3-prepare-real-e2e.sh uses archive_home"
else
    echo "FAIL scripts/test-g3-prepare-real-e2e.sh does not use archive_home"; FAIL=1
fi
if grep -q 'm6-candidate-0\.1\.0-' "$ROOT/scripts/g4-assemble-production-successor.sh"; then
    echo "FAIL g4-assemble hardcodes a stale m6-candidate archive fallback"; FAIL=1
else
    echo "PASS g4-assemble has no hardcoded m6-candidate archive fallback"
fi

[[ $FAIL == 0 ]] && echo "ALL ARCHIVE-HOME TESTS PASS" || { echo "ARCHIVE-HOME FAILURES"; exit 1; }
