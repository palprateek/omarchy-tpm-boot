#!/usr/bin/env bash
# Dry-run regression test for g3-prepare-production-candidate.sh:
# (a) missing integration hooks -> refused BEFORE any sync run;
# (b) with fake hooks/keys/efivars bound in a mount namespace ->
# G3_ACQUISITION_DRY_RUN_OK with zero /etc writes and no sync run.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
command -v unshare >/dev/null 2>&1 || { echo "SKIP g3-prepare-dryrun: unshare missing"; exit 0; }
unshare -Ur true 2>/dev/null || { echo "SKIP g3-prepare-dryrun: namespace unavailable"; exit 0; }

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-prepare-dryrun.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
mkdir -p "$TMP/esp/loader/entries" "$TMP/efivars" "$TMP/bundle" "$TMP/keys" \
    "$TMP/fakehooks/install" "$TMP/fakehooks/hooks" "$TMP/return-evidence"
printf 'default omarchy-test.conf\n' >"$TMP/esp/loader/loader.conf"
cat >"$TMP/esp/loader/entries/omarchy-test.conf" <<EOF
title Test
linux /omarchy-test/vmlinuz
initrd /omarchy-test/initramfs.img
options root=/dev/mapper/root rw rootflags=subvol=@
EOF
for f in enrollment.json signer.pub sealed.pub sealed.priv; do printf 'fake-%s' "$f" >"$TMP/bundle/$f"; done
printf 'x' >"$TMP/eventlog.bin"
# fake efivars (canonical global GUID for PK/KEK, security GUID for db)
python3 - "$TMP" <<'PYEOF'
import struct, sys
tmp = sys.argv[1]
def w(name, guid, payload):
    open(f"{tmp}/efivars/{name}-{guid}", "wb").write(struct.pack("<I", 7) + payload)
g = "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d"
for n in ("PK", "KEK"):
    w(n, g, b"fake-esl")
w("db", "d719b2cb-3d3a-4596-a3bc-dad00e67656f", b"fake-db-esl-bytes")
PYEOF
printf 'hook' >"$TMP/fakehooks/install/omafaze-disk"
printf 'hook' >"$TMP/fakehooks/hooks/omafaze-disk"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/keys/db.key" -out "$TMP/keys/db.crt" \
    -days 2 -subj "/CN=G3-Prep-Dry-Test" >/dev/null 2>&1 || { echo "FAIL keygen"; exit 1; }
LOADER_SHA=$(sha256sum -- "$TMP/esp/loader/loader.conf" | awk '{print $1}')
export LOADER_SHA_VALUE="$LOADER_SHA"

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

run_dry() { # $1=outdir $2=with-hooks(0|1)
    REPO_DIR="$ROOT" WORK_DIR="$TMP" unshare -Urm bash -c '
        set -uo pipefail
        if [[ $2 == "1" ]]; then
          mount -t tmpfs tmpfs /usr/lib/initcpio/install
          mount -t tmpfs tmpfs /usr/lib/initcpio/hooks
          cp "$WORK_DIR/fakehooks/install/omafaze-disk" /usr/lib/initcpio/install/omafaze-disk
          cp "$WORK_DIR/fakehooks/hooks/omafaze-disk" /usr/lib/initcpio/hooks/omafaze-disk
          mount -t tmpfs tmpfs /var/lib/omarchy
          mkdir -p /var/lib/omarchy/boot/keys
          cp "$WORK_DIR/keys/db.key" "$WORK_DIR/keys/db.crt" /var/lib/omarchy/boot/keys/
        fi
        env G3_DRY_RUN=1 ESP_DIR="$WORK_DIR/esp" EFIVARS_DIR="$WORK_DIR/efivars" \
          ENROLLMENT_BUNDLE="$WORK_DIR/bundle" OMAFAZE_EVENTLOG_BIN="$WORK_DIR/eventlog.bin" \
          EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA_VALUE" \
          OUT_DIR="$1" \
          bash "$REPO_DIR/scripts/g3-prepare-production-candidate.sh" 2>&1 | tail -5
        _rc=${PIPESTATUS[0]}
        echo "inner_rc=$_rc"
        exit $_rc
    ' _ "$1" "$2"
}

echo "== missing integration must refuse =="
run_dry "$TMP/out-neg" 0 >"$TMP/neg.log" 2>&1; rc=$?
t "missing integration exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "integration not installed" "$TMP/neg.log"; t "refusal named" test $? -eq 0

echo "== dry-run with prerequisites must pass without writes =="
run_dry "$TMP/out-pass" 1 >"$TMP/pass.log" 2>&1; rc=$?
t "dry-run exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "G3_ACQUISITION_DRY_RUN_OK" "$TMP/pass.log"; t "dry-run verdict" test $? -eq 0
[[ ! -e /etc/omafaze-disk/enrolled ]]; t "no /etc marker written by dry-run" test $? -eq 0
[[ ! -e $TMP/out-pass/state/pending-candidate ]]; t "no sync pending dir created" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 PREPARE DRYRUN TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
