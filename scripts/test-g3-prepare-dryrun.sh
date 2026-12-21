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
cat >"$TMP/esp/loader/entries/omarchy-test.conf" <<EOF
title Test
linux /omarchy-test/vmlinuz
initrd /omarchy-test/initramfs.img
options root=/dev/mapper/root rw rootflags=subvol=@
EOF
for f in enrollment.json signer.pub sealed.pub sealed.priv; do printf 'fake-%s' "$f" >"$TMP/bundle/$f"; done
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
mkdir -p "$TMP/keys2"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/keys2/db.key" -out "$TMP/keys2/db.crt" \
    -days 2 -subj "/CN=G3-Prep-Dry-Test-2" >/dev/null 2>&1 || { echo "FAIL keygen2"; exit 1; }
# Realistic fake db efivar: X509 signature list containing the test
# cert DER (so enrolled-db membership validation can pass).
openssl x509 -in "$TMP/keys/db.crt" -outform DER -out "$TMP/dbcert.der" >/dev/null 2>&1 \
    || { echo "FAIL cert DER"; exit 1; }
python3 - "$TMP" <<'PYEOF'
import hashlib, json, os, struct, sys
tmp = sys.argv[1]
der = open(f"{tmp}/dbcert.der", "rb").read()
def guid_bytes(s):
    f = s.split("-")
    return struct.pack("<IHH", int(f[0], 16), int(f[1], 16), int(f[2], 16)) + bytes.fromhex("".join(f[3:]))
x509 = guid_bytes("a5c059a1-94e4-4f77-87b7-af4f827d5e96")
esl = x509 + struct.pack("<II", 24 + len(der), 0) + der
open(f"{tmp}/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f", "wb").write(struct.pack("<I", 7) + esl)
open(f"{tmp}/efivars/SecureBoot-8be4df61-93ca-11d2-aa4d-00a0c95c7b0d", "wb").write(
    struct.pack("<I", 7) + b"\x01")
def payload(name, guid):
    return open(f"{tmp}/efivars/{name}-{guid}", "rb").read()[4:]
global_guid = "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d"
db_guid = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
trust = [
    ("SecureBoot", payload("SecureBoot", global_guid)),
    ("PK", payload("PK", global_guid)),
    ("KEK", payload("KEK", global_guid)),
    ("db", payload("db", db_guid)),
    ("dbx", b""),
]
def H(b):
    return hashlib.sha256(b).digest()
log = struct.pack("<II", 0, 3) + bytes(20)
spec = b"Spec ID Event03\0" + struct.pack("<I", 0) + bytes([2, 0, 2, 1]) \
    + struct.pack("<I", 1) + struct.pack("<H", 0x000B) + struct.pack("<H", 32) + b"\x00"
log += struct.pack("<I", len(spec)) + spec
vendor_guid = bytes.fromhex("61dfe48bca93d211aa4d00a0c95c7b0d")
for name, data in trust:
    name_u16 = name.encode("utf-16-le")
    event = vendor_guid + struct.pack("<QQ", len(name_u16) // 2, len(data)) + name_u16 + data
    log += struct.pack("<II", 7, 0x80000001) + struct.pack("<I", 1) \
        + struct.pack("<H", 0x000B) + H(event) + struct.pack("<I", len(event)) + event
open(f"{tmp}/eventlog.bin", "wb").write(log)
open(f"{tmp}/manifest.txt", "w").write("boot_id=33333333-3333-3333-3333-333333333333\n")
# Production UKI predecessor + finalized loader.conf + root-bound evidence.
os.makedirs(f"{tmp}/esp/EFI/Linux", exist_ok=True)
os.makedirs(f"{tmp}/evidence/raw", exist_ok=True)
os.makedirs(f"{tmp}/etc/omafaze-disk", exist_ok=True)
pred_sha = hashlib.sha256(b"dummy-current-uki").hexdigest()
open(f"{tmp}/esp/EFI/Linux/omafaze-{pred_sha}.efi", "wb").write(b"dummy-current-uki")
open(f"{tmp}/esp/loader/loader.conf", "w").write(
    "# Managed by Omafaze Disk (prepare-before-advance). Previous generations remain selectable.\n"
    "timeout 2\neditor no\nauto-entries no\nauto-firmware no\nconsole-mode keep\n"
    f"default omafaze-{pred_sha}.efi\n")
root_uuid = bytes(range(1, 17))
slot = 1
header = bytes(range(32))
manifest = hashlib.sha256(
    b"omafaze-disk/rollout-manifest/v1\0" + bytes.fromhex(pred_sha) + root_uuid +
    slot.to_bytes(4, "big") + header).digest()
json.dump({"manifest_sha256": list(manifest), "boot_id": [0x11] * 16,
           "root": {"uuid": list(root_uuid), "slot": slot,
                    "header_sha256": list(header)}},
          open(f"{tmp}/evidence/raw/handoff.json", "w"))
open(f"{tmp}/etc/omafaze-disk/cmdline", "w").write(
    "root=/dev/mapper/omafaze-root rw omafaze.unlock=1 rootflags=subvol=/@ "
    "omafaze.fallback=omarchy-test.conf "
    "omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555\n")
PYEOF
LOADER_SHA=$(sha256sum -- "$TMP/esp/loader/loader.conf" | awk '{print $1}')
export LOADER_SHA_VALUE="$LOADER_SHA"

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

run_dry() { # $1=outdir $2=with-hooks(0|1)
    REPO_DIR="$ROOT" WORK_DIR="$TMP" unshare -Urm bash -c '
        set -uo pipefail
        # Isolate host-real sbctl/omarchy/evidence material and installed
        # integration from every case; populate only per-mode fakes below.
        mount -t tmpfs tmpfs /var/lib
        mkdir -p /var/lib/sbctl/keys/db /var/lib/omarchy/boot/keys \
            /var/lib/omafaze-disk /var/lib/omafaze-g3-unlock-evidence-test/raw
        cp "$WORK_DIR/evidence/raw/handoff.json" \
            /var/lib/omafaze-g3-unlock-evidence-test/raw/
        mount -t tmpfs tmpfs /etc/initcpio/install
        mount -t tmpfs tmpfs /etc/initcpio/hooks
        mount -t tmpfs tmpfs /etc/omafaze-disk
        cp "$WORK_DIR/etc/omafaze-disk/cmdline" /etc/omafaze-disk/cmdline
        if [[ $2 != "0" ]]; then
          cp "$WORK_DIR/fakehooks/install/omafaze-disk" /etc/initcpio/install/omafaze-disk
          cp "$WORK_DIR/fakehooks/hooks/omafaze-disk" /etc/initcpio/hooks/omafaze-disk
        fi
        if [[ $2 == "1" || $2 == "4" ]]; then
          if [[ $2 == "1" ]]; then
            cp "$WORK_DIR/keys/db.key" "$WORK_DIR/keys/db.crt" /var/lib/omarchy/boot/keys/
          else
            cp "$WORK_DIR/keys2/db.key" "$WORK_DIR/keys2/db.crt" /var/lib/omarchy/boot/keys/
          fi
        fi
        if [[ $2 == "2" || $2 == "3" || $2 == "4" ]]; then
          cp "$WORK_DIR/keys/db.key" /var/lib/sbctl/keys/db/db.key
          if [[ $2 == "3" ]]; then
            cp "$WORK_DIR/keys2/db.crt" /var/lib/sbctl/keys/db/db.pem
          else
            cp "$WORK_DIR/keys/db.crt" /var/lib/sbctl/keys/db/db.pem
          fi
        fi
        env G3_DRY_RUN=1 ESP_DIR="$WORK_DIR/esp" EFIVARS_DIR="$WORK_DIR/efivars" \
          ENROLLMENT_BUNDLE="$WORK_DIR/bundle" OMAFAZE_EVENTLOG_BIN="$WORK_DIR/eventlog.bin" \
          EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA_VALUE" \
          OUT_DIR="$1" \
          bash "$REPO_DIR/scripts/g3-prepare-production-candidate.sh" 2>&1 | tail -60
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
grep -q "source=omarchy-store" "$TMP/pass.log"; t "omarchy-store discovery labelled" test $? -eq 0
grep -q "membership in enrolled db: PASS" "$TMP/pass.log"; t "db membership validated (omarchy)" test $? -eq 0

echo "== sbctl layout discovery (actual physical layout) =="
run_dry "$TMP/out-sbctl" 2 >"$TMP/sbctl.log" 2>&1; rc=$?
t "sbctl dry-run exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "G3_ACQUISITION_DRY_RUN_OK" "$TMP/sbctl.log"; t "sbctl dry-run verdict" test $? -eq 0
grep -q "source=sbctl" "$TMP/sbctl.log"; t "sbctl discovery labelled" test $? -eq 0
grep -q "membership in enrolled db: PASS" "$TMP/sbctl.log"; t "db membership validated (sbctl)" test $? -eq 0

echo "== mismatched key/cert must refuse =="
run_dry "$TMP/out-mismatch" 3 >"$TMP/mismatch.log" 2>&1; rc=$?
t "mismatched pair exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "does not correspond" "$TMP/mismatch.log"; t "mismatch refusal named" test $? -eq 0

echo "== ambiguous distinct signing certs must refuse =="
run_dry "$TMP/out-ambig" 4 >"$TMP/ambig.log" 2>&1; rc=$?
t "ambiguous discovery exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "ambiguous SecureBoot signing material" "$TMP/ambig.log"; t "ambiguity refusal named" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 PREPARE DRYRUN TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
