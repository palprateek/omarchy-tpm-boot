#!/usr/bin/env bash
# End-to-end regression test for g2-provision-production.sh
# against a REAL swtpm instance inside a bubblewrap sandbox.
#
# Uses a debug isolated-harness coordinator build
# (production-issuer + isolated-production-test, never packaged)
# with G2_TEST_MODE=1: the wrapper's provenance/binding/collision/
# template/verification flow runs for real (genesis debits,
# ledger, inventory cross-checks); only the physical-host gate is
# bypassed by the existing debug-only harness mechanism. LUKS,
# ESP, efivars and DMI are fakes; no physical TPM is touched.
#
# Cases: wrong binary hash refuses before any mutation; full
# provision -> G2_PROVISIONING_COMPLETE_VERIFIED (generation 0,
# debits 2); immediate rerun is idempotent already-provisioned.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

skip() { echo "SKIP g2-provision-wrapper e2e: $*"; exit 0; }
for t in bwrap cargo python3 openssl tpm2_getcap; do
    command -v "$t" >/dev/null 2>&1 || skip "required tool missing: $t"
done
SWTPM=""
if command -v swtpm >/dev/null 2>&1; then SWTPM=$(command -v swtpm);
elif [[ -x $ROOT/target/test-tmp/verified-tools2/usr/bin/swtpm ]]; then SWTPM="$ROOT/target/test-tmp/verified-tools2/usr/bin/swtpm";
else skip "swtpm unavailable"; fi
TOOLS_DIR=""
if [[ $SWTPM == *verified-tools2* ]]; then TOOLS_DIR="$ROOT/target/test-tmp/verified-tools2"; fi

TMP=$(mktemp -d "$ROOT/target/test-tmp/g2-provision-e2e.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
mkdir -p "$TMP/state" "$TMP/esp/loader/entries" "$TMP/bin" \
    "$TMP/efivars" "$TMP/fake-sys"
truncate -s 64M "$TMP/volume.img"

printf 'LENOVO\n' >"$TMP/fake-sys/sys_vendor"
python3 - "$TMP" <<'PYEOF'
import struct, sys
tmp = sys.argv[1]
g = "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d"
for name, val in (("SecureBoot", b"\x01"), ("SetupMode", b"\x00")):
    open(f"{tmp}/efivars/{name}-{g}", "wb").write(struct.pack("<I", 7) + val)
PYEOF
cat >"$TMP/esp/loader/entries/omarchy-test.conf" <<EOF
title Test
linux /omarchy-test/vmlinuz
options root=/dev/mapper/root rw
EOF
printf 'default omarchy-test.conf\ntimeout 0\n' >"$TMP/esp/loader/loader.conf"
LOADER_SHA=$(sha256sum -- "$TMP/esp/loader/loader.conf" | awk '{print $1}')
cat >"$TMP/luks.json" <<'EOF'
{"keyslots":{"0":{"type":"luks2"},"1":{"type":"luks2"},"2":{"type":"luks2"}},
 "tokens":{"0":{"type":"systemd-tpm2","keyslots":["1"]},"1":{"type":"systemd-tpm2","keyslots":["2"]}},
 "segments":{"0":{"type":"crypt","offset":"16777216"}},
 "config":{}}
EOF
cat >"$TMP/luks-broken.json" <<'EOF'
{"keyslots":{"0":{"type":"luks2"},"1":{"type":"luks2"}},
 "tokens":{"0":{"type":"systemd-tpm2","keyslots":["1"]}},
 "segments":{"0":{"type":"crypt","offset":"16777216"}},
 "config":{}}
EOF
cat >"$TMP/bin/cryptsetup" <<'EOF'
#!/bin/sh
if [ -f /w/enroll-phase.flag ]; then exec /usr/bin/cryptsetup "$@"; fi
if [ "$1" = "luksDump" ]; then if [ -f /w/luks-broken.flag ]; then cat /w/luks-broken.json; else cat /w/luks.json; fi; exit 0; fi
if [ "$1" = "open" ]; then exit 0; fi
exit 1
EOF
cat >"$TMP/bin/lsblk" <<'EOF'
#!/bin/sh
case " $* " in
  *"PARTUUID"*) echo "8bea67a7-4a79-4847-995b-59b8b9cb7f4e" ;;
  *)
    if [ -f /w/enroll-phase.flag ]; then
      vu=$(cat /w/volume.uuid 2>/dev/null || echo 2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab)
      echo "$vu omafaze-volume crypto_LUKS"
    else
      echo "2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab nvme0n1p2 crypto_LUKS"
    fi ;;
esac
EOF
cat >"$TMP/bin/bootctl" <<'EOF'
#!/bin/sh
echo "           Current Entry: omarchy-test.conf"
EOF
chmod +x "$TMP/bin/"*

echo "== building debug harness coordinator (isolated-test only) =="
cargo build --locked --features production-issuer,isolated-production-test \
    --bin omafaze-coordinator --target-dir "$TMP/ct" >"$TMP/build.log" 2>&1 \
    || { echo "FAIL harness build"; tail -20 "$TMP/build.log"; exit 1; }
COORD="$TMP/ct/debug/omafaze-coordinator"
[[ -x $COORD ]] || { echo "FAIL harness binary missing"; exit 1; }
COORD_SHA=$(sha256sum -- "$COORD" | awk '{print $1}')
echo "harness coordinator sha256=$COORD_SHA"

cat >"$TMP/inner.sh" <<'INNER'
#!/usr/bin/env bash
set -uo pipefail
umask 077
export LD_LIBRARY_PATH="/opt/tools/usr/lib:/opt/tools/usr/lib/swtpm"
export PATH="/w/bin:/usr/bin:/bin"
SWTPM_BIN="$SWTPM_PATH"
"$SWTPM_BIN" socket --tpm2 --tpmstate "dir=/w/state,lock" \
  --server "type=unixio,path=/w/tpm.sock,mode=0600" \
  --ctrl "type=unixio,path=/w/tpm.sock.ctrl,mode=0600" \
  --flags not-need-init,startup-clear >"/w/swtpm.log" 2>&1 &
SWPID=$!
trap 'kill "$SWPID" 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do [ -S /w/tpm.sock ] && break; sleep 0.1; done
[ -S /w/tpm.sock ] || { echo "INNER_FAIL swtpm start"; cat /w/swtpm.log; exit 91; }
export TPM2TOOLS_TCTI="swtpm:path=/w/tpm.sock"
export OMAFAZE_TEST_TCTI="$TPM2TOOLS_TCTI"
export OMAFAZE_ISOLATED_PRODUCTION_TEST=YES-ISOLATED-PRODUCTION-TEST
export OMAFAZE_PRODUCTION_PROVISION=YES-PROVISION-PRODUCTION-ISSUER
export OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP
export G2_VERIFY_SLOT0=YES-VERIFY-SLOT0
export G2_TEST_MODE=1
export G2_APPROVAL_SIGNER_DIR=/w/issuer-approval
export ESP_DIR=/w/esp
export ISSUER_DIR=/w/deep/nested/issuer
export EXPECTED_NV_BASELINE_CSV=""
export EXPECTED_PERSISTENT_BASELINE_CSV=""
export EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA_VALUE"
export OMAFAZE_COORDINATOR_BIN=/coord

echo "== dry-run: gates+classification only, no mutations =="
EXPECTED_COORDINATOR_SHA256="$COORD_SHA_VALUE" OUT_DIR=/w/out-dry G2_DRY_RUN=1 \
  bash /repo/scripts/g2-provision-production.sh > /w/dry.log 2>&1
echo "dry_rc=$?"
grep -q "G2_PROVISION_DRY_RUN_OK" /w/dry.log && echo "DRY_RUN_OK_MARKER" || echo "DRY_RUN_MARKER_MISSING"
test ! -f /w/issuer-approval/signer.pem && echo "NO_SIGNER_GEN_ON_DRY_OK" || echo "SIGNER_GEN_ON_DRY_BAD"
test ! -f /w/deep/nested/issuer/issuer-attempt.json && echo "NO_MUTATION_ON_DRY_RUN_OK" || echo "MUTATION_ON_DRY_RUN_BAD"

echo "== negative: wrong coordinator hash must refuse =="
EXPECTED_COORDINATOR_SHA256="0000000000000000000000000000000000000000000000000000000000000000" \
OUT_DIR=/w/out-badhash bash /repo/scripts/g2-provision-production.sh > /w/badhash.log 2>&1
echo "badhash_rc=$?"
grep -q "SHA-256 mismatch" /w/badhash.log && echo "NEGATIVE_HASH_REFUSAL_OK" || echo "NEGATIVE_HASH_REFUSAL_MISSING"
test ! -f /w/issuer/issuer-attempt.json && echo "NO_MUTATION_ON_HASH_REFUSAL_OK" || echo "MUTATION_ON_HASH_REFUSAL_BAD"

echo "== provision =="
EXPECTED_COORDINATOR_SHA256="$COORD_SHA_VALUE" OUT_DIR=/w/out1 \
  bash /repo/scripts/g2-provision-production.sh
echo "provision_rc=$?"

echo "== idempotent rerun =="
EXPECTED_COORDINATOR_SHA256="$COORD_SHA_VALUE" OUT_DIR=/w/out2 \
  bash /repo/scripts/g2-provision-production.sh
echo "rerun_rc=$?"
echo "== closeout verify (clean) =="
OUT_DIR=/w/out-closeout ISSUER_DIR=/w/deep/nested/issuer \
  G2_APPROVAL_SIGNER_DIR=/w/issuer-approval EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA_VALUE" \
  EXPECTED_NV_BASELINE_CSV="" EXPECTED_PERSISTENT_BASELINE_CSV="" \
  bash /repo/scripts/g2-closeout-verify.sh
echo "closeout_rc=$?"
echo "== closeout NV drift =="
tpm2_nvdefine -C o -s 16 0x1500777 >/dev/null 2>&1
OUT_DIR=/w/out-closeout-drift ISSUER_DIR=/w/deep/nested/issuer \
  G2_APPROVAL_SIGNER_DIR=/w/issuer-approval EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA_VALUE" \
  EXPECTED_NV_BASELINE_CSV="" EXPECTED_PERSISTENT_BASELINE_CSV="" \
  bash /repo/scripts/g2-closeout-verify.sh > /w/closeout-drift.log 2>&1
echo "closeout_drift_rc=$?"
grep -E "inventory_mismatch|extra=" /w/closeout-drift.log | head -3
tpm2_nvundefine -C o 0x1500777 >/dev/null 2>&1 || true
echo "== closeout LUKS drift =="
touch /w/luks-broken.flag
OUT_DIR=/w/out-closeout-luks ISSUER_DIR=/w/deep/nested/issuer \
  G2_APPROVAL_SIGNER_DIR=/w/issuer-approval EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA_VALUE" \
  EXPECTED_NV_BASELINE_CSV="" EXPECTED_PERSISTENT_BASELINE_CSV="" \
  bash /repo/scripts/g2-closeout-verify.sh > /w/closeout-luks.log 2>&1
echo "closeout_luks_rc=$?"
grep -E "LUKS.*(fail|preserv)|BLOCKER" /w/closeout-luks.log | head -3
rm -f /w/luks-broken.flag
echo "== enroll phase (real LUKS volume) =="
touch /w/enroll-phase.flag
truncate -s 64M /dev/omafaze-volume
printf 'recovery-test-passphrase' > /w/recovery.pass
chmod 600 /w/recovery.pass
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file /w/recovery.pass /dev/omafaze-volume
echo "luks_format_rc=$?"
cryptsetup luksUUID /dev/omafaze-volume > /w/volume.uuid
export EXPECTED_LUKS_UUID=$(cat /w/volume.uuid)
printf 'recovery-test-passphrase\nrecovery-test-passphrase\n' > /w/pass-input.txt
mkdir -p /w/deep/nested
printf '{"boot_id": "%s"}' "$(cat /proc/sys/kernel/random/boot_id)" > /w/deep/nested/recovery-accepted.json
env -u RECOVERY_PASS_FILE EXPECTED_COORDINATOR_SHA256="$COORD_SHA_VALUE" OUT_DIR=/w/out-enroll \
  G2_APPROVAL_SIGNER_DIR=/w/issuer-approval \
  EXPECTED_NV_BASELINE_CSV="" EXPECTED_PERSISTENT_BASELINE_CSV="" \
  OMAFAZE_PRODUCTION_ENROLL=YES-ENROLL-PRODUCTION-ISSUER \
  bash /repo/scripts/g3-enroll-production.sh < /w/pass-input.txt
echo "enroll_rc=$?"
ls /run/omafaze-recovery.* >/dev/null 2>&1 && echo "PASSPHRASE_LEFTOVER_BAD" || echo "PASSPHRASE_CLEANED_OK"
INNER

chmod o+x "$ROOT" 2>/dev/null || true
# When system swtpm is used instead of verified-tools2, SWTPM_PATH
# inside the sandbox must point at the system binary path.
if [[ -z $TOOLS_DIR ]]; then
    SWTPM_INNER="$SWTPM"
else
    SWTPM_INNER="/opt/tools/usr/bin/swtpm"
fi
run_bwrap() {
    bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
        --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
        --bind "$TMP/fake-sys/sys_vendor" /sys/class/dmi/id/sys_vendor \
        --bind "$TMP/efivars" /sys/firmware/efi/efivars \
        --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
        --proc /proc --dev /dev --tmpfs /tmp \
        --bind "$TMP" /w \
        --bind "$TMP/volume.img" /dev/omafaze-volume \
        --ro-bind "$ROOT" /repo \
        --ro-bind "$COORD" /coord \
        ${TOOLS_DIR:+--ro-bind "$TOOLS_DIR" /opt/tools} \
        --ro-bind "$TMP/inner.sh" /inner.sh \
        --setenv PATH /usr/bin:/bin \
        --setenv SWTPM_PATH "$SWTPM_INNER" \
        --setenv COORD_SHA_VALUE "$COORD_SHA" \
        --setenv LOADER_SHA_VALUE "$LOADER_SHA" \
        /usr/bin/bash /inner.sh
}

OUT_LOG="$TMP/e2e.log"
run_bwrap >"$OUT_LOG" 2>&1; brc=$?
tail -40 "$OUT_LOG"

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

t "sandbox exited 0 (rc=$brc)" test "$brc" -eq 0
grep -q "badhash_rc=1" "$OUT_LOG"; t "wrong hash refused rc=1" test $? -eq 0
grep -q "NEGATIVE_HASH_REFUSAL_OK" "$OUT_LOG"; t "hash refusal message" test $? -eq 0
grep -q "NO_MUTATION_ON_HASH_REFUSAL_OK" "$OUT_LOG"; t "no mutation on hash refusal" test $? -eq 0
grep -q "dry_rc=0" "$OUT_LOG"; t "dry-run exits 0" test $? -eq 0
grep -q "DRY_RUN_OK_MARKER" "$OUT_LOG"; t "dry-run marker present" test $? -eq 0
grep -q "NO_MUTATION_ON_DRY_RUN_OK" "$OUT_LOG"; t "dry-run made no mutations" test $? -eq 0
grep -q "PROVISIONING_COMPLETE_VERIFIED\|provision_rc=0" "$OUT_LOG"; t "provision completed" test $? -eq 0
grep -q "provision_rc=0" "$OUT_LOG"; t "provision rc=0" test $? -eq 0
grep -q "rerun_rc=0" "$OUT_LOG"; t "idempotent rerun rc=0" test $? -eq 0
grep -q "PRODUCTION_ISSUER_ALREADY_PROVISIONED" "$TMP/out2/verify-output.log" 2>/dev/null; t "rerun already-provisioned verified" test $? -eq 0
python3 - "$TMP/deep/nested/issuer/issuer-attempt.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["state"] == "idle" and d["generation"] == 0 and d["nv_debits"] == 2, d
PYEOF
t "ledger idle generation=0 debits=2" test $? -eq 0
t "provision intent persisted" test -s "$TMP/deep/nested/issuer/production-provision-intent.json"
t "signer publics persisted" test -s "$TMP/deep/nested/issuer/writer-public.bin" -a -s "$TMP/deep/nested/issuer/delete-public.bin"
t "nested issuer dir created by ensure (0700)" test "$(stat -c%a -- "$TMP/deep/nested/issuer")" = "700"
grep -q "NO_SIGNER_GEN_ON_DRY_OK" "$OUT_LOG"; t "dry-run generated no signer key" test $? -eq 0
t "approval PEM mode 600" test "$(stat -c%a -- "$TMP/issuer-approval/signer.pem" 2>/dev/null)" = "600"
PYTHONDONTWRITEBYTECODE=1 python3 - "$TMP" <<'PYEOF'
import hashlib, importlib.util, json, sys
tmp = sys.argv[1]
pub = open(f"{tmp}/issuer-approval/approval-signer.pub", "rb").read()
digest = hashlib.sha256(pub[2:]).digest()
tpl = json.load(open(f"{tmp}/out1/production-template.json"))
assert bytes(tpl["authorities"]["approval_signer"]) == digest, "template approval digest != pub-derived"
expect_unseal = hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()
assert bytes(tpl["authorities"]["unseal_policy_ref"]) == expect_unseal, "unseal ref not canonical derivation"
spec = importlib.util.spec_from_file_location("pd", "scripts/g2-policy-digests.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
enroll = json.load(open(f"{tmp}/deep/nested/issuer/issuer-enrollment.json"))
assert bytes(enroll["anchor"]["authorization_policy"]) == m.authorization_policy(tpl["authorities"]["anchor_policy"]), "anchor auth mirror mismatch"
assert bytes(enroll["witness"]["authorization_policy"]) == m.authorization_policy(tpl["witness_policy"]), "witness auth mirror mismatch"
assert bytes(enroll["authorities"]["approval_signer"]) == digest
print("outer authorization cross-checks passed")
PYEOF
t "approval Name/unseal/policy mirror cross-checks" test $? -eq 0
grep -q "closeout_rc=0" "$OUT_LOG"; t "closeout clean rc=0" test $? -eq 0
grep -q "G2_CLOSEOUT_VERIFIED" "$OUT_LOG"; t "closeout verdict verified" test $? -eq 0
grep -q "luks_format_rc=0" "$OUT_LOG"; t "enroll-phase LUKS format ok" test $? -eq 0
grep -q "enroll_rc=0" "$OUT_LOG"; t "enroll wrapper rc=0" test $? -eq 0
grep -q "PASSPHRASE_CLEANED_OK" "$OUT_LOG"; t "volatile passphrase cleaned up" test $? -eq 0
grep -q "PASSPHRASE_LEFTOVER_BAD" "$OUT_LOG" && FAIL=1 || true
grep -q "G3_ENROLLMENT_CREATED" "$OUT_LOG"; t "enrollment created marker" test $? -eq 0
cryptsetup luksDump "$TMP/volume.img" 2>/dev/null | grep -qE "^  3: luks2"; t "LUKS slot 3 present on volume" test $? -eq 0
grep -q "closeout_drift_rc=1" "$OUT_LOG"; t "closeout NV drift blocked rc=1" test $? -eq 0
grep -q "inventory_mismatch" "$OUT_LOG"; t "NV drift named in output" test $? -eq 0
grep -q "closeout_luks_rc=1" "$OUT_LOG"; t "closeout LUKS drift blocked rc=1" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G2 PROVISION WRAPPER E2E TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
