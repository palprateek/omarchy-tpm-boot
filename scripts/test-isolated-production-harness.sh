#!/usr/bin/env bash
# Isolated production test harness regression.
#
# Proves both directions:
#  1. A RELEASE coordinator built with `isolated-production-test`
#     still enforces the physical-host gate (debug_assertions=false),
#     even with the isolated-test env gate set, and exposes no
#     fixture-signing command.
#  2. A DEBUG harness build (production-issuer +
#     isolated-production-test + fixture-signing, never packaged)
#     refuses without the env gate, and with it provisions against a
#     disposable swtpm in a QEMU-vendor-identical sandbox, including
#     cumulative genesis debit accounting across ledger loss.
set -Eeuo pipefail
umask 077
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."

BUILD_DIR=$(mktemp -d "$PWD/target/test-tmp/isolated-harness-build.XXXXXXXX")
trap 'if [[ ${KEEP_BUILD:-} != "1" ]]; then rm -rf "$BUILD_DIR"; fi' EXIT
mkdir -p "$BUILD_DIR/issuer" "$BUILD_DIR/state" "$BUILD_DIR/fake-sys"
chmod 700 "$BUILD_DIR/issuer" "$BUILD_DIR/state"
printf 'QEMU\n' >"$BUILD_DIR/fake-sys/sys_vendor"
printf 'structure_match=yes\ndrill_attested=yes\n' >"$BUILD_DIR/drill-manifest.txt"
mkdir -p "$BUILD_DIR/drill"
cp "$BUILD_DIR/drill-manifest.txt" "$BUILD_DIR/drill/manifest.txt"

echo "== building release coordinator WITH isolated-production-test feature"
CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=false cargo build --locked --release \
    --features production-issuer,isolated-production-test \
    --bin omafaze-coordinator --target-dir "$BUILD_DIR/rel" 2>&1 | tail -1
REL="$BUILD_DIR/rel/release/omafaze-coordinator"
[[ -x $REL ]] || { echo "FAIL: release harness-feature binary missing" >&2; exit 1; }
if "$REL" --help 2>&1 | grep -q 'sign-writer-digest'; then
    echo "FAIL: release build with isolated feature exposes sign-writer-digest" >&2; exit 1
fi
echo "PASS release+isolated-feature help has no fixture-signing command"
echo "release sha256 coordinator=$(sha256sum -- "$REL" | cut -d' ' -f1)"

echo "== building debug harness coordinator"
cargo build --locked --features production-issuer,isolated-production-test,fixture-signing \
    --bin omafaze-coordinator --target-dir "$BUILD_DIR/dbg" 2>&1 | tail -1
DBG="$BUILD_DIR/dbg/debug/omafaze-coordinator"
[[ -x $DBG ]] || { echo "FAIL: debug harness binary missing" >&2; exit 1; }
echo "debug harness sha256 coordinator=$(sha256sum -- "$DBG" | cut -d' ' -f1)"

command -v bwrap >/dev/null 2>&1 || { echo "FAIL: bwrap required for harness sandbox tests" >&2; exit 1; }
chmod o+x "$HOME" 2>/dev/null || true
trap 'chmod 700 "$HOME" 2>/dev/null || true; if [[ ${KEEP_BUILD:-} != "1" ]]; then rm -rf "$BUILD_DIR"; fi' EXIT

# --- 1. release refusal under fake QEMU vendor + isolated env ---
set +e
bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --bind "$BUILD_DIR/fake-sys/sys_vendor" /sys/class/dmi/id/sys_vendor \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev \
    --bind "$BUILD_DIR/issuer" /issuer --ro-bind "$REL" /coord-rel \
    --setenv PATH /usr/bin:/bin \
    --setenv OMAFAZE_PRODUCTION_PROVISION YES-PROVISION-PRODUCTION-ISSUER \
    --setenv OMAFAZE_ISOLATED_PRODUCTION_TEST YES-ISOLATED-PRODUCTION-TEST \
    /coord-rel create-production-signer-keys --issuer-dir /issuer \
        --writer-handle 2164261185 --delete-handle 2164261186 \
    >"$BUILD_DIR/release-refusal.log" 2>&1
rc=$?
set -e
cat "$BUILD_DIR/release-refusal.log"
if [[ $rc -ne 0 ]] && grep -q 'refuses the disposable QEMU environment' "$BUILD_DIR/release-refusal.log"; then
    echo "PASS release+isolated-feature refuses QEMU host gate despite env gate"
else
    echo "FAIL release refusal not observed (rc=$rc)" >&2; exit 1
fi

# --- 2. debug harness lifecycle under fake QEMU vendor + swtpm ---
cat >"$BUILD_DIR/inner.sh" <<'INNER'
#!/usr/bin/env bash
set -uo pipefail
umask 077
export LD_LIBRARY_PATH="/opt/tools/usr/lib:/opt/tools/usr/lib/swtpm"
ISSUER=/issuer; STATE=/state
/opt/tools/usr/bin/swtpm socket --tpm2 --tpmstate "dir=$STATE,lock" \
  --server type=unixio,path="$ISSUER/tpm.sock",mode=0600 \
  --ctrl type=unixio,path="$ISSUER/tpm.sock.ctrl",mode=0600 \
  --flags not-need-init,startup-clear >"$STATE/swtpm.log" 2>&1 &
SWTPM_PID=$!; trap 'kill "$SWTPM_PID" 2>/dev/null || true' EXIT
for i in $(seq 1 50); do [ -S "$ISSUER/tpm.sock" ] && break; sleep 0.1; done
[ -S "$ISSUER/tpm.sock" ] || { echo "FAIL swtpm start"; exit 91; }
export OMAFAZE_TEST_TCTI="swtpm:path=$ISSUER/tpm.sock"
export OMAFAZE_PRODUCTION_PROVISION=YES-PROVISION-PRODUCTION-ISSUER
export GATE7_BACKUP_VERIFIED_DIR=/drill
BIN=/coord-dbg
FAIL=0
check() { if [ "$3" = "$2" ]; then echo "PASS $1"; else echo "FAIL $1 got=$3 want=$2"; FAIL=1; fi; }
mkdir -p /drill; printf 'structure_match=yes\ndrill_attested=yes\n' > /drill/manifest.txt

echo "== debug harness without isolated env gate must refuse QEMU vendor"
( unset OMAFAZE_ISOLATED_PRODUCTION_TEST; "$BIN" create-production-signer-keys --issuer-dir "$ISSUER" --writer-handle 2164261185 --delete-handle 2164261186 ) >"$STATE/nogate.log" 2>&1
check harness-ungated-refused 1 $?
grep -q 'refuses the disposable QEMU environment' "$STATE/nogate.log" && echo "PASS harness ungated message" || { echo "FAIL harness ungated message"; cat "$STATE/nogate.log"; FAIL=1; }

export OMAFAZE_ISOLATED_PRODUCTION_TEST=YES-ISOLATED-PRODUCTION-TEST
echo "== debug harness create signer keys (QEMU vendor, swtpm)"
"$BIN" create-production-signer-keys --issuer-dir "$ISSUER" --writer-handle 2164261185 --delete-handle 2164261186 >"$STATE/keys.log" 2>&1; RC=$?; cat "$STATE/keys.log"; check create-keys 0 $RC
python3 - "$STATE/keys.log" "$ISSUER/template.json" <<'PYEOF'
import hashlib, json, re, sys
log = open(sys.argv[1]).read()
wn = re.search(r'name=([0-9a-f]{64})', log).group(1)
dn = re.findall(r'name=([0-9a-f]{64})', log)[1]
def H(b): return list(hashlib.sha256(b).digest())
def policy(ws, ds, g, w, gr, d):
    return {"writer_signer": list(bytes.fromhex(ws)), "delete_signer": list(bytes.fromhex(ds)),
            "genesis_ref": list(bytes([g]*32)), "write_policy_ref": list(bytes([w]*32)),
            "grant_ref": list(bytes([gr]*32)), "delete_ref": list(bytes([d]*32))}
tpl = {"anchor_index": 0x01500141, "witness_index": 0x01500142,
  "writer_handle": 0x81000141, "delete_handle": 0x81000142,
  "witness_policy": policy(wn, dn, 0x55, 0x66, 0x77, 0x88),
  "authorities": {"schema_version": 1, "approval_signer": H(b"harness-approval-signer"),
    "unseal_policy_ref": list(bytes([0x99]*32)), "anchor_policy": policy(wn, dn, 0x11, 0x22, 0x33, 0x44),
    "header_bytes": 16777216}}
open(sys.argv[2], 'w').write(json.dumps(tpl))
PYEOF

echo "== provision via harness"
"$BIN" provision-production-issuer --issuer-dir "$ISSUER" --enrollment "$ISSUER/template.json" >"$STATE/prov.log" 2>&1; RC=$?; cat "$STATE/prov.log"; check provision 0 $RC
python3 - "$ISSUER/issuer-attempt.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["state"] == "idle" and d["nv_debits"] == 2, d
print("PASS genesis debits recorded =2")
PYEOF
[ $? -eq 0 ] || FAIL=1

echo "== ledger loss resume must restore debits from intent (no reset)"
rm -f "$ISSUER/issuer-attempt.json"
"$BIN" provision-production-issuer --issuer-dir "$ISSUER" --enrollment "$ISSUER/template.json" >"$STATE/resume.log" 2>&1; RC=$?; cat "$STATE/resume.log"; check resume 0 $RC
python3 - "$ISSUER/issuer-attempt.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["nv_debits"] == 2, d
print("PASS debits restored after ledger loss =2 (not reset to 0)")
PYEOF
[ $? -eq 0 ] || FAIL=1

echo "== backup gate: neither drill nor risk acceptance must refuse"
( unset GATE7_BACKUP_VERIFIED_DIR OMAFAZE_ACCEPT_NO_BACKUP_RISK; "$BIN" provision-production-issuer --issuer-dir "$ISSUER" --enrollment "$ISSUER/template.json" ) >"$STATE/nogate2.log" 2>&1
check backup-gate-refused 1 $?
grep -q 'risk acceptance' "$STATE/nogate2.log" && echo "PASS backup gate message" || { echo "FAIL backup gate message"; cat "$STATE/nogate2.log"; FAIL=1; }

echo "== backup gate: explicit risk acceptance (no drill) must pass already-provisioned"
( unset GATE7_BACKUP_VERIFIED_DIR; export OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP; "$BIN" provision-production-issuer --issuer-dir "$ISSUER" --enrollment "$ISSUER/template.json" ) >"$STATE/risk.log" 2>&1; RC=$?; cat "$STATE/risk.log"; check risk-acceptance-path 0 $RC
grep -q 'ALREADY_PROVISIONED' "$STATE/risk.log" && echo "PASS risk path already-provisioned" || { echo "FAIL risk path marker"; FAIL=1; }

echo "== tampered intent debits must fail closed"
python3 - "$ISSUER/production-provision-intent.json" <<'PYEOF'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d["nv_debits"] = 0
open(p, 'w').write(json.dumps(d))
PYEOF
rm -f "$ISSUER/issuer-attempt.json"
"$BIN" provision-production-issuer --issuer-dir "$ISSUER" --enrollment "$ISSUER/template.json" >"$STATE/tamper.log" 2>&1; RC=$?; tail -2 "$STATE/tamper.log"; check tampered-debits-refused 1 $RC

echo "== production debits regression (real swtpm ignored unit test)"
/testbin --ignored --exact tpm::native::issuer::tests::production_debits_repeated_interruption_and_genesis_only_restore --test-threads=1 --nocapture >"$STATE/debits.log" 2>&1; RC=$?; grep -aE "panicked|Error:|assertion" "$STATE/debits.log" | head -8; tail -5 "$STATE/debits.log"; check debits-regression 0 $RC

echo "ISOLATED_HARNESS_FAIL=$FAIL"
kill "$SWTPM_PID" 2>/dev/null; trap - EXIT
exit $FAIL
INNER

cargo test --locked --features production-issuer,isolated-production-test,tss-esapi --lib production_debits_repeated_interruption_and_genesis_only_restore --no-run 2>&1 | tail -1
TESTBIN=""
for cand in $(ls -t "$PWD"/target/debug/build/omafaze-disk/*/out/omafaze_disk-* 2>/dev/null || true); do
    if [[ -x $cand ]]; then TESTBIN=$cand; break; fi
done
[[ -n $TESTBIN && -x $TESTBIN ]] || { echo "FAIL debits test binary not built; build with: cargo test --features production-issuer,isolated-production-test,tss-esapi --lib --no-run" >&2; exit 1; }
echo "debits test binary sha256=$(sha256sum -- "$TESTBIN" | cut -d' ' -f1)"
hrc=0
bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --bind "$BUILD_DIR/fake-sys/sys_vendor" /sys/class/dmi/id/sys_vendor \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp \
    --bind "$BUILD_DIR/issuer" /issuer --bind "$BUILD_DIR/state" /state \
    --ro-bind "$DBG" /coord-dbg --ro-bind "$TESTBIN" /testbin \
    --ro-bind "$PWD/target/test-tmp/verified-tools2" /opt/tools \
    --ro-bind "$BUILD_DIR/inner.sh" /inner.sh \
    --setenv PATH /usr/bin:/bin \
    /usr/bin/bash /inner.sh >"$BUILD_DIR/harness.log" 2>&1 || hrc=$?
hrc=${hrc:-0}
cat "$BUILD_DIR/harness.log"
[[ $hrc -eq 0 ]] || { echo "FAIL debug harness lifecycle rc=$hrc" >&2; exit 1; }
echo "ISOLATED_PRODUCTION_HARNESS_PASS"
