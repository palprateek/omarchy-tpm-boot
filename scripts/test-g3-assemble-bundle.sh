#!/usr/bin/env bash
# Assembly derivation test: runs g3-assemble-production-bundle.sh
# end-to-end (mapped-root namespace) against synthetic fixtures
# mirroring the physical layout: pending candidate + prep ESLs,
# G2 template, protected issuer records, enrollment bundle,
# real LUKS2 file header, recovery UKI + synthetic boot log for
# the predecessor tuple. Asserts the produced bundle is complete
# (assemble validation), carries no *-write.sig files, and its
# intent manifest binds the candidate bytes.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
command -v unshare >/dev/null 2>&1 || { echo "SKIP assemble-bundle: unshare missing"; exit 0; }
unshare -Ur true 2>/dev/null || { echo "SKIP assemble-bundle: namespace unavailable"; exit 0; }
for t in openssl cpio cryptsetup; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP assemble-bundle: missing $t"; exit 0; }
done
/usr/bin/python3 -c 'import pefile' >/dev/null 2>&1 || { echo "SKIP assemble-bundle: pefile unavailable"; exit 0; }
KVER=$(ls /usr/lib/modules/ 2>/dev/null | sort -V | tail -n1)
[[ -n $KVER && -f /usr/lib/modules/$KVER/vmlinuz ]] || { echo "SKIP assemble-bundle: no host kernel"; exit 0; }
[[ -x $ROOT/target/release/omafaze-disk ]] || { echo "SKIP assemble-bundle: release binary missing"; exit 0; }
[[ -x $ROOT/target/release/omafaze-disk ]] || { echo "SKIP assemble-bundle: release binary missing"; exit 0; }

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-assemble.XXXXXXXX")
trap '[[ -n ${SWTPM_PID:-} ]] && kill "$SWTPM_PID" 2>/dev/null; if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

W="$TMP"
mkdir -p "$W/prepout/state/pending-candidate" "$W/prepout/state/keys" "$W/g2" "$W/issuer" \
    "$W/enrollbundle" "$W/esp/EFI/Linux" "$W/esp/EFI/systemd" \
    "$W/esp/loader/credentials" "$W/tiny"
printf 'x' >"$W/tiny/x"
(cd "$W/tiny" && find . -print0 | cpio --null --owner 0:0 -o -H newc) >"$W/tiny.cpio" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/k.key" -out "$W/k.crt" \
    -days 2 -subj "/CN=G3-Assemble-Test" >/dev/null 2>&1 || { echo "FAIL keygen"; exit 1; }
openssl genrsa -out "$W/signer.pem" 2048 >/dev/null 2>&1 || { echo "FAIL signer keygen"; exit 1; }
openssl x509 -in "$W/k.crt" -outform DER -out "$W/k.der" >/dev/null 2>&1
cp /usr/lib/systemd/boot/efi/systemd-bootx64.efi "$W/esp/EFI/systemd/systemd-bootx64.efi"
cp /usr/lib/systemd/boot/efi/systemd-bootx64.efi "$W/prepout/state/pending-candidate/target-loader.efi"
/usr/bin/python3 /usr/bin/ukify build --linux="/usr/lib/modules/$KVER/vmlinuz" \
    --initrd="$W/tiny.cpio" --cmdline='console=ttyS0 rootflags=subvol=@' \
    --os-release='ID=asmtest' --output="$W/prepout/state/pending-candidate/candidate.efi" --signtool=sbsign \
    --secureboot-private-key="$W/k.key" --secureboot-certificate="$W/k.crt" \
    --no-sign-kernel >/dev/null 2>&1 || { echo "FAIL candidate ukify"; exit 1; }
/usr/bin/python3 /usr/bin/ukify build --linux="/usr/lib/modules/$KVER/vmlinuz" \
    --initrd="$W/tiny.cpio" --cmdline='console=ttyS0' \
    --os-release='ID=asmtest-recovery' --output="$W/esp/EFI/Linux/omafaze-recovery.efi" \
    --signtool=sbsign --secureboot-private-key="$W/k.key" \
    --secureboot-certificate="$W/k.crt" --no-sign-kernel >/dev/null 2>&1 \
    || { echo "FAIL recovery ukify"; exit 1; }
cp "$W/esp/EFI/Linux/omafaze-recovery.efi" "$W/prepout/state/pending-candidate/target-current.efi"

python3 - "$W" <<'PYEOF'
import hashlib, json, struct, sys
w = sys.argv[1]
def H(b): return hashlib.sha256(b).digest()
cert = open(f"{w}/k.der", "rb").read()
owner = bytes(range(16))
sig_list = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072") + struct.pack(
    "<III", 28 + 16 + len(cert), 0, 16 + len(cert)) + owner + cert
for name in ("PK", "KEK", "db"):
    open(f"{w}/prepout/state/keys/{name}.esl", "wb").write(sig_list)
# G2 template fixture (authorities shape mirrors g2-production-template.py)
def ref(domain):
    return list(hashlib.sha256(f"omafaze-disk/production/{domain}/v1".encode()).digest())
def policy(kind):
    return {
        "writer_signer": list(H(b"writer-name")),
        "delete_signer": list(H(b"delete-name")),
        "genesis_ref": ref(f"{kind}-genesis"),
        "write_policy_ref": ref(f"{kind}-write"),
        "grant_ref": ref(f"{kind}-grant"),
        "delete_ref": ref(f"{kind}-delete"),
    }
template = {
    "anchor_index": 0x01500141, "witness_index": 0x01500142,
    "writer_handle": 0x81000141, "delete_handle": 0x81000142,
    "witness_policy": policy("witness"),
    "authorities": {
        "schema_version": 1,
        "approval_signer": list(H(b"approval-signer")),
        "unseal_policy_ref": list(hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()),
        "anchor_policy": policy("anchor"),
        "header_bytes": 16 * 1024 * 1024,
    },
}
json.dump(template, open(f"{w}/g2/production-template.json", "w"))
json.dump({"anchor_commitment": list(b"\x11" * 32), "nv_debits": 2,
           "anchor_genesis_done": True, "witness_genesis_done": True, "complete": True},
          open(f"{w}/issuer/production-provision-intent.json", "w"))
open(f"{w}/issuer/writer-public.bin", "wb").write(b"fake-writer-public-blob")
# Synthetic fixed-format TCG2 boot log (recovery-shaped).
log = struct.pack("<II", 0, 3) + bytes(20)
spec = b"Spec ID Event03\0" + struct.pack("<I", 0) + bytes([2, 0, 2, 1]) \
    + struct.pack("<I", 1) + struct.pack("<HH", 0x000B, 32) + b"\x00"
log += struct.pack("<I", len(spec)) + spec
for pcr, typ, dig in (
    (4, 0x80000003, H(b"loader-image")),
    (7, 0x00000004, H(b"\x00\x00\x00\x00")),
    (7, 0x80000001, H(b"p7a")),
    (4, 0x80000003, H(b"kernel-image")),
):
    log += struct.pack("<III", pcr, typ, 1) + struct.pack("<H", 0x000B) + dig \
        + struct.pack("<I", 0)
open(f"{w}/eventlog.bin", "wb").write(log)
open(f"{w}/prepout/state/pending-candidate/target-event-log.bin", "wb").write(log)
print("fixtures derived")
PYEOF

# LUKS fixture file (read-only header derivation input).
truncate -s 64M "$W/luks.img"
printf 'test-passphrase' >"$W/pass.txt"
cryptsetup luksFormat --batch-mode --type luks2 --key-file "$W/pass.txt" \
    --label test "$W/luks.img" >/dev/null 2>&1 || { echo "FAIL luksFormat"; exit 1; }
LUKS_UUID=$(cryptsetup luksUUID "$W/luks.img")
python3 - "$W" "$LUKS_UUID" <<'PYEOF'
import json, sys
w, uuid_hex = sys.argv[1], sys.argv[2]
raw = bytes.fromhex(uuid_hex.replace("-", ""))
json.dump({
    "schema_version": 1,
    "nv_index": 0x01500141,
    "nv_auth_policy": list(bytes(32)),
    "parent_handle": 0x81000143,
    "parent_name": list(bytes(32)),
    "signer_name": list(bytes(32)),
    "policy_ref": list(bytes(32)),
    "device": f"{w}/luks.img",
    "root_uuid": list(raw),
}, open(f"{w}/enrollbundle/enrollment.json", "w"))
json.dump({"slot": 3, "luks_device": f"{w}/luks.img", "root_uuid": list(raw)},
          open(f"{w}/issuer/production-enroll-intent.json", "w"))
PYEOF

# Prospective tuple for the pending candidate (real Rust binary).
"$ROOT/target/release/omafaze-disk" prospective-tuple \
    --profile insyde-systemd-stub-v1 \
    --uki "$W/prepout/state/pending-candidate/candidate.efi" \
    --loader "$W/prepout/state/pending-candidate/target-loader.efi" \
    --pk-esl "$W/prepout/state/keys/PK.esl" \
    --kek-esl "$W/prepout/state/keys/KEK.esl" \
    --db-esl "$W/prepout/state/keys/db.esl" \
    --authority-esl "$W/prepout/state/keys/db.esl" \
    --event-log "$W/eventlog.bin" \
    --current-uki "$W/esp/EFI/Linux/omafaze-recovery.efi" \
    >"$W/prepout/state/pending-candidate/prospective-tuple.json" 2>"$W/prospective.err" \
    || { echo "FAIL prospective-tuple fixture"; cat "$W/prospective.err"; exit 1; }

# Real swtpm + real tpm2-tools: define the anchor index in the
# platform hierarchy with the template-derived authorization
# policy (unwritten attrs; assembly derives the active Name).
SWTPM_BIN=""
for _cand in "${OMAFAZE_SWTPM_BUNDLE:-}/usr/bin/swtpm" \
             "$ROOT/target/test-tmp/verified-tools2/usr/bin/swtpm" \
             "/tmp/opencode/verified-tools/usr/bin/swtpm" \
             "$(command -v swtpm 2>/dev/null || true)"; do
    [[ -n $_cand && -x $_cand ]] && { SWTPM_BIN="$_cand"; break; }
done
[[ -n $SWTPM_BIN ]] || { echo "SKIP assemble-bundle: swtpm unavailable"; exit 0; }
SWTPM_LIB=""
case "$SWTPM_BIN" in
    */verified-tools2/usr/bin/swtpm) SWTPM_LIB="$ROOT/target/test-tmp/verified-tools2/usr/lib:$ROOT/target/test-tmp/verified-tools2/usr/lib/swtpm" ;;
    */verified-tools/usr/bin/swtpm) SWTPM_LIB="/tmp/opencode/verified-tools/usr/lib:/tmp/opencode/verified-tools/usr/lib/swtpm" ;;
esac
TPM_PORT=$(python3 -c "import socket; s=socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()")
mkdir -p "$TMP/swtpm-state"
setsid env ${SWTPM_LIB:+LD_LIBRARY_PATH="$SWTPM_LIB"} "$SWTPM_BIN" socket --tpm2 \
    --tpmstate "dir=$TMP/swtpm-state" \
    --server "type=tcp,port=$TPM_PORT" --ctrl "type=tcp,port=$((TPM_PORT + 1))" \
    --flags not-need-init,startup-clear >"$TMP/swtpm.log" 2>&1 < /dev/null &
SWTPM_PID=$!
sleep 2
kill -0 "$SWTPM_PID" 2>/dev/null || { echo "SKIP assemble-bundle: swtpm failed to start"; cat "$TMP/swtpm.log"; exit 0; }
python3 "$ROOT/scripts/g2-policy-digests.py" "$W/g2/production-template.json" >"$TMP/policy-digests.txt" \
    || { echo "FAIL policy digests"; exit 1; }
ANCHOR_POLICY_HEX=$(grep '^anchor_auth_policy_hex=' "$TMP/policy-digests.txt" | cut -d= -f2)
ANCHOR_POLICY_HEX="$ANCHOR_POLICY_HEX" python3 - "$TMP" <<'PYEOF'
import hashlib, os, struct, sys
tmp = sys.argv[1]
pol = bytes.fromhex(os.environ["ANCHOR_POLICY_HEX"])
pub = struct.pack(">IHI", 0x01500141, 0x000B, 0x60040448) \
    + struct.pack(">H", 32) + pol + struct.pack(">H", 32)
open(f"{tmp}/expected-anchor-name.txt", "w").write("000b" + hashlib.sha256(pub).hexdigest())
open(f"{tmp}/anchor-pol.bin", "wb").write(pol)
PYEOF
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" tpm2_nvdefine \
    -C p -s 32 -a 0x40040448 -L "$TMP/anchor-pol.bin" -g sha256 0x01500141 \
    >"$TMP/nvdefine.out" 2>"$TMP/nvdefine.err" \
    || { echo "FAIL nvdefine"; cat "$TMP/nvdefine.err"; exit 1; }
echo "swtpm anchor defined (port $TPM_PORT)"

echo "== assembly script end-to-end (mapped root) =="
export WORK_DIR="$W/work" BUNDLE_DIR="$W/bundle"
unshare -Urm env \
    OMAFAZE_G3_ASSEMBLE_BUNDLE=YES-ASSEMBLE-PRODUCTION-BUNDLE \
    CANDIDATE_DIR="$W/prepout/state/pending-candidate" \
    ENROLLMENT_BUNDLE="$W/enrollbundle" \
    G2_EVIDENCE_DIR="$W/g2" \
    ISSUER_DIR="$W/issuer" \
    ESP_DIR="$W/esp" \
    SIGNER_PEM_PATH="$W/signer.pem" \
    EVENTLOG_BIN="$W/eventlog.bin" \
    TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" \
    WORK_DIR="$W/work" BUNDLE_DIR="$W/bundle" \
    bash "$ROOT/scripts/g3-assemble-production-bundle.sh" \
    >"$TMP/assemble.log" 2>&1; rc=$?
t "assembly exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "G3_BUNDLE_ASSEMBLED" "$TMP/assemble.log"; t "assembled verdict" test $? -eq 0
grep -q "anchor name (live TPM, validated): $(cat "$TMP/expected-anchor-name.txt")" "$TMP/assemble.log"
t "live TPM anchor Name validated" test $? -eq 0
GENESIS_HEX=$(python3 -c "print(open('$W/work/live-anchor.bin','rb').read().hex())")
t "predecessor approval published to ESP" test -s "$W/esp/approval/$GENESIS_HEX.bundle"

echo "== standalone publication: idempotent rerun + conflict refusal =="
run_publish() {
    unshare -Urm env \
        OMAFAZE_G3_PUBLISH_PREDECESSOR=YES-PUBLISH-PREDECESSOR \
        WORK_DIR="$W/work" ISSUER_DIR="$W/issuer" ESP_DIR="$W/esp" \
        SIGNER_PEM_PATH="$W/signer.pem" \
        TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" \
        bash "$ROOT/scripts/g3-publish-predecessor-approval.sh"
}
run_publish >"$TMP/publish2.log" 2>&1; rc=$?
t "standalone rerun idempotent exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "ALREADY_PUBLISHED" "$TMP/publish2.log" || grep -q "PUBLISHED" "$TMP/publish2.log"
t "standalone rerun reports published/already" test $? -eq 0
cp "$W/esp/approval/$GENESIS_HEX.bundle" "$TMP/genesis-good.bundle"
printf 'tampered' >>"$W/esp/approval/$GENESIS_HEX.bundle"
run_publish >"$TMP/publish-conflict.log" 2>&1; rc=$?
t "conflicting existing approval refused (rc=$rc)" test "$rc" -ne 0
grep -q "conflicting predecessor approval" "$TMP/publish-conflict.log"
t "conflict refusal named" test $? -eq 0
cp "$TMP/genesis-good.bundle" "$W/esp/approval/$GENESIS_HEX.bundle"
for f in intent.json authorities.json candidate.efi \
         transition-approval.json transition-metadata.sig transition-policy.sig \
         final-approval.json final-metadata.sig final-policy.sig \
         cancel-approval.json cancel-metadata.sig cancel-policy.sig; do
    t "bundle contains $f" test -s "$W/bundle/$f"
done
for f in transition-write.sig final-write.sig cancel-write.sig; do
    t "bundle has no $f (production recomputes at execute)" test ! -e "$W/bundle/$f"
done
CAND_SHA=$(sha256sum -- "$W/prepout/state/pending-candidate/candidate.efi" | awk '{print $1}')
INTENT_SHA=$(python3 -c "import json; print(bytes(json.load(open('$W/bundle/intent.json'))['manifest']).hex())")
t "intent manifest == candidate SHA-256" test "$INTENT_SHA" = "$CAND_SHA"
python3 - "$W" <<'PYEOF'
import json, sys
w = sys.argv[1]
intent = json.load(open(f"{w}/bundle/intent.json"))
prev = intent["previous_boot_tuple"]["values"]
cand = intent["candidate_tuple"]["values"]
assert prev != cand, "previous must differ from candidate"
print("previous != candidate OK")
PYEOF
t "intent previous differs from candidate" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 ASSEMBLE BUNDLE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
