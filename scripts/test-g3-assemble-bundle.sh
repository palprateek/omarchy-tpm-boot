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
python3 "$ROOT/scripts/g2-approval-signer.py" name --pem "$W/signer.pem" \
    | grep '^name_digest_hex=' | cut -d= -f2 >"$W/approval-name.hex"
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
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" tpm2_createprimary \
    -C o -g sha256 -G rsa2048:rsassa:null \
    -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign" \
    -c "$TMP/prim.ctx" >/dev/null 2>&1 \
    || { echo "SKIP assemble-bundle: createprimary failed"; exit 0; }
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" tpm2_readpublic \
    -c "$TMP/prim.ctx" -o "$TMP/writer-tpmpub.bin" -n "$TMP/writer-name.bin" \
    >/dev/null 2>&1 || { echo "SKIP assemble-bundle: readpublic primary failed"; exit 0; }
python3 - "$TMP" <<'PYEOF'
import struct, sys
tmp = sys.argv[1]
pub = open(f"{tmp}/writer-tpmpub.bin", "rb").read()
name = open(f"{tmp}/writer-name.bin", "rb").read()
assert len(name) == 34 and name[:2] == b"\x00\x0b", "writer Name malformed"
open(f"{tmp}/writer-name.hex", "w").write(name[2:].hex())
sized = int.from_bytes(pub[:2], "big")
assert sized == len(pub) - 2, "readpublic output is not TPM2B_PUBLIC sized"
open(f"{tmp}/issuer/writer-public.bin", "wb").write(pub)
PYEOF

# Real enrollment fixture for the Rust validate-bundle gate:
# storage primary parent persistent at 0x81000143, sealed object
# under the Rust unseal policy, enrollment.json bound exactly as
# verify_candidate_enrollment requires, embedded in the candidate
# initrd cpio. LUKS is formatted here (before ukify) so the
# embedded root_uuid matches the assembly handoff root.
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" tpm2_flushcontext -t >/dev/null 2>&1 || true
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" tpm2_createprimary \
    -C o -g sha256 -G rsa2048:null -c "$TMP/parent.ctx" >/dev/null 2>&1 \
    || { echo "FAIL storage primary createprimary"; exit 1; }
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" tpm2_evictcontrol \
    -C o -c "$TMP/parent.ctx" 0x81000143 >/dev/null 2>&1 \
    || { echo "FAIL storage primary evictcontrol"; exit 1; }
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" tpm2_readpublic \
    -c 0x81000143 -o "$TMP/parent-pub.bin" -n "$TMP/parent-name.bin" \
    >/dev/null 2>&1 || { echo "FAIL storage primary readpublic"; exit 1; }
python3 - "$TMP" <<'PYEOF'
import sys
tmp = sys.argv[1]
name = open(f"{tmp}/parent-name.bin", "rb").read()
assert len(name) == 34 and name[:2] == b"\x00\x0b", "parent Name malformed"
open(f"{tmp}/parent-name.hex", "w").write(name[2:].hex())
PYEOF
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" tpm2_flushcontext -t >/dev/null 2>&1 || true
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" tpm2_flushcontext -l >/dev/null 2>&1 || true

truncate -s 64M "$W/luks.img"
printf 'test-passphrase' >"$W/pass.txt"
cryptsetup luksFormat --batch-mode --type luks2 --key-file "$W/pass.txt" \
    --label test "$W/luks.img" >/dev/null 2>&1 || { echo "FAIL luksFormat"; exit 1; }
LUKS_UUID=$(cryptsetup luksUUID "$W/luks.img")

python3 - "$ROOT" "$W/signer.pem" "$W/enrollbundle/signer.pub" <<'PYEOF' \
    || { echo "FAIL signer.pub derivation"; exit 1; }
import importlib.util, sys
spec = importlib.util.spec_from_file_location(
    "signer", f"{sys.argv[1]}/scripts/g2-approval-signer.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
open(sys.argv[3], "wb").write(m.marshal_public(m.pem_modulus(sys.argv[2])))
PYEOF

python3 - "$ROOT" "$W" "$TMP" "$LUKS_UUID" <<'PYEOF' \
    || { echo "FAIL enrollment fixture derivation"; exit 1; }
import hashlib, importlib.util, json, sys
root, w, tmp, uuid_hex = sys.argv[1:5]
def H(b): return hashlib.sha256(b).digest()
spec = importlib.util.spec_from_file_location(
    "digests", f"{root}/scripts/g2-policy-digests.py")
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
writer_digest = bytes.fromhex(open(f"{tmp}/writer-name.hex").read().strip())
approval_digest = bytes.fromhex(open(f"{w}/approval-name.hex").read().strip())
parent_digest = bytes.fromhex(open(f"{tmp}/parent-name.hex").read().strip())
def ref(domain):
    return hashlib.sha256(f"omafaze-disk/production/{domain}/v1".encode()).digest()
anchor_policy = {
    "writer_signer": list(writer_digest),
    "delete_signer": list(H(b"delete-name")),
    "genesis_ref": list(ref("anchor-genesis")),
    "write_policy_ref": list(ref("anchor-write")),
    "grant_ref": list(ref("anchor-grant")),
    "delete_ref": list(ref("anchor-delete")),
}
anchor_auth = g.authorization_policy(anchor_policy)
unseal_ref = g.unseal_policy_ref()
unseal_pol = g.unseal_policy(approval_digest, unseal_ref)
open(f"{tmp}/unseal-policy.bin", "wb").write(unseal_pol)
open(f"{tmp}/seal-secret.bin", "wb").write(H(b"omafaze-test-slot-key"))
raw = bytes.fromhex(uuid_hex.replace("-", ""))
json.dump({
    "schema_version": 1,
    "nv_index": 0x01500141,
    "nv_auth_policy": list(anchor_auth),
    "parent_handle": 0x81000143,
    "parent_name": list(parent_digest),
    "signer_name": list(approval_digest),
    "policy_ref": list(unseal_ref),
    "device": "/dev/mapper/omafaze-root",
    "root_uuid": list(raw),
}, open(f"{w}/enrollbundle/enrollment.json", "w"))
json.dump({"slot": 3, "luks_device": f"{w}/luks.img", "root_uuid": list(raw)},
          open(f"{w}/issuer/production-enroll-intent.json", "w"))
PYEOF

TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" tpm2_create \
    -g sha256 -C 0x81000143 -L "$TMP/unseal-policy.bin" \
    -a "fixedtpm|fixedparent" -i "$TMP/seal-secret.bin" \
    -u "$W/enrollbundle/sealed.pub" -r "$W/enrollbundle/sealed.priv" \
    >/dev/null 2>&1 || { echo "FAIL sealed create"; exit 1; }
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT" tpm2_flushcontext -t >/dev/null 2>&1 || true

mkdir -p "$W/cand-initrd/etc/omafaze-disk/enrollment"
cp -- "$W/enrollbundle/enrollment.json" "$W/enrollbundle/signer.pub" \
     "$W/enrollbundle/sealed.pub" "$W/enrollbundle/sealed.priv" \
     "$W/cand-initrd/etc/omafaze-disk/enrollment/"
(cd "$W/cand-initrd" && find . -print0 | cpio --null --owner 0:0 -o -H newc) \
    >"$W/candidate-initrd.cpio" 2>/dev/null \
    || { echo "FAIL candidate initrd cpio"; exit 1; }

cp /usr/lib/systemd/boot/efi/systemd-bootx64.efi "$W/esp/EFI/systemd/systemd-bootx64.efi"
cp /usr/lib/systemd/boot/efi/systemd-bootx64.efi "$W/prepout/state/pending-candidate/target-loader.efi"
/usr/bin/python3 /usr/bin/ukify build --linux="/usr/lib/modules/$KVER/vmlinuz" \
    --initrd="$W/candidate-initrd.cpio" --cmdline='console=ttyS0 rootflags=subvol=@ omafaze.unlock=1 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555' \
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

python3 - "$W" "$ROOT" <<'PYEOF'
import hashlib, importlib.util, json, struct, sys
w, root = sys.argv[1], sys.argv[2]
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
import os
_writer_name = (bytes.fromhex(open(f"{w}/writer-name.hex").read().strip())
                if os.path.exists(f"{w}/writer-name.hex") else H(b"writer-name"))
def policy(kind):
    return {
        "writer_signer": list(_writer_name),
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
        "approval_signer": list(bytes.fromhex(open(f"{w}/approval-name.hex").read().strip())),
        "unseal_policy_ref": list(hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()),
        "anchor_policy": policy("anchor"),
        "header_bytes": 16 * 1024 * 1024,
    },
}
json.dump(template, open(f"{w}/g2/production-template.json", "w"))
json.dump({"anchor_commitment": list(b"\x11" * 32), "nv_debits": 2,
           "anchor_genesis_done": True, "witness_genesis_done": True, "complete": True},
          open(f"{w}/issuer/production-provision-intent.json", "w"))
# writer-public.bin is the real sized TPMT_PUBLIC written by the swtpm setup above
# Synthetic fixed-format TCG2 boot log (recovery-shaped), with
# digests consistent with the real Rust Insyde preflight: the
# final PCR 4 BSA digest must equal the recovery UKI Authenticode
# (observed PCR4 == previous prospective PCR4) and the PCR 7
# authority digest must equal the computed db authority event
# for the shared signing cert (observed PCR7 == previous PCR7).
_spec = importlib.util.spec_from_file_location(
    "predict", f"{root}/scripts/predict-physical-uki-pcr.py")
_predict = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_predict)
_recovery_auth = _predict.pe_authenticode_sha256(
    open(f"{w}/esp/EFI/Linux/omafaze-recovery.efi", "rb").read())
_authority_digest = _predict.authority_event_digest(owner, cert)
def _build_log(final_bsa_digest, authority_digest):
    log = struct.pack("<II", 0, 3) + bytes(20)
    spec = b"Spec ID Event03\0" + struct.pack("<I", 0) + bytes([2, 0, 2, 1]) \
        + struct.pack("<I", 1) + struct.pack("<HH", 0x000B, 32) + b"\x00"
    log += struct.pack("<I", len(spec)) + spec
    for pcr, typ, dig in (
        (4, 0x80000003, H(b"loader-image")),
        (7, 0x00000004, H(b"\x00\x00\x00\x00")),
        (7, 0x800000E0, authority_digest),
        (4, 0x80000003, final_bsa_digest),
    ):
        log += struct.pack("<III", pcr, typ, 1) + struct.pack("<H", 0x000B) + dig \
            + struct.pack("<I", 0)
    return log
# Live recovery-boot log (assembly EVENTLOG_BIN + predecessor
# derivation): final BSA = recovery UKI Authenticode, authority
# event = computed db authority for the shared signing cert.
log = _build_log(_recovery_auth, _authority_digest)
open(f"{w}/eventlog.bin", "wb").write(log)
# Historical Type #1 log (candidate prep prediction baseline):
# same prefix/separator, but final BSA = original Omarchy UKI
# authenticode and a different associated authority event. The
# prospective candidate tuple derived from either log must agree
# (final BSA is replaced by the candidate Authenticode; the
# associated authority event is excluded and replaced).
type1_log = _build_log(H(b"original-uki-auth"), H(b"original-authority"))
open(f"{w}/type1-eventlog.bin", "wb").write(type1_log)
open(f"{w}/prepout/state/pending-candidate/target-event-log.bin", "wb").write(type1_log)
print("fixtures derived")
PYEOF

# LUKS + real enrollment fixture generated before ukify (above).

# Prospective tuple for the pending candidate (real Rust binary).
"$ROOT/target/release/omafaze-disk" prospective-tuple \
    --profile insyde-systemd-stub-v1 \
    --uki "$W/prepout/state/pending-candidate/candidate.efi" \
    --loader "$W/prepout/state/pending-candidate/target-loader.efi" \
    --pk-esl "$W/prepout/state/keys/PK.esl" \
    --kek-esl "$W/prepout/state/keys/KEK.esl" \
    --db-esl "$W/prepout/state/keys/db.esl" \
    --authority-esl "$W/prepout/state/keys/db.esl" \
    --event-log "$W/type1-eventlog.bin" \
    --current-uki "$W/esp/EFI/Linux/omafaze-recovery.efi" \
    >"$W/prepout/state/pending-candidate/prospective-tuple.json" 2>"$W/prospective.err" \
    || { echo "FAIL prospective-tuple fixture"; cat "$W/prospective.err"; exit 1; }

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
    COORDINATOR_BIN="$ROOT/target/release/omafaze-coordinator" \
    LUKS_DEVICE="$W/luks.img" \
    WORK_DIR="$W/work" BUNDLE_DIR="$W/bundle" \
    bash "$ROOT/scripts/g3-assemble-production-bundle.sh" \
    >"$TMP/assemble.log" 2>&1; rc=$?
t "assembly exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "G3_BUNDLE_ASSEMBLED" "$TMP/assemble.log"; t "assembled verdict" test $? -eq 0
grep -q "anchor name (live TPM, validated): $(cat "$TMP/expected-anchor-name.txt")" "$TMP/assemble.log"
t "live TPM anchor Name validated" test $? -eq 0
GENESIS_HEX=$(python3 -c "print(open('$W/work/live-anchor.bin','rb').read().hex())")
t "predecessor approval published to ESP" test -s "$W/esp/approval/$GENESIS_HEX.bundle"
REC_SHA=$(sha256sum -- "$W/esp/EFI/Linux/omafaze-recovery.efi" | awk '{print $1}')
t "predecessor UKI published under generation name" cmp -s "$W/esp/EFI/Linux/omafaze-recovery.efi" "$W/esp/EFI/Linux/omafaze-$REC_SHA.efi"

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
# Spaced-outer-JSON variant (same signed record, different outer
# serialization): publisher must reuse semantically and preserve bytes.
python3 - "$W/esp/approval/$GENESIS_HEX.bundle" <<'PYEOF'
import json, sys
path = sys.argv[1]
env = json.load(open(path))
open(path, "w").write(json.dumps(env))  # spaced separators
PYEOF
_SPACED_SHA=$(sha256sum -- "$W/esp/approval/$GENESIS_HEX.bundle" | awk '{print $1}')
run_publish >"$TMP/publish-spaced.log" 2>&1; rc=$?
t "spaced envelope semantic reuse exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "semantic-match" "$TMP/publish-spaced.log"; t "semantic reuse named" test $? -eq 0
[[ $(sha256sum -- "$W/esp/approval/$GENESIS_HEX.bundle" | awk '{print $1}') == "$_SPACED_SHA" ]]
t "spaced envelope bytes preserved" test $? -eq 0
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

echo "== real coordinator stage on swtpm (debug binary, unprivileged) =="
# Extend the swtpm anchor to the genesis value under the anchor
# authPolicy genesis branch (PolicyNvWritten(clear) ->
# PolicySigned(writer, genesis_ref) -> PolicyCommandCode(NV_Extend)
# -> PolicyOR), exactly as production genesis provisioning does.
# Branch digests are computed with the proven Python mirror
# (g2-policy-digests) and cross-checked against the authPolicy
# actually defined on the NV index. Then the REAL debug
# coordinator `stage` (not validate-only, not a stub) must accept
# the assembled bundle, persist it, and re-verify from storage
# against the live TPM anchor.
DEBUG_COORD="$ROOT/target/debug/omafaze-coordinator"
if [[ ! -x $DEBUG_COORD ]]; then
    cargo build --locked --offline --features production-issuer,tss-esapi \
        --bin omafaze-coordinator >"$TMP/debug-build.log" 2>&1 \
        || { echo "FAIL debug coordinator build (see $TMP/debug-build.log)"; exit 1; }
fi
python3 - "$ROOT" "$W" "$TMP" <<'PYEOF' || { echo "FAIL genesis branch derivation"; exit 1; }
import hashlib, importlib.util, json, sys
root, w, tmp = sys.argv[1:4]
def H(b): return hashlib.sha256(b).digest()
spec = importlib.util.spec_from_file_location(
    "g", f"{root}/scripts/g2-policy-digests.py")
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
writer = bytes.fromhex(open(f"{tmp}/writer-name.hex").read().strip())
deleter = H(b"delete-name")
def ref(d): return hashlib.sha256(f"omafaze-disk/production/{d}/v1".encode()).digest()
ZERO = bytes(32)
genesis_b = g.policy_command_code(
    g.policy_signed(g.policy_nv_written(ZERO, False), writer, ref("anchor-genesis")),
    g.CC_NV_EXTEND)
extend_b = g.policy_command_code(
    g.policy_signed(g.policy_authorize(writer, ref("anchor-write")), writer, ref("anchor-grant")),
    g.CC_NV_EXTEND)
delete_b = g.policy_command_code(
    g.policy_signed(ZERO, deleter, ref("anchor-delete")),
    g.CC_NV_UNDEFINE_SPACE_SPECIAL)
auth = g.policy_or([genesis_b, extend_b, delete_b])
defined = open(f"{tmp}/anchor-pol.bin", "rb").read()
assert auth == defined, "branch PolicyOR != NV-defined authPolicy"
for name, val in [("branch-genesis", genesis_b), ("branch-extend", extend_b),
                  ("branch-delete", delete_b)]:
    open(f"{tmp}/{name}.bin", "wb").write(val)
open(f"{tmp}/genesis.ref", "wb").write(ref("anchor-genesis"))
intent = json.load(open(f"{w}/issuer/production-provision-intent.json"))
open(f"{tmp}/commit.bin", "wb").write(bytes(intent["anchor_commitment"]))
print("genesis branches derived; PolicyOR == defined authPolicy")
PYEOF
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$TPM_PORT"
# cpHash capture (authorization expected to fail; cphash file is the product)
tpm2_nvextend -C 0x01500141 -i "$TMP/commit.bin" 0x01500141 \
    --cphash "$TMP/cp.bin" >/dev/null 2>&1 || true
[[ -s $TMP/cp.bin ]] || { echo "FAIL genesis cpHash capture"; exit 1; }
tpm2_flushcontext -t >/dev/null 2>&1 || true
tpm2_startauthsession --policy-session -S "$TMP/sess.ctx" >/dev/null 2>&1 \
    && tpm2_policynvwritten -S "$TMP/sess.ctx" c >/dev/null 2>&1 \
    && tpm2_policysigned -S "$TMP/sess.ctx" -c "$TMP/prim.ctx" -x -t 30 \
        --cphash-input "$TMP/cp.bin" -q "$TMP/genesis.ref" \
        --raw-data "$TMP/raw.bin" >/dev/null 2>&1 \
    || { echo "FAIL genesis policy check step"; exit 1; }
tpm2_sign -c "$TMP/prim.ctx" -g sha256 -s rsassa -o "$TMP/sig.bin" "$TMP/raw.bin" \
    >/dev/null 2>&1 || { echo "FAIL genesis writer sign"; exit 1; }
tpm2_policysigned -S "$TMP/sess.ctx" -c "$TMP/prim.ctx" -g sha256 -s "$TMP/sig.bin" \
    -x -t 30 --cphash-input "$TMP/cp.bin" -q "$TMP/genesis.ref" \
    >/dev/null 2>&1 || { echo "FAIL genesis policysigned"; exit 1; }
tpm2_policycommandcode -S "$TMP/sess.ctx" TPM2_CC_NV_Extend >/dev/null 2>&1 \
    || { echo "FAIL genesis policycommandcode"; exit 1; }
tpm2_policyor -S "$TMP/sess.ctx" \
    -l "sha256:$TMP/branch-genesis.bin,$TMP/branch-extend.bin,$TMP/branch-delete.bin" \
    >/dev/null 2>&1 || { echo "FAIL genesis policyor"; exit 1; }
tpm2_nvextend -C 0x01500141 -P "session:$TMP/sess.ctx" -i "$TMP/commit.bin" 0x01500141 \
    >/dev/null 2>&1 || { echo "FAIL genesis nvextend"; exit 1; }
tpm2_flushcontext "$TMP/sess.ctx" >/dev/null 2>&1 || true
tpm2_flushcontext -t >/dev/null 2>&1 || true
tpm2_nvread -C 0x01500141 0x01500141 >"$TMP/anchor-value.bin" 2>/dev/null
[[ $(python3 -c "print(open('$TMP/anchor-value.bin','rb').read().hex())") == "$GENESIS_HEX" ]] \
    || { echo "FAIL anchor value after genesis extend != genesis"; exit 1; }
echo "anchor genesis extended on swtpm: $GENESIS_HEX"

mkdir -p "$W/stage-active" "$W/stage-lock"
"$DEBUG_COORD" stage --bundle-dir "$W/bundle" \
    --lock-dir "$W/stage-lock" --active-dir "$W/stage-active" \
    --unprivileged --tcti "swtpm:host=127.0.0.1,port=$TPM_PORT" \
    >"$TMP/stage.log" 2>&1; rc=$?
t "real coordinator stage exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "^STAGED$" "$TMP/stage.log"; t "real coordinator stage verdict" test $? -eq 0
t "staged intent persisted" test -s "$W/stage-active/intent.json"
t "staged candidate persisted" test -s "$W/stage-active/candidate.efi"
t "staged phase journal persisted" test -n "$(find "$W/stage-active" -maxdepth 1 -name '*phase*' -print -quit)"


echo "== real coordinator transition reconciliation on swtpm =="
# Stage the closed predecessor PCRs on the swtpm: PCR4 = synthetic
# loader digest + recovery UKI Authenticode, PCR7 = separator +
# db authority digest, PCR11 = recovery UKI stub sequence +
# early-unlock-closed digest, PCR12 = 0 (fresh swtpm).
python3 - "$ROOT" "$W" "$TMP" <<'PYEOF' || { echo "FAIL PCR staging derivation"; FAIL=1; FAIL=1; exit 1; }
import hashlib, importlib.util, json, sys
root, w, tmp = sys.argv[1:4]
def H(b): return hashlib.sha256(b).digest()
def ext(pcr, d): return hashlib.sha256(pcr + d).digest()
spec = importlib.util.spec_from_file_location(
    "predict", f"{root}/scripts/predict-physical-uki-pcr.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
intent = json.load(open(f"{w}/bundle/intent.json"))
prev = [bytes(v) for v in intent["previous_boot_tuple"]["values"]]
rec = open(f"{w}/esp/EFI/Linux/omafaze-recovery.efi", "rb").read()
loader_d = H(b"loader-image")
rec_auth = m.pe_authenticode_sha256(rec)
sep_d = H(b"\x00" * 4)
auth_d = m.authority_event_digest(bytes(range(16)), open(f"{w}/k.der", "rb").read())
secs, _ = m.pe_sections(rec)
pcr11_events = []
for target in m.PCR11_SECTIONS:
    if target not in secs:
        continue
    vs, rs, rp = secs[target]
    if vs == 0:
        continue
    pcr11_events.append(hashlib.sha256(target + b"\0").digest())
    pcr11_events.append(hashlib.sha256(rec[rp:rp + vs]).digest())
pcr4 = ext(ext(bytes(32), loader_d), rec_auth)
pcr7 = ext(ext(bytes(32), sep_d), auth_d)
pcr11 = bytes(32)
for d in pcr11_events:
    pcr11 = ext(pcr11, d)
# Intent tuples carry RAW PCR11; live observation must equal
# previous.closed(), i.e. raw PCR11 extended with the closed-event
# digest. Assert the raw tuple here; the closed digest is added
# as a final PCR11 extend below.
assert [pcr4, pcr7, pcr11, prev[3]] == prev, "computed predecessor != intent previous tuple"
with open(f"{tmp}/pcr-extends.txt", "w") as fh:
    fh.write(f"4 {loader_d.hex()}\n4 {rec_auth.hex()}\n")
    fh.write(f"7 {sep_d.hex()}\n7 {auth_d.hex()}\n")
    for d in pcr11_events:
        fh.write(f"11 {d.hex()}\n")
    fh.write(f"11 {H(b'omafaze-disk/early-unlock-closed/v1').hex()}\n")
print("closed predecessor PCRs derived and bound to intent previous tuple")
PYEOF
while read -r _pcr _dig; do
    tpm2_pcrextend "${_pcr}:sha256=${_dig}" >/dev/null 2>&1 \
        || { echo "FAIL pcrextend PCR $_pcr"; FAIL=1; FAIL=1; exit 1; }
done <"$TMP/pcr-extends.txt"
echo "swtpm PCRs staged to closed predecessor phase"

# Legacy reconcile path consumes bundle-supplied write signatures
# (production bundles carry none; the protected issuer recomputes
# them in-session). Sign the builder write digests with the real
# writer TPM primary (digest-mode sign) into a bundle copy, stage
# that copy (stage verifies the signatures), then drive the real
# coordinator transition with a grant server that signs each
# PolicySigned TBS with the same writer key via tpm2_sign.
cp -a "$W/bundle" "$W/bundle-ws"
for _label in transition final cancel; do
    [[ -s $W/bundle/$_label-write-digest.bin ]] || { echo "FAIL missing $_label write digest"; FAIL=1; FAIL=1; exit 1; }
    tpm2_sign -c "$TMP/prim.ctx" -g sha256 -s rsassa -d \
        -o "$W/bundle-ws/$_label-write.sig" "$W/bundle/$_label-write-digest.bin" \
        >/dev/null 2>&1 || { echo "FAIL $_label write sign"; FAIL=1; FAIL=1; exit 1; }
done
# Coordinator processes do not flush TPM transients on exit; clear
# any leaked objects before the next coordinator invocation.
tpm2_flushcontext -t >/dev/null 2>&1 || true
mkdir -p "$W/stage2-active" "$W/stage2-lock"
"$DEBUG_COORD" stage --bundle-dir "$W/bundle-ws" \
    --lock-dir "$W/stage2-lock" --active-dir "$W/stage2-active" \
    --unprivileged --tcti "swtpm:host=127.0.0.1,port=$TPM_PORT" \
    >"$TMP/stage2.log" 2>&1; rc=$?
t "write-sig bundle stage exits 0 (rc=$rc)" test "$rc" -eq 0

cat >"$TMP/grant-server.py" <<'PYEOF'
import hashlib, json, os, socket, struct, subprocess, sys
sock_path, bundle_dir, work_dir, tmp = sys.argv[1:5]
def H(*parts):
    h = hashlib.sha256()
    for p in parts: h.update(p)
    return h.digest()
intent = json.load(open(f"{bundle_dir}/intent.json"))
auth = json.load(open(f"{bundle_dir}/authorities.json"))
vals = json.load(open(f"{work_dir}/rollout-values.json"))
name_hex = open(f"{tmp}/expected-anchor-name.txt").read().strip()
name34 = bytes.fromhex(name_hex)
anchor_digest = name34[2:] if len(name34) == 34 else name34
if len(name34) == 32: name34 = b"\x00\x0b" + name34
prev = [bytes(v) for v in intent["previous_boot_tuple"]["values"]]
closed = [prev[0], prev[1], H(prev[2], H(b"omafaze-disk/early-unlock-closed/v1")), prev[3]]
grant_ref = bytes(auth["anchor_policy"]["grant_ref"])
expected = {
    "nv_index": intent["nv_index"],
    "anchor_name": anchor_digest.hex(),
    "predecessor": bytes(intent["predecessor"]).hex(),
    "commitment": vals["transition_commitment"],
    "closed_tuple": [c.hex() for c in closed],
}
try: os.unlink(sock_path)
except FileNotFoundError: pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path); os.chmod(sock_path, 0o600); srv.listen(4)
open(sock_path + ".ready", "w").write("ready\n")
while True:
    conn, _ = srv.accept()
    f = conn.makefile("rwb")
    for line in f:
        line = line.strip()
        if not line: continue
        req = json.loads(line)
        print("GRANT_REQUEST phase=%s" % req.get("phase"), flush=True)
        try:
            if req.get("phase") != "transition":
                raise ValueError("unexpected phase %r" % req.get("phase"))
            cph = H(struct.pack(">I", 0x136), name34, name34,
                    struct.pack(">H", 32), bytes(req["commitment"]))
            checks = [
                req.get("schema_version") == 1,
                req.get("nv_index") == expected["nv_index"],
                bytes(req["anchor_name"]).hex() == expected["anchor_name"],
                bytes(req["predecessor"]).hex() == expected["predecessor"],
                bytes(req["commitment"]).hex() == expected["commitment"],
                [bytes(v).hex() for v in req["closed_tuple"]["values"]] == expected["closed_tuple"],
                bytes(req["grant_ref"]) == grant_ref,
                req.get("cp_hash") is not None and bytes(req["cp_hash"]) == cph,
                len(req["nonce_tpm"]) == 32,
            ]
            if not all(checks):
                raise ValueError("checks %s" % (checks,))
        except Exception as exc:
            resp = {"schema_version": 1, "error": "request failed writer authority policy: %s" % exc}
            f.write((json.dumps(resp) + "\n").encode()); f.flush()
            print("GRANT_ERROR %s" % exc, flush=True)
            continue
        ttl = int(req.get("expiration_secs", 30))
        tbs = bytes(req["nonce_tpm"]) + struct.pack(">i", ttl) + cph + grant_ref
        open(f"{tmp}/grant-tbs.bin", "wb").write(tbs)
        subprocess.run(["tpm2_sign", "-c", f"{tmp}/prim.ctx", "-g", "sha256",
                        "-s", "rsassa", "-o", f"{tmp}/grant-sig.bin",
                        f"{tmp}/grant-tbs.bin"], check=True, capture_output=True)
        sig = open(f"{tmp}/grant-sig.bin", "rb").read()
        resp = {"schema_version": 1, "expiration_secs": ttl,
                "nonce_tpm": list(req["nonce_tpm"]), "signature_bytes": list(sig)}
        f.write((json.dumps(resp) + "\n").encode()); f.flush()
        print("GRANT_ISSUED transition", flush=True)
    f.close(); conn.close()
PYEOF
python3 "$TMP/grant-server.py" "$TMP/grant.sock" "$W/bundle-ws" "$W/work" "$TMP" \
    >"$TMP/grant.log" 2>&1 &
GRANT_PID=$!
for _i in $(seq 1 50); do [[ -f $TMP/grant.sock.ready ]] && break; sleep 0.2; done
[[ -f $TMP/grant.sock.ready ]] || { echo "FAIL grant server startup"; cat "$TMP/grant.log"; FAIL=1; FAIL=1; exit 1; }
tpm2_flushcontext -t >/dev/null 2>&1 || true
"$DEBUG_COORD" reconcile --grant-device "$TMP/grant.sock" \
    --esp-uki-dir "$W/esp/EFI/Linux" --esp-approval-dir "$W/esp/approval" \
    --lock-dir "$W/stage2-lock" --active-dir "$W/stage2-active" \
    --unprivileged --tcti "swtpm:host=127.0.0.1,port=$TPM_PORT" \
    >"$TMP/reconcile.log" 2>&1; rc=$?
kill "$GRANT_PID" 2>/dev/null; wait "$GRANT_PID" 2>/dev/null || true
t "real coordinator transition reconcile exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "AWAITING_CANDIDATE_BOOT" "$TMP/reconcile.log"; t "transition verdict AWAITING_CANDIDATE_BOOT" test $? -eq 0
grep -q "GRANT_ISSUED transition" "$TMP/grant.log"; t "writer grant issued by grant server" test $? -eq 0
if grep -q "GRANT_ERROR" "$TMP/grant.log"; then echo "FAIL grant validation error"; FAIL=1; cat "$TMP/grant.log"; fi
TRANSITION_ANCHOR=$(python3 -c "import json; print(json.load(open('$W/work/rollout-values.json'))['transition_anchor'])")
tpm2_nvread -C 0x01500141 0x01500141 >"$TMP/anchor-after.bin" 2>/dev/null
[[ $(python3 -c "print(open('$TMP/anchor-after.bin','rb').read().hex())") == "$TRANSITION_ANCHOR" ]] \
    || { echo "FAIL anchor after transition != transition anchor"; FAIL=1; }
t "anchor extended to transition value on swtpm" test ${FAIL:-0} -eq 0
t "candidate published to ESP uki dir" test -s "$W/esp/EFI/Linux/omafaze-$INTENT_SHA.efi"
t "transition approval published to ESP approval dir" test -s "$W/esp/approval/$TRANSITION_ANCHOR.bundle"
grep -q "awaiting_boot" "$W/stage2-active/phase.json"; t "phase persisted awaiting_boot" test $? -eq 0

echo "== negative: historical Type #1 log substituted as staged preflight evidence must fail =="
cp -a "$W/bundle" "$W/bundle-badlog"
cp -- "$W/type1-eventlog.bin" "$W/bundle-badlog/target-event-log.bin"
tpm2_flushcontext -t >/dev/null 2>&1 || true
"$DEBUG_COORD" validate-bundle --bundle-dir "$W/bundle-badlog" \
    --tcti "swtpm:host=127.0.0.1,port=$TPM_PORT" >"$TMP/badlog.log" 2>&1; rc=$?
t "Type1-substituted bundle validation refused (rc=$rc)" test "$rc" -ne 0
grep -q "Staged measured-boot preflight log does not match predecessor or target baseline" "$TMP/badlog.log"
t "preflight mismatch named" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 ASSEMBLE BUNDLE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
