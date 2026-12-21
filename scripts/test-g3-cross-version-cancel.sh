#!/usr/bin/env bash
# Cross-version migration test (isolated): a candidate admitted and
# transition-committed under the PRE-omafaze.esp coordinator
# (08d5c4e) must remain revocable by the corrected coordinator:
# protected transition (old) -> coordinator upgrade -> recovery-
# context forward cancellation of the historical candidate
# (gen2/debits6) -> corrected candidate (with omafaze.esp)
# assembled/staged/transitioned from the cancel anchor
# (gen3/debits8). New admission of the historical candidate
# under the corrected validator must fail (esp named).
#
# Exercises the REAL production path with a Python-produced bundle:
#   fixture (real mkinitcpio candidate initrd, three-state logs)
#   -> debug coordinator provision-production-issuer (isolated-test
#      bypass, debug build only; release guards intact)
#   -> g3-assemble-production-bundle (Rust validate-bundle gate)
#   -> coordinator stage in protected mode (canonical paths, bwrap)
#   -> QEMU guest reconcile-protected (FAT ESP at /boot, TPM via
#      guest TCP TCTI to the same host swtpm instance -- debug-only
#      test override; enrolled writer signing in-session; no
#      precomputed write sigs, no grant server). Limitation: the
#      guest exercises no MMIO TPM device (/dev/tpmrm0); every
#      coordinator/issuer/TPM-semantic step runs against the real
#      shared swtpm state, only the transport differs.
#   -> anchor+witness advancement, ledger accounting, ESP
#      publication, idempotent second reconcile.
# Finalization through the protected path is NOT exercised: it
# requires a real candidate-UKI boot producing a trusted handoff
# (OVMF + LUKS fixture), which this harness does not perform; the
# legacy guest lifecycle suite covers finalization machinery.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
DISK_BIN="${OMAFAZE_DISK_BIN:-$ROOT/target/release/omafaze-disk}"
[[ -x $DISK_BIN ]] || { echo "FAIL cross-version-cancel: disk binary missing: $DISK_BIN"; exit 1; }

TOOLS_ROOT="${OMAFAZE_GUEST_TOOLS3:-$ROOT/target/test-tmp/guest-tools3/root}"
QEMU_BIN="${QEMU_BIN:-$TOOLS_ROOT/usr/bin/qemu-system-x86_64}"
BUSYBOX_BIN="${BUSYBOX_BIN:-$ROOT/target/test-tmp/busybox-pkg/usr/bin/busybox}"
SWTPM_BIN="$ROOT/target/test-tmp/verified-tools2/usr/bin/swtpm"
skip() { echo "SKIP protected-reconcile: $*"; exit 0; }
[[ -x $QEMU_BIN ]] || skip "qemu missing at $QEMU_BIN"
[[ -x $BUSYBOX_BIN ]] || skip "busybox missing at $BUSYBOX_BIN"
[[ -x $SWTPM_BIN ]] || skip "swtpm missing at $SWTPM_BIN"
for t in ukify sbsign lsinitcpio openssl cpio python3 zstd mkinitcpio cryptsetup tpm2_createprimary tpm2_evictcontrol tpm2_readpublic tpm2_create tpm2_sign tpm2_pcrextend tpm2_nvread tpm2_nvdefine tpm2_nvreadpublic tpm2_flushcontext bwrap mkfs.fat timeout; do
    command -v "$t" >/dev/null 2>&1 || skip "host tool missing: $t"
done
KVER=""
for d in $(ls -d /usr/lib/modules/*/ 2>/dev/null | sort -V); do
    [[ $(cat "$d/pkgbase" 2>/dev/null) == "linux-omarchy" ]] && KVER=$(basename "$d")
done
[[ -n $KVER && -f /usr/lib/modules/$KVER/vmlinuz ]] || skip "no linux-omarchy kernel"

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-protected.XXXXXXXX")
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }
trap 'if [[ $FAIL -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
W="$TMP/work"
mkdir -p "$W/esp/EFI/Linux" "$W/esp/EFI/systemd" "$W/esp/loader/credentials" \
    "$W/g2" "$W/issuer-protected" "$W/drill" "$W/enrollbundle" \
    "$W/prepout/state/pending-candidate" "$W/prepout/state/keys" \
    "$W/varlib/issuer" "$W/varlib/active" "$W/tiny" "$W/results"
printf 'structure_match=yes\ndrill_attested=yes\n' >"$W/drill/manifest.txt"
printf 'x' >"$W/tiny/x"
(cd "$W/tiny" && find . -print0 | cpio --null --owner 0:0 -o -H newc) >"$W/tiny.cpio" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/k.key" -out "$W/k.crt" \
    -days 2 -subj "/CN=G3-Protected-Test" >/dev/null 2>&1 || { echo "FAIL keygen"; exit 1; }
openssl genrsa -out "$W/signer.pem" 2048 >/dev/null 2>&1 || { echo "FAIL signer keygen"; exit 1; }
openssl x509 -in "$W/k.crt" -outform DER -out "$W/k.der" >/dev/null 2>&1
python3 "$ROOT/scripts/g2-approval-signer.py" name --pem "$W/signer.pem" \
    | grep '^name_digest_hex=' | cut -d= -f2 >"$W/approval-name.hex"
cp /usr/lib/systemd/boot/efi/systemd-bootx64.efi "$W/esp/EFI/systemd/systemd-bootx64.efi"
cp /usr/lib/systemd/boot/efi/systemd-bootx64.efi "$W/prepout/state/pending-candidate/target-loader.efi"

# --- debug coordinator (production-issuer + isolated test bypass) ---
COORD="$ROOT/target/debug/omafaze-coordinator"
# opt-level 3 in the debug profile: keeps debug_assertions (and
# thus the isolated-test bypass) while avoiding the multi-minute
# software SHA-256 of the ~90MB candidate under TCG emulation.
CARGO_PROFILE_DEV_OPT_LEVEL=3 cargo build --locked --offline \
    --features production-issuer,isolated-production-test,tss-esapi \
    --bin omafaze-coordinator >"$TMP/coord-build.log" 2>&1 \
    || { echo "FAIL debug coordinator build"; tail -20 "$TMP/coord-build.log"; exit 1; }
[[ -x $COORD ]] || { echo "FAIL coordinator binary missing after build"; exit 1; }
cp -- "$COORD" "$W/coord-dbg"; chmod +x "$W/coord-dbg"
cp -- "$COORD" "$W/coord-new"; chmod +x "$W/coord-new"

echo "== building historical (08d5c4e) coordinator + disk from git archive =="
OLDWT="$W/wt-old"
mkdir -p "$OLDWT"
git archive 08d5c4e | tar -x -C "$OLDWT" || { echo "FAIL extracting historical tree 08d5c4e"; exit 1; }
CARGO_TARGET_DIR="$W/old-target" CARGO_PROFILE_DEV_OPT_LEVEL=3 cargo build --locked --offline \
    --manifest-path "$OLDWT/Cargo.toml" \
    --features production-issuer,isolated-production-test,tss-esapi \
    --bin omafaze-coordinator >"$TMP/old-coord-build.log" 2>&1 \
    || { echo "FAIL historical coordinator build"; tail -15 "$TMP/old-coord-build.log"; exit 1; }
CARGO_TARGET_DIR="$W/old-target" cargo build --locked --offline --release \
    --manifest-path "$OLDWT/Cargo.toml" \
    --features initramfs --bin omafaze-disk >"$TMP/old-disk-build.log" 2>&1 \
    || { echo "FAIL historical disk build"; tail -15 "$TMP/old-disk-build.log"; exit 1; }
OLD_COORD="$W/old-target/debug/omafaze-coordinator"
OLD_DISK_BIN="$W/old-target/release/omafaze-disk"
OLD_DISK_SHA=$(sha256sum -- "$OLD_DISK_BIN" | awk '{print $1}')
[[ -x $OLD_COORD && -x $OLD_DISK_BIN ]] || { echo "FAIL historical binaries missing"; exit 1; }
cp -- "$OLD_COORD" "$W/coord-dbg"; chmod +x "$W/coord-dbg"
echo "historical coordinator+disk built (disk sha256=$OLD_DISK_SHA)"

# --- swtpm (unix socket; host tools + QEMU passthrough share it) ---
export SWTPM_LIB="$ROOT/target/test-tmp/verified-tools2/usr/lib:$ROOT/target/test-tmp/verified-tools2/usr/lib/swtpm"
mkdir -p "$W/swtpm-state"
TPM_PORT=$(python3 -c "import socket; s=socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()")
setsid env LD_LIBRARY_PATH="$SWTPM_LIB" "$SWTPM_BIN" socket --tpm2 \
    --tpmstate "dir=$W/swtpm-state" \
    --server "type=tcp,port=$TPM_PORT" --ctrl "type=tcp,port=$((TPM_PORT + 1))" \
    --flags not-need-init,startup-clear >"$W/swtpm.log" 2>&1 < /dev/null &
SWTPM_PID=$!
sleep 2
kill -0 "$SWTPM_PID" 2>/dev/null || { echo "SKIP protected-reconcile: swtpm failed to start"; cat "$W/swtpm.log"; exit 0; }
export TCTI_TCP="swtpm:host=127.0.0.1,port=$TPM_PORT"
trap 'kill "$SWTPM_PID" 2>/dev/null; if [[ $FAIL -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
export TPM2TOOLS_TCTI="$TCTI_TCP"

echo "== create production signer keys + provision issuer (isolated harness) =="
cat >"$W/provision-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
export OMAFAZE_PRODUCTION_PROVISION=YES-PROVISION-PRODUCTION-ISSUER
export OMAFAZE_ISOLATED_PRODUCTION_TEST=YES-ISOLATED-PRODUCTION-TEST
export GATE7_BACKUP_VERIFIED_DIR=/drill
export OMAFAZE_TEST_TCTI="$TCTI_TCP"
/coord-dbg provision-production-issuer --issuer-dir /issuer --enrollment /w/g2/production-template.json
EOF
# template is written after key names are known; first create keys only.
cat >"$W/keys-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
export OMAFAZE_PRODUCTION_PROVISION=YES-PROVISION-PRODUCTION-ISSUER
export OMAFAZE_ISOLATED_PRODUCTION_TEST=YES-ISOLATED-PRODUCTION-TEST
export GATE7_BACKUP_VERIFIED_DIR=/drill
export OMAFAZE_TEST_TCTI="$TCTI_TCP"
/coord-dbg create-production-signer-keys --issuer-dir /issuer \
    --writer-handle 2164261185 --delete-handle 2164261186
EOF
chmod +x "$W/keys-inner.sh" "$W/provision-inner.sh"
mkdir -p "$W/fake-sys"
printf 'QEMU\n' >"$W/fake-sys/sys_vendor"
bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --bind "$W/fake-sys/sys_vendor" /sys/class/dmi/id/sys_vendor \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp \
    --bind "$W/issuer-protected" /issuer --bind "$W/drill" /drill \
    --bind "$W" /w \
    --ro-bind "$W/coord-dbg" /coord-dbg \
    --setenv PATH /usr/bin:/bin --setenv TCTI_TCP "$TCTI_TCP" \
    /usr/bin/bash /w/keys-inner.sh >"$W/keys.log" 2>&1; rc=$?
t "create-production-signer-keys exits 0 (rc=$rc)" test "$rc" -eq 0
WRITER_NAME=$(grep -o 'name=[0-9a-f]\{64\}' "$W/keys.log" | head -1 | cut -d= -f2)
DELETE_NAME=$(grep -o 'name=[0-9a-f]\{64\}' "$W/keys.log" | sed -n 2p | cut -d= -f2)
[[ $WRITER_NAME =~ ^[0-9a-f]{64}$ && $DELETE_NAME =~ ^[0-9a-f]{64}$ ]] \
    || { echo "FAIL signer key names not parsed"; cat "$W/keys.log"; exit 1; }
echo "writer name=$WRITER_NAME delete name=$DELETE_NAME"

# --- storage parent persistent at 0x81000143 + LUKS + enrollment ---
tpm2_createprimary -C o -g sha256 -G rsa2048:null -c "$W/parent.ctx" >/dev/null 2>&1 \
    || { echo "FAIL storage parent createprimary"; exit 1; }
tpm2_evictcontrol -C o -c "$W/parent.ctx" 0x81000143 >/dev/null 2>&1 \
    || { echo "FAIL storage parent evictcontrol"; exit 1; }
tpm2_readpublic -c 0x81000143 -o "$W/parent-pub.bin" -n "$W/parent-name.bin" >/dev/null 2>&1 \
    || { echo "FAIL storage parent readpublic"; exit 1; }
python3 -c "
name=open('$W/parent-name.bin','rb').read()
assert len(name)==34 and name[:2]==b'\x00\x0b'
open('$W/parent-name.hex','w').write(name[2:].hex())"
tpm2_flushcontext -t >/dev/null 2>&1 || true
tpm2_flushcontext -l >/dev/null 2>&1 || true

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

python3 - "$ROOT" "$W" "$LUKS_UUID" "$WRITER_NAME" "$DELETE_NAME" <<'PYEOF' \
    || { echo "FAIL template/enrollment derivation"; exit 1; }
import hashlib, importlib.util, json, sys
root, w, uuid_hex, writer_hex, delete_hex = sys.argv[1:6]
def H(b): return hashlib.sha256(b).digest()
spec = importlib.util.spec_from_file_location(
    "g", f"{root}/scripts/g2-policy-digests.py")
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
writer = bytes.fromhex(writer_hex); deleter = bytes.fromhex(delete_hex)
approval = bytes.fromhex(open(f"{w}/approval-name.hex").read().strip())
parent = bytes.fromhex(open(f"{w}/parent-name.hex").read().strip())
def ref(d): return hashlib.sha256(f"omafaze-disk/production/{d}/v1".encode()).digest()
def policy(kind):
    return {"writer_signer": list(writer), "delete_signer": list(deleter),
            "genesis_ref": list(ref(f"{kind}-genesis")),
            "write_policy_ref": list(ref(f"{kind}-write")),
            "grant_ref": list(ref(f"{kind}-grant")),
            "delete_ref": list(ref(f"{kind}-delete"))}
template = {
    "anchor_index": 0x01500141, "witness_index": 0x01500142,
    "writer_handle": 0x81000141, "delete_handle": 0x81000142,
    "witness_policy": policy("witness"),
    "authorities": {
        "schema_version": 1,
        "approval_signer": list(approval),
        "unseal_policy_ref": list(hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()),
        "anchor_policy": policy("anchor"),
        "header_bytes": 16 * 1024 * 1024,
    },
}
json.dump(template, open(f"{w}/g2/production-template.json", "w"))
anchor_auth = g.authorization_policy(template["authorities"]["anchor_policy"])
unseal_ref = g.unseal_policy_ref()
unseal_pol = g.unseal_policy(approval, unseal_ref)
open(f"{w}/unseal-policy.bin", "wb").write(unseal_pol)
open(f"{w}/seal-secret.bin", "wb").write(H(b"omafaze-protected-test-slot-key"))
raw = bytes.fromhex(uuid_hex.replace("-", ""))
json.dump({
    "schema_version": 1, "nv_index": 0x01500141,
    "nv_auth_policy": list(anchor_auth),
    "parent_handle": 0x81000143, "parent_name": list(parent),
    "signer_name": list(approval), "policy_ref": list(unseal_ref),
    "device": "/dev/mapper/omafaze-root", "root_uuid": list(raw),
}, open(f"{w}/enrollbundle/enrollment.json", "w"))
json.dump({"slot": 3, "luks_device": f"{w}/luks.img", "root_uuid": list(raw)},
          open(f"{w}/issuer-protected/production-enroll-intent.json", "w"))
PYEOF

tpm2_create -g sha256 -C 0x81000143 -L "$W/unseal-policy.bin" \
    -a "fixedtpm|fixedparent" -i "$W/seal-secret.bin" \
    -u "$W/enrollbundle/sealed.pub" -r "$W/enrollbundle/sealed.priv" \
    >/dev/null 2>&1 || { echo "FAIL sealed create"; exit 1; }
tpm2_flushcontext -t >/dev/null 2>&1 || true

# ESLs (shared test cert) + three-state synthetic logs.
python3 - "$W" "$ROOT" <<'PYEOF' || { echo "FAIL fixture logs/esl"; exit 1; }
import hashlib, importlib.util, json, struct, sys
w, root = sys.argv[1], sys.argv[2]
def H(b): return hashlib.sha256(b).digest()
cert = open(f"{w}/k.der", "rb").read()
owner = bytes(range(16))
sig_list = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072") + struct.pack(
    "<III", 28 + 16 + len(cert), 0, 16 + len(cert)) + owner + cert
for name in ("PK", "KEK", "db"):
    open(f"{w}/prepout/state/keys/{name}.esl", "wb").write(sig_list)
spec = importlib.util.spec_from_file_location(
    "predict", f"{root}/scripts/predict-physical-uki-pcr.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
def build_log(final_bsa, auth_dig):
    log = struct.pack("<II", 0, 3) + bytes(20)
    sp = b"Spec ID Event03\0" + struct.pack("<I", 0) + bytes([2, 0, 2, 1]) \
        + struct.pack("<I", 1) + struct.pack("<HH", 0x000B, 32) + b"\x00"
    log += struct.pack("<I", len(sp)) + sp
    for pcr, typ, dig in (
        (4, 0x80000003, H(b"loader-image")),
        (7, 0x00000004, H(b"\x00\x00\x00\x00")),
        (7, 0x800000E0, auth_dig),
        (4, 0x80000003, final_bsa),
    ):
        log += struct.pack("<III", pcr, typ, 1) + struct.pack("<H", 0x000B) + dig \
            + struct.pack("<I", 0)
    return log
# Live log is built after the recovery UKI exists (placeholder
# replaced below by the ukify step writing live digests file).
json.dump({"cert_owner_hex": owner.hex()}, open(f"{w}/logparams.json", "w"))
open(f"{w}/type1-eventlog.bin", "wb").write(
    build_log(H(b"original-uki-auth"), H(b"original-authority")))
open(f"{w}/prepout/state/pending-candidate/target-event-log.bin", "wb").write(
    open(f"{w}/type1-eventlog.bin", "rb").read())
print("esls+type1 log derived")
PYEOF

echo "== provision production issuer (anchor+witness genesis on swtpm) =="
cp "$W/provision-inner.sh" "$W/provision-run.sh"
bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --bind "$W/fake-sys/sys_vendor" /sys/class/dmi/id/sys_vendor \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp \
    --bind "$W/issuer-protected" /issuer --bind "$W/drill" /drill \
    --bind "$W" /w \
    --ro-bind "$W/coord-dbg" /coord-dbg \
    --setenv PATH /usr/bin:/bin --setenv TCTI_TCP "$TCTI_TCP" \
    /usr/bin/bash /w/provision-run.sh >"$W/provision-console.log" 2>&1; rc=$?
t "provision-production-issuer exits 0 (rc=$rc)" test "$rc" -eq 0
[[ -s $W/issuer-protected/issuer-enrollment.json && -s $W/issuer-protected/issuer-attempt.json \
   && -s $W/issuer-protected/production-provision-intent.json && -s $W/issuer-protected/writer-public.bin ]] \
    || { echo "FAIL provision outputs missing"; ls -la "$W/issuer-protected"; exit 1; }
python3 - "$W/issuer-protected/issuer-attempt.json" <<'PYEOF' || { echo "FAIL ledger after provision"; exit 1; }
import json, sys
d = json.load(open(sys.argv[1]))
assert d["state"] == "idle" and d["generation"] == 0 and d["nv_debits"] == 2, d
print("ledger after provision: idle gen0 debits2 OK")
PYEOF
GENESIS_HEX=$(python3 -c "import hashlib,json; c=bytes(json.load(open('$W/issuer-protected/production-provision-intent.json'))['anchor_commitment']); print(hashlib.sha256(bytes(32)+c).hexdigest())")
WITNESS_GENESIS_HEX=$(python3 -c "import hashlib,json; c=bytes(json.load(open('$W/issuer-protected/production-provision-intent.json'))['witness_commitment']); print(hashlib.sha256(bytes(32)+c).hexdigest())")
echo "genesis anchor=$GENESIS_HEX witness=$WITNESS_GENESIS_HEX"

echo "== candidate UKI via real mkinitcpio + recovery UKI via ukify =="
cat >"$W/mkinitcpio.conf" <<CONF
MODULES=()
BINARIES=()
FILES=()
HOOKS=(base microcode block omafaze-disk filesystems)
COMPRESSION="zstd"
CONF
cat >"$W/mkinit-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
mount -t tmpfs tmpfs /etc/initcpio
mount -t tmpfs tmpfs /etc/mkinitcpio.conf.d
mount -t tmpfs tmpfs /etc/omafaze-disk
mount -t tmpfs tmpfs /var/lib/omafaze-disk
mount --bind "$W/mkinitcpio.conf" /etc/mkinitcpio.conf
mkdir -p /etc/initcpio/install /etc/initcpio/hooks /var/lib/omafaze-disk/enrollment
cp "$ROOT/integrations/omarchy/mkinitcpio-install-omafaze-disk" /etc/initcpio/install/omafaze-disk
cp "$ROOT/integrations/omarchy/mkinitcpio-hook-omafaze-disk" /etc/initcpio/hooks/omafaze-disk
touch /etc/omafaze-disk/enrolled
cp "$W/enrollbundle/enrollment.json" "$W/enrollbundle/signer.pub" "$W/enrollbundle/sealed.pub" "$W/enrollbundle/sealed.priv" /var/lib/omafaze-disk/enrollment/
mkinitcpio -k "$KVER" -g "$W/initramfs.img"
echo "mkinitcpio rc=$?"
EOF
unshare -Urm env W="$W" ROOT="$ROOT" KVER="$KVER" bash "$W/mkinit-inner.sh" \
    >"$W/mkinit.log" 2>&1
python3 "$ROOT/scripts/enumerate-enrollment.py" "$W/initramfs.img" \
    >"$W/cand-enumeration.txt" 2>&1; rc=$?
t "real mkinitcpio initrd enrollment exactly-once (rc=$rc)" test "$rc" -eq 0

/usr/bin/python3 /usr/bin/ukify build --linux="/usr/lib/modules/$KVER/vmlinuz" \
    --initrd="$W/initramfs.img" \
    --cmdline='console=ttyS0 rootflags=subvol=@ omafaze.unlock=1' \
    --os-release='ID=protected-test' \
    --output="$W/prepout/state/pending-candidate/candidate.efi" --signtool=sbsign \
    --secureboot-private-key="$W/k.key" --secureboot-certificate="$W/k.crt" \
    --no-sign-kernel >/dev/null 2>&1 || { echo "FAIL candidate ukify"; exit 1; }
/usr/bin/python3 /usr/bin/ukify build --linux="/usr/lib/modules/$KVER/vmlinuz" \
    --initrd="$W/tiny.cpio" --cmdline='console=ttyS0' \
    --os-release='ID=protected-recovery' \
    --output="$W/esp/EFI/Linux/omafaze-recovery.efi" \
    --signtool=sbsign --secureboot-private-key="$W/k.key" \
    --secureboot-certificate="$W/k.crt" --no-sign-kernel >/dev/null 2>&1 \
    || { echo "FAIL recovery ukify"; exit 1; }
cp "$W/esp/EFI/Linux/omafaze-recovery.efi" "$W/prepout/state/pending-candidate/target-current.efi"

# Live synthetic log (recovery-shaped) now that recovery UKI exists.
python3 - "$W" "$ROOT" <<'PYEOF' || { echo "FAIL live log derivation"; exit 1; }
import hashlib, importlib.util, struct, sys
w, root = sys.argv[1], sys.argv[2]
def H(b): return hashlib.sha256(b).digest()
spec = importlib.util.spec_from_file_location(
    "predict", f"{root}/scripts/predict-physical-uki-pcr.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
rec_auth = m.pe_authenticode_sha256(open(f"{w}/esp/EFI/Linux/omafaze-recovery.efi", "rb").read())
auth_dig = m.authority_event_digest(bytes(range(16)), open(f"{w}/k.der", "rb").read())
log = struct.pack("<II", 0, 3) + bytes(20)
sp = b"Spec ID Event03\0" + struct.pack("<I", 0) + bytes([2, 0, 2, 1]) \
    + struct.pack("<I", 1) + struct.pack("<HH", 0x000B, 32) + b"\x00"
log += struct.pack("<I", len(sp)) + sp
for pcr, typ, dig in (
    (4, 0x80000003, H(b"loader-image")),
    (7, 0x00000004, H(b"\x00\x00\x00\x00")),
    (7, 0x800000E0, auth_dig),
    (4, 0x80000003, rec_auth),
):
    log += struct.pack("<III", pcr, typ, 1) + struct.pack("<H", 0x000B) + dig \
        + struct.pack("<I", 0)
open(f"{w}/eventlog.bin", "wb").write(log)
print("live log derived")
PYEOF

"$DISK_BIN" prospective-tuple \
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

echo "== production bundle assembly (Rust validate-bundle gate) =="
export WORK_DIR="$W/work" BUNDLE_DIR="$W/bundle"
unshare -Urm env \
    OMAFAZE_G3_ASSEMBLE_BUNDLE=YES-ASSEMBLE-PRODUCTION-BUNDLE \
    CANDIDATE_DIR="$W/prepout/state/pending-candidate" \
    ENROLLMENT_BUNDLE="$W/enrollbundle" \
    G2_EVIDENCE_DIR="$W/g2" \
    ISSUER_DIR="$W/issuer-protected" \
    ESP_DIR="$W/esp" \
    SIGNER_PEM_PATH="$W/signer.pem" \
    EVENTLOG_BIN="$W/eventlog.bin" \
    TPM2TOOLS_TCTI="$TCTI_TCP" \
    COORDINATOR_BIN="$W/coord-dbg" \
    OMAFAZE_DISK_BIN="$OLD_DISK_BIN" \
    EXPECTED_DISK_SHA256="$OLD_DISK_SHA" \
    LUKS_DEVICE="$W/luks.img" \
    WORK_DIR="$W/work" BUNDLE_DIR="$W/bundle" \
    bash "$OLDWT/scripts/g3-assemble-production-bundle.sh" \
    >"$TMP/assemble.log" 2>&1; rc=$?
t "assembly exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "Rust validate-bundle: PASS" "$TMP/assemble.log"; t "Rust validate-bundle PASS in assembly" test $? -eq 0
grep -q "G3_BUNDLE_ASSEMBLED" "$TMP/assemble.log"; t "assembled verdict" test $? -eq 0
[[ -s $W/bundle/intent.json && ! -e $W/bundle/transition-write.sig ]] \
    || { echo "FAIL bundle shape (production bundle must carry no write sigs)"; exit 1; }
echo "PASS production bundle assembled without precomputed write sigs"

# --- stage PCRs to previous.closed() (host swtpm, unix socket) ---
python3 - "$ROOT" "$W" "$TMP" <<'PYEOF' || { echo "FAIL PCR staging derivation"; FAIL=1; exit 1; }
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
ev = []
for target in m.PCR11_SECTIONS:
    if target not in secs: continue
    vs, rs, rp = secs[target]
    if vs == 0: continue
    ev.append(hashlib.sha256(target + b"\0").digest())
    ev.append(hashlib.sha256(rec[rp:rp + vs]).digest())
pcr4 = ext(ext(bytes(32), loader_d), rec_auth)
pcr7 = ext(ext(bytes(32), sep_d), auth_d)
pcr11 = bytes(32)
for d in ev: pcr11 = ext(pcr11, d)
assert [pcr4, pcr7, pcr11, prev[3]] == prev, "computed predecessor != intent previous tuple"
with open(f"{tmp}/pcr-extends.txt", "w") as fh:
    fh.write(f"4 {loader_d.hex()}\n4 {rec_auth.hex()}\n")
    fh.write(f"7 {sep_d.hex()}\n7 {auth_d.hex()}\n")
    for d in ev: fh.write(f"11 {d.hex()}\n")
    # Historical (pre-genesis-runtime) staging: closed form, the
    # only predecessor phase the old coordinator accepted.
    fh.write(f"11 {H(b'omafaze-disk/early-unlock-closed/v1').hex()}\n")
print("closed predecessor PCRs derived (historical)")
PYEOF
stage_pcrs() {
    while read -r _pcr _dig; do
        tpm2_pcrextend "${_pcr}:sha256=${_dig}" >/dev/null 2>&1 \
            || { echo "FAIL pcrextend PCR $_pcr"; FAIL=1; return 1; }
    done <"$TMP/pcr-extends.txt"
}
stage_pcrs || exit 1
cp "$TMP/pcr-extends.txt" "$W/pcr-extends.txt"
cat /proc/sys/kernel/random/boot_id >"$W/boot-id.txt"

echo "== protected stage (canonical paths, bwrap) =="
cp -a "$W/issuer-protected/." "$W/varlib/issuer/"
cat >"$W/stage-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
mkdir -p /run/omafaze-disk
export OMAFAZE_TEST_TCTI="$TCTI_TCP"
/coord-dbg stage --bundle-dir /w/bundle --tcti "$TCTI_TCP"
echo "stage rc=$?"
EOF
chmod +x "$W/stage-inner.sh"
tpm2_flushcontext -t >/dev/null 2>&1 || true
bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run \
    --bind "$W/varlib" /var/lib/omafaze-disk \
    --bind "$W" /w \
    --ro-bind "$W/coord-dbg" /coord-dbg \
    --setenv PATH /usr/bin:/bin --setenv TCTI_TCP "$TCTI_TCP" \
    /usr/bin/bash /w/stage-inner.sh >"$W/stage.log" 2>&1; rc=$?
t "protected stage exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "STAGED" "$W/stage.log"; t "protected stage verdict" test $? -eq 0
[[ -s $W/varlib/active/intent.json && -s $W/varlib/active/phase.json ]] \
    || { echo "FAIL protected stage persistence"; ls -la "$W/varlib/active"; exit 1; }
echo "PASS protected stage persistence (intent+phase in canonical active dir)"

echo "== negative: bogus extra PCR11 extension fails live readiness check =="
BOGUS_DIG=$(python3 -c "import hashlib; print(hashlib.sha256(b'bogus-extra-phase').hexdigest())")
tpm2_pcrextend "11:sha256=$BOGUS_DIG" >/dev/null 2>&1 || { echo "FAIL bogus pcrextend"; exit 1; }
cat >"$W/livecheck-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
mkdir -p /run/omafaze-disk
export OMAFAZE_TEST_TCTI="$TCTI_TCP"
/coord-dbg validate-bundle --bundle-dir /w/bundle --tcti "$TCTI_TCP" --live-check
EOF
chmod +x "$W/livecheck-inner.sh"
bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run \
    --bind "$W/varlib" /var/lib/omafaze-disk \
    --bind "$W" /w \
    --ro-bind "$W/coord-dbg" /coord-dbg \
    --setenv PATH /usr/bin:/bin --setenv TCTI_TCP "$TCTI_TCP" \
    /usr/bin/bash /w/livecheck-inner.sh >"$TMP/livecheck-bad.log" 2>&1; rc=$?
t "bogus PCR11 readiness check refused (rc=$rc)" test "$rc" -ne 0
grep -q "PCR11" "$TMP/livecheck-bad.log"; t "diagnostic names PCR11" test $? -eq 0
# PCRs cannot be un-extended; restart swtpm (volatile PCR reset,
# NV state persists in the state dir) and restage genesis runtime.
kill "$SWTPM_PID" 2>/dev/null; sleep 1
setsid env LD_LIBRARY_PATH="$SWTPM_LIB" "$SWTPM_BIN" socket --tpm2 \
    --tpmstate "dir=$W/swtpm-state" \
    --server "type=tcp,port=$TPM_PORT" --ctrl "type=tcp,port=$((TPM_PORT + 1))" \
    --flags not-need-init,startup-clear >>"$W/swtpm.log" 2>&1 < /dev/null &
SWTPM_PID=$!
sleep 2
kill -0 "$SWTPM_PID" 2>/dev/null || { echo "FAIL swtpm restart"; exit 1; }
tpm2_flushcontext -t >/dev/null 2>&1 || true
stage_pcrs || exit 1
echo "swtpm restarted (PCR reset); genesis-runtime PCRs restaged"

# --- FAT ESP image ---
truncate -s 512M "$W/esp.img"
mkfs.fat -F 32 "$W/esp.img" >/dev/null 2>&1 || { echo "FAIL mkfs.fat"; exit 1; }

# --- QEMU guest: reconcile-protected x2 (transition + idempotent) ---
mkdir -p "$TMP/ramdisk/bin" "$TMP/ramdisk/modules"
cp -- "$BUSYBOX_BIN" "$TMP/ramdisk/bin/busybox"; chmod +x "$TMP/ramdisk/bin/busybox"
KMODDIR="/usr/lib/modules/$KVER"
for m in net/9p/9pnet net/9p/9pnet_virtio fs/9p/9p fs/netfs/netfs; do
    base=$(basename "$m")
    if [[ -f "$KMODDIR/kernel/$m.ko.zst" ]]; then
        zstd -d -q -c "$KMODDIR/kernel/$m.ko.zst" >"$TMP/ramdisk/modules/$base.ko"
    else
        cp "$KMODDIR/kernel/$m.ko" "$TMP/ramdisk/modules/$base.ko"
    fi
done
for m in failover net_failover virtio_net virtio_blk fat vfat nls_cp437 nls_iso8859_1; do
    _ko=$(find "$KMODDIR/kernel" -name "$m.ko.zst" -o -name "$m.ko" | head -n1)
    if [[ -z $_ko ]]; then
        # virtio_blk and the cp437/iso8859-1 NLS codepages are
        # built into the Arch kernel (CONFIG_VIRTIO_BLK=y etc.).
        case "$m" in virtio_blk|nls_cp437|nls_iso8859_1) continue ;; esac
        echo "SKIP protected-reconcile: guest module $m missing"; exit 0
    fi
    case "$_ko" in
        *.zst) zstd -d -q -c "$_ko" >"$TMP/ramdisk/modules/$m.ko" ;;
        *) cp "$_ko" "$TMP/ramdisk/modules/$m.ko" ;;
    esac
done
echo "$TPM_PORT" >"$W/tpm-port.txt"
cat >"$W/expected.txt" <<EOF
manifest=$(python3 -c "import json; print(bytes(json.load(open('$W/bundle/intent.json'))['manifest']).hex())")
transition=$(python3 -c "import json; print(json.load(open('$W/work/rollout-values.json'))['transition_anchor'])")
cancel=$(python3 -c "import json; print(json.load(open('$W/work/rollout-values.json'))['cancel_anchor'])")
genesis=$GENESIS_HEX
EOF
cat >"$TMP/ramdisk/init" <<'EOF'
#!/bin/busybox sh
set -u
b=/bin/busybox
"$b" mkdir -p /dev /proc /sys /usr /w /boot /var/lib/omafaze-disk /run/omafaze-disk
"$b" mount -t devtmpfs devtmpfs /dev
"$b" mount -t tmpfs tmpfs /run 2>/dev/null || true
exec </dev/console >/dev/console 2>&1
"$b" mount -t proc proc /proc
"$b" ln -sf /proc/self/fd /dev/fd
"$b" mount -t sysfs sysfs /sys
for m in netfs 9pnet 9pnet_virtio 9p failover net_failover virtio_net nls_cp437 nls_iso8859_1 fat vfat; do [ -f "/modules/$m.ko" ] && { "$b" insmod "/modules/$m.ko" 2>/dev/null || echo "INSMOD_FAIL $m"; }; done
"$b" mount -t 9p -o version=9p2000.L,trans=virtio,access=any,ro hostusr /usr || echo "9P_USR_FAIL"
"$b" mount -t 9p -o version=9p2000.L,trans=virtio,access=any,rw hostw /w || echo "9P_W_FAIL"
"$b" ln -sf /usr/lib /lib64; "$b" ln -sf /usr/lib /lib
"$b" mount -t vfat /dev/vda /boot || echo "VFAT_MOUNT_FAIL"
mkdir -p /boot/EFI/Linux /boot/EFI/systemd /boot/approval /boot/loader/credentials
cp -a /w/esp/EFI/Linux/. /boot/EFI/Linux/
cp -a /w/esp/EFI/systemd/. /boot/EFI/systemd/
cp -a /w/esp/approval/. /boot/approval/ 2>/dev/null || true
mkdir -p /var/lib/omafaze-disk/issuer /var/lib/omafaze-disk/active
cp -a /w/varlib/issuer/. /var/lib/omafaze-disk/issuer/
cp -a /w/varlib/active/. /var/lib/omafaze-disk/active/
chmod 0700 /var /var/lib /var/lib/omafaze-disk /var/lib/omafaze-disk/issuer /var/lib/omafaze-disk/active
mkdir -p /run/omafaze-disk; chmod 0700 /run /run/omafaze-disk
chown -R 0:0 /var/lib/omafaze-disk 2>/dev/null || true
# Publication boot id is not enforced for the transition extend
# (closed-phase + predecessor publication bind it); record both
# ids as evidence. (boot_id sysctl is read-only on this kernel.)
echo "guest boot_id=$(cat /proc/sys/kernel/random/boot_id) publication_boot=$(cat /w/boot-id.txt)"
# Guest->host swtpm transport: TCP TCTI over slirp to the SAME
# host swtpm instance (debug-build test override only; release
# builds refuse OMAFAZE_TEST_TCTI). PCRs were staged host-side
# before protected stage and persist in the shared swtpm (no
# TPM device reset occurs: the guest has no MMIO TPM device).
for dev in /sys/class/net/*; do
  d=${dev##*/}
  [ "$d" = "lo" ] && continue
  "$b" ip link set $d up || echo "LINK_UP_FAIL $d"
  "$b" ip addr add 10.0.2.15/24 dev $d || echo "ADDR_FAIL $d"
done
"$b" ip route add default via 10.0.2.2 || echo "ROUTE_FAIL"
export OMAFAZE_ISOLATED_PRODUCTION_TEST=YES-ISOLATED-PRODUCTION-TEST
TPM_PORT_GUEST=$(cat /w/tpm-port.txt)
export OMAFAZE_TEST_TCTI="swtpm:host=10.0.2.2,port=$TPM_PORT_GUEST"
export TPM2TOOLS_TCTI="$OMAFAZE_TEST_TCTI"
chmod +x /w/coord-dbg
echo "GUEST_PROBE_BEGIN"
ls -la /var/lib/omafaze-disk/active/ 2>/dev/null | head -5
ls -la /boot/ /boot/approval/ 2>/dev/null | head -12
grep -E " /boot " /proc/self/mountinfo || echo "NO_BOOT_MOUNTINFO"
timeout 30 /usr/bin/tpm2_getcap handles-persistent 2>&1 | head -5; echo "GETCAP_RC=$?"
timeout 30 /usr/bin/tpm2_nvreadpublic 0x01500141 2>&1 | head -8; echo "NVREADPUBLIC_RC=$?"
echo "GUEST_PROBE_END"
MODE=$(cat /w/guest-mode.txt 2>/dev/null || echo transition)
if [ "$MODE" = "cancel" ]; then
  echo "CANCEL_START"
  timeout 600 /w/coord-dbg reconcile-protected --intent /var/lib/omafaze-disk/active/intent.json \
    --esp-uki-dir /boot/EFI/Linux --esp-approval-dir /boot/approval
  echo "CANCEL_RC=$?"
  timeout 180 /w/coord-dbg clear-complete \
    --esp-uki-dir /boot/EFI/Linux --esp-approval-dir /boot/approval \
    --tcti "$OMAFAZE_TEST_TCTI"
  echo "CLEAR_RC=$?"
  mkdir -p /w/results/active
  cp /var/lib/omafaze-disk/issuer/issuer-attempt.json /w/results/issuer-attempt.json 2>/dev/null || true
  cp -a /var/lib/omafaze-disk/active/. /w/results/active/ 2>/dev/null || true
  . /w/expected.txt
  cp "/boot/approval/$cancel.bundle" /w/results/cancel-approval.bundle 2>/dev/null || echo "CANCEL_ENVELOPE_COPY_FAIL"
  sha256sum "/boot/approval/$cancel.bundle" > /w/results/cancel-envelope.sha 2>/dev/null || true
  /usr/bin/tpm2_nvread -C 0x01500141 0x01500141 2>/dev/null | od -An -tx1 | tr -d ' \n' > /w/results/anchor-after.txt || true
  /usr/bin/tpm2_nvread -C 0x01500142 0x01500142 2>/dev/null | od -An -tx1 | tr -d ' \n' > /w/results/witness-after.txt || true
  echo "GUEST_DONE"
  "$b" poweroff -f
fi
echo "RECONCILE1_START"
timeout 600 /w/coord-dbg reconcile-protected --intent /var/lib/omafaze-disk/active/intent.json \
  --esp-uki-dir /boot/EFI/Linux --esp-approval-dir /boot/approval &
CPID=$!
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  sleep 20
  kill -0 $CPID 2>/dev/null || break
  echo "POLL $i alive ledger=$(grep -o '"state":"[^"]*"' /var/lib/omafaze-disk/issuer/issuer-attempt.json 2>/dev/null) phase=$(grep -o '"phase":"[^"]*"' /var/lib/omafaze-disk/active/phase.json 2>/dev/null)"
  echo "POLL $i wchan=$(cat /proc/$CPID/wchan 2>/dev/null) syscall=$(cat /proc/$CPID/syscall 2>/dev/null)"
  ls -l /proc/$CPID/fd 2>/dev/null | head -14
done
wait $CPID; echo "RECONCILE1_RC=$?"
sha256sum /var/lib/omafaze-disk/issuer/issuer-attempt.json > /w/results/ledger1.sha 2>/dev/null || true
cp /var/lib/omafaze-disk/issuer/issuer-attempt.json /w/results/issuer-attempt.json 2>/dev/null || true
cp /var/lib/omafaze-disk/active/phase.json /w/results/phase.json 2>/dev/null || true
echo "RECONCILE2_START"
timeout 300 /w/coord-dbg reconcile-protected --intent /var/lib/omafaze-disk/active/intent.json \
  --esp-uki-dir /boot/EFI/Linux --esp-approval-dir /boot/approval
echo "RECONCILE2_RC=$?"
sha256sum /var/lib/omafaze-disk/issuer/issuer-attempt.json > /w/results/ledger2.sha 2>/dev/null || true
cp /var/lib/omafaze-disk/issuer/issuer-attempt.json /w/results/issuer-attempt2.json 2>/dev/null || true
. /w/expected.txt
cp "/boot/EFI/Linux/omafaze-$manifest.efi" /w/results/published-candidate.efi 2>/dev/null || echo "PUBLISHED_CANDIDATE_MISSING"
cp "/boot/approval/$transition.bundle" /w/results/published-approval.bundle 2>/dev/null || echo "PUBLISHED_APPROVAL_MISSING"
ls -R /boot > /w/results/esp-listing.txt 2>/dev/null || true
/usr/bin/tpm2_nvread -C 0x01500141 0x01500141 2>/dev/null | od -An -tx1 | tr -d ' \n' > /w/results/anchor-after.txt || true
/usr/bin/tpm2_nvread -C 0x01500142 0x01500142 2>/dev/null | od -An -tx1 | tr -d ' \n' > /w/results/witness-after.txt || true
mkdir -p /w/results/active
cp -a /var/lib/omafaze-disk/active/. /w/results/active/ 2>/dev/null || true
echo "GUEST_DONE"
"$b" poweroff -f
EOF
chmod +x "$TMP/ramdisk/init"
(cd "$TMP/ramdisk" && find . -print0 | cpio --null --owner 0:0 -o -H newc) >"$TMP/guest-initrd.cpio" 2>/dev/null

boot_guest() {
    local _label="${1:-boot}"
LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
timeout 1200 "$QEMU_BIN" \
    -L "$TOOLS_ROOT/usr/share/qemu" \
    -machine q35,smm=on,accel=tcg \
    -m 3072 -nodefaults -display none -monitor none \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
    -serial "file:$TMP/serial-$_label.log" -no-reboot \
    -drive "if=virtio,format=raw,file=$W/esp.img" \
    -kernel "$KMODDIR/vmlinuz" -initrd "$TMP/guest-initrd.cpio" \
    -append "console=ttyS0 panic=-1" \
    -virtfs local,path=/usr,mount_tag=hostusr,security_model=mapped-xattr,readonly=on \
    -virtfs local,path="$W",mount_tag=hostw,security_model=mapped-xattr \
    >/dev/null 2>"$TMP/qemu.err"; _rc=$?
    cp "$TMP/serial-$_label.log" "$TMP/serial.log" 2>/dev/null || true
    return $_rc
}
echo "== booting QEMU guest (FAT ESP, guest TCP TCTI to host swtpm) =="
boot_guest boot1; rc=$?
t "guest powered off (qemu rc=$rc)" test "$rc" -eq 0
grep -q "RECONCILE1_RC=0" "$TMP/serial.log"; t "reconcile-protected transition rc=0" test $? -eq 0
grep -q "AWAITING_CANDIDATE_BOOT" "$TMP/serial.log"; t "AWAITING_CANDIDATE_BOOT verdict" test $? -eq 0
grep -q "RECONCILE2_RC=0" "$TMP/serial.log"; t "idempotent second reconcile rc=0" test $? -eq 0
if grep -qE "VFAT_MOUNT_FAIL|INSMOD_FAIL" "$TMP/serial.log"; then
    echo "FAIL guest prerequisite markers present:"; grep -E "VFAT_MOUNT_FAIL|INSMOD_FAIL" "$TMP/serial.log"; FAIL=1
fi

echo "== host assertions: accounting, anchor/witness, publications =="
python3 - "$W/results/issuer-attempt.json" <<'PYEOF' || { echo "FAIL ledger after transition"; exit 1; }
import json, sys
d = json.load(open(sys.argv[1]))
assert d["state"] == "idle", d
assert d["generation"] == 1, d
assert d["nv_debits"] == 4, d
print("PASS ledger after transition: idle gen1 debits4")
PYEOF
if cmp -s "$W/results/ledger1.sha" "$W/results/ledger2.sha" 2>/dev/null; then
    echo "PASS ledger unchanged by idempotent second reconcile"
else
    echo "FAIL ledger changed on second reconcile"; FAIL=1
fi
TRANSITION_ANCHOR=$(grep '^transition=' "$W/expected.txt" | cut -d= -f2)
MANIFEST_HEX=$(grep '^manifest=' "$W/expected.txt" | cut -d= -f2)
[[ $(cat "$W/results/anchor-after.txt" 2>/dev/null) == "$TRANSITION_ANCHOR" ]] \
    || { echo "FAIL anchor after transition != transition anchor"; FAIL=1; }
t "anchor advanced to exact transition value" test ${FAIL:-0} -eq 0
[[ $(cat "$W/results/witness-after.txt" 2>/dev/null) != "$WITNESS_GENESIS_HEX" && -n $(cat "$W/results/witness-after.txt" 2>/dev/null) ]] \
    || { echo "FAIL witness did not advance from genesis"; FAIL=1; }
t "witness advanced from genesis" test ${FAIL:-0} -eq 0
[[ $(sha256sum -- "$W/results/published-candidate.efi" 2>/dev/null | awk '{print $1}') == "$MANIFEST_HEX" ]] \
    || { echo "FAIL published candidate sha != manifest"; FAIL=1; }
t "published candidate bytes == manifest" test ${FAIL:-0} -eq 0
[[ -s $W/results/published-approval.bundle ]] || { echo "FAIL transition approval not published"; FAIL=1; }
grep -q "awaiting_boot" "$W/results/phase.json" 2>/dev/null; t "phase awaiting_boot persisted" test $? -eq 0

echo "== upgrade: corrected coordinator must refuse new admission of the historical candidate =="
"$W/coord-new" validate-bundle --bundle-dir "$W/bundle" --tcti "$TCTI_TCP" \
    >"$TMP/upgrade-admission.log" 2>&1; rc=$?
t "corrected validator refuses historical candidate admission (rc=$rc)" test "$rc" -ne 0
grep -q "omafaze.esp" "$TMP/upgrade-admission.log"; t "esp admission refusal named" test $? -eq 0

echo "== upgrade: restart swtpm (PCR reset, NV persists) + stage genesis-runtime PCRs =="
kill "$SWTPM_PID" 2>/dev/null; sleep 1
setsid env LD_LIBRARY_PATH="$SWTPM_LIB" "$SWTPM_BIN" socket --tpm2 \
    --tpmstate "dir=$W/swtpm-state" \
    --server "type=tcp,port=$TPM_PORT" --ctrl "type=tcp,port=$((TPM_PORT + 1))" \
    --flags not-need-init,startup-clear >>"$W/swtpm.log" 2>&1 < /dev/null &
SWTPM_PID=$!
sleep 2
kill -0 "$SWTPM_PID" 2>/dev/null || { echo "FAIL swtpm restart at upgrade"; exit 1; }
python3 - "$ROOT" "$W" "$TMP" <<'PYEOF' || { echo "FAIL genesis-runtime restage derivation"; FAIL=1; exit 1; }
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
ev = []
for target in m.PCR11_SECTIONS:
    if target not in secs: continue
    vs, rs, rp = secs[target]
    if vs == 0: continue
    ev.append(hashlib.sha256(target + b"\0").digest())
    ev.append(hashlib.sha256(rec[rp:rp + vs]).digest())
pcr4 = ext(ext(bytes(32), loader_d), rec_auth)
pcr7 = ext(ext(bytes(32), sep_d), auth_d)
pcr11 = bytes(32)
for d in ev: pcr11 = ext(pcr11, d)
assert [pcr4, pcr7, pcr11, prev[3]] == prev, "computed predecessor != intent previous tuple"
with open(f"{tmp}/pcr-extends2.txt", "w") as fh:
    fh.write(f"4 {loader_d.hex()}\n4 {rec_auth.hex()}\n")
    fh.write(f"7 {sep_d.hex()}\n7 {auth_d.hex()}\n")
    for d in ev: fh.write(f"11 {d.hex()}\n")
    fh.write(f"11 {H(b'sysinit').hex()}\n")
    fh.write(f"11 {H(b'ready').hex()}\n")
print("genesis-runtime PCRs derived for post-upgrade phases")
PYEOF
while read -r _pcr _dig; do
    tpm2_pcrextend "${_pcr}:sha256=${_dig}" >/dev/null 2>&1 \
        || { echo "FAIL genesis-runtime pcrextend PCR $_pcr"; FAIL=1; exit 1; }
done <"$TMP/pcr-extends2.txt"
cp -- "$W/coord-new" "$W/coord-dbg"; chmod +x "$W/coord-dbg"
echo "coordinator upgraded in place (binary swapped; candidate/bundle untouched)"

echo "== phase 2: recovery-context forward cancellation + redeploy =="
# Sync guest1 ledger/active back into host varlib (gen1/debits4, awaiting_boot).
cp -- "$W/results/issuer-attempt.json" "$W/varlib/issuer/issuer-attempt.json"
rm -rf "$W/varlib/active"
cp -a "$W/results/active" "$W/varlib/active"
grep -q "awaiting_boot" "$W/varlib/active/phase.json" || { echo "FAIL phase2 precondition: phase not awaiting_boot"; FAIL=1; }
cat >"$W/reqcancel-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
mkdir -p /run/omafaze-disk
/coord-dbg request-cancel
echo "request-cancel rc=$?"
EOF
chmod +x "$W/reqcancel-inner.sh"
bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run \
    --bind "$W/varlib" /var/lib/omafaze-disk \
    --bind "$W" /w \
    --ro-bind "$W/coord-dbg" /coord-dbg \
    --setenv PATH /usr/bin:/bin --setenv TCTI_TCP "$TCTI_TCP" \
    /usr/bin/bash /w/reqcancel-inner.sh >"$W/reqcancel.log" 2>&1; rc=$?
t "request-cancel exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "CANCEL_REQUESTED" "$W/reqcancel.log"; t "cancel requested verdict" test $? -eq 0
grep -q "cancel_intent" "$W/varlib/active/phase.json"; t "phase persisted cancel_intent" test $? -eq 0

printf 'cancel' >"$W/guest-mode.txt"
rm -rf "$W/results"; mkdir -p "$W/results"
boot_guest boot2; rc=$?
t "cancel guest powered off (qemu rc=$rc)" test "$rc" -eq 0
grep -q "CANCEL_RC=0" "$TMP/serial.log"; t "recovery-context cancel rc=0" test $? -eq 0
grep -q "COMPLETE" "$TMP/serial.log"; t "cancel completion verdict COMPLETE" test $? -eq 0
grep -q "CLEAR_RC=0" "$TMP/serial.log"; t "clear-complete rc=0" test $? -eq 0
python3 - "$W/results/issuer-attempt.json" <<'PYEOF' || { echo "FAIL ledger after cancel"; FAIL=1; }
import json, sys
d = json.load(open(sys.argv[1]))
assert d["state"] == "idle" and d["generation"] == 2 and d["nv_debits"] == 6, d
print("PASS ledger after cancel: idle gen2 debits6")
PYEOF
CANCEL_ANCHOR=$(python3 -c "import json; print(json.load(open('$W/work/rollout-values.json'))['cancel_anchor'])")
[[ $(cat "$W/results/anchor-after.txt" 2>/dev/null) == "$CANCEL_ANCHOR" ]] \
    || { echo "FAIL anchor after cancel != cancel anchor"; FAIL=1; }
t "anchor advanced to exact cancel value" test ${FAIL:-0} -eq 0
WITNESS_AFTER_CANCEL=$(cat "$W/results/witness-after.txt" 2>/dev/null)
[[ -n $WITNESS_AFTER_CANCEL && $WITNESS_AFTER_CANCEL != "$WITNESS_GENESIS_HEX" ]] \
    || { echo "FAIL witness did not advance on cancel"; FAIL=1; }
t "witness advanced on cancel" test ${FAIL:-0} -eq 0
cp -- "$W/results/issuer-attempt.json" "$W/varlib/issuer/issuer-attempt.json"
rm -rf "$W/varlib/active"; cp -a "$W/results/active" "$W/varlib/active"

echo "== phase 3: corrected candidate deployment after cancellation =="
# Preserve the ACTUAL Rust-published cancel envelope from the guest
# ESP into the host fixture ESP, then re-serialize its outer JSON
# with spaced separators (the physical divergence: Rust compact vs
# Python spaced). Assembly must reuse it semantically, byte-for-byte
# preserved -- never substituted with a Python-generated equivalent.
CANCEL_ANCHOR=$(grep '^cancel=' "$W/expected.txt" | cut -d= -f2)
[[ -s $W/results/cancel-approval.bundle ]] || { echo "FAIL Rust cancel envelope not exported from guest"; exit 1; }
mkdir -p "$W/esp/approval"
cp -- "$W/results/cancel-approval.bundle" "$W/esp/approval/$CANCEL_ANCHOR.bundle"
python3 - "$W/esp/approval/$CANCEL_ANCHOR.bundle" <<'PYEOF'
import json, sys
path = sys.argv[1]
env = json.load(open(path))
open(path, "w").write(json.dumps(env))  # spaced outer serialization
print("outer envelope re-serialized with spaced separators")
PYEOF
RUST_ENVELOPE_SHA=$(sha256sum -- "$W/results/cancel-approval.bundle" | awk '{print $1}')
SPACED_SHA=$(sha256sum -- "$W/esp/approval/$CANCEL_ANCHOR.bundle" | awk '{print $1}')
[[ $RUST_ENVELOPE_SHA != "$SPACED_SHA" ]] || { echo "FAIL spaced variant unexpectedly identical to Rust envelope"; exit 1; }
echo "Rust envelope sha=$RUST_ENVELOPE_SHA spaced-variant sha=$SPACED_SHA"

# Independent semantic-verifier negatives against the spaced envelope.
python3 - "$W" "$ROOT" "$TMP" <<'PYEOF' || { echo "FAIL envelope verifier negative setup"; exit 1; }
import base64, hashlib, importlib.util, json, subprocess, sys
from pathlib import Path
w, root, tmp = sys.argv[1:4]
cancel = [l.split("=",1)[1] for l in open(f"{w}/expected.txt") if l.startswith("cancel=")][0].strip()
env_path = f"{w}/esp/approval/{cancel}.bundle"
env = json.load(open(env_path))
raw = base64.b64decode(env["approval_json_b64"])
# generated reference triple from the phase-1 bundle cancel epoch
spec = importlib.util.spec_from_file_location("bb", f"{root}/scripts/native-production-bundle.py")
b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
gen = b.encode_bundle(
    Path(f"{w}/bundle/cancel-approval.json").read_bytes(),
    Path(f"{w}/bundle/cancel-metadata.sig").read_bytes(),
    Path(f"{w}/bundle/cancel-policy.sig").read_bytes())
Path(f"{tmp}/gen-cancel-envelope.json").write_bytes(gen)
intent = json.load(open(f"{w}/bundle/intent.json"))
tpl = json.load(open(f"{w}/g2/production-template.json"))
log = open(f"{tmp}/assemble.log").read()
import re
anchor_name = re.search(r"anchor name \(live TPM, validated\): ([0-9a-f]{68})", log).group(1)
ctx = {
    "anchor_hex": cancel,
    "previous_tuple_values": intent["previous_boot_tuple"]["values"],
    "artifacts_sha256": hashlib.sha256(Path(f"{w}/esp/EFI/Linux/omafaze-recovery.efi").read_bytes()).hexdigest(),
    "root": intent["root"],
    "header_bytes": tpl["authorities"]["header_bytes"],
    "anchor_name_hex": anchor_name,
    "unseal_ref_hex": bytes(tpl["authorities"]["unseal_policy_ref"]).hex(),
}
json.dump(ctx, open(f"{tmp}/predecessor-context.json", "w"))
def run(env_obj, label):
    pp = Path(f"{tmp}/neg-{label}.bundle"); pp.write_bytes(json.dumps(env_obj).encode())
    r = subprocess.run(["python3", f"{root}/scripts/verify-predecessor-envelope.py",
                        str(pp), f"{tmp}/gen-cancel-envelope.json",
                        f"{tmp}/predecessor-context.json", f"{w}/signer.pem", f"{root}/scripts"],
                       capture_output=True, text=True)
    return r
def clone(): return json.loads(json.dumps(env))
def mut_rec(fn, label):
    e = clone(); rec = json.loads(base64.b64decode(e["approval_json_b64"])); fn(rec)
    e["approval_json_b64"] = base64.b64encode(json.dumps(rec).encode()).decode(); return e, label
cases = []
e = clone(); e["metadata_sig_b64"] = ("A" if e["metadata_sig_b64"][0] != "A" else "B") + e["metadata_sig_b64"][1:]; cases.append((e, "meta-sig"))
e = clone(); e["policy_sig_b64"] = ("A" if e["policy_sig_b64"][0] != "A" else "B") + e["policy_sig_b64"][1:]; cases.append((e, "policy-sig"))
cases.append(mut_rec(lambda r: r.update({"anchor": [0]*32}), "anchor"))
def _bad_tuple(r): r["candidate"]["values"][0] = [0]*32
cases.append(mut_rec(_bad_tuple, "tuple"))
def _bad_root(r): r["root"]["slot"] = 9
cases.append(mut_rec(_bad_root, "root"))
cases.append(mut_rec(lambda r: r.update({"header_bytes": r["header_bytes"] + 1}), "header"))
cases.append(mut_rec(lambda r: r.update({"artifacts_sha256": [0]*32}), "artifacts"))
def _bad_old(r): r["old"] = {"values": r["candidate"]["values"]}
cases.append(mut_rec(_bad_old, "old-not-none"))
fails = []
for obj, label in cases:
    r = run(obj, label)
    if r.returncode == 0:
        fails.append(label)
print("envelope negatives refused:", [l for _, l in cases if l not in fails])
if fails:
    print(f"FAIL envelope negatives accepted: {fails}"); sys.exit(1)
r = run(env, "positive-spaced")
if r.returncode != 0:
    print(f"FAIL spaced positive rejected: {r.stderr.strip()}"); sys.exit(1)
print("PASS spaced envelope semantic verification (positive)")
PYEOF
t "envelope verifier negatives+positive" test $? -eq 0
# Corrected candidate (with omafaze.esp) in a fresh pending dir.
PENDING2="$W/prepout2/state/pending-candidate"
mkdir -p "$PENDING2" "$W/prepout2/state/keys"
cp -a "$W/prepout/state/pending-candidate/." "$PENDING2/"
cp -a "$W/prepout/state/keys/." "$W/prepout2/state/keys/"
/usr/bin/python3 /usr/bin/ukify build --linux="/usr/lib/modules/$KVER/vmlinuz" \
    --initrd="$W/initramfs.img" \
    --cmdline='console=ttyS0 rootflags=subvol=@ omafaze.unlock=1 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555' \
    --os-release='ID=protected-test' \
    --output="$PENDING2/candidate.efi" --signtool=sbsign \
    --secureboot-private-key="$W/k.key" --secureboot-certificate="$W/k.crt" \
    --no-sign-kernel >/dev/null 2>&1 || { echo "FAIL corrected candidate ukify"; exit 1; }
"$DISK_BIN" prospective-tuple \
    --profile insyde-systemd-stub-v1 \
    --uki "$PENDING2/candidate.efi" \
    --loader "$PENDING2/target-loader.efi" \
    --pk-esl "$W/prepout/state/keys/PK.esl" \
    --kek-esl "$W/prepout/state/keys/KEK.esl" \
    --db-esl "$W/prepout/state/keys/db.esl" \
    --authority-esl "$W/prepout/state/keys/db.esl" \
    --event-log "$W/type1-eventlog.bin" \
    --current-uki "$W/esp/EFI/Linux/omafaze-recovery.efi" \
    >"$PENDING2/prospective-tuple.json" 2>"$W/prospective2.err" \
    || { echo "FAIL corrected candidate prospective-tuple"; cat "$W/prospective2.err"; exit 1; }
echo "corrected candidate built (with omafaze.esp): $(sha256sum -- "$PENDING2/candidate.efi" | awk '{print $1}')"
run_assembly2() {
unshare -Urm env \
    OMAFAZE_G3_ASSEMBLE_BUNDLE=YES-ASSEMBLE-PRODUCTION-BUNDLE \
    CANDIDATE_DIR="$PENDING2" \
    ENROLLMENT_BUNDLE="$W/enrollbundle" \
    G2_EVIDENCE_DIR="$W/g2" \
    ISSUER_DIR="$W/varlib/issuer" \
    ESP_DIR="$W/esp" \
    SIGNER_PEM_PATH="$W/signer.pem" \
    EVENTLOG_BIN="$W/eventlog.bin" \
    TPM2TOOLS_TCTI="$TCTI_TCP" \
    COORDINATOR_BIN="$W/coord-dbg" \
    OMAFAZE_DISK_BIN="$DISK_BIN" \
    LUKS_DEVICE="$W/luks.img" \
    WORK_DIR="$W/work2" BUNDLE_DIR="$W/bundle2" \
    bash "$ROOT/scripts/g3-assemble-production-bundle.sh" \
    >"$TMP/assemble2.log" 2>&1
}
echo "== negative: missing committed post-cancel approval refuses manufacture =="
mv -- "$W/esp/approval/$CANCEL_ANCHOR.bundle" "$TMP/cancel-bundle-held"
run_assembly2; rc=$?
t "post-cancel assembly without committed approval refused (rc=$rc)" test "$rc" -ne 0
grep -q "refusing to manufacture a replacement" "$TMP/assemble2.log"; t "manufacture refusal named" test $? -eq 0
mv -- "$TMP/cancel-bundle-held" "$W/esp/approval/$CANCEL_ANCHOR.bundle"
run_assembly2; rc=$?
t "post-cancel assembly exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "semantically identical" "$TMP/assemble2.log"; t "semantic reuse path exercised" test $? -eq 0
[[ $(sha256sum -- "$W/esp/approval/$CANCEL_ANCHOR.bundle" | awk '{print $1}') == "$SPACED_SHA" ]] \
    || { echo "FAIL committed cancel envelope bytes changed by assembly"; FAIL=1; }
t "committed cancel envelope preserved byte-for-byte" test ${FAIL:-0} -eq 0

grep -q "post-cancel predecessor anchor" "$TMP/assemble2.log" 2>/dev/null || grep -q "post-cancel predecessor anchor" "$W/work2/assemble.log" 2>/dev/null; t "assembly binds cancel predecessor" test $? -eq 0
grep -q "Rust validate-bundle: PASS" "$TMP/assemble2.log"; t "post-cancel Rust validate PASS" test $? -eq 0
# protected stage #2 (genesis-runtime PCRs still staged on swtpm)
tpm2_flushcontext -t >/dev/null 2>&1 || true
cat >"$W/stage2-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
mkdir -p /run/omafaze-disk
export OMAFAZE_TEST_TCTI="$TCTI_TCP"
/coord-dbg stage --bundle-dir /w/bundle2 --tcti "$TCTI_TCP"
echo "stage2 rc=$?"
EOF
chmod +x "$W/stage2-inner.sh"
bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run \
    --bind "$W/varlib" /var/lib/omafaze-disk \
    --bind "$W" /w \
    --ro-bind "$W/coord-dbg" /coord-dbg \
    --setenv PATH /usr/bin:/bin --setenv TCTI_TCP "$TCTI_TCP" \
    /usr/bin/bash /w/stage2-inner.sh >"$W/stage2.log" 2>&1; rc=$?
t "post-cancel protected stage exits 0 (rc=$rc)" test "$rc" -eq 0
printf 'transition' >"$W/guest-mode.txt"
python3 - "$W" <<'PYEOF'
import hashlib, json, sys
w = sys.argv[1]
intent = json.load(open(f"{w}/bundle2/intent.json"))
vals = json.load(open(f"{w}/work2/rollout-values.json"))
with open(f"{w}/expected.txt", "w") as fh:
    fh.write(f"manifest={bytes(intent['manifest']).hex()}\n")
    fh.write(f"transition={vals['transition_anchor']}\n")
    fh.write(f"genesis={bytes(intent['predecessor']).hex()}\n")
print("expected.txt refreshed for post-cancel transition")
PYEOF
rm -rf "$W/results"; mkdir -p "$W/results"
boot_guest boot3; rc=$?
t "post-cancel guest powered off (qemu rc=$rc)" test "$rc" -eq 0
grep -q "RECONCILE1_RC=0" "$TMP/serial.log"; t "post-cancel transition rc=0" test $? -eq 0
grep -q "AWAITING_CANDIDATE_BOOT" "$TMP/serial.log"; t "post-cancel AWAITING_CANDIDATE_BOOT" test $? -eq 0
python3 - "$W/results/issuer-attempt.json" <<'PYEOF' || { echo "FAIL ledger after post-cancel transition"; FAIL=1; }
import json, sys
d = json.load(open(sys.argv[1]))
assert d["state"] == "idle" and d["generation"] == 3 and d["nv_debits"] == 8, d
print("PASS ledger after post-cancel transition: idle gen3 debits8")
PYEOF
TRANSITION2_ANCHOR=$(python3 -c "import json; print(json.load(open('$W/work2/rollout-values.json'))['transition_anchor'])")
[[ $(cat "$W/results/anchor-after.txt" 2>/dev/null) == "$TRANSITION2_ANCHOR" ]] \
    || { echo "FAIL anchor after post-cancel transition mismatch"; FAIL=1; }
t "anchor advanced to post-cancel transition value" test ${FAIL:-0} -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 PROTECTED RECONCILE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
