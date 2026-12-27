#!/usr/bin/env bash
# Isolated build test for build-recovery-uki.sh: real ukify/sbsign/
# sbverify with an ephemeral signing key and stubbed mkinitcpio.
# Proves the recovery UKI layout (sections), signature validity,
# predictor PCR11 computability, and manifest completeness.
# No ESP writes; output only under TMP.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
for t in ukify sbsign sbverify openssl python3; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP recovery-uki test: $t missing"; exit 0; }
done
STUB="/usr/lib/systemd/boot/efi/linuxx64.efi.stub"
[[ -r $STUB ]] || { echo "SKIP recovery-uki test: stub unreadable"; exit 0; }

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-recovery-test.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
mkdir -p "$TMP/bin" "$TMP/modules/6.0-test"
printf 'fake-kernel-bytes' >"$TMP/modules/6.0-test/vmlinuz"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/db.key" -out "$TMP/db.pem" \
    -days 2 -subj "/CN=G3-Recovery-Test" >/dev/null 2>&1 || { echo "FAIL keygen"; exit 1; }

cat >"$TMP/bin/mkinitcpio" <<'EOF'
#!/bin/sh
# stub: honor -c <conf> -g <outfile>; emit a real newc archive with the
# paths the builder validates (unless STUB_OMIT_RUNSCRIPT=1).
conf=""; out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -g) out="$2"; shift 2 ;;
    -c) conf="$2"; shift 2 ;;
    *) shift ;;
  esac
done
tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
mkdir -p "$tree/hooks" "$tree/usr/bin" "$tree/usr/lib" \
  "$tree/usr/lib/modules/6.0-test/kernel/crypto" \
  "$tree/usr/lib/modules/6.0-test/kernel/fs/btrfs" \
  "$tree/usr/lib/modules/6.0-test/kernel/fs/fat" \
  "$tree/usr/lib/modules/6.0-test/kernel/fs/nls" \
  "$tree/usr/lib/modules/6.0-test/kernel/drivers/nvme/host"
touch "$tree/usr/bin/cryptsetup" "$tree/usr/bin/stty" "$tree/usr/bin/dmsetup" "$tree/usr/lib/libcryptsetup.so" \
  "$tree/usr/lib/modules/6.0-test/kernel/crypto/dm-crypt.ko" \
  "$tree/usr/lib/modules/6.0-test/kernel/fs/btrfs/btrfs.ko" \
  "$tree/usr/lib/modules/6.0-test/kernel/fs/fat/fat.ko" \
  "$tree/usr/lib/modules/6.0-test/kernel/fs/fat/vfat.ko" \
  "$tree/usr/lib/modules/6.0-test/kernel/fs/nls/nls_cp437.ko" \
  "$tree/usr/lib/modules/6.0-test/kernel/fs/nls/nls_ascii.ko" \
  "$tree/usr/lib/modules/6.0-test/kernel/fs/nls/nls_iso8859-1.ko" \
  "$tree/usr/lib/modules/6.0-test/kernel/fs/nls/nls_utf8.ko" \
  "$tree/usr/lib/modules/6.0-test/kernel/drivers/nvme/host/nvme.ko"
if [ "${STUB_OMIT_RUNSCRIPT:-}" != "1" ]; then
  cp "$(dirname -- "$conf")/hooks/omafaze-recovery-encrypt" "$tree/hooks/omafaze-recovery-encrypt"
fi
if [ -n "${STUB_INJECT_OMAFAZE:-}" ]; then
  mkdir -p "$tree/$(dirname -- "$STUB_INJECT_OMAFAZE")"
  printf 'forbidden\n' >"$tree/$STUB_INJECT_OMAFAZE"
fi
(cd "$tree" && find . -print0 | cpio --null -o -H newc --quiet) >"$out"
EOF
chmod +x "$TMP/bin/mkinitcpio"

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

env PATH="$TMP/bin:/usr/bin:/bin" \
    OUT_DIR="$TMP/out" \
    KERNEL_PATH="$TMP/modules/6.0-test/vmlinuz" \
    SIGNING_KEY="$TMP/db.key" SIGNING_CERT="$TMP/db.pem" \
    STUB_PATH="$STUB" \
    bash "$ROOT/scripts/build-recovery-uki.sh" >"$TMP/build.log" 2>&1; rc=$?
t "recovery build exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "RECOVERY_UKI_BUILT" "$TMP/build.log"; t "built marker" test $? -eq 0
[[ -s $TMP/out/omafaze-recovery.efi ]]; t "recovery UKI exists" test $? -eq 0
sbverify --cert "$TMP/db.pem" "$TMP/out/omafaze-recovery.efi" >/dev/null 2>&1; t "sbverify recovery UKI" test $? -eq 0
grep -q "^file_sha256=" "$TMP/out/recovery-manifest.txt"; t "manifest has file hash" test $? -eq 0
grep -q "signature_verification=sbverify-ok" "$TMP/out/recovery-manifest.txt"; t "manifest records sbverify" test $? -eq 0
grep -q "omafaze-recovery-encrypt" "$TMP/out/mkinitcpio-recovery.conf"; t "recovery config includes dedicated slot-0 hook" test $? -eq 0
grep -q "slot-0-only interactive activation enforced: PASS" "$TMP/build.log"; t "builder validated embedded slot-0 enforcement" test $? -eq 0

python3 - "$ROOT/scripts/predict-physical-uki-pcr.py" "$TMP/out/omafaze-recovery.efi" <<'PYEOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
data = open(sys.argv[2], "rb").read()
secs, _ = m.pe_sections(data)
for need in (b".linux", b".initrd", b".cmdline", b".osrel"):
    assert need in secs, f"missing section {need}"
p11 = m.uki_pcr11_from_pe(data)
assert len(p11) == 32
auth = m.pe_authenticode_sha256(data)
assert m.pe_is_signed(data)
print(f"sections ok, pcr11={p11.hex()} authenticode={auth.hex()}")
PYEOF
t "predictor parses recovery UKI (PCR11 computable, signed)" test $? -eq 0

# Image without the activation runscript must be rejected
env PATH="$TMP/bin:/usr/bin:/bin" STUB_OMIT_RUNSCRIPT=1 \
    OUT_DIR="$TMP/out-bad" \
    KERNEL_PATH="$TMP/modules/6.0-test/vmlinuz" \
    SIGNING_KEY="$TMP/db.key" SIGNING_CERT="$TMP/db.pem" \
    STUB_PATH="$STUB" \
    bash "$ROOT/scripts/build-recovery-uki.sh" >"$TMP/build-bad.log" 2>&1; rc=$?
t "build without activation runscript refused (rc=$rc)" test "$rc" -ne 0
grep -q "FAILED: recovery initramfs missing required component: recovery activation runscript" "$TMP/build-bad.log"; t "missing runscript refusal named" test $? -eq 0

# Audit AUD-05: unexpected omafaze components in recovery initramfs must fail.
for _inj in hooks/omafaze-disk usr/bin/omafaze-disk hooks/Omafaze-Extra; do
    _slug="${_inj//\//-}"
    env PATH="$TMP/bin:/usr/bin:/bin" STUB_INJECT_OMAFAZE="$_inj" \
        OUT_DIR="$TMP/out-inj-$_slug" \
        KERNEL_PATH="$TMP/modules/6.0-test/vmlinuz" \
        SIGNING_KEY="$TMP/db.key" SIGNING_CERT="$TMP/db.pem" \
        STUB_PATH="$STUB" \
        bash "$ROOT/scripts/build-recovery-uki.sh" >"$TMP/inj-$_slug.log" 2>&1; rc=$?
    t "AUD-05 injected $_inj refused (rc=$rc)" test "$rc" -ne 0
    grep -q "unexpected omafaze components" "$TMP/inj-$_slug.log" && grep -q "$_inj" "$TMP/inj-$_slug.log"
    t "AUD-05 injected $_inj named in refusal" test $? -eq 0
done

# Rerun into same OUT_DIR must refuse (fresh dir required)
env PATH="$TMP/bin:/usr/bin:/bin" OUT_DIR="$TMP/out" \
    KERNEL_PATH="$TMP/modules/6.0-test/vmlinuz" \
    SIGNING_KEY="$TMP/db.key" SIGNING_CERT="$TMP/db.pem" STUB_PATH="$STUB" \
    bash "$ROOT/scripts/build-recovery-uki.sh" >"$TMP/rerun.log" 2>&1; rc=$?
t "nonempty OUT_DIR refused (rc=$rc)" test "$rc" -ne 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 RECOVERY UKI TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
