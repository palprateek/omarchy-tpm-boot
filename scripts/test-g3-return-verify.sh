#!/usr/bin/env bash
# Regression test for g3-return-to-default-verify.sh with stubbed
# bootctl/TPM tools and fake ESP/cmdline/eventlog. Cases: genuine
# return-to-default PASS; still-on-calibration marker BLOCKED;
# staged artifact present BLOCKED.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
command -v unshare >/dev/null 2>&1 || { echo "SKIP g3-return test: unshare missing"; exit 0; }
unshare -Ur true 2>/dev/null || { echo "SKIP g3-return test: namespace unavailable"; exit 0; }

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-return-test.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
mkdir -p "$TMP/bin" "$TMP/esp/loader/entries" "$TMP/esp/EFI/Linux" "$TMP/issuer"
cat >"$TMP/esp/loader/entries/omarchy-test.conf" <<EOF
title Test
linux /omarchy-test/vmlinuz
initrd /omarchy-test/initramfs.img
options root=/dev/mapper/root rw
EOF
printf 'default omarchy-test.conf\ntimeout 0\n' >"$TMP/esp/loader/loader.conf"
LOADER_SHA=$(sha256sum -- "$TMP/esp/loader/loader.conf" | awk '{print $1}')
printf '{"state":"idle","generation":0,"nv_debits":2}' >"$TMP/issuer/issuer-attempt.json"

python3 -c "
import struct
log = struct.pack('<II', 0, 3) + bytes(20)
spec = b'Spec ID Event03\\0' + struct.pack('<I',0) + bytes([2,0,2,1]) + struct.pack('<I',1) + struct.pack('<H',0xB) + struct.pack('<H',32) + b'\\x00'
open('$TMP/eventlog.bin','wb').write(log + struct.pack('<I', len(spec)) + spec)
"

cat >"$TMP/bin/bootctl" <<EOF
#!/bin/sh
if [ -f "$TMP/still-calibration" ]; then
  echo "           Current Entry: omafaze-calibration.efi"
else
  echo "           Current Entry: omarchy-test.conf"
fi
echo "           Secure Boot: enabled"
EOF
cat >"$TMP/bin/tpm2_getcap" <<EOF
#!/bin/sh
case "\$1" in
  handles-nv-index) cat "$TMP/nv-list.txt" ;;
  handles-persistent) cat "$TMP/pers-list.txt" ;;
  *) echo "stub" ;;
esac
EOF
cat >"$TMP/bin/tpm2_pcrread" <<'EOF'
#!/bin/sh
echo "sha256:"
echo "  4 : 0x$(printf 'aa%.0s' $(seq 32))"
EOF
cat >"$TMP/bin/tpm2_eventlog" <<'EOF'
#!/bin/sh
echo "events: []"
EOF
chmod +x "$TMP/bin/"*
python3 -c "
nv = [0x1500141, 0x1500142]
open('$TMP/nv-list.txt','w').write(''.join(f'- 0x{v:x}\\n' for v in nv))
pers = [0x81000141, 0x81000142]
open('$TMP/pers-list.txt','w').write(''.join(f'- 0x{v:x}\\n' for v in pers))
"

run_verify() { # $1=outdir
    unshare -Ur env PATH="$TMP/bin:/usr/bin:/bin" \
        ESP_DIR="$TMP/esp" ISSUER_DIR="$TMP/issuer" \
        BOOTCTL_BIN="$TMP/bin/bootctl" CMDLINE_FILE="$TMP/cmdline" \
        EVENTLOG_SRC="$TMP/eventlog.bin" \
        EXPECTED_NV_BASELINE_CSV="" EXPECTED_PERSISTENT_BASELINE_CSV="" \
        EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA" \
        OUT_DIR="$1" \
        bash "$ROOT/scripts/g3-return-to-default-verify.sh"
}

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

printf 'root=/dev/mapper/root rw\n' >"$TMP/cmdline"
run_verify "$TMP/out-pass" >"$TMP/pass.log" 2>&1; rc=$?
t "genuine return exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "G3_RETURN_TO_DEFAULT_VERIFIED" "$TMP/pass.log"; t "verdict VERIFIED" test $? -eq 0
[[ -s $TMP/out-pass/eventlog.yaml ]]; t "eventlog captured" test $? -eq 0

touch "$TMP/still-calibration"
printf 'root=/dev/mapper/root rw omafaze.stage1_marker=stage1-prospective-1\n' >"$TMP/cmdline"
run_verify "$TMP/out-calib" >"$TMP/calib.log" 2>&1; rc=$?
t "still-on-calibration exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "still booted from calibration" "$TMP/calib.log"; t "calibration boot named" test $? -eq 0
rm -f "$TMP/still-calibration"
printf 'root=/dev/mapper/root rw\n' >"$TMP/cmdline"

touch "$TMP/esp/EFI/Linux/omafaze-calibration.efi"
run_verify "$TMP/out-staged" >"$TMP/staged.log" 2>&1; rc=$?
t "staged artifact present exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "staged calibration artifact present" "$TMP/staged.log"; t "staged artifact named" test $? -eq 0
rm -f "$TMP/esp/EFI/Linux/omafaze-calibration.efi"

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 RETURN VERIFY TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
