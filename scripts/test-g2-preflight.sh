#!/usr/bin/env bash
# Regression test for g2-production-preflight.sh using stubbed TPM /
# LUKS tools and a fake ESP/efivars tree inside a user namespace.
# Cases: clean tree -> G2_PREFLIGHT_PASS; proposed-index collision
# -> G2_PREFLIGHT_BLOCKED naming the collision. Read-only: stubs
# only print fixtures; the fake ESP is never written.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
command -v unshare >/dev/null 2>&1 || { echo "SKIP g2-preflight test: unshare missing"; exit 0; }
unshare -Ur true 2>/dev/null || { echo "SKIP g2-preflight test: namespace unavailable"; exit 0; }

TMP=$(mktemp -d "$ROOT/target/test-tmp/g2-preflight-test.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
mkdir -p "$TMP/bin" "$TMP/efivars" "$TMP/dmi" "$TMP/esp/loader/entries" "$TMP/esp/EFI/Linux"

printf 'LENOVO\n' >"$TMP/dmi/sys_vendor"
printf 'IdeaPad Slim 3 15IPH11\n' >"$TMP/dmi/product_name"
printf 'LENOVO\n' >"$TMP/dmi/bios_vendor"
printf 'TTCN19WW\n' >"$TMP/dmi/bios_version"

python3 - "$TMP" <<'PYEOF'
import struct, sys
tmp = sys.argv[1]
def efivar(name, guid, value):
    data = struct.pack("<I", 7) + value
    open(f"{tmp}/efivars/{name}-{guid}", "wb").write(data)
efivar("SecureBoot", "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d", b"\x01")
efivar("SetupMode", "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d", b"\x00")
for n in ("PK", "KEK", "db"):
    efivar(n, "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d", b"fake-esl-bytes")
efivar("dbxDefault", "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d", b"fake-dbxdefault")
PYEOF

cat >"$TMP/esp/loader/entries/omarchy-test.conf" <<EOF
title Test
linux /omarchy-test/vmlinuz
initrd /omarchy-test/initramfs.img
options root=/dev/mapper/root rw
EOF
printf 'default omarchy-test.conf\ntimeout 0\n' >"$TMP/esp/loader/loader.conf"
LOADER_SHA=$(sha256sum -- "$TMP/esp/loader/loader.conf" | awk '{print $1}')

cat >"$TMP/luks.json" <<'EOF'
{"keyslots":{"0":{"type":"luks2"},"1":{"type":"luks2"},"2":{"type":"luks2"}},
 "tokens":{"0":{"type":"systemd-tpm2","keyslots":[1]},"1":{"type":"systemd-tpm2","keyslots":[2]}},
 "config":{}}
EOF

cat >"$TMP/bin/tpm2_getcap" <<EOF
#!/bin/sh
case "\$1" in
  properties-fixed)
    if [ -f "$TMP/empty-props" ]; then exit 0; fi
    if [ ! -f "$TMP/no-manufacturer" ]; then
      printf 'TPM2_PT_MANUFACTURER:\n  raw: 0x4c454e56\n  value: "LENOVO"\n'
    fi
    printf 'TPM2_PT_REVISION:\n  raw: 0x94\n  value: 1.59\n'
    printf 'TPM2_PT_FIRMWARE_VERSION_1:\n  raw: 0x00010001\n'
    ;;
  properties-variable)
    if [ -f "$TMP/empty-props" ]; then exit 0; fi
    printf 'TPM2_PT_HR_PERSISTENT: 0x6\nTPM2_PT_HR_PERSISTENT_AVAIL: 0x40\nTPM2_PT_HR_NV_INDEX: 0x14\n'
    ;;
  pcrs) echo "sha256:" ;;
  handles-nv-index) cat "$TMP/nv-list.txt" ;;
  handles-persistent) cat "$TMP/pers-list.txt" ;;
  *) echo "stub getcap" ;;
esac
exit 0
EOF
cat >"$TMP/bin/tpm2_pcrread" <<EOF
#!/bin/sh
if [ -f "$TMP/fail-pcrread" ]; then echo "stub pcrread failure" >&2; exit 1; fi
echo "  sha256:"
echo "    4 : 0x$(printf 'aa%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32)"
if [ -f "$TMP/short-pcr" ]; then
  echo "    7 : 0xbbcc"
else
  echo "    7 : 0x$(printf 'bb%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32)"
fi
if [ ! -f "$TMP/missing-pcr" ]; then
  echo "    11: 0x$(printf 'cc%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32)"
  echo "    12: 0x$(printf 'dd%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32)"
fi
EOF
cat >"$TMP/bin/cryptsetup" <<EOF
#!/bin/sh
if [ "\$1" = "luksDump" ]; then cat "$TMP/luks.json"; exit 0; fi
if [ "\$1" = "open" ]; then exit 0; fi
echo "stub cryptsetup" >&2; exit 1
EOF
cat >"$TMP/bin/lsblk" <<EOF
#!/bin/sh
case " \$* " in
  *"PARTUUID"*) echo "8bea67a7-4a79-4847-995b-59b8b9cb7f4e" ;;
  *) echo "2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab nvme0n1p2 crypto_LUKS" ;;
esac
EOF
cat >"$TMP/bin/bootctl" <<'EOF'
#!/bin/sh
echo "           Current Entry: omarchy-test.conf"
echo "           Secure Boot: enabled"
echo "Measured UKI: yes"
EOF
chmod +x "$TMP/bin/"*

python3 - "$TMP" <<'PYEOF'
import sys
tmp = sys.argv[1]
nv = [0x01410001,0x01410002,0x01410003,0x01410005,0x0160c013,0x01800100,0x01810008,0x01820002,0x01820003,0x01880001,0x01880002,0x01880011,0x0197b6f9,0x01c00002,0x01c0000a,0x01c00016,0x01c00100,0x01c00101,0x01c10102,0x01c10104,0x01c10106,0x01c101c0,0x01d10200,0x01d10201,0x01d10202]
assert len(nv) == 25
open(f"{tmp}/nv-list.txt", "w").write("".join(f"- 0x{v:x}\n" for v in nv))
pers = [0x81000001, 0x81000002, 0x81000009, 0x81010001, 0x81800000, 0x81800001]
open(f"{tmp}/pers-list.txt", "w").write("".join(f"- 0x{v:x}\n" for v in pers))
PYEOF

run_preflight() { # $1=outdir
    unshare -Ur env \
        PATH="$TMP/bin:/usr/bin:/bin" \
        EFIVARS_DIR="$TMP/efivars" DMI_DIR="$TMP/dmi" \
        ESP_DIR="$TMP/esp" ISSUER_DIR="$TMP/no-issuer-yet" \
        EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA" \
        OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP \
        G2_VERIFY_SLOT0=YES-VERIFY-SLOT0 \
        OUT_DIR="$1" \
        bash "$ROOT/scripts/g2-production-preflight.sh"
}

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

echo "== clean tree =="
run_preflight "$TMP/out-pass" >"$TMP/pass.log" 2>&1; rc=$?
t "clean preflight exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "G2_PREFLIGHT_PASS" "$TMP/pass.log"; t "clean verdict PASS" test $? -eq 0
grep -q "SecureBoot=1" "$TMP/pass.log"; t "SecureBoot reported" test $? -eq 0
grep -q "slot0_present=yes" "$TMP/pass.log"; t "slot0 present reported" test $? -eq 0
grep -q "anchor NV 0x01500141: free" "$TMP/pass.log"; t "anchor index free reported" test $? -eq 0
grep -q "token 1: type=systemd-tpm2" "$TMP/pass.log"; t "existing token 1 inventoried" test $? -eq 0

echo "== collision tree =="
python3 -c "import sys; lines=open('$TMP/nv-list.txt').read().splitlines(); lines[0]='- 0x1500141'; open('$TMP/nv-list.txt','w').write('\n'.join(lines)+'\n')"
run_preflight "$TMP/out-collision" >"$TMP/collision.log" 2>&1; rc=$?
t "collision preflight exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "G2_PREFLIGHT_BLOCKED" "$TMP/collision.log"; t "collision verdict BLOCKED" test $? -eq 0
grep -q "collision anchor NV 0x01500141 PRESENT" "$TMP/collision.log"; t "collision named" test $? -eq 0

echo "== slot0 skipped must block =="
rm -f "$TMP"/fail-pcrread "$TMP"/empty-props "$TMP"/no-manufacturer
unshare -Ur env \
    PATH="$TMP/bin:/usr/bin:/bin" \
    EFIVARS_DIR="$TMP/efivars" DMI_DIR="$TMP/dmi" \
    ESP_DIR="$TMP/esp" ISSUER_DIR="$TMP/no-issuer-yet" \
    EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA" \
    OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP \
    OUT_DIR="$TMP/out-noslot0" \
    bash "$ROOT/scripts/g2-production-preflight.sh" >"$TMP/noslot0.log" 2>&1; rc=$?
t "skipped slot0 exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "slot0 verification NOT performed" "$TMP/noslot0.log"; t "skipped slot0 named as blocker" test $? -eq 0

echo "== command failure must block =="
touch "$TMP/fail-pcrread"
run_preflight "$TMP/out-failpcr" >"$TMP/failpcr.log" 2>&1; rc=$?
rm -f "$TMP/fail-pcrread"
t "pcrread failure exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "tpm2_pcrread command failed" "$TMP/failpcr.log"; t "pcrread failure named" test $? -eq 0

echo "== empty capability output must block =="
touch "$TMP/empty-props"
run_preflight "$TMP/out-empty" >"$TMP/empty.log" 2>&1; rc=$?
rm -f "$TMP/empty-props"
t "empty properties exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "produced empty output" "$TMP/empty.log"; t "empty output named" test $? -eq 0

echo "== missing manufacturer field must block =="
touch "$TMP/no-manufacturer"
run_preflight "$TMP/out-nomanuf" >"$TMP/nomanuf.log" 2>&1; rc=$?
rm -f "$TMP/no-manufacturer"
t "missing manufacturer exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "TPM identity/capability fields missing" "$TMP/nomanuf.log"; t "missing field named" test $? -eq 0

echo "== backup gate unset must block =="
unshare -Ur env \
    PATH="$TMP/bin:/usr/bin:/bin" \
    EFIVARS_DIR="$TMP/efivars" DMI_DIR="$TMP/dmi" \
    ESP_DIR="$TMP/esp" ISSUER_DIR="$TMP/no-issuer-yet" \
    EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA" \
    G2_VERIFY_SLOT0=YES-VERIFY-SLOT0 \
    OUT_DIR="$TMP/out-nobackup" \
    bash "$ROOT/scripts/g2-production-preflight.sh" >"$TMP/nobackup.log" 2>&1; rc=$?
t "unset backup gate exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "backup gate unsatisfied in this shell" "$TMP/nobackup.log"; t "backup gate named" test $? -eq 0

echo "== contradictory NV count must block =="
# nv-list currently holds the collision variant (25 entries); truncate to 2
python3 -c "import sys; lines=open('$TMP/nv-list.txt').read().splitlines(); open('$TMP/nv-list.txt','w').write('\n'.join(lines[:2])+'\n')"
run_preflight "$TMP/out-contra" >"$TMP/contra.log" 2>&1; rc=$?
t "contradictory NV count exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "inventory_crosscheck_error=nv parsed=2" "$TMP/contra.log"; t "NV crosscheck mismatch named" test $? -eq 0
# restore clean 25-entry fixture
python3 - "$TMP" <<'PYEOF'
import sys
tmp = sys.argv[1]
nv = [0x01410001,0x01410002,0x01410003,0x01410005,0x0160c013,0x01800100,0x01810008,0x01820002,0x01820003,0x01880001,0x01880002,0x01880011,0x0197b6f9,0x01c00002,0x01c0000a,0x01c00016,0x01c00100,0x01c00101,0x01c10102,0x01c10104,0x01c10106,0x01c101c0,0x01d10200,0x01d10201,0x01d10202]
open(f"{tmp}/nv-list.txt", "w").write("".join(f"- 0x{v:x}\n" for v in nv))
PYEOF

echo "== malformed PCR value must block =="
touch "$TMP/short-pcr"
run_preflight "$TMP/out-shortpcr" >"$TMP/shortpcr.log" 2>&1; rc=$?
rm -f "$TMP/short-pcr"
t "short PCR exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "pcr_parse_error=PCR7 malformed" "$TMP/shortpcr.log"; t "malformed PCR named" test $? -eq 0

echo "== missing PCRs must block =="
touch "$TMP/missing-pcr"
run_preflight "$TMP/out-missingpcr" >"$TMP/missingpcr.log" 2>&1; rc=$?
rm -f "$TMP/missing-pcr"
t "missing PCR exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "pcr_parse_error=PCR11 missing" "$TMP/missingpcr.log"; t "missing PCR named" test $? -eq 0

echo "== handles output without parseable handles must block =="
cp "$TMP/nv-list.txt" "$TMP/nv-list.clean"
printf 'no handles here\n' >"$TMP/nv-list.txt"
run_preflight "$TMP/out-noparse" >"$TMP/noparse.log" 2>&1; rc=$?
cp "$TMP/nv-list.clean" "$TMP/nv-list.txt"
t "unparseable handles exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "inventory_parse_error=empty NV" "$TMP/noparse.log"; t "empty parse named" test $? -eq 0

echo "== missing baseline handle (same count) must block =="
python3 -c "
lines = open('$TMP/nv-list.txt').read().splitlines()
lines = [l for l in lines if l.strip() != '- 0x1410001']
lines.append('- 0x1500999')
open('$TMP/nv-list.txt','w').write('\n'.join(lines)+'\n')
"
run_preflight "$TMP/out-drift" >"$TMP/drift.log" 2>&1; rc=$?
python3 - "$TMP" <<'PYEOF'
import sys
tmp = sys.argv[1]
nv = [0x01410001,0x01410002,0x01410003,0x01410005,0x0160c013,0x01800100,0x01810008,0x01820002,0x01820003,0x01880001,0x01880002,0x01880011,0x0197b6f9,0x01c00002,0x01c0000a,0x01c00016,0x01c00100,0x01c00101,0x01c10102,0x01c10104,0x01c10106,0x01c101c0,0x01d10200,0x01d10201,0x01d10202]
open(f"{tmp}/nv-list.txt", "w").write("".join(f"- 0x{v:x}\n" for v in nv))
PYEOF
t "baseline drift exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "nv_baseline_drift=missing:0x01410001" "$TMP/drift.log"; t "baseline drift missing handle named" test $? -eq 0
grep -q "extra:0x01500999" "$TMP/drift.log"; t "baseline drift extra handle named" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G2 PREFLIGHT TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
