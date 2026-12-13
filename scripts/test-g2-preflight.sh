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
  properties-variable) echo "TPM_PROP_MANUFACTURER: 0x4c454e56"; echo "TPM_PROP_FIRMWARE_REVISION_1: 0x1234" ;;
  pcrs) echo "sha256:" ;;
  handles-nv-index) cat "$TMP/nv-list.txt" ;;
  handles-persistent) cat "$TMP/pers-list.txt" ;;
  *) echo "stub getcap" ;;
esac
exit 0
EOF
cat >"$TMP/bin/tpm2_pcrread" <<'EOF'
#!/bin/sh
echo " 4 : 0x$(printf 'aa%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16)"
echo " 7 : 0x$(printf 'bb%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16)"
echo "11 : 0x$(printf 'cc%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16)"
echo "12 : 0x$(printf 'dd%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16)"
EOF
cat >"$TMP/bin/cryptsetup" <<EOF
#!/bin/sh
if [ "\$1" = "luksDump" ]; then cat "$TMP/luks.json"; exit 0; fi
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

printf '0x01410001\n0x01c00002\n' >"$TMP/nv-list.txt"
printf '0x81000001\n0x81000002\n' >"$TMP/pers-list.txt"

run_preflight() { # $1=outdir
    unshare -Ur env \
        PATH="$TMP/bin:/usr/bin:/bin" \
        EFIVARS_DIR="$TMP/efivars" DMI_DIR="$TMP/dmi" \
        ESP_DIR="$TMP/esp" ISSUER_DIR="$TMP/no-issuer-yet" \
        EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA" \
        OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP \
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
grep -q "NV index 0x01500141: free" "$TMP/pass.log"; t "anchor index free reported" test $? -eq 0
grep -q "token 1: type=systemd-tpm2" "$TMP/pass.log"; t "existing token 1 inventoried" test $? -eq 0

echo "== collision tree =="
printf '0x01410001\n0x01500141\n' >"$TMP/nv-list.txt"
run_preflight "$TMP/out-collision" >"$TMP/collision.log" 2>&1; rc=$?
t "collision preflight exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "G2_PREFLIGHT_BLOCKED" "$TMP/collision.log"; t "collision verdict BLOCKED" test $? -eq 0
grep -q "proposed NV index 0x01500141 already present" "$TMP/collision.log"; t "collision named" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G2 PREFLIGHT TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
