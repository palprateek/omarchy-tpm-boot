#!/usr/bin/env bash
# End-to-end G2 preflight test against a REAL swtpm instance.
#
# Uses real tpm2_getcap/tpm2_pcrread against swtpm (system swtpm or
# the repo's verified-tools2 extract), with only cryptsetup/lsblk/
# bootctl stubbed and fake efivars/ESP trees. Proves the inventory
# parser against actual tpm2-tools output formats (YAML handle
# lists with unpadded hex, aligned PCR lines), TPM property
# cross-checks (HR_PERSISTENT / HR_NV_INDEX), numeric collision
# detection for an actually-defined index, and strict PCR
# presence/length validation. No physical TPM is touched.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

skip() { echo "SKIP g2-preflight-swtpm test: $*"; exit 0; }
for t in tpm2_getcap tpm2_pcrread tpm2_nvdefine python3; do
    command -v "$t" >/dev/null 2>&1 || skip "required tool missing: $t"
done
SWTPM=""
if command -v swtpm >/dev/null 2>&1; then
    SWTPM=$(command -v swtpm)
elif [[ -x $ROOT/target/test-tmp/verified-tools2/usr/bin/swtpm ]]; then
    SWTPM="$ROOT/target/test-tmp/verified-tools2/usr/bin/swtpm"
    export LD_LIBRARY_PATH="$ROOT/target/test-tmp/verified-tools2/usr/lib:$ROOT/target/test-tmp/verified-tools2/usr/lib/swtpm${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
else
    skip "swtpm unavailable (system or verified-tools2)"
fi
unshare -Ur true 2>/dev/null || skip "user namespace unavailable (not required; swtpm socket is user-owned)"

TMP=$(mktemp -d "$ROOT/target/test-tmp/g2-preflight-swtpm.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
mkdir -p "$TMP/state" "$TMP/bin" "$TMP/efivars" "$TMP/dmi" "$TMP/esp/loader/entries"

"$SWTPM" socket --tpm2 --tpmstate "dir=$TMP/state,lock" \
    --server "type=unixio,path=$TMP/tpm.sock,mode=0600" \
    --ctrl "type=unixio,path=$TMP/tpm.sock.ctrl,mode=0600" \
    --flags not-need-init,startup-clear >"$TMP/swtpm.log" 2>&1 &
SWPID=$!
trap 'kill "$SWPID" 2>/dev/null || true; if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
for _ in $(seq 1 50); do [[ -S $TMP/tpm.sock ]] && break; sleep 0.1; done
[[ -S $TMP/tpm.sock ]] || { echo "FAIL swtpm did not start"; cat "$TMP/swtpm.log"; exit 1; }
export TPM2TOOLS_TCTI="swtpm:path=$TMP/tpm.sock"

printf 'LENOVO\n' >"$TMP/dmi/sys_vendor"
printf 'IdeaPad Slim 3 15IPH11\n' >"$TMP/dmi/product_name"
printf 'LENOVO\n' >"$TMP/dmi/bios_vendor"
printf 'TTCN19WW\n' >"$TMP/dmi/bios_version"
python3 - "$TMP" <<'PYEOF'
import struct, sys
tmp = sys.argv[1]
def efivar(name, guid, value):
    open(f"{tmp}/efivars/{name}-{guid}", "wb").write(struct.pack("<I", 7) + value)
g = "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d"
efivar("SecureBoot", g, b"\x01")
efivar("SetupMode", g, b"\x00")
for n in ("PK", "KEK", "db"):
    efivar(n, g, b"fake-esl-bytes")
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
{"keyslots":{"0":{"type":"luks2"}},"tokens":{},"config":{}}
EOF
cat >"$TMP/bin/cryptsetup" <<EOF
#!/bin/sh
if [ "\$1" = "luksDump" ]; then cat "$TMP/luks.json"; exit 0; fi
if [ "\$1" = "open" ]; then exit 0; fi
exit 1
EOF
cat >"$TMP/bin/lsblk" <<'EOF'
#!/bin/sh
case " $* " in
  *"PARTUUID"*) echo "8bea67a7-4a79-4847-995b-59b8b9cb7f4e" ;;
  *) echo "2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab nvme0n1p2 crypto_LUKS" ;;
esac
EOF
cat >"$TMP/bin/bootctl" <<'EOF'
#!/bin/sh
echo "           Current Entry: omarchy-test.conf"
EOF
chmod +x "$TMP/bin/"*

run_preflight() { # $1=outdir
    env PATH="$TMP/bin:/usr/bin:/bin" \
        TPM2TOOLS_TCTI="$TPM2TOOLS_TCTI" LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}" \
        EFIVARS_DIR="$TMP/efivars" DMI_DIR="$TMP/dmi" \
        ESP_DIR="$TMP/esp" ISSUER_DIR="$TMP/no-issuer-yet" \
        EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA" \
        OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP \
        G2_VERIFY_SLOT0=YES-VERIFY-SLOT0 \
        EXPECTED_NV_BASELINE_CSV=0x1500999 \
        OUT_DIR="$1" \
        bash "$ROOT/scripts/g2-production-preflight.sh"
}

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

# One benign NV index + one persistent key: inventory counts must
# agree with TPM properties (HR_NV_INDEX=1, HR_PERSISTENT=1).
tpm2_nvdefine -C o -s 32 0x1500999 >/dev/null 2>&1 \
    || { echo "FAIL tpm2_nvdefine benign index"; exit 1; }
tpm2_createprimary -C o -g sha256 -G rsa2048:null -c "$TMP/p.ctx" >/dev/null 2>&1 \
    && tpm2_evictcontrol -C o -c "$TMP/p.ctx" 0x81000099 >/dev/null 2>&1 \
    || { echo "FAIL persistent key setup"; exit 1; }

echo "== clean swtpm tree =="
run_preflight "$TMP/out-clean" >"$TMP/clean.log" 2>&1; rc=$?
t "swtpm clean preflight exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "G2_PREFLIGHT_PASS" "$TMP/clean.log"; t "clean verdict PASS" test $? -eq 0
grep -q "nv_index_count=1" "$TMP/out-clean/preflight-report.txt"; t "real NV count parsed =1" test $? -eq 0
grep -q "persistent_handle_count=1" "$TMP/out-clean/preflight-report.txt"; t "real persistent count parsed =1" test $? -eq 0
grep -q "tpm_persistent_in_use=0x1" "$TMP/out-clean/preflight-report.txt"; t "HR_PERSISTENT=1 reported" test $? -eq 0
grep -q "PCR4=0000000000000000000000000000000000000000000000000000000000000000" "$TMP/clean.log"; t "real PCR4 parsed (fresh swtpm zero)" test $? -eq 0

echo "== collision with actually-defined anchor index =="
tpm2_nvdefine -C o -s 32 0x1500141 >/dev/null 2>&1 \
    || { echo "FAIL tpm2_nvdefine collision index"; exit 1; }
run_preflight "$TMP/out-collision" >"$TMP/collision.log" 2>&1; rc=$?
t "collision preflight exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "collision anchor NV 0x01500141 PRESENT" "$TMP/collision.log"; t "unpadded-format collision detected numerically" test $? -eq 0
grep -q "G2_PREFLIGHT_BLOCKED" "$TMP/collision.log"; t "collision verdict BLOCKED" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G2 PREFLIGHT SWTMP TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
