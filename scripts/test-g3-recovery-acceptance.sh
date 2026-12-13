#!/usr/bin/env bash
# Stubbed regression test for g3-recovery-acceptance-verify.sh:
# genuine recovery boot PASS (+marker), wrong current entry
# BLOCKED, missing subvol=@ BLOCKED. No TPM/ESP access.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-recovery-accept.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
mkdir -p "$TMP/bin" "$TMP/esp/loader/entries" "$TMP/esp/EFI/Linux" "$TMP/issuer" "$TMP/state"
printf 'default omarchy-test.conf\n' >"$TMP/esp/loader/loader.conf"
printf '{"state":"idle","generation":0,"nv_debits":2}' >"$TMP/issuer/issuer-attempt.json"
printf 'test-boot-id-1234\n' >"$TMP/boot_id"
VMUUID="2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab"
printf 'omafaze.recovery=1 cryptdevice=UUID=%s:root root=/dev/mapper/root rootflags=subvol=@ rw\n' "$VMUUID" >"$TMP/cmdline"

cat >"$TMP/bin/bootctl" <<EOF
#!/bin/sh
if [ -f "$TMP/wrong-entry" ]; then
  echo "           Current Entry: omarchy-test.conf"
else
  echo "           Current Entry: omafaze-recovery.efi"
fi
echo "           Secure Boot: enabled"
EOF
cat >"$TMP/bin/journalctl" <<EOF
#!/bin/sh
echo "systemd-journald[90]: Journal started"
if [ -f "$TMP/journal-reject" ]; then echo "No key available with this passphrase."; fi
EOF
cat >"$TMP/bin/findmnt" <<EOF
#!/bin/sh
case " \$* " in
  *"--nofsroot"*)
    if [ -f "$TMP/wrong-mapper" ]; then
      echo "/dev/mapper/wrongroot /@ rw,relatime,subvol=/@"
    elif [ -f "$TMP/no-subvol" ]; then
      echo "/dev/mapper/root / rw,relatime"
    else
      echo "/dev/mapper/root /@ rw,relatime,subvol=/@"
    fi ;;
  *)
    if [ -f "$TMP/no-subvol" ]; then
      echo "/dev/mapper/root / btrfs rw,relatime"
    elif [ -f "$TMP/wrong-mapper" ]; then
      echo "/dev/mapper/wrongroot[/@] / btrfs rw,relatime,subvol=/@"
    else
      echo "/dev/mapper/root[/@] / btrfs rw,relatime,ssd,subvol=/@"
    fi ;;
esac
EOF
#!/bin/sh
if [ -f "$TMP/no-subvol" ]; then
  echo "/dev/mapper/root / btrfs rw,relatime"
else
  echo "/dev/mapper/root / btrfs rw,relatime,subvol=/@"
fi
EOF
cat >"$TMP/bin/tpm2_getcap" <<EOF
#!/bin/sh
case "\$1" in
  handles-nv-index) printf -- '- 0x1500141\n- 0x1500142\n' ;;
  handles-persistent) printf -- '- 0x81000141\n- 0x81000142\n' ;;
  *) echo stub ;;
esac
EOF
cat >"$TMP/bin/cryptsetup" <<EOF
#!/bin/sh
case "\$1" in
  status)
    echo "/dev/mapper/root is active."
    echo "  type:    LUKS2"
    echo "  device:  /dev/nvme0n1p2"
    ;;
  luksUUID)
    if [ -f "$TMP/wrong-uuid" ]; then echo "11111111-2222-3333-4444-555555555555";
    else echo "2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab"; fi
    ;;
  open)
    if [ -f "$TMP/slot0-fail" ]; then exit 1; fi
    exit 0
    ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$TMP/bin/"*
LOADER_SHA=$(sha256sum -- "$TMP/esp/loader/loader.conf" | awk '{print $1}')

run_verify() { # $1=outdir
    env PATH="$TMP/bin:/usr/bin:/bin" \
        ESP_DIR="$TMP/esp" ISSUER_DIR="$TMP/issuer" STATE_DIR="$TMP/state" \
        BOOTCTL_BIN="$TMP/bin/bootctl" JOURNALCTL_BIN="$TMP/bin/journalctl" \
        FINDMNT_BIN="$TMP/bin/findmnt" CMDLINE_FILE="$TMP/cmdline" \
        BOOT_ID_FILE="$TMP/boot_id" \
        EXPECTED_NV_BASELINE_CSV="" EXPECTED_PERSISTENT_BASELINE_CSV="" \
        EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA" \
        ACCEPT_INTERACTIVE_SLOT0=YES-VERIFY-SLOT0 \
        OUT_DIR="$1" \
        bash "$ROOT/scripts/g3-recovery-acceptance-verify.sh"
}

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

run_verify "$TMP/out-pass" >"$TMP/pass.log" 2>&1; rc=$?
t "genuine recovery boot exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "G3_RECOVERY_ACCEPTED" "$TMP/pass.log"; t "verdict ACCEPTED" test $? -eq 0
grep -q '"boot_id": "test-boot-id-1234"' "$TMP/state/recovery-accepted.json"; t "marker binds boot_id" test $? -eq 0

touch "$TMP/wrong-entry"
run_verify "$TMP/out-wrong" >"$TMP/wrong.log" 2>&1; rc=$?
t "wrong current entry exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "not omafaze-recovery.efi" "$TMP/wrong.log"; t "wrong entry named" test $? -eq 0
rm -f "$TMP/wrong-entry"

touch "$TMP/no-subvol"
run_verify "$TMP/out-nosubvol" >"$TMP/nosubvol.log" 2>&1; rc=$?
t "missing subvol=@ exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "FSROOT is not /@" "$TMP/nosubvol.log"; t "subvol named" test $? -eq 0
rm -f "$TMP/no-subvol"

echo "== wrong backing UUID must block =="
touch "$TMP/wrong-uuid"
run_verify "$TMP/out-wronguuid" >"$TMP/wronguuid.log" 2>&1; rc=$?
rm -f "$TMP/wrong-uuid"
t "wrong backing UUID exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "backing device LUKS UUID mismatch" "$TMP/wronguuid.log"; t "backing UUID named" test $? -eq 0

echo "== slot0 test failure must block =="
touch "$TMP/slot0-fail"
run_verify "$TMP/out-slot0fail" >"$TMP/slot0fail.log" 2>&1; rc=$?
rm -f "$TMP/slot0-fail"
t "slot0 failure exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "slot-0 interactive test-unlock failed" "$TMP/slot0fail.log"; t "slot0 failure named" test $? -eq 0

echo "== skipped slot0 must block =="
unshare -Ur env PATH="$TMP/bin:/usr/bin:/bin" \
    ESP_DIR="$TMP/esp" ISSUER_DIR="$TMP/issuer" STATE_DIR="$TMP/state" \
    BOOTCTL_BIN="$TMP/bin/bootctl" JOURNALCTL_BIN="$TMP/bin/journalctl" \
    FINDMNT_BIN="$TMP/bin/findmnt" CMDLINE_FILE="$TMP/cmdline" \
    BOOT_ID_FILE="$TMP/boot_id" \
    EXPECTED_NV_BASELINE_CSV="" EXPECTED_PERSISTENT_BASELINE_CSV="" \
    EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA" OUT_DIR="$TMP/out-noslot0" \
    bash "$ROOT/scripts/g3-recovery-acceptance-verify.sh" >"$TMP/noslot0.log" 2>&1; rc=$?
# run_verify used namespace? No: run_verify itself uses unshare; this direct call duplicates env style of run_verify minus slot0 env.
t "skipped slot0 exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "interactive verification not performed" "$TMP/noslot0.log"; t "skipped slot0 named" test $? -eq 0

echo "== wrong mapper name must block =="
touch "$TMP/wrong-mapper"
run_verify "$TMP/out-wrongmapper" >"$TMP/wrongmapper.log" 2>&1; rc=$?
rm -f "$TMP/wrong-mapper"
t "wrong mapper exits nonzero (rc=$rc)" test "$rc" -ne 0
grep -q "root source is not /dev/mapper/root" "$TMP/wrongmapper.log"; t "wrong mapper named" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 RECOVERY ACCEPTANCE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
