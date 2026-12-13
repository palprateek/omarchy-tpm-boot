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
EOF
cat >"$TMP/bin/journalctl" <<'EOF'
#!/bin/sh
echo "systemd-cryptsetup[100]: Set up successfully disk /dev/disk/by-uuid/2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab."
EOF
cat >"$TMP/bin/findmnt" <<EOF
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
grep -q "not the @ subvolume" "$TMP/nosubvol.log"; t "subvol named" test $? -eq 0
rm -f "$TMP/no-subvol"

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 RECOVERY ACCEPTANCE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
