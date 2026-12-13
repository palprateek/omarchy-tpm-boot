#!/usr/bin/env bash
# Actual isolated boot validation of the independently signed
# recovery UKI (Gate G3 prerequisite).
#
# Builds the recovery UKI against a disposable LUKS volume,
# enrolls a test PK/KEK/db chain into a copy of the secboot OVMF
# vars, packs \EFI\BOOT\BOOTX64.EFI into a FAT ESP image, and
# boots it under QEMU/OVMF (Secure Boot enforced by the secboot
# firmware) with NO TPM device attached. Drives the serial
# console: enters the slot-0 passphrase at the cryptsetup prompt
# (slow tty-safe send), then in the emergency shell verifies the
# mapper is active, creates a filesystem, mounts it, writes a
# marker, and powers off. Proves: signed UKI boots under Secure
# Boot, slot-0 passphrase unlock works, recovery needs no TPM /
# approval-signature / NV-anchor dependency.
#
# Tool discovery (in order): env overrides (QEMU_BIN, OVMF_CODE,
# OVMF_VARS, MTOOLS_PREFIX), the recovered guest-tools extraction
# at target/test-tmp/guest-tools3/root, then PATH. Skips cleanly
# (exit 0, explicit SKIP line) when QEMU/OVMF/mtools/virt-fw-vars
# are unavailable -- a SKIP is never a PASS claim.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

GT="$ROOT/target/test-tmp/guest-tools3/root"
pick_bin() { # $1=env-name $2=gt-relative $3=path-name
    local envv="${!1:-}"
    if [[ -n $envv && -x $envv ]]; then printf '%s' "$envv"; return 0; fi
    if [[ -x $GT/$2 ]]; then printf '%s' "$GT/$2"; return 0; fi
    command -v "$3" 2>/dev/null || true
}
QEMU_BIN=$(pick_bin QEMU_BIN usr/bin/qemu-system-x86_64 qemu-system-x86_64)
MCOPY=$(pick_bin MCOPY_BIN usr/bin/mcopy mcopy)
MMD=$(pick_bin MMD_BIN usr/bin/mmd mmd)
VIRTFW=$(pick_bin VIRT_FW_VARS_BIN usr/bin/virt-fw-vars virt-fw-vars)
for t in cryptsetup openssl python3 mkinitcpio ukify sbsign sbverify mkfs.vfat; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP g3-recovery-boot: required tool missing: $t"; exit 0; }
done
[[ -n $QEMU_BIN && -x $QEMU_BIN ]] || { echo "SKIP g3-recovery-boot: qemu-system-x86_64 unavailable (install: pacman -S qemu-system-x86 edk2-ovmf mtools virt-firmware python-pefile efitools)"; exit 0; }
[[ -n $MCOPY && -n $MMD ]] || { echo "SKIP g3-recovery-boot: mtools unavailable (pacman -S mtools)"; exit 0; }
[[ -n $VIRTFW && -x $VIRTFW ]] || { echo "SKIP g3-recovery-boot: virt-fw-vars unavailable (pacman -S virt-firmware)"; exit 0; }
OVMF_CODE="${OVMF_CODE:-}"
OVMF_VARS_TMPL="${OVMF_VARS:-}"
if [[ -z $OVMF_CODE ]]; then
    for cand in "$GT/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd" /usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd /usr/share/OVMF/OVMF_CODE.secboot.fd; do
        [[ -r $cand ]] && { OVMF_CODE="$cand"; break; }
    done
fi
if [[ -z $OVMF_VARS_TMPL ]]; then
    for cand in "$GT/usr/share/edk2/x64/OVMF_VARS.4m.fd" /usr/share/edk2/x64/OVMF_VARS.4m.fd /usr/share/OVMF/OVMF_VARS.fd; do
        [[ -r $cand ]] && { OVMF_VARS_TMPL="$cand"; break; }
    done
fi
[[ -n $OVMF_CODE && -n $OVMF_VARS_TMPL && -r $OVMF_CODE && -r $OVMF_VARS_TMPL ]] \
    || { echo "SKIP g3-recovery-boot: secboot OVMF firmware unavailable (pacman -S edk2-ovmf)"; exit 0; }
PEPATH=$(echo "$GT"/usr/lib/python*/site-packages)
if [[ -d $PEPATH ]]; then export PYTHONPATH="$PEPATH${PYTHONPATH:+:$PYTHONPATH}"; fi
python3 -c "import pefile" 2>/dev/null || { echo "SKIP g3-recovery-boot: pefile unavailable (pacman -S python-pefile)"; exit 0; }
export LD_LIBRARY_PATH="$GT/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-recovery-boot.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
mkdir -p "$TMP/keys"
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

echo "== disposable LUKS volume (slot-0 passphrase) =="
truncate -s 64M "$TMP/volume.img"
printf 'recovery-boot-passphrase' >"$TMP/recovery.pass"; chmod 600 "$TMP/recovery.pass"
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 \
    --pbkdf-force-iterations 1000 --key-file "$TMP/recovery.pass" "$TMP/volume.img" >/dev/null 2>&1 \
    || { echo "FAIL luksFormat"; exit 1; }
VOL_UUID=$(cryptsetup luksUUID "$TMP/volume.img")
echo "volume uuid=$VOL_UUID"

echo "== PK/KEK/db chain + OVML vars enrollment =="
cd "$TMP/keys" || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -keyout pk.key -out pk.crt -days 2 -subj "/CN=Test PK" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout kek.key -out kek.csr -subj "/CN=Test KEK" >/dev/null 2>&1
openssl x509 -req -in kek.csr -CA pk.crt -CAkey pk.key -CAcreateserial -out kek.crt -days 2 >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout db.key -out db.csr -subj "/CN=Test DB" >/dev/null 2>&1
openssl x509 -req -in db.csr -CA kek.crt -CAkey kek.key -CAcreateserial -out db.crt -days 2 >/dev/null 2>&1
cd "$ROOT" || exit 1
cp "$OVMF_VARS_TMPL" "$TMP/vars.fd"
"$VIRTFW" --inplace "$TMP/vars.fd" \
    --set-pk 11111111-2222-3333-4444-555555555555 "$TMP/keys/pk.crt" \
    --add-kek 11111111-2222-3333-4444-555555555556 "$TMP/keys/kek.crt" \
    --add-db 11111111-2222-3333-4444-555555555557 "$TMP/keys/db.crt" >>"$TMP/vars.log" 2>&1 \
    || { echo "FAIL vars enrollment"; tail -5 "$TMP/vars.log"; exit 1; }

echo "== build recovery UKI (real mkinitcpio) =="
env OUT_DIR="$TMP/build" \
    SIGNING_KEY="$TMP/keys/db.key" SIGNING_CERT="$TMP/keys/db.crt" \
    LUKS_UUID="$VOL_UUID" \
    CMDLINE_RECOVERY="omafaze.recovery=1 cryptdevice=UUID=$VOL_UUID:omafaze-recovery-root root=/dev/mapper/omafaze-recovery-root console=ttyS0 rd.shell=1" \
    bash "$ROOT/scripts/build-recovery-uki.sh" >"$TMP/build.log" 2>&1 \
    || { echo "FAIL recovery UKI build"; tail -10 "$TMP/build.log"; exit 1; }
t "recovery UKI built+signed" test -s "$TMP/build/omafaze-recovery.efi"

echo "== ESP image =="
dd if=/dev/zero of="$TMP/esp.img" bs=1M count=96 status=none
mkfs.vfat -F 16 -n OMAFAZEESP "$TMP/esp.img" >/dev/null 2>&1
"$MMD" -i "$TMP/esp.img" ::/EFI ::/EFI/BOOT >/dev/null 2>&1
"$MCOPY" -i "$TMP/esp.img" "$TMP/build/omafaze-recovery.efi" ::/EFI/BOOT/BOOTX64.EFI \
    || { echo "FAIL mcopy ESP"; exit 1; }

echo "== QEMU boot (secboot OVMF, no TPM device) =="
cat >"$TMP/drive.py" <<'PYEOF'
import os, socket, subprocess, sys, time
qemu_bin, code_fd, vars_fd, esp, vol, sockpath, logpath = sys.argv[1:8]
try: os.unlink(sockpath)
except FileNotFoundError: pass
accel = "kvm:tcg" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
proc = subprocess.Popen([
    qemu_bin, "-machine", f"q35,accel={accel}", "-m", "1024",
    "-drive", f"file={esp},format=raw,if=ide",
    "-drive", f"file={vol},format=raw,if=ide",
    "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={code_fd}",
    "-drive", f"if=pflash,unit=1,format=raw,file={vars_fd}",
    "-chardev", f"socket,path={sockpath},server=on,wait=off,id=ser0",
    "-serial", "chardev:ser0", "-display", "none", "-monitor", "none",
], stdout=open(logpath + ".qemu", "wb"), stderr=subprocess.STDOUT)
time.sleep(2)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect(sockpath)
buf = b""
log = open(logpath, "wb")
sent_pass = False
pass_time = 0.0
cmd_step = 0
CMDS = [
    b"cryptsetup status omafaze-recovery-root\n",
    b"mke2fs -q -t ext4 /dev/mapper/omafaze-recovery-root || mkfs.ext4 -q /dev/mapper/omafaze-recovery-root || busybox mkfs.ext2 /dev/mapper/omafaze-recovery-root\n",
    b"mount /dev/mapper/omafaze-recovery-root /mnt && echo MOUNT_OK\n",
    b"echo RECOVERY_UNLOCK_OK > /mnt/marker.txt; cat /mnt/marker.txt\n",
    b"poweroff -f\n",
]
deadline = time.time() + 600
last_send = 0.0
while time.time() < deadline:
    text = buf.decode(errors="replace")
    if not sent_pass and "enter passphrase" in text.lower():
        time.sleep(3)
        for ch in b"recovery-boot-passphrase":
            s.sendall(bytes([ch])); time.sleep(0.15)
        s.sendall(b"\r")
        sent_pass = True; pass_time = time.time()
        print("driver: passphrase sent", flush=True)
    if sent_pass and cmd_step < len(CMDS) and time.time() > pass_time + 25:
        if text.rstrip().endswith("#") or "[rootfs" in text[-500:]:
            s.sendall(CMDS[cmd_step]); cmd_step += 1; last_send = time.time()
            print(f"driver: sent guest cmd {cmd_step}", flush=True)
            time.sleep(2)
    if b"RECOVERY_UNLOCK_OK" in buf and cmd_step >= len(CMDS):
        time.sleep(3); break
    try:
        data = s.recv(4096)
    except socket.timeout:
        continue
    if not data:
        break
    buf += data; log.write(data); log.flush()
proc.terminate()
try: proc.wait(timeout=10)
except Exception: proc.kill()
ok = (b"RECOVERY_UNLOCK_OK" in buf and b"is active" in buf
      and b"No key available" not in buf)
print("DRIVER_RESULT=" + ("PASS" if ok else "FAIL"), flush=True)
sys.exit(0 if ok else 1)
PYEOF
python3 "$TMP/drive.py" "$QEMU_BIN" "$OVMF_CODE" "$TMP/vars.fd" "$TMP/esp.img" "$TMP/volume.img" "$TMP/serial.sock" "$TMP/serial.log" >"$TMP/drive.log" 2>&1; drc=$?
cat "$TMP/drive.log"
t "serial driver unlock+mount+marker (rc=$drc)" test "$drc" -eq 0
grep -q "is active" "$TMP/serial.log" 2>/dev/null; t "mapper active in guest" test $? -eq 0
if grep -q "No key available" "$TMP/serial.log" 2>/dev/null; then
    echo "FAIL passphrase rejected"; FAIL=1
else
    echo "PASS passphrase not rejected"
fi

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 RECOVERY BOOT TESTS PASS"; else echo "FAILURES PRESENT"; tail -20 "$TMP/serial.log" 2>/dev/null; exit 1; fi
