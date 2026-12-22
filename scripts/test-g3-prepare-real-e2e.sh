#!/usr/bin/env bash
# Real end-to-end production prep test (Gate G3), guest-based:
# boots a QEMU guest (host kernel, BusyBox initramfs, 9p host
# shares for /usr + /etc + repo + workdir) and inside it, as
# true root, runs the actual g3-prepare-production-candidate.sh
# -> sync prepare-candidate -> REAL mkinitcpio (physical-layout
# config chain) -> REAL ukify/sbsign -> REAL pinned
# omafaze-disk prospective-tuple, then REAL
# g3-verify-candidate.sh. No mocks on the construction path;
# isolation is the disposable guest plus read-only host shares
# (only the workdir share is writable, and only the guest
# writes there). This takes several minutes (real initramfs
# generation incl. the Omarchy splash hook).
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
. "$ROOT/scripts/archive-home.sh"

TOOLS_ROOT="${OMAFAZE_GUEST_TOOLS3:-$ROOT/target/test-tmp/guest-tools3/root}"
QEMU_BIN="${QEMU_BIN:-$TOOLS_ROOT/usr/bin/qemu-system-x86_64}"
BUSYBOX_BIN="${BUSYBOX_BIN:-$ROOT/target/test-tmp/busybox-pkg/usr/bin/busybox}"
skip() { echo "SKIP real-e2e: $*"; exit 0; }
[[ -x $QEMU_BIN ]] || skip "qemu missing at $QEMU_BIN"
[[ -x $BUSYBOX_BIN ]] || skip "full busybox missing at $BUSYBOX_BIN (need mount+insmod+9p support)"
for t in ukify sbsign sbverify lsinitcpio openssl cpio python3 zstd timeout; do
    command -v "$t" >/dev/null 2>&1 || skip "host tool missing: $t"
done
command -v mkinitcpio >/dev/null 2>&1 || skip "mkinitcpio missing"
[[ -x $ROOT/target/release/omafaze-disk ]] || skip "pinned release binary missing (build release first)"
PINNED_SHA=$(sha256sum -- "$ROOT/target/release/omafaze-disk" | awk '{print $1}')
# Authoritative pin: qualified packaged disk binary from the
# release provenance manifest (fallback: legacy pin). The guest
# verifier/prep scripts fall back to extracting that exact binary
# from the manifest-verified package archive when the repo
# release build differs (e.g. makepkg frame-pointer codegen).
EXPECTED_PIN=$(python3 "$ROOT/scripts/resolve-release-pin.py" \
    --manifest "$ROOT/packaging/arch/production/release-provenance.json") \
    || skip "qualified release provenance unresolved"
if [[ $PINNED_SHA != "$EXPECTED_PIN" ]]; then
    _pkg_ok=0
    if python3 "$ROOT/scripts/resolve-release-pin.py" \
        --manifest "$ROOT/packaging/arch/production/release-provenance.json" \
        --archive-dir "$ROOT/packaging/arch/production" \
        --archive-dir "$(archive_home)/.local/state/m6-candidate-0.1.0-8.4" >/dev/null 2>&1; then
        _pkg_ok=1
    fi
    [[ $_pkg_ok -eq 1 ]] \
        || skip "release binary hash != pin ($PINNED_SHA) and no manifest-verified package archive"
    echo "NOTE release binary hash != manifest pin; guest verifier will use manifest-verified package archive fallback"
fi
/usr/bin/python3 -c 'import pefile' >/dev/null 2>&1 \
    || skip "pefile unavailable under /usr/bin/python3 (install python-pefile)"
KREL=""
for d in $(ls -d /usr/lib/modules/*/ 2>/dev/null | sort -V); do
    [[ $(cat "$d/pkgbase" 2>/dev/null) == "linux-omarchy" ]] && KREL=$(basename "$d")
done
[[ -n $KREL && -f /usr/lib/modules/$KREL/vmlinuz ]] || skip "no linux-omarchy kernel modules found"
KMODDIR="/usr/lib/modules/$KREL"
for m in net/9p/9pnet net/9p/9pnet_virtio fs/9p/9p fs/netfs/netfs; do
    [[ -f "$KMODDIR/kernel/$m.ko.zst" || -f "$KMODDIR/kernel/$m.ko" ]] || skip "kernel module missing: $m"
done

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-real-e2e.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

W="$TMP/work"
mkdir -p "$W/esp/loader/entries" "$W/esp/loader/credentials" "$W/esp/EFI/systemd" \
    "$W/esp/EFI/Linux" "$W/esp/omarchy-test" "$W/esp/prev-kernel" "$W/esp/snap-137" \
    "$W/efivars" "$W/bundle" "$W/sbctl/keys/db" "$W/etc/mkinitcpio.conf.d" \
    "$TMP/ramdisk/bin" "$TMP/ramdisk/modules"
cat >"$W/esp/loader/entries/omarchy-test.conf" <<'EOF'
title Test
linux /omarchy-test/vmlinuz
initrd /omarchy-test/initramfs.img
options cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:root root=/dev/mapper/root rw rootflags=subvol=@
EOF
printf 'k' >"$W/esp/omarchy-test/vmlinuz"; printf 'i' >"$W/esp/omarchy-test/initramfs.img"
cat >"$W/esp/loader/entries/omarchy-aabbccdd-linux-omarchy-6.9.4.conf" <<'EOF'
title Omarchy Linux (previous)
linux /prev-kernel/vmlinuz
initrd /prev-kernel/initramfs.img
options cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:root root=/dev/mapper/root rw rootflags=subvol=@
EOF
printf 'k' >"$W/esp/prev-kernel/vmlinuz"; printf 'i' >"$W/esp/prev-kernel/initramfs.img"
cat >"$W/esp/loader/entries/omarchy-c4f909f1-linux-omarchy-11f303224825-snapshot-137.conf" <<'EOF'
title Omarchy Linux (snapshot 137)
linux /snap-137/vmlinuz
initrd /snap-137/initramfs.img
options cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:root root=/dev/mapper/root rw rootflags=subvol=/@/.snapshots/137/snapshot
EOF
printf 'k' >"$W/esp/snap-137/vmlinuz"; printf 'i' >"$W/esp/snap-137/initramfs.img"
printf 'dummy-stack' >"$W/esp/EFI/systemd/systemd-bootx64.efi"
printf 'dummy-current-uki' >"$W/esp/EFI/Linux/omafaze-test.efi"
printf 'dummy-recovery-uki' >"$W/esp/EFI/Linux/omafaze-recovery.efi"
printf 'fake-cred' >"$W/esp/loader/credentials/a-test.cred"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/sbctl/keys/db/db.key" \
    -out "$W/sbctl/keys/db/db.pem" -days 2 -subj "/CN=G3-Real-E2E" >/dev/null 2>&1 \
    || { echo "FAIL keygen"; exit 1; }
openssl x509 -in "$W/sbctl/keys/db/db.pem" -outform DER -out "$W/db.der" >/dev/null 2>&1
# Canonical enrollment fixture accepted by `omafaze-disk verify-enrollment`
# (valid EmbeddedEnrollment JSON, RSA approval-signer public blob, and a
# pure KeyedHash Null sealed public blob whose authPolicy matches the
# canonical unseal policy for that signer).
mkdir -p "$TMP/tinyroot/etc/omafaze-disk/enrollment"
python3 - "$ROOT" "$W" "$TMP/tinyroot/etc/omafaze-disk/enrollment" <<'PYEOF'
import hashlib, importlib.util, json, struct, sys
root, w, embed_dir = sys.argv[1:4]
spec = importlib.util.spec_from_file_location(
    "signer", f"{root}/scripts/g2-approval-signer.py")
sm = importlib.util.module_from_spec(spec); spec.loader.exec_module(sm)
signer_pub = sm.marshal_public(sm.pem_modulus(f"{w}/sbctl/keys/db/db.key"))
signer_digest, _ = sm.name_of(signer_pub)
spec2 = importlib.util.spec_from_file_location(
    "digests", f"{root}/scripts/g2-policy-digests.py")
pd = importlib.util.module_from_spec(spec2); spec2.loader.exec_module(pd)
policy_ref = pd.unseal_policy_ref()
auth_policy = pd.unseal_policy(signer_digest, policy_ref)
# TPM2B_PUBLIC: KeyedHash, SHA-256 nameAlg, fixedTPM|fixedParent,
# authPolicy, KeyedHashScheme::Null, empty unique identifier.
body = struct.pack(">HHI", 0x0008, 0x000B, 0x0002 | 0x0010)
body += struct.pack(">H", len(auth_policy)) + auth_policy
body += struct.pack(">H", 0x0010) + struct.pack(">H", 0)
sealed_pub = struct.pack(">H", len(body)) + body
sealed_priv_body = hashlib.sha256(b"fixture-sealed-private").digest()
sealed_priv = struct.pack(">H", len(sealed_priv_body)) + sealed_priv_body
enrollment = {
    "schema_version": 1,
    "nv_index": 0x01500141,
    "nv_auth_policy": list(hashlib.sha256(b"fixture-nv-auth").digest()),
    "parent_handle": 0x81000143,
    "parent_name": list(hashlib.sha256(b"fixture-parent-pub").digest()),
    "signer_name": list(signer_digest),
    "policy_ref": list(policy_ref),
    "device": "/dev/mapper/omafaze-root",
    "root_uuid": list(bytes.fromhex("2635bc5f83594e9ba9ff8ec5cb7a8cab")),
}
files = {
    "enrollment.json": json.dumps(enrollment).encode(),
    "signer.pub": signer_pub,
    "sealed.pub": sealed_pub,
    "sealed.priv": sealed_priv,
}
for name, data in files.items():
    open(f"{w}/bundle/{name}", "wb").write(data)
    open(f"{embed_dir}/{name}", "wb").write(data)
PYEOF
# Real PE fixtures for the Rust predictor: host systemd-boot binary
# as loader, and a real ukify-built UKI as the "current" UKI. The UKI
# embeds the same canonical enrollment files so verify-enrollment can
# bind the predecessor UKI.
cp /usr/lib/systemd/boot/efi/systemd-bootx64.efi "$W/esp/EFI/systemd/systemd-bootx64.efi"
printf 'x' >"$TMP/tinyroot/x"
(cd "$TMP/tinyroot" && find . -print0 | cpio --null --owner 0:0 -o -H newc) >"$TMP/tiny-initrd.cpio" 2>/dev/null
/usr/bin/python3 /usr/bin/ukify build --linux="$KMODDIR/vmlinuz" \
    --initrd="$TMP/tiny-initrd.cpio" --cmdline='console=ttyS0' \
    --os-release='ID=omafaze-test-current' \
    --output="$W/esp/EFI/Linux/omafaze-current.efi" --signtool=sbsign \
    --secureboot-private-key="$W/sbctl/keys/db/db.key" \
    --secureboot-certificate="$W/sbctl/keys/db/db.pem" --no-sign-kernel >/dev/null 2>&1 \
    || { echo "FAIL current UKI build"; exit 1; }
PRED_SHA=$(sha256sum -- "$W/esp/EFI/Linux/omafaze-current.efi" | awk '{print $1}')
mv "$W/esp/EFI/Linux/omafaze-current.efi" "$W/esp/EFI/Linux/omafaze-$PRED_SHA.efi"
cat >"$W/esp/loader/loader.conf" <<EOF
# Managed by Omafaze Disk (prepare-before-advance). Previous generations remain selectable.
timeout 2
editor no
auto-entries no
auto-firmware no
console-mode keep
default omafaze-$PRED_SHA.efi
EOF
mkdir -p "$W/etc/omafaze-disk" "$W/evidence/raw"
printf 'root=/dev/mapper/omafaze-root rw omafaze.unlock=1 rootflags=subvol=/@ omafaze.fallback=omarchy-test.conf omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555\n' >"$W/etc/omafaze-disk/cmdline"

export PRED_SHA
python3 - "$W" <<'PYEOF'
import hashlib, struct, sys
w = sys.argv[1]
g = "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d"
cert = open(f"{w}/db.der", "rb").read()
owner = bytes(range(16))
sig_list = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072") + struct.pack(
    "<III", 28 + 16 + len(cert), 0, 16 + len(cert)) + owner + cert
for v in ("PK", "KEK"):
    open(f"{w}/efivars/{v}-{g}", "wb").write(struct.pack("<I", 7) + sig_list)
open(f"{w}/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f", "wb").write(struct.pack("<I", 7) + sig_list)
import os, json
pred_sha = os.environ["PRED_SHA"]
name = f"omafaze-{pred_sha}.efi".encode("utf-16-le") + b"\x00\x00"
open(f"{w}/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f", "wb").write(
    struct.pack("<I", 7) + name)
open(f"{w}/efivars/SecureBoot-{g}", "wb").write(struct.pack("<I", 7) + b"\x01")
root_uuid = bytes.fromhex("2635bc5f83594e9ba9ff8ec5cb7a8cab")
slot = 1
header = bytes(range(32))
manifest = hashlib.sha256(
    b"omafaze-disk/rollout-manifest/v1\0" + bytes.fromhex(pred_sha) + root_uuid +
    slot.to_bytes(4, "big") + header).digest()
os.makedirs(f"{w}/evidence/raw", exist_ok=True)
json.dump({"manifest_sha256": list(manifest), "boot_id": [0x11] * 16,
           "root": {"uuid": list(root_uuid), "slot": slot,
                    "header_sha256": list(header)}}, open(f"{w}/evidence/raw/handoff.json", "w"))
def H(b):
    return hashlib.sha256(b).digest()
log = struct.pack("<II", 0, 3) + bytes(20)
spec = b"Spec ID Event03\0" + struct.pack("<I", 0) + bytes([2, 0, 2, 1]) \
    + struct.pack("<I", 1) + struct.pack("<H", 0x000B) + struct.pack("<H", 32) + b"\x00"
log += struct.pack("<I", len(spec)) + spec
for pcr, kind, dig in ((4, 0x80000003, H(b"loader")), (4, 0x80000003, H(b"kernel")),
                       (7, 0x80000001, H(b"p7a")), (7, 0x80000001, H(b"p7b"))):
    log += struct.pack("<II", pcr, kind) + struct.pack("<I", 1) \
        + struct.pack("<H", 0x000B) + dig + struct.pack("<I", 0)
vendor_guid = bytes.fromhex("61dfe48bca93d211aa4d00a0c95c7b0d")
for vname, payload in (("SecureBoot", b"\x01"), ("PK", sig_list), ("KEK", sig_list),
                       ("db", sig_list), ("dbx", b"")):
    name_u16 = vname.encode("utf-16-le")
    event = vendor_guid + struct.pack("<QQ", len(name_u16) // 2, len(payload)) + name_u16 + payload
    log += struct.pack("<II", 7, 0x80000001) + struct.pack("<I", 1) \
        + struct.pack("<H", 0x000B) + H(event) + struct.pack("<I", len(event)) + event
open(f"{w}/eventlog.bin", "wb").write(log)
open(f"{w}/manifest.txt", "w").write("boot_id=33333333-3333-3333-3333-333333333333\n")
PYEOF
chmod 0755 "$W/efivars"
chmod 0644 "$W"/efivars/*

cat >"$W/etc/mkinitcpio.conf" <<'EOF'
MODULES=()
BINARIES=()
FILES=()
HOOKS=(base systemd autodetect microcode modconf kms keyboard sd-vconsole block filesystems fsck)
EOF
cat >"$W/etc/mkinitcpio.conf.d/00-omarchy-hooks.conf" <<'EOF'
HOOKS=(base udev keyboard autodetect omarchy-splash microcode modconf kms keymap consolefont block encrypt filesystems fsck omarchy-snapshot-overlay omarchy-restore)
EOF
printf 'HOOKS+=(resume)\n' >"$W/etc/mkinitcpio.conf.d/omarchy_resume.conf"
if [[ -r /etc/mkinitcpio.conf.d/zz-tpm-unlock.conf ]]; then
    cp /etc/mkinitcpio.conf.d/zz-tpm-unlock.conf "$W/etc/mkinitcpio.conf.d/zz-tpm-unlock.conf"
else
    cat >"$W/etc/mkinitcpio.conf.d/zz-tpm-unlock.conf" <<'EOF'
_tpm_hooks=()
for _hook in "${HOOKS[@]}"; do
    if [[ "$_hook" == "encrypt" ]]; then
        _tpm_hooks+=(tpm-unlock)
    fi
    _tpm_hooks+=("$_hook")
done
HOOKS=("${_tpm_hooks[@]}")
unset _tpm_hooks _hook
EOF
fi

# Guest initramfs + init script.
cp -- "$BUSYBOX_BIN" "$TMP/ramdisk/bin/busybox"; chmod +x "$TMP/ramdisk/bin/busybox"
for m in net/9p/9pnet net/9p/9pnet_virtio fs/9p/9p fs/netfs/netfs; do
    base=$(basename "$m")
    if [[ -f "$KMODDIR/kernel/$m.ko.zst" ]]; then
        zstd -d -q -c "$KMODDIR/kernel/$m.ko.zst" >"$TMP/ramdisk/modules/$base.ko"
    else
        cp "$KMODDIR/kernel/$m.ko" "$TMP/ramdisk/modules/$base.ko"
    fi
done
cat >"$TMP/ramdisk/init" <<'EOF'
#!/bin/busybox sh
set -u
b=/bin/busybox
"$b" mkdir -p /dev /proc /sys /usr /hostetc /w /repo /etc /newroot
"$b" mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
"$b" mount -t proc proc /proc
"$b" ln -sf /proc/self/fd /dev/fd
"$b" mount -t sysfs sysfs /sys
for m in netfs 9pnet 9pnet_virtio 9p; do "$b" insmod "/modules/$m.ko" || echo "INSMOD_FAIL $m"; done
"$b" mount -t 9p -o version=9p2000.L,trans=virtio,access=any,ro hostusr /usr || echo "9P_USR_FAIL"
"$b" mount -t 9p -o version=9p2000.L,trans=virtio,access=any,ro hostetc /hostetc || echo "9P_ETC_FAIL"
"$b" mount -t 9p -o version=9p2000.L,trans=virtio,access=any,ro hostrepo /repo || echo "9P_REPO_FAIL"
"$b" mount -t 9p -o version=9p2000.L,trans=virtio,access=any hostw /w || echo "9P_W_FAIL"
"$b" ln -sf /usr/lib /lib64
"$b" ln -sf /usr/lib /lib
"$b" mkdir -p /newroot/bin
"$b" cp /bin/busybox /newroot/bin/busybox
# Real btrfs root so mkinitcpio autodetect sees btrfs like the
# physical host (initramfs rootfs would break fsck autodetect).
i=0
while [ ! -b /dev/vda ] && [ $i -lt 50 ]; do "$b" sleep 1; i=$((i+1)); done
/usr/bin/mkfs.btrfs -f /dev/vda >/dev/null 2>&1 || echo "MKFS_BTRFS_FAIL"
"$b" mount -t btrfs /dev/vda /newroot || echo "BTRFS_MOUNT_FAIL"
"$b" mkdir -p /newroot/bin
"$b" cp /bin/busybox /newroot/bin/busybox
"$b" mkdir -p /newroot/usr /newroot/hostetc /newroot/w /newroot/repo /newroot/proc /newroot/sys /newroot/dev /newroot/etc /newroot/tmp
"$b" mount --bind /usr /newroot/usr || echo "BIND_USR_FAIL"
"$b" mount --bind /hostetc /newroot/hostetc || echo "BIND_ETC_FAIL"
"$b" mount --bind /w /newroot/w || echo "BIND_W_FAIL"
"$b" mount --bind /repo /newroot/repo || echo "BIND_REPO_FAIL"
"$b" cat >/newroot/init <<'EOF2'
#!/bin/busybox sh
set -u
b=/bin/busybox
"$b" mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
"$b" mount -t proc proc /proc
"$b" ln -sf /proc/self/fd /dev/fd
"$b" mount -t sysfs sysfs /sys
"$b" mkdir -p /run /mnt
"$b" cp -a /hostetc/. /etc/ 2>/dev/null
"$b" cp /w/etc/mkinitcpio.conf /etc/mkinitcpio.conf
"$b" rm -rf /etc/mkinitcpio.conf.d
"$b" mkdir -p /etc/mkinitcpio.conf.d
"$b" cp /w/etc/mkinitcpio.conf.d/*.conf /etc/mkinitcpio.conf.d/
"$b" mkdir -p /var/lib/sbctl/keys/db
"$b" cp /w/sbctl/keys/db/db.key /w/sbctl/keys/db/db.pem /var/lib/sbctl/keys/db/
"$b" ln -sf /usr/lib /lib64 2>/dev/null
"$b" ln -sf /usr/lib /lib 2>/dev/null
"$b" ln -sf /usr/bin/bash /bin/bash 2>/dev/null
"$b" mkdir -p /var/lib/omafaze-disk
"$b" mount -t tmpfs tmpfs /sys/firmware 2>/dev/null
"$b" mkdir -p /sys/firmware/efi/efivars
"$b" mount --bind /w/efivars /sys/firmware/efi/efivars || echo "EFIVARS_BIND_FAIL"
"$b" ls -la /sys/firmware/efi/efivars/
"$b" od -An -tx1 /sys/firmware/efi/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f 2>&1 | head -2
"$b" mount -t tmpfs tmpfs /sys/kernel 2>/dev/null
"$b" mkdir -p /sys/kernel/security
"$b" mount -t tmpfs tmpfs /sys/kernel/security || echo "SECURITY_TMPFS_FAIL"
"$b" mkdir -p /sys/kernel/security/tpm0
"$b" touch /sys/kernel/security/tpm0/binary_bios_measurements
"$b" mount --bind /w/eventlog.bin /sys/kernel/security/tpm0/binary_bios_measurements || echo "EVENTLOG_BIND_FAIL"
export PATH=/usr/bin:/bin
"$b" mkdir -p /tmp/esp
"$b" cp -a /w/esp/. /tmp/esp/
"$b" mkdir -p /etc/omafaze-disk /var/lib/omafaze-disk /var/lib/omafaze-g3-unlock-evidence-test/raw
"$b" cp /w/etc/omafaze-disk/cmdline /etc/omafaze-disk/cmdline
"$b" cp /w/evidence/raw/handoff.json /var/lib/omafaze-g3-unlock-evidence-test/raw/handoff.json
"$b" chown -R 0:0 /tmp/esp
"$b" chmod -R u+rwX /tmp/esp
# Embedded expectation: this guest embeds the host-installed
# binary (previous qualified package on this host), while the
# repo manifest pins the newly packaged binary. Pin explicitly
# to the installed bytes (env pin wins over manifest) - the
# production workflow installs the qualified package first so
# installed == manifest there.
export EXPECTED_EMBEDDED_DISK_SHA256=$(sha256sum /usr/bin/omafaze-disk | awk '{print $1}')
echo "EMBEDDED_PIN=$EXPECTED_EMBEDDED_DISK_SHA256"
echo "GUEST_PREP_START"
env ESP_DIR=/tmp/esp EFIVARS_DIR=/sys/firmware/efi/efivars OMAFAZE_ESP_PARTUUID=11111111-2222-3333-4444-555555555555 \
  ENROLLMENT_BUNDLE=/w/bundle OMAFAZE_EVENTLOG_BIN=/w/eventlog.bin \
  SIGNING_KEY=/var/lib/sbctl/keys/db/db.key SIGNING_CERT=/var/lib/sbctl/keys/db/db.pem \
  OMAFAZE_DISK_BIN=/usr/bin/omafaze-disk \
  EXPECTED_LOADER_CONF_SHA256=PLACEHOLDER_LOADER_SHA \
  OUT_DIR=/tmp/prep-out \
  bash /repo/scripts/g3-prepare-production-candidate.sh
echo "PREP_RC=$?"
"$b" cp /tmp/prep-out/state/pending-candidate/candidate.efi /w/candidate.efi 2>/dev/null
echo "GUEST_VERIFY_START"
env CANDIDATE_DIR=/tmp/prep-out/state/pending-candidate \
  ENROLLMENT_BUNDLE=/w/bundle ESP_DIR=/tmp/esp EFIVARS_DIR=/sys/firmware/efi/efivars \
  SIGNING_CERT=/var/lib/sbctl/keys/db/db.pem \
  OMAFAZE_EVENTLOG_BIN=/w/eventlog.bin \
  OMAFAZE_DISK_BIN=/usr/bin/omafaze-disk \
  EXPECTED_LOADER_CONF_SHA256=PLACEHOLDER_LOADER_SHA \
  OUT_DIR=/tmp/verify-out \
  bash /repo/scripts/g3-verify-candidate.sh
echo "VERIFY_RC=$?"
env CANDIDATE_DIR=/tmp/prep-out/state/pending-candidate \
  ENROLLMENT_BUNDLE=/w/bundle ESP_DIR=/tmp/esp EFIVARS_DIR=/sys/firmware/efi/efivars \
  SIGNING_CERT=/var/lib/sbctl/keys/db/db.pem \
  OMAFAZE_EVENTLOG_BIN=/w/eventlog.bin \
  OMAFAZE_DISK_BIN=/usr/bin/omafaze-disk \
  EXPECTED_LOADER_CONF_SHA256=PLACEHOLDER_LOADER_SHA \
  EXPECTED_EMBEDDED_DISK_SHA256=0000000000000000000000000000000000000000000000000000000000000000 \
  OUT_DIR=/tmp/verify-out-badpin \
  bash /repo/scripts/g3-verify-candidate.sh
echo "VERIFY_BADPIN_RC=$?"
"$b" poweroff -f
EOF2
"$b" chmod +x /newroot/init
exec "$b" switch_root /newroot /init
EOF
LOADER_SHA=$(sha256sum -- "$W/esp/loader/loader.conf" | awk '{print $1}')
sed -i "s/PLACEHOLDER_LOADER_SHA/$LOADER_SHA/g" "$TMP/ramdisk/init"
chmod +x "$TMP/ramdisk/init"
(cd "$TMP/ramdisk" && find . -print0 | cpio --null --owner 0:0 -o -H newc) >"$TMP/guest-initrd.cpio" 2>/dev/null

echo "== booting guest (real mkinitcpio build inside) =="
truncate -s 3G "$TMP/rootfs.img"
LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
timeout 1500 "$QEMU_BIN" \
    -L "$TOOLS_ROOT/usr/share/qemu" \
    -machine q35,smm=on,accel=tcg \
    -m 3072 -nodefaults -display none -nic none -monitor none \
    -serial "file:$TMP/serial.log" -no-reboot \
    -drive "if=virtio,format=raw,file=$TMP/rootfs.img" \
    -kernel "$KMODDIR/vmlinuz" -initrd "$TMP/guest-initrd.cpio" \
    -append "console=ttyS0 panic=-1" \
    -virtfs local,path=/usr,mount_tag=hostusr,security_model=mapped-xattr,readonly=on \
    -virtfs local,path=/etc,mount_tag=hostetc,security_model=mapped-xattr,readonly=on \
    -virtfs local,path="$ROOT",mount_tag=hostrepo,security_model=mapped-xattr,readonly=on \
    -virtfs local,path="$W",mount_tag=hostw,security_model=mapped-xattr \
    -device virtio-9p-pci,fsdev=hostusr,mount_tag=hostusr \
    -device virtio-9p-pci,fsdev=hostetc,mount_tag=hostetc \
    -device virtio-9p-pci,fsdev=hostrepo,mount_tag=hostrepo \
    -device virtio-9p-pci,fsdev=hostw,mount_tag=hostw \
    >/dev/null 2>"$TMP/qemu.err"; rc=$?
t "guest powered off (qemu rc=$rc)" test "$rc" -eq 0
grep -q "PREP_RC=0" "$TMP/serial.log"; t "real prep rc=0 in guest" test $? -eq 0
grep -q "G3_CANDIDATE_PREPARED" "$TMP/serial.log"; t "candidate prepared verdict" test $? -eq 0
grep -q "built initrd hook inspection.*PASS" "$TMP/serial.log"; t "prep initrd inspection PASS" test $? -eq 0
grep -q "VERIFY_RC=0" "$TMP/serial.log"; t "real verify rc=0 in guest" test $? -eq 0
grep -q "G3_CANDIDATE_VERIFIED" "$TMP/serial.log"; t "candidate verified verdict" test $? -eq 0
grep -qE "VERIFY_BADPIN_RC=[1-9]" "$TMP/serial.log"; t "wrong embedded-disk pin refused (provenance)" test $? -eq 0

CAND="$W/candidate.efi"
t "candidate exists on shared workdir" test -s "$CAND"
python3 - "$ROOT/scripts/predict-physical-uki-pcr.py" "$CAND" "$TMP/cand-initrd.img" <<'PYEOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
data = open(sys.argv[2], "rb").read()
secs, _ = m.pe_sections(data)
vs, rs, rp = secs[b".initrd"]
open(sys.argv[3], "wb").write(data[rp:rp + vs])
print("initrd bytes:", vs)
PYEOF
lsinitcpio "$TMP/cand-initrd.img" >"$TMP/cand-listing.txt" 2>/dev/null
t "lsinitcpio listing of real initrd" test $? -eq 0
grep -qE '(^|/)hooks/omafaze-disk$' "$TMP/cand-listing.txt"; t "omafaze-disk hook embedded (real mkinitcpio)" test $? -eq 0
for bad in encrypt sd-encrypt tpm-unlock; do
    if grep -qE "(^|/)hooks/$bad$" "$TMP/cand-listing.txt"; then
        echo "FAIL hooks/$bad embedded"; FAIL=1
    else
        echo "PASS hooks/$bad absent"
    fi
done
# Runtime order comes from the embedded mkinitcpio config HOOKS
# list (lsinitcpio listings are sorted); check after extraction below.
grep -qE '(^|/)hooks/resume$' "$TMP/cand-listing.txt"; t "resume hook preserved" test $? -eq 0
grep -qE '(^|/)hooks/omarchy-splash$' "$TMP/cand-listing.txt"; t "splash hook preserved" test $? -eq 0
for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    grep -q "etc/omafaze-disk/enrollment/$f" "$TMP/cand-listing.txt"
    t "enrollment embedded: $f" test $? -eq 0
done
# Segment-aware exactly-once enumeration of the REAL mkinitcpio
# candidate initrd (lsinitcpio listing above cannot surface
# cross-segment duplicates). Regression for the physical
# Duplicate-sealed.priv failure: install-hook copy in the zstd
# main segment plus a sync-appended copy must never recur.
python3 "$ROOT/scripts/enumerate-enrollment.py" "$TMP/cand-initrd.img" \
    >"$TMP/cand-enumeration.txt" 2>&1; rc=$?
t "real candidate enrollment exactly-once enumeration (rc=$rc)" test "$rc" -eq 0
grep -q "ENROLLMENT_ENUMERATION_OK" "$TMP/cand-enumeration.txt"
t "real candidate enumeration verdict OK" test $? -eq 0
cp "$TMP/cand-initrd.img" "$TMP/cand-dup.img"
mkdir -p "$TMP/dup-enroll/etc/omafaze-disk/enrollment"
for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    cp "$W/bundle/$f" "$TMP/dup-enroll/etc/omafaze-disk/enrollment/$f"
done
(cd "$TMP/dup-enroll" && find . -print0 | cpio --null --owner 0:0 -o -H newc) >>"$TMP/cand-dup.img" 2>/dev/null
python3 "$ROOT/scripts/enumerate-enrollment.py" "$TMP/cand-dup.img" \
    >"$TMP/cand-dup-enumeration.txt" 2>&1; rc=$?
t "appended duplicate enrollment rejected (rc=$rc)" test "$rc" -ne 0
grep -q "ENROLLMENT_ENUMERATION_BAD" "$TMP/cand-dup-enumeration.txt"
t "appended duplicate enumeration verdict BAD" test $? -eq 0
mkdir -p "$TMP/extract"
(cd "$TMP/extract" && lsinitcpio -x "$TMP/cand-initrd.img") >/dev/null 2>&1
if [[ -s $TMP/extract/config ]]; then
    _hook_lists=$(grep -E '^(EARLYHOOKS|HOOKS|LATEHOOKS|CLEANUPHOOKS|EMERGENCYHOOKS)=' "$TMP/extract/config" || true)
    _runtime_hooks=$(printf '%s\n' "$_hook_lists" | awk -F'"' '/^HOOKS=/{print $2}')
    echo "embedded runtime HOOKS: $_runtime_hooks"
    t "omafaze-disk in runtime HOOKS" grep -qw "omafaze-disk" <<<"$_runtime_hooks"
    for bad in encrypt sd-encrypt tpm-unlock; do
        if printf '%s' "$_hook_lists" | grep -qw "$bad"; then
            echo "FAIL runtime lists contain $bad"; FAIL=1
        else
            echo "PASS runtime lists lack $bad"
        fi
    done
else
    echo "FAIL embedded config missing in real initrd"; FAIL=1
fi
if [[ -x /usr/bin/omafaze-disk && -s $TMP/extract/usr/bin/omafaze-disk ]]; then
    t "embedded binary provenance == installed" test "$(sha256sum -- "$TMP/extract/usr/bin/omafaze-disk" | awk '{print $1}')" = "$(sha256sum -- /usr/bin/omafaze-disk | awk '{print $1}')"
else
    echo "SKIP binary provenance compare"
fi

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 REAL E2E TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
