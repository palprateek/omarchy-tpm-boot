#!/usr/bin/env bash
# Full isolated enrolled-boot test (OVMF profile, real runtime hook).
#
#   provision issuer (swtpm) -> enroll disposable LUKS volume ->
#   real mkinitcpio BusyBox initramfs (production shell hook,
#   exactly-once enrollment) -> signed candidate UKI ->
#   OVMF recovery boot (Secure Boot key enrollment + real event
#   log capture) -> OVMF prospective tuples -> production bundle
#   (builder) + Rust validate gate -> protected stage ->
#   busybox-guest protected transition -> OVMF candidate boot
#   (actual shell hook -> early-unlock binary -> TPM unseal via
#   /dev/tpmrm0 -> LUKS activation -> Btrfs switch-root ->
#   trusted handoff + exact closed PCR11) -> in-guest protected
#   finalization -> second OVMF boot unattended.
# Firmware profile is OVMF (the Insyde firmware model cannot be
# emulated in QEMU); the Insyde prospective model is covered by
# physical calibration + fixture suites. TPM transport in the
# OVMF guest is the real MMIO device (tpm-tis + swtpm emulator
# backend on the ctrl socket, as in test-secure-boot-guest.sh).
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

TOOLS_ROOT="${OMAFAZE_GUEST_TOOLS3:-$ROOT/target/test-tmp/guest-tools3/root}"
QEMU_BIN="${QEMU_BIN:-$TOOLS_ROOT/usr/bin/qemu-system-x86_64}"
BUSYBOX_BIN="${BUSYBOX_BIN:-$ROOT/target/test-tmp/busybox-pkg/usr/bin/busybox}"
SWTPM_BIN="$ROOT/target/test-tmp/verified-tools2/usr/bin/swtpm"
MTOOLS_BIN="$TOOLS_ROOT/usr/bin"
FW_DIR="$TOOLS_ROOT/usr/share/edk2/x64"
skip() { echo "SKIP enrolled-boot: $*"; exit 0; }
[[ -x $QEMU_BIN ]] || skip "qemu missing at $QEMU_BIN"
[[ -x $BUSYBOX_BIN ]] || skip "busybox missing at $BUSYBOX_BIN"
[[ -x $SWTPM_BIN ]] || skip "swtpm missing at $SWTPM_BIN"
[[ -f $FW_DIR/OVMF_CODE.secboot.4m.fd && -f $FW_DIR/OVMF_VARS.4m.fd ]] || skip "OVMF secboot firmware missing"
for t in ukify sbsign sbverify openssl cpio python3 zstd mkinitcpio cryptsetup mkfs.fat mkfs.btrfs tpm2_createprimary tpm2_evictcontrol tpm2_readpublic tpm2_create tpm2_nvread tpm2_nvdefine tpm2_nvreadpublic tpm2_flushcontext bwrap; do
    command -v "$t" >/dev/null 2>&1 || skip "host tool missing: $t"
done
[[ -x $MTOOLS_BIN/mcopy && -x $MTOOLS_BIN/mmd ]] || skip "mtools missing in guest-tools"
KVER=""
for d in $(ls -d /usr/lib/modules/*/ 2>/dev/null | sort -V); do
    [[ $(cat "$d/pkgbase" 2>/dev/null) == "linux-omarchy" ]] && KVER=$(basename "$d")
done
[[ -n $KVER && -f /usr/lib/modules/$KVER/vmlinuz ]] || skip "no linux-omarchy kernel"
KMODDIR="/usr/lib/modules/$KVER"

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-enrolled-boot.XXXXXXXX")
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }
W="$TMP/work"
mkdir -p "$W/esp/EFI/Linux" "$W/esp/EFI/systemd" "$W/esp/loader/credentials" \
    "$W/g2" "$W/issuer" "$W/drill" "$W/enrollbundle" \
    "$W/prepout/state/pending-candidate" "$W/prepout/state/keys" \
    "$W/varlib/issuer" "$W/varlib/active" "$W/tiny" "$W/results" "$W/modules"
printf 'structure_match=yes\ndrill_attested=yes\n' >"$W/drill/manifest.txt"
printf 'x' >"$W/tiny/x"
(cd "$W/tiny" && find . -print0 | cpio --null --owner 0:0 -o -H newc) >"$W/tiny.cpio" 2>/dev/null
export MTOOLS_SKIP_CHECK=1
mcopy() { LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" "$MTOOLS_BIN/mcopy" "$@"; }
mmd() { LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" "$MTOOLS_BIN/mmd" "$@"; }
mdir() { LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" "$MTOOLS_BIN/mdir" "$@"; }

# --- fixture keys: db (UKI signing + Secure Boot db), approval signer ---
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/db.key" -out "$W/db.crt" \
    -days 2 -subj "/CN=G3-EnrolledBoot-DB" >/dev/null 2>&1 || { echo "FAIL db keygen"; exit 1; }
for v in PK KEK; do
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/$v.key" -out "$W/$v.crt" \
        -days 2 -subj "/CN=G3-EnrolledBoot-$v" >/dev/null 2>&1 || { echo "FAIL $v keygen"; exit 1; }
done
openssl genrsa -out "$W/signer.pem" 2048 >/dev/null 2>&1 || { echo "FAIL signer keygen"; exit 1; }
openssl x509 -in "$W/db.crt" -outform DER -out "$W/db.der" >/dev/null 2>&1
python3 "$ROOT/scripts/g2-approval-signer.py" name --pem "$W/signer.pem" \
    | grep '^name_digest_hex=' | cut -d= -f2 >"$W/approval-name.hex"
cp /usr/lib/systemd/boot/efi/systemd-bootx64.efi "$W/systemd-boot.efi"
sbsign --key "$W/db.key" --cert "$W/db.crt" --output "$W/systemd-boot-signed.efi" "$W/systemd-boot.efi" >/dev/null 2>&1 \
    || { echo "FAIL sign systemd-boot"; exit 1; }
cp "$W/systemd-boot-signed.efi" "$W/esp/EFI/systemd/systemd-bootx64.efi"
cp "$W/systemd-boot-signed.efi" "$W/prepout/state/pending-candidate/target-loader.efi"

# --- GPT ESP image with fixed PARTUUID ---
ESP_PARTUUID="11111111-2222-3333-4444-555555555555"
python3 - "$W/esp.img" "$ESP_PARTUUID" <<'PYEOF' || { echo "FAIL GPT esp image"; exit 1; }
import struct, sys, uuid, zlib
path, partuuid = sys.argv[1], sys.argv[2]
# 2 GiB sparse: recovery + generation copy + candidate UKIs plus
# state.tar/results.tar (each carries both UKIs, ~163 MiB) must fit
# simultaneously during the in-boot transition.
SIZE = 2 * 1024 * 1024 * 1024
SECT = 512
FIRST = 2048
with open(path, "wb") as f:
    f.truncate(SIZE)
    f.seek(446)
    f.write(bytes([0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF]) + struct.pack("<II", 1, min(SIZE // SECT - 1, 0xFFFFFFFF)))
    f.seek(510); f.write(b"\x55\xaa")
    guid = lambda u: u.bytes_le
    total_sect = SIZE // SECT
    last_usable = total_sect - 34
    entry = (
        guid(uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")) +
        guid(uuid.UUID(partuuid)) +
        struct.pack("<QQQ", FIRST, last_usable, 0) +
        "omafaze-esp".encode("utf-16-le").ljust(72, b"\0"))
    entries = entry.ljust(128 * 128, b"\0")
    ent_crc = zlib.crc32(entries)
    hdr = bytearray(512)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<I", hdr, 8, 0x00010000)
    struct.pack_into("<I", hdr, 12, 92)
    struct.pack_into("<Q", hdr, 24, 1)
    struct.pack_into("<Q", hdr, 32, total_sect - 1)
    struct.pack_into("<Q", hdr, 40, 34)
    struct.pack_into("<Q", hdr, 48, last_usable)
    hdr[56:72] = guid(uuid.UUID("22222222-3333-4444-5555-666666666666"))
    struct.pack_into("<Q", hdr, 72, 2)
    struct.pack_into("<I", hdr, 80, 128)
    struct.pack_into("<I", hdr, 84, 128)
    struct.pack_into("<I", hdr, 88, ent_crc)
    struct.pack_into("<I", hdr, 16, zlib.crc32(bytes(hdr[:92])))
    f.seek(512); f.write(bytes(hdr))
    f.seek(2 * SECT); f.write(entries)
    f.seek((total_sect - 33) * SECT); f.write(entries)
    bhdr = bytearray(hdr)
    struct.pack_into("<Q", bhdr, 24, total_sect - 1)
    struct.pack_into("<Q", bhdr, 32, 1)
    struct.pack_into("<Q", bhdr, 72, total_sect - 33)
    struct.pack_into("<I", bhdr, 16, 0)
    struct.pack_into("<I", bhdr, 16, zlib.crc32(bytes(bhdr[:92])))
    f.seek((total_sect - 1) * SECT); f.write(bytes(bhdr))
print("gpt esp image written")
PYEOF
mkfs.fat -F 32 --offset=2048 -S 512 "$W/esp.img" >/dev/null 2>&1 \
    || { echo "FAIL mkfs.fat offset"; exit 1; }
ESP_OFF=@@1048576
esp_mkdir() { for d in "$@"; do mmd -i "$W/esp.img$ESP_OFF" "::$d" >/dev/null 2>&1 || true; done; }
esp_mkdir /EFI /EFI/BOOT /EFI/Linux /EFI/systemd /loader /loader/keys /loader/keys/auto /loader/credentials /approval
mcopy -i "$W/esp.img$ESP_OFF" "$W/systemd-boot-signed.efi" ::/EFI/BOOT/BOOTX64.EFI >/dev/null 2>&1 \
    || { echo "FAIL populate ESP boot"; exit 1; }
mcopy -i "$W/esp.img$ESP_OFF" "$W/systemd-boot-signed.efi" ::/EFI/systemd/systemd-bootx64.efi >/dev/null 2>&1
for v in PK KEK db; do
    LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" "$TOOLS_ROOT/usr/bin/cert-to-efi-sig-list" \
        -g 11111111-2222-3333-4444-555555555555 "$W/$v.crt" "$W/$v.esl" >/dev/null 2>&1 \
        || { echo "FAIL cert-to-efi-sig-list $v"; exit 1; }
done
# Sign the enrollment updates with the proper chain (PK signs KEK,
# KEK signs db); unsigned lists are rejected by firmware.
LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" "$TOOLS_ROOT/usr/bin/sign-efi-sig-list" -k "$W/PK.key" -c "$W/PK.crt" PK "$W/PK.esl" "$W/PK.auth" >/dev/null 2>&1 || { echo "FAIL sign PK.auth"; exit 1; }
LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" "$TOOLS_ROOT/usr/bin/sign-efi-sig-list" -k "$W/PK.key" -c "$W/PK.crt" KEK "$W/KEK.esl" "$W/KEK.auth" >/dev/null 2>&1 || { echo "FAIL sign KEK.auth"; exit 1; }
LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" "$TOOLS_ROOT/usr/bin/sign-efi-sig-list" -k "$W/KEK.key" -c "$W/KEK.crt" db "$W/db.esl" "$W/db.auth" >/dev/null 2>&1 || { echo "FAIL sign db.auth"; exit 1; }
for v in PK KEK db; do
    mcopy -i "$W/esp.img$ESP_OFF" "$W/$v.auth" "::/loader/keys/auto/$v.auth" >/dev/null 2>&1
done
printf 'default omafaze-recovery.efi\ntimeout 0\nsecure-boot-enroll force\neditor no\n' >"$W/esp/loader/loader.conf"
mcopy -i "$W/esp.img$ESP_OFF" "$W/esp/loader/loader.conf" ::/loader/loader.conf >/dev/null 2>&1
# Synthetic global credentials representative of the physical
# Omarchy ESP (names/sizes mirror the observed files; contents are
# deterministic synthetic bytes, never physical credential data).
# systemd-stub packs these into PCR 12 at every boot, so they must
# exist before the first OVMF recovery boot (event-log capture).
mkdir -p "$W/creds-src"
python3 - "$W/creds-src" <<'PYEOF'
import os, sys
d = sys.argv[1]
for name, size in [
    ("pcrlock.omafaze-prototype.cred", 2087),
    ("omarchy-splash.cred", 67),
    ("nvpcr-anchor.0123456789abcdef0123456789abcdef.cred", 6072),
]:
    data = bytes(((i * 31 + 17) & 0xFF) for i in range(size))
    open(os.path.join(d, name), "wb").write(data)
PYEOF
for _cf in "$W/creds-src"/*.cred; do
    mcopy -i "$W/esp.img$ESP_OFF" -o "$_cf" "::/loader/credentials/$(basename "$_cf")" >/dev/null 2>&1 \
        || { echo "FAIL synthetic credential ESP copy: $_cf"; exit 1; }
    cp -- "$_cf" "$W/esp/loader/credentials/$(basename "$_cf")"
done
echo "synthetic global credentials populated on ESP (3 files)"

# --- coordinator + disk binaries: source builds by default, or
# exact packaged artifacts when OMAFAZE_ARTIFACT_DIR names an
# extracted production package tree (qualification mode). In
# artifact mode no cargo build is substituted for the packaged
# executables: the guest runs the packaged bytes verbatim.
ARTIFACT_DIR="${OMAFAZE_ARTIFACT_DIR:-}"
if [[ -n $ARTIFACT_DIR ]]; then
    DISK_BIN="$ARTIFACT_DIR/usr/bin/omafaze-disk"
    COORD_SRC="$ARTIFACT_DIR/usr/bin/omafaze-coordinator"
    SYNC_SRC="$ARTIFACT_DIR/usr/bin/omafaze-omarchy-sync"
    HOOK_SRC="$ARTIFACT_DIR/etc/initcpio/hooks/omafaze-disk"
    INSTALL_SRC="$ARTIFACT_DIR/etc/initcpio/install/omafaze-disk"
    for _af in "$DISK_BIN" "$COORD_SRC" "$SYNC_SRC" "$HOOK_SRC" "$INSTALL_SRC"; do
        [[ -s $_af && -x $_af || $_af == *hooks* || $_af == *install* ]] \
            || { echo "FAIL packaged artifact missing: $_af"; exit 1; }
        [[ -s $_af ]] || { echo "FAIL packaged artifact missing: $_af"; exit 1; }
    done
    sha256sum -- "$DISK_BIN" "$COORD_SRC" "$SYNC_SRC" "$HOOK_SRC" "$INSTALL_SRC" \
        | tee "$TMP/artifact-hashes.txt" >/dev/null
    while read -r _h _f; do echo "PASS packaged artifact sha256 $_f $_h"; done <"$TMP/artifact-hashes.txt"
    cmp -s "$SYNC_SRC" "$ROOT/integrations/omarchy/omafaze-omarchy-sync" \
        && echo "PASS packaged sync identical to repo sync (fixture sync path == packaged bytes)" \
        || { echo "FAIL packaged sync differs from repo sync"; exit 1; }
    cmp -s "$HOOK_SRC" "$ROOT/integrations/omarchy/mkinitcpio-hook-omafaze-disk" \
        && echo "PASS packaged hook identical to repo hook" \
        || echo "NOTE packaged hook differs from repo hook (using packaged)"
    cmp -s "$INSTALL_SRC" "$ROOT/integrations/omarchy/mkinitcpio-install-omafaze-disk" \
        && echo "PASS packaged install hook identical to repo install hook" \
        || echo "NOTE packaged install hook differs from repo install hook (using packaged)"
    export EXPECTED_EMBEDDED_DISK_SHA256="$(sha256sum -- "$DISK_BIN" | awk '{print $1}')"
    # Production command isolation checks on the packaged
    # executables (mirrors PKGBUILD check()): fixture/debug
    # commands must not leak into the release coordinator, and
    # the disk binary must expose early-unlock + rollout-status.
    # NOTE: the packaged coordinator intentionally refuses the
    # disposable fixture environment (production host gate), so
    # fixture orchestration below uses the same-source debug
    # harness build; the packaged coordinator is qualified via
    # these isolation checks + a validate-bundle attempt after
    # assembly (documented limitation, not a silent substitution
    # for the disk binary, which IS used verbatim everywhere).
    _pkg_coord_help=$("$COORD_SRC" --help 2>&1) || { echo "FAIL packaged coordinator --help"; exit 1; }
    for _want in create-production-signer-keys provision-production-issuer create-production-storage-parent enroll-production reconcile-protected stage validate-bundle reconcile clear-complete; do
        grep -q "$_want" <<<"$_pkg_coord_help" || { echo "FAIL packaged coordinator lacks command: $_want"; exit 1; }
    done
    if grep -qE 'sign-writer-digest|provision-fixture-simulator|create-disposable-writer|provision-disposable-issuer|physical-(preflight|provision|extend|reconcile|delete)' <<<"$_pkg_coord_help"; then
        echo "FAIL fixture commands leaked into packaged coordinator"; exit 1
    fi
    grep -q 'early-unlock' <<<"$_pkg_coord_help" && { echo "FAIL initramfs command leaked into packaged coordinator"; exit 1; }
    _pkg_disk_help=$("$DISK_BIN" --help 2>&1) || { echo "FAIL packaged disk --help"; exit 1; }
    grep -q 'early-unlock' <<<"$_pkg_disk_help" && grep -q 'rollout-status' <<<"$_pkg_disk_help" \
        && echo "PASS packaged command isolation (coordinator surface clean; disk exposes early-unlock)" \
        || { echo "FAIL packaged disk help surface"; exit 1; }
    echo "ARTIFACT_MODE dir=$ARTIFACT_DIR disk_bin=$DISK_BIN coordinator_packaged=$COORD_SRC (fixture orchestration uses debug harness coordinator; see NOTE)"
else
    # Release disk binary from current source: used for prospective
    # tuples and bind-mounted over /usr/bin/omafaze-disk inside the
    # mkinitcpio sandbox so the embedded early-unlock binary is the
    # code under test (not whatever happens to be installed).
    cargo build --locked --offline --release --features initramfs \
        --bin omafaze-disk >"$TMP/disk-build.log" 2>&1 \
        || { echo "FAIL release disk build"; tail -15 "$TMP/disk-build.log"; exit 1; }
    DISK_BIN="$ROOT/target/release/omafaze-disk"
    HOOK_SRC="$ROOT/integrations/omarchy/mkinitcpio-hook-omafaze-disk"
    INSTALL_SRC="$ROOT/integrations/omarchy/mkinitcpio-install-omafaze-disk"
fi
# Fixture orchestration coordinator: same-source debug harness
# build in BOTH modes (the packaged release coordinator refuses
# the disposable fixture environment by design; see above).
COORD="$ROOT/target/debug/omafaze-coordinator"
CARGO_PROFILE_DEV_OPT_LEVEL=3 cargo build --locked --offline \
    --features production-issuer,isolated-production-test,tss-esapi \
    --bin omafaze-coordinator >"$TMP/coord-build.log" 2>&1 \
    || { echo "FAIL coordinator build"; tail -15 "$TMP/coord-build.log"; exit 1; }
cp -- "$COORD" "$W/coord-dbg"; chmod +x "$W/coord-dbg"

# --- swtpm: unix data socket (host tools) + unix ctrl socket
# (QEMU emulator backend; fd-passing requires the ctrl channel) ---
mkdir -p "$W/swtpm-state"
TPM_PORT="unix"
SWTPM_LIB="$ROOT/target/test-tmp/verified-tools2/usr/lib:$ROOT/target/test-tmp/verified-tools2/usr/lib/swtpm"
start_swtpm() {
    # swtpm exits when its ctrl client (QEMU) disconnects; restart
    # it (same state dir: NV persists, volatile PCRs reset) before
    # every guest boot and host-tool phase that needs the TPM.
    # Mode "qemu": ctrl socket only -- QEMU's emulator backend
    # passes its data fd over the ctrl channel (CMD_SET_DATAFD),
    # which requires no pre-existing data server. Mode "host"
    # (default): data + ctrl unix sockets for tpm2-tools/coordinator.
    local _mode="${1:-host}"
    kill "$SWTPM_PID" 2>/dev/null || true
    sleep 1
    local _server_args=()
    if [[ $_mode == "host" ]]; then
        _server_args=(--server "type=unixio,path=$W/tpm.sock,mode=0600")
    fi
    setsid env LD_LIBRARY_PATH="$SWTPM_LIB" "$SWTPM_BIN" socket --tpm2 \
        --tpmstate "dir=$W/swtpm-state" \
        "${_server_args[@]}" \
        --ctrl "type=unixio,path=$W/tpm.sock.ctrl,mode=0600" \
        --flags not-need-init,startup-clear >>"$W/swtpm.log" 2>&1 < /dev/null &
    SWTPM_PID=$!
    sleep 2
}
SWTPM_PID=""
start_swtpm
kill -0 "$SWTPM_PID" 2>/dev/null || { echo "SKIP enrolled-boot: swtpm failed"; exit 0; }
trap 'rc=$?; kill "$SWTPM_PID" 2>/dev/null; if [[ $FAIL -eq 0 && $rc -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
export TCTI_TCP="swtpm:path=$W/tpm.sock"
export TPM2TOOLS_TCTI="$TCTI_TCP"
echo "$TPM_PORT" >"$W/tpm-port.txt"

echo "== provision issuer + storage parent (bwrap) =="
mkdir -p "$W/fake-sys"; printf 'QEMU\n' >"$W/fake-sys/sys_vendor"
cat >"$W/keys-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
export OMAFAZE_PRODUCTION_PROVISION=YES-PROVISION-PRODUCTION-ISSUER
export OMAFAZE_ISOLATED_PRODUCTION_TEST=YES-ISOLATED-PRODUCTION-TEST
export GATE7_BACKUP_VERIFIED_DIR=/drill
export OMAFAZE_TEST_TCTI="$TCTI_TCP"
/coord-dbg create-production-signer-keys --issuer-dir /issuer \
    --writer-handle 2164261185 --delete-handle 2164261186
/coord-dbg create-production-storage-parent --issuer-dir /issuer --handle 2164261187
EOF
chmod +x "$W/keys-inner.sh"
bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --bind "$W/fake-sys/sys_vendor" /sys/class/dmi/id/sys_vendor \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp \
    --bind "$W/issuer" /issuer --bind "$W/drill" /drill --bind "$W" /w \
    --ro-bind "$W/coord-dbg" /coord-dbg \
    --setenv PATH /usr/bin:/bin --setenv TCTI_TCP "swtpm:path=/w/tpm.sock" \
    /usr/bin/bash /w/keys-inner.sh >"$W/keys.log" 2>&1; rc=$?
t "create signer keys + storage parent (rc=$rc)" test "$rc" -eq 0
WRITER_NAME=$(grep -o 'name=[0-9a-f]\{64\}' "$W/keys.log" | head -1 | cut -d= -f2)
DELETE_NAME=$(grep -o 'name=[0-9a-f]\{64\}' "$W/keys.log" | sed -n 2p | cut -d= -f2)
STORAGE_NAME=$(grep -o 'name=[0-9a-f]\{64\}' "$W/keys.log" | sed -n 3p | cut -d= -f2)
[[ $WRITER_NAME =~ ^[0-9a-f]{64}$ && $DELETE_NAME =~ ^[0-9a-f]{64}$ ]] \
    || { echo "FAIL signer names"; cat "$W/keys.log"; FAIL=1; exit 1; }
echo "writer=$WRITER_NAME delete=$DELETE_NAME storage=${STORAGE_NAME:-<adopted>}"

python3 - "$W" "$WRITER_NAME" "$DELETE_NAME" <<'PYEOF' || { echo "FAIL template"; exit 1; }
import hashlib, json, sys
w, writer_hex, delete_hex = sys.argv[1:4]
writer = bytes.fromhex(writer_hex); deleter = bytes.fromhex(delete_hex)
approval = bytes.fromhex(open(f"{w}/approval-name.hex").read().strip())
def ref(d): return hashlib.sha256(f"omafaze-disk/production/{d}/v1".encode()).digest()
def policy(kind):
    return {"writer_signer": list(writer), "delete_signer": list(deleter),
            "genesis_ref": list(ref(f"{kind}-genesis")),
            "write_policy_ref": list(ref(f"{kind}-write")),
            "grant_ref": list(ref(f"{kind}-grant")),
            "delete_ref": list(ref(f"{kind}-delete"))}
tpl = {"anchor_index": 0x01500141, "witness_index": 0x01500142,
  "writer_handle": 0x81000141, "delete_handle": 0x81000142,
  "witness_policy": policy("witness"),
  "authorities": {"schema_version": 1, "approval_signer": list(approval),
    "unseal_policy_ref": list(hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()),
    "anchor_policy": policy("anchor"), "header_bytes": 16 * 1024 * 1024}}
json.dump(tpl, open(f"{w}/g2/production-template.json", "w"))
print("template written")
PYEOF
cat >"$W/provision-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
export OMAFAZE_PRODUCTION_PROVISION=YES-PROVISION-PRODUCTION-ISSUER
export OMAFAZE_ISOLATED_PRODUCTION_TEST=YES-ISOLATED-PRODUCTION-TEST
export GATE7_BACKUP_VERIFIED_DIR=/drill
export OMAFAZE_TEST_TCTI="$TCTI_TCP"
/coord-dbg provision-production-issuer --issuer-dir /issuer --enrollment /w/g2/production-template.json
_rc=$?; echo "provision rc=$_rc"; exit $_rc
EOF
chmod +x "$W/provision-inner.sh"
bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --bind "$W/fake-sys/sys_vendor" /sys/class/dmi/id/sys_vendor \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp \
    --bind "$W/issuer" /issuer --bind "$W/drill" /drill --bind "$W" /w \
    --ro-bind "$W/coord-dbg" /coord-dbg \
    --setenv PATH /usr/bin:/bin --setenv TCTI_TCP "swtpm:path=/w/tpm.sock" \
    /usr/bin/bash /w/provision-inner.sh >"$W/provision.log" 2>&1; rc=$?
t "provision-production-issuer (rc=$rc)" test "$rc" -eq 0

echo "== LUKS format + production enrollment (slot 3) =="
truncate -s 768M "$W/root.img"
printf 'test-recovery-passphrase' >"$W/pass.txt"
cryptsetup luksFormat --batch-mode --type luks2 --key-file "$W/pass.txt" \
    --label test "$W/root.img" >/dev/null 2>&1 || { echo "FAIL luksFormat"; exit 1; }
LUKS_UUID=$(cryptsetup luksUUID "$W/root.img")
echo "luks uuid=$LUKS_UUID"
python3 - "$ROOT" "$W/signer.pem" "$W/approval-signer.pub" <<'PYEOF' || { echo "FAIL approval pub"; exit 1; }
import importlib.util, sys
spec = importlib.util.spec_from_file_location("signer", f"{sys.argv[1]}/scripts/g2-approval-signer.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
open(sys.argv[3], "wb").write(m.marshal_public(m.pem_modulus(sys.argv[2])))
PYEOF
cat >"$W/enroll-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
export OMAFAZE_PRODUCTION_ENROLL=YES-ENROLL-PRODUCTION-ISSUER
export OMAFAZE_ISOLATED_PRODUCTION_TEST=YES-ISOLATED-PRODUCTION-TEST
export GATE7_BACKUP_VERIFIED_DIR=/drill
export OMAFAZE_TEST_TCTI="$TCTI_TCP"
/coord-dbg enroll-production --issuer-dir /issuer --luks-device /dev/root.img \
    --slot 3 --recovery-passphrase-file /w/pass.txt \
    --approval-pub /w/approval-signer.pub --out-dir /w/enrollbundle
_rc=$?; echo "enroll rc=$_rc"; exit $_rc
EOF
chmod +x "$W/enroll-inner.sh"
bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp \
    --bind "$W/issuer" /issuer --bind "$W/drill" /drill --bind "$W/root.img" /dev/root.img --bind "$W" /w \
    --ro-bind "$W/coord-dbg" /coord-dbg \
    --setenv PATH /usr/bin:/bin --setenv TCTI_TCP "swtpm:path=/w/tpm.sock" \
    /usr/bin/bash /w/enroll-inner.sh >"$W/enroll.log" 2>&1; rc=$?
t "enroll-production slot 3 (rc=$rc)" test "$rc" -eq 0
for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    [[ -s $W/enrollbundle/$f ]] || { echo "FAIL enrollment artifact $f missing"; cat "$W/enroll.log"; exit 1; }
done
python3 - "$W/enrollbundle/enrollment.json" <<'PYEOF'
import json, sys
p = sys.argv[1]; d = json.load(open(p))
_u = bytes(d["root_uuid"]).hex()
d["device"] = f"/dev/disk/by-uuid/{_u[:8]}-{_u[8:12]}-{_u[12:16]}-{_u[16:20]}-{_u[20:]}"
json.dump(d, open(p, "w"))
print("enrollment device canonicalized")
PYEOF
python3 - "$W" "$LUKS_UUID" <<'PYEOF'
import json, sys
w, uuid_hex = sys.argv[1:3]
raw = bytes.fromhex(uuid_hex.replace("-", ""))
json.dump({"slot": 3, "luks_device": f"{w}/root.img", "root_uuid": list(raw)},
          open(f"{w}/issuer/production-enroll-intent.json", "w"))
PYEOF

echo "== guest prep: populate plain recovery root + LUKS Btrfs @ rootfs =="
mkdir -p "$W/rootfs-enrolled/sbin" "$W/rootfs-recovery/sbin" "$W/modules"
cp -- "$BUSYBOX_BIN" "$W/rootfs-enrolled/bin-busybox" 2>/dev/null || true
mkdir -p "$W/rootfs-enrolled/bin"
cp -- "$BUSYBOX_BIN" "$W/rootfs-enrolled/bin/busybox"; chmod +x "$W/rootfs-enrolled/bin/busybox"
cat >"$W/rootfs-enrolled/sbin/init" <<'EOF'
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc 2>/dev/null
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null
/bin/busybox mount -t sysfs sysfs /sys 2>/dev/null
exec </dev/console >/dev/console 2>&1
echo "ENROLLED_ROOT_INIT_START"
mkdir -p /w /usr /esp
for m in netfs 9pnet 9pnet_virtio 9p failover net_failover virtio_net fat vfat; do
  [ -f "/modules/$m.ko" ] && /bin/busybox insmod "/modules/$m.ko" 2>/dev/null || true
done
/bin/busybox mount -t 9p -o version=9p2000.L,trans=virtio,access=any,rw hostw /w 2>/dev/null || echo "HOSTW_FAIL"
/bin/busybox mount -t 9p -o version=9p2000.L,trans=virtio,access=any,ro hostusr /usr 2>/dev/null || echo "HOSTUSR_FAIL"
ln -sf /usr/lib /lib64 2>/dev/null || true
# MMIO TPM device (/dev/tpmrm0): stage predecessor PCRs in-guest
# (guest boot may have reset volatile PCRs via TPM device init).
while read -r _pcr _dig; do
  /usr/bin/tpm2_pcrextend "${_pcr}:sha256=${_dig}" >/dev/null 2>&1 || echo "PCREXTEND_FAIL $_pcr"
done < /w/pcr-extends.txt
if [ -f /run/omafaze-disk/boot/handoff.json ]; then echo "HANDOFF_PRESENT"; else echo "HANDOFF_MISSING"; fi
/bin/busybox mkdir -p /esp
/bin/busybox mount -t vfat /dev/vda1 /esp 2>/dev/null || echo "ESP_MOUNT_FAIL"
sha256sum /run/omafaze-disk/boot/handoff.json > /esp/handoff.sha 2>/dev/null || true
cp /run/omafaze-disk/boot/handoff.json /esp/handoff.json 2>/dev/null || true
/usr/bin/tpm2_pcrread sha256:4,7,11,12 > /esp/pcrs-after-unlock.txt 2>/dev/null || /bin/busybox true
if [ -f /w/state.tar ]; then
  echo "FINALIZE_START"
  mkdir -p /var/lib/omafaze-disk
  tar -xf /w/state.tar -C /var/lib/omafaze-disk 2>/dev/null || echo "STATE_EXTRACT_FAIL"
  chmod 0700 /var/lib/omafaze-disk /var/lib/omafaze-disk/issuer /var/lib/omafaze-disk/active 2>/dev/null || true
  chown 0:0 / /var /var/lib /run 2>/dev/null || true
  chown -R 0:0 /var/lib/omafaze-disk 2>/dev/null || true
  mkdir -p /run/omafaze-disk; chmod 0700 /run /run/omafaze-disk 2>/dev/null || true
  echo "FINALIZE_DIRS:"
  ls -ld /var /var/lib /var/lib/omafaze-disk /var/lib/omafaze-disk/issuer /var/lib/omafaze-disk/active /run /run/omafaze-disk
  stat -c '%u %a %n' / /var /var/lib /var/lib/omafaze-disk /var/lib/omafaze-disk/issuer /var/lib/omafaze-disk/active /run /run/omafaze-disk 2>&1
  stat -c '%d %i %n' /esp /esp/approval /esp/EFI/Linux 2>&1
  id
  export RUST_BACKTRACE=1
  chmod +x /w/coord-dbg
  export OMAFAZE_ISOLATED_PRODUCTION_TEST=YES-ISOLATED-PRODUCTION-TEST
  unset OMAFAZE_TEST_TCTI TPM2TOOLS_TCTI
  timeout 600 /w/coord-dbg reconcile-protected --intent /var/lib/omafaze-disk/active/intent.json \
    --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval
  echo "FINALIZE_RC=$?"
  timeout 180 /w/coord-dbg clear-complete \
    --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval
  echo "CLEAR_RC=$?"
  mkdir -p /w/results-final
  cp /var/lib/omafaze-disk/issuer/issuer-attempt.json /w/results-final/ 2>/dev/null || true
  mv /w/state.tar /w/state-finalized.tar 2>/dev/null || true
  echo "FINALIZE_DONE"
fi
echo "ENROLLED_ROOT_INIT_DONE"
/bin/busybox poweroff -f
EOF
chmod +x "$W/rootfs-enrolled/sbin/init"
cat >"$W/rootfs-recovery/sbin/init" <<'EOF'
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc 2>/dev/null
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null
# NOTE: do not remount sysfs here: mkinitcpio's switch_root moved
# the sysfs mount (with efivars already mounted beneath it) into
# the real root; a fresh sysfs mount would shadow efivars.
exec </dev/console >/dev/console 2>&1
echo "RECOVERY_INIT_START"
mkdir -p /esp /sys/kernel/security
for m in fat vfat; do [ -f "/modules/$m.ko" ] && /bin/busybox insmod "/modules/$m.ko" 2>&1 || echo "INSMOD_FAIL $m"; done
/bin/busybox mount -t securityfs securityfs /sys/kernel/security 2>/dev/null || echo "SECFS_FAIL"
/bin/busybox mount -t vfat /dev/vda1 /esp 2>/dev/null || echo "ESP_MOUNT_FAIL"
cp /sys/kernel/security/tpm0/binary_bios_measurements /esp/eventlog.bin 2>/dev/null || echo "LOG_CP_FAIL"
sha256sum /sys/kernel/security/tpm0/binary_bios_measurements > /esp/eventlog.sha 2>/dev/null || true
# NOTE: no efivar alignment here. Linux efivar writes are
# lockdown-blocked (EPERM) in this guest; the fixture instead
# snapshots/restores ESP+vars around credential-negative boots
# (see negcred section below).
# Protected transition runs in this real recovery boot: firmware +
# stub PCRs already equal the captured predecessor tuple, so
# extending the closed-phase event yields exactly the authorized
# closed form (a direct-kernel guest would carry SeaBIOS PCR4/7
# pollution and could never match). State arrives via ESP.
if [ -f /esp/state.tar ]; then
  echo "RECOVERY_TRANSITION_START"
  mkdir -p /var/lib/omafaze-disk /run/omafaze-disk
  tar -xf /esp/state.tar -C /var/lib/omafaze-disk 2>/dev/null || echo "STATE_EXTRACT_FAIL"
  chmod 0700 /var/lib/omafaze-disk /var/lib/omafaze-disk/issuer /var/lib/omafaze-disk/active 2>/dev/null || true
  chown -R 0:0 /var/lib/omafaze-disk 2>/dev/null || true
  chmod 0700 /run /run/omafaze-disk 2>/dev/null || true
  _closed=$(printf %s "omafaze-disk/early-unlock-closed/v1" | /bin/busybox sha256sum | cut -d" " -f1)
  /usr/bin/tpm2_pcrextend "11:sha256=$_closed" >/dev/null 2>&1 || echo "CLOSED_EXTEND_FAIL"
/usr/bin/tpm2_pcrread sha256:4,7,11,12 2>&1 | head -20
  export OMAFAZE_ISOLATED_PRODUCTION_TEST=YES-ISOLATED-PRODUCTION-TEST
  timeout 600 /usr/local/bin/coordinator reconcile-protected --intent /var/lib/omafaze-disk/active/intent.json \
    --esp-uki-dir /esp/EFI/Linux --esp-approval-dir /esp/approval
  echo "TRANSITION_RC=$?"
  tar -cf /esp/results.tar -C /var/lib/omafaze-disk issuer active 2>/dev/null || echo "RESULTS_TAR_FAIL"
  sync
  echo "RECOVERY_TRANSITION_DONE"
fi
echo "RECOVERY_INIT_DONE"
/bin/busybox poweroff -f
EOF
chmod +x "$W/rootfs-recovery/sbin/init"
for m in net/9p/9pnet net/9p/9pnet_virtio fs/9p/9p fs/netfs/netfs drivers/net/failover drivers/net/net_failover drivers/net/virtio_net drivers/md/dm-mod drivers/md/dm-crypt fs/fat/fat fs/fat/vfat; do
    base=$(basename "$m")
    _ko=$(find "$KMODDIR/kernel" -name "$base.ko.zst" -o -name "$base.ko" | head -n1)
    [[ -n $_ko ]] || { echo "SKIP enrolled-boot: guest module $base missing"; exit 0; }
    case "$_ko" in
        *.zst) zstd -d -q -c "$_ko" >"$W/modules/$base.ko" ;;
        *) cp "$_ko" "$W/modules/$base.ko" ;;
    esac
done
truncate -s 512M "$W/plain.img"
mkdir -p "$TMP/prepinit/bin" "$TMP/prepinit/modules" "$TMP/prepinit/proc" "$TMP/prepinit/sys" "$TMP/prepinit/dev" "$TMP/prepinit/run" "$TMP/prepinit/w" "$TMP/prepinit/usr" "$TMP/prepinit/mnt"
cp -- "$BUSYBOX_BIN" "$TMP/prepinit/bin/busybox"; chmod +x "$TMP/prepinit/bin/busybox"
cp "$W/modules/"*.ko "$TMP/prepinit/modules/"
cat >"$TMP/prepinit/init" <<'EOF'
#!/bin/busybox sh
/bin/busybox mkdir -p /proc /sys /dev
/bin/busybox mount -t proc proc /proc 2>/dev/null
/bin/busybox mount -t sysfs sysfs /sys 2>/dev/null
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null
exec </dev/console >/dev/console 2>&1
for m in netfs 9pnet 9pnet_virtio 9p dm-mod dm-crypt; do /bin/busybox insmod "/modules/$m.ko" 2>/dev/null || echo "INSMOD_FAIL $m"; done
/bin/busybox mkdir -p /w /usr /mnt
/bin/busybox mount -t 9p -o version=9p2000.L,trans=virtio,access=any,rw hostw /w || echo "HOSTW_FAIL"
/bin/busybox mount -t 9p -o version=9p2000.L,trans=virtio,access=any,ro hostusr /usr || echo "HOSTUSR_FAIL"
ln -sf /usr/lib /lib64 2>/dev/null || true
/bin/busybox mkdir -p /run
/bin/busybox mount -t tmpfs tmpfs /run 2>/dev/null || true
echo "PREP_START"
/usr/bin/cryptsetup open --key-file /w/pass.txt /dev/vda rootfs-seed 2>&1 | head -2 || echo "CRYPT_OPEN_FAIL"
/usr/bin/mkfs.btrfs -f /dev/mapper/rootfs-seed >/dev/null 2>&1 || echo "MKFS_LUKS_FAIL"
/bin/busybox mount -t btrfs -o subvol=/ /dev/mapper/rootfs-seed /mnt || echo "MOUNT_LUKS_FAIL"
/usr/bin/btrfs subvolume create /mnt/@ 2>&1 || echo "SUBVOL_FAIL"
/bin/busybox umount /mnt || echo "UMOUNT_LUKS_FAIL"
/bin/busybox mount -t btrfs -o subvol=/@ /dev/mapper/rootfs-seed /mnt || echo "MOUNT_AT_FAIL"
cp -a /w/rootfs-enrolled/. /mnt/
mkdir -p /mnt/bin /mnt/proc /mnt/sys /mnt/dev /mnt/run /mnt/w /mnt/usr /mnt/var/lib/omafaze-disk /mnt/modules
# Protected-path walk verifies every component owner; host-side
# staging dirs arrive owned by the host uid, so normalize to root.
chown -R 0:0 /mnt/var 2>/dev/null || true
chown 0:0 /mnt/run /mnt 2>/dev/null || true
chmod 0700 /mnt/var/lib/omafaze-disk 2>/dev/null || true
cp /w/modules/*.ko /mnt/modules/ 2>/dev/null || true
cp /bin/busybox /mnt/bin/busybox; chmod +x /mnt/bin/busybox
ln -sf /bin/busybox /mnt/bin/sh
/bin/busybox umount /mnt || true
/usr/bin/cryptsetup close rootfs-seed 2>/dev/null || true
/usr/bin/mkfs.btrfs -f /dev/vdb >/dev/null 2>&1 || echo "MKFS_PLAIN_FAIL"
/bin/busybox mount -t btrfs -o subvol=/ /dev/vdb /mnt || echo "MOUNT_PLAIN_FAIL"
/usr/bin/btrfs subvolume create /mnt/@ 2>&1 || echo "SUBVOL_PLAIN_FAIL"
/bin/busybox umount /mnt || echo "UMOUNT_PLAIN_FAIL"
/bin/busybox mount -t btrfs -o subvol=/@ /dev/vdb /mnt || echo "MOUNT_PLAIN_AT_FAIL"
mkdir -p /mnt/sbin /mnt/bin /mnt/proc /mnt/sys /mnt/modules /mnt/dev /mnt/run /mnt/esp
cp /w/modules/fat.ko /w/modules/vfat.ko /mnt/modules/ 2>/dev/null || true
cp /w/rootfs-recovery/sbin/init /mnt/sbin/init; chmod +x /mnt/sbin/init
cp /bin/busybox /mnt/bin/busybox; chmod +x /mnt/bin/busybox
ln -sf /bin/busybox /mnt/bin/sh
# Coordinator + tpm2_pcrextend + library closure for the in-boot
# protected transition (prep guest /usr is the host rootfs).
mkdir -p /mnt/usr/local/bin /mnt/usr/bin
cp /w/coord-dbg /mnt/usr/local/bin/coordinator; chmod +x /mnt/usr/local/bin/coordinator
cp /usr/bin/tpm2_pcrextend /mnt/usr/bin/tpm2_pcrextend; chmod +x /mnt/usr/bin/tpm2_pcrextend
cp /usr/bin/tpm2_pcrread /mnt/usr/bin/tpm2_pcrread; chmod +x /mnt/usr/bin/tpm2_pcrread
for lib in $(cat /w/root-libs.txt); do mkdir -p "/mnt$(dirname "$lib")"; cp "$lib" "/mnt$lib" 2>/dev/null || echo "LIBCP_FAIL $lib"; done
for lib in /usr/lib/libtss2-tcti-*.so*; do cp "$lib" "/mnt$lib" 2>/dev/null || true; done
ln -sf /usr/lib64 /mnt/lib64; ln -sf /usr/lib /mnt/lib
/bin/busybox umount /mnt || true
echo "PREP_DONE"
/bin/busybox poweroff -f
EOF
chmod +x "$TMP/prepinit/init"
# Library closure (incl. interpreter) for coordinator/pcrextend
# copies embedded in the recovery rootfs (see prep init above).
ldd "$W/coord-dbg" /usr/bin/tpm2_pcrextend /usr/bin/tpm2_pcrread 2>/dev/null | awk '/=> \//{print $3} /^\// && $0 !~ /:$/ {print $1}' | sort -u >"$W/root-libs.txt"
(cd "$TMP/prepinit" && find . -print0 | cpio --null --owner 0:0 -o -H newc) >"$TMP/prep-initrd.cpio" 2>/dev/null
LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" timeout 600 "$QEMU_BIN" \
    -L "$TOOLS_ROOT/usr/share/qemu" -machine q35,smm=on,accel=tcg \
    -m 3072 -nodefaults -display none -monitor none -nic none \
    -serial "file:$TMP/prep-serial.log" -no-reboot \
    -drive "if=virtio,format=raw,file=$W/root.img" \
    -drive "if=virtio,format=raw,file=$W/plain.img" \
    -kernel "$KMODDIR/vmlinuz" -initrd "$TMP/prep-initrd.cpio" \
    -append "console=ttyS0 panic=-1" \
    -virtfs local,path=/usr,mount_tag=hostusr,security_model=mapped-xattr,readonly=on \
    -virtfs local,path="$W",mount_tag=hostw,security_model=mapped-xattr \
    >/dev/null 2>"$TMP/prep-qemu.err"; rc=$?
t "prep guest powered off (rc=$rc)" test "$rc" -eq 0
grep -q "PREP_DONE" "$TMP/prep-serial.log"; t "LUKS+Btrfs enrolled root and plain recovery root populated" test $? -eq 0
if grep -qE "MKFS|MOUNT|SUBVOL|CRYPT|HOSTW_FAIL|HOSTUSR_FAIL|INSMOD_FAIL|LIBCP_FAIL" "$TMP/prep-serial.log"; then
    echo "FAIL prep guest reported failures:"; grep -E "MKFS|MOUNT|SUBVOL|CRYPT|HOSTW_FAIL|HOSTUSR_FAIL|INSMOD_FAIL|LIBCP_FAIL" "$TMP/prep-serial.log" | head -8; FAIL=1
fi

echo "== build recovery + candidate UKIs (real mkinitcpio) =="
_busybox_files=$(for _b in /usr/lib/initcpio/busybox /usr/bin/mount /usr/bin/umount /usr/bin/blkid /usr/bin/modprobe /usr/lib/systemd/systemd-udevd; do [ -x "$_b" ] && ldd "$_b" 2>/dev/null | awk '/=> \//{print $3} /^\//{print $1}'; done | sort -u)
cat >"$W/mkinit-recovery.conf" <<EOF
MODULES=(btrfs)
BINARIES=()
FILES=($_busybox_files)
HOOKS=(base udev microcode block filesystems)
COMPRESSION="zstd"
EOF
cat >"$W/mkinit-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
mount -t tmpfs tmpfs /etc/initcpio
mount -t tmpfs tmpfs /etc/mkinitcpio.conf.d
mount -t tmpfs tmpfs /etc/omafaze-disk
mount -t tmpfs tmpfs /var/lib/omafaze-disk
mount --bind "$W/mkinitcpio.conf" /etc/mkinitcpio.conf
mount --bind "$DISK_BIN" /usr/bin/omafaze-disk
mkdir -p /etc/initcpio/install /etc/initcpio/hooks /var/lib/omafaze-disk/enrollment
cp "$INSTALL_SRC" /etc/initcpio/install/omafaze-disk
cp "$HOOK_SRC" /etc/initcpio/hooks/omafaze-disk
touch /etc/omafaze-disk/enrolled
cp "$W/enrollbundle/enrollment.json" "$W/enrollbundle/signer.pub" "$W/enrollbundle/sealed.pub" "$W/enrollbundle/sealed.priv" /var/lib/omafaze-disk/enrollment/
mkinitcpio -k "$KVER" -g "$W/initramfs.img"
echo "mkinitcpio rc=$?"
EOF
cat >"$W/mkinit-recovery-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
mount -t tmpfs tmpfs /etc/mkinitcpio.conf.d
mount --bind "$W/mkinit-recovery.conf" /etc/mkinitcpio.conf
mkinitcpio -k "$KVER" -g "$W/initrd-recovery.img"
echo "mkinitcpio recovery rc=$?"
EOF
cat >"$W/mkinitcpio.conf" <<EOF
MODULES=(btrfs)
BINARIES=()
FILES=($_busybox_files)
HOOKS=(base udev microcode block omafaze-disk filesystems)
COMPRESSION="zstd"
EOF
unshare -Urm env W="$W" ROOT="$ROOT" KVER="$KVER" bash "$W/mkinit-recovery-inner.sh" >"$W/mkinit-recovery.log" 2>&1
unshare -Urm env W="$W" ROOT="$ROOT" KVER="$KVER" DISK_BIN="$DISK_BIN" HOOK_SRC="$HOOK_SRC" INSTALL_SRC="$INSTALL_SRC" bash "$W/mkinit-inner.sh" >"$W/mkinit.log" 2>&1
lsinitcpio -l "$W/initramfs.img" >"$W/initrd-listing.txt" 2>/dev/null || { echo "FAIL lsinitcpio candidate initrd"; exit 1; }
for _pat in '(^|/)hooks/omafaze-disk$' '(^|/)usr/bin/omafaze-disk$' 'ld-linux-x86-64\.so\.2' 'libtss2-esys\.so' 'libtss2-mu\.so' 'libtss2-rc\.so' 'libtss2-sys\.so' 'libcryptsetup\.so' 'libmount\.so' 'libblkid\.so' 'libgcc_s\.so\.1' '(^|/)hooks/udev$' 'systemd-udevd' 'libcrypt\.so\.2' '(^|/)usr/bin/tr$' '(^|/)usr/bin/modprobe$|(^|/)bin/modprobe$' '(^|/)bin/mount$|(^|/)usr/bin/mount$' '(^|/)bin/sh$'; do
    grep -qE "$_pat" "$W/initrd-listing.txt" || { echo "FAIL initrd missing runtime dependency: $_pat"; exit 1; }
done
echo "PASS initrd runtime dependency audit"
# Embedded disk binary identity: the extracted initrd's
# usr/bin/omafaze-disk must be byte-identical to the binary under
# test (packaged artifact in artifact mode, fresh release build
# otherwise) - no silent substitution by the sandbox.
mkdir -p "$TMP/embcheck"
(cd "$TMP/embcheck" && lsinitcpio -x "$W/initramfs.img" >/dev/null 2>&1)
_emb_sha=$(sha256sum -- "$TMP/embcheck/usr/bin/omafaze-disk" 2>/dev/null | awk '{print $1}')
_disk_sha=$(sha256sum -- "$DISK_BIN" | awk '{print $1}')
[[ -n $_emb_sha && $_emb_sha == "$_disk_sha" ]] \
    && echo "PASS embedded disk binary == binary under test ($_emb_sha)" \
    || { echo "FAIL embedded disk binary $_emb_sha != binary under test $_disk_sha"; FAIL=1; }
echo "EMBEDDED_DISK_SHA256=$_emb_sha"
python3 "$ROOT/scripts/enumerate-enrollment.py" "$W/initramfs.img" >"$W/cand-enumeration.txt" 2>&1; rc=$?
t "real mkinitcpio initrd enrollment exactly-once (rc=$rc)" test "$rc" -eq 0
LUKS_UUID=$(cryptsetup luksUUID "$W/root.img")
/usr/bin/python3 /usr/bin/ukify build --linux="$KMODDIR/vmlinuz" \
    --initrd="$W/initramfs.img" \
    --cmdline="console=ttyS0 root=/dev/mapper/omafaze-root rw rootflags=subvol=@ cryptdevice=UUID=$LUKS_UUID:omafaze-root omafaze.unlock=1 omafaze.fallback=omafaze-recovery.efi omafaze.esp=PARTUUID=$ESP_PARTUUID" \
    --os-release='ID=protected-test' \
    --output="$W/prepout/state/pending-candidate/candidate.efi" --signtool=sbsign \
    --secureboot-private-key="$W/db.key" --secureboot-certificate="$W/db.crt" \
    --no-sign-kernel >/dev/null 2>&1 || { echo "FAIL candidate ukify"; exit 1; }
/usr/bin/python3 /usr/bin/ukify build --linux="$KMODDIR/vmlinuz" \
    --initrd="$W/initrd-recovery.img" --cmdline='console=ttyS0 root=/dev/vdb rw rootflags=subvol=@' \
    --os-release='ID=protected-recovery' \
    --output="$W/esp/EFI/Linux/omafaze-recovery.efi" \
    --signtool=sbsign --secureboot-private-key="$W/db.key" \
    --secureboot-certificate="$W/db.crt" --no-sign-kernel >/dev/null 2>&1 \
    || { echo "FAIL recovery ukify"; exit 1; }
cp "$W/esp/EFI/Linux/omafaze-recovery.efi" "$W/prepout/state/pending-candidate/target-current.efi"
mcopy -i "$W/esp.img$ESP_OFF" "$W/esp/EFI/Linux/omafaze-recovery.efi" ::/EFI/Linux/omafaze-recovery.efi >/dev/null 2>&1
# ESLs: reuse the exact cert-to-efi-sig-list lists that were signed
# for firmware enrollment, so PCR7 variable-event digests match the
# captured OVMF event log byte-for-byte.
cp "$W/PK.esl" "$W/prepout/state/keys/PK.esl"
cp "$W/KEK.esl" "$W/prepout/state/keys/KEK.esl"
cp "$W/db.esl" "$W/prepout/state/keys/db.esl"
: >"$W/prepout/state/keys/dbx.esl"
echo "ESLs derived"

echo "== OVMF recovery boot #1: key enrollment + event log capture =="
cp "$FW_DIR/OVMF_VARS.4m.fd" "$W/vars.fd"
boot_ovmf() {
    local _label="$1" _rootdrv="$2"
    start_swtpm qemu
    LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" timeout 900 "$QEMU_BIN" \
        -L "$TOOLS_ROOT/usr/share/qemu" \
        -machine q35,smm=on,accel=tcg \
        -global driver=cfi.pflash01,property=secure,value=on \
        -m 3072 -nodefaults -display none -monitor none -no-reboot \
        -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
        -serial "file:$TMP/serial-$_label.log" \
        -drive "if=pflash,unit=0,format=raw,readonly=on,file=$FW_DIR/OVMF_CODE.secboot.4m.fd" \
        -drive "if=pflash,unit=1,format=raw,file=$W/vars.fd" \
        -drive "if=none,id=esp,format=raw,file=$W/esp.img" -device virtio-blk-pci,drive=esp \
        -drive "if=none,id=root,format=raw,file=$_rootdrv" -device virtio-blk-pci,drive=root \
        -chardev socket,id=vtpm,path="$W/tpm.sock.ctrl" \
        -tpmdev emulator,id=tpm0,chardev=vtpm -device tpm-tis,tpmdev=tpm0 \
        -virtfs local,path=/usr,mount_tag=hostusr,security_model=mapped-xattr,readonly=on \
        -virtfs local,path="$W",mount_tag=hostw,security_model=mapped-xattr \
        >/dev/null 2>"$TMP/qemu-$_label.err"; return $?
}
boot_ovmf recovery1 "$W/plain.img"; rc=$?
t "OVMF recovery boot #1 (key enrollment) powered off (rc=$rc)" test "$rc" -eq 0
# systemd-boot secure-boot-enroll reboots after enrolling keys; the
# recovery boot that captures the event log is the following boot.
boot_ovmf recovery1b "$W/plain.img"; rc=$?
t "OVMF recovery boot #1b powered off (rc=$rc)" test "$rc" -eq 0
cp "$TMP/serial-recovery1b.log" "$TMP/serial-recovery1.log"
grep -q "RECOVERY_INIT_DONE" "$TMP/serial-recovery1.log"; t "recovery log capture ran" test $? -eq 0
mcopy -i "$W/esp.img$ESP_OFF" ::/eventlog.bin "$W/eventlog.bin" >/dev/null 2>&1 \
    || { echo "FAIL extract captured eventlog"; exit 1; }
[[ -s $W/eventlog.bin ]] || { echo "FAIL captured eventlog empty"; exit 1; }
cp "$W/eventlog.bin" "$W/type1-eventlog.bin"
mkdir -p "$W/prepout/state/pending-candidate"
cp "$W/eventlog.bin" "$W/prepout/state/pending-candidate/target-event-log.bin"
echo "captured OVMF event log: $(sha256sum -- "$W/eventlog.bin" | awk '{print $1}') bytes=$(stat -c%s "$W/eventlog.bin")"

echo "== prospective tuples (OVMF profile, captured log) =="
"$ROOT/target/release/omafaze-disk" prospective-tuple \
    --profile ovmf-systemd-stub-v1 \
    --uki "$W/esp/EFI/Linux/omafaze-recovery.efi" \
    --loader "$W/prepout/state/pending-candidate/target-loader.efi" \
    --pk-esl "$W/prepout/state/keys/PK.esl" --kek-esl "$W/prepout/state/keys/KEK.esl" \
    --db-esl "$W/prepout/state/keys/db.esl" --authority-esl "$W/prepout/state/keys/db.esl" \
    --event-log "$W/eventlog.bin" --current-uki "$W/esp/EFI/Linux/omafaze-recovery.efi" \
    --credentials-dir "$W/esp/loader/credentials" \
    >"$W/previous-tuple.json" 2>"$W/prev.err" \
    || { echo "FAIL previous prospective (OVMF)"; cat "$W/prev.err"; exit 1; }
"$ROOT/target/release/omafaze-disk" prospective-tuple \
    --profile ovmf-systemd-stub-v1 \
    --uki "$W/prepout/state/pending-candidate/candidate.efi" \
    --loader "$W/prepout/state/pending-candidate/target-loader.efi" \
    --pk-esl "$W/prepout/state/keys/PK.esl" --kek-esl "$W/prepout/state/keys/KEK.esl" \
    --db-esl "$W/prepout/state/keys/db.esl" --authority-esl "$W/prepout/state/keys/db.esl" \
    --event-log "$W/eventlog.bin" --current-uki "$W/esp/EFI/Linux/omafaze-recovery.efi" \
    --credentials-dir "$W/esp/loader/credentials" \
    >"$W/prepout/state/pending-candidate/prospective-tuple.json" 2>"$W/cand.err" \
    || { echo "FAIL candidate prospective (OVMF)"; cat "$W/cand.err"; exit 1; }
echo "prospective tuples derived from captured OVMF log"

echo "== production bundle (builder, OVMF baseline) + Rust validate gate =="
python3 - "$W" "$ROOT" "$LUKS_UUID" <<'PYEOF' || { echo "FAIL bundle workdir derivation"; exit 1; }
import hashlib, importlib.util, json, os, shutil, subprocess, sys
from pathlib import Path
w, root, luks_uuid = sys.argv[1:4]
work = Path(f"{w}/work"); work.mkdir(parents=True, exist_ok=True)
for src, dst in [
    ("prepout/state/pending-candidate/candidate.efi", "candidate.efi"),
    ("prepout/state/pending-candidate/target-loader.efi", "target-loader.efi"),
    ("prepout/state/pending-candidate/target-current.efi", "target-current.efi"),
    ("prepout/state/pending-candidate/prospective-tuple.json", "prospective-tuple.json"),
    ("prepout/state/keys/PK.esl", "PK.esl"),
    ("prepout/state/keys/KEK.esl", "KEK.esl"),
    ("prepout/state/keys/db.esl", "db.esl"),
    ("g2/production-template.json", "prod-template.json"),
    ("issuer/writer-public.bin", "writer-signer.pub"),
]:
    shutil.copy(f"{w}/{src}", work / dst)
(dbx := work / "dbx.esl").write_bytes(b"") if not (work / "dbx.esl").exists() else None
# approval-signer.pub from PEM
spec = importlib.util.spec_from_file_location("signer", f"{root}/scripts/g2-approval-signer.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
(work / "approval-signer.pub").write_bytes(m.marshal_public(m.pem_modulus(f"{w}/signer.pem")))
# live anchor (genesis) from provision intent
intent = json.load(open(f"{w}/issuer/production-provision-intent.json"))
commitment = bytes(intent["anchor_commitment"])
(work / "live-anchor.bin").write_bytes(hashlib.sha256(bytes(32) + commitment).digest())
# boot id (publication boot; any nonzero distinct-from-candidate-boot id)
(work / "boot-id.bin").write_bytes(bytes.fromhex(open("/proc/sys/kernel/random/boot_id").read().strip().replace("-", "")))
if not (work / "nonce.bin").exists():
    (work / "nonce.bin").write_bytes(os.urandom(32))
# handoff: root from enroll intent + enrollment uuid + LUKS header
dump = json.loads(subprocess.run(
    ["cryptsetup", "luksDump", "--dump-json-metadata", f"{w}/root.img"],
    capture_output=True, check=True, text=True).stdout)
segs = dump.get("segments") or dump.get("segments", {})
if isinstance(segs, dict):
    _seg = (segs.get("0") or list(segs.values())[0])
else:
    _seg = segs[0]
header_bytes = int(_seg["offset"])
with open(f"{w}/root.img", "rb") as fh:
    header_sha = hashlib.sha256(fh.read(header_bytes)).digest()
enroll = json.load(open(f"{w}/enrollbundle/enrollment.json"))
root_binding = {"uuid": enroll["root_uuid"], "slot": 3, "header_sha256": list(header_sha)}
prev = json.load(open(f"{w}/previous-tuple.json"))
json.dump({"root": root_binding, "unlock_tuple": prev["tuple"]}, open(work / "handoff.json", "w"))
json.dump({"schema_version": 1, "profile": "ovmf-systemd-stub-v1"}, open(work / "target-baseline.json", "w"))
shutil.copy(f"{w}/eventlog.bin", work / "target-event-log.bin")
# prod-auth-policy from template digests
out = subprocess.run(["python3", f"{root}/scripts/g2-policy-digests.py", str(work / "prod-template.json")],
                     capture_output=True, check=True, text=True).stdout
hexval = [l.split("=", 1)[1] for l in out.splitlines() if l.startswith("anchor_auth_policy_hex=")][0]
json.dump({"nv_auth_policy": list(bytes.fromhex(hexval))}, open(work / "prod-auth-policy.json", "w"))
# Staged credentials bundle (OMFCRD1) for the synthetic ESP
# credential set, mirroring sync's target-credentials.bin packing.
import struct as _struct
_cred_dir = Path(f"{w}/creds-src")
_names = sorted(n for n in os.listdir(_cred_dir) if n.endswith(".cred"))
_out = b"OMFCRD1\x00" + _struct.pack("<I", len(_names))
for _n in _names:
    _data = open(_cred_dir / _n, "rb").read()
    _nb = _n.encode()
    _out += _struct.pack("<I", len(_nb)) + _nb + _struct.pack("<I", len(_data)) + _data
(work / "target-credentials.bin").write_bytes(_out)
print("bundle workdir derived")
PYEOF
SIGNER_PEM="$W/signer.pem" python3 "$ROOT/scripts/native-production-bundle.py" rollout \
    --work-dir "$W/work" --bundle-dir "$W/bundle" \
    --anchor-name "$(python3 -c "
import hashlib, json, struct
tpl = json.load(open('$W/g2/production-template.json'))
pol = bytes(json.load(open('$W/work/prod-auth-policy.json'))['nv_auth_policy'])
pub = struct.pack('>IHI', 0x01500141, 0x000B, 0x60040448) + struct.pack('>H', 32) + pol + struct.pack('>H', 32)
print('000b' + hashlib.sha256(pub).hexdigest())")" \
    --anchor-index 0x01500141 >"$W/builder.log" 2>&1 \
    || { echo "FAIL bundle builder rollout"; tail -15 "$W/builder.log"; exit 1; }
SIGNER_PEM="$W/signer.pem" python3 "$ROOT/scripts/native-production-bundle.py" assemble \
    --work-dir "$W/work" --bundle-dir "$W/bundle" \
    --anchor-name "$(python3 -c "
import hashlib, json, struct
pol = bytes(json.load(open('$W/work/prod-auth-policy.json'))['nv_auth_policy'])
pub = struct.pack('>IHI', 0x01500141, 0x000B, 0x60040448) + struct.pack('>H', 32) + pol + struct.pack('>H', 32)
print('000b' + hashlib.sha256(pub).hexdigest())")" \
    --anchor-index 0x01500141 >>"$W/builder.log" 2>&1 \
    || { echo "FAIL bundle builder assemble"; tail -15 "$W/builder.log"; exit 1; }
[[ -s $W/bundle/intent.json ]] || { echo "FAIL bundle intent missing"; exit 1; }
# swtpm exited when the last QEMU guest disconnected its ctrl
# socket; restart it in host mode (data + ctrl unix sockets).
start_swtpm
"$W/coord-dbg" validate-bundle --bundle-dir "$W/bundle" --tcti "$TCTI_TCP" \
    >"$W/validate.log" 2>&1; rc=$?
t "Rust validate-bundle (OVMF bundle) exits 0 (rc=$rc)" test "$rc" -eq 0
if [[ -n ${ARTIFACT_DIR:-} ]]; then
    # Packaged-coordinator validate attempt (production binary):
    # the production gate may refuse the fixture environment;
    # that specific refusal is a documented NOTE, any other
    # outcome must be a clean pass.
    "$COORD_SRC" validate-bundle --bundle-dir "$W/bundle" --tcti "$TCTI_TCP" \
        >"$W/validate-packaged.log" 2>&1; rc=$?
    if [[ $rc -eq 0 ]]; then
        echo "PASS packaged coordinator validate-bundle (rc=0)"
    elif grep -q "refuses the disposable" "$W/validate-packaged.log"; then
        echo "NOTE packaged coordinator validate-bundle refused by production disposable-environment gate (expected by design; debug harness build validated above)"
    else
        echo "FAIL packaged coordinator validate-bundle rc=$rc"; cat "$W/validate-packaged.log"; FAIL=1
    fi
fi

echo "== predecessor publication (standalone publisher) =="
cp "$W/previous-tuple.json" "$W/work/previous-tuple.json"
unshare -Urm env \
    OMAFAZE_G3_PUBLISH_PREDECESSOR=YES-PUBLISH-PREDECESSOR \
    WORK_DIR="$W/work" ISSUER_DIR="$W/issuer" ESP_DIR="$W/esp" \
    SIGNER_PEM_PATH="$W/signer.pem" \
    RECOVERY_UKI="$W/esp/EFI/Linux/omafaze-recovery.efi" \
    TPM2TOOLS_TCTI="$TCTI_TCP" \
    bash "$ROOT/scripts/g3-publish-predecessor-approval.sh" >"$W/publish.log" 2>&1; rc=$?
t "predecessor approval published (rc=$rc)" test "$rc" -eq 0
GENESIS_HEX=$(python3 -c "print(open('$W/work/live-anchor.bin','rb').read().hex())")
[[ -s $W/esp/approval/$GENESIS_HEX.bundle ]] || { echo "FAIL predecessor approval not in ESP staging"; exit 1; }
REC_SHA=$(sha256sum -- "$W/esp/EFI/Linux/omafaze-recovery.efi" | awk '{print $1}')
mkdir -p "$W/esp/approval"
cp -- "$W/esp/approval/$GENESIS_HEX.bundle" "$W/esp/approval/$GENESIS_HEX.bundle" 2>/dev/null || true
# Publisher reads <anchor>.bundle from the ESP approval directory
# (--esp-approval-dir /esp/approval in guests), never the ESP root.
mcopy -i "$W/esp.img$ESP_OFF" "$W/esp/approval/$GENESIS_HEX.bundle" "::/approval/$GENESIS_HEX.bundle" >/dev/null 2>&1 \
  || { echo "FAIL predecessor approval ESP copy"; exit 1; }
# Independently selectable predecessor UKI: generation-named copy
# omafaze-<sha256>.efi alongside the named loader entry.
mcopy -i "$W/esp.img$ESP_OFF" "$W/esp/EFI/Linux/omafaze-recovery.efi" "::/EFI/Linux/omafaze-$REC_SHA.efi" >/dev/null 2>&1 \
  || { echo "FAIL predecessor generation UKI ESP copy"; exit 1; }
echo "predecessor approval staged for ESP (genesis=$GENESIS_HEX)"

echo "== stage PCRs from captured log (raw replay) + protected stage =="
python3 - "$W" "$TMP" <<'PYEOF' || { echo "FAIL captured-log PCR derivation"; exit 1; }
import hashlib, json, struct, sys
w, tmp = sys.argv[1:3]
data = open(f"{w}/eventlog.bin", "rb").read()
prev = json.load(open(f"{w}/previous-tuple.json"))
want = [bytes(v) for v in prev["tuple"]["values"]]
off = 0; digests = {4: [], 7: [], 11: [], 12: []}
first = True
while off < len(data):
    pcr, typ = struct.unpack_from("<II", data, off); off += 8
    if first:
        # Spec ID event: 20-byte digest follows
        off += 20; first = False
        evlen, = struct.unpack_from("<I", data, off); off += 4 + evlen
        continue
    # Linux EFI TCG2 log: digestCount u32, then per-digest algId
    # u16 with size implicit from the algorithm (no length field).
    ndig, = struct.unpack_from("<I", data, off); off += 4
    _sizes = {0x0004: 20, 0x000B: 32, 0x000C: 48, 0x000D: 64}
    for _ in range(ndig):
        alg, = struct.unpack_from("<H", data, off); off += 2
        dlen = _sizes[alg]
        dig = data[off:off+dlen]; off += dlen
        if alg == 0x000B and pcr in digests:
            digests[pcr].append(dig)
    evlen, = struct.unpack_from("<I", data, off); off += 4 + evlen
def ext(pcr, ds):
    v = bytes(32)
    for d in ds: v = hashlib.sha256(v + d).digest()
    return v
for n in (4, 7, 11, 12):
    assert ext(0, digests[n]) == want[[4,7,11,12].index(n)], f"PCR{n} replay mismatch vs prospective previous"
with open(f"{tmp}/pcr-extends.txt", "w") as fh:
    for n in (4, 7, 11, 12):
        for d in digests[n]: fh.write(f"{n} {d.hex()}\n")
print("captured-log replay == prospective previous (PCR4/7/11/12)")
PYEOF
stage_pcrs() {
    while read -r _pcr _dig; do
        tpm2_pcrextend "${_pcr}:sha256=${_dig}" >/dev/null 2>&1 \
            || { echo "FAIL pcrextend PCR $_pcr"; FAIL=1; return 1; }
    done <"$TMP/pcr-extends.txt"
}
stage_pcrs || exit 1
# Negative: bogus extra PCR11 extension must fail readiness diagnostics.
BOGUS_DIG=$(python3 -c "import hashlib; print(hashlib.sha256(b'bogus-extra-phase').hexdigest())")
tpm2_pcrextend "11:sha256=$BOGUS_DIG" >/dev/null 2>&1 || { echo "FAIL bogus extend"; exit 1; }
cat >"$W/livecheck-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
mkdir -p /run/omafaze-disk
export OMAFAZE_TEST_TCTI="$TCTI_TCP"
/coord-dbg validate-bundle --bundle-dir /w/bundle --tcti "$TCTI_TCP" --live-check
EOF
chmod +x "$W/livecheck-inner.sh"
cp -a "$W/issuer/." "$W/varlib/issuer/"
bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run \
    --bind "$W/varlib" /var/lib/omafaze-disk \
    --bind "$W" /w \
    --ro-bind "$W/coord-dbg" /coord-dbg \
    --setenv PATH /usr/bin:/bin --setenv TCTI_TCP "swtpm:path=/w/tpm.sock" \
    /usr/bin/bash /w/livecheck-inner.sh >"$TMP/livecheck-bad.log" 2>&1; rc=$?
t "bogus PCR11 readiness refused (rc=$rc)" test "$rc" -ne 0
grep -q "PCR11" "$TMP/livecheck-bad.log"; t "bogus PCR11 diagnostic names PCR11" test $? -eq 0
# PCRs cannot be un-extended: restart swtpm (volatile reset, NV persists) + restage.
start_swtpm
kill -0 "$SWTPM_PID" 2>/dev/null || { echo "FAIL swtpm restart"; exit 1; }
stage_pcrs || exit 1
tpm2_flushcontext -t >/dev/null 2>&1 || true
cat >"$W/stage-inner.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
mkdir -p /run/omafaze-disk
export OMAFAZE_TEST_TCTI="$TCTI_TCP"
/coord-dbg stage --bundle-dir /w/bundle --tcti "$TCTI_TCP"
echo "stage rc=$?"
EOF
chmod +x "$W/stage-inner.sh"
bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /sys /sys \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run \
    --bind "$W/varlib" /var/lib/omafaze-disk \
    --bind "$W" /w \
    --ro-bind "$W/coord-dbg" /coord-dbg \
    --setenv PATH /usr/bin:/bin --setenv TCTI_TCP "swtpm:path=/w/tpm.sock" \
    /usr/bin/bash /w/stage-inner.sh >"$W/stage.log" 2>&1; rc=$?
t "protected stage exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "STAGED" "$W/stage.log"; t "protected stage verdict" test $? -eq 0
echo "== OVMF recovery boot: protected transition =="
# State (post-stage varlib) travels via ESP; the recovery init
# extends the closed-phase event (firmware/stub PCRs already match
# the captured predecessor tuple) and runs reconcile-protected.
# A direct-kernel busybox guest cannot be used here: SeaBIOS
# extends PCR4/PCR7 before the guest extends, so the live tuple
# could never equal an authorized phase form.
(cd "$W/varlib" && tar -cf "$W/state.tar" issuer active) \
    || { echo "FAIL state.tar creation"; exit 1; }
mcopy -i "$W/esp.img$ESP_OFF" -o "$W/state.tar" ::/state.tar >/dev/null 2>&1 \
    || { echo "FAIL state.tar ESP copy"; exit 1; }
boot_ovmf recoverytrans "$W/plain.img"; rc=$?
t "transition recovery boot powered off (rc=$rc)" test "$rc" -eq 0
grep -q "TRANSITION_RC=0" "$TMP/serial-recoverytrans.log"; t "protected transition rc=0" test $? -eq 0
grep -q "AWAITING_CANDIDATE_BOOT" "$TMP/serial-recoverytrans.log"; t "AWAITING_CANDIDATE_BOOT verdict" test $? -eq 0
mkdir -p "$W/results"
mcopy -i "$W/esp.img$ESP_OFF" ::/results.tar "$W/results.tar" >/dev/null 2>&1 \
    || { echo "FAIL results.tar ESP extract"; exit 1; }
tar -xf "$W/results.tar" -C "$W/results" || { echo "FAIL results.tar extract"; exit 1; }
cp "$W/results/issuer/issuer-attempt.json" "$W/results/issuer-attempt.json"
LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" "$MTOOLS_BIN/mdel" -i "$W/esp.img$ESP_OFF" ::/state.tar ::/results.tar >/dev/null 2>&1 || true
python3 - "$W/results/issuer-attempt.json" <<'PYEOF' || { echo "FAIL ledger after transition"; FAIL=1; }
import json, sys
d = json.load(open(sys.argv[1]))
assert d["state"] == "idle" and d["generation"] == 1 and d["nv_debits"] == 4, d
print("PASS ledger after transition: idle gen1 debits4")
PYEOF
cp -- "$W/results/issuer-attempt.json" "$W/varlib/issuer/issuer-attempt.json"
rm -rf "$W/varlib/active"; cp -a "$W/results/active" "$W/varlib/active"
# State bundle for in-guest finalization (rootfs init extracts from /w).
(cd "$W/varlib" && tar -cf "$W/state.tar" issuer active) \
    || { echo "FAIL state.tar creation"; exit 1; }
# ESP boot selection for the candidate boot + TPM-off negative boot prep:
# systemd-boot entry IDs are filenames: the transition publisher
# writes only the generation-named UKI, so also publish the named
# omafaze-candidate.efi entry the loader default points at.
mcopy -i "$W/esp.img$ESP_OFF" "$W/work/candidate.efi" ::/EFI/Linux/omafaze-candidate.efi >/dev/null 2>&1 \
    || { echo "FAIL candidate entry ESP copy"; exit 1; }
printf 'default omafaze-candidate.efi\ntimeout 0\nsecure-boot-enroll force\neditor no\n' >"$W/esp/loader/loader.conf"
mcopy -i "$W/esp.img$ESP_OFF" -o "$W/esp/loader/loader.conf" ::/loader/loader.conf >/dev/null 2>&1

echo "== OVMF candidate boot #2 (real enrolled boot + in-guest finalization) =="
boot_ovmf candidate1 "$W/root.img"; rc=$?
t "candidate boot #1 powered off (rc=$rc)" test "$rc" -eq 0
grep -q "OMAFAZE_EARLY_UNLOCK_OK" "$TMP/serial-candidate1.log"; t "early-unlock success marker" test $? -eq 0
grep -q "HANDOFF_PRESENT" "$TMP/serial-candidate1.log"; t "trusted handoff present after switch-root" test $? -eq 0
grep -q "FINALIZE_RC=0\|FINALIZE_DONE" "$TMP/serial-candidate1.log"; t "in-guest finalization completed" test $? -eq 0
grep -q "CLEAR_RC=0\|CLEAR_DONE" "$TMP/serial-candidate1.log"; t "in-guest clear-complete completed" test $? -eq 0
mcopy -i "$W/esp.img$ESP_OFF" ::/handoff.json "$W/handoff1.json" >/dev/null 2>&1 || true
mcopy -i "$W/esp.img$ESP_OFF" ::/pcrs-after-unlock.txt "$W/pcrs-after-unlock.txt" >/dev/null 2>&1 || true
python3 - "$W/results-final/issuer-attempt.json" <<'PYEOF' || { echo "FAIL ledger after finalization"; FAIL=1; }
import json, sys
d = json.load(open(sys.argv[1]))
assert d["state"] == "idle" and d["generation"] == 2 and d["nv_debits"] == 6, d
print("PASS ledger after finalization: idle gen2 debits6")
PYEOF
python3 - "$W/handoff1.json" "$W/bundle/intent.json" <<'PYEOF' || { echo "FAIL handoff binding"; FAIL=1; }
import hashlib, json, sys
h = json.load(open(sys.argv[1])); intent = json.load(open(sys.argv[2]))
# Handoff manifest is the root-bound rollout manifest, not the raw
# UKI file hash: SHA256(domain || manifest || uuid || slot_be || header_sha256)
_root = intent["root"]
_bound = hashlib.sha256(
    b"omafaze-disk/rollout-manifest/v1\0" + bytes(intent["manifest"])
    + bytes(_root["uuid"]) + int(_root["slot"]).to_bytes(4, "big")
    + bytes(_root["header_sha256"])).hexdigest()
assert bytes(h["manifest_sha256"]).hex() == _bound, "handoff bound-manifest mismatch"
vals = intent["candidate_tuple"]["values"]
closed11 = hashlib.sha256(bytes(vals[2]) + hashlib.sha256(b"omafaze-disk/early-unlock-closed/v1").digest()).hexdigest()
assert h["unlock_tuple"] == intent["candidate_tuple"], "handoff unlock_tuple != candidate tuple"
print(f"PASS handoff bound to candidate manifest; expected closed PCR11={closed11}")
PYEOF
grep -A4 "sha256:11" "$W/pcrs-after-unlock.txt" 2>/dev/null | head -4 || true

echo "== OVMF candidate boot #3 (unattended after finalization) =="
boot_ovmf candidate2 "$W/root.img"; rc=$?
t "candidate boot #2 powered off (rc=$rc)" test "$rc" -eq 0
grep -q "OMAFAZE_EARLY_UNLOCK_OK" "$TMP/serial-candidate2.log"; t "post-finalize unattended unlock marker" test $? -eq 0
grep -q "HANDOFF_PRESENT" "$TMP/serial-candidate2.log"; t "post-finalize handoff present" test $? -eq 0
mcopy -i "$W/esp.img$ESP_OFF" ::/loader/loader.conf "$W/loader-final.conf" >/dev/null 2>&1 || true
grep -q "default omafaze-candidate.efi" "$W/loader-final.conf" 2>/dev/null; t "persistent default is candidate after finalization" test $? -eq 0

echo "== global credential negative boots (post-finalize; snapshot-restore per case) =="
# After finalization the authorized PCR12 binds the synthetic
# credential set populated at ESP build. Mutating that set on the
# ESP must fail closed in the real candidate boot (archive digest
# no longer matches the signed approval's PCR12, or structural
# resource validation rejects it), produce the structured failure
# code in the ESP diagnostic, and advance no NV state. Each case
# starts from a snapshot of the post-finalize ESP+vars taken
# below: a failed boot's fallback flips loader.conf default and
# systemd-boot persists LoaderEntryDefault=recovery in the
# firmware variables (Linux efivar writes are lockdown-blocked
# EPERM in this guest, so the trap cannot be cleared from inside;
# restoring the snapshot vars.fd is the deterministic reset).
cp "$W/vars.fd" "$W/vars-snapshot.fd"
cp "$W/esp.img" "$W/esp-snapshot.img"
negcred_restore_snapshot() {
    cp "$W/vars-snapshot.fd" "$W/vars.fd"
    cp "$W/esp-snapshot.img" "$W/esp.img"
}
neg_cred_boot() { # label expected-code
    local _label="$1" _code="$2"
    boot_ovmf "negcred-$_label" "$W/root.img"; rc=$?
    t "negcred $_label candidate powered off (rc=$rc)" test "$rc" -eq 0
    grep -q "code=$_code" "$TMP/serial-negcred-$_label.log"; t "negcred $_label diag code $_code" test $? -eq 0
    if grep -q "OMAFAZE_EARLY_UNLOCK_OK" "$TMP/serial-negcred-$_label.log"; then
        echo "FAIL negcred $_label unexpectedly unlocked"; FAIL=1
    else
        echo "PASS negcred $_label did not unlock"
    fi
    mcopy -i "$W/esp.img$ESP_OFF" ::/loader/omafaze-diagnostics.txt "$W/diag-negcred-$_label.txt" >/dev/null 2>&1 || true
    grep -q "code=$_code" "$W/diag-negcred-$_label.txt" 2>/dev/null \
        && echo "PASS negcred $_label diagnostic persisted with code" \
        || { echo "FAIL negcred $_label diagnostic missing code"; FAIL=1; }
}
# 1. Modified contents (same name/size, flipped byte)
negcred_restore_snapshot
python3 - "$W/creds-src/omarchy-splash.cred" "$W/splash-flipped.cred" <<'PYEOF'
import sys
d = bytearray(open(sys.argv[1], "rb").read()); d[0] ^= 0xFF
open(sys.argv[2], "wb").write(bytes(d))
PYEOF
mcopy -i "$W/esp.img$ESP_OFF" -o "$W/splash-flipped.cred" ::/loader/credentials/omarchy-splash.cred >/dev/null 2>&1
neg_cred_boot modified approval-tuple-mismatch
# 2. Removed authorized credential
negcred_restore_snapshot
LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" "$MTOOLS_BIN/mdel" -i "$W/esp.img$ESP_OFF" ::/loader/credentials/omarchy-splash.cred >/dev/null 2>&1
neg_cred_boot removed approval-tuple-mismatch
# 3. Renamed credential (same contents, different name)
negcred_restore_snapshot
LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" "$MTOOLS_BIN/mdel" -i "$W/esp.img$ESP_OFF" ::/loader/credentials/omarchy-splash.cred >/dev/null 2>&1
mcopy -i "$W/esp.img$ESP_OFF" "$W/creds-src/omarchy-splash.cred" ::/loader/credentials/renamed-splash.cred >/dev/null 2>&1
neg_cred_boot renamed approval-tuple-mismatch
# 4. Added unauthorized credential
negcred_restore_snapshot
printf 'unauthorized' >"$W/unauthorized-extra.cred"
mcopy -i "$W/esp.img$ESP_OFF" -o "$W/unauthorized-extra.cred" ::/loader/credentials/unauthorized-extra.cred >/dev/null 2>&1
neg_cred_boot added approval-tuple-mismatch
# 5. Nested empty directory on the ESP: systemd-stub enumerates
# only top-level *.cred regular files, so an empty subdirectory
# is inert (never packed, PCR12 unchanged) and the boot correctly
# succeeds. (Nested entries inside the extracted /.extra set are
# still rejected by the runtime enumerator; unit-tested.)
negcred_restore_snapshot
mmd -i "$W/esp.img$ESP_OFF" ::/loader/credentials/nested >/dev/null 2>&1
boot_ovmf negcred-nested "$W/root.img"; rc=$?
t "negcred nested candidate powered off (rc=$rc)" test "$rc" -eq 0
grep -q "OMAFAZE_EARLY_UNLOCK_OK" "$TMP/serial-negcred-nested.log"; t "negcred nested empty ESP dir inert (stub ignores, unlocks)" test $? -eq 0
grep -q "HANDOFF_PRESENT" "$TMP/serial-negcred-nested.log"; t "negcred nested handoff present" test $? -eq 0
# 6. Oversized credential file (>256 KiB per-file limit)
negcred_restore_snapshot
python3 -c "open('$W/big.cred','wb').write(bytes(300*1024))"
mcopy -i "$W/esp.img$ESP_OFF" -o "$W/big.cred" ::/loader/credentials/big.cred >/dev/null 2>&1
neg_cred_boot oversized approval-tuple-mismatch
rm -f "$W/big.cred" "$W/unauthorized-extra.cred" "$W/splash-flipped.cred"
# Restored snapshot boots cleanly again (no state corruption from
# failed attempts; failed boots advance no NV state).
negcred_restore_snapshot
boot_ovmf candidate3 "$W/root.img"; rc=$?
t "post-negative restored candidate powered off (rc=$rc)" test "$rc" -eq 0
grep -q "OMAFAZE_EARLY_UNLOCK_OK" "$TMP/serial-candidate3.log"; t "post-negative restored unlock marker" test $? -eq 0
grep -q "HANDOFF_PRESENT" "$TMP/serial-candidate3.log"; t "post-negative handoff present" test $? -eq 0

# NOTE: TPM-off negative boot runs last: its fallback writes a
# persistent LoaderEntryDefault EFI variable (recovery) that
# overrides loader.conf on later boots, which would trap the
# proof/unattended boots above. After finalization it is safe.
echo "== OVMF candidate boot #1 with TPM unavailable (negative, diagnostics) =="
boot_ovmf_notpm() {
    LD_LIBRARY_PATH="$TOOLS_ROOT/usr/lib" timeout 900 "$QEMU_BIN" \
        -L "$TOOLS_ROOT/usr/share/qemu" \
        -machine q35,smm=on,accel=tcg \
        -global driver=cfi.pflash01,property=secure,value=on \
        -m 3072 -nodefaults -display none -monitor none -no-reboot \
        -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
        -serial "file:$TMP/serial-notpm.log" \
        -drive "if=pflash,unit=0,format=raw,readonly=on,file=$FW_DIR/OVMF_CODE.secboot.4m.fd" \
        -drive "if=pflash,unit=1,format=raw,file=$W/vars.fd" \
        -drive "if=none,id=esp,format=raw,file=$W/esp.img" -device virtio-blk-pci,drive=esp \
        -drive "if=none,id=root,format=raw,file=$W/root.img" -device virtio-blk-pci,drive=root \
        -virtfs local,path=/usr,mount_tag=hostusr,security_model=mapped-xattr,readonly=on \
        -virtfs local,path="$W",mount_tag=hostw,security_model=mapped-xattr \
        >/dev/null 2>"$TMP/qemu-notpm.err"; return $?
}
boot_ovmf_notpm; rc=$?
echo "TPM-off boot rc=$rc (nonzero/timeout acceptable if guest falls back and reboots recovery)"
mcopy -i "$W/esp.img$ESP_OFF" ::/loader/omafaze-diagnostics.txt "$W/diag-notpm.txt" >/dev/null 2>&1 || true
if [[ -s $W/diag-notpm.txt ]]; then
    grep -q "diag boot_id=" "$W/diag-notpm.txt" && echo "PASS TPM-off diagnostic persisted on ESP" \
        || echo "NOTE diag file present but unparsed"
    cat "$W/diag-notpm.txt"
else
    echo "FAIL TPM-off diagnostic missing on ESP"
    FAIL=1
fi
# Restore candidate as default for the success boot (fallback flipped it to recovery).
printf 'default omafaze-candidate.efi\ntimeout 0\nsecure-boot-enroll force\neditor no\n' >"$W/esp/loader/loader.conf"
mcopy -i "$W/esp.img$ESP_OFF" -o "$W/esp/loader/loader.conf" ::/loader/loader.conf >/dev/null 2>&1

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 ENROLLED BOOT TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
