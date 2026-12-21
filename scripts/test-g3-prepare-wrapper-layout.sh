#!/usr/bin/env bash
# Complete production-prep-wrapper layout test (Gate G3):
# runs g3-prepare-production-candidate.sh (not just sync) inside a
# mount namespace reproducing the physical host layout:
#   /etc/mkinitcpio.conf (systemd line) + conf.d chain in lexical
#   order (00 busybox-line overwrite, shipped 01-omafaze-disk,
#   omarchy_resume append, legacy zz-tpm-unlock), /etc/initcpio
#   install/hooks, sbctl signing pair, representative ESP entries
#   (previous kernel + snapshot), fake efivars/eventlog.
# A stub mkinitcpio bind-mounted over /usr/bin/mkinitcpio sources
# the bound config chain exactly like real mkinitcpio, then emits
# hooks in effective-HOOKS order. Asserts the built candidate
# initrd embeds omafaze-disk before filesystems, contains no
# encrypt/sd-encrypt/tpm-unlock hook, preserves splash/resume,
# embeds enrollment, and embeds the /usr/bin/omafaze-disk binary.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
command -v unshare >/dev/null 2>&1 || { echo "SKIP wrapper-layout: unshare missing"; exit 0; }
unshare -Ur true 2>/dev/null || { echo "SKIP wrapper-layout: namespace unavailable"; exit 0; }
for t in bwrap ukify sbsign sbverify lsinitcpio openssl cpio mkfs.fat python3; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP wrapper-layout: missing $t"; exit 0; }
done
# pefile for ukify (propagated through prep sandbox via PYTHONPATH)
PEFILE_SP=""
for _sp in "$ROOT"/target/test-tmp/guest-tools*/root/usr/lib/python*/site-packages; do
    [[ -f "$_sp/pefile.py" ]] && PEFILE_SP="$_sp" && break
done
[[ -n $PEFILE_SP ]] || { echo "SKIP wrapper-layout: pefile site-packages not found"; exit 0; }
export PYTHONPATH="${PYTHONPATH:+$PYTHONPATH:}$PEFILE_SP"
python3 -c 'import pefile' >/dev/null 2>&1 || { echo "SKIP wrapper-layout: pefile unimportable"; exit 0; }
ls /usr/lib/modules/*/vmlinuz >/dev/null 2>&1 || { echo "SKIP wrapper-layout: no host kernel"; exit 0; }

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-wrapper-layout.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

# ---------- fake physical tree ----------
W="$TMP/work"
mkdir -p "$W/esp/loader/entries" "$W/esp/loader/credentials" "$W/esp/EFI/systemd" \
    "$W/esp/EFI/Linux" "$W/esp/omarchy-test" "$W/esp/prev-kernel" "$W/esp/snap-137" \
    "$W/efivars" "$W/bundle" "$W/sbctl/keys/db" "$W/bin" \
    "$W/etc/mkinitcpio.conf.d" "$W/etc/initcpio/install" "$W/etc/initcpio/hooks"
cat >"$W/esp/loader/entries/omarchy-test.conf" <<'EOF'
title Test
linux /omarchy-test/vmlinuz
initrd /omarchy-test/initramfs.img
options cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:root root=/dev/mapper/root rw rootflags=subvol=/@
EOF
printf 'k' >"$W/esp/omarchy-test/vmlinuz"; printf 'i' >"$W/esp/omarchy-test/initramfs.img"
cat >"$W/esp/loader/entries/omarchy-aabbccdd-linux-omarchy-6.9.4.conf" <<'EOF'
title Omarchy Linux (previous)
linux /prev-kernel/vmlinuz
initrd /prev-kernel/initramfs.img
options cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:root root=/dev/mapper/root rw rootflags=subvol=/@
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
printf 'dummy-recovery-uki' >"$W/esp/EFI/Linux/omafaze-recovery.efi"
printf 'fake-cred' >"$W/esp/loader/credentials/a-test.cred"
for f in enrollment.json signer.pub sealed.pub sealed.priv; do printf 'fake-%s' "$f" >"$W/bundle/$f"; done

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/sbctl/keys/db/db.key" \
    -out "$W/sbctl/keys/db/db.pem" -days 2 -subj "/CN=G3-Wrapper-Layout" >/dev/null 2>&1 \
    || { echo "FAIL keygen"; exit 1; }
openssl x509 -in "$W/sbctl/keys/db/db.pem" -outform DER -out "$W/db.der" >/dev/null 2>&1

python3 - "$W" <<'PYEOF'
import hashlib, struct, sys
w = sys.argv[1]
g = "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d"
for v in ("PK", "KEK"):
    open(f"{w}/efivars/{v}-{g}", "wb").write(struct.pack("<I", 7) + b"fake-esl")
cert = open(f"{w}/db.der", "rb").read()
owner = bytes(range(16))
sig_list = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072") + struct.pack(
    "<III", 28 + 16 + len(cert), 0, 16 + len(cert)) + owner + cert
dbvar = struct.pack("<I", 7) + sig_list
open(f"{w}/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f", "wb").write(dbvar)
pred_sha = hashlib.sha256(b"dummy-current-uki").hexdigest()
open(f"{w}/esp/EFI/Linux/omafaze-{pred_sha}.efi", "wb").write(b"dummy-current-uki")
open(f"{w}/esp/loader/loader.conf", "w").write(
    "# Managed by Omafaze Disk (prepare-before-advance). Previous generations remain selectable.\n"
    "timeout 2\neditor no\nauto-entries no\nauto-firmware no\nconsole-mode keep\n"
    f"default omafaze-{pred_sha}.efi\n")
name = f"omafaze-{pred_sha}.efi".encode("utf-16-le") + b"\x00\x00"
open(f"{w}/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f", "wb").write(
    struct.pack("<I", 7) + name)
# Root-bound finalized handoff evidence for the predecessor loader pin.
import json
root_uuid = bytes(range(1, 17))
slot = 1
header = bytes(range(32))
manifest = hashlib.sha256(
    b"omafaze-disk/rollout-manifest/v1\0" + bytes.fromhex(pred_sha) + root_uuid +
    slot.to_bytes(4, "big") + header).digest()
ev = f"{w}/evidence/raw"
import os
os.makedirs(ev, exist_ok=True)
json.dump({"manifest_sha256": list(manifest), "boot_id": [0x11] * 16,
           "root": {"uuid": list(root_uuid), "slot": slot,
                    "header_sha256": list(header)}}, open(ev + "/handoff.json", "w"))
os.makedirs(f"{w}/etc/omafaze-disk", exist_ok=True)
open(f"{w}/etc/omafaze-disk/cmdline", "w").write(
    "root=/dev/mapper/omafaze-root rw omafaze.unlock=1 rootflags=subvol=/@ "
    "omafaze.fallback=omarchy-test.conf "
    "omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555\n")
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
# EFI variable trust events for baseline-epoch selection.
open(f"{w}/efivars/SecureBoot-8be4df61-93ca-11d2-aa4d-00a0c95c7b0d", "wb").write(
    struct.pack("<I", 7) + b"\x01")
vendor_guid = bytes.fromhex("61dfe48bca93d211aa4d00a0c95c7b0d")
for name, payload in (("SecureBoot", b"\x01"), ("PK", b"fake-esl"),
                      ("KEK", b"fake-esl"), ("db", sig_list), ("dbx", b"")):
    name_u16 = name.encode("utf-16-le")
    event = vendor_guid + struct.pack("<QQ", len(name_u16) // 2, len(payload)) + name_u16 + payload
    log += struct.pack("<II", 7, 0x80000001) + struct.pack("<I", 1) \
        + struct.pack("<H", 0x000B) + H(event) + struct.pack("<I", len(event)) + event
open(f"{w}/eventlog.bin", "wb").write(log)
open(f"{w}/manifest.txt", "w").write("boot_id=00000000-0000-0000-0000-000000000000\n")
PYEOF

# Physical-layout mkinitcpio config chain (semantics of the host
# files; 01 and zz are the real shipped/host files).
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
cp "$ROOT/integrations/omarchy/mkinitcpio-install-omafaze-disk" "$W/etc/initcpio/install/omafaze-disk"
cp "$ROOT/integrations/omarchy/mkinitcpio-hook-omafaze-disk" "$W/etc/initcpio/hooks/omafaze-disk"
for h in base udev keyboard autodetect omarchy-splash microcode modconf kms keymap consolefont block encrypt sd-encrypt filesystems fsck omarchy-snapshot-overlay omarchy-restore resume tpm-unlock systemd sd-vconsole; do
    printf 'hook-%s' "$h" >"$W/etc/initcpio/hooks/$h"
    printf 'install-%s' "$h" >"$W/etc/initcpio/install/$h"
done
printf 'x' >"$W/vconsole.conf"

# Stub mkinitcpio: sources the bound config chain in order like
# real mkinitcpio, emits hooks in effective-HOOKS order, embeds
# the early-unlock binary + (when enrolled) enrollment artifacts
# exactly as the install hook requires.
cat >"$W/bin/mkinitcpio-stub" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
out=""; kver=""; conf=""
while [ $# -gt 0 ]; do
    case "$1" in
        -g) out="$2"; shift 2 ;;
        -k) kver="$2"; shift 2 ;;
        -c) conf="$2"; shift 2 ;;
        --nopost) shift ;;
        *) shift ;;
    esac
done
[[ -n $out && -n $kver ]] || { echo "stub mkinitcpio: missing -g/-k" >&2; exit 1; }
HOOKS=(); MODULES=(); BINARIES=(); FILES=()
if [[ -n $conf ]]; then
    source "$conf"
else
    source /etc/mkinitcpio.conf
    for _f in /etc/mkinitcpio.conf.d/*.conf; do source "$_f"; done
fi
[[ " ${HOOKS[*]} " == *" omafaze-disk "* ]] || { echo "stub mkinitcpio: omafaze-disk hook absent" >&2; exit 1; }
for _bad in encrypt sd-encrypt tpm-unlock; do
    [[ " ${HOOKS[*]} " != *" $_bad "* ]] || { echo "stub mkinitcpio: forbidden hook $_bad" >&2; exit 1; }
done
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
mkdir -p "$d/hooks" "$d/usr/bin" "$d/usr/lib/modules/$kver/kernel" "$d/etc/omafaze-disk/enrollment"
list_file="$d/list"; : >"$list_file"
for dir in . ./hooks ./usr ./usr/bin ./usr/lib ./usr/lib/modules "./usr/lib/modules/$kver" "./usr/lib/modules/$kver/kernel"; do
    printf '%s\0' "$dir" >>"$list_file"
done
for h in "${HOOKS[@]}"; do
    src=""
    for cand in "/etc/initcpio/hooks/$h" "/usr/lib/initcpio/hooks/$h"; do
        [[ -f $cand ]] && { src="$cand"; break; }
    done
    if [[ -n $src ]]; then cp -- "$src" "$d/hooks/$h"; else printf 'hook-%s' "$h" >"$d/hooks/$h"; fi
    printf './hooks/%s\0' "$h" >>"$list_file"
done
{
    printf 'EARLYHOOKS=""\n'
    printf 'HOOKS="%s"\n' "${HOOKS[*]}"
    printf 'LATEHOOKS=""\nCLEANUPHOOKS=""\nEMERGENCYHOOKS=""\n'
} >"$d/config"
printf './config\0' >>"$list_file"
for m in nvme nvme-core dm-mod dm-crypt fat vfat nls_cp437 nls_ascii nls_iso8859-1 nls_utf8; do
    printf 'module-%s' "$m" >"$d/usr/lib/modules/$kver/kernel/$m.ko"
    printf './usr/lib/modules/%s/kernel/%s.ko\0' "$kver" "$m" >>"$list_file"
done
printf 'kernel/fs/btrfs/btrfs.ko\n' >"$d/usr/lib/modules/$kver/modules.builtin"
printf './usr/lib/modules/%s/modules.builtin\0' "$kver" >>"$list_file"
if [[ -x /usr/bin/omafaze-disk ]]; then
    cp -- /usr/bin/omafaze-disk "$d/usr/bin/omafaze-disk"
elif [[ -x /mnt/verified-scripts/omafaze-disk ]]; then
    cp -- /mnt/verified-scripts/omafaze-disk "$d/usr/bin/omafaze-disk"
else
    echo "stub mkinitcpio: omafaze-disk hook present but no binary available" >&2; exit 1
fi
chmod +x "$d/usr/bin/omafaze-disk"
printf './usr/bin/omafaze-disk\0' >>"$list_file"
for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    [[ -s "/var/lib/omafaze-disk/enrollment/$f" ]] || {
        echo "stub mkinitcpio: enrollment artifact missing: $f (install hook would fail)" >&2; exit 1; }
    cp -- "/var/lib/omafaze-disk/enrollment/$f" "$d/etc/omafaze-disk/enrollment/$f"
    chmod 0600 "$d/etc/omafaze-disk/enrollment/$f"
done
printf './etc\0./etc/omafaze-disk\0./etc/omafaze-disk/enrollment\0' >>"$list_file"
for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    printf './etc/omafaze-disk/enrollment/%s\0' "$f" >>"$list_file"
done
(cd "$d" && cpio --null --owner 0:0 -o -H newc <"$list_file") >"$out" 2>/dev/null
EOF
chmod +x "$W/bin/mkinitcpio-stub"

# Stub prospective-tuple binary (same math as sync sandbox stub;
# predictor falls back to prep's staged copy inside the sandbox).
cat >"$W/bin/omafaze-disk-stub" <<'EOF'
#!/usr/bin/env python3
import hashlib, importlib.util, json, os, struct, sys
args = sys.argv[1:]
if args[:1] == ["verify-enrollment"]:
    sys.exit(0)
def opt(*names):
    for n in names:
        if n in args:
            return args[args.index(n) + 1]
        for a in args:
            if a.startswith(n + "="):
                return a.split("=", 1)[1]
    return None
pred_path = os.environ.get("TEST_PREDICTOR", "/mnt/verified-scripts/predict-physical-uki-pcr.py")
spec = importlib.util.spec_from_file_location("predictor", pred_path)
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
uki = open(opt("--uki"), "rb").read()
auth = m.pe_authenticode_sha256(uki)
raw = open(opt("--event-log"), "rb").read()
off = 0
struct.unpack_from("<II", raw, off); off += 8 + 20
esz = struct.unpack_from("<I", raw, off)[0]; off += 4
_spec = raw[off:off + esz]
alg_sizes = {}
if len(_spec) >= 28:
    _na = struct.unpack_from("<I", _spec, 24)[0]
    _ao = 28
    for _ in range(_na):
        _a, _s = struct.unpack_from("<HH", _spec, _ao); _ao += 4
        alg_sizes[_a] = _s
off += esz
events = []
NAMES = {0x80000003: "EV_EFI_BOOT_SERVICES_APPLICATION", 3: "EV_NO_ACTION"}
while off < len(raw):
    pcr, typ, ndig = struct.unpack_from("<III", raw, off); off += 12
    dig = None
    for _ in range(ndig):
        alg = struct.unpack_from("<H", raw, off)[0]; off += 2
        dlen = alg_sizes[alg]
        if alg == 0x000B: dig = raw[off:off + dlen]
        off += dlen
    esz = struct.unpack_from("<I", raw, off)[0]; off += 4 + esz
    if dig: events.append((pcr, NAMES.get(typ, "EV_OTHER"), dig))
p4 = m.pcr4_predict(events, auth)
p7 = m.pcr7_replay_excl_final_image(events)
try:
    pe = struct.unpack_from("<I", uki, 0x3C)[0]
    opt_off = pe + 4 + 20
    certva, certsz = struct.unpack_from("<II", uki, opt_off + 112 + 32)
    if certva and certsz >= 8:
        dwlen = struct.unpack_from("<I", uki, certva)[0]
        p7blob = uki[certva + 8:certva + dwlen]
        import subprocess, tempfile
        with tempfile.TemporaryDirectory() as td:
            open(td + "/c.p7", "wb").write(p7blob)
            subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-in", td + "/c.p7",
                            "-print_certs", "-out", td + "/s.pem"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-in", td + "/s.pem", "-outform", "DER",
                            "-out", td + "/s.der"], check=True, capture_output=True)
            cert_der = open(td + "/s.der", "rb").read()
        dbvar_path = os.environ.get("TEST_DB_VAR", "")
        if dbvar_path and os.path.exists(dbvar_path):
            found = m.find_db_entry(open(dbvar_path, "rb").read(), cert_der)
            if found:
                p7 = m.ext(p7, m.authority_event_digest(found[0], found[1]))
except Exception:
    pass
p11 = m.uki_pcr11_from_pe(uki)
p12 = bytes(32)
cd = opt("--credentials-dir")
if cd:
    files = [(n, open(os.path.join(cd, n), "rb").read())
             for n in sorted(os.listdir(cd)) if n.endswith(".cred")]
    if files:
        p12 = m.ext(bytes(32), hashlib.sha256(m.credentials_archive(files)).digest())
print(json.dumps({
    "tuple": {"values": [v.hex() for v in (p4, p7, p11, p12)]},
    "authenticode_sha256": auth.hex(),
    "artifacts_sha256": hashlib.sha256(uki).hexdigest(),
}))
EOF
chmod +x "$W/bin/omafaze-disk-stub"
STUB_SHA=$(sha256sum -- "$W/bin/omafaze-disk-stub" | awk '{print $1}')
LOADER_SHA=$(sha256sum -- "$W/esp/loader/loader.conf" | awk '{print $1}')
export STUB_SHA LOADER_SHA

echo "== effective HOOKS (enrolled chain, host simulation) =="
WORK_DIR="$W" REPO_DIR="$ROOT" unshare -Urm bash -c '
    mount -t tmpfs tmpfs /etc/mkinitcpio.conf.d
    cp "$WORK_DIR/etc/mkinitcpio.conf.d/"*.conf /etc/mkinitcpio.conf.d/
    mount --bind "$WORK_DIR/etc/mkinitcpio.conf" /etc/mkinitcpio.conf
    mount -t tmpfs tmpfs /etc/omafaze-disk
    : > /etc/omafaze-disk/enrolled
    source /etc/mkinitcpio.conf
    source /etc/mkinitcpio.conf.d/00-omarchy-hooks.conf
    source "$REPO_DIR/integrations/omarchy/mkinitcpio-production.conf"
    source /etc/mkinitcpio.conf.d/omarchy_resume.conf
    source /etc/mkinitcpio.conf.d/zz-tpm-unlock.conf
    printf "%s\n" "${HOOKS[*]}" > "$WORK_DIR/effective-hooks.txt"
'
EFF=$(cat "$W/effective-hooks.txt" 2>/dev/null || true)
echo "effective HOOKS (enrolled): $EFF"
t "omafaze-disk in effective HOOKS" grep -q "omafaze-disk" "$W/effective-hooks.txt"
if grep -qwE "encrypt|sd-encrypt|tpm-unlock" "$W/effective-hooks.txt"; then
    echo "FAIL interactive/legacy hook in effective HOOKS"; FAIL=1
else
    echo "PASS no encrypt/sd-encrypt/tpm-unlock in effective HOOKS"
fi
t "resume preserved" grep -qw "resume" "$W/effective-hooks.txt"
t "splash preserved" grep -qw "omarchy-splash" "$W/effective-hooks.txt"

echo "== full prep wrapper with physical sandbox layout =="
EMBEDDED_SHA=$(sha256sum /usr/bin/omafaze-disk | awk '{print $1}')
export EMBEDDED_SHA
WORK_DIR="$W" REPO_DIR="$ROOT" unshare -Urm bash -c '
    set -uo pipefail
    mount --bind "$WORK_DIR/etc/mkinitcpio.conf" /etc/mkinitcpio.conf
    mount -t tmpfs tmpfs /etc/mkinitcpio.conf.d
    cp "$WORK_DIR/etc/mkinitcpio.conf.d/"*.conf /etc/mkinitcpio.conf.d/
    mount -t tmpfs tmpfs /etc/initcpio/install
    mount -t tmpfs tmpfs /etc/initcpio/hooks
    cp "$WORK_DIR/etc/initcpio/install/"* /etc/initcpio/install/
    cp "$WORK_DIR/etc/initcpio/hooks/"* /etc/initcpio/hooks/
    mount -t tmpfs tmpfs /var/lib
    mkdir -p /var/lib/sbctl/keys/db /var/lib/omafaze-disk \
        /var/lib/omafaze-g3-unlock-evidence-test/raw
    cp "$WORK_DIR/sbctl/keys/db/db.key" "$WORK_DIR/sbctl/keys/db/db.pem" /var/lib/sbctl/keys/db/
    cp "$WORK_DIR/evidence/raw/handoff.json" /var/lib/omafaze-g3-unlock-evidence-test/raw/
    mkdir -p /var/lib/omarchy
    mount -t tmpfs tmpfs /var/lib/omarchy
    mount -t tmpfs tmpfs /etc/omafaze-disk
    cp "$WORK_DIR/etc/omafaze-disk/cmdline" /etc/omafaze-disk/cmdline
    mount --bind "$WORK_DIR/bin/mkinitcpio-stub" /usr/bin/mkinitcpio
    cp "$WORK_DIR/vconsole.conf" /etc/vconsole.conf 2>/dev/null || true
    env G2_TEST_MODE=1 ESP_DIR="$WORK_DIR/esp" EFIVARS_DIR="$WORK_DIR/efivars" OMAFAZE_ESP_PARTUUID=11111111-2222-3333-4444-555555555555 \
      ENROLLMENT_BUNDLE="$WORK_DIR/bundle" OMAFAZE_EVENTLOG_BIN="$WORK_DIR/eventlog.bin" \
      SIGNING_KEY=/var/lib/sbctl/keys/db/db.key SIGNING_CERT=/var/lib/sbctl/keys/db/db.pem \
      OMAFAZE_DISK_BIN="$WORK_DIR/bin/omafaze-disk-stub" \
      EXPECTED_DISK_SHA256="$STUB_SHA" \
      EXPECTED_EMBEDDED_DISK_SHA256="$EMBEDDED_SHA" \
      EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA" \
      OUT_DIR="$WORK_DIR/out" \
      bash "$REPO_DIR/scripts/g3-prepare-production-candidate.sh"
    printf "# stale global fragment\n" > /etc/mkinitcpio.conf.d/01-omafaze-disk.conf
    if env G2_TEST_MODE=1 ESP_DIR="$WORK_DIR/esp" EFIVARS_DIR="$WORK_DIR/efivars" OMAFAZE_ESP_PARTUUID=11111111-2222-3333-4444-555555555555 \
      ENROLLMENT_BUNDLE="$WORK_DIR/bundle" OMAFAZE_EVENTLOG_BIN="$WORK_DIR/eventlog.bin" \
      SIGNING_KEY=/var/lib/sbctl/keys/db/db.key SIGNING_CERT=/var/lib/sbctl/keys/db/db.pem \
      OMAFAZE_DISK_BIN="$WORK_DIR/bin/omafaze-disk-stub" \
      EXPECTED_DISK_SHA256="$STUB_SHA" EXPECTED_EMBEDDED_DISK_SHA256="$EMBEDDED_SHA" \
      EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA" \
      OUT_DIR="$WORK_DIR/out-stale" \
      bash "$REPO_DIR/scripts/g3-prepare-production-candidate.sh" >"$WORK_DIR/stale.log" 2>&1; then
        echo 0 >"$WORK_DIR/stale-rc.txt"
    else
        echo $? >"$WORK_DIR/stale-rc.txt"
    fi
    rm -f /etc/mkinitcpio.conf.d/01-omafaze-disk.conf
' >"$TMP/wrapper.log" 2>&1; rc=$?
t "prep wrapper exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "G3_CANDIDATE_PREPARED" "$TMP/wrapper.log"; t "candidate prepared verdict" test $? -eq 0
grep -q "built initrd hook inspection.*PASS" "$TMP/wrapper.log"; t "prep built-initrd inspection PASS" test $? -eq 0
grep -q "source=explicit-env" "$TMP/wrapper.log"; t "signing source labelled" test $? -eq 0
STALE_RC=$(cat "$W/stale-rc.txt" 2>/dev/null || echo 0)
t "stale global fragment refused (rc=$STALE_RC)" test "${STALE_RC:-0}" -ne 0
grep -q "obsolete global fragment" "$W/stale.log"; t "stale global fragment refusal named" test $? -eq 0
t "stale global fragment refused before signing/publication" test ! -e "$W/out-stale/state/pending-candidate/candidate.efi"

CAND="$W/out/state/pending-candidate/candidate.efi"
t "candidate exists" test -s "$CAND"
python3 - "$ROOT/scripts/predict-physical-uki-pcr.py" "$CAND" "$TMP/cand-initrd.img" <<'PYEOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
data = open(sys.argv[2], "rb").read()
secs, _ = m.pe_sections(data)
vs, rs, rp = secs[b".initrd"]
open(sys.argv[3], "wb").write(data[rp:rp + vs])
PYEOF
lsinitcpio "$TMP/cand-initrd.img" >"$TMP/cand-listing.txt" 2>/dev/null
t "lsinitcpio listing of built initrd" test $? -eq 0
grep -qE '(^|/)hooks/omafaze-disk$' "$TMP/cand-listing.txt"; t "omafaze-disk hook embedded" test $? -eq 0
for bad in encrypt sd-encrypt tpm-unlock; do
    if grep -qE "(^|/)hooks/$bad$" "$TMP/cand-listing.txt"; then
        echo "FAIL hooks/$bad embedded in candidate"; FAIL=1
    else
        echo "PASS hooks/$bad absent from candidate"
    fi
done
_omf=$(grep -nE '(^|/)hooks/omafaze-disk$' "$TMP/cand-listing.txt" | head -n1 | cut -d: -f1)
_fs=$(grep -nE '(^|/)hooks/filesystems$' "$TMP/cand-listing.txt" | head -n1 | cut -d: -f1 || true)
t "omafaze-disk precedes filesystems" test -n "$_fs" -a "$_omf" -lt "$_fs"
grep -qE '(^|/)hooks/resume$' "$TMP/cand-listing.txt"; t "resume hook preserved" test $? -eq 0
grep -qE '(^|/)hooks/omarchy-splash$' "$TMP/cand-listing.txt"; t "splash hook preserved" test $? -eq 0
for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    grep -q "etc/omafaze-disk/enrollment/$f" "$TMP/cand-listing.txt"
    t "enrollment embedded: $f" test $? -eq 0
done
mkdir -p "$TMP/extract"
(cd "$TMP/extract" && lsinitcpio -x "$TMP/cand-initrd.img") >/dev/null 2>&1
if [[ -x /usr/bin/omafaze-disk && -s $TMP/extract/usr/bin/omafaze-disk ]]; then
    t "embedded binary provenance == installed" test "$(sha256sum -- "$TMP/extract/usr/bin/omafaze-disk" | awk '{print $1}')" = "$(sha256sum -- /usr/bin/omafaze-disk | awk '{print $1}')"
else
    echo "SKIP binary provenance compare (no installed /usr/bin/omafaze-disk)"
fi

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 PREPARE WRAPPER LAYOUT TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
