#!/usr/bin/env bash
# Isolated test for omafaze-omarchy-sync Insyde credential packaging.
#
# Runs prepare-candidate in a bubblewrap sandbox with stubbed
# pacman/mkinitcpio/ukify/sbverify and a computing omafaze-disk
# stub (real predictor math over a synthetic binary event log),
# fake ESP/efivars/eventlog binds. Cases:
#   A. OMAFAZE_FIRMWARE_PROFILE=insyde-systemd-stub-v1 with loader
#      credentials present -> prepare succeeds, credentials packed
#      into pending bundle, stub CLI received --profile insyde +
#      --credentials-dir.
#   B. Profile unset (OVMF default) with credentials present ->
#      companion-cred refusal (existing behavior preserved).
# The sync copy under test has only the hardcoded
# /usr/bin/omafaze-disk path redirected to the stub; all other
# logic is the shipped script verbatim.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
command -v bwrap >/dev/null 2>&1 || { echo "SKIP sync-insyde test: bwrap missing"; exit 0; }

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-sync-test.XXXXXXXX")
GT_USR_LIB_PYTHONPATH=$(echo "$ROOT"/target/test-tmp/guest-tools3/root/usr/lib/python*/site-packages | cut -d' ' -f1)
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP"; fi' EXIT

setup_case() { # $1=case dir
    local c="$1"
    mkdir -p "$c/enrollbundle"
    printf '{"schema_version":1,"fake":true}' >"$c/enrollbundle/enrollment.json"
    printf 'fake-signer-pub' >"$c/enrollbundle/signer.pub"
    printf 'fake-sealed-pub' >"$c/enrollbundle/sealed.pub"
    printf 'fake-sealed-priv' >"$c/enrollbundle/sealed.priv"
    mkdir -p "$c/esp/loader/entries" "$c/esp/loader/credentials" \
        "$c/esp/EFI/systemd" "$c/esp/EFI/Linux" \
        "$c/state/keys" "$c/store/keys" "$c/modules/6.0-test" \
        "$c/etc" "$c/efivars" "$c/bin"
    printf 'fake-kernel' >"$c/modules/6.0-test/vmlinuz"
    printf 'linux-omarchy\n' >"$c/modules/6.0-test/pkgbase"
    printf 'CONFIG_BTRFS_FS=y\nCONFIG_CRYPTO_AES=y\nCONFIG_CRYPTO_XTS=y\nCONFIG_INPUT_KEYBOARD=y\nCONFIG_VT_CONSOLE=y\nCONFIG_NVME_CORE=m\nCONFIG_BLK_DEV_NVME=m\nCONFIG_BLK_DEV_DM=m\nCONFIG_DM_CRYPT=m\nCONFIG_FAT_FS=m\nCONFIG_VFAT_FS=m\nCONFIG_NLS_CODEPAGE_437=y\nCONFIG_NLS_ASCII=y\nCONFIG_NLS_ISO8859_1=m\nCONFIG_NLS_UTF8=m\n' >"$c/modules/6.0-test/config"
    printf 'default omarchy-test.conf\ntimeout 0\n' >"$c/esp/loader/loader.conf"
    cat >"$c/esp/loader/entries/omarchy-test.conf" <<EOF
title Test
linux /omarchy-test/vmlinuz
initrd /omarchy-test/initramfs.img
options root=/dev/mapper/root rw
EOF
    # Representative physical ESP layout: previous kernel entry +
    # native snapshot entries 135-139 (all structurally valid:
    # referenced files exist, snapshot filename<->subvol consistent).
    mkdir -p "$c/esp/prev-kernel"
    printf 'prev-kernel' >"$c/esp/prev-kernel/vmlinuz"
    printf 'prev-initrd' >"$c/esp/prev-kernel/initramfs.img"
    cat >"$c/esp/loader/entries/omarchy-aabbccdd-linux-omarchy-6.9.4.conf" <<EOF
title Omarchy Linux (previous)
linux /prev-kernel/vmlinuz
initrd /prev-kernel/initramfs.img
options cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:root root=/dev/mapper/root rw rootflags=subvol=/@
EOF
    for n in 135 136 137 138 139; do
        mkdir -p "$c/esp/snap-$n"
        printf 'snap-kernel-%s' "$n" >"$c/esp/snap-$n/vmlinuz"
        printf 'snap-initrd-%s' "$n" >"$c/esp/snap-$n/initramfs.img"
        cat >"$c/esp/loader/entries/omarchy-c4f909f1-linux-omarchy-11f303224825-snapshot-$n.conf" <<EOF
title Omarchy Linux (snapshot $n)
linux /snap-$n/vmlinuz
initrd /snap-$n/initramfs.img
options cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:root root=/dev/mapper/root rw rootflags=subvol=/@/.snapshots/$n/snapshot
EOF
    done
    if [[ ${BAD_ENTRY:-0} == "1" ]]; then
        cat >"$c/esp/loader/entries/omarchy-c4f909f1-linux-omarchy-11f303224825-snapshot-140.conf" <<EOF
title Omarchy Linux (snapshot 140)
linux /snap-139/vmlinuz
initrd /snap-139/initramfs.img
options root=/dev/mapper/root rw rootflags=subvol=/@/.snapshots/139/snapshot
EOF
    fi
    printf 'dummy-recovery-uki' >"$c/esp/EFI/Linux/omafaze-recovery.efi"
    printf 'dummy-stack-bytes' >"$c/esp/EFI/systemd/systemd-bootx64.efi"
    printf 'dummy-current-uki' >"$c/esp/EFI/Linux/omafaze-test.efi"
    printf 'fake-cred-one' >"$c/esp/loader/credentials/a-test.cred"
    printf 'fake-cred-two' >"$c/esp/loader/credentials/b-test.cred"
    touch "$c/etc/enrolled"
    _esp_tok="omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555"
    case "${BAD_ESP:-}" in
        missing) _esp_tok="" ;;
        duplicate) _esp_tok="omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555" ;;
        malformed) _esp_tok="omafaze.esp=/dev/vda1" ;;
    esac
    printf 'root=/dev/mapper/omafaze-root rw omafaze.unlock=1 rootflags=subvol=%s omafaze.fallback=omarchy-test.conf %s\n' "${TEST_SUBVOL:-/@}" "$_esp_tok" >"$c/etc/cmdline"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$c/store/keys/db.key" \
        -out "$c/store/keys/db.crt" -days 2 -subj "/CN=G3-Sync-Test-DB" >/dev/null 2>&1
    openssl x509 -in "$c/store/keys/db.crt" -outform DER -out "$c/db.der"
    python3 - "$c" <<'PYEOF'
import os, struct, sys
c = sys.argv[1]
_g = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
for _v in ("PK", "KEK"):
    open(f"{c}/efivars/{_v}-{_g}", "wb").write(struct.pack("<I", 7) + b"fake-esl-bytes")
open(f"{c}/efivars/SecureBoot-{_g}", "wb").write(struct.pack("<I", 7) + b"\x01")
cert = open(f"{c}/db.der", "rb").read()
owner = bytes(range(16))
sig_list = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072") + struct.pack(
    "<III", 28 + 16 + len(cert), 0, 16 + len(cert)) + owner + cert
dbvar = struct.pack("<I", 7) + sig_list
open(f"{c}/dbvar.bin", "wb").write(dbvar)
open(f"{c}/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f", "wb").write(dbvar)
PYEOF
    for k in PK.esl KEK.esl db.esl dbx.esl; do printf 'dummy-esl\n' >"$c/state/keys/$k"; done
    python3 - "$c" <<'PYEOF'
import os, struct, sys
c = sys.argv[1]
# LoaderEntrySelected efivar: attrs + UTF-16LE name
name = "omafaze-test.efi".encode("utf-16-le") + b"\x00\x00"
open(f"{c}/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f", "wb").write(struct.pack("<I", 7) + name)
override = os.environ.get("TEST_EFI_OVERRIDE")
if override:
    open(f"{c}/efivars/{override}-test-guid", "wb").write(b"operator preference")
# Synthetic binary TCG2 event log (Type #1 boot shape)
def H(b):
    import hashlib; return hashlib.sha256(b).digest()
log = struct.pack("<II", 0, 3) + bytes(20)
spec = b"Spec ID Event03\0" + struct.pack("<I", 0) + bytes([2, 0, 2, 1]) \
    + struct.pack("<I", 1) + struct.pack("<H", 0x000B) + struct.pack("<H", 32) + b"\x00"
log += struct.pack("<I", len(spec)) + spec
for pcr, kind, dig in ((4, 0x80000003, H(b"loader")), (4, 0x80000003, H(b"kernel")),
                       (7, 0x80000001, H(b"p7a")), (7, 0x80000001, H(b"p7b"))):
    log += struct.pack("<II", pcr, kind) + struct.pack("<I", 1) \
        + struct.pack("<H", 0x000B) + dig + struct.pack("<I", 0)
vendor_guid = bytes.fromhex("61dfe48bca93d211aa0d00e098032b8c")
sig_list = open(f"{c}/dbvar.bin", "rb").read()[4:]
for name, payload in (("SecureBoot", b"\x01"), ("PK", b"fake-esl-bytes"),
                      ("KEK", b"fake-esl-bytes"), ("db", sig_list), ("dbx", b"")):
    name_u16 = name.encode("utf-16-le")
    event = vendor_guid + struct.pack("<QQ", len(name_u16) // 2, len(payload)) + name_u16 + payload
    log += struct.pack("<II", 7, 0x80000001) + struct.pack("<I", 1) \
        + struct.pack("<H", 0x000B) + H(event) + struct.pack("<I", len(event)) + event
open(f"{c}/eventlog.bin", "wb").write(log)
open(f"{c}/manifest.txt", "w").write("boot_id=22222222-2222-2222-2222-222222222222\n")
PYEOF
    cat >"$c/bin/pacman" <<'EOF'
#!/bin/sh
case " $* " in
  *"-Qql"*) echo "/usr/lib/modules/6.0-test/vmlinuz" ;;
  *) echo "linux-omarchy 6.0-test" ;;
esac
EOF
    cat >"$c/bin/mkinitcpio" <<'EOF'
#!/bin/sh
set -eu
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
[ -n "$out" ] && [ -n "$kver" ] || exit 1
HOOKS=(); MODULES=(); BINARIES=(); FILES=()
if [ -n "$conf" ]; then
    . "$conf"
else
    . /etc/mkinitcpio.conf
    for f in /etc/mkinitcpio.conf.d/*.conf; do . "$f"; done
fi
case " ${HOOKS[*]} " in
    *" omafaze-disk "*) ;;
    *) echo "stub mkinitcpio: omafaze-disk hook absent" >&2; exit 1 ;;
esac
for bad in encrypt sd-encrypt tpm-unlock; do
    case " ${HOOKS[*]} " in
        *" $bad "*) echo "stub mkinitcpio: forbidden hook $bad" >&2; exit 1 ;;
    esac
done
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
mkdir -p "$d/hooks" "$d/usr/bin" "$d/usr/lib/modules/$kver/kernel" "$d/etc/omafaze-disk/enrollment"
for h in "${HOOKS[@]}"; do
    if [ "$h" = omafaze-disk ] && [ -f /etc/initcpio/hooks/omafaze-disk ]; then
        cp /etc/initcpio/hooks/omafaze-disk "$d/hooks/$h"
    else
        printf 'stub-hook-%s' "$h" >"$d/hooks/$h"
    fi
done
{
    printf 'EARLYHOOKS=""\n'
    printf 'HOOKS="%s"\n' "${HOOKS[*]}"
    printf 'LATEHOOKS=""\nCLEANUPHOOKS=""\nEMERGENCYHOOKS=""\n'
} >"$d/config"
for m in nvme nvme-core dm-mod dm-crypt fat vfat nls_cp437 nls_ascii nls_iso8859-1 nls_utf8; do
    printf 'module-%s' "$m" >"$d/usr/lib/modules/$kver/kernel/$m.ko"
done
printf 'kernel/fs/btrfs/btrfs.ko\n' >"$d/usr/lib/modules/$kver/modules.builtin"
if [ -x /usr/bin/omafaze-disk ]; then cp /usr/bin/omafaze-disk "$d/usr/bin/omafaze-disk"; else cp /w/bin/omafaze-disk "$d/usr/bin/omafaze-disk"; fi
chmod +x "$d/usr/bin/omafaze-disk"
if [ -n "${STUB_VARY:-}" ]; then printf '%s' "$STUB_VARY" >"$d/stub-vary.txt"; fi
mkdir -p "$d/usr/lib"
ln -s usr/lib "$d/lib"; ln -s usr/lib "$d/lib64"
cp -L /usr/lib64/ld-linux-x86-64.so.2 "$d/usr/lib/ld-linux-x86-64.so.2"
copy_with_libs() {
  _src="$1"; _dst="$2"
  cp -L "$_src" "$d/usr/bin/$_dst" || return 1
  chmod +x "$d/usr/bin/$_dst" || true
  for _lib in $(ldd "$_src" 2>/dev/null | awk '/=> \//{print $3}'); do
    cp -L "$_lib" "$d/usr/lib/$(basename "$_lib")" 2>/dev/null || true
  done
}
for _b in tr dmsetup mount umount blkid; do copy_with_libs "/usr/bin/$_b" "$_b"; done
for _mp in /usr/bin/modprobe /bin/modprobe /sbin/modprobe; do
  if [ -x "$_mp" ]; then copy_with_libs "$_mp" modprobe; break; fi
done
copy_with_libs /usr/lib/initcpio/busybox busybox
ln -s busybox "$d/usr/bin/sh"
if [ -e /usr/lib/libtss2-tcti-device.so.0 ]; then
  cp -L /usr/lib/libtss2-tcti-device.so.0 "$d/usr/lib/libtss2-tcti-device.so.0"
  for _lib in $(ldd /usr/lib/libtss2-tcti-device.so.0 2>/dev/null | awk '/=> \//{print $3}'); do
    cp -L "$_lib" "$d/usr/lib/$(basename "$_lib")" 2>/dev/null || true
  done
fi
for _lib in $(ldd "$d/usr/bin/omafaze-disk" 2>/dev/null | awk '/=> \//{print $3}'); do
  cp -L "$_lib" "$d/usr/lib/$(basename "$_lib")" 2>/dev/null || true
done
if [ -f /etc/omafaze-disk/enrolled ] && [ -d "${ENROLLMENT_BUNDLE:-}" ]; then
  for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    cp "$ENROLLMENT_BUNDLE/$f" "$d/etc/omafaze-disk/enrollment/$f"
  done
fi
(cd "$d" && find . -print0 | cpio --null --owner 0:0 -o -H newc) >"$out" 2>/dev/null
EOF
    cat >"$c/bin/omafaze-disk" <<'EOF'
#!/usr/bin/env python3
import hashlib, importlib.util, json, os, struct, sys
with open(os.environ.get("STUB_ARGV_LOG", "/dev/null"), "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
args = sys.argv[1:]
def opt(*names):
    for n in names:
        if n in args:
            return args[args.index(n) + 1]
        for a in args:
            if a.startswith(n + "="):
                return a.split("=", 1)[1]
    return None
if args[:1] == ["verify-enrollment"]:
    sys.exit(0)
if args[:1] == ["rollout-status"]:
    _st = "/w/state"
    if os.path.exists(_st + "/active/authorities.json") and not os.path.exists(_st + "/active/intent.json"):
        sys.exit("Missing canonical active-rollout entry: intent.json")
    if os.path.exists(_st + "/.stub-cancelled"):
        _out = {"phase": "idle", "anchor_position": "idle", "phase_consistent": True}
    elif os.path.exists(_st + "/.stub-finalized"):
        _out = {"phase": "idle", "anchor_position": "idle", "phase_consistent": True}
    elif os.path.exists(_st + "/active/phase.json"):
        try:
            _ph = json.load(open(_st + "/active/phase.json")).get("phase", "awaiting_boot")
        except Exception:
            _ph = "awaiting_boot"
        _pos = "transition"
        if _ph == "complete":
            _pos = "cancel" if os.path.exists(_st + "/.stub-protected-cancel") else "final"
        _out = {"phase": _ph, "anchor_position": _pos, "phase_consistent": True, "handoff_consistent": True}
    else:
        _out = {"phase": "idle", "anchor_position": "idle", "phase_consistent": True}
    print(json.dumps(_out))
    sys.exit(0)
spec = importlib.util.spec_from_file_location("predictor", os.environ["TEST_PREDICTOR"])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
uki = open(opt("--uki"), "rb").read()
auth = m.pe_authenticode_sha256(uki)
# Parse binary TCG2 log minimally.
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
    cat >"$c/bin/bootctl" <<'EOF'
#!/bin/sh
echo "bootctl $*" >>"$STUB_ARGV_LOG"
exit 0
EOF
    cat >"$c/bin/tpm2_nvread" <<'EOF'
#!/usr/bin/env python3
import sys

sys.stdout.buffer.write(bytes([1 if sys.argv[-1] == "0x01500141" else 2]) * 32)
EOF
    cat >"$c/bin/sync" <<'EOF'
#!/usr/bin/bash
set -euo pipefail
/usr/bin/sync "$@"
if [[ -f /w/state/.finalize-cut ]]; then
  _fcut=$(cat /w/state/.finalize-cut)
  case "$_fcut/${1:-}" in
    before-loader//w/esp/loader/loader.conf.*)
      rm /w/state/.finalize-cut
      kill -KILL "$PPID" ;;
    after-loader//w/esp/loader)
      if grep -q '^default omafaze-' /w/esp/loader/loader.conf; then
        rm /w/state/.finalize-cut
        kill -KILL "$PPID"
      fi ;;
  esac
fi
[[ -f /w/state/.cancel-cut && -f /w/state/cancel-cleanup.json ]] || exit 0
cut=$(cat /w/state/.cancel-cut)
case "$cut/${1:-}" in
  loader//w/esp/loader)
    [[ -e /w/esp/loader/omafaze-fallback.txt ]] || exit 0 ;;
  receipt//w/esp/loader)
    [[ ! -e /w/esp/loader/omafaze-fallback.txt ]] || exit 0 ;;
  pending//w/state/archive)
    [[ ! -e /w/state/pending-candidate ]] || exit 0 ;;
  *) exit 0 ;;
esac
rm /w/state/.cancel-cut
kill -KILL "$PPID"
EOF
    cat >"$c/bin/omafaze-coordinator" <<'EOF'
#!/bin/sh
echo "coordinator $*" >>"$STUB_ARGV_LOG"
case "$1" in
  --help|-h)
    echo "Commands: stage validate-bundle reconcile-protected clear-complete request-cancel"
    ;;
  validate-bundle)
    echo BUNDLE_VALIDATED
    ;;
  stage)
    mkdir -p /w/state/active
    cp /w/staged-bundle/intent.json /w/state/active/intent.json
    printf '{"phase":"prepared"}\n' >/w/state/active/phase.json
    echo STAGED
    ;;
  request-cancel)
    mkdir -p /w/state/active
    printf '{"phase":"cancel_intent"}\n' >/w/state/active/phase.json
    echo CANCEL_INTENT_RECORDED
    ;;
  reconcile-protected)
    if grep -q cancel_intent /w/state/active/phase.json 2>/dev/null || { grep -q '"phase":"complete"' /w/state/active/phase.json 2>/dev/null && [ -f /w/state/.stub-protected-cancel ]; }; then
      if [ -f /w/state/.fail-v2-pre-restore ] && [ -f /w/state/.stub-protected-cancel ]; then
        rm /w/state/.fail-v2-pre-restore
        echo "Migration cancellation refused: authorized target dbx is already active" >&2
        exit 1
      fi
      : >/w/state/.stub-protected-cancel
      printf '{"phase":"complete"}\n' >/w/state/active/phase.json
      mkdir -p /w/state/issuer
      printf '{"anchor":{"index":22020417},"witness":{"index":22020418}}\n' >/w/state/issuer/issuer-enrollment.json
      python3 -c "import json; json.dump({'state':'idle','generation':8,'nv_debits':18,'anchor':{'name':[0]*32,'value':[1]*32},'witness':{'name':[0]*32,'value':[2]*32}}, open('/w/state/issuer/issuer-attempt.json','w'))"
      if [ "$(cat /w/state/.cancel-cut 2>/dev/null)" = protected ]; then
        rm /w/state/.cancel-cut
        kill -KILL "$PPID"
      fi
      echo COMPLETE
    elif [ "${OMAFAZE_FAKE_FINAL:-}" = "1" ]; then
      printf '{"phase":"complete"}\n' >/w/state/active/phase.json
      echo COMPLETE
    else
      # Simulate coordinator publication of the candidate UKI.
      _intent=""
      for a in "$@"; do case "$a" in --intent) _next=1;; *) if [ "${_next:-}" = "1" ]; then _intent="$a"; _next=0; fi;; esac; done
      _manifest=$(python3 -c "import json,sys; print(bytes(json.load(open(sys.argv[1]))['manifest']).hex())" "$_intent")
      mkdir -p /w/esp/EFI/Linux
      cp /w/state/pending-candidate/candidate.efi "/w/esp/EFI/Linux/omafaze-${_manifest}.efi"
      printf '{"phase":"awaiting_boot"}\n' >/w/state/active/phase.json
      echo AWAITING_CANDIDATE_BOOT
    fi
    ;;
  clear-complete)
    if [ -f /w/state/.stub-protected-cancel ]; then
      if [ -f /w/state/.interrupt-clear ]; then
        rm /w/state/.interrupt-clear
        exit 91
      fi
      : >/w/state/.stub-cancelled
    else
      : >/w/state/.stub-finalized
    fi
    mkdir -p /w/state/issuer
    python3 -c "import json; json.dump({'state':'idle','generation':8,'nv_debits':18,'anchor':{'name':[0]*32,'value':[1]*32},'witness':{'name':[0]*32,'value':[2]*32}}, open('/w/state/issuer/issuer-attempt.json','w'))"
    rm -f /w/state/active/phase.json /w/state/active/intent.json
    if [ "$(cat /w/state/.cancel-cut 2>/dev/null)" = cleared ]; then
      rm /w/state/.cancel-cut
      kill -KILL "$PPID"
    fi
    echo CLEARED
    ;;
  commit-migration-firmware-update)
    if [[ ${2:-} == "--help" ]]; then
      [ "${TEST_V2_COORD_SUPPORT:-0}" = 1 ] && exit 0 || exit 2
    fi
    echo COMMIT_CALLED >>/w/stub-argv.log
    echo FIRMWARE_UPDATE_COMMITTED
    ;;
  apply-migration-dbx)
    echo APPLY_CALLED >>/w/stub-argv.log
    echo DBX_APPLIED
    ;;
  *)
    echo "stub coordinator unexpected: $*" >&2; exit 1
    ;;
esac
EOF
    chmod +x "$c/bin/"*
    if [[ -x /usr/bin/omafaze-disk ]]; then
        EMBEDDED_SHA=$(sha256sum -- /usr/bin/omafaze-disk | awk '{print $1}')
    else
        EMBEDDED_SHA=$(sha256sum -- "$c/bin/omafaze-disk" | awk '{print $1}')
    fi
    export EMBEDDED_SHA
    mkdir -p "$c/verified"
    sed -e 's|/usr/bin/omafaze-disk|/w/bin/omafaze-disk|g' \
        -e 's|/usr/bin/omafaze-coordinator|/w/bin/omafaze-coordinator|g' \
        "$ROOT/integrations/omarchy/omafaze-omarchy-sync" >"$c/verified/omafaze-omarchy-sync"
    chmod +x "$c/verified/omafaze-omarchy-sync"
    mkdir -p "$c/pyhook"
    cat >"$c/pyhook/sitecustomize.py" <<'PYHOOK'
import os, signal
from pathlib import Path

_orig_replace = os.replace
_orig_fsync = os.fsync
_marker_dir_armed = False

def _cut_now(cut_file):
    try:
        os.unlink(cut_file)
    except OSError:
        pass
    try:
        os.kill(os.getppid(), signal.SIGKILL)
    except OSError:
        pass
    os._exit(137)

def _hook_replace(src, dst, *a, **kw):
    global _marker_dir_armed
    if str(dst) == "/w/state/loader-deployed.sha256":
        fcut = Path("/w/state/.finalize-cut")
        if fcut.is_file() and fcut.read_text().strip() == "before-marker-replace":
            _cut_now(str(fcut))
        _orig_replace(src, dst, *a, **kw)
        _marker_dir_armed = True
        return
    return _orig_replace(src, dst, *a, **kw)

def _hook_fsync(fd):
    global _marker_dir_armed
    if _marker_dir_armed:
        try:
            st = os.fstat(fd)
            dst_st = os.stat("/w/state")
            if (st.st_dev, st.st_ino) == (dst_st.st_dev, dst_st.st_ino):
                _marker_dir_armed = False
                ccut = Path("/w/state/.cancel-cut")
                if ccut.is_file() and ccut.read_text().strip() == "marker":
                    _cut_now(str(ccut))
                fcut = Path("/w/state/.finalize-cut")
                if fcut.is_file() and fcut.read_text().strip() == "after-marker-before-dirsync":
                    _cut_now(str(fcut))
        except OSError:
            pass
    return _orig_fsync(fd)

os.replace = _hook_replace
os.fsync = _hook_fsync
PYHOOK
    cp "$ROOT/integrations/omarchy/mkinitcpio-production.conf" "$c/verified/"
    cp "$ROOT/integrations/omarchy/validate-initramfs.py" "$c/verified/"
}

run_case() { # $1=case-name $2=profile-env-value(or UNSET)
    local profile="$2" c="$TMP/$1"
    setup_case "$c"
    local -a envs=(
        --setenv PATH "/w/bin:/usr/bin:/bin"
        --setenv OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES 1
        --setenv OMAFAZE_STATE_DIR "/w/state"
        --setenv OMARCHY_BOOT_STORE "/w/store"
        --setenv OMARCHY_BOOT_MODULES "/w/modules"
        --setenv OMAFAZE_BOOT_DIR "/w/esp"
        --setenv TEST_PREDICTOR "/repo/scripts/predict-physical-uki-pcr.py"
        --setenv STUB_DISK_SHA "$(sha256sum -- "$c/bin/omafaze-disk" | awk '{print $1}')"
        --setenv TEST_DEPLOY "${TEST_DEPLOY:-}"
        --setenv TEST_EFI_OVERRIDE "${TEST_EFI_OVERRIDE:-}"
        --setenv TEST_CANCEL_CUT "${TEST_CANCEL_CUT:-}"
        --setenv TEST_GENESIS "${TEST_GENESIS:-}"
        --setenv TEST_GENESIS_TAMPER "${TEST_GENESIS_TAMPER:-}"
        --setenv TEST_LIFECYCLE "${TEST_LIFECYCLE:-}"
        --setenv STUB_VARY "${STUB_VARY:-}"
        --setenv EXPECTED_EMBEDDED_DISK_SHA256 "$EMBEDDED_SHA"
        --setenv LOADER_SHA_VALUE "$(sha256sum -- "$c/esp/loader/loader.conf" | awk '{print $1}')"
        --setenv TEST_DB_VAR "$c/dbvar.bin"
        --setenv STUB_ARGV_LOG "/w/stub-argv.log"
        --setenv PYTHONPATH "/w/pyhook:$GT_USR_LIB_PYTHONPATH"
    )
    if [[ $profile != "UNSET" ]]; then
        envs+=(--setenv OMAFAZE_FIRMWARE_PROFILE "$profile")
        envs+=(--setenv ENROLLMENT_BUNDLE "/w/enrollbundle")
    fi
    cat >"$c/inner.sh" <<'INNEREOF'
#!/usr/bin/env bash
set -uo pipefail
mkdir -p /etc/omafaze-disk /etc/mkinitcpio.conf.d /etc/initcpio/hooks
cp /w/etc/cmdline /etc/omafaze-disk/cmdline
cp /w/etc/enrolled /etc/omafaze-disk/enrolled
mkdir -p /var/lib/omafaze-disk/enrollment
cp /w/enrollbundle/* /var/lib/omafaze-disk/enrollment/
printf 'MODULES=()\nBINARIES=()\nFILES=()\nHOOKS=(base udev keyboard autodetect modconf keymap consolefont block encrypt filesystems fsck)\n' > /etc/mkinitcpio.conf
cp /repo/integrations/omarchy/mkinitcpio-hook-omafaze-disk /etc/initcpio/hooks/omafaze-disk
if [[ ${TEST_LIFECYCLE:-} == "v2-domain-guards" ]]; then
  python3 - <<'PYEOF'
import hashlib, json
from pathlib import Path
Path("/w/staged-bundle").mkdir(parents=True, exist_ok=True)
Path("/w/staged-bundle/intent.json").write_text(json.dumps({"schema_version": 2, "manifest": [0xaa]*32}))
Path("/w/staged-bundle/authorities.json").write_text(json.dumps({
    "schema_version": 1,
    "unseal_policy_ref": list(hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()),
}))
PYEOF
  set +e
  bash /verified/omafaze-omarchy-sync deploy-transition /w/staged-bundle >/w/v2-guard-prod.log 2>&1
  echo "V2_PROD_DOMAIN_RC=$?"
  python3 - <<'PYEOF'
import hashlib, json
from pathlib import Path
Path("/w/staged-bundle/authorities.json").write_text(json.dumps({
    "schema_version": 1,
    "unseal_policy_ref": list(hashlib.sha256(b"omafaze-disk/disposable/unseal-policy/v1").digest()),
}))
PYEOF
  TEST_V2_COORD_SUPPORT=0 bash /verified/omafaze-omarchy-sync deploy-transition /w/staged-bundle >/w/v2-guard-coord.log 2>&1
  echo "V2_NO_COORD_RC=$?"
  set -e
  cat /w/v2-guard-prod.log /w/v2-guard-coord.log
  exit 0
fi
if [[ ${TEST_LIFECYCLE:-} == "recovery-empty-keys" ]]; then
  rm -f /w/state/keys/*.esl
  python3 - <<'PYEOF'
import hashlib, struct
from pathlib import Path
for name in ("PK", "KEK"):
    p = Path(f"/sys/firmware/efi/efivars/{name}-8be4df61-93ca-11d2-aa0d-00e098032b8c")
    p.write_bytes(struct.pack("<I", 0x27) + p.read_bytes()[4:])
_db = Path("/sys/firmware/efi/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f")
_db.write_bytes(struct.pack("<I", 0x27) + _db.read_bytes()[4:])
import subprocess
Path("/tmp/rec-kernel").write_bytes(b"recovery-kernel")
Path("/tmp/rec-initrd").write_bytes(b"recovery-initrd")
subprocess.run(["ukify", "build", "--linux=/tmp/rec-kernel", "--initrd=/tmp/rec-initrd",
                "--cmdline=omafaze.recovery=1 root=/dev/mapper/root rw", "--uname=6.0-test",
                "--stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
                "--output=/tmp/rec.pe"], check=True)
subprocess.run(["/usr/lib/systemd/systemd-sbsign", "sign", "--private-key", "/w/store/keys/db.key",
                "--certificate", "/w/store/keys/db.crt", "/tmp/rec.pe",
                "--output=/tmp/rec-signed.pe"], check=True, capture_output=True)
rec = Path("/tmp/rec-signed.pe").read_bytes()
digest = hashlib.sha256(rec).hexdigest()
name = f"omafaze-recovery-{digest}.efi"
Path(f"/w/esp/EFI/Linux/{name}").write_bytes(rec)
Path("/sys/firmware/efi/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f").write_bytes(
    struct.pack("<I", 7) + name.encode("utf-16-le") + b"\x00\x00")
Path("/etc/omafaze-disk/cmdline").write_text(
    f"root=/dev/mapper/omafaze-root rw omafaze.unlock=1 rootflags=subvol=/@ omafaze.fallback={name} omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555\n")
PYEOF
  bash /verified/omafaze-omarchy-sync prepare-candidate >/w/recovery-ordinary.log 2>&1; echo "ORDINARY_EMPTY_KEYS_RC=$?"
  grep -q "Missing /w/state/keys/PK.esl" /w/recovery-ordinary.log && echo ORDINARY_REFUSAL_NAMED
  OMAFAZE_RECOVERY_RECALIBRATION=1 bash /verified/omafaze-omarchy-sync prepare-candidate >/w/recovery-prepare.log 2>&1; _sync_rc=$?
  echo "RECOVERY_PREPARE_RC=$_sync_rc"
  cat /w/recovery-prepare.log
  test -s /w/state/pending-candidate/target-dbx-recovery.efi && echo RECOVERY_EMPTY_KEYS_PREPARED
  exit $_sync_rc
fi
bash /verified/omafaze-omarchy-sync prepare-candidate
_sync_rc=$?
echo "sync_rc=$_sync_rc"
if [[ ${OMAFAZE_FIRMWARE_PROFILE:-} == "insyde-systemd-stub-v1" ]]; then
  env CANDIDATE_DIR=/w/state/pending-candidate \
    OMAFAZE_EVENTLOG_BIN=/w/eventlog.bin \
    ENROLLMENT_BUNDLE=/w/enrollbundle \
    ESP_DIR=/w/esp EFIVARS_DIR=/w/efivars \
    SIGNING_CERT=/w/store/keys/db.crt \
    OMAFAZE_DISK_BIN=/w/bin/omafaze-disk \
    EXPECTED_DISK_SHA256="$STUB_DISK_SHA" \
    EXPECTED_EMBEDDED_DISK_SHA256="${EXPECTED_EMBEDDED_DISK_SHA256:-}" \
    EXPECTED_LOADER_CONF_SHA256="$LOADER_SHA_VALUE" \
    TEST_DB_VAR=/w/dbvar.bin G2_TEST_MODE=1 \
    bash /repo/scripts/g3-verify-candidate.sh
  echo "verify_rc=$?"
fi
if [[ ${TEST_DEPLOY:-} == "1" && $_sync_rc -eq 0 ]]; then
  mkdir -p /w/staged-bundle
  python3 - <<'PYEOF'
import json
receipt = json.load(open("/w/state/pending-candidate/generation-receipt.json"))
manifest = receipt["candidate_manifest_sha256"]
json.dump({"schema_version": 1, "manifest": list(bytes.fromhex(manifest))}, open("/w/staged-bundle/intent.json", "w"))
PYEOF
  _deploy_args=(/w/staged-bundle)
  if [[ ${TEST_GENESIS:-} == "1" ]]; then
    mv /w/state/pending-candidate /w/isolated-pending
    mkdir -m 0700 /w/state/pending-candidate
    if [[ ${TEST_LIFECYCLE:-} == "stale-deploy" ]]; then
      # Seed a legacy stale canonical receipt (different manifest).
      printf '{"schema_version":1,"candidate_manifest_sha256":"1111111111111111111111111111111111111111111111111111111111111111","loader_conf_sha256_at_prepare":"x","previous_default_entry":"omarchy-test.conf"}\n' > /w/state/pending-candidate/generation-receipt.json
      printf 'stale' > /w/state/pending-candidate/candidate.efi
    fi
    if [[ ${TEST_LIFECYCLE:-} == "malformed-canonical" ]]; then
      printf 'not-json{' > /w/state/pending-candidate/generation-receipt.json
    fi
    if [[ ${TEST_LIFECYCLE:-} == "intentonly-refuse" ]]; then
      printf '{"schema_version":1,"candidate_manifest_sha256":"1111111111111111111111111111111111111111111111111111111111111111","loader_conf_sha256_at_prepare":"x","previous_default_entry":"omarchy-test.conf"}\n' > /w/state/pending-candidate/generation-receipt.json
      printf 'stale' > /w/state/pending-candidate/candidate.efi
      mkdir -p /w/state/active
      cp /w/staged-bundle/intent.json /w/state/active/intent.json
    fi
    if [[ ${TEST_GENESIS_TAMPER:-} == "1" ]]; then
      python3 - <<'PYEOF'
import json
path = "/w/isolated-pending/generation-receipt.json"
r = json.load(open(path))
m = r["candidate_manifest_sha256"]
r["candidate_manifest_sha256"] = ("0" if m[0] != "0" else "1") + m[1:]
json.dump(r, open(path, "w"))
PYEOF
    fi
    _deploy_args+=(/w/isolated-pending)
  fi
  bash /verified/omafaze-omarchy-sync deploy-transition "${_deploy_args[@]}"; _drc=$?
  echo "deploy_rc=$_drc"
  if [[ -n $TEST_EFI_OVERRIDE ]]; then
    [[ $_drc -ne 0 ]]
    exit $?
  fi
  if [[ ${TEST_GENESIS_TAMPER:-} == "1" ]]; then
    if [[ $_drc -ne 0 ]]; then echo "GENESIS_TAMPER_REFUSED"; else echo "GENESIS_TAMPER_NOT_REFUSED"; exit 9; fi
  elif [[ ${TEST_LIFECYCLE:-} == "malformed-canonical" ]]; then
    if [[ $_drc -ne 0 ]]; then echo "GENESIS_MALFORMED_REFUSED"; else echo "GENESIS_MALFORMED_NOT_REFUSED"; exit 9; fi
  elif [[ ${TEST_LIFECYCLE:-} == "intentonly-refuse" ]]; then
    if [[ $_drc -ne 0 ]]; then echo "INTENTONLY_REFUSED"; else echo "INTENTONLY_NOT_REFUSED"; exit 9; fi
  elif [[ ${TEST_LIFECYCLE:-} == "cancel-successor" || ${TEST_LIFECYCLE:-} == "finalize-resume" || ${TEST_LIFECYCLE:-} == "active-replace" || ${TEST_LIFECYCLE:-} == "resume-refuse" || ${TEST_LIFECYCLE:-} == "cancel-retire-refuse" || ${TEST_LIFECYCLE:-} == "v2-pre-restore-drift" || ${TEST_LIFECYCLE:-} == "forged-fallback-receipt" || ${TEST_LIFECYCLE:-} == "fallback-positive" || ${TEST_LIFECYCLE:-} == "cancel-forged-receipt" || ${TEST_LIFECYCLE:-} == "finalize-cut" || ${TEST_LIFECYCLE:-} == "schema3-fallback-bind" || ${TEST_LIFECYCLE:-} == "guard-fallback" || ${TEST_LIFECYCLE:-} == "blocker-hardening" || -n $TEST_CANCEL_CUT ]]; then
    grep -q "^default omarchy-test.conf" /w/esp/loader/loader.conf && echo "DEPLOY_DEFAULT_UNCHANGED" || echo "DEPLOY_DEFAULT_CHANGED"
    [[ $_drc -eq 0 ]] || exit 9
  else
    grep -q "^default omarchy-test.conf" /w/esp/loader/loader.conf && echo "DEPLOY_DEFAULT_UNCHANGED" || echo "DEPLOY_DEFAULT_CHANGED"
    OMAFAZE_FAKE_FINAL=1 bash /verified/omafaze-omarchy-sync finalize-boot; _frc=$?
    echo "finalize_rc=$_frc"
    grep -q "^default omafaze-" /w/esp/loader/loader.conf && echo "FINALIZE_DEFAULT_ADVANCED" || echo "FINALIZE_DEFAULT_NOT_ADVANCED"
    [[ $_drc -eq 0 && $_frc -eq 0 ]] || exit 9
  fi
fi
# --- lifecycle cases (post-terminal retirement / resume) ---
if [[ -n $TEST_CANCEL_CUT ]]; then
  _manifest=$(jq -r .candidate_manifest_sha256 /w/state/pending-candidate/generation-receipt.json)
  _before=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
  printf 'default omarchy-test.conf\ntimeout 0\n' >/w/esp/loader/loader.conf
  _after=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
  {
    echo "failed_entry=omafaze-$_manifest.efi"
    echo "previous_default=omarchy-test.conf"
    echo "fallback_entry=omarchy-test.conf"
    echo "loader_conf_sha256_before_flip=$_before"
    echo "loader_conf_sha256_after_flip=$_after"
  } >/w/esp/loader/omafaze-fallback.txt
  printf '%s\n' "$TEST_CANCEL_CUT" >/w/state/.cancel-cut
  export OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION
  bash /verified/omafaze-omarchy-sync cancel-transition; _interrupted=$?
  [[ $_interrupted == 137 && ! -e /w/state/.cancel-cut ]] || exit 9
  cp /w/state/issuer/issuer-attempt.json /w/before-resume
  bash /verified/omafaze-omarchy-sync cancel-transition || exit 9
  bash /verified/omafaze-omarchy-sync cancel-transition || exit 9
  cmp /w/before-resume /w/state/issuer/issuer-attempt.json || exit 9
  [[ $(grep -c 'coordinator reconcile-protected' /w/stub-argv.log) == 2 ]] || exit 9
  [[ ! -e /w/state/pending-candidate && ! -e /w/esp/loader/omafaze-fallback.txt ]] || exit 9
  grep -qx 'default omarchy-test.conf' /w/esp/loader/loader.conf || exit 9
  echo "CANCEL_CUT_RESUMED $TEST_CANCEL_CUT"
  exit 0
fi
if [[ ${TEST_LIFECYCLE:-} == "finalize-successor" ]]; then
  bash /verified/omafaze-omarchy-sync prepare-candidate; echo "REPREPARE_RC=$?"
  test -s /w/state/pending-candidate/generation-receipt.json && echo "SUCCESSOR_PENDING_PRESENT"
  ls /w/state/archive/pending-*/generation-receipt.json >/dev/null 2>&1 && echo "ARCHIVE_PRESENT"
  bash /verified/omafaze-omarchy-sync finalize-boot; echo "FINALIZE2_RC=$?"
fi
if [[ ${TEST_LIFECYCLE:-} == "cancel-successor" ]]; then
  touch /w/state/.interrupt-clear
  OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION bash /verified/omafaze-omarchy-sync cancel-transition; echo "INTERRUPTED_CANCEL_RC=$?"
  cp /w/state/issuer/issuer-attempt.json /w/accounting-before-resume
  printf 'operator preference' >/w/efivars/LoaderEntryDefault-test-guid
  OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION bash /verified/omafaze-omarchy-sync cancel-transition; echo "CANCEL_CHANGED_EFI_RC=$?"
  [[ $(cat /w/efivars/LoaderEntryDefault-test-guid) == 'operator preference' ]] || exit 9
  rm /w/efivars/LoaderEntryDefault-test-guid
  OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION bash /verified/omafaze-omarchy-sync cancel-transition; echo "CANCEL_RC=$?"
  cmp /w/accounting-before-resume /w/state/issuer/issuer-attempt.json && echo "CANCEL_RESUMED_WITHOUT_DEBIT"
  grep -q "^default omarchy-test.conf" /w/esp/loader/loader.conf && echo "CANCEL_DEFAULT_RESTORED"
  test ! -e /w/state/pending-candidate && echo "PENDING_RETIRED_AFTER_CANCEL"
  printf 'another preference' >/w/efivars/LoaderEntryDefault-test-guid
  OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION bash /verified/omafaze-omarchy-sync cancel-transition; echo "CANCEL2_RC=$?"
  [[ $(cat /w/efivars/LoaderEntryDefault-test-guid) == 'another preference' ]] || exit 9
  bash /verified/omafaze-omarchy-sync prepare-candidate; echo "REPREPARE_RC=$?"
  test -s /w/state/pending-candidate/generation-receipt.json && echo "SUCCESSOR_PENDING_PRESENT"
fi
if [[ ${TEST_LIFECYCLE:-} == "finalize-resume" ]]; then
  # Simulate crash after clear-complete, before loader advancement:
  # coordinator already COMPLETE+cleared (stub state deleted by
  # clear-complete), loader default still the previous entry,
  # pending not yet retired. The cleared store supplies no candidate
  # terminal identity, even with an idle ledger and matching ESP image.
  OMAFAZE_FAKE_FINAL=1 bash /verified/omafaze-omarchy-sync finalize-boot; echo "FINALIZE_FIRST_RC=$?"
  # (first finalize above already advanced+retired in the normal
  # path; emulate the crash window by restoring the archived
  # pending copy and previous loader default, then re-run:)
  _arch=$(ls -d /w/state/archive/pending-* | head -1)
  cp -a "$_arch" /w/state/pending-candidate
  printf 'default omarchy-test.conf\ntimeout 0\n' > /w/esp/loader/loader.conf
  bash /verified/omafaze-omarchy-sync finalize-boot; echo "FINALIZE_RESUME_RC=$?"
  grep -q "^default omarchy-test.conf" /w/esp/loader/loader.conf && echo "FINALIZE_RESUME_UNCHANGED"
  test -s /w/state/pending-candidate/generation-receipt.json && echo "FINALIZE_RESUME_PRESERVED"
fi
if [[ ${TEST_LIFECYCLE:-} == "resume-refuse" ]]; then
  # Crash-window pending restored, but the issuer ledger is NOT an
  # idle terminal record for this candidate: finalize-resume must
  # refuse to advance the default (unresolved attempt, then
  # malformed terminal anchor).
  OMAFAZE_FAKE_FINAL=1 bash /verified/omafaze-omarchy-sync finalize-boot; echo "FINALIZE_FIRST_RC=$?"
  _arch=$(ls -d /w/state/archive/pending-* | head -1)
  cp -a "$_arch" /w/state/pending-candidate
  printf 'default omarchy-test.conf\ntimeout 0\n' > /w/esp/loader/loader.conf
  python3 -c "import json; p='/w/state/issuer/issuer-attempt.json'; d=json.load(open(p)); d['state']='pending'; json.dump(d, open(p,'w'))"
  bash /verified/omafaze-omarchy-sync finalize-boot >/w/resume-unresolved.log 2>&1; echo "RESUME_UNRESOLVED_RC=$?"
  grep -q "^default omarchy-test.conf" /w/esp/loader/loader.conf && echo "RESUME_REFUSED_DEFAULT_UNCHANGED"
  test -s /w/state/pending-candidate/generation-receipt.json && echo "RESUME_REFUSED_PENDING_PRESENT"
  python3 -c "import json; p='/w/state/issuer/issuer-attempt.json'; d=json.load(open(p)); d['state']='idle'; d['anchor']={'name':[],'value':[]}; json.dump(d, open(p,'w'))"
  bash /verified/omafaze-omarchy-sync finalize-boot >/w/resume-malformed.log 2>&1; echo "RESUME_MALFORMED_RC=$?"
  grep -q "^default omarchy-test.conf" /w/esp/loader/loader.conf && echo "RESUME_MALFORMED_REFUSED"
fi
if [[ ${TEST_LIFECYCLE:-} == "cancel-retire-refuse" ]]; then
  # Cancel completes and retires pending; restoring the pending copy
  # with a non-idle issuer ledger must make the idempotent cancel
  # resume REFUSE retirement (unresolved issuer attempt), leaving
  # the pending evidence intact.
  OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION bash /verified/omafaze-omarchy-sync cancel-transition; echo "CANCEL_RC=$?"
  test ! -e /w/state/pending-candidate && echo "PENDING_RETIRED_AFTER_CANCEL"
  _arch=$(ls -d /w/state/archive/pending-* | head -1)
  cp -a "$_arch" /w/state/pending-candidate
  printf '{}\n' > /w/state/active/authorities.json
  OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION bash /verified/omafaze-omarchy-sync cancel-transition; echo "CANCEL_ORPHAN_RC=$?"
  rm /w/state/active/authorities.json
  python3 -c "import json; p='/w/state/issuer/issuer-attempt.json'; d=json.load(open(p)); d['state']='pending'; json.dump(d, open(p,'w'))"
  OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION bash /verified/omafaze-omarchy-sync cancel-transition; echo "CANCEL_RESUME_RC=$?"
  test -s /w/state/pending-candidate/generation-receipt.json && echo "RETIRE_REFUSED_PENDING_PRESENT"
fi
if [[ ${TEST_LIFECYCLE:-} == "active-replace" ]]; then
  export STUB_VARY=second-candidate
  bash /verified/omafaze-omarchy-sync prepare-candidate >/w/reprepare.log 2>&1; echo "REPREPARE_RC=$?"
  grep -q "Refusing to replace pending candidate while active rollout" /w/reprepare.log && echo "ACTIVE_REPLACE_REFUSED"
fi
if [[ ${TEST_LIFECYCLE:-} == "v2-pre-restore-drift" ]]; then
  _manifest=$(jq -r .candidate_manifest_sha256 /w/state/pending-candidate/generation-receipt.json)
  python3 -c "import json; p='/w/state/active/intent.json'; d=json.load(open(p)); d['schema_version']=2; json.dump(d, open(p,'w'))"
  _before=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
  printf 'default omarchy-test.conf\ntimeout 0\n' >/w/esp/loader/loader.conf
  _after=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
  {
    echo "failed_entry=omafaze-$_manifest.efi"
    echo "previous_default=omarchy-test.conf"
    echo "fallback_entry=omarchy-test.conf"
    echo "loader_conf_sha256_before_flip=$_before"
    echo "loader_conf_sha256_after_flip=$_after"
  } >/w/esp/loader/omafaze-fallback.txt
  : >/w/state/.fail-v2-pre-restore
  OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION bash /verified/omafaze-omarchy-sync cancel-transition >/w/v2-cancel.log 2>&1
  echo "V2_CANCEL_RC=$?"
  cat /w/v2-cancel.log
  grep -qx 'default omarchy-test.conf' /w/esp/loader/loader.conf && echo "V2_LOADER_UNTOUCHED"
  test -s /w/esp/loader/omafaze-fallback.txt && echo "V2_FALLBACK_PRESERVED"
  test -s /w/state/pending-candidate/generation-receipt.json && echo "V2_PENDING_PRESERVED"
fi
if [[ ${TEST_LIFECYCLE:-} == "forged-fallback-receipt" ]]; then
  _manifest=$(jq -r .candidate_manifest_sha256 /w/state/pending-candidate/generation-receipt.json)
  _orig_marker=$(cat /w/state/loader-deployed.sha256)
  _before=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
  printf 'default recovery.efi\ntimeout 0\n' >/w/esp/loader/loader.conf
  _after=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
  # 1. Missing after_flip
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=recovery.efi\nloader_conf_sha256_before_flip=%s\n' "$_manifest" "$_before" >/w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync finalize-boot >/w/fb1.log 2>&1 || exit 9
  grep -q "fallback receipt" /w/fb1.log || exit 9
  [[ $(cat /w/state/loader-deployed.sha256) == "$_orig_marker" ]] || exit 9
  # 2. unavailable after_flip
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=recovery.efi\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=unavailable\n' "$_manifest" "$_before" >/w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync finalize-boot >/w/fb2.log 2>&1 || exit 9
  grep -q "fallback receipt" /w/fb2.log || exit 9
  [[ $(cat /w/state/loader-deployed.sha256) == "$_orig_marker" ]] || exit 9
  # 3. wrong before_flip
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=recovery.efi\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\n' "$_manifest" "0000000000000000000000000000000000000000000000000000000000000000" "$_after" >/w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync finalize-boot >/w/fb3.log 2>&1 || exit 9
  grep -q "pre-flip sha256" /w/fb3.log || exit 9
  [[ $(cat /w/state/loader-deployed.sha256) == "$_orig_marker" ]] || exit 9
  # 4. wrong failed_entry
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=recovery.efi\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\n' "1111111111111111111111111111111111111111111111111111111111111111" "$_before" "$_after" >/w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync finalize-boot >/w/fb4.log 2>&1 || exit 9
  grep -q "failed_entry" /w/fb4.log || exit 9
  [[ $(cat /w/state/loader-deployed.sha256) == "$_orig_marker" ]] || exit 9
  # 5. symlink receipt
  mv /w/esp/loader/omafaze-fallback.txt /w/real-fallback.txt
  ln -s /w/real-fallback.txt /w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync finalize-boot >/w/fb5.log 2>&1 || exit 9
  grep -q "symlinked" /w/fb5.log || exit 9
  [[ $(cat /w/state/loader-deployed.sha256) == "$_orig_marker" ]] || exit 9
  rm -f /w/esp/loader/omafaze-fallback.txt
  # 6. duplicate key
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=recovery.efi\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\nloader_conf_sha256_after_flip=%s\n' "$_manifest" "$_before" "$_after" "$_after" >/w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync finalize-boot >/w/fb6.log 2>&1 || exit 9
  grep -q "fallback receipt" /w/fb6.log || exit 9
  [[ $(cat /w/state/loader-deployed.sha256) == "$_orig_marker" ]] || exit 9
  # 7. Valid 5-field receipt when fallback_entry mismatches candidate omafaze.fallback: marker must STAY at _orig_marker!
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=recovery.efi\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\n' "$_manifest" "$_before" "$_after" >/w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync finalize-boot >/w/fb7.log 2>&1 || exit 9
  grep -q "not bound to the active transition recovery entry" /w/fb7.log || exit 9
  [[ -f /w/esp/loader/omafaze-fallback.txt && $(cat /w/state/loader-deployed.sha256) == "$_orig_marker" ]] || exit 9
  # 8. Missing loader-deployed.sha256 with fallback receipt must fail closed.
  mv /w/state/loader-deployed.sha256 /w/state/loader-deployed.sha256.bak
  ! bash /verified/omafaze-omarchy-sync finalize-boot >/w/fb8.log 2>&1 || exit 9
  grep -q "expected pre-flip hash" /w/fb8.log || exit 9
  mv /w/state/loader-deployed.sha256.bak /w/state/loader-deployed.sha256
  # 9. Spoofed direct --_omafaze_locked dispatch without held locks must fail closed.
  ! bash /verified/omafaze-omarchy-sync --_omafaze_locked status >/w/fb9.log 2>&1 || exit 9
  grep -q "not held" /w/fb9.log || exit 9
  # 10. Verify lock files created by Python lock holder are 0600.
  [[ $(stat -c %a /run/omarchy-boot.lock) == "600" && $(stat -c %a /run/omafaze-omarchy-sync.lock) == "600" ]] || exit 9
  # 11. Follow-up #2: stale fallback receipt MUST survive a failing finalize-boot!
  printf 'default omarchy-test.conf\ntimeout 0\n' >/w/esp/loader/loader.conf
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=other-stale.efi\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\n' "$_manifest" "$_before" "$_after" >/w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync finalize-boot >/w/fb11.log 2>&1 || exit 9
  [[ -f /w/esp/loader/omafaze-fallback.txt ]] || exit 9
  grep -q "stale fallback receipt deferred" /w/fb11.log || exit 9
  # 12. Follow-up #3: fallback_entry mismatching candidate UKI omafaze.fallback must fail closed & preserve receipt.
  printf 'default evil.efi\ntimeout 0\n' >/w/esp/loader/loader.conf
  _evil_after=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=evil.efi\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\n' "$_manifest" "$_orig_marker" "$_evil_after" >/w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync finalize-boot >/w/fb12.log 2>&1 || exit 9
  [[ -f /w/esp/loader/omafaze-fallback.txt && $(cat /w/state/loader-deployed.sha256) == "$_orig_marker" ]] || exit 9
  grep -q "not bound to the active transition recovery entry" /w/fb12.log || exit 9
  echo "AUD06_FORGED_RECEIPTS_REFUSED"
fi
if [[ ${TEST_LIFECYCLE:-} == "fallback-positive" ]]; then
  _manifest=$(jq -r .candidate_manifest_sha256 /w/state/pending-candidate/generation-receipt.json)
  _orig_marker=$(cat /w/state/loader-deployed.sha256)
  printf 'default omarchy-test.conf\ntimeout 0\n' >/w/esp/loader/loader.conf
  _after=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=omarchy-test.conf\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\n' "$_manifest" "$_orig_marker" "$_after" >/w/esp/loader/omafaze-fallback.txt
  bash /verified/omafaze-omarchy-sync deploy-transition /w/staged-bundle >/w/fbpos-dep.log 2>&1 || exit 9
  grep -q "ok: verified fallback receipt" /w/fbpos-dep.log || exit 9
  [[ $(cat /w/state/loader-deployed.sha256) == "$_orig_marker" && -f /w/esp/loader/omafaze-fallback.txt ]] || exit 9
  OMAFAZE_FAKE_FINAL=1 bash /verified/omafaze-omarchy-sync finalize-boot >/w/fbpos-fin.log 2>&1 || exit 9
  grep -q "default restored to finalized candidate" /w/fbpos-fin.log || exit 9
  grep -qx "default omafaze-${_manifest}.efi" /w/esp/loader/loader.conf || exit 9
  _fin_sha=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
  [[ $(cat /w/state/loader-deployed.sha256) == "$_fin_sha" ]] || exit 9
  [[ $(stat -c %a /w/state/loader-deployed.sha256) == "600" ]] || exit 9
  [[ ! -e /w/esp/loader/omafaze-fallback.txt && ! -e /w/state/pending-candidate ]] || exit 9
  echo "FALLBACK_POSITIVE_OK"
fi
if [[ ${TEST_LIFECYCLE:-} == "cancel-forged-receipt" ]]; then
  _manifest=$(jq -r .candidate_manifest_sha256 /w/state/pending-candidate/generation-receipt.json)
  _orig_marker=$(cat /w/state/loader-deployed.sha256)
  printf 'default omarchy-test.conf\ntimeout 0\n' >/w/esp/loader/loader.conf
  _after=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
  export OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION
  # 1. Symlinked receipt refused.
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=omarchy-test.conf\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\n' "$_manifest" "$_orig_marker" "$_after" >/w/real-c-fb.txt
  ln -s /w/real-c-fb.txt /w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync cancel-transition >/w/cfb1.log 2>&1 || exit 9
  grep -q "symlinked" /w/cfb1.log || exit 9
  rm -f /w/esp/loader/omafaze-fallback.txt
  # 2. Duplicate keys refused.
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=omarchy-test.conf\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\nfallback_entry=omarchy-test.conf\n' "$_manifest" "$_orig_marker" "$_after" >/w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync cancel-transition >/w/cfb2.log 2>&1 || exit 9
  grep -q "fallback receipt" /w/cfb2.log || exit 9
  # 3. Unexpected field refused.
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=omarchy-test.conf\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\nextra_key=boom\n' "$_manifest" "$_orig_marker" "$_after" >/w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync cancel-transition >/w/cfb3.log 2>&1 || exit 9
  grep -q "fallback receipt" /w/cfb3.log || exit 9
  # 4. Oversized receipt (> 4096 bytes) refused.
  python3 -c "open('/w/esp/loader/omafaze-fallback.txt','w').write('x=' + 'a'*4100 + '\n')"
  ! bash /verified/omafaze-omarchy-sync cancel-transition >/w/cfb4.log 2>&1 || exit 9
  grep -q "fallback receipt" /w/cfb4.log || exit 9
  # 5. Incorrect bound recovery entry refused.
  printf 'default evil.efi\ntimeout 0\n' >/w/esp/loader/loader.conf
  _evil_after=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=evil.efi\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\n' "$_manifest" "$_orig_marker" "$_evil_after" >/w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync cancel-transition >/w/cfb5.log 2>&1 || exit 9
  grep -q "not bound to the active transition recovery entry" /w/cfb5.log || exit 9
  # 6. verify_cancel_cleanup rejects symlinked fallback receipt after cancel-cleanup.json written.
  printf 'default omarchy-test.conf\ntimeout 0\n' >/w/esp/loader/loader.conf
  printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=omarchy-test.conf\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\n' "$_manifest" "$_orig_marker" "$_after" >/w/esp/loader/omafaze-fallback.txt
  printf 'pending\n' >/w/state/.cancel-cut
  bash /verified/omafaze-omarchy-sync cancel-transition >/w/cfb6a.log 2>&1; [[ $? -eq 137 ]] || exit 9
  rm -f /w/esp/loader/omafaze-fallback.txt
  ln -s /w/real-c-fb.txt /w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync cancel-transition >/w/cfb6b.log 2>&1 || exit 9
  grep -q "cancel" /w/cfb6b.log || exit 9
  echo "CANCEL_FORGED_RECEIPTS_REFUSED"
fi
if [[ ${TEST_LIFECYCLE:-} == "finalize-cut" ]]; then
  _manifest=$(jq -r .candidate_manifest_sha256 /w/state/pending-candidate/generation-receipt.json)
  _orig_marker=$(cat /w/state/loader-deployed.sha256)
  for _cut in before-loader after-loader before-marker-replace after-marker-before-dirsync; do
    rm -f /w/state/.stub-finalized /w/state/.stub-cancelled /w/state/.stub-protected-cancel
    mkdir -p /w/state/active
    cp /w/staged-bundle/intent.json /w/state/active/intent.json
    printf '{"phase":"prepared"}\n' >/w/state/active/phase.json
    if [[ ! -d /w/state/pending-candidate ]]; then
      _arch=$(ls -td /w/state/archive/pending-* | head -n1)
      cp -a "$_arch" /w/state/pending-candidate
    fi
    printf 'default omarchy-test.conf\ntimeout 0\n' >/w/esp/loader/loader.conf
    printf '%s\n' "$_orig_marker" >/w/state/loader-deployed.sha256
    _after=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
    printf 'failed_entry=omafaze-%s.efi\nprevious_default=omarchy-test.conf\nfallback_entry=omarchy-test.conf\nloader_conf_sha256_before_flip=%s\nloader_conf_sha256_after_flip=%s\n' "$_manifest" "$_orig_marker" "$_after" >/w/esp/loader/omafaze-fallback.txt
    printf '%s\n' "$_cut" >/w/state/.finalize-cut
    OMAFAZE_FAKE_FINAL=1 bash /verified/omafaze-omarchy-sync finalize-boot >/w/fcut-${_cut}-1.log 2>&1; _frc=$?
    [[ $_frc -eq 137 && ! -e /w/state/.finalize-cut ]] || { echo "BAD_CUT_RC $_cut $_frc"; exit 9; }
    if [[ $_cut == "before-loader" ]]; then
      grep -qx 'default omarchy-test.conf' /w/esp/loader/loader.conf || exit 9
      [[ -f /w/esp/loader/omafaze-fallback.txt ]] || exit 9
    elif [[ $_cut == "after-loader" || $_cut == "before-marker-replace" ]]; then
      grep -qx "default omafaze-${_manifest}.efi" /w/esp/loader/loader.conf || exit 9
      [[ $(cat /w/state/loader-deployed.sha256) == "$_orig_marker" && -f /w/esp/loader/omafaze-fallback.txt ]] || exit 9
    elif [[ $_cut == "after-marker-before-dirsync" ]]; then
      _expected_fin_sha=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
      grep -qx "default omafaze-${_manifest}.efi" /w/esp/loader/loader.conf || exit 9
      [[ $(cat /w/state/loader-deployed.sha256) == "$_expected_fin_sha" && -f /w/esp/loader/omafaze-fallback.txt ]] || exit 9
    fi
    OMAFAZE_FAKE_FINAL=1 bash /verified/omafaze-omarchy-sync finalize-boot >/w/fcut-${_cut}-2.log 2>&1 || exit 9
    _final_sha=$(sha256sum /w/esp/loader/loader.conf | cut -d' ' -f1)
    grep -qx "default omafaze-${_manifest}.efi" /w/esp/loader/loader.conf || exit 9
    [[ $(cat /w/state/loader-deployed.sha256) == "$_final_sha" ]] || exit 9
    [[ $(stat -c %a /w/state/loader-deployed.sha256) == "600" ]] || exit 9
    [[ ! -e /w/esp/loader/omafaze-fallback.txt && ! -e /w/state/pending-candidate ]] || exit 9
  done
  echo "FINALIZE_CUTS_CONVERGED"
fi
if [[ ${TEST_LIFECYCLE:-} == "schema3-fallback-bind" ]]; then
  _manifest=$(jq -r .candidate_manifest_sha256 /w/state/pending-candidate/generation-receipt.json)
  _rec_hex="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  mkdir -p /w/state/active
  python3 -c "import json; json.dump({'recovery_uki_sha256': list(bytes.fromhex('$_rec_hex'))}, open('/w/state/active/recovery-auth.json','w'))"
  # Mismatched fallback_entry vs active/recovery-auth.json must fail closed.
  ! bash -c "source <(sed -n '/^verify_fallback_entry_against_bound_state()/,/^}/p' /verified/omafaze-omarchy-sync); OMAFAZE_STATE=/w/state BOOT_DIR=/w/esp PENDING_DIR=/w/state/pending-candidate verify_fallback_entry_against_bound_state 3 $_manifest omarchy-test.conf" >/w/s3fb-bad.log 2>&1 || exit 9
  grep -q "signed recovery UKI" /w/s3fb-bad.log || exit 9
  # Matching recovery UKI name passes recovery-auth.json check and proceeds to PE .cmdline check.
  ! bash -c "source <(sed -n '/^verify_fallback_entry_against_bound_state()/,/^}/p' /verified/omafaze-omarchy-sync); OMAFAZE_STATE=/w/state BOOT_DIR=/w/esp PENDING_DIR=/w/state/pending-candidate verify_fallback_entry_against_bound_state 3 $_manifest omafaze-recovery-${_rec_hex}.efi" >/w/s3fb-match.log 2>&1 || exit 9
  grep -q "omafaze.fallback" /w/s3fb-match.log || exit 9
  echo "SCHEMA3_FALLBACK_BOUND_OK"
fi
if [[ ${TEST_LIFECYCLE:-} == "guard-fallback" ]]; then
  sed -e 's|/usr/bin/omafaze-auto-reconcile|/nonexistent-ar|g' /verified/omafaze-omarchy-sync >/w/sync-nofallback
  chmod +x /w/sync-nofallback
  mkdir -p /w/store /run
  ln -s /w/nonexistent /w/store/omafaze-ownership.conf
  ! bash /w/sync-nofallback guard-pre-transaction-remove >/w/grm.log 2>&1 || exit 9
  grep -q "refusing package removal" /w/grm.log || exit 9
  rm -f /w/store/omafaze-ownership.conf
  touch /w/store/omafaze-ownership.conf
  touch /run/omarchy-boot.lock
  chmod 0611 /run/omarchy-boot.lock
  bash /w/sync-nofallback guard-pre-transaction >/w/gperm.log 2>&1 || exit 9
  [[ $(stat -c %a /run/omarchy-boot.lock) == "600" ]] || exit 9
  echo "GUARD_FALLBACK_OK"
fi
if [[ ${TEST_LIFECYCLE:-} == "blocker-hardening" ]]; then
  _manifest=$(jq -r .candidate_manifest_sha256 /w/state/pending-candidate/generation-receipt.json)
  _orig_marker=$(cat /w/state/loader-deployed.sha256)
  # 1. Symlinked loader-deployed.sha256 refused by finalize-boot and deploy-transition.
  mv /w/state/loader-deployed.sha256 /w/real-marker.sha256
  ln -s /w/real-marker.sha256 /w/state/loader-deployed.sha256
  ! bash /verified/omafaze-omarchy-sync finalize-boot >/w/symm-fin.log 2>&1 || exit 9
  grep -q "symlinked" /w/symm-fin.log || exit 9
  ! bash /verified/omafaze-omarchy-sync deploy-transition /w/staged-bundle >/w/symm-dep.log 2>&1 || exit 9
  grep -q "symlinked" /w/symm-dep.log || exit 9
  rm -f /w/state/loader-deployed.sha256
  mv /w/real-marker.sha256 /w/state/loader-deployed.sha256
  # 2. Dangling symlink fallback receipt refused by cancel-transition.
  export OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION
  ln -s /w/does-not-exist /w/esp/loader/omafaze-fallback.txt
  ! bash /verified/omafaze-omarchy-sync cancel-transition >/w/dangling-fb.log 2>&1 || exit 9
  grep -q "fallback receipt" /w/dangling-fb.log || exit 9
  rm -f /w/esp/loader/omafaze-fallback.txt
  # 3. Symlinked active/intent.json refused by cancel-transition.
  mv /w/state/active/intent.json /w/real-intent.json
  ln -s /w/real-intent.json /w/state/active/intent.json
  ! bash /verified/omafaze-omarchy-sync cancel-transition >/w/sym-int.log 2>&1 || exit 9
  rm -f /w/state/active/intent.json
  mv /w/real-intent.json /w/state/active/intent.json
  # 4. Duplicate-key cancel-cleanup.json refused by verify_cancel_cleanup.
  printf '{"schema_version":1,"schema_version":1}\n' >/w/dup-cleanup.json
  ! bash -c "source <(sed -n '/^verify_cancel_cleanup()/,/^}/p' /verified/omafaze-omarchy-sync); _SYS_PYTHON=/usr/bin/python3 LOADER_CONF=/w/esp/loader/loader.conf PENDING_DIR=/w/state/pending-candidate FALLBACK_RECEIPT=/w/esp/loader/omafaze-fallback.txt OMAFAZE_STATE=/w/state verify_cancel_cleanup /w/dup-cleanup.json /w/state/issuer/issuer-attempt.json ''" >/w/dup-cln.log 2>&1 || exit 9
  grep -q "duplicate field" /w/dup-cln.log || exit 9
  # 5. Production mode (without OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES) resets PATH and unsets overrides.
  mkdir -p /w/evil-bin
  printf '#!/bin/sh\necho EVIL >/w/evil-path-ran\nexit 1\n' >/w/evil-bin/python3
  chmod +x /w/evil-bin/python3
  env -u OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES PATH="/w/evil-bin:/usr/bin:/bin" \
      OMAFAZE_FIRMWARE_PROFILE="bogus-profile" \
      SIGNING_KEY="/w/evil.key" SIGNING_CERT="/w/evil.crt" \
      OMAFAZE_EVENTLOG_BIN="/w/evil.bin" OMAFAZE_PENDING_SOURCE_DIR="/w/evil-pending" \
      ENROLLMENT_BUNDLE="/w/evil-enroll" \
      bash /verified/omafaze-omarchy-sync classify-snapshots >/w/prod-env.log 2>&1 || exit 9
  [[ ! -e /w/evil-path-ran ]] || exit 9
  # 6. extract_live_esl accepts 4-byte empty dbx and rejects 3-byte truncated dbx.
  mkdir -p /w/empty-dbx-efi /w/trunc-dbx-efi /w/esl-out
  printf '\x27\x00\x00\x00' >/w/empty-dbx-efi/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f
  printf '\x27\x00\x00' >/w/trunc-dbx-efi/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f
  _esl_fn=$(sed -n '/^        extract_live_esl() {/,/^        }/p' /verified/omafaze-omarchy-sync)
  bash -c "efivar_dir=/w/empty-dbx-efi; $_esl_fn; extract_live_esl dbx /w/esl-out/dbx.esl 1 1 d719b2cb-3d3a-4596-a3bc-dad00e67656f" >/w/esl-ok.log 2>&1 || exit 9
  [[ -f /w/esl-out/dbx.esl && ! -s /w/esl-out/dbx.esl ]] || exit 9
  ! bash -c "efivar_dir=/w/trunc-dbx-efi; $_esl_fn; extract_live_esl dbx /w/esl-out/dbx2.esl 1 1 d719b2cb-3d3a-4596-a3bc-dad00e67656f" >/w/esl-bad.log 2>&1 || exit 9
  grep -q "truncated" /w/esl-bad.log || exit 9
  echo "BLOCKER_HARDENING_OK"
fi
exit $_sync_rc
INNEREOF
    chmod +x "$c/inner.sh"
    local -a dmi_binds=()
    if [[ -n ${TEST_DMI_VENDOR:-} ]]; then
        printf '%s\n' "$TEST_DMI_VENDOR" >"$c/sys_vendor"
        dmi_binds+=(--ro-bind "$c/sys_vendor" /sys/class/dmi/id/sys_vendor)
    fi
    if [[ -n ${TEST_DMI_PRODUCT:-} ]]; then
        printf '%s\n' "$TEST_DMI_PRODUCT" >"$c/product_name"
        dmi_binds+=(--ro-bind "$c/product_name" /sys/class/dmi/id/product_name)
    fi
    if [[ -n ${TEST_DMI_BIOS_VERSION:-} ]]; then
        printf '%s\n' "$TEST_DMI_BIOS_VERSION" >"$c/bios_version"
        dmi_binds+=(--ro-bind "$c/bios_version" /sys/class/dmi/id/bios_version)
    fi
    local -a extra_binds=()
    if [[ ${TEST_RECOVERY_PREPARE:-0} == "1" ]]; then
        printf 'omafaze.recovery=1 cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:root root=/dev/mapper/root rootfstype=btrfs rootflags=subvol=/@ rd.shell=1\n' >"$c/proc_cmdline"
        extra_binds+=(--bind "$c/proc_cmdline" /proc/cmdline)
    fi
    bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
        --ro-bind /usr /usr --ro-bind /sys /sys \
        "${dmi_binds[@]}" \
        --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
        --proc /proc --dev /dev --tmpfs /tmp --tmpfs /etc --dir /run \
        --tmpfs /var/lib/omafaze-disk \
        --bind "$c/efivars" /sys/firmware/efi/efivars \
        --bind "$c/eventlog.bin" /sys/kernel/security/tpm0/binary_bios_measurements \
        --bind "$c" /w \
        --ro-bind "$ROOT" /repo \
        --ro-bind "$c/verified" /verified \
        "${envs[@]}" \
        "${extra_binds[@]}" \
        --ro-bind "$c/inner.sh" /inner.sh \
        /usr/bin/bash /inner.sh
}

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

echo "== A: insyde profile packs credentials =="
run_case case-insyde "insyde-systemd-stub-v1" >"$TMP/insyde.log" 2>&1; rc=$?
t "insyde prepare exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "Prepared candidate UKI" "$TMP/insyde.log"; t "prepared message" test $? -eq 0
grep -q -- "--profile insyde-systemd-stub-v1" "$TMP/case-insyde/stub-argv.log"; t "stub saw insyde profile" test $? -eq 0
grep -q -- "--credentials-dir" "$TMP/case-insyde/stub-argv.log"; t "stub saw credentials-dir" test $? -eq 0
[[ -s $TMP/case-insyde/state/pending-candidate/target-credentials.bin ]]; t "credentials packed into pending bundle" test $? -eq 0
grep -q '"enrollment_bundle_sha256s": "[0-9a-f]\{64\}"' "$TMP/case-insyde/state/pending-candidate/generation-receipt.json"; t "receipt records enrollment bundle digest" test $? -eq 0
grep -aq "enrollment.json" "$TMP/case-insyde/state/pending-candidate/candidate.efi"; t "candidate UKI embeds enrollment" test $? -eq 0
grep -q "verify_rc=0" "$TMP/insyde.log"; t "candidate verify rc=0" test $? -eq 0
grep -q "G3_CANDIDATE_VERIFIED" "$TMP/insyde.log"; t "candidate verified verdict" test $? -eq 0
grep -q "Python/Rust prospective parity: PASS" "$TMP/insyde.log"; t "verify parity PASS" test $? -eq 0
python3 - "$TMP/case-insyde/state/pending-candidate/target-credentials.bin" <<'PYEOF'
import os, struct, sys
d = open(sys.argv[1], "rb").read()
assert d[:8] == b"OMFCRD1\x00", d[:8]
count = struct.unpack_from("<I", d, 8)[0]
assert count == 2, count
off = 12
names = []
for _ in range(count):
    nl = struct.unpack_from("<I", d, off)[0]; off += 4
    names.append(d[off:off + nl].decode()); off += nl
    dl = struct.unpack_from("<I", d, off)[0]; off += 4 + dl
assert off == len(d), (off, len(d))
assert names == ["a-test.cred", "b-test.cred"], names
print("pending credentials bundle decodes: PASS")
PYEOF
t "pending credentials bundle format/content" test $? -eq 0

echo "== A2: native previous/snapshot entries accepted (physical layout) =="
# Case A above already ran the full representative layout (previous
# kernel + snapshots 135-139 + recovery UKI) through prepare+verify.
grep -q "Prepared candidate UKI" "$TMP/insyde.log"; t "physical-layout prepare succeeded" test $? -eq 0
[[ -f $TMP/case-insyde/esp/loader/entries/omarchy-c4f909f1-linux-omarchy-11f303224825-snapshot-137.conf ]]
t "native snapshot entry preserved untouched" test $? -eq 0
[[ -f $TMP/case-insyde/esp/loader/entries/omarchy-aabbccdd-linux-omarchy-6.9.4.conf ]]
t "previous-kernel entry preserved untouched" test $? -eq 0

echo "== B: OVMF default still refuses credentials =="
TEST_DMI_VENDOR=QEMU run_case case-ovmf "UNSET" >"$TMP/ovmf.log" 2>&1; rc=$?
t "ovmf prepare refuses (rc=$rc)" test "$rc" -ne 0
grep -q "Refusing untrusted companion" "$TMP/ovmf.log"; t "ovmf refusal named" test $? -eq 0

echo "== A3: subvol=@ physical form passes sync + verify =="
export TEST_SUBVOL="@"
run_case case-insyde-at "insyde-systemd-stub-v1" >"$TMP/insyde-at.log" 2>&1; rc=$?
export TEST_SUBVOL=""
t "subvol=@ prepare+verify exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "G3_CANDIDATE_VERIFIED" "$TMP/insyde-at.log"; t "subvol=@ candidate verified" test $? -eq 0
grep -q "embedded_cmdline=.*rootflags=subvol=@ " "$TMP/insyde-at.log"; t "subvol=@ embedded verbatim" test $? -eq 0

echo "== E: deploy-transition one-shot + finalize advances default =="
export TEST_DEPLOY=1
run_case case-deploy "insyde-systemd-stub-v1" >"$TMP/deploy.log" 2>&1; rc=$?
export TEST_DEPLOY=""
t "deploy+finalize exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "DEPLOY_DEFAULT_UNCHANGED" "$TMP/deploy.log"; t "persistent default unchanged at deploy (one-shot)" test $? -eq 0
grep -q "bootctl set-oneshot" "$TMP/case-deploy/stub-argv.log"; t "bootctl set-oneshot invoked" test $? -eq 0
grep -q "FINALIZE_DEFAULT_ADVANCED" "$TMP/deploy.log"; t "default advanced only at finalize" test $? -eq 0

echo "== G: genesis import from isolated pending dir =="
export TEST_DEPLOY=1 TEST_GENESIS=1
run_case case-genesis "insyde-systemd-stub-v1" >"$TMP/genesis.log" 2>&1; rc=$?
export TEST_DEPLOY="" TEST_GENESIS=""
t "genesis deploy+finalize exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "Genesis pending state imported" "$TMP/genesis.log"; t "genesis import performed" test $? -eq 0
grep -q "DEPLOY_DEFAULT_UNCHANGED" "$TMP/genesis.log"; t "genesis one-shot default unchanged" test $? -eq 0
grep -q "FINALIZE_DEFAULT_ADVANCED" "$TMP/genesis.log"; t "genesis finalize advanced default" test $? -eq 0

echo "== G2: tampered genesis receipt refused before stage =="
export TEST_DEPLOY=1 TEST_GENESIS=1 TEST_GENESIS_TAMPER=1
run_case case-genesis-bad "insyde-systemd-stub-v1" >"$TMP/genesis-bad.log" 2>&1; rc=$?
export TEST_DEPLOY="" TEST_GENESIS="" TEST_GENESIS_TAMPER=""
t "tampered genesis case completes (refusal asserted inside)" test "$rc" -eq 0
grep -q "GENESIS_TAMPER_REFUSED" "$TMP/genesis-bad.log"; t "tampered receipt refused by name" test $? -eq 0
if grep -q "coordinator stage" "$TMP/case-genesis-bad/stub-argv.log"; then
    echo "FAIL coordinator stage reached on tampered receipt"; FAIL=1
else
    echo "PASS coordinator stage never reached on tampered receipt"
fi
t "canonical pending still receiptless after refusal" test ! -f "$TMP/case-genesis-bad/state/pending-candidate/generation-receipt.json"

echo "== H: guarded archival of superseded canonical pending state =="
ARCH="$TMP/arch-test"
mkdir -p "$ARCH/state/pending-candidate" "$ARCH/state/active" "$ARCH/state/issuer" "$ARCH/bin"
printf 'superseded-candidate-bytes' >"$ARCH/state/pending-candidate/candidate.efi"
ARCH_SHA=$(sha256sum -- "$ARCH/state/pending-candidate/candidate.efi" | awk '{print $1}')
printf '{"schema_version":1,"candidate_manifest_sha256":"%s"}\n' "$ARCH_SHA" >"$ARCH/state/pending-candidate/generation-receipt.json"
touch "$ARCH/state/active/.omafaze-transaction.lock"
printf '{"state":"idle","generation":0,"nv_debits":2}\n' >"$ARCH/state/issuer/issuer-attempt.json"
cat >"$ARCH/bin/omafaze-disk-stub" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "rollout-status" ]; then
  printf '{"phase":"idle","anchor_position":"idle","phase_consistent":true}\n'; exit 0
fi
exit 1
EOF
chmod +x "$ARCH/bin/omafaze-disk-stub"
run_archive() {
    env OMAFAZE_G3_ARCHIVE_PENDING=YES-ARCHIVE-SUPERSEDED-PENDING \
        G3_TEST_MODE=1 OMAFAZE_STATE_DIR="$ARCH/state" \
        OMAFAZE_DISK_BIN="$ARCH/bin/omafaze-disk-stub" \
        EXPECTED_SUPERSEDED_CANDIDATE_SHA256="$1" \
        EXPECTED_GENESIS_SHA256=0000000000000000000000000000000000000000000000000000000000000000 \
        EXPECTED_GENERATION=0 EXPECTED_NV_DEBITS=2 \
        bash "$ROOT/scripts/g3-archive-superseded-pending.sh"
}
run_archive 1111111111111111111111111111111111111111111111111111111111111111 >"$TMP/arch-wrong.log" 2>&1; rc=$?
t "archive with wrong superseded sha refused (rc=$rc)" test "$rc" -ne 0
[[ -s $ARCH/state/pending-candidate/candidate.efi ]]; t "pending untouched after refused archive" test $? -eq 0
run_archive "$ARCH_SHA" >"$TMP/arch-ok.log" 2>&1; rc=$?
t "guarded archival exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "ARCHIVED_SUPERSEDED_PENDING" "$TMP/arch-ok.log"; t "archival verdict printed" test $? -eq 0
[[ ! -e $ARCH/state/pending-candidate ]]; t "canonical pending path vacated" test $? -eq 0
# archived evidence preserved (receipt + candidate bytes intact)
set -- "$ARCH"/state/archive/pending-candidate-*
t "archived superseded state preserved" test -s "$1/generation-receipt.json" -a -s "$1/candidate.efi"
run_archive "$ARCH_SHA" >"$TMP/arch-again.log" 2>&1; rc=$?
t "second archival refused (pending absent) (rc=$rc)" test "$rc" -ne 0

echo "== C: snapshot filename/subvol mismatch refused =="
export BAD_ENTRY=1
run_case case-badentry "insyde-systemd-stub-v1" >"$TMP/badentry.log" 2>&1; rc=$?
export BAD_ENTRY=0
t "mismatched snapshot entry refuses prepare (rc=$rc)" test "$rc" -ne 0
grep -q "snapshot mismatch" "$TMP/badentry.log"; t "mismatch refusal named" test $? -eq 0
grep -q "native validation failed: omarchy-c4f909f1-linux-omarchy-11f303224825-snapshot-140.conf" "$TMP/badentry.log"
t "offending entry named" test $? -eq 0

echo "== C2: missing/duplicate/malformed omafaze.esp refused at prepare =="
for _bad_esp in missing duplicate malformed; do
    export BAD_ESP="$_bad_esp"
    run_case "case-badesp-$_bad_esp" "insyde-systemd-stub-v1" >"$TMP/badesp-$_bad_esp.log" 2>&1; rc=$?
    export BAD_ESP=""
    t "BAD_ESP=$_bad_esp refuses prepare (rc=$rc)" test "$rc" -ne 0
    grep -q "omafaze.esp" "$TMP/badesp-$_bad_esp.log"; t "esp refusal named ($_bad_esp)" test $? -eq 0
done

echo "== I: finalize -> successor prepare (automatic pending retirement) =="
export TEST_DEPLOY=1 TEST_LIFECYCLE=finalize-successor
run_case case-lifecycle-final "insyde-systemd-stub-v1" >"$TMP/lifecycle-final.log" 2>&1; rc=$?
export TEST_DEPLOY="" TEST_LIFECYCLE=""
t "finalize-successor inner exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "PENDING_RETIRED reason=finalize-complete" "$TMP/lifecycle-final.log"; t "finalize retired pending with reason" test $? -eq 0
grep -q "REPREPARE_RC=0" "$TMP/lifecycle-final.log"; t "successor prepare after finalize rc=0" test $? -eq 0
grep -q "SUCCESSOR_PENDING_PRESENT" "$TMP/lifecycle-final.log"; t "successor pending present" test $? -eq 0
grep -q "ARCHIVE_PRESENT" "$TMP/lifecycle-final.log"; t "finalized pending archived" test $? -eq 0
grep -qE "FINALIZE2_RC=[1-9]" "$TMP/lifecycle-final.log"; t "finalize without deployed successor refused rc!=0 (resume identity)" test $? -eq 0
t "undeployed successor pending preserved after refused finalize" test -s "$TMP/case-lifecycle-final/state/pending-candidate/generation-receipt.json"

echo "== J: cancel -> successor prepare (automatic pending retirement) =="
export TEST_DEPLOY=1 TEST_LIFECYCLE=cancel-successor
run_case case-lifecycle-cancel "insyde-systemd-stub-v1" >"$TMP/lifecycle-cancel.log" 2>&1; rc=$?
export TEST_DEPLOY="" TEST_LIFECYCLE=""
t "cancel-successor inner exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "CANCEL_RC=0" "$TMP/lifecycle-cancel.log"; t "cancel rc=0" test $? -eq 0
grep -q "CANCEL_DEFAULT_RESTORED" "$TMP/lifecycle-cancel.log"; t "cancel restored previous default" test $? -eq 0
grep -q "INTERRUPTED_CANCEL_RC=91" "$TMP/lifecycle-cancel.log"; t "cancel interrupted before coordinator clearing" test $? -eq 0
grep -q "CANCEL_CHANGED_EFI_RC=1" "$TMP/lifecycle-cancel.log"; t "cancel resume refused external EFI change" test $? -eq 0
grep -q "CANCEL_RESUMED_WITHOUT_DEBIT" "$TMP/lifecycle-cancel.log"; t "cancel resume preserved issuer accounting" test $? -eq 0
grep -q "PENDING_RETIRED_AFTER_CANCEL" "$TMP/lifecycle-cancel.log"; t "cancel retired pending" test $? -eq 0
grep -q "PENDING_RETIRED reason=cancel-complete" "$TMP/lifecycle-cancel.log"; t "cancel retirement reason logged" test $? -eq 0
grep -q "CANCEL2_RC=0" "$TMP/lifecycle-cancel.log"; t "repeated cancel resumes rc=0" test $? -eq 0
grep -q "REPREPARE_RC=0" "$TMP/lifecycle-cancel.log"; t "successor prepare after cancel rc=0" test $? -eq 0
grep -q "SUCCESSOR_PENDING_PRESENT" "$TMP/lifecycle-cancel.log"; t "successor pending present after cancel" test $? -eq 0

echo "== K: legacy stale canonical receipt auto-retired at genesis deploy =="
export TEST_DEPLOY=1 TEST_GENESIS=1 TEST_LIFECYCLE=stale-deploy
run_case case-lifecycle-stale "insyde-systemd-stub-v1" >"$TMP/lifecycle-stale.log" 2>&1; rc=$?
export TEST_DEPLOY="" TEST_GENESIS="" TEST_LIFECYCLE=""
t "stale-deploy inner exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "PENDING_RETIRED reason=deploy-stale-receipt" "$TMP/lifecycle-stale.log"; t "stale receipt auto-retired at deploy" test $? -eq 0
grep -q "Genesis pending state imported" "$TMP/lifecycle-stale.log"; t "genesis import after stale retirement" test $? -eq 0
grep -q "FINALIZE_DEFAULT_ADVANCED" "$TMP/lifecycle-stale.log"; t "stale-deploy finalize advanced default" test $? -eq 0

echo "== L: malformed canonical receipt refused at genesis import =="
export TEST_DEPLOY=1 TEST_GENESIS=1 TEST_LIFECYCLE=malformed-canonical
run_case case-lifecycle-malformed "insyde-systemd-stub-v1" >"$TMP/lifecycle-malformed.log" 2>&1; rc=$?
export TEST_DEPLOY="" TEST_GENESIS="" TEST_LIFECYCLE=""
t "malformed-canonical inner exits 0 (refusal asserted inside) (rc=$rc)" test "$rc" -eq 0
grep -q "GENESIS_MALFORMED_REFUSED" "$TMP/lifecycle-malformed.log"; t "malformed canonical receipt refused by name" test $? -eq 0

echo "== M: finalize resume after clear-complete crash window =="
export TEST_DEPLOY=1 TEST_LIFECYCLE=finalize-resume
run_case case-lifecycle-resume "insyde-systemd-stub-v1" >"$TMP/lifecycle-resume.log" 2>&1; rc=$?
export TEST_DEPLOY="" TEST_LIFECYCLE=""
t "finalize-resume inner exits 0 (rc=$rc)" test "$rc" -eq 0
grep -qE "FINALIZE_RESUME_RC=[1-9]" "$TMP/lifecycle-resume.log"; t "finalize resume refused without terminal candidate identity" test $? -eq 0
grep -q "FINALIZE_RESUME_UNCHANGED" "$TMP/lifecycle-resume.log"; t "finalize resume left default unchanged" test $? -eq 0
grep -q "FINALIZE_RESUME_PRESERVED" "$TMP/lifecycle-resume.log"; t "finalize resume preserved pending" test $? -eq 0

echo "== O: intent-only partial-clear state refused at genesis deploy =="
export TEST_DEPLOY=1 TEST_GENESIS=1 TEST_LIFECYCLE=intentonly-refuse
run_case case-lifecycle-intentonly "insyde-systemd-stub-v1" >"$TMP/lifecycle-intentonly.log" 2>&1; rc=$?
export TEST_DEPLOY="" TEST_GENESIS="" TEST_LIFECYCLE=""
t "intentonly inner exits 0 (refusal asserted inside) (rc=$rc)" test "$rc" -eq 0
grep -q "INTENTONLY_REFUSED" "$TMP/lifecycle-intentonly.log"; t "intent-only state refused retirement by name" test $? -eq 0
t "canonical stale pending preserved after refusal" test -s "$TMP/case-lifecycle-intentonly/state/pending-candidate/generation-receipt.json"

echo "== N: replacement preparation refused during active transition =="
export TEST_DEPLOY=1 TEST_LIFECYCLE=active-replace
run_case case-lifecycle-active "insyde-systemd-stub-v1" >"$TMP/lifecycle-active.log" 2>&1; rc=$?
export TEST_DEPLOY="" TEST_LIFECYCLE=""
t "active-replace inner completes (refusal asserted inside) (rc=$rc)" test "$rc" -eq 0
grep -q "ACTIVE_REPLACE_REFUSED" "$TMP/lifecycle-active.log"; t "active replacement refused by name" test $? -eq 0
grep -qE "REPREPARE_RC=[1-9]" "$TMP/lifecycle-active.log"; t "reprepare refused rc!=0" test $? -eq 0
python3 - "$TMP/case-lifecycle-active/state/pending-candidate" <<'PYEOF'
import hashlib, json, sys
d = sys.argv[1]
r = json.load(open(d + "/generation-receipt.json"))
h = hashlib.sha256(open(d + "/candidate.efi", "rb").read()).hexdigest()
assert h == r["candidate_manifest_sha256"], (h, r)
print("pending unchanged after refused replacement: PASS")
PYEOF
t "pending candidate unchanged after refused replacement" test $? -eq 0

echo "== P: finalize-resume refuses unresolved/malformed issuer ledger =="
export TEST_DEPLOY=1 TEST_LIFECYCLE=resume-refuse
run_case case-lifecycle-resume-refuse "insyde-systemd-stub-v1" >"$TMP/lifecycle-resume-refuse.log" 2>&1; rc=$?
export TEST_DEPLOY="" TEST_LIFECYCLE=""
t "resume-refuse inner exits 0 (refusals asserted inside) (rc=$rc)" test "$rc" -eq 0
grep -qE "RESUME_UNRESOLVED_RC=[1-9]" "$TMP/lifecycle-resume-refuse.log"; t "resume refused on non-idle issuer ledger" test $? -eq 0
grep -q "RESUME_REFUSED_DEFAULT_UNCHANGED" "$TMP/lifecycle-resume-refuse.log"; t "refused resume left default unchanged" test $? -eq 0
grep -q "RESUME_REFUSED_PENDING_PRESENT" "$TMP/lifecycle-resume-refuse.log"; t "refused resume preserved pending evidence" test $? -eq 0
grep -qE "RESUME_MALFORMED_RC=[1-9]" "$TMP/lifecycle-resume-refuse.log"; t "resume refused on malformed terminal anchor" test $? -eq 0
grep -q "RESUME_MALFORMED_REFUSED" "$TMP/lifecycle-resume-refuse.log"; t "malformed-anchor resume refused by name" test $? -eq 0

echo "== Q: cancel-resume retirement refuses unresolved issuer attempt =="
export TEST_DEPLOY=1 TEST_LIFECYCLE=cancel-retire-refuse
run_case case-lifecycle-cancel-retire-refuse "insyde-systemd-stub-v1" >"$TMP/lifecycle-cancel-retire-refuse.log" 2>&1; rc=$?
export TEST_DEPLOY="" TEST_LIFECYCLE=""
t "cancel-retire-refuse inner exits 0 (refusal asserted inside) (rc=$rc)" test "$rc" -eq 0
grep -q "PENDING_RETIRED_AFTER_CANCEL" "$TMP/lifecycle-cancel-retire-refuse.log"; t "completed cancel retired pending first" test $? -eq 0
grep -qE "CANCEL_ORPHAN_RC=[1-9]" "$TMP/lifecycle-cancel-retire-refuse.log"; t "cancel resume refused retirement with orphan coordinator file" test $? -eq 0
grep -qE "CANCEL_RESUME_RC=[1-9]" "$TMP/lifecycle-cancel-retire-refuse.log"; t "cancel resume refused retirement on unresolved issuer attempt" test $? -eq 0
grep -q "RETIRE_REFUSED_PENDING_PRESENT" "$TMP/lifecycle-cancel-retire-refuse.log"; t "refused retirement preserved pending evidence" test $? -eq 0
grep -q "issuer accounting has changed" "$TMP/lifecycle-cancel-retire-refuse.log"; t "retirement refusal named changed accounting" test $? -eq 0

echo "== R: deployment refuses operator EFI boot overrides =="
for variable in LoaderEntryDefault BootNext LoaderEntryOneShot; do
    TEST_DEPLOY=1 TEST_EFI_OVERRIDE="$variable" \
        run_case "case-$variable" "insyde-systemd-stub-v1" >"$TMP/$variable.log" 2>&1; rc=$?
    t "$variable refusal observed" test "$rc" -eq 0
    grep -q "EFI boot override $variable-test-guid is present" "$TMP/$variable.log"
    t "$variable refusal named" test $? -eq 0
    t "$variable preserved" test "$(cat "$TMP/case-$variable/efivars/$variable-test-guid")" = "operator preference"
    t "$variable refusal happened before staging" test ! -e "$TMP/case-$variable/state/active/intent.json"
done
echo "== S: crash-resume at cancel publication boundaries =="
for boundary in protected loader marker receipt cleared pending; do
    TEST_DEPLOY=1 TEST_CANCEL_CUT="$boundary" \
        run_case "case-cut-$boundary" "insyde-systemd-stub-v1" >"$TMP/cut-$boundary.log" 2>&1; rc=$?
    t "cancel cut $boundary command sequence exits 0 (rc=$rc)" test "$rc" -eq 0
    grep -q "CANCEL_CUT_RESUMED $boundary" "$TMP/cut-$boundary.log"
    t "cancel cut $boundary resumed without another extend" test $? -eq 0
done

echo "== T: schema_version 2 migration cancel refuses loader restoration on pre-restore drift =="
TEST_DEPLOY=1 TEST_LIFECYCLE=v2-pre-restore-drift \
    run_case case-v2-pre-restore "insyde-systemd-stub-v1" >"$TMP/v2-pre-restore.log" 2>&1; rc=$?
t "v2 pre-restore drift inner exits 0 (refusal asserted inside) (rc=$rc)" test "$rc" -eq 0
grep -qE "V2_CANCEL_RC=[1-9]" "$TMP/v2-pre-restore.log"; t "v2 cancel refused on pre-restore dbx drift" test $? -eq 0
grep -q "authorized target dbx is already active" "$TMP/v2-pre-restore.log"; t "v2 drift reason logged" test $? -eq 0
grep -q "V2_LOADER_UNTOUCHED" "$TMP/v2-pre-restore.log"; t "v2 loader.conf untouched on drift" test $? -eq 0
grep -q "V2_FALLBACK_PRESERVED" "$TMP/v2-pre-restore.log"; t "v2 fallback receipt preserved" test $? -eq 0
grep -q "V2_PENDING_PRESERVED" "$TMP/v2-pre-restore.log"; t "v2 pending candidate preserved" test $? -eq 0
grep -q -- "coordinator request-cancel --esp-uki-dir /w/esp/EFI/Linux --esp-approval-dir /w/esp/approval" "$TMP/case-v2-pre-restore/stub-argv.log"
t "v2 request-cancel passed --esp-* flags" test $? -eq 0
[[ $(grep -c 'coordinator reconcile-protected' "$TMP/case-v2-pre-restore/stub-argv.log") == 3 ]]
t "v2 reconcile-protected revalidated before loader restoration" test $? -eq 0
! grep -q 'coordinator clear-complete' "$TMP/case-v2-pre-restore/stub-argv.log"
t "v2 clear-complete never reached after drift" test $? -eq 0

echo "== U: schema_version 2 deployment enforces QEMU DMI, disposable domain, and coordinator support =="
TEST_DMI_VENDOR=LENOVO TEST_LIFECYCLE=v2-domain-guards \
    run_case case-v2-lenovo "insyde-systemd-stub-v1" >"$TMP/v2-lenovo.log" 2>&1; rc=$?
t "v2 lenovo guard inner exits 0 (rc=$rc)" test "$rc" -eq 0
grep -qE "V2_PROD_DOMAIN_RC=[1-9]" "$TMP/v2-lenovo.log"; t "v2 non-QEMU DMI refused deploy" test $? -eq 0
grep -q "requires the disposable QEMU guest environment" "$TMP/v2-lenovo.log"; t "v2 QEMU DMI refusal named" test $? -eq 0

TEST_DMI_VENDOR=QEMU TEST_LIFECYCLE=v2-domain-guards \
    run_case case-v2-qemu-guards "ovmf-systemd-stub-v1" >"$TMP/v2-qemu-guards.log" 2>&1; rc=$?
t "v2 qemu guards inner exits 0 (rc=$rc)" test "$rc" -eq 0
grep -qE "V2_PROD_DOMAIN_RC=[1-9]" "$TMP/v2-qemu-guards.log"; t "v2 production unseal_policy_ref refused deploy" test $? -eq 0
grep -q "non-disposable unseal policy domain" "$TMP/v2-qemu-guards.log"; t "v2 domain refusal named" test $? -eq 0
grep -qE "V2_NO_COORD_RC=[1-9]" "$TMP/v2-qemu-guards.log"; t "v2 coordinator without disposable support refused deploy" test $? -eq 0
grep -q "coordinator lacks disposable-issuer migration support" "$TMP/v2-qemu-guards.log"; t "v2 coordinator refusal named" test $? -eq 0

echo "== V: Insyde recovery prepare with empty keys dir (live efivars only) =="
TEST_DMI_VENDOR=LENOVO TEST_DMI_PRODUCT=83UR TEST_DMI_BIOS_VERSION=TTCN19WW \
TEST_RECOVERY_PREPARE=1 TEST_LIFECYCLE=recovery-empty-keys \
    run_case case-recovery-empty "insyde-systemd-stub-v1" >"$TMP/recovery-empty.log" 2>&1; rc=$?
t "recovery empty-keys prepare exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "ORDINARY_REFUSAL_NAMED" "$TMP/recovery-empty.log"; t "ordinary prepare still refuses missing keys" test $? -eq 0
grep -q "RECOVERY_EMPTY_KEYS_PREPARED" "$TMP/recovery-empty.log"; t "recovery prepare succeeded from live efivars" test $? -eq 0
[[ -s $TMP/case-recovery-empty/state/pending-candidate/recovery-tuple.json ]]; t "recovery tuple published to pending" test $? -eq 0
[[ -s $TMP/case-recovery-empty/state/pending-candidate/PK.esl ]]; t "live PK.esl published to pending" test $? -eq 0
[[ ! -s $TMP/case-recovery-empty/state/pending-candidate/dbx.esl ]]; t "absent dbx published empty" test $? -eq 0

echo "== W: AUD-06 forged fallback receipts refused and marker untouched =="
TEST_DEPLOY=1 TEST_LIFECYCLE=forged-fallback-receipt \
    run_case case-forged-fb "insyde-systemd-stub-v1" >"$TMP/forged-fb.log" 2>&1; rc=$?
t "forged fallback receipt suite exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "AUD06_FORGED_RECEIPTS_REFUSED" "$TMP/forged-fb.log"
t "all forged fallback receipts refused without mutating marker" test $? -eq 0

echo "== X: Final review fallback positive, cancel forged, finalize cuts, schema-3, guard fallback =="
TEST_DEPLOY=1 TEST_LIFECYCLE=fallback-positive \
    run_case case-fb-pos "insyde-systemd-stub-v1" >"$TMP/fb-pos.log" 2>&1; rc=$?
t "positive FALLBACK_RECEIPT_ACTIVE=1 deploy+finalize exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "FALLBACK_POSITIVE_OK" "$TMP/fb-pos.log"
t "positive fallback receipt preserved through deploy and consumed at finalize" test $? -eq 0

TEST_DEPLOY=1 TEST_LIFECYCLE=cancel-forged-receipt \
    run_case case-cancel-fb "insyde-systemd-stub-v1" >"$TMP/cancel-fb.log" 2>&1; rc=$?
t "cancel forged fallback receipt suite exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "CANCEL_FORGED_RECEIPTS_REFUSED" "$TMP/cancel-fb.log"
t "all cancel forged/symlink/oversized receipts refused" test $? -eq 0

TEST_DEPLOY=1 TEST_LIFECYCLE=finalize-cut \
    run_case case-fin-cut "insyde-systemd-stub-v1" >"$TMP/fin-cut.log" 2>&1; rc=$?
t "finalize crash-resume 4-cut suite exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "FINALIZE_CUTS_CONVERGED" "$TMP/fin-cut.log"
t "all 4 finalize crash cuts converge cleanly with 0600 marker" test $? -eq 0

TEST_DEPLOY=1 TEST_LIFECYCLE=schema3-fallback-bind \
    run_case case-s3-fb "insyde-systemd-stub-v1" >"$TMP/s3-fb.log" 2>&1; rc=$?
t "schema-3 recovery-auth.json binding test exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "SCHEMA3_FALLBACK_BOUND_OK" "$TMP/s3-fb.log"
t "schema-3 fallback_entry bound to recovery-auth.json" test $? -eq 0

TEST_DEPLOY=1 TEST_LIFECYCLE=guard-fallback \
    run_case case-guard-fb "insyde-systemd-stub-v1" >"$TMP/guard-fb.log" 2>&1; rc=$?
t "guard fallback hardening test exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "GUARD_FALLBACK_OK" "$TMP/guard-fb.log"
t "guard fallback handles dangling ownership symlink and tightens 0611->0600" test $? -eq 0

TEST_DEPLOY=1 TEST_LIFECYCLE=blocker-hardening \
    run_case case-blockers "insyde-systemd-stub-v1" >"$TMP/blockers.log" 2>&1; rc=$?
t "sync blocker hardening suite exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "BLOCKER_HARDENING_OK" "$TMP/blockers.log"
t "sync PATH/override gating, symlink marker/intent/receipt, dup-key, empty dbx verified" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 SYNC INSYDE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
