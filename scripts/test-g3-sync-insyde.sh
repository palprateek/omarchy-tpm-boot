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
    printf 'default omarchy-test.conf\ntimeout 0\n' >"$c/esp/loader/loader.conf"
    cat >"$c/esp/loader/entries/omarchy-test.conf" <<EOF
title Test
linux /omarchy-test/vmlinuz
initrd /omarchy-test/initramfs.img
options root=/dev/mapper/root rw
EOF
    printf 'dummy-stack-bytes' >"$c/esp/EFI/systemd/systemd-bootx64.efi"
    printf 'dummy-current-uki' >"$c/esp/EFI/Linux/omafaze-test.efi"
    printf 'fake-cred-one' >"$c/esp/loader/credentials/a-test.cred"
    printf 'fake-cred-two' >"$c/esp/loader/credentials/b-test.cred"
    touch "$c/etc/enrolled"
    printf 'root=/dev/mapper/root rw omafaze.unlock=1 rootflags=subvol=/@ omafaze.fallback=omarchy-test.conf\n' >"$c/etc/cmdline"
    for k in db.key db.crt; do printf 'dummy\n' >"$c/store/keys/$k"; done
    for k in PK.esl KEK.esl db.esl dbx.esl; do printf 'dummy-esl\n' >"$c/state/keys/$k"; done
    python3 - "$c" <<'PYEOF'
import struct, sys
c = sys.argv[1]
# LoaderEntrySelected efivar: attrs + UTF-16LE name
name = "omafaze-test.efi".encode("utf-16-le") + b"\x00\x00"
open(f"{c}/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f", "wb").write(struct.pack("<I", 7) + name)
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
        + struct.pack("<HH", 0x000B, 32) + dig + struct.pack("<I", 0)
open(f"{c}/eventlog.bin", "wb").write(log)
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
while [ $# -gt 0 ]; do case "$1" in -g) out="$2"; shift 2;; *) shift;; esac; done
printf '' >"$out"
EOF
    cat >"$c/bin/sbverify" <<'EOF'
#!/bin/sh
exit 0
EOF
    cat >"$c/bin/ukify" <<'EOF'
#!/usr/bin/env python3
import struct, sys
opts = {}
i = 1
while i < len(sys.argv):
    a = sys.argv[i]
    if a.startswith("--") and "=" in a:
        k, v = a[2:].split("=", 1); opts[k] = v; i += 1
    elif a.startswith("--"):
        opts[a[2:]] = sys.argv[i + 1] if i + 1 < len(sys.argv) else ""; i += 2
    else:
        i += 1
def rd(p):
    p = p.lstrip("@")
    return open(p, "rb").read()
sections = [(b".osrel", rd(opts["os-release"])), (b".cmdline", rd(opts["cmdline"])),
            (b".uname", opts.get("uname", "").encode() + b"\x00"),
            (b".linux", rd(opts["linux"])), (b".initrd", rd(opts["initrd"]))]
e_lfanew, opt_size = 64, 240
hdr = e_lfanew + 4 + 20 + opt_size + 40 * len(sections)
data = bytearray(hdr)
data[0:2] = b"MZ"
struct.pack_into("<I", data, 0x3C, e_lfanew)
data[e_lfanew:e_lfanew + 4] = b"PE\0\0"
struct.pack_into("<H", data, e_lfanew + 6, len(sections))
struct.pack_into("<H", data, e_lfanew + 4 + 16, opt_size)
opt = e_lfanew + 24
struct.pack_into("<H", data, opt, 0x20B)
struct.pack_into("<I", data, opt + 60, hdr)
struct.pack_into("<I", data, opt + 108, 16)
body = b""
for j, (name, payload) in enumerate(sections):
    off = opt + opt_size + j * 40
    data[off:off + len(name)] = name
    struct.pack_into("<I", data, off + 8, len(payload))
    struct.pack_into("<I", data, off + 16, len(payload))
    struct.pack_into("<I", data, off + 20, hdr + len(body))
    body += payload
open(opts["output"], "wb").write(bytes(data) + body)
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
spec = importlib.util.spec_from_file_location("predictor", os.environ["TEST_PREDICTOR"])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
uki = open(opt("--uki"), "rb").read()
auth = m.pe_authenticode_sha256(uki)
# Parse binary TCG2 log minimally.
raw = open(opt("--event-log"), "rb").read()
off = 0
struct.unpack_from("<II", raw, off); off += 8 + 20
esz = struct.unpack_from("<I", raw, off)[0]; off += 4 + esz
events = []
NAMES = {0x80000003: "EV_EFI_BOOT_SERVICES_APPLICATION", 3: "EV_NO_ACTION"}
while off < len(raw):
    pcr, typ, ndig = struct.unpack_from("<III", raw, off); off += 12
    dig = None
    for _ in range(ndig):
        alg, dlen = struct.unpack_from("<HH", raw, off); off += 4
        if alg == 0x000B: dig = raw[off:off + dlen]
        off += dlen
    esz = struct.unpack_from("<I", raw, off)[0]; off += 4 + esz
    if dig: events.append((pcr, NAMES.get(typ, "EV_OTHER"), dig))
p4 = m.pcr4_predict(events, auth)
p7 = m.pcr7_replay_excl_final_image(events)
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
    chmod +x "$c/bin/"*
    sed 's|/usr/bin/omafaze-disk|/w/bin/omafaze-disk|g' \
        "$ROOT/integrations/omarchy/omafaze-omarchy-sync" >"$c/sync-test.sh"
    chmod +x "$c/sync-test.sh"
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
        --setenv STUB_ARGV_LOG "/w/stub-argv.log"
    )
    if [[ $profile != "UNSET" ]]; then
        envs+=(--setenv OMAFAZE_FIRMWARE_PROFILE "$profile")
        envs+=(--setenv ENROLLMENT_BUNDLE "/w/enrollbundle")
    fi
    cat >"$c/inner.sh" <<'INNEREOF'
#!/usr/bin/env bash
set -uo pipefail
mkdir -p /etc/omafaze-disk
cp /w/etc/cmdline /etc/omafaze-disk/cmdline
cp /w/etc/enrolled /etc/omafaze-disk/enrolled
exec bash /sync-test.sh prepare-candidate
INNEREOF
    chmod +x "$c/inner.sh"
    bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
        --ro-bind /usr /usr --ro-bind /sys /sys \
        --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
        --proc /proc --dev /dev --tmpfs /tmp --tmpfs /etc --dir /run \
        --bind "$c/efivars" /sys/firmware/efi/efivars \
        --bind "$c/eventlog.bin" /sys/kernel/security/tpm0/binary_bios_measurements \
        --bind "$c" /w \
        --ro-bind "$ROOT" /repo \
        --ro-bind "$c/sync-test.sh" /sync-test.sh \
        "${envs[@]}" \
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
python3 - "$TMP/case-insyde/state/pending-candidate/target-credentials.bin" <<'PYEOF'
import struct, sys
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

echo "== B: OVMF default still refuses credentials =="
run_case case-ovmf "UNSET" >"$TMP/ovmf.log" 2>&1; rc=$?
t "ovmf prepare refuses (rc=$rc)" test "$rc" -ne 0
grep -q "Refusing untrusted companion" "$TMP/ovmf.log"; t "ovmf refusal named" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 SYNC INSYDE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
