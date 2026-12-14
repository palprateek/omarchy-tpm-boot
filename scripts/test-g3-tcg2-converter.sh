#!/usr/bin/env bash
# Regression test: actual binary TCG2 -> YAML converter
# (scripts/tcg2-to-yaml.py) -> predictor pipeline, reproducing
# the physical PCR7 authority sequence (event types
# EV_EFI_VARIABLE_AUTHORITY=0x800000E0 / EV_SEPARATOR=0x04 and
# digests 1f40f73b... (loader authority) / d42576c5... (sbctl
# authority)) that the old inline converter mislabeled as
# EV_OTHER, causing a double authority extension on UKI-boot
# logs. Asserts dual-log PCR7 agreement by predictor math only
# (no hardcoded PCR7 value), correct type names, numeric
# preservation for unknown types, and ordering.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
for t in openssl cpio; do command -v "$t" >/dev/null 2>&1 || { echo "SKIP tcg2-converter: missing $t"; exit 0; }
done
/usr/bin/python3 -c 'import pefile' >/dev/null 2>&1 || { echo "SKIP tcg2-converter: pefile unavailable under /usr/bin/python3"; exit 0; }
KVER=$(ls /usr/lib/modules/ 2>/dev/null | sort -V | tail -n1)
[[ -n $KVER && -f /usr/lib/modules/$KVER/vmlinuz ]] || { echo "SKIP tcg2-converter: no host kernel"; exit 0; }
command -v ukify >/dev/null 2>&1 || { echo "SKIP tcg2-converter: ukify missing"; exit 0; }

TMP=$(mktemp -d "$ROOT/target/test-tmp/g3-tcg2conv.XXXXXXXX")
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/tiny"
printf 'x' >"$TMP/tiny/x"
(cd "$TMP/tiny" && find . -print0 | cpio --null --owner 0:0 -o -H newc) >"$TMP/tiny.cpio" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/k.key" -out "$TMP/k.crt" \
    -days 2 -subj "/CN=G3-TCG2-Conv-Test" >/dev/null 2>&1 || { echo "FAIL keygen"; exit 1; }
/usr/bin/python3 /usr/bin/ukify build --linux="/usr/lib/modules/$KVER/vmlinuz" \
    --initrd="$TMP/tiny.cpio" --cmdline='root=/dev/mapper/root rw' \
    --os-release='ID=tcg2conv-test' --output="$TMP/cand.efi" --signtool=sbsign \
    --secureboot-private-key="$TMP/k.key" --secureboot-certificate="$TMP/k.crt" \
    --no-sign-kernel >/dev/null 2>&1 || { echo "FAIL ukify"; exit 1; }
openssl x509 -in "$TMP/k.crt" -outform DER -out "$TMP/k.der" >/dev/null 2>&1
printf 'root=/dev/mapper/root rw\n' >"$TMP/cmdline.txt"
mkdir -p "$TMP/creds"

python3 - "$TMP" <<'PYEOF'
import hashlib, struct, subprocess, sys
tmp = sys.argv[1]
def H(b):
    return hashlib.sha256(b).digest()
def ext(p, d):
    return hashlib.sha256(p + d).digest()

# Physical authority digests observed on the host (event digests).
AUTH_LOADER = bytes.fromhex("1f40f73b25a383f31b603676ec5e4e1a364ec3715652ea717c71bd6377bc53fe")
# (candidate authority digest is computed from the test cert below;
# its role mirrors the physical sbctl digest d42576c5....)

def build_log(events):
    log = struct.pack("<II", 0, 3) + bytes(20)
    spec = b"Spec ID Event03\0" + struct.pack("<I", 0) + bytes([2, 0, 2, 1]) \
        + struct.pack("<I", 1) + struct.pack("<HH", 0x000B, 32) + b"\x00"
    log += struct.pack("<I", len(spec)) + spec
    for pcr, typ, dig in events:
        log += struct.pack("<III", pcr, typ, 1) + struct.pack("<H", 0x000B) + dig \
            + struct.pack("<I", 0)
    return log

BSA = 0x80000003
AUTH = 0x800000E0
SEP = 0x00000004
CFG = 0x80000001
UNK = 0x80000099
sep_dig = H(b"\x00\x00\x00\x00")
cfg_a, cfg_b = H(b"p7a"), H(b"p7b")
bsa_loader, bsa_stub, bsa_kernel = H(b"loader-image"), H(b"stub-image"), H(b"kernel-image")

# Candidate authority digest exactly as the predictor computes it.
cert = open(f"{tmp}/k.der", "rb").read()
owner = bytes(range(16))
import uuid
gu = uuid.UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f")
vdata = owner + cert
event = (gu.bytes_le + struct.pack("<Q", 2) + struct.pack("<Q", len(vdata))
         + "db".encode("utf-16-le") + vdata)
cand_auth = H(event)

# db variable fixture (attrs + X509 list with the test cert).
sig_list = bytes(16) + struct.pack("<III", 28 + 16 + len(cert), 0, 16 + len(cert)) + owner + cert
open(f"{tmp}/db-var.bin", "wb").write(struct.pack("<I", 7) + sig_list)

# Type #1-shaped log: loader authority before first BSA, configs,
# separator, kernel as final BSA. No final-image authority event.
t1_events = [
    (7, AUTH, AUTH_LOADER),
    (4, BSA, bsa_loader),
    (7, SEP, sep_dig),
    (7, CFG, cfg_a),
    (7, CFG, cfg_b),
    (4, BSA, bsa_kernel),
]
# Recovery/UKI-shaped log (systemd-boot chain): loader authority,
# BSA(bootloader), separator, configs, candidate authority,
# BSA(stub), BSA(kernel).
rec_events = [
    (7, AUTH, AUTH_LOADER),
    (4, BSA, bsa_loader),
    (7, SEP, sep_dig),
    (7, CFG, cfg_a),
    (7, CFG, cfg_b),
    (7, AUTH, cand_auth),
    (4, BSA, bsa_stub),
    (4, BSA, bsa_kernel),
]
open(f"{tmp}/type1.binlog", "wb").write(build_log(t1_events))
open(f"{tmp}/recovery.binlog", "wb").write(build_log(rec_events))

fold_t1 = ext(ext(ext(ext(bytes(32), AUTH_LOADER), sep_dig), cfg_a), cfg_b)
want7 = ext(fold_t1, cand_auth)
open(f"{tmp}/want7.hex", "w").write(want7.hex())
open(f"{tmp}/cand_auth.hex", "w").write(cand_auth.hex())
print("fixtures built; want7 =", want7.hex())
PYEOF
WANT7=$(cat "$TMP/want7.hex")
CAND_AUTH=$(cat "$TMP/cand_auth.hex")

FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

run_conv_predict() { # $1=binlog $2=yaml-out $3=predictor-out
    python3 "$ROOT/scripts/tcg2-to-yaml.py" "$1" "$2" || return 1
    python3 "$ROOT/scripts/predict-physical-uki-pcr.py" \
        --eventlog-yaml "$2" --uki "$TMP/cand.efi" \
        --cmdline-file "$TMP/cmdline.txt" \
        --db-var-file "$TMP/db-var.bin" --signing-cert-der "$TMP/k.der" \
        --credentials-dir "$TMP/creds" >"$3" 2>/dev/null
    grep -E '^PCR7_pred=' "$3" | cut -d= -f2 | awk '{print $1}'
}

P1=$(run_conv_predict "$TMP/type1.binlog" "$TMP/type1.yaml" "$TMP/pred1.txt")
t "Type1 binary->YAML->predictor PCR7" test "$P1" = "$WANT7"
P2=$(run_conv_predict "$TMP/recovery.binlog" "$TMP/recovery.yaml" "$TMP/pred2.txt")
t "Recovery binary->YAML->predictor PCR7 agrees" test "$P2" = "$WANT7"
t "dual-log PCR7 agreement" test "$P1" = "$P2"

# Converter type mapping + numeric preservation + ordering.
grep -q "EventType: EV_EFI_VARIABLE_AUTHORITY" "$TMP/recovery.yaml"
t "authority type preserved (not EV_OTHER)" test $? -eq 0
grep -q "EventType: EV_SEPARATOR" "$TMP/type1.yaml"
t "separator type 0x04 mapped" test $? -eq 0
python3 - "$TMP" <<'PYEOF'
import struct, sys
tmp = sys.argv[1]
log = struct.pack("<II", 0, 3) + bytes(20)
spec = b"Spec ID Event03\0" + struct.pack("<I", 0) + bytes([2, 0, 2, 1]) \
    + struct.pack("<I", 1) + struct.pack("<HH", 0x000B, 32) + b"\x00"
log += struct.pack("<I", len(spec)) + spec
log += struct.pack("<III", 7, 0x80000099, 1) + struct.pack("<H", 0x000B) \
    + bytes(32) + struct.pack("<I", 0)
open(f"{tmp}/unknown.binlog", "wb").write(log)
PYEOF
python3 "$ROOT/scripts/tcg2-to-yaml.py" "$TMP/unknown.binlog" "$TMP/unknown.yaml"
grep -q "EventType: EV_UNKNOWN_0x80000099" "$TMP/unknown.yaml"
t "unknown type numeric preserved" test $? -eq 0
if grep -q "EV_OTHER" "$TMP/type1.yaml" "$TMP/recovery.yaml"; then
    echo "FAIL no EV_OTHER collapse"; FAIL=1
else
    echo "PASS no EV_OTHER collapse"
fi
grep -q "1f40f73b25a383f31b603676ec5e4e1a364ec3715652ea717c71bd6377bc53fe" "$TMP/recovery.yaml"
t "physical loader authority digest preserved" test $? -eq 0
FIRST_NUM=$(grep -m1 "EventNum:" "$TMP/recovery.yaml" | awk '{print $3}')
t "EventNum starts at 0 (spec event unnumbered; native tpm2_eventlog offsets +1)" test "$FIRST_NUM" = "0"

# Old-bug reproduction: relabeling authority events as EV_OTHER
# (the former converter defect) must reproduce the double
# extension: pred == ext(want7, cand_auth) != want7.
sed 's/EV_EFI_VARIABLE_AUTHORITY/EV_OTHER/g' "$TMP/recovery.yaml" >"$TMP/recovery-other.yaml"
P3=$(python3 "$ROOT/scripts/predict-physical-uki-pcr.py" \
    --eventlog-yaml "$TMP/recovery-other.yaml" --uki "$TMP/cand.efi" \
    --cmdline-file "$TMP/cmdline.txt" \
    --db-var-file "$TMP/db-var.bin" --signing-cert-der "$TMP/k.der" \
    --credentials-dir "$TMP/creds" 2>/dev/null | grep -E '^PCR7_pred=' | cut -d= -f2 | awk '{print $1}')
WANT_BUG=$(python3 -c "import hashlib; print(hashlib.sha256(bytes.fromhex('$WANT7') + bytes.fromhex('$CAND_AUTH')).hexdigest())")
t "EV_OTHER relabel reproduces double-extension bug" test "$P3" = "$WANT_BUG"
t "buggy value differs from correct PCR7" test "$P3" != "$WANT7"

# Security-relevant event without a SHA-256 digest must fail
# closed (never silently dropped, which would make authority
# association ambiguous).
python3 - "$TMP" <<'PYEOF'
import struct, sys
tmp = sys.argv[1]
log = struct.pack("<II", 0, 3) + bytes(20)
spec = b"Spec ID Event03\0" + struct.pack("<I", 0) + bytes([2, 0, 2, 1]) \
    + struct.pack("<I", 2) + struct.pack("<HH", 0x0004, 20) \
    + struct.pack("<HH", 0x000B, 32) + b"\x00"
log += struct.pack("<I", len(spec)) + spec
# PCR7 authority event carrying only a SHA-1 digest.
log += struct.pack("<III", 7, 0x800000E0, 1) + struct.pack("<H", 0x0004) \
    + bytes(20) + struct.pack("<I", 0)
open(f"{tmp}/sha1-auth.binlog", "wb").write(log)
PYEOF
if python3 "$ROOT/scripts/tcg2-to-yaml.py" "$TMP/sha1-auth.binlog" "$TMP/sha1-auth.yaml" 2>"$TMP/sha1-auth.err"; then
    echo "FAIL sha1-only authority event accepted"; FAIL=1
elif grep -q "lacks a SHA-256 digest" "$TMP/sha1-auth.err"; then
    echo "PASS sha1-only authority event fails closed"
else
    echo "FAIL sha1-only authority refusal unnamed: $(cat "$TMP/sha1-auth.err")"; FAIL=1
fi

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 TCG2 CONVERTER TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
