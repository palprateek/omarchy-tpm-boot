#!/usr/bin/env bash
# Fixture tests for scripts/m7-verify-firmware-target.py and
# scripts/m7-apply-dbx.py. Uses a fake efivars directory, fake
# omafaze-disk predicate, fake tpm2_nvread and a firmware-store
# emulation shim (test mode only). Never touches physical firmware.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
TMP=$(mktemp -d /tmp/opencode/m7-test.XXXXXXXX)
trap 'rm -rf "$TMP"' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

mkdir -p "$TMP/bin" "$TMP/esp/EFI/Linux" "$TMP/esp/EFI/systemd" "$TMP/state/issuer" "$TMP/state/active" "$TMP/nv"
python3 - "$TMP" <<'PY'
import hashlib, json, struct, sys
from pathlib import Path
root = Path(sys.argv[1])
anchor = bytes([0x11] * 32); witness = bytes([0x22] * 32)
(root / "nv" / "anchor.bin").write_bytes(anchor)
(root / "nv" / "witness.bin").write_bytes(witness)
ledger = {"state": "idle", "generation": 8, "nv_debits": 18,
          "anchor": {"value": list(anchor)}, "witness": {"value": list(witness)}}
(root / "state" / "issuer" / "issuer-attempt.json").write_text(json.dumps(ledger))
enroll = {"anchor": {"index": 0x1500137}, "witness": {"index": 0x1500138}}
(root / "state" / "issuer" / "issuer-enrollment.json").write_text(json.dumps(enroll))
def wvar(d, name, guid, attr, body):
    (d / f"{name}-{guid}").write_bytes(struct.pack("<I", attr) + body)
GLOBAL_A = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
DB = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
bodies = {"PK": b"fixture-pk-esl", "KEK": b"fixture-kek-esl", "db": b"fixture-db-esl"}
for dname in ("efivars", "efivars2"):
    d = root / dname; d.mkdir(exist_ok=True)
    wvar(d, "PK", GLOBAL_A, 0x27, bodies["PK"])
    wvar(d, "KEK", GLOBAL_A, 0x27, bodies["KEK"])
    wvar(d, "db", DB, 0x27, bodies["db"])
    wvar(d, "SecureBoot", GLOBAL_A, 0x06, b"\x01")
    wvar(d, "SetupMode", GLOBAL_A, 0x06, b"\x00")
# collector evidence mirror (efivars/*.raw)
ce = root / "collector" / "efivars"; ce.mkdir(parents=True)
for name, guid in [("PK", GLOBAL_A), ("KEK", GLOBAL_A), ("db", DB)]:
    (ce / f"{name}-{guid}.raw").write_bytes(struct.pack("<I", 0x27) + bodies[name])
# payload: 64B dummy auth header + synthetic ESL
esl = b"\x00" * 28 + bytes(range(200))
payload = b"\xAA" * 64 + esl
(root / "esl.bin").write_bytes(esl)
(root / "DBXUpdate-20260707.x64.bin").write_bytes(payload)
print("PAYLOAD_SHA=" + hashlib.sha256(payload).hexdigest())
print("PAYLOAD_LEN=" + str(len(payload)))
print("ESL_SHA=" + hashlib.sha256(esl).hexdigest())
print("ESL_LEN=" + str(len(esl)))
(root / "boot-id").write_text("00112233445566778899aabbccddeeff\n")
PY
eval "$(python3 - "$TMP" <<'PY'
# (values printed by fixture builder above are recomputed here for the shell)
import hashlib, sys
from pathlib import Path
r = Path(sys.argv[1])
p = (r / "DBXUpdate-20260707.x64.bin").read_bytes(); e = (r / "esl.bin").read_bytes()
print(f"PSHA={hashlib.sha256(p).hexdigest()} PLEN={len(p)} ESHA={hashlib.sha256(e).hexdigest()} ELEN={len(e)}")
PY
)"

# fixture ESP artifacts
printf 'production-uki' > "$TMP/esp/EFI/Linux/production.efi"
printf 'recovery-uki' > "$TMP/esp/EFI/Linux/recovery.efi"
printf 'systemd-boot' > "$TMP/esp/EFI/systemd/systemd-bootx64.efi"
cp "$TMP/esp/EFI/Linux/recovery.efi" "$TMP/usb-recovery.efi"

# fake tpm2_nvread
cat > "$TMP/bin/tpm2_nvread" <<'EOS'
#!/usr/bin/env python3
import os, sys
from pathlib import Path
root = Path(os.environ["FIXTURE_ROOT"])
idx = sys.argv[2]
name = "anchor.bin" if idx.lower() == "0x01500137" else "witness.bin"
sys.stdout.buffer.write((root / "nv" / name).read_bytes())
EOS
chmod +x "$TMP/bin/tpm2_nvread"

# fake omafaze-disk predicate
cat > "$TMP/bin/omafaze-disk" <<'EOS'
#!/usr/bin/env python3
import hashlib, json, sys
args = sys.argv[1:]
if not args or args[0] != "verify-dbx-update":
    sys.exit(2)
def get(flag):
    return args[args.index(flag) + 1] if flag in args else None
payload = open(get("--update"), "rb").read()
esl = payload[64:]
pred = open(get("--predecessor-dbx-esl"), "rb").read()
if pred:
    sys.exit(3)
out = {"effective_dbx_hex": esl.hex(), "effective_dbx_sha256": hashlib.sha256(esl).hexdigest(),
       "update_sha256": hashlib.sha256(payload).hexdigest(),
       "signer_sha256": "ab" * 32, "timestamp_hex": "00"}
for i, a in enumerate(args):
    if a == "--image":
        data = open(args[i + 1], "rb").read()
        sys.stderr.write(f"{args[i+1]}: {hashlib.sha256(data).hexdigest()}\n")
print(json.dumps(out))
EOS
chmod +x "$TMP/bin/omafaze-disk"

export FIXTURE_ROOT="$TMP" M7_TEST_MODE=1 M7_EXPECTED_UID=$(id -u) \
  M7_EXPECTED_UPDATE_SHA256="$PSHA" M7_EXPECTED_PAYLOAD_LEN="$PLEN" \
  M7_EXPECTED_ESL_SHA256="$ESHA" M7_TPM2_NVREAD="$TMP/bin/tpm2_nvread" \
  M7_TEST_ESL_FILE="$TMP/esl.bin" M7_EXPECTED_RECOVERY_ENTRY="recovery.efi"
PRE=(
  python3 "$ROOT/scripts/m7-verify-firmware-target.py"
  --payload "$TMP/DBXUpdate-20260707.x64.bin"
  --evidence-dir "$TMP/collector"
  --disk-bin "$TMP/bin/omafaze-disk"
  --efivars-dir "$TMP/efivars"
  --state-dir "$TMP/state"
  --esp-dir "$TMP/esp/EFI/Linux"
  --production-uki production.efi --recovery-uki recovery.efi
  --loader "$TMP/esp/EFI/systemd/systemd-bootx64.efi"
  --usb-image "$TMP/usb-recovery.efi"
  --boot-id-file "$TMP/boot-id"
)
arm_oneshot() { # $1=efivars dir
  python3 - "$1" <<'PY'
import struct, sys
from pathlib import Path
d = Path(sys.argv[1])
name = "recovery.efi"
(d / "LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f").write_bytes(
    struct.pack("<I", 0x07) + name.encode("utf-16-le") + b"\x00\x00")
PY
}

echo "== P1 preflight happy path"
"${PRE[@]}" --output-dir "$TMP/record1" >"$TMP/p1.log" 2>&1; rc=$?
t "preflight exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q M7_TARGET_VERIFIED "$TMP/p1.log"; t "target verified marker" test $? -eq 0
test "$(stat -c %a "$TMP/record1")" = "700"; t "record dir 0700" test $? -eq 0
grep -q "$ESHA" "$TMP/record1/target-record.json"; t "record pins fixture ESL" test $? -eq 0

echo "== P2 populated predecessor rejected"
printf '\x27\x00\x00\x00populated' > "$TMP/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
if "${PRE[@]}" --output-dir "$TMP/record2" >"$TMP/p2.log" 2>&1; then rc=0; else rc=1; fi
t "populated predecessor refused (rc=$rc)" test "$rc" -ne 0
test ! -e "$TMP/record2/target-record.json"; t "no target record on refusal" test $? -eq 0
rm "$TMP/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"

apply_run() { # $1=efivars $2=mode $3=label ; sets rc
  arm_oneshot "$1"
  M7_TEST_WRITE_MODE="$2" python3 "$ROOT/scripts/m7-apply-dbx.py" \
    --record "$TMP/record1/target-record.json" --efivars-dir "$1" \
    --state-dir "$TMP/state" --boot-id-file "$TMP/boot-id" >"$TMP/apply-$3.log" 2>&1
  rc=$?
}

echo "== A1 absent predecessor happy path -> COMMITTED"
cp -a "$TMP/efivars" "$TMP/efivars-a1"; apply_run "$TMP/efivars-a1" ok a1
t "apply exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q M7_DBX_COMMITTED "$TMP/apply-a1.log"; t "committed marker" test $? -eq 0
python3 - "$TMP/efivars-a1/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f" "$TMP/esl.bin" <<'PY'
import sys
raw = open(sys.argv[1], "rb").read(); esl = open(sys.argv[2], "rb").read()
assert int.from_bytes(raw[:4], "little") == 0x27 and raw[4:] == esl
PY
t "stored dbx attr/body exact" test $? -eq 0

echo "== A2 existing dbx rejected before write"
cp -a "$TMP/efivars" "$TMP/efivars-a2"; printf '\x27\x00\x00\x00existing' > "$TMP/efivars-a2/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
apply_run "$TMP/efivars-a2" ok a2
t "existing dbx refused rc=1 (rc=$rc)" test "$rc" -eq 1
grep -q '"write_attempted": false' "$TMP/record1/outcome-latest.json"; t "no write attempted recorded" test $? -eq 0

echo "== A3 insufficient storage"
cp -a "$TMP/efivars" "$TMP/efivars-a3"
arm_oneshot "$TMP/efivars-a3"
M7_TEST_AVAIL_BYTES=10 M7_TEST_WRITE_MODE=ok python3 "$ROOT/scripts/m7-apply-dbx.py" \
  --record "$TMP/record1/target-record.json" --efivars-dir "$TMP/efivars-a3" \
  --state-dir "$TMP/state" --boot-id-file "$TMP/boot-id" >"$TMP/apply-a3.log" 2>&1; rc=$?
t "insufficient space refused rc=1 (rc=$rc)" test "$rc" -eq 1
test ! -e "$TMP/efivars-a3/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"; t "no dbx created on space refusal" test $? -eq 0

echo "== A4 payload mismatch"
cp -a "$TMP/efivars" "$TMP/efivars-a4"; arm_oneshot "$TMP/efivars-a4"
printf 'tampered' >> "$TMP/DBXUpdate-20260707.x64.bin"
M7_TEST_WRITE_MODE=ok python3 "$ROOT/scripts/m7-apply-dbx.py" \
  --record "$TMP/record1/target-record.json" --efivars-dir "$TMP/efivars-a4" \
  --state-dir "$TMP/state" --boot-id-file "$TMP/boot-id" >"$TMP/apply-a4.log" 2>&1; rc=$?
t "payload mismatch refused rc=1 (rc=$rc)" test "$rc" -eq 1
python3 - "$TMP" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1]) / "DBXUpdate-20260707.x64.bin"
data = p.read_bytes()
p.write_bytes(data[:-8])
PY

echo "== A5 failed write (enospc) -> NOT_COMMITTED_PROVEN"
cp -a "$TMP/efivars" "$TMP/efivars-a5"; apply_run "$TMP/efivars-a5" enospc a5
t "failed write exits 2 (rc=$rc)" test "$rc" -eq 2
grep -q M7_DBX_NOT_COMMITTED_PROVEN "$TMP/apply-a5.log"; t "not-committed-proven marker" test $? -eq 0
test ! -e "$TMP/efivars-a5/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"; t "dbx absent after failed write" test $? -eq 0

echo "== A6 unexpected readback -> AMBIGUOUS"
cp -a "$TMP/efivars" "$TMP/efivars-a6"; apply_run "$TMP/efivars-a6" garbage a6
t "garbage readback exits 3 (rc=$rc)" test "$rc" -eq 3
grep -q M7_DBX_AMBIGUOUS_STOP "$TMP/apply-a6.log"; t "ambiguous marker" test $? -eq 0

echo "== A7 short write -> AMBIGUOUS (never retried)"
cp -a "$TMP/efivars" "$TMP/efivars-a7"; apply_run "$TMP/efivars-a7" short a7
t "short write exits 3 (rc=$rc)" test "$rc" -eq 3
grep -q '"classification": "AMBIGUOUS"' "$TMP/record1/outcome-latest.json"; t "short-write classified ambiguous" test $? -eq 0

echo "== static guards"
! grep -Eq '^[[:space:]]*assert[[:space:]]' "$ROOT/scripts/m7-apply-dbx.py" "$ROOT/scripts/m7-verify-firmware-target.py"
t "no python assert statements" test $? -eq 0
! grep -Eq 'systemctl[[:space:]]+reboot' "$ROOT/scripts/m7-apply-dbx.py"
t "apply script never reboots" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL M7 SCRIPT TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
