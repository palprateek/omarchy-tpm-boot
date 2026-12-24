#!/usr/bin/env bash
# Fixture tests for scripts/m7-verify-firmware-target.py and
# scripts/m7-apply-dbx.py. Fake efivars/state/ESP/DMI fixtures, fake
# omafaze-disk predicate (incl. dbxDefault superset runs), fake
# tpm2_nvread, collector stub, and a test-mode firmware-store shim.
# Never touches physical firmware, efivars, or TPM.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/m7-test.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -ne 0 ]]; then echo "KEPT_FIXTURE $TMP"; else rm -rf "$TMP"; fi' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

mkdir -p "$TMP/bin" "$TMP/esp/EFI/Linux" "$TMP/esp/EFI/systemd" "$TMP/esp/loader" \
         "$TMP/state/issuer" "$TMP/state/active" "$TMP/nv" "$TMP/dmi" "$TMP/run/omafaze-disk" \
         "$TMP/usbroot/EFI/BOOT"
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
GLOBAL_A = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
DB = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
LOADER = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
def wvar(d, name, guid, attr, body):
    (d / f"{name}-{guid}").write_bytes(struct.pack("<I", attr) + body)
bodies = {"PK": b"fixture-pk-esl", "KEK": b"fixture-kek-esl", "db": b"fixture-db-esl"}
def make_esl(digests):
    hdr = bytes.fromhex("2616c4c14c509240aca941f936934328") + struct.pack("<III", 28 + 48 * len(digests), 0, 48)
    return hdr + b"".join(b"\x00" * 16 + d for d in digests)
upd_esl = make_esl([hashlib.sha256(b"upd-1").digest(), hashlib.sha256(b"upd-2").digest(), hashlib.sha256(b"upd-3").digest()])
# dbxDefault literally overlaps the update append (upd-1, upd-2) with no
# internal duplicates: the synthetic-append predicate would fail here,
# the independent membership assessment must pass.
dbxdefault_esl = make_esl([hashlib.sha256(b"upd-1").digest(), hashlib.sha256(b"upd-2").digest(), hashlib.sha256(b"other").digest()])
for dname in ("efivars",):
    d = root / dname; d.mkdir(exist_ok=True)
    wvar(d, "PK", GLOBAL_A, 0x27, bodies["PK"])
    wvar(d, "KEK", GLOBAL_A, 0x27, bodies["KEK"])
    wvar(d, "db", DB, 0x27, bodies["db"])
    wvar(d, "dbxDefault", GLOBAL_A, 0x27, dbxdefault_esl)
    wvar(d, "SecureBoot", GLOBAL_A, 0x06, b"\x01")
    wvar(d, "SetupMode", GLOBAL_A, 0x06, b"\x00")
    wvar(d, "BootOrder", GLOBAL_A, 0x07, struct.pack("<3H", 2, 0, 0x2001))
    wvar(d, "BootCurrent", GLOBAL_A, 0x06, struct.pack("<H", 2))
    wvar(d, "LoaderEntrySelected", LOADER, 0x06, "production.efi".encode("utf-16-le") + b"\x00\x00")
    desc = "Omarchy Boot".encode("utf-16-le") + b"\x00\x00"
    devpath = "\\EFI\\systemd\\systemd-bootx64.efi".encode("utf-16-le") + b"\x00\x00" + b"\x7f\xff\x04\x00"
    wvar(d, "Boot0002", GLOBAL_A, 0x07, struct.pack("<IH", 0, len(devpath)) + desc + devpath)
ce = root / "collector" / "efivars"; ce.mkdir(parents=True)
for name, guid in [("PK", GLOBAL_A), ("KEK", GLOBAL_A), ("db", DB)]:
    (ce / f"{name}-{guid}.raw").write_bytes(struct.pack("<I", 0x27) + bodies[name])
(root / "collector" / "manifest.txt").write_text(
    "boot_id=00112233-4455-6677-8899-aabbccddeeff\nmode=production\n")
esl = upd_esl
payload = b"\xAA" * 64 + esl
(root / "esl.bin").write_bytes(esl)
(root / "DBXUpdate-20260707.x64.bin").write_bytes(payload)
(root / "boot-id").write_text("00112233445566778899aabbccddeeff\n")
dmi = root / "dmi"
for k, v in [("sys_vendor", "LENOVO"), ("product_name", "83UR"),
             ("bios_vendor", "LENOVO"), ("bios_version", "TTCN19WW")]:
    (dmi / k).write_text(v + "\n")
(root / "lsblk.json").write_text(json.dumps(
    {"blockdevices": [{"name": "sdb", "tran": "usb", "serial": "FIXTURESERIAL",
                       "children": [{"name": "sdb1", "partuuid": "fixture-partuuid"}]}]}))
print(f"PSHA={hashlib.sha256(payload).hexdigest()} PLEN={len(payload)} "
      f"ESHA={hashlib.sha256(esl).hexdigest()} ELEN={len(esl)}")
PY
eval "$(python3 - "$TMP" <<'PY'
import hashlib, sys
from pathlib import Path
r = Path(sys.argv[1])
p = (r / "DBXUpdate-20260707.x64.bin").read_bytes(); e = (r / "esl.bin").read_bytes()
print(f"PSHA={hashlib.sha256(p).hexdigest()} PLEN={len(p)} ESHA={hashlib.sha256(e).hexdigest()} ELEN={len(e)}")
PY
)"
# values above are recomputed by the eval heredoc; PSHA etc. come from it.

python3 - "$TMP" <<'PYEOF'
import struct, sys
from pathlib import Path
root = Path(sys.argv[1])
def minimal_pe(content):
    headers_len = 64 + 4 + 20 + 240 + 40
    dos = bytearray(64); dos[0:2] = b"MZ"; struct.pack_into("<I", dos, 0x3C, 64)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 60, headers_len)
    struct.pack_into("<I", opt, 108, 16)
    sec = bytearray(40); sec[0:5] = b".text"
    struct.pack_into("<I", sec, 16, len(content)); struct.pack_into("<I", sec, 20, headers_len)
    return bytes(dos) + b"PE\0\0" + coff + bytes(opt) + bytes(sec) + content
(root / "esp/EFI/Linux/production.efi").write_bytes(minimal_pe(b"production-uki-content"))
(root / "esp/EFI/Linux/recovery.efi").write_bytes(minimal_pe(b"recovery-uki-content"))
(root / "esp/EFI/systemd/systemd-bootx64.efi").write_bytes(minimal_pe(b"systemd-boot-content"))
PYEOF
printf 'default production.efi\n' > "$TMP/esp/loader/loader.conf"
cp "$TMP/esp/EFI/Linux/recovery.efi" "$TMP/usb-recovery.efi"
cp "$TMP/esp/EFI/Linux/recovery.efi" "$TMP/usbroot/EFI/BOOT/BOOTX64.EFI"
PROD_SHA=$(sha256sum "$TMP/esp/EFI/Linux/production.efi" | cut -d' ' -f1)
REC_SHA=$(sha256sum "$TMP/esp/EFI/Linux/recovery.efi" | cut -d' ' -f1)
LOADER_SHA=$(sha256sum "$TMP/esp/EFI/systemd/systemd-bootx64.efi" | cut -d' ' -f1)
LOADER_CONF_SHA=$(sha256sum "$TMP/esp/loader/loader.conf" | cut -d' ' -f1)

cat > "$TMP/bin/tpm2_nvread" <<'EOS'
#!/usr/bin/env python3
import os, sys
from pathlib import Path
root = Path(os.environ["FIXTURE_ROOT"])
idx = sys.argv[2]
name = "anchor.bin" if idx.lower() == "0x01500137" else "witness.bin"
sys.stdout.buffer.write((root / "nv" / name).read_bytes())
EOS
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
effective = pred + esl
out = {"effective_dbx_hex": effective.hex(), "effective_dbx_sha256": hashlib.sha256(effective).hexdigest(),
       "update_sha256": hashlib.sha256(payload).hexdigest(),
       "signer_sha256": "ab" * 32, "timestamp_hex": "00"}
for i, a in enumerate(args):
    if a == "--image":
        data = open(args[i + 1], "rb").read()
        sys.stderr.write(f"{args[i+1]}: {hashlib.sha256(data).hexdigest()}\n")
print(json.dumps(out))
EOS
cat > "$TMP/bin/collector-stub" <<EOS
#!/usr/bin/env bash
set -euo pipefail
OUT=\$(mktemp -d -- "/tmp/opencode/omafaze-m3c-physical.XXXXXXXX")
chmod 0700 "\$OUT"
mkdir -m 0700 "\$OUT/efivars"
cp "$TMP/collector/efivars/"*.raw "\$OUT/efivars/"
printf 'boot_id=00112233-4455-6677-8899-aabbccddeeff\nmode=production\n' > "\$OUT/manifest.txt"
echo "M3C_EVIDENCE_COLLECTED out_dir=\$OUT"
EOS
chmod +x "$TMP/bin/tpm2_nvread" "$TMP/bin/omafaze-disk" "$TMP/bin/collector-stub"
DISK_SHA=$(sha256sum "$TMP/bin/omafaze-disk" | cut -d' ' -f1)

export FIXTURE_ROOT="$TMP" M7_TEST_MODE=1 M7_EXPECTED_UID=$(id -u) \
  M7_EXPECTED_UPDATE_SHA256="$PSHA" M7_EXPECTED_PAYLOAD_LEN="$PLEN" \
  M7_EXPECTED_ESL_SHA256="$ESHA" M7_EXPECTED_ESL_BYTES="$ELEN" \
  M7_EXPECTED_DISK_SHA256="$DISK_SHA" \
  M7_EXPECTED_PRODUCTION_UKI_SHA256="$PROD_SHA" M7_EXPECTED_RECOVERY_UKI_SHA256="$REC_SHA" \
  M7_EXPECTED_LOADER_SHA256="$LOADER_SHA" M7_EXPECTED_LOADER_CONF_SHA256="$LOADER_CONF_SHA" \
  M7_EXPECTED_USB_PARTUUID="fixture-partuuid" \
  M7_TPM2_NVREAD="$TMP/bin/tpm2_nvread" M7_TEST_ESL_FILE="$TMP/esl.bin" \
  M7_EXPECTED_RECOVERY_ENTRY="recovery.efi"
PRE=(
  python3 "$ROOT/scripts/m7-verify-firmware-target.py"
  --payload "$TMP/DBXUpdate-20260707.x64.bin"
  --disk-bin "$TMP/bin/omafaze-disk"
  --efivars-dir "$TMP/efivars"
  --state-dir "$TMP/state"
  --dmi-dir "$TMP/dmi"
  --esp-dir "$TMP/esp/EFI/Linux"
  --production-uki production.efi --recovery-uki recovery.efi
  --loader "$TMP/esp/EFI/systemd/systemd-bootx64.efi"
  --loader-conf "$TMP/esp/loader/loader.conf"
  --boot-id-file "$TMP/boot-id"
)
arm_oneshot() {
  python3 - "$1" <<'PY'
import struct, sys
from pathlib import Path
d = Path(sys.argv[1])
(d / "LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f").write_bytes(
    struct.pack("<I", 0x07) + "recovery.efi".encode("utf-16-le") + b"\x00\x00")
PY
}
fresh_record() { # $1=name
  rm -rf "$TMP/record-$1"
  cp -a "$TMP/record1" "$TMP/record-$1"
  rm -f "$TMP/record-$1/attempt.marker.json" "$TMP/record-$1/outcome-"*.json
}
apply_run() { # $1=efivars $2=recordname $3=mode $4=loglabel
  arm_oneshot "$1"
  M7_TEST_WRITE_MODE="$3" python3 "$ROOT/scripts/m7-apply-dbx.py" \
    --record "$TMP/record-$2/target-record.json" --efivars-dir "$1" \
    --state-dir "$TMP/state" --run-dir "$TMP/run" --esp-dir "$TMP/esp/EFI/Linux" \
    --dmi-dir "$TMP/dmi" --boot-id-file "$TMP/boot-id" >"$TMP/apply-$4.log" 2>&1
  rc=$?
}

echo "== P1 preflight happy path (--evidence-dir)"
"${PRE[@]}" --evidence-dir "$TMP/collector" --usb-image "$TMP/usb-recovery.efi" \
  --output-dir "$TMP/record1" >"$TMP/p1.log" 2>&1; rc=$?
t "preflight exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q M7_TARGET_VERIFIED "$TMP/p1.log"; t "target verified marker" test $? -eq 0
test "$(stat -c %a "$TMP/record1")" = "700"; t "record dir 0700" test $? -eq 0

echo "== P2 populated predecessor rejected"
printf '\x27\x00\x00\x00populated' > "$TMP/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
if "${PRE[@]}" --evidence-dir "$TMP/collector" --usb-image "$TMP/usb-recovery.efi" \
    --output-dir "$TMP/record2" >"$TMP/p2.log" 2>&1; then rc=0; else rc=1; fi
t "populated predecessor refused (rc=$rc)" test "$rc" -ne 0
test ! -e "$TMP/record2/target-record.json"; t "no target record on refusal" test $? -eq 0
printf '\x27\x00\x00\x00' > "$TMP/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
if "${PRE[@]}" --evidence-dir "$TMP/collector" --usb-image "$TMP/usb-recovery.efi" \
    --output-dir "$TMP/record2b" >"$TMP/p2b.log" 2>&1; then rc=0; else rc=1; fi
t "present-but-empty predecessor refused (rc=$rc)" test "$rc" -ne 0
rm "$TMP/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"

echo "== P3 default collector discovery branch"
"${PRE[@]}" --collector "$TMP/bin/collector-stub" --usb-image "$TMP/usb-recovery.efi" \
  --output-dir "$TMP/record3" >"$TMP/p3.log" 2>&1; rc=$?
t "collector discovery exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q M7_TARGET_VERIFIED "$TMP/p3.log"; t "discovery target verified" test $? -eq 0

echo "== P4 evidence boot-id mismatch rejected"
cp -a "$TMP/collector" "$TMP/collector-badboot"
printf 'boot_id=ffffffff-ffff-ffff-ffff-ffffffffffff\nmode=production\n' > "$TMP/collector-badboot/manifest.txt"
if "${PRE[@]}" --evidence-dir "$TMP/collector-badboot" --usb-image "$TMP/usb-recovery.efi" \
    --output-dir "$TMP/record4" >"$TMP/p4.log" 2>&1; then rc=0; else rc=1; fi
t "boot-id mismatch refused (rc=$rc)" test "$rc" -ne 0

echo "== P5 USB device branch (copy-verify before unmount; predicate on copy)"
"${PRE[@]}" --evidence-dir "$TMP/collector" --usb-device "$TMP/usbroot" \
  --usb-serial FIXTURESERIAL --usb-lsblk-json "$TMP/lsblk.json" \
  --output-dir "$TMP/record5" >"$TMP/p5.log" 2>&1; rc=$?
t "usb device branch exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q "usb/BOOTX64.EFI.copy" "$TMP/record5/revocation.log"; t "predicate ran on private USB copy" test $? -eq 0
cmp "$TMP/record5/usb/BOOTX64.EFI.copy" "$TMP/usbroot/EFI/BOOT/BOOTX64.EFI"
t "private copy byte-identical to USB source" test $? -eq 0
if "${PRE[@]}" --evidence-dir "$TMP/collector" --usb-device "$TMP/usbroot" \
    --usb-serial WRONGSERIAL --usb-lsblk-json "$TMP/lsblk.json" \
    --output-dir "$TMP/record5b" >"$TMP/p5b.log" 2>&1; then rc=0; else rc=1; fi
t "usb serial mismatch refused (rc=$rc)" test "$rc" -ne 0

echo "== A1 absent predecessor happy path -> COMMITTED"
fresh_record a1; cp -a "$TMP/efivars" "$TMP/efivars-a1"; apply_run "$TMP/efivars-a1" a1 ok a1
t "apply exits 0 (rc=$rc)" test "$rc" -eq 0
grep -q M7_DBX_COMMITTED "$TMP/apply-a1.log"; t "committed marker" test $? -eq 0
python3 - "$TMP/efivars-a1/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f" "$TMP/esl.bin" <<'PY'
import sys
raw = open(sys.argv[1], "rb").read(); esl = open(sys.argv[2], "rb").read()
sys.exit(0 if int.from_bytes(raw[:4], "little") == 0x27 and raw[4:] == esl else 1)
PY
t "stored dbx attr/body exact" test $? -eq 0
test -e "$TMP/record-a1/attempt.marker.json"; t "attempt marker persisted" test $? -eq 0

echo "== A2 existing dbx rejected before write"
fresh_record a2; cp -a "$TMP/efivars" "$TMP/efivars-a2"
printf '\x27\x00\x00\x00existing' > "$TMP/efivars-a2/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
apply_run "$TMP/efivars-a2" a2 ok a2
t "existing dbx refused rc=1 (rc=$rc)" test "$rc" -eq 1
grep -q '"write_attempted": false' "$TMP/record-a2/outcome-latest.json"; t "no write attempted recorded" test $? -eq 0

echo "== A3 insufficient storage"
fresh_record a3; cp -a "$TMP/efivars" "$TMP/efivars-a3"; arm_oneshot "$TMP/efivars-a3"
M7_TEST_AVAIL_BYTES=10 M7_TEST_WRITE_MODE=ok python3 "$ROOT/scripts/m7-apply-dbx.py" \
  --record "$TMP/record-a3/target-record.json" --efivars-dir "$TMP/efivars-a3" \
  --state-dir "$TMP/state" --run-dir "$TMP/run" --esp-dir "$TMP/esp/EFI/Linux" \
  --dmi-dir "$TMP/dmi" --boot-id-file "$TMP/boot-id" >"$TMP/apply-a3.log" 2>&1; rc=$?
t "insufficient space refused rc=1 (rc=$rc)" test "$rc" -eq 1
test ! -e "$TMP/efivars-a3/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"; t "no dbx created on space refusal" test $? -eq 0

echo "== A4 payload mismatch"
fresh_record a4; cp -a "$TMP/efivars" "$TMP/efivars-a4"; arm_oneshot "$TMP/efivars-a4"
printf 'tampered' >> "$TMP/DBXUpdate-20260707.x64.bin"
M7_TEST_WRITE_MODE=ok python3 "$ROOT/scripts/m7-apply-dbx.py" \
  --record "$TMP/record-a4/target-record.json" --efivars-dir "$TMP/efivars-a4" \
  --state-dir "$TMP/state" --run-dir "$TMP/run" --esp-dir "$TMP/esp/EFI/Linux" \
  --dmi-dir "$TMP/dmi" --boot-id-file "$TMP/boot-id" >"$TMP/apply-a4.log" 2>&1; rc=$?
t "payload mismatch refused rc=1 (rc=$rc)" test "$rc" -eq 1
python3 - "$TMP" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1]) / "DBXUpdate-20260707.x64.bin"
p.write_bytes(p.read_bytes()[:-8])
PY

echo "== A5 failed write (enospc) -> NOT_COMMITTED_PROVEN; A11 reuse refused"
fresh_record a5; cp -a "$TMP/efivars" "$TMP/efivars-a5"; apply_run "$TMP/efivars-a5" a5 enospc a5
t "failed write exits 2 (rc=$rc)" test "$rc" -eq 2
grep -q M7_DBX_NOT_COMMITTED_PROVEN "$TMP/apply-a5.log"; t "not-committed-proven marker" test $? -eq 0
test ! -e "$TMP/efivars-a5/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"; t "dbx absent after failed write" test $? -eq 0
cp -a "$TMP/efivars" "$TMP/efivars-a11"
M7_TEST_WRITE_MODE=ok python3 "$ROOT/scripts/m7-apply-dbx.py" \
  --record "$TMP/record-a5/target-record.json" --efivars-dir "$TMP/efivars-a11" \
  --state-dir "$TMP/state" --run-dir "$TMP/run" --esp-dir "$TMP/esp/EFI/Linux" \
  --dmi-dir "$TMP/dmi" --boot-id-file "$TMP/boot-id" >"$TMP/apply-a11.log" 2>&1; rc=$?
t "record reuse refused rc=1 (rc=$rc)" test "$rc" -eq 1
grep -q ATTEMPT_CONSUMED_REFUSED "$TMP/apply-a11.log" "$TMP/record-a5/outcome-latest.json"
t "reuse refusal classified" test $? -eq 0

echo "== A6 unexpected readback -> AMBIGUOUS"
fresh_record a6; cp -a "$TMP/efivars" "$TMP/efivars-a6"; apply_run "$TMP/efivars-a6" a6 garbage a6
t "garbage readback exits 3 (rc=$rc)" test "$rc" -eq 3

echo "== A7 short write -> AMBIGUOUS (never retried)"
fresh_record a7; cp -a "$TMP/efivars" "$TMP/efivars-a7"; apply_run "$TMP/efivars-a7" a7 short a7
t "short write exits 3 (rc=$rc)" test "$rc" -eq 3
grep -q '"classification": "AMBIGUOUS"' "$TMP/record-a7/outcome-latest.json"; t "short-write classified ambiguous" test $? -eq 0

echo "== A8 altered target record constants refused"
fresh_record a8; cp -a "$TMP/efivars" "$TMP/efivars-a8"
python3 - "$TMP/record-a8/target-record.json" <<'PY'
import json, sys
p = sys.argv[1]
r = json.load(open(p)); r["expected_effective_esl_sha256"] = "00" * 32
open(p, "w").write(json.dumps(r, indent=2))
PY
apply_run "$TMP/efivars-a8" a8 ok a8
t "altered record refused rc=1 (rc=$rc)" test "$rc" -eq 1
grep -q '"write_attempted": false' "$TMP/record-a8/outcome-latest.json"; t "altered record: no write" test $? -eq 0

echo "== A9 changed recovery UKI refused"
fresh_record a9; cp -a "$TMP/efivars" "$TMP/efivars-a9"
printf 'tampered-recovery' >> "$TMP/esp/EFI/Linux/recovery.efi"
apply_run "$TMP/efivars-a9" a9 ok a9
t "changed recovery refused rc=1 (rc=$rc)" test "$rc" -eq 1
python3 -c "
import sys
p = sys.argv[1]
b = open(p,'rb').read(); open(p,'wb').write(b[:-len(b'tampered-recovery')])" "$TMP/esp/EFI/Linux/recovery.efi"

echo "== A10 concurrent application refusal (sync lock held)"
fresh_record a10; cp -a "$TMP/efivars" "$TMP/efivars-a10"; arm_oneshot "$TMP/efivars-a10"
python3 - "$TMP/run/omafaze-omarchy-sync.lock" <<'PY' &
import fcntl, sys, time
from pathlib import Path
p = Path(sys.argv[1]); p.parent.mkdir(parents=True, exist_ok=True)
fd = open(p, "a+")
fcntl.flock(fd, fcntl.LOCK_EX)
time.sleep(30)
PY
holder=$!
sleep 1
M7_TEST_WRITE_MODE=ok python3 "$ROOT/scripts/m7-apply-dbx.py" \
  --record "$TMP/record-a10/target-record.json" --efivars-dir "$TMP/efivars-a10" \
  --state-dir "$TMP/state" --run-dir "$TMP/run" --esp-dir "$TMP/esp/EFI/Linux" \
  --dmi-dir "$TMP/dmi" --boot-id-file "$TMP/boot-id" >"$TMP/apply-a10.log" 2>&1; rc=$?
kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null
t "contended lock refused rc=1 (rc=$rc)" test "$rc" -eq 1
test ! -e "$TMP/efivars-a10/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"; t "no write under contention" test $? -eq 0
test ! -e "$TMP/record-a10/attempt.marker.json"; t "no marker consumed under contention" test $? -eq 0

echo "== A12 readback exception (dbx path is a directory) -> AMBIGUOUS"
fresh_record a12; cp -a "$TMP/efivars" "$TMP/efivars-a12"; apply_run "$TMP/efivars-a12" a12 dir a12
t "dir readback exits 3 (rc=$rc)" test "$rc" -eq 3

echo "== A13 present-but-empty dbx refused by apply"
fresh_record a13; cp -a "$TMP/efivars" "$TMP/efivars-a13"
printf '\x27\x00\x00\x00' > "$TMP/efivars-a13/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
apply_run "$TMP/efivars-a13" a13 ok a13
t "empty-entry dbx refused rc=1 (rc=$rc)" test "$rc" -eq 1
grep -q '"write_attempted": false' "$TMP/record-a13/outcome-latest.json"; t "empty-entry: no write" test $? -eq 0

echo "== production/test isolation"
if M7_TEST_MODE=1 python3 "$ROOT/scripts/m7-apply-dbx.py" \
    --record "$TMP/record-a1/target-record.json" --efivars-dir /sys/firmware/efi/efivars \
    --state-dir "$TMP/state" --run-dir "$TMP/run" --esp-dir "$TMP/esp/EFI/Linux" \
    --dmi-dir "$TMP/dmi" --boot-id-file "$TMP/boot-id" >"$TMP/iso1.log" 2>&1; then rc=0; else rc=1; fi
t "test mode refuses physical efivars (rc=$rc)" test "$rc" -ne 0
if env -u M7_TEST_MODE -u M7_TPM2_NVREAD python3 "$ROOT/scripts/m7-apply-dbx.py" \
    --record "$TMP/record-a1/target-record.json" --efivars-dir "$TMP/efivars-a1" \
    --state-dir "$TMP/state" --run-dir "$TMP/run" --esp-dir "$TMP/esp/EFI/Linux" \
    --dmi-dir "$TMP/dmi" --boot-id-file "$TMP/boot-id" >"$TMP/iso2.log" 2>&1; then rc=0; else rc=1; fi
t "non-test invocation refused for unprivileged fixture run (rc=$rc)" test "$rc" -ne 0
grep -q 'test_mode()' "$ROOT/scripts/m7-apply-dbx.py"; t "override guard present (apply)" test $? -eq 0
grep -q 'test_mode()' "$ROOT/scripts/m7-verify-firmware-target.py"; t "override guard present (preflight)" test $? -eq 0

echo "== P6 exact routing: wrong BootCurrent refused"
cp -a "$TMP/efivars" "$TMP/efivars-badboot"
python3 -c "
import struct, sys
from pathlib import Path
d = Path(sys.argv[1])
(d / 'BootCurrent-8be4df61-93ca-11d2-aa0d-00e098032b8c').write_bytes(struct.pack('<I', 0x06) + struct.pack('<H', 3))
" "$TMP/efivars-badboot"
if "${PRE[@]}" --evidence-dir "$TMP/collector" --usb-image "$TMP/usb-recovery.efi" \
    --efivars-dir "$TMP/efivars-badboot" --output-dir "$TMP/record6" >"$TMP/p6.log" 2>&1; then rc=0; else rc=1; fi
t "wrong BootCurrent refused (rc=$rc)" test "$rc" -ne 0

echo "== P7 loader.conf pin mismatch refused"
printf 'tampered loader conf' >> "$TMP/esp/loader/loader.conf"
if "${PRE[@]}" --evidence-dir "$TMP/collector" --usb-image "$TMP/usb-recovery.efi" \
    --output-dir "$TMP/record7" >"$TMP/p7.log" 2>&1; then rc=0; else rc=1; fi
t "loader.conf pin mismatch refused (rc=$rc)" test "$rc" -ne 0
python3 -c "
import sys
p = sys.argv[1]
b = open(p,'rb').read(); open(p,'wb').write(b[:-len(b'tampered loader conf')])" "$TMP/esp/loader/loader.conf"

echo "== P8 exact DMI: IdeaPad product refused"
mkdir -p "$TMP/dmi-bad"
cp "$TMP/dmi/"* "$TMP/dmi-bad/"
printf 'IdeaPad Slim 5\n' > "$TMP/dmi-bad/product_name"
if "${PRE[@]}" --evidence-dir "$TMP/collector" --usb-image "$TMP/usb-recovery.efi" \
    --dmi-dir "$TMP/dmi-bad" --output-dir "$TMP/record8" >"$TMP/p8.log" 2>&1; then rc=0; else rc=1; fi
t "IdeaPad DMI refused (rc=$rc)" test "$rc" -ne 0

echo "== A14 symlink-to-physical efivars refused in test mode"
ln -s /sys/firmware/efi/efivars "$TMP/efivars-link"
if M7_TEST_WRITE_MODE=ok python3 "$ROOT/scripts/m7-apply-dbx.py" \
    --record "$TMP/record1/target-record.json" --efivars-dir "$TMP/efivars-link" \
    --state-dir "$TMP/state" --run-dir "$TMP/run" --esp-dir "$TMP/esp/EFI/Linux" \
    --dmi-dir "$TMP/dmi" --boot-id-file "$TMP/boot-id" >"$TMP/a14.log" 2>&1; then rc=0; else rc=1; fi
t "symlinked physical efivars refused (rc=$rc)" test "$rc" -ne 0

echo "== P9 artifact revoked in dbxDefault refused (independent check)"
cp -a "$TMP/efivars" "$TMP/efivars-badrev"
python3 - "$ROOT" "$TMP" <<'PYEOF'
import hashlib, importlib.util, struct, sys
from pathlib import Path
repo, tmp = Path(sys.argv[1]), Path(sys.argv[2])
spec = importlib.util.spec_from_file_location("pred", repo / "scripts/predict-physical-uki-pcr.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
auth = mod.pe_authenticode_sha256((tmp / "esp/EFI/Linux/recovery.efi").read_bytes())
hdr = bytes.fromhex("2616c4c14c509240aca941f936934328") + struct.pack("<III", 28 + 48, 0, 48)
esl = hdr + b"\x00" * 16 + auth
p = tmp / "efivars-badrev" / "dbxDefault-8be4df61-93ca-11d2-aa0d-00e098032b8c"
p.write_bytes(struct.pack("<I", 0x27) + esl)
PYEOF
if "${PRE[@]}" --evidence-dir "$TMP/collector" --usb-image "$TMP/usb-recovery.efi" \
    --efivars-dir "$TMP/efivars-badrev" --output-dir "$TMP/record9" >"$TMP/p9.log" 2>&1; then rc=0; else rc=1; fi
t "dbxDefault-revoked artifact refused (rc=$rc)" test "$rc" -ne 0

echo "== ESL parser X.509/mixed/malformed regression"
if python3 - "$ROOT/scripts/m7-verify-firmware-target.py" <<'PYEOF'
import importlib.util
import struct
import sys
from uuid import UUID

spec = importlib.util.spec_from_file_location("m7fp", sys.argv[1])
m7 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m7)

# Use the UEFI textual UUIDs independently of the parser's byte constants.
X509 = UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
IMAGE_SHA256 = UUID("c1c41626-504c-4092-aca9-41f936934328")
TBS_SHA256 = UUID("3bd2a492-96c0-4079-b420-fcf98ef103ed")
TBS_SHA384 = UUID("7076876e-80c2-4ee6-aad2-28b349a6865b")
TBS_SHA512 = UUID("446dbf63-2502-4cda-bcfa-2465d2b0fe9d")
IMAGE_SHA1 = UUID("826ca512-7acc-4ac9-b187-be01496631bd")

def esl(guid, payload):
    entry = b"\x11" * 16 + payload
    return guid.bytes_le + struct.pack("<III", 28 + len(entry), 0, len(entry)) + entry

def with_length(esl_bytes, offset, length):
    return esl_bytes[:offset] + struct.pack("<I", length) + esl_bytes[offset + 4:]

def must_fail(body, message):
    try:
        m7.parse_esl_revocations(body)
    except m7.Fail as exc:
        assert str(exc) == message, (str(exc), message)
    else:
        raise AssertionError(f"expected failure: {message}")

# Certificate payloads are opaque here; the ESL parser extracts exact bytes.
cert_one = b"first certificate payload"
cert_two = b"second certificate payload of another length"
cert_list = esl(X509, cert_one)
assert m7.parse_esl_revocations(cert_list)["cert_ders"] == {cert_one}

image = b"\xaa" * 32
tbs256 = b"\xbb" * 32
tbs384 = b"\xcc" * 48
tbs512 = b"\xdd" * 64
time = bytes(16)  # EFI_TIME follows each certificate hash.
mixed = b"".join((
    esl(IMAGE_SHA256, image),
    cert_list,
    esl(TBS_SHA256, tbs256 + time),
    esl(X509, cert_two),
    esl(TBS_SHA384, tbs384 + time),
    esl(TBS_SHA512, tbs512 + time),
))
assert m7.parse_esl_revocations(mixed) == {
    "pe_digests": {image},
    "cert_ders": {cert_one, cert_two},
    "tbs256": {tbs256},
    "tbs384": {tbs384},
    "tbs512": {tbs512},
}

must_fail(cert_list[:27], "ESL truncated header")
must_fail(cert_list[:-1], "ESL invalid list size")
must_fail(with_length(cert_list, 16, 27), "ESL invalid list size")
must_fail(with_length(cert_list, 20, len(cert_list)), "ESL empty entries")
must_fail(with_length(cert_list, 24, 16), "ESL invalid signature size")
must_fail(with_length(cert_list, 24, len(cert_list) - 27), "ESL misaligned entries")
must_fail(esl(IMAGE_SHA256, image[:-1]), "SHA256 image entry must be 32 bytes")
must_fail(esl(TBS_SHA256, tbs256 + time[:-1]), "X509_SHA256 entry must be 48 bytes")
must_fail(mixed + esl(TBS_SHA512, tbs512), "X509_SHA512 entry must be 80 bytes")
for unsupported, payload in ((UUID(int=0), image), (IMAGE_SHA1, bytes(20))):
    must_fail(
        mixed + esl(unsupported, payload),
        f"unsupported ESL signature list type {unsupported.bytes_le.hex()}",
    )
print("ESL_PARSER_REGRESSION_PASS")
PYEOF
then rc=0; else rc=1; fi
t "ESL X.509/mixed/malformed regression (rc=$rc)" test "$rc" -eq 0

echo "== static guards"
! grep -Eq '^[[:space:]]*assert[[:space:]]' "$ROOT/scripts/m7-apply-dbx.py" "$ROOT/scripts/m7-verify-firmware-target.py"
t "no python assert statements" test $? -eq 0
! grep -Eq 'systemctl[[:space:]]+reboot' "$ROOT/scripts/m7-apply-dbx.py"
t "apply script never reboots" test $? -eq 0
! grep -Eq 'phirebase' "$ROOT/scripts/m7-verify-firmware-target.py"
t "collector glob typo absent" test $? -eq 0

if [[ $FAIL -eq 0 ]]; then echo "ALL M7 SCRIPT TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
