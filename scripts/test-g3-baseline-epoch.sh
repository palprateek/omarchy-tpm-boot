#!/usr/bin/env bash
# Regression tests for scripts/g3-baseline-epoch.py: same-epoch
# Type #1 baseline selection across the M7 populated-dbx trust
# epoch boundary. Synthetic TCG logs + fixture efivars only.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/g3-epoch-test.XXXXXXXX")
trap 'rm -rf "$TMP"' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }

python3 - "$TMP" <<'PYEOF'
import hashlib, struct, sys
from pathlib import Path
root = Path(sys.argv[1])
GLOBAL = bytes.fromhex("61dfe48bca93d211aa0d00e098032b8c")
DB = bytes.fromhex("cbb219d73a3d9645a3bcdad00e67656f")
def var_event(guid, name, data):
    nb = name.encode("utf-16-le")
    return guid + struct.pack("<Q", len(name)) + struct.pack("<Q", len(data)) + nb + data
def log(events):
    out = b""
    for ev in events:
        out += struct.pack("<IIIH", 7, 0x80000001, 1, 0x000B) + hashlib.sha256(ev).digest() + struct.pack("<I", len(ev)) + ev
    return out
def make(dirname, boot_id, dbx_data, pk=b"pk", secure=b"\x01"):
    d = root / dirname; d.mkdir(exist_ok=True)
    evs = [var_event(GLOBAL, "SecureBoot", secure), var_event(GLOBAL, "PK", pk),
           var_event(GLOBAL, "KEK", b"kek"), var_event(DB, "db", b"dbody"),
           var_event(DB, "dbx", dbx_data)]
    (d / "eventlog.bin").write_bytes(log(evs))
    (d / "manifest.txt").write_text(f"boot_id={boot_id}\nmode=production\n")
CUR = "00112233-4455-6677-8899-aabbccddeeff"
ALT = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
ALT2 = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
make("absent", ALT, b"")
make("populated", ALT, b"X" * 13996)
make("sameboot", CUR, b"X" * 13996)
make("badpk", ALT2, b"X" * 13996, pk=b"evil-pk")
make("nosecure", ALT2, b"X" * 13996, secure=b"\x00")
make("nomanifest", ALT, b"X" * 13996)
(root / "nomanifest" / "manifest.txt").unlink()
(root / "boot-id").write_text("00112233445566778899aabbccddeeff\n")
# live efivars fixtures
def wvar(d, name, guid, body):
    (d / f"{name}-{guid}").write_bytes(struct.pack("<I", 0x27) + body)
GA = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
for dname, dbx in [("efivars-absent", None), ("efivars-populated", b"X" * 13996), ("efivars-empty", b"")]:
    d = root / dname; d.mkdir()
    wvar(d, "SecureBoot", GA, b"\x01")
    wvar(d, "PK", GA, b"pk")
    wvar(d, "KEK", GA, b"kek")
    wvar(d, "db", "d719b2cb-3d3a-4596-a3bc-dad00e67656f", b"dbody")
    if dbx is not None:
        wvar(d, "dbx", "d719b2cb-3d3a-4596-a3bc-dad00e67656f", dbx)
PYEOF

H="$ROOT/scripts/g3-baseline-epoch.py"
sel() { python3 "$H" --efivars-dir "$1" --boot-id-file "$TMP/boot-id" "${@:2}" 2>/dev/null; }
L() { echo "$TMP/$1/eventlog.bin"; }

out=$(sel "$TMP/efivars-absent" "$(L populated)" "$(L absent)"); rc=$?
t "absent live selects absent log (rc=$rc)" test "$rc" -eq 0 -a "$out" = "$TMP/absent/eventlog.bin"
out=$(sel "$TMP/efivars-populated" "$(L absent)" "$(L populated)"); rc=$?
t "populated live selects populated log (rc=$rc)" test "$rc" -eq 0 -a "$out" = "$TMP/populated/eventlog.bin"
out=$(sel "$TMP/efivars-populated" "$(L sameboot)" "$(L populated)"); rc=$?
t "same-boot candidate skipped for different-boot log (rc=$rc)" test "$rc" -eq 0 -a "$out" = "$TMP/populated/eventlog.bin"
if sel "$TMP/efivars-populated" "$(L sameboot)" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "only same-boot candidate refused (rc=$rc)" test "$rc" -ne 0
if sel "$TMP/efivars-populated" "$(L absent)" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "populated live with only absent log refused (rc=$rc)" test "$rc" -ne 0
out=$(sel "$TMP/efivars-empty" "$(L absent)"); rc=$?
t "empty-entry live matches absent epoch (rc=$rc)" test "$rc" -eq 0 -a "$out" = "$TMP/absent/eventlog.bin"
if sel "$TMP/efivars-populated" "$(L badpk)" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "PK mismatch refused despite dbx match (rc=$rc)" test "$rc" -ne 0
if sel "$TMP/efivars-populated" "$(L nosecure)" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "SecureBoot=0 log refused (rc=$rc)" test "$rc" -ne 0
if sel "$TMP/efivars-populated" "$(L nomanifest)" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "missing manifest provenance refused (rc=$rc)" test "$rc" -ne 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 BASELINE EPOCH TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
