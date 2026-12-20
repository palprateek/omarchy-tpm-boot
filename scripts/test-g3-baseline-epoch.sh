#!/usr/bin/env bash
# Regression tests for scripts/g3-baseline-epoch.py: same-epoch
# Type #1 baseline selection across the M7 populated-dbx trust
# epoch boundary. Synthetic TCG logs + fixture efivars only.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
TMP=$(mktemp -d /tmp/opencode/g3-epoch-test.XXXXXXXX)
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
def make(name, dbx_data):
    evs = [var_event(GLOBAL, "SecureBoot", b"\x01"), var_event(GLOBAL, "PK", b"pk"),
           var_event(GLOBAL, "KEK", b"kek"), var_event(DB, "db", b"dbody"),
           var_event(DB, "dbx", dbx_data)]
    (root / name).write_bytes(log(evs))
make("absent.log", b"")
make("populated.log", b"X" * 13996)
make("other.log", b"Y" * 100)
# live efivars fixtures
def wvar(d, name, guid, body):
    (d / f"{name}-{guid}").write_bytes(struct.pack("<I", 0x27) + body)
for dname, dbx in [("efivars-absent", None), ("efivars-populated", b"X" * 13996), ("efivars-empty", b"")]:
    d = root / dname; d.mkdir()
    if dbx is not None:
        wvar(d, "dbx", "d719b2cb-3d3a-4596-a3bc-dad00e67656f", dbx)
PYEOF

H="$ROOT/scripts/g3-baseline-epoch.py"
sel() { python3 "$H" --efivars-dir "$1" "${@:2}" 2>/dev/null; }

out=$(sel "$TMP/efivars-absent" "$TMP/populated.log" "$TMP/absent.log"); rc=$?
t "absent live selects absent log (rc=$rc)" test "$rc" -eq 0 -a "$out" = "$TMP/absent.log"
out=$(sel "$TMP/efivars-populated" "$TMP/absent.log" "$TMP/populated.log"); rc=$?
t "populated live selects populated log (rc=$rc)" test "$rc" -eq 0 -a "$out" = "$TMP/populated.log"
if sel "$TMP/efivars-populated" "$TMP/absent.log" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "populated live with only absent log refused (rc=$rc)" test "$rc" -ne 0
out=$(sel "$TMP/efivars-empty" "$TMP/absent.log"); rc=$?
t "empty-entry live matches absent epoch (rc=$rc)" test "$rc" -eq 0 -a "$out" = "$TMP/absent.log"
if sel "$TMP/efivars-absent" "$TMP/other.log" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "mismatched populated payload refused (rc=$rc)" test "$rc" -ne 0

if [[ $FAIL -eq 0 ]]; then echo "ALL G3 BASELINE EPOCH TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
