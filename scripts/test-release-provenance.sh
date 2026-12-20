#!/usr/bin/env bash
# Regression tests for scripts/resolve-release-pin.py and the canonical
# qualified-release provenance entry (0.1.0-7). Fixture manifests and
# archives only; no physical state is touched.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
TMP=$(mktemp -d /tmp/opencode/prov-test.XXXXXXXX)
trap 'rm -rf "$TMP"' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }
R="$ROOT/scripts/resolve-release-pin.py"
M="$ROOT/packaging/arch/production/release-provenance.json"
DISK=d18faa9cff8bdc363468ee5ab5b47240f3ed222fbaf2e21457f6cb2d100442eb
PKG=803758e09656772c1246cbff3b30cf9cf08600e190a1c0a8e08a20b65db58867

out=$(python3 "$R" --manifest "$M"); rc=$?
t "qualified archive pin resolves (rc=$rc)" test "$rc" -eq 0 -a "$out" = "$DISK"

out=$(python3 "$R" --manifest "$M" --env-pin "$DISK" --actual-sha256 "$DISK" \
      --archive-dir "$HOME/.local/state/m6-candidate-0.1.0-7"); rc=$?
t "correct archive+executable+equal explicit pin accepted (rc=$rc)" test "$rc" -eq 0 -a "$out" = "$DISK"

if python3 "$R" --manifest "$M" --actual-sha256 0000000000000000000000000000000000000000000000000000000000000000 >/dev/null 2>&1; then rc=0; else rc=1; fi
t "incorrect executable rejected (rc=$rc)" test "$rc" -ne 0

mkdir -p "$TMP/arch"
cp "$HOME/.local/state/m6-candidate-0.1.0-7"/omafaze-disk-integration-0.1.0-7-x86_64.pkg.tar.zst "$TMP/arch/"
printf 'x' >> "$TMP/arch/omafaze-disk-integration-0.1.0-7-x86_64.pkg.tar.zst"
if python3 "$R" --manifest "$M" --archive-dir "$TMP/arch" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "incorrect archive rejected (rc=$rc)" test "$rc" -ne 0

cp "$HOME/.local/state/m6-candidate-0.1.0-7"/omafaze-disk-integration-0.1.0-7-x86_64.pkg.tar.zst "$TMP/arch/"
python3 - "$M" "$TMP/bad-manifest.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
d["qualified_release"]["package"]["sha256"] = "00" * 32
json.dump(d, open(sys.argv[2], "w"), indent=2)
PYEOF
if python3 "$R" --manifest "$TMP/bad-manifest.json" --archive-dir "$TMP/arch" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "archive/provenance disagreement rejected (rc=$rc)" test "$rc" -ne 0

if python3 "$R" --manifest "$M" --env-pin 1111111111111111111111111111111111111111111111111111111111111111 \
    --actual-sha256 1111111111111111111111111111111111111111111111111111111111111111 >/dev/null 2>&1; then rc=0; else rc=1; fi
t "explicit pin cannot bypass provenance (rc=$rc)" test "$rc" -ne 0

# embedded-executable mismatch maps to --actual-sha256 disagreement
if python3 "$R" --manifest "$M" --actual-sha256 cb95bd26ef7681cf9edc0efa6a5dca3a7a7e6a20d5cad3c3e2e0e09cbacf2a31 >/dev/null 2>&1; then rc=0; else rc=1; fi
t "historical disk pin rejected as actual (rc=$rc)" test "$rc" -ne 0

python3 - "$M" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
q = d["qualified_release"]
assert q["package_version"] == "0.1.0-7"
assert q["source_commit"] == "e1d2e670d0ef9655bfb82bd55c6c6ce0fafcec5a"
assert q["package"]["sha256"] == "803758e09656772c1246cbff3b30cf9cf08600e190a1c0a8e08a20b65db58867"
assert d["package"]["sha256"] == "e07204c712c6203ac819bb6bda292b2e11080cc76de0966827187e26b8f0aeb4", "historical -1 entry altered"
assert d["components"]["disk"] == "cb95bd26ef7681cf9edc0efa6a5dca3a7a7e6a20d5cad3c3e2e0e09cbacf2a31", "historical components altered"
assert "g4_permfix_candidate" in d and "g4_runtime_candidate" in d
print("historical entries distinguishable and intact")
PYEOF
t "historical packages distinguishable from qualified release" test $? -eq 0

python3 - "$M" "$TMP/old-manifest.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
del d["qualified_release"]
json.dump(d, open(sys.argv[2], "w"), indent=2)
PYEOF
if python3 "$R" --manifest "$TMP/old-manifest.json" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "manifest without qualified_release refused (rc=$rc)" test "$rc" -ne 0

if [[ $FAIL -eq 0 ]]; then echo "ALL RELEASE PROVENANCE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
