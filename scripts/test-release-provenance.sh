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

echo "== loader.conf generation-aware pin"
python3 - "$TMP" <<'PYEOF'
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
def bound(raw_hex):
    return list(hashlib.sha256(b"omafaze-disk/rollout-manifest/v1\0" + bytes.fromhex(raw_hex)).digest())
def evidence(dirname, pred, boot_byte):
    d = root / dirname / "raw"; d.mkdir(parents=True, exist_ok=True)
    h = {"manifest_sha256": bound(pred), "boot_id": [boot_byte] * 16}
    (d / "handoff.json").write_text(json.dumps(h))
cur = "fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5"
nxt = hashlib.sha256(b"next-generation-uki").hexdigest()
evidence("ev-cur", cur, 0x11)
evidence("ev-next", nxt, 0x22)
d = root / "ev-forged" / "raw"; d.mkdir(parents=True)
(d / "handoff.json").write_text(json.dumps({"manifest_sha256": [0] * 32, "boot_id": [0x33] * 16}))
def render(entry):
    return (f"# Managed by Omafaze Disk (prepare-before-advance). Previous generations remain selectable.\n"
            f"timeout 2\neditor no\nauto-entries no\nauto-firmware no\nconsole-mode keep\ndefault {entry}\n").encode()
print("NEXT_PIN=" + hashlib.sha256(render(f"omafaze-{nxt}.efi")).hexdigest())
print("CUR_PIN=" + hashlib.sha256(render(f"omafaze-{cur}.efi")).hexdigest())
Path(root / "next-sha").write_text(nxt)
PYEOF
eval "$(python3 -c "
import hashlib
cur='fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5'
print('CUR_PIN=' + hashlib.sha256(f'# Managed by Omafaze Disk (prepare-before-advance). Previous generations remain selectable.\ntimeout 2\neditor no\nauto-entries no\nauto-firmware no\nconsole-mode keep\ndefault omafaze-{cur}.efi\n'.encode()).hexdigest())")"
NEXT_SHA=$(cat "$TMP/next-sha")
LP="$ROOT/scripts/resolve-loader-conf-pin.py"
out=$(python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5 --evidence-dir "$TMP/ev-cur"); rc=$?
t "current generation pin derived (rc=$rc)" test "$rc" -eq 0 -a "$out" = "ad71a6749f240abf8632ae33f40f714d40f4de2b7ddb019120d6b589e75e519b"
out=$(python3 "$LP" --predecessor-sha256 "$NEXT_SHA" --evidence-dir "$TMP/ev-next"); rc=$?
t "successor generation accepted without source edits (rc=$rc)" test "$rc" -eq 0
# successor derived pin must equal independent render (recompute in shell python)
EXP_NEXT=$(python3 -c "
import hashlib
nxt=open('$TMP/next-sha').read().strip()
conf=f'# Managed by Omafaze Disk (prepare-before-advance). Previous generations remain selectable.\ntimeout 2\neditor no\nauto-entries no\nauto-firmware no\nconsole-mode keep\ndefault omafaze-{nxt}.efi\n'
print(hashlib.sha256(conf.encode()).hexdigest())")
t "successor pin equals independent render" test "$out" = "$EXP_NEXT"
out=$(python3 "$LP" --predecessor-sha256 f258bcea399efa9bb77d972d0ce4b3276c36f03c3ff18e792906942b28d85be3 --evidence-dir "$TMP/ev-cur" 2>/dev/null); rc=$?
t "historical predecessor rejected for current evidence (rc=$rc)" test "$rc" -ne 0
if python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5 \
    --evidence-dir "$TMP/ev-cur" --expected-pin 0000000000000000000000000000000000000000000000000000000000000000 >/dev/null 2>&1; then rc=0; else rc=1; fi
t "conflicting explicit loader pin rejected (rc=$rc)" test "$rc" -ne 0
if python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877032b8c27b5 \
    --evidence-dir "$TMP/ev-forged" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "forged evidence rejected (rc=$rc)" test "$rc" -ne 0
mkdir -p "$TMP/scan"
cp -a "$TMP/ev-forged" "$TMP/scan/omafaze-g3-unlock-evidence-forged"
cp -a "$TMP/ev-cur" "$TMP/scan/omafaze-g3-unlock-evidence-valid"
out=$(python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5 --evidence-scan "$TMP/scan"); rc=$?
t "scan selects valid evidence over forged (rc=$rc)" test "$rc" -eq 0 -a "$out" = "ad71a6749f240abf8632ae33f40f714d40f4de2b7ddb019120d6b589e75e519b"

echo "== archive boundary"
mkdir -p "$TMP/empty-arch"
if python3 "$R" --manifest "$M" --archive-dir "$TMP/empty-arch" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "missing archive rejected at boundary (rc=$rc)" test "$rc" -ne 0
if python3 "$R" --manifest "$M" --archive-dir "$ROOT/packaging/arch/production" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "historical archive does not satisfy qualified -7 (rc=$rc)" test "$rc" -ne 0

echo "== SR-10 SensitiveData conversion-site gate"
grep -rn "SensitiveData" "$ROOT"/src --include='*.rs' | sed "s|^$ROOT/||" | sort > "$TMP/sensitive-sites.txt"
cat > "$TMP/sensitive-expected.txt" <<'EOF'
src/tpm/native/early.rs:21:        SensitiveData, Signature, SymmetricDefinition,
src/tpm/native/early.rs:55:    /// plaintext credential except as TSS's zeroizing SensitiveData.
src/tpm/native/early.rs:62:    ) -> Result<(SensitiveData, T)> {
src/tpm/native/issuer.rs:1750:            SensitiveData,
src/tpm/native/issuer.rs:1933:                    Some(SensitiveData::try_from(slot_key.clone())?),
EOF
t "SensitiveData sites match audited baseline" cmp -s "$TMP/sensitive-sites.txt" "$TMP/sensitive-expected.txt"

if [[ $FAIL -eq 0 ]]; then echo "ALL RELEASE PROVENANCE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
