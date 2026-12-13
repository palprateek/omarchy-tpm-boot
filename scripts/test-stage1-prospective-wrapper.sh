#!/usr/bin/env bash
# End-to-end regression test for stage1-prospective-prepare.sh +
# prepare-stage1-calibration.sh (Gate 8).
#
# Exercises the REAL file flow in a user namespace (fake root):
# entry-derived cmdline -> marker insertion (source unmodified,
# marked copy distinct, token exactly once) -> ukify build ->
# sbsign/sbverify -> predictor (PREDICTION_READY) -> wrapper
# transcript + Python/Rust parity gate -> STOP gate, plus a
# no-marker control build proving signed-content distinctness and
# a partial-OUT_DIR refusal check. No ESP writes: ESP_DIR points
# at a fake tree; signing material and firmware db are synthetic.
#
# Rust parity uses the real omafaze-disk binary when present at
# target/debug/omafaze-disk; otherwise a Python stub recomputes
# the tuple with the predictor module (wrapper parsing/gating is
# still exercised; Rust correctness itself is covered by cargo
# tests). Skips cleanly when ukify/sbsign/sbverify/unshare or the
# systemd stub are unavailable.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"

skip() { echo "SKIP stage1-prospective-wrapper e2e: $*"; exit 0; }
for t in ukify sbsign sbverify openssl python3 unshare sha256sum; do
    command -v "$t" >/dev/null 2>&1 || skip "required tool missing: $t"
done
STUB="${STUB_PATH:-/usr/lib/systemd/boot/efi/linuxx64.efi.stub}"
[[ -r $STUB ]] || skip "systemd stub not readable at $STUB"
unshare -Ur true 2>/dev/null || skip "user namespace unavailable"

TMP=$(mktemp -d "$ROOT/target/test-tmp/stage1-wrapper-e2e.XXXXXXXX")
trap 'if [[ ${FAIL:-0} -eq 0 ]]; then rm -rf "$TMP"; else echo "KEPT TMP=$TMP for diagnosis"; fi' EXIT
mkdir -p "$TMP/esp/loader/entries" "$TMP/esp/omarchy-test" \
    "$TMP/esp/loader/credentials" "$TMP/efivars" "$TMP/dmi" \
    "$TMP/bin" "$TMP/esl-empty" "$TMP/keys"

printf 'fake-kernel-bytes-for-ukify-section-padding\n' >"$TMP/esp/omarchy-test/vmlinuz"
printf 'fake-initrd-bytes-for-ukify-section\n' >"$TMP/esp/omarchy-test/initramfs.img"
printf 'default omarchy-test.conf\ntimeout 0\n' >"$TMP/esp/loader/loader.conf"
cat >"$TMP/esp/loader/entries/omarchy-test.conf" <<EOF
title Test
linux /omarchy-test/vmlinuz
initrd /omarchy-test/initramfs.img
options root=/dev/mapper/root rw omafaze.fallback=omarchy-test.conf
version 6.0-test
EOF
printf 'dummy-credential-bytes' >"$TMP/esp/loader/credentials/test.cred"
mkdir -p "$TMP/original"
cp -- "$STUB" "$TMP/original/candidate.efi"
printf 'QEMU\n' >"$TMP/dmi/sys_vendor"
printf 'QEMU\n' >"$TMP/dmi/product_name"
printf 'QEMU\n' >"$TMP/dmi/bios_vendor"
printf '1.0\n' >"$TMP/dmi/bios_version"

cat >"$TMP/bin/bootctl" <<'EOF'
#!/bin/sh
echo "           Current Entry: omarchy-test.conf"
exit 0
EOF
chmod +x "$TMP/bin/bootctl"

# Ephemeral signing material + synthetic firmware db variable.
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$TMP/keys/db.key" -out "$TMP/keys/db.pem" \
    -days 2 -subj "/CN=Stage1-Wrapper-Test" >/dev/null 2>&1 \
    || { echo "FAIL openssl key generation"; exit 1; }
openssl x509 -in "$TMP/keys/db.pem" -outform DER -out "$TMP/keys/db.der"

CERT_DER="$TMP/keys/db.der" EFIVARS="$TMP/efivars" python3 - <<'PYEOF'
import hashlib, os, struct
cert = open(os.environ["CERT_DER"], "rb").read()
owner = bytes(range(16))
x509_guid = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")  # EFI_CERT_X509_GUID (LE)
sig_list = x509_guid + struct.pack("<III", 28 + 16 + len(cert), 0, 16 + len(cert)) + owner + cert
db_var = struct.pack("<I", 7) + sig_list
efivars = os.environ["EFIVARS"]
open(os.path.join(efivars, "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"), "wb").write(db_var)
for name in ("PK", "KEK"):
    open(os.path.join(efivars, f"{name}-8be4df61-93ca-11d2-aa4d-00a0c95c7b0d"), "wb").write(db_var)
print("synthetic efivars written")
PYEOF

# Synthetic pre-boot event log: binary (Rust) + YAML (Python), same events.
python3 - "$TMP" <<'PYEOF'
import hashlib, struct, sys
tmp = sys.argv[1]
def H(b): return hashlib.sha256(b).digest()
EV_NO_ACTION = 3
EV_BSA = 0x80000003
EV_CFG = 0x80000001
events = [
    (4, EV_BSA, H(b"loader-image"), b""),
    (4, EV_BSA, H(b"old-kernel"), b""),
    (7, EV_CFG, H(b"p7a"), b""),
    (7, EV_CFG, H(b"p7b"), b""),
]
log = struct.pack("<II", 0, EV_NO_ACTION) + bytes(20)
spec = b"Spec ID Event03\0" + struct.pack("<I", 0) + bytes([2, 0, 2, 1]) \
    + struct.pack("<I", 1) + struct.pack("<H", 0x000B) + struct.pack("<H", 32) + b"\x00"
log += struct.pack("<I", len(spec)) + spec
for pcr, kind, dig, data in events:
    log += struct.pack("<II", pcr, kind) + struct.pack("<I", 1) \
        + struct.pack("<H", 0x000B) + dig + struct.pack("<I", len(data)) + data
open(f"{tmp}/eventlog.bin", "wb").write(log)
names = {EV_BSA: "EV_EFI_BOOT_SERVICES_APPLICATION", EV_CFG: "EV_EFI_VARIABLE_DRIVER_CONFIG"}
lines = ["version: 1", "events:"]
for i, (pcr, kind, dig, _d) in enumerate(events):
    lines.append(f"- EventNum: {i}")
    lines.append(f"  PCRIndex: {pcr}")
    lines.append(f"  EventType: {names[kind]}")
    lines.append("  Digests:")
    lines.append("  - AlgorithmId: sha256")
    lines.append(f"    Digest: \"{dig.hex()}\"")
open(f"{tmp}/eventlog.yaml", "w").write("\n".join(lines) + "\n")
print("synthetic event logs written")
PYEOF

# Rust binary: real when available, else Python stub.
RUST_BIN="$ROOT/target/debug/omafaze-disk"
REAL_RUST=0
if [[ -x $RUST_BIN ]]; then
    REAL_RUST=1
    echo "using real Rust binary: $RUST_BIN"
else
    echo "NOTE: real Rust binary absent; using Python stub for wrapper parity gate"
    RUST_BIN="$TMP/bin/omafaze-disk-stub"
    cat >"$RUST_BIN" <<'EOF'
#!/usr/bin/env python3
import hashlib, importlib.util, json, os, sys
args = sys.argv[1:]
def opt(name):
    return args[args.index(name) + 1]
uki = opt("--uki")
out_dir = os.path.dirname(uki)
spec = importlib.util.spec_from_file_location("predictor", os.environ["TEST_PREDICTOR"])
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
data = open(uki, "rb").read()
events = mod.parse_yaml_events(open(os.path.join(out_dir, "eventlog.yaml") if os.path.exists(os.path.join(out_dir, "eventlog.yaml")) else opt("--event-log")).read())
auth = mod.pe_authenticode_sha256(data)
p4 = mod.pcr4_predict(events, auth)
p7 = mod.pcr7_replay_excl_final_image(events)
found = mod.find_db_entry(open(os.path.join(out_dir, "db-var.bin"), "rb").read(),
                          open(os.path.join(out_dir, "signer.der"), "rb").read())
p7 = mod.ext(p7, mod.authority_event_digest(found[0], found[1]))
p11 = mod.uki_pcr11_from_pe(data)
creds = []
cd = opt("--credentials-dir")
for n in sorted(os.listdir(cd)):
    if n.endswith(".cred"):
        creds.append((n, open(os.path.join(cd, n), "rb").read()))
p12 = mod.ext(bytes(32), hashlib.sha256(mod.credentials_archive(creds)).digest()) if creds else bytes(32)
print(json.dumps({"tuple": {"values": [v.hex() for v in (p4, p7, p11, p12)]}}))
EOF
    chmod +x "$RUST_BIN"
fi

ENTRY_SHA_BEFORE=$(sha256sum -- "$TMP/esp/loader/entries/omarchy-test.conf" | awk '{print $1}')

cat >"$TMP/run-e2e.sh" <<EOF
#!/usr/bin/env bash
set -uo pipefail
export PATH="$TMP/bin:/usr/bin:/bin"
export ESP_DIR="$TMP/esp" EFIVARS_DIR="$TMP/efivars" DMI_DIR="$TMP/dmi"
export STUB_PATH="$STUB"
export SIGNING_KEY="$TMP/keys/db.key" SIGNING_CERT="$TMP/keys/db.pem"
export SOURCE_ENTRY="omarchy-test.conf"
export EVENTLOG_BIN="$TMP/eventlog.bin" EVENTLOG_YAML="$TMP/eventlog.yaml"
export ESL_DIR="$TMP/esl-empty"
export OMAFAZE_DISK_BIN="$RUST_BIN"
export PRESERVED_ORIGINAL="$TMP/original"
export TEST_PREDICTOR="$ROOT/scripts/predict-physical-uki-pcr.py"

echo "== wrapper run (marked) =="
OUT_DIR="$TMP/out-marked" MARKER="stage1-prospective-1" \\
    bash "$ROOT/scripts/stage1-prospective-prepare.sh"
echo "wrapper_rc=\$?"

echo "== direct prepare control (no marker) =="
env OUT_DIR="$TMP/out-nomarker" EVENTLOG_YAML="$TMP/eventlog.yaml" \\
    bash "$ROOT/scripts/prepare-stage1-calibration.sh" --build
echo "control_rc=\$?"

if [[ -x "$ROOT/target/debug/omafaze-disk" ]]; then
    echo "== wrapper run (Rust binary discovery, env unset) =="
    env -u OMAFAZE_DISK_BIN OUT_DIR="$TMP/out-discovered" MARKER="stage1-prospective-1" \
        bash "$ROOT/scripts/stage1-prospective-prepare.sh"
    echo "discovered_rc=\$?"
fi
EOF

FAIL=0
t() { # label, command... -> PASS/FAIL
    local label="$1"; shift
    if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi
}
OUT_LOG="$TMP/e2e.log"
unshare -Ur bash "$TMP/run-e2e.sh" >"$OUT_LOG" 2>&1
rc=$?
t "inner e2e runner completed (rc=$rc)" test "$rc" -eq 0
tail -30 "$OUT_LOG"

check() { # label, condition-result 0=pass
    if [[ $2 -eq 0 ]]; then echo "PASS $1"; else echo "FAIL $1"; FAIL=1; fi
}

grep -q "PROSPECTIVE_CANDIDATE_READY" "$OUT_LOG"; check "wrapper emitted PROSPECTIVE_CANDIDATE_READY" $?
grep -q "prediction_ready=yes parity=match" "$OUT_LOG"; check "parity match reported" $?
grep -q "PREDICTION_READY=yes" "$TMP/out-marked/prediction.txt" 2>/dev/null; check "prediction ready" $?
t "candidate built" test -f "$TMP/out-marked/candidate.efi"
sbverify --cert "$TMP/keys/db.pem" "$TMP/out-marked/candidate.efi" >/dev/null 2>&1; check "sbverify marked candidate" $?

# Marker exactly once in marked copy; absent from entry-derived source copy.
n=$(grep -o "omafaze.stage1_marker=stage1-prospective-1" "$TMP/out-marked/cmdline.marked.txt" 2>/dev/null | wc -l)
t "marker exactly once in cmdline.marked.txt (n=$n)" test "$n" -eq 1
if grep -q "stage1_marker" "$TMP/out-marked/cmdline.txt" 2>/dev/null; then r=1; else r=0; fi
check "source cmdline.txt unmarked" $r
ENTRY_SHA_AFTER=$(sha256sum -- "$TMP/esp/loader/entries/omarchy-test.conf" | awk '{print $1}')
t "source entry file unmodified" test "$ENTRY_SHA_BEFORE" == "$ENTRY_SHA_AFTER"
grep -q "^marker=stage1-prospective-1$" "$TMP/out-marked/prospective-transcript.txt" 2>/dev/null; check "transcript records marker" $?
grep -q "PARITY PCR11_pred MATCH" "$OUT_LOG"; check "PCR11 parity line" $?

# Distinctness: marked vs no-marker signed content must differ.
auth_marked=$(awk -F= '$1=="UKI_authenticode_sha256"{print $2; exit}' "$TMP/out-marked/prediction.txt" 2>/dev/null | awk '{print $1}')
auth_plain=$(awk -F= '$1=="UKI_authenticode_sha256"{print $2; exit}' "$TMP/out-nomarker/prediction.txt" 2>/dev/null | awk '{print $1}')
t "marked authenticode distinct from control" test -n "$auth_marked" -a -n "$auth_plain" -a "$auth_marked" != "$auth_plain"
p11_marked=$(awk -F= '$1=="PCR11_pred"{print $2; exit}' "$TMP/out-marked/prediction.txt" 2>/dev/null | awk '{print $1}')
p11_plain=$(awk -F= '$1=="PCR11_pred"{print $2; exit}' "$TMP/out-nomarker/prediction.txt" 2>/dev/null | awk '{print $1}')
t "marked PCR11 distinct from control" test -n "$p11_marked" -a "$p11_marked" != "$p11_plain"

# Partial OUT_DIR refusal: rerunning wrapper on the used dir must
# fail closed and leave contents untouched.
HASH_BEFORE=$(sha256sum -- "$TMP/out-marked/candidate.efi" | awk '{print $1}')
set +e
unshare -Ur env PATH="$TMP/bin:/usr/bin:/bin" ESP_DIR="$TMP/esp" \
    EFIVARS_DIR="$TMP/efivars" DMI_DIR="$TMP/dmi" STUB_PATH="$STUB" \
    SIGNING_KEY="$TMP/keys/db.key" SIGNING_CERT="$TMP/keys/db.pem" \
    SOURCE_ENTRY="omarchy-test.conf" EVENTLOG_BIN="$TMP/eventlog.bin" \
    EVENTLOG_YAML="$TMP/eventlog.yaml" ESL_DIR="$TMP/esl-empty" \
    OMAFAZE_DISK_BIN="$RUST_BIN" PRESERVED_ORIGINAL="$TMP/original" TEST_PREDICTOR="$ROOT/scripts/predict-physical-uki-pcr.py" \
    OUT_DIR="$TMP/out-marked" MARKER="stage1-prospective-1" \
    bash "$ROOT/scripts/stage1-prospective-prepare.sh" >"$TMP/rerun.log" 2>&1
rerun_rc=$?
t "partial OUT_DIR refused (rc=$rerun_rc)" test "$rerun_rc" -ne 0
HASH_AFTER=$(sha256sum -- "$TMP/out-marked/candidate.efi" | awk '{print $1}')
t "partial OUT_DIR evidence untouched" test "$HASH_BEFORE" == "$HASH_AFTER"
grep -q "already exists and is non-empty" "$TMP/rerun.log"; check "refusal names partial-dir cause" $?

if [[ $REAL_RUST -eq 1 ]]; then
    grep -q "discovered_rc=0" "$OUT_LOG"; check "wrapper succeeded with discovered Rust binary" $?
    grep -q "^rust_binary=.*/target/debug/omafaze-disk$" "$TMP/out-discovered/prospective-transcript.txt" 2>/dev/null
    check "transcript records discovered rust_binary" $?
else
    echo "SKIP discovered-binary checks (real Rust binary absent)"
fi

if [[ $FAIL -eq 0 ]]; then echo "ALL STAGE1 PROSPECTIVE WRAPPER E2E TESTS PASS"; else echo "FAILURES PRESENT (log preserved above)"; exit 1; fi
