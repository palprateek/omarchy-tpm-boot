#!/usr/bin/env bash
# Regression tests for scripts/g3-early-unlock-evidence.sh.
# Synthetic fixtures only: stub bootctl/journalctl/cryptsetup/
# findmnt/blkid/stat/disk binaries + generated handoff/PCR sysfs
# trees. Covers every corrected validation path: bytes-based
# PCR/boot compares (uppercase sysfs), raw-vs-bound manifest,
# [/ @] root-source notation, hex->decimal major/minor slave
# resolution, authoritative anchor binding, and the
# corroboration-vs-required journal/hook-log policy.
set -uo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
COLLECTOR="$ROOT/scripts/g3-early-unlock-evidence.sh"
TMP="$(mktemp -d "$ROOT/target/test-tmp/g3-evidence.XXXXXX")" || exit 1
FAIL=0
say() { echo "$*"; }
expect_ok() { # outdir rc label
    if [[ $2 -eq 0 ]] && grep -q "EARLY_UNLOCK_EVIDENCE_OK" "$1/evidence-report.txt" 2>/dev/null; then
        say "PASS $3"
    else
        say "FAIL $3 (rc=$2)"; grep -E "BLOCKER|FAILED" "$1/evidence-report.txt" 2>/dev/null | head -4 | sed 's/^/    /'; FAIL=1
    fi
}
expect_blocked() { # outdir rc label pattern
    if [[ $2 -ne 0 ]] && grep -q "EARLY_UNLOCK_EVIDENCE_BLOCKED" "$1/evidence-report.txt" 2>/dev/null && grep -qiE "$4" "$1/evidence-report.txt" "$1/evidence-stderr.log"; then
        say "PASS $3"
    else
        say "FAIL $3 (rc=$2, wanted blocker matching: $4)"; grep -E "BLOCKER|FAILED" "$1/evidence-report.txt" 2>/dev/null | head -4 | sed 's/^/    /'; FAIL=1
    fi
}

# --- fixture generation (python) ---
# usage: gen_case DIR KEY=VALUE...
python3 - "$TMP" <<'PYEOF'
import hashlib, json, os, sys
tmp = sys.argv[1]

def H(b): return hashlib.sha256(b).digest()
def ext(p, d): return hashlib.sha256(p + d).digest()

BOOT_ID = "11111111-2222-3333-4444-555555555555"
LUKS_UUID_STR = "2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab"
ROOT_UUID = bytes.fromhex(LUKS_UUID_STR.replace("-", ""))
HEADER_SHA = bytes(range(32, 64))
SLOT = 3
RAW_CONTENT = b"synthetic candidate UKI bytes for evidence tests"
RAW_SHA = hashlib.sha256(RAW_CONTENT).digest()
BOUND = hashlib.sha256(
    b"omafaze-disk/rollout-manifest/v1\0" + RAW_SHA + ROOT_UUID
    + SLOT.to_bytes(4, "big") + HEADER_SHA
).digest()
VALS = [bytes([0x11])*32, bytes([0x22])*32, bytes([0x33])*32, bytes([0x44])*32]
CLOSED11 = ext(VALS[2], H(b"omafaze-disk/early-unlock-closed/v1"))

def write_case(name, handoff_boot=BOOT_ID, pcr={} , journal_mode="ok",
               hooklog="clean", root_src="/dev/mapper/omafaze-root[/@]",
               findmnt_opts="rw,relatime,subvol=/@",
               slave_uuid=LUKS_UUID_STR, handoff_root_uuid=None,
               rollout='{"phase":"awaiting_boot","anchor_position":"transition","phase_consistent":true,"handoff_consistent":true}',
               bound_override=None, entry="omafaze-test.efi", default_entry=None):
    d = os.path.join(tmp, name); os.makedirs(d + "/pcr", exist_ok=True)
    os.makedirs(d + "/bin", exist_ok=True)
    os.makedirs(d + "/sysdev/253:0/slaves/dm-9", exist_ok=True)
    open(d + "/boot_id", "w").write(BOOT_ID + "\n")
    # PCR sysfs files (uppercase hex, kernel format; variant via pcr dict)
    live = {4: VALS[0], 7: VALS[1], 11: CLOSED11, 12: VALS[3]}
    live.update(pcr)
    for n, v in live.items():
        open(f"{d}/pcr/{n}", "w").write(v.hex().upper() + "\n")
    # handoff
    if handoff_root_uuid is None:
        handoff_root_uuid = ROOT_UUID
    h = {
        "schema_version": 3,
        "boot_id": list(bytes.fromhex(handoff_boot.replace("-", ""))),
        "manifest_sha256": list(bound_override if bound_override is not None else BOUND),
        "root": {"uuid": list(handoff_root_uuid), "slot": SLOT,
                 "header_sha256": list(HEADER_SHA)},
        "backing_device": "253:0",
        "unlock_anchor": {"name": [0xAA]*32, "value": [0xBB]*32},
        "unlock_tuple": {"values": [list(v) for v in VALS]},
        "approval_source": {"device": 65025, "directory_inode": 3,
                            "signer": [1]*32, "policy_ref": [2]*32},
    }
    json.dump(h, open(d + "/handoff.json", "w"))
    json.dump({"state": "idle", "generation": 8, "nv_debits": 18,
               "anchor": {"name": [0xAA]*32, "value": [0xBB]*32},
               "witness": {"name": [0xAA]*32, "value": [0xDD]*32}},
              open(d + "/ledger.json", "w"))
    open(d + "/nv-anchor.bin", "wb").write(bytes([0xBB])*32)
    open(d + "/nv-witness.bin", "wb").write(bytes([0xDD])*32)
    open(d + "/raw_manifest.hex", "w").write(RAW_SHA.hex())
    open(d + "/luks_uuid.txt", "w").write(LUKS_UUID_STR)
    # ESP candidate file (raw sha name)
    espdir = f"{d}/esp/EFI/Linux"; os.makedirs(espdir, exist_ok=True)
    open(f"{espdir}/omafaze-{RAW_SHA.hex()}.efi", "wb").write(RAW_CONTENT)
    open(d + "/mapper", "w").write("fake mapper\n")
    # hook log variants
    if hooklog == "clean":
        open(d + "/hook.log", "w").write("omafaze-diag companion global_credentials files=0 result=verified\n")
    elif hooklog == "failure":
        open(d + "/hook.log", "w").write("omafaze-diag-failure code=tpm-unseal-rejected\nError: rejected\n")
    # stubs
    def stub(name, body):
        p = f"{d}/bin/{name}"; open(p, "w").write(body); os.chmod(p, 0o755)
    _default = default_entry if default_entry is not None else entry
    stub("bootctl", f"#!/bin/sh\nprintf 'Current Entry: {entry}\\nDefault Entry: {_default}\\nSecure Boot: enabled (user)\\n'\n")
    if journal_mode == "ok":
        stub("journalctl", "#!/bin/sh\nprintf 'boot OMAFAZE_EARLY_UNLOCK_OK mapper=/dev/mapper/omafaze-root\\n'\n")
    elif journal_mode == "unavailable":
        stub("journalctl", "#!/bin/sh\nexit 1\n")
    elif journal_mode == "nomarker":
        stub("journalctl", "#!/bin/sh\nprintf 'unrelated journal line\\n'\n")
    elif journal_mode == "failure":
        stub("journalctl", "#!/bin/sh\nprintf 'OMAFAZE_EARLY_UNLOCK_OK\\nOMAFAZE_EARLY_UNLOCK_FAILED: nope\\n'\n")
    stub("cryptsetup", "#!/bin/sh\nprintf '/dev/mapper/omafaze-root is active.\\n'\n")
    stub("findmnt", "#!/bin/sh\ncase \"$*\" in\n*SOURCE,OPTIONS*|*OPTIONS*) printf '%s %s\\n' '" + root_src + "' '" + findmnt_opts + "' ;;\n*) printf '%s\\n' '" + root_src + "' ;;\nesac\n")
    stub("blkid", f"#!/bin/sh\nprintf '%s\\n' '{slave_uuid}'\n")
    stub("stat", "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in *%t:%T*) printf 'fd:0\\n'; exit 0;; esac; done\nexec /usr/bin/stat \"$@\"\n")
    stub("disk-stub", "#!/bin/sh\ncat <<'JSON'\n" + rollout + "\nJSON\n")
    stub("nvread-stub", "#!/bin/sh\n_bd=$(dirname \"$0\")/..\ncase \"$*\" in\n*01500141*) cat \"$_bd/nv-anchor.bin\" ;;\n*01500142*) cat \"$_bd/nv-witness.bin\" ;;\n*) exit 1 ;;\nesac\n")
    return d

os.makedirs(tmp + "/cases", exist_ok=True)
cases = {}
cases["pos"] = write_case(tmp + "/cases/pos")
cases["pos-lowerpcr"] = write_case(tmp + "/cases/pos-lowerpcr")
# lowercase PCR variant: rewrite files lowercase
for n in (4, 7, 11, 12):
    p = f"{cases['pos-lowerpcr']}/pcr/{n}"
    _c = open(p).read().lower()
    open(p, "w").write(_c)
cases["pos-nojournal"] = write_case(tmp + "/cases/pos-nojournal", journal_mode="unavailable", hooklog="absent")
cases["pos-nomarker"] = write_case(tmp + "/cases/pos-nomarker", journal_mode="nomarker")
cases["neg-pcr11"] = write_case(tmp + "/cases/neg-pcr11", pcr={11: bytes([0x99])*32})
cases["neg-bootid"] = write_case(tmp + "/cases/neg-bootid", handoff_boot="99999999-8888-7777-6666-555555555555")
cases["neg-rootuuid"] = write_case(tmp + "/cases/neg-rootuuid", handoff_root_uuid=bytes([0xEE])*16)
cases["neg-bound"] = write_case(tmp + "/cases/neg-bound", bound_override=bytes([0xDD])*32)
cases["neg-rootsrc"] = write_case(tmp + "/cases/neg-rootsrc", root_src="/dev/mapper/other[/@]")
cases["neg-slaveuuid"] = write_case(tmp + "/cases/neg-slaveuuid", slave_uuid="00000000-1111-2222-3333-444444444444")
cases["neg-journalfail"] = write_case(tmp + "/cases/neg-journalfail", journal_mode="failure")
cases["neg-hookfail"] = write_case(tmp + "/cases/neg-hookfail", hooklog="failure")
cases["neg-anchor"] = write_case(tmp + "/cases/neg-anchor",
    rollout='{"phase":"awaiting_boot","anchor_position":"final","phase_consistent":true,"handoff_consistent":true}')
cases["neg-subvol"] = write_case(tmp + "/cases/neg-subvol", findmnt_opts="rw,relatime,subvol=/other")
cases["neg-entry"] = write_case(tmp + "/cases/neg-entry", entry="omarchy-linux.efi")
cases["pos-finalized"] = write_case(tmp + "/cases/pos-finalized",
    rollout='{"phase":"idle","anchor_position":"idle","phase_consistent":true}')
cases["pos-finalized-sameboot"] = write_case(tmp + "/cases/pos-finalized-sameboot",
    rollout='{"phase":"idle","anchor_position":"idle","phase_consistent":true}',
    default_entry=f"omafaze-{RAW_SHA.hex()}.efi")
cases["neg-finalized-anchor"] = write_case(tmp + "/cases/neg-finalized-anchor",
    rollout='{"phase":"idle","anchor_position":"idle","phase_consistent":true}')
json.dump({"tmp": tmp, "cases": cases}, open(tmp + "/cases.json", "w"))
print("fixtures generated:", len(cases))
PYEOF
[[ -s $TMP/cases.json ]] || { echo "FAIL fixture generation"; exit 1; }

run_case() { # casedir [mode: pinned|unpinned|allow-unpinned]
    local d="$1" mode="${2:-pinned}"
    local -a pin_env=()
    case "$mode" in
        pinned)
            pin_env=(EXPECTED_CANDIDATE_MANIFEST_SHA256="$(cat "$d/raw_manifest.hex")" \
                     EXPECTED_LUKS_UUID="$(cat "$d/luks_uuid.txt")")
            ;;
        unpinned)
            pin_env=(-u EXPECTED_CANDIDATE_MANIFEST_SHA256 -u EXPECTED_LUKS_UUID)
            ;;
        allow-unpinned)
            pin_env=(-u EXPECTED_CANDIDATE_MANIFEST_SHA256 -u EXPECTED_LUKS_UUID \
                     G3_EVIDENCE_ALLOW_UNPINNED=1)
            ;;
    esac
    env "${pin_env[@]}" OUT_DIR="$d/out" \
        BOOT_ID_FILE="$d/boot_id" HANDOFF_FILE="$d/handoff.json" \
        PCR_SYSFS_DIR="$d/pcr" \
        ESP_DIR="$d/esp" MAPPER_DEV="$d/mapper" \
        SYS_DEV_BLOCK_DIR="$d/sysdev" \
        BOOTCTL_BIN="$d/bin/bootctl" JOURNALCTL_BIN="$d/bin/journalctl" \
        CRYPTSETUP_BIN="$d/bin/cryptsetup" FINDMNT_BIN="$d/bin/findmnt" \
        BLKID_BIN="$d/bin/blkid" STAT_BIN="$d/bin/stat" DISK_BIN="$d/bin/disk-stub" \
        TPM2_NVREAD_BIN="$d/bin/nvread-stub" \
        LEDGER_FILE="$d/ledger.json" \
        HOOK_LOG_FILE="$d/hook.log" \
        bash "$COLLECTOR" >"$d/run.log" 2>&1
    echo $?
}

C() { python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['cases'][sys.argv[2]])" "$TMP/cases.json" "$1"; }

d=$(C pos); rc=$(run_case "$d"); expect_ok "$d/out" "$rc" "positive: uppercase PCRs, [/ @] root, slave UUID, anchor transition"
d=$(C pos-lowerpcr); rc=$(run_case "$d"); expect_ok "$d/out" "$rc" "positive: lowercase PCR sysfs values (byte compare)"
d=$(C pos-nojournal); rc=$(run_case "$d"); expect_ok "$d/out" "$rc" "positive: journal unavailable + hook log absent (corroboration absent)"
d=$(C pos-nomarker); rc=$(run_case "$d"); expect_ok "$d/out" "$rc" "positive: journal without OK marker (corroboration absent)"
d=$(C neg-pcr11); rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: PCR11 mismatch blocks" "PCR11"
d=$(C neg-bootid); rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: handoff boot_id mismatch blocks" "boot_id"
d=$(C neg-rootuuid); rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: handoff root UUID mismatch blocks" "root uuid"
d=$(C neg-bound); rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: bound manifest mismatch blocks" "bound manifest"
d=$(C neg-rootsrc); rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: wrong backing mapper blocks" "backing mapper|backed by"
d=$(C neg-slaveuuid); rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: LUKS slave UUID mismatch (hex-major conversion) blocks" "LUKS backing"
d=$(C neg-journalfail); rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: explicit journal failure evidence blocks" "failure"
d=$(C neg-hookfail); rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: explicit hook-log failure evidence blocks" "failure"
d=$(C neg-anchor); rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: anchor not at transition blocks" "anchor|rollout-status"
d=$(C neg-subvol); rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: root not subvol=/@ blocks" "subvol"
d=$(C neg-entry); rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: non-Omafaze current entry blocks" "current entry"

# symbolic-link mapper path: stat must dereference (-L) to the
# target device (here /dev/null 1:3) or slave resolution misses.
d=$(C pos); rm -rf "$TMP/cases/pos-symlink"; cp -a "$d" "$TMP/cases/pos-symlink"
rm -f "$TMP/cases/pos-symlink/mapper"; ln -s /dev/null "$TMP/cases/pos-symlink/mapper"
mkdir -p "$TMP/cases/pos-symlink/sysdev/1:3/slaves/dm-9"
printf '#!/bin/sh\nexec /usr/bin/stat "$@"\n' >"$TMP/cases/pos-symlink/bin/stat"; chmod +x "$TMP/cases/pos-symlink/bin/stat"
rc=$(run_case "$TMP/cases/pos-symlink"); expect_ok "$TMP/cases/pos-symlink/out" "$rc" "positive: symlink mapper dereferenced by stat -L (1:3 slaves)"

# mandatory identity pins: unpinned production run blocks;
# explicit diagnostic override passes with reduced bindings.
d=$(C pos); rc=$(run_case "$d" unpinned); expect_blocked "$d/out" "$rc" "negative: unpinned manifest/LUKS identity blocks" "required for production evidence"
d=$(C pos); rc=$(run_case "$d" allow-unpinned); expect_ok "$d/out" "$rc" "positive: explicit unpinned diagnostic override"

d=$(C pos-finalized); rc=$(run_case "$d"); expect_ok "$d/out" "$rc" "positive: finalized idle boot (ledger anchor binding)"
d=$(C pos-finalized-sameboot)
python3 -c "import json; p='$d/ledger.json'; d2=json.load(open(p)); d2['anchor']['value']=[0xCC]*32; json.dump(d2, open(p,'w')); open('$d/nv-anchor.bin','wb').write(bytes([0xCC])*32)"
rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: same-boot post-finalize evidence rejected (fresh finalized boot required)" "fresh finalized boot"
d=$(C neg-finalized-anchor)
python3 -c "import json; p='$d/ledger.json'; d2=json.load(open(p)); d2['anchor']['value']=[0xCC]*32; json.dump(d2, open(p,'w')); open('$d/nv-anchor.bin','wb').write(bytes([0xCC])*32)"
rc=$(run_case "$d"); expect_blocked "$d/out" "$rc" "negative: finalized ledger==handoff mismatch blocks" "fresh finalized boot|finalized-boot"
# manually advanced default + otherwise-consistent same-boot fixture must
# still block (default advancement is not terminal evidence)
d=$(C pos-finalized-sameboot); rm -rf "$TMP/cases/neg-sameboot-default"; cp -a "$d" "$TMP/cases/neg-sameboot-default"
rc=$(run_case "$TMP/cases/neg-sameboot-default"); expect_blocked "$TMP/cases/neg-sameboot-default/out" "$rc" "negative: manually advanced default does not forge same-boot acceptance" "fresh finalized boot"
# inconsistent ledger accounting blocks even with live==ledger==handoff
d=$(C pos-finalized); rm -rf "$TMP/cases/neg-ledger-accounting"; cp -a "$d" "$TMP/cases/neg-ledger-accounting"
python3 -c "import json; p='$TMP/cases/neg-ledger-accounting/ledger.json'; d2=json.load(open(p)); d2['nv_debits']=3; json.dump(d2, open(p,'w'))"
rc=$(run_case "$TMP/cases/neg-ledger-accounting"); expect_blocked "$TMP/cases/neg-ledger-accounting/out" "$rc" "negative: ledger generation/debit accounting inconsistent blocks" "NV accounting"
# live TPM mismatches against an otherwise consistent finalized fixture
d=$(C pos-finalized); rm -rf "$TMP/cases/neg-live-anchor"; cp -a "$d" "$TMP/cases/neg-live-anchor"
printf '\xEE%.0s' {1..32} >"$TMP/cases/neg-live-anchor/nv-anchor.bin"
rc=$(run_case "$TMP/cases/neg-live-anchor"); expect_blocked "$TMP/cases/neg-live-anchor/out" "$rc" "negative: live TPM anchor != ledger blocks" "live TPM anchor"
d=$(C pos-finalized); rm -rf "$TMP/cases/neg-live-witness"; cp -a "$d" "$TMP/cases/neg-live-witness"
printf '\xEE%.0s' {1..32} >"$TMP/cases/neg-live-witness/nv-witness.bin"
rc=$(run_case "$TMP/cases/neg-live-witness"); expect_blocked "$TMP/cases/neg-live-witness/out" "$rc" "negative: live TPM witness != ledger blocks" "witness"
d=$(C pos-finalized); rm -rf "$TMP/cases/neg-ledger-state"; cp -a "$d" "$TMP/cases/neg-ledger-state"
python3 -c "import json; p='$TMP/cases/neg-ledger-state/ledger.json'; d2=json.load(open(p)); d2['state']='pending'; json.dump(d2, open(p,'w'))"
rc=$(run_case "$TMP/cases/neg-ledger-state"); expect_blocked "$TMP/cases/neg-ledger-state/out" "$rc" "negative: non-idle issuer ledger state blocks" "ledger state"

# missing handoff entirely
d=$(C pos); rm -rf "$TMP/cases/neg-nohandoff"; cp -a "$d" "$TMP/cases/neg-nohandoff"; rm -f "$TMP/cases/neg-nohandoff/handoff.json"
rc=$(run_case "$TMP/cases/neg-nohandoff"); expect_blocked "$TMP/cases/neg-nohandoff/out" "$rc" "negative: missing handoff blocks" "handoff missing"

if [[ $FAIL -eq 0 ]]; then
    echo "ALL G3 EARLY-UNLOCK EVIDENCE TESTS PASS"
    rm -rf "$TMP"
else
    echo "FAILURES PRESENT (tree kept: $TMP)"
    exit 1
fi
