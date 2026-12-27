#!/usr/bin/env bash
# G3 production enrollment workflow (Gate 8 Stage 3, step 1 of 2).
#
# Creates the production storage parent (if absent) and the
# policy-sealed LUKS slot-3 enrollment, then verifies final state.
# Stop-at-first-failure; re-running resumes via durable intents.
# This script does NOT deploy to the ESP, change boot defaults,
# or boot anything: embedding the enrollment into a candidate UKI
# and the deploy/finalize sequence are separate approved steps
# (see docs/G3_ENROLLMENT_PLAN.md).
#
#   sudo env G2_VERIFY_SLOT0=YES-VERIFY-SLOT0 \
#     OMAFAZE_ACCEPT_NO_BACKUP_RISK=YES-ACCEPT-NO-CURRENT-BACKUP \
#     OMAFAZE_PRODUCTION_PROVISION=YES-PROVISION-PRODUCTION-ISSUER \
#     OMAFAZE_PRODUCTION_ENROLL=YES-ENROLL-PRODUCTION-ISSUER \
#     RECOVERY_PASS_FILE=<optional slot-0 passphrase file; default: interactive prompt into volatile /run file> \
#     bash scripts/g3-enroll-production.sh
#
# G2_DRY_RUN=1: provenance + gates + classification + signer
# readiness only; zero coordinator mutations, zero generation.
set -uo pipefail
umask 077
set +x
# Never dump core (passphrase material transits this process).
ulimit -c 0 2>/dev/null || true
export PYTHONDONTWRITEBYTECODE=1

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
EXPECTED_COORDINATOR_SHA256="${EXPECTED_COORDINATOR_SHA256:-dad686c44bf827b68b13f4e34fe3b194fe93cea3a6ce055a2f6fe716ad70a2f4}"
DRY_RUN="${G2_DRY_RUN:-0}"
TEST_MODE="${G2_TEST_MODE:-0}"
OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g3-enroll-$(date +%Y%m%d%H%M%S)}"
ISSUER_DIR="${ISSUER_DIR:-/var/lib/omafaze-disk/issuer}"
APPROVAL_DIR="${G2_APPROVAL_SIGNER_DIR:-/var/lib/omafaze-disk/issuer-approval}"
ESP_DIR="${ESP_DIR:-/boot}"
EXPECTED_LUKS_UUID="${EXPECTED_LUKS_UUID:-2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab}"
EXPECTED_LOADER_CONF_SHA256="${EXPECTED_LOADER_CONF_SHA256:-2e2fd891eea0bc9fc62f4440a153ac79e8486062e1ead39047d700650fa7c9bd}"
EXPECTED_NV_BASELINE_CSV="${EXPECTED_NV_BASELINE_CSV-0x01410001,0x01410002,0x01410003,0x01410005,0x0160c013,0x01800100,0x01810008,0x01820002,0x01820003,0x01880001,0x01880002,0x01880011,0x0197b6f9,0x01c00002,0x01c0000a,0x01c00016,0x01c00100,0x01c00101,0x01c10102,0x01c10104,0x01c10106,0x01c101c0,0x01d10200,0x01d10201,0x01d10202}"
EXPECTED_PERSISTENT_BASELINE_CSV="${EXPECTED_PERSISTENT_BASELINE_CSV-0x81000001,0x81000002,0x81000009,0x81010001,0x81800000,0x81800001}"
PROD_ANCHOR_INDEX="0x01500141"
PROD_WITNESS_INDEX="0x01500142"
PROD_WRITER_HANDLE="0x81000141"
PROD_DELETE_HANDLE="0x81000142"
PROD_STORAGE_HANDLE="0x81000143"
ENROLL_SLOT="${ENROLL_SLOT:-3}"

mkdir -p -- "$OUT_DIR" && chmod 0700 "$OUT_DIR" \
    || { echo "FAILED: cannot create OUT_DIR=$OUT_DIR" >&2; exit 1; }
mkdir -p -- "$OUT_DIR/raw" "$OUT_DIR/verified-scripts"
chmod 0700 "$OUT_DIR/verified-scripts"
for _h in lib-efivar-db.sh g2-approval-signer.py g2-policy-digests.py; do
    install -m 0600 -- "$script_dir/$_h" "$OUT_DIR/verified-scripts/$_h" \
        || { echo "FAILED: cannot stage $_h" >&2; exit 1; }
done
sha256sum -- "$OUT_DIR"/verified-scripts/* >"$OUT_DIR/verified-scripts.sha256" 2>/dev/null || true
# shellcheck source=verified-scripts/lib-efivar-db.sh
source "$OUT_DIR/verified-scripts/lib-efivar-db.sh" 2>/dev/null \
    || { echo "FAILED: cannot source verified lib copy" >&2; exit 1; }

LOG="$OUT_DIR/enroll.log"
say() { echo "$*" | tee -a "$LOG"; }
die() { say "FAILED: $*"; say "STOP: halted at the boundary above; durable intents describe resumable state. Re-run this same command to resume after correcting the cause. Nothing was deleted by this script."; exit 1; }
section() { say ""; say "== $* =="; }

say "g3_enroll_production=1 dry_run=$DRY_RUN test_mode=$TEST_MODE"
say "out_dir=$OUT_DIR issuer_dir=$ISSUER_DIR"
[[ $EUID -eq 0 ]] || die "must run as root"

# ---------- 1. provenance ----------
section "1. release executable provenance"
coord_bin="${OMAFAZE_COORDINATOR_BIN:-}"
if [[ -z $coord_bin ]]; then
    for cand in "$repo_root/target/release/omafaze-coordinator" "/usr/bin/omafaze-coordinator" "$(command -v omafaze-coordinator || true)"; do
        if [[ -n $cand && -x $cand ]]; then coord_bin="$cand"; break; fi
    done
fi
[[ -n $coord_bin && -x $coord_bin ]] || die "coordinator binary not found (set OMAFAZE_COORDINATOR_BIN; build release production-issuer)"
if [[ $TEST_MODE != "1" && $coord_bin == *"/target/debug/"* ]]; then
    die "refusing debug-build coordinator outside G2_TEST_MODE=1: $coord_bin"
fi
coord_sha=$(sha256sum -- "$coord_bin" | awk '{print $1}')
say "coordinator=$coord_bin sha256=$coord_sha expected=$EXPECTED_COORDINATOR_SHA256"
[[ $coord_sha == "$EXPECTED_COORDINATOR_SHA256" ]] \
    || die "coordinator SHA-256 mismatch (provenance failure)"
coord_help=$("$coord_bin" --help 2>&1) || die "coordinator --help failed"
printf '%s' "$coord_help" | grep -q "enroll-production" || die "coordinator lacks enroll-production (wrong feature set?)"
printf '%s' "$coord_help" | grep -q "create-production-storage-parent" || die "coordinator lacks create-production-storage-parent"
if printf '%s' "$coord_help" | grep -qE "sign-writer-digest|physical-provision"; then
    die "coordinator exposes fixture/physical commands (wrong feature set)"
fi
coord_copy="$OUT_DIR/coordinator.verified"
install -m 0700 -- "$coord_bin" "$coord_copy" || die "cannot install verified coordinator copy"
[[ $(sha256sum -- "$coord_copy" | awk '{print $1}') == "$coord_sha" ]] || die "coordinator copy hash mismatch"
coord_bin="$coord_copy"
say "coordinator copy verified: $coord_bin"

# ---------- 2. gates ----------
section "2. authorization gates"
if [[ $DRY_RUN == "1" ]]; then
    say "NOTE(dry-run): provision/enroll/backup env gates reported, not required"
else
    [[ ${OMAFAZE_PRODUCTION_PROVISION:-} == "YES-PROVISION-PRODUCTION-ISSUER" ]] \
        || die "OMAFAZE_PRODUCTION_PROVISION gate not set in this shell"
    [[ ${OMAFAZE_PRODUCTION_ENROLL:-} == "YES-ENROLL-PRODUCTION-ISSUER" ]] \
        || die "OMAFAZE_PRODUCTION_ENROLL gate not set in this shell"
    if [[ ${OMAFAZE_ACCEPT_NO_BACKUP_RISK:-} == "YES-ACCEPT-NO-CURRENT-BACKUP" ]]; then
        say "backup gate: explicit risk acceptance in THIS shell"
    elif [[ -n ${GATE7_BACKUP_VERIFIED_DIR:-} && -s ${GATE7_BACKUP_VERIFIED_DIR}/manifest.txt ]] \
        && grep -qx "structure_match=yes" "${GATE7_BACKUP_VERIFIED_DIR}/manifest.txt" \
        && grep -qx "drill_attested=yes" "${GATE7_BACKUP_VERIFIED_DIR}/manifest.txt"; then
        say "backup gate: verified drill manifest in THIS shell env"
    else
        die "backup gate unsatisfied in this shell"
    fi
fi

# LUKS device + pre-state
luks_row=$(lsblk -nro UUID,NAME,FSTYPE 2>>"$LOG" | awk '$3=="crypto_LUKS"{print; exit}')
luks_uuid=$(printf '%s' "$luks_row" | awk '{print $1}')
luks_part=$(printf '%s' "$luks_row" | awk '{print $2}')
[[ $luks_uuid == "$EXPECTED_LUKS_UUID" && -n $luks_part ]] \
    || die "root LUKS UUID mismatch (found=${luks_uuid:-none})"
luks_dev="/dev/$luks_part"
say "luks_device=$luks_dev uuid=$luks_uuid"
cryptsetup luksDump --dump-json-metadata "$luks_dev" >"$OUT_DIR/pre-luks.json" 2>>"$LOG" \
    || die "pre luksDump failed"
[[ -s $OUT_DIR/pre-luks.json ]] || die "pre luksDump empty"

# Recovery passphrase handling: prefer interactive entry into a
# volatile /run tmpfs file (0600, shredded on EXIT/INT/TERM via
# trap). An operator-supplied RECOVERY_PASS_FILE remains accepted
# for scripted environments. The passphrase is never passed via
# argv/env/logs and never persisted by this wrapper.
PASS_TMP=""
cleanup_passfile() {
    if [[ -n $PASS_TMP && -f $PASS_TMP ]]; then
        local _sz
        _sz=$(stat -c%s -- "$PASS_TMP" 2>/dev/null || echo 0)
        if [[ $_sz -gt 0 ]]; then
            dd if=/dev/zero of="$PASS_TMP" bs=1 count="$_sz" conv=notrunc 2>/dev/null || true
        fi
        rm -f -- "$PASS_TMP" || true
    fi
}
trap cleanup_passfile EXIT INT TERM
RECOVERY_PASS_FILE="${RECOVERY_PASS_FILE:-}"
if [[ $DRY_RUN == "1" ]]; then
    if [[ -n $RECOVERY_PASS_FILE ]]; then
        say "recovery passphrase: file supplied ($RECOVERY_PASS_FILE) -- dry-run does not read it"
    else
        say "recovery passphrase: interactive entry would be requested at real run (dry-run does not prompt)"
    fi
elif [[ -n $RECOVERY_PASS_FILE ]]; then
    [[ -f $RECOVERY_PASS_FILE ]] || die "RECOVERY_PASS_FILE missing: $RECOVERY_PASS_FILE"
    rec_mode=$(stat -c%a -- "$RECOVERY_PASS_FILE")
    [[ $rec_mode == "600" ]] || say "NOTE: recovery passphrase file mode is $rec_mode (600 recommended)"
else
    mkdir -p /run 2>/dev/null || true
    PASS_TMP=$(mktemp /run/omafaze-recovery.XXXXXX) || die "cannot create volatile passphrase file in /run"
    chmod 600 "$PASS_TMP" || die "cannot chmod volatile passphrase file"
    # Single inherited fd for both reads (reopening /dev/stdin
    # would reset a regular-file offset and may not exist in
    # sandboxes). Prompts go to stderr, never to the passphrase fd.
    if [[ -t 0 && -r /dev/tty ]]; then
        exec 3<>/dev/tty
    else
        exec 3<&0
    fi
    printf 'Enter LUKS slot-0 recovery passphrase: ' >&2
    IFS= read -r -s _pass1 <&3 || die "failed reading recovery passphrase"
    printf '\n' >&2
    printf 'Confirm LUKS slot-0 recovery passphrase: ' >&2
    IFS= read -r -s _pass2 <&3 || die "failed reading recovery passphrase confirmation"
    printf '\n' >&2
    exec 3<&- || true
    [[ -n $_pass1 && $_pass1 == "$_pass2" ]] || die "recovery passphrases do not match"
    unset _pass2
    printf '%s' "$_pass1" >"$PASS_TMP" || die "cannot write volatile passphrase file"
    unset _pass1
    RECOVERY_PASS_FILE="$PASS_TMP"
    say "recovery passphrase captured into volatile file $PASS_TMP (0600, shredded on exit)"
fi

read_efivar_byte() {
    python3 - "$EFIVARS_DIR" "$1" <<'PYEFI'
import os, stat, sys

efivars_dir, name = sys.argv[1], sys.argv[2]
spec_guid = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
prefix = f"{name}-"
try:
    entries = list(os.scandir(efivars_dir))
except OSError as exc:
    sys.exit(f"efivar dir unreadable ({efivars_dir}): {exc}")
values = []
for entry in entries:
    if not entry.name.startswith(prefix):
        continue
    guid = entry.name[len(prefix):].lower()
    if guid != spec_guid:
        print(f"NOTE: ignoring non-spec GUID {guid} for efivar {name} ({entry.path})", file=sys.stderr)
        continue
    try:
        fd = os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        sys.exit(f"efivar {name} ({entry.path}) is not readable or is a symlink: {exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            sys.exit(f"efivar {name} ({entry.path}) is not a regular file")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(6)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) != 5:
        sys.exit(f"efivar {name} ({entry.path}) has invalid length {len(raw)} (expected 5)")
    values.append(raw[4])
if not values:
    sys.exit(f"efivar {name} not found under spec GUID {spec_guid}")
if any(v != values[0] for v in values[1:]):
    sys.exit(f"efivar {name} copies disagree ({values})")
print(values[0], end="")
PYEFI
}
sb=$(read_efivar_byte SecureBoot 2>>"$LOG") || die "SecureBoot efivar unreadable/unallowlisted"
sm=$(read_efivar_byte SetupMode 2>>"$LOG") || die "SetupMode efivar unreadable/unallowlisted"
[[ $sb == "1" && $sm == "0" ]] || die "SecureBoot=$sb SetupMode=$sm (want 1/0)"
say "SecureBoot=1 SetupMode=0 verified"

if [[ $DRY_RUN == "1" ]]; then
    say "slot0: dry-run does not prompt (real run test-unlocks slot 0 with RECOVERY_PASS_FILE)"
else
    cryptsetup open --test-passphrase --key-slot 0 --key-file "$RECOVERY_PASS_FILE" "$luks_dev" g3-enroll-slot0 >>"$LOG" 2>&1 \
        || die "slot-0 test-passphrase with RECOVERY_PASS_FILE failed"
    say "slot0 verification via recovery file: PASS"
fi

# ---------- 3. inventory classification ----------
section "3. inventory classification (pre-state)"
nv_now=$(tpm2_getcap handles-nv-index 2>>"$LOG") || die "getcap handles-nv-index failed"
pers_now=$(tpm2_getcap handles-persistent 2>>"$LOG") || die "getcap handles-persistent failed"
printf '%s\n' "$nv_now" >"$OUT_DIR/raw/pre-handles-nv-index.txt"
printf '%s\n' "$pers_now" >"$OUT_DIR/raw/pre-handles-persistent.txt"
python3 - "$OUT_DIR/raw/pre-handles-nv-index.txt" "$OUT_DIR/raw/pre-handles-persistent.txt" \
    "$EXPECTED_NV_BASELINE_CSV" "$EXPECTED_PERSISTENT_BASELINE_CSV" \
    "$PROD_ANCHOR_INDEX" "$PROD_WITNESS_INDEX" "$PROD_WRITER_HANDLE" "$PROD_DELETE_HANDLE" \
    "$PROD_STORAGE_HANDLE" <<'PYEOF' >>"$LOG" 2>&1 || die "inventory drift before enrollment (unexpected objects beyond baseline+production+storage)"
import re, sys
def parse(p): return {int(t, 16) for t in re.findall(r"0x[0-9a-fA-F]+", open(p).read())}
def csv(s): return {int(t, 16) for t in s.split(",") if t.strip()}
nv, pers = parse(sys.argv[1]), parse(sys.argv[2])
want_nv = csv(sys.argv[3]) | {int(sys.argv[5], 16), int(sys.argv[6], 16)}
want_pers = csv(sys.argv[4]) | {int(sys.argv[7], 16), int(sys.argv[8], 16)}
storage_present = int(sys.argv[9], 16) in pers
allowed_pers = want_pers | ({int(sys.argv[9], 16)} if storage_present else set())
assert nv == want_nv, f"NV drift missing={sorted(want_nv-nv)} extra={sorted(nv-want_nv)}"
assert pers == allowed_pers, f"persistent drift missing={sorted(allowed_pers-pers)} extra={sorted(pers-allowed_pers)}"
print(f"state={'PARTIAL_STORAGE_PARENT' if storage_present else 'PROVISIONED_NO_STORAGE_PARENT'} nv={len(nv)} pers={len(pers)}")
PYEOF
say "inventory classification: PASS (see log)"

# approval signer readiness (verify-only; never generates here)
APPROVAL_PEM="$APPROVAL_DIR/signer.pem"
APPROVAL_PUB="$APPROVAL_DIR/approval-signer.pub"
if [[ -f $APPROVAL_PEM && -f $APPROVAL_PUB ]]; then
    signer_out=$(python3 "$OUT_DIR/verified-scripts/g2-approval-signer.py" verify --pem "$APPROVAL_PEM" --pub "$APPROVAL_PUB" 2>>"$LOG") \
        || die "approval signer verification failed"
    approval_digest=$(printf '%s' "$signer_out" | grep -oE 'name_digest_hex=[0-9a-f]{64}' | cut -d= -f2)
    say "approval signer verified: $approval_digest"
else
    die "approval signer material missing at $APPROVAL_DIR (generated during G2; investigate before enrollment)"
fi

loader_conf="$ESP_DIR/loader/loader.conf"
lc_pre=$(sha256sum -- "$loader_conf" | awk '{print $1}')
[[ $lc_pre == "$EXPECTED_LOADER_CONF_SHA256" ]] || die "loader.conf hash differs from pin"
say "loader.conf pin verified"

if [[ $DRY_RUN == "1" ]]; then
    say "DRY_RUN: no coordinator mutations executed (storage parent creation and enrollment skipped)."
    say "G3_ENROLL_DRY_RUN_OK out_dir=$OUT_DIR"
    exit 0
fi

coord_env=(env)
if [[ $TEST_MODE != "1" ]]; then coord_env+=( -u OMAFAZE_TEST_TCTI ); fi
coord_env+=(
    OMAFAZE_PRODUCTION_PROVISION=YES-PROVISION-PRODUCTION-ISSUER
    OMAFAZE_PRODUCTION_ENROLL=YES-ENROLL-PRODUCTION-ISSUER
)
run_coord() {
    local label="$1" outfile="$2"; shift 2
    say "coordinator: $label"
    local rc=0
    "${coord_env[@]}" "$coord_bin" "$@" >"$outfile" 2>&1 || rc=$?
    cat "$outfile" | tee -a "$LOG"
    [[ $rc -eq 0 ]] || die "coordinator $label failed rc=$rc (durable intents describe resumable state; re-run this script to resume)"
}

# ---------- recovery acceptance gate (same-boot marker) ----------
RECOVERY_MARKER_FILE="${RECOVERY_MARKER_FILE:-$(dirname -- "$ISSUER_DIR")/recovery-accepted.json}"
BOOT_ID_FILE="${BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
if [[ $TEST_MODE == "1" ]]; then
    say "recovery acceptance marker: SKIPPED (test mode)"
elif [[ $DRY_RUN == "1" ]]; then
    say "recovery acceptance marker: dry-run reports only (marker=$RECOVERY_MARKER_FILE exists=$([[ -f $RECOVERY_MARKER_FILE ]] && echo yes || echo no))"
else
    [[ -s $RECOVERY_MARKER_FILE ]] \
        || die "recovery acceptance marker missing ($RECOVERY_MARKER_FILE): boot the recovery UKI one-shot and run scripts/g3-recovery-acceptance-verify.sh in that boot before enrollment"
    _marker_boot=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('boot_id',''))" "$RECOVERY_MARKER_FILE" 2>>"$LOG" || true)
    _cur_boot=$(cat -- "$BOOT_ID_FILE" 2>>"$LOG" || true)
    [[ -n $_marker_boot && $_marker_boot == "$_cur_boot" ]] \
        || die "recovery acceptance marker is stale (marker boot=$_marker_boot current=$_cur_boot): re-run recovery acceptance in the CURRENT boot before enrollment"
    say "recovery acceptance marker verified for current boot $_cur_boot"
fi

# ---------- 4. storage parent ----------
section "4. production storage parent (create-or-adopt)"
run_coord "create-production-storage-parent" "$OUT_DIR/storage-parent.log" \
    create-production-storage-parent \
    --issuer-dir "$ISSUER_DIR" \
    --handle "$((PROD_STORAGE_HANDLE))"

# ---------- 5-6. enroll ----------
section "5. production enrollment (sealed object + LUKS slot)"
enroll_out="$OUT_DIR/enrollment-bundle"
mkdir -p -- "$enroll_out" && chmod 0700 "$enroll_out"
run_coord "enroll-production" "$OUT_DIR/enroll.log" \
    enroll-production \
    --issuer-dir "$ISSUER_DIR" \
    --luks-device "$luks_dev" \
    --slot "$ENROLL_SLOT" \
    --recovery-passphrase-file "$RECOVERY_PASS_FILE" \
    --approval-pub "$APPROVAL_PUB" \
    --out-dir "$enroll_out"

# ---------- 7. final verification ----------
section "6. final verification"
cryptsetup luksDump --dump-json-metadata "$luks_dev" >"$OUT_DIR/post-luks.json" 2>>"$LOG" \
    || die "post luksDump failed"
python3 - "$OUT_DIR/pre-luks.json" "$OUT_DIR/post-luks.json" "$ENROLL_SLOT" <<'PYEOF' >>"$LOG" 2>&1 || die "LUKS post-enrollment check failed"
import json, sys
pre = json.load(open(sys.argv[1])); post = json.load(open(sys.argv[2])); slot = int(sys.argv[3])
def norm_toks(d):
    return {int(k): (v.get("type"), sorted(int(x) for x in (v.get("keyslots") or [])))
            for k, v in d.get("tokens", {}).items()}
assert norm_toks(pre) == norm_toks(post), "tokens changed during enrollment"
pre_ks = {int(k): v for k, v in pre.get("keyslots", {}).items()}
post_ks = {int(k): v for k, v in post.get("keyslots", {}).items()}
assert set(post_ks) == set(pre_ks) | {slot}, f"keyslots {sorted(post_ks)} vs pre {sorted(pre_ks)}"
for k in pre_ks:
    assert post_ks[k] == pre_ks[k], f"existing keyslot {k} changed"
print(f"LUKS preservation + slot {slot} added: PASS")
PYEOF

nv_post=$(tpm2_getcap handles-nv-index 2>>"$LOG") || die "post handles-nv-index failed"
pers_post=$(tpm2_getcap handles-persistent 2>>"$LOG") || die "post handles-persistent failed"
printf '%s\n' "$nv_post" >"$OUT_DIR/raw/post-handles-nv-index.txt"
printf '%s\n' "$pers_post" >"$OUT_DIR/raw/post-handles-persistent.txt"
python3 - "$OUT_DIR/raw/post-handles-nv-index.txt" "$OUT_DIR/raw/post-handles-persistent.txt" \
    "$EXPECTED_NV_BASELINE_CSV" "$EXPECTED_PERSISTENT_BASELINE_CSV" \
    "$PROD_ANCHOR_INDEX" "$PROD_WITNESS_INDEX" "$PROD_WRITER_HANDLE" "$PROD_DELETE_HANDLE" \
    "$PROD_STORAGE_HANDLE" <<'PYEOF' >>"$LOG" 2>&1 || die "post-enrollment inventory mismatch"
import re, sys
def parse(p): return {int(t, 16) for t in re.findall(r"0x[0-9a-fA-F]+", open(p).read())}
def csv(s): return {int(t, 16) for t in s.split(",") if t.strip()}
nv, pers = parse(sys.argv[1]), parse(sys.argv[2])
want_nv = csv(sys.argv[3]) | {int(sys.argv[5], 16), int(sys.argv[6], 16)}
want_pers = csv(sys.argv[4]) | {int(sys.argv[7], 16), int(sys.argv[8], 16), int(sys.argv[9], 16)}
assert nv == want_nv, f"NV mismatch missing={sorted(want_nv-nv)} extra={sorted(nv-want_nv)}"
assert pers == want_pers, f"persistent mismatch missing={sorted(want_pers-pers)} extra={sorted(pers-want_pers)}"
print(f"post inventories exact: NV={len(nv)} persistent={len(pers)}")
PYEOF

lc_post=$(sha256sum -- "$loader_conf" | awk '{print $1}')
[[ $lc_post == "$lc_pre" ]] || die "loader.conf changed during enrollment"
say "loader.conf unchanged: PASS"
for f in "$enroll_out/enrollment.json" "$enroll_out/signer.pub" "$enroll_out/sealed.pub" "$enroll_out/sealed.priv"; do
    [[ -s $f ]] || die "enrollment artifact missing: $f"
done
say "enrollment bundle artifacts present: $enroll_out"
say "G3_ENROLLMENT_CREATED slot=$ENROLL_SLOT bundle=$enroll_out"
say "Next (separate approvals): embed enrollment into candidate UKI via sync, deploy transition, early-unlock proof boot. See docs/G3_ENROLLMENT_PLAN.md."
