#!/usr/bin/env bash
# Gate 7 Phase C1 post-reboot recovery.
#
# Runs ONLY after a normal reboot following gate7-phase-c1-pre-reboot.sh.
# Establishes, in strict order and before any reconciliation: TPM epoch
# strictly advanced past 352, no surviving coordinator process, the
# pre-reboot saved test session no longer loaded/usable (ContextLoad
# rejection recorded), live NV/pending/key/inventory identities still
# exactly the pinned Phase B terminal record, and (physical mode)
# production boot configuration fingerprints unchanged with Secure
# Boot enabled on the normal subvol=/@ root. Only then does it permit
# physical-reconcile to return reset-for-retry, followed by ONE fresh
# witnessed transition retry extend (new pending attempt: generation
# 3 -> 4, debited writes 8 -> 10 of the 12-write budget; the old
# pending successor is never submitted, so the anchor advances exactly
# once from the predecessor). No deletion, no further extends.
#
# Physical mode fixes endpoint device:/dev/tpmrm0 and rejects
# overrides; OMAFAZE_PHASE_B_TEST_MODE=1 is the explicit swtpm gate.
set -Eeuo pipefail
umask 077

TEST_MODE=0
if [ "${OMAFAZE_PHASE_B_TEST_MODE:-}" = "1" ]; then TEST_MODE=1;
elif [ -n "${OMAFAZE_PHASE_B_TEST_MODE:-}" ]; then
    echo "FAILED: OMAFAZE_PHASE_B_TEST_MODE must be unset or exactly 1" >&2; exit 1
fi
fail() { echo "FAILED: $1" >&2; exit 1; }

PHYSICAL_TCTI_FIXED="device:/dev/tpmrm0"

if [ "$TEST_MODE" -eq 1 ]; then
    [ -n "${PHYSICAL_TCTI:-}" ] || fail "test mode requires explicit PHYSICAL_TCTI"
    case "$PHYSICAL_TCTI" in swtpm:path=*) ;; *) fail "test mode PHYSICAL_TCTI must be swtpm:path=" ;; esac
    TCTI="$PHYSICAL_TCTI"
    [ -n "${GATE7_FIXTURE_DIR:-}" ] || fail "test mode requires GATE7_FIXTURE_DIR"
    for pin in EXPECTED_STAGED_SHA256 EXPECTED_LUKS_UUID EXPECTED_ANCHOR_CUR \
               EXPECTED_WITNESS_RECORDED EXPECTED_PENDING_SUCCESSOR \
               EXPECTED_PENDING_WITNESS_AFTER EXPECTED_WRITER_NAME \
               EXPECTED_DELETE_NAME EXPECTED_RESET_COUNT EXPECTED_PHASEB_EVIDENCE_DIR; do
        [ -n "${!pin:-}" ] || fail "test mode requires $pin"
    done
else
    for var in PHYSICAL_TCTI GATE7_FIXTURE_DIR EXPECTED_STAGED_SHA256 EXPECTED_LUKS_UUID \
               EXPECTED_ANCHOR_CUR EXPECTED_WITNESS_RECORDED EXPECTED_PENDING_SUCCESSOR \
               EXPECTED_PENDING_WITNESS_AFTER EXPECTED_WRITER_NAME EXPECTED_DELETE_NAME \
               EXPECTED_RESET_COUNT; do
        if [ -n "${!var:-}" ]; then fail "$var override rejected in physical mode"; fi
    done
    TCTI="$PHYSICAL_TCTI_FIXED"
    EXPECTED_STAGED_SHA256="5db9facf386628a977e191929214ff233cb12a0ff6244a32ff47bd6a00379364"
    EXPECTED_LUKS_UUID="a8eab599-ed0b-474f-aeba-254dab55b6d3"
    EXPECTED_ANCHOR_CUR="ff93b2f4c59eb3a81169cfa67b709e187b9a80a92f7e8c44b36cab3f473c1095"
    EXPECTED_WITNESS_RECORDED="81cee221ee69cd86a9dc0168d3fb341e5f5080cd73fefe6f64dc9f9d6304f160"
    EXPECTED_PENDING_SUCCESSOR="3f28ff6cb0405969a028594ad7db7b96f974d74c85e81b576ba90fb5a0d6ff56"
    EXPECTED_PENDING_WITNESS_AFTER="b04087c3bfaf90233348eb1b00ab096470fb2b42e126c393f59e215925266ed5"
    EXPECTED_WRITER_NAME="dec52cbd9f881e653d0e5a4c8273f2e5ff166c2550179a65240acda1ce6ef6e6"
    EXPECTED_DELETE_NAME="9963342b480966b0fdf06b6cbaa70453b57d3c0ef3b0eebb7522e71af37998bd"
    EXPECTED_RESET_COUNT="352"
    EXPECTED_PHASEB_EVIDENCE_DIR="/root/omafaze-physical-fixture/phase-b-run.eab6gXRK"
fi

FIXTURE_DIR="${GATE7_FIXTURE_DIR:-/root/omafaze-physical-fixture}"
LUKS_FILE="$FIXTURE_DIR/disposable-luks.img"
STATE_FILE="$FIXTURE_DIR/physical-state.json"
SETUP_FILE="$FIXTURE_DIR/luks-setup.json"
STAGED="$FIXTURE_DIR/omafaze-coordinator"
ENV_CONFIRM="OMAFAZE_PHYSICAL_FIXTURE=DISPOSABLE-PHYSICAL-FIXTURE"
ANCHOR_INDEX="0x01500137"
WITNESS_INDEX="0x01500138"
WRITER_HANDLE="0x81000137"
DELETE_HANDLE="0x81000138"
EVIDENCE_DIR=""

on_err() {
    local rc=$?
    trap - ERR
    echo "FAILED: unhandled shell error line=${BASH_LINENO[0]:-unknown} status=$rc evidence_dir=${EVIDENCE_DIR:-none}" >&2
    exit "$rc"
}
on_interrupt() {
    local sig=$1
    trap - INT TERM ERR
    echo "FAILED: operator interruption ($sig); evidence preserved in ${EVIDENCE_DIR:-none}; no retry performed" >&2
    exit 130
}
trap on_err ERR

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else
    sudo -v || fail "sudo authentication failed"
    SUDO="sudo -n"
fi
trap 'on_interrupt INT' INT
trap 'on_interrupt TERM' TERM
# shellcheck disable=SC2086
run_sudo() { timeout 60 $SUDO "$@"; }

validate_directory() {
    local path=$1 label=$2 meta owner ftype mode
    $SUDO test -d "$path" || fail "$label is not a directory: $path"
    if $SUDO test -L "$path"; then fail "$label must not be a symlink: $path"; fi
    meta=$(run_sudo stat -c '%U|%F|%a' -- "$path") || fail "cannot stat $label"
    IFS='|' read -r owner ftype mode <<<"$meta" || fail "cannot parse stat for $label"
    [ "$owner" = "root" ] && [ "$ftype" = "directory" ] && [ "$mode" = "700" ] \
        || fail "$label ownership/type/mode mismatch (owner=$owner type=$ftype mode=$mode)"
}
validate_regular_file() {
    local path=$1 label=$2 want_exec=$3 meta owner ftype mode od gd xd
    $SUDO test -f "$path" || fail "$label is not a regular file: $path"
    if $SUDO test -L "$path"; then fail "$label must not be a symlink: $path"; fi
    meta=$(run_sudo stat -c '%U|%F|%a' -- "$path") || fail "cannot stat $label"
    IFS='|' read -r owner ftype mode <<<"$meta" || fail "cannot parse stat for $label"
    [ "$owner" = "root" ] && [ "$ftype" = "regular file" ] \
        || fail "$label ownership/type mismatch (owner=$owner type=$ftype)"
    [ "${#mode}" -eq 3 ] || fail "$label has unexpected mode/special bits: $mode"
    od=${mode:0:1}; gd=${mode:1:1}; xd=${mode:2:1}
    case "$gd" in 2|3|6|7) fail "$label is group-writable (mode=$mode)" ;; esac
    case "$xd" in 2|3|6|7) fail "$label is world-writable (mode=$mode)" ;; esac
    if [ "$want_exec" -eq 1 ]; then
        case "$od" in 1|3|5|7) ;; *) fail "$label is not owner-executable (mode=$mode)" ;; esac
    fi
}
validate_directory "$FIXTURE_DIR" "fixture directory"
validate_regular_file "$STAGED" "staged binary" 1
validate_regular_file "$LUKS_FILE" "disposable LUKS file" 0
validate_regular_file "$STATE_FILE" "fixture state" 0
validate_regular_file "$SETUP_FILE" "LUKS setup record" 0

luks_uuid=$(run_sudo cryptsetup luksUUID -- "$LUKS_FILE" 2>/dev/null) || fail "cannot read fixture LUKS UUID"
[ "$luks_uuid" = "$EXPECTED_LUKS_UUID" ] || fail "fixture LUKS UUID mismatch"
staged_file_type=$(run_sudo file -- "$STAGED") || fail "cannot file staged binary"
case "$staged_file_type" in
    *"ELF 64-bit LSB pie executable, x86-64"*) ;;
    *) fail "staged binary is not x86-64 ELF: $staged_file_type" ;;
esac
staged_sha=$(run_sudo sha256sum -- "$STAGED" | cut -d' ' -f1) || fail "cannot hash staged binary"
[ "$staged_sha" = "$EXPECTED_STAGED_SHA256" ] || fail "staged binary hash mismatch vs pinned Phase A/B binary"
cli_help=$($SUDO "$STAGED" --help 2>&1) || fail "staged binary --help failed"
for required in physical-verify physical-extend physical-reconcile; do
    grep -q -- "$required" <<<"$cli_help" || fail "staged binary missing $required"
done
echo "staged pinned binary + CLI verified; endpoint=$TCTI"

save_text() {
    local path=$1 text=$2
    printf '%s' "$text" | run_sudo tee -- "$path" >/dev/null || fail "cannot save evidence file $path"
}
run_fixture() {
    $SUDO env -u OMAFAZE_ROLLOUT_CUT "PHYSICAL_TCTI=$TCTI" "$ENV_CONFIRM" "$STAGED" "$@"
}
is_hex64() {
    [ "${#1}" -eq 64 ] || return 1
    case "$1" in *[!0-9a-f]*) return 1 ;; esac
}
state_summary() {
    run_sudo python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
print("%s %s %s %s %s" % (d.get("stage"), d.get("generation"), d.get("nv_data_writes"),
    str(d.get("deleted")).lower(), 1 if d.get("pending") is not None else 0))
' "$STATE_FILE"
}
pending_summary() {
    run_sudo python3 -c '
import json, sys
def hx(v):
    if isinstance(v, dict) and "value" in v: v = v["value"]
    return bytes(v).hex() if isinstance(v, list) else str(v).lower()
d = json.load(open(sys.argv[1])); p = d.get("pending")
print("none" if p is None else "%s %s %s %s %s %s %s" % (
    p.get("generation"), p.get("phase"), hx(p.get("predecessor")), hx(p.get("successor")),
    hx(p.get("witness_before")), hx(p.get("witness_after")), p.get("reset_count")))
' "$STATE_FILE"
}
check_state() {
    local label=$1 wg=$2 ww=$3 wp=$4 s stage gen writes deleted pending
    s=$(state_summary) || fail "cannot read fixture state at $label"
    read -r stage gen writes deleted pending <<<"$s" || fail "cannot parse fixture state at $label"
    echo "state[$label]: stage=$stage generation=$gen nv_data_writes=$writes deleted=$deleted pending=$pending"
    [ "$stage" = "provisioned" ] && [ "$deleted" = "false" ] || fail "fixture stage/deleted mismatch at $label"
    [ "$gen" = "$wg" ] && [ "$writes" = "$ww" ] && [ "$pending" = "$wp" ] \
        || fail "fixture state mismatch at $label (want gen=$wg writes=$ww pending=$wp)"
}
check_pending() {
    local s pgen pphase ppred psucc pwb pwa preset
    s=$(pending_summary) || fail "cannot read pending attempt"
    [ "$s" != "none" ] || fail "expected pending generation-3 attempt, found none"
    read -r pgen pphase ppred psucc pwb pwa preset <<<"$s" || fail "cannot parse pending attempt"
    echo "pending: generation=$pgen phase=$pphase predecessor=$ppred successor=$psucc witness_before=$pwb witness_after=$pwa reset_count=$preset"
    [ "$pgen" = "3" ] && [ "$pphase" = "transition" ] || fail "pending generation/phase mismatch vs Phase B terminal"
    [ "$ppred" = "$EXPECTED_ANCHOR_CUR" ] || fail "pending predecessor mismatch vs Phase B terminal anchor"
    [ "$psucc" = "$EXPECTED_PENDING_SUCCESSOR" ] || fail "pending successor mismatch vs Phase B record"
    [ "$pwb" = "$EXPECTED_WITNESS_RECORDED" ] || fail "pending witness_before mismatch"
    [ "$pwa" = "$EXPECTED_PENDING_WITNESS_AFTER" ] || fail "pending witness_after mismatch"
    [ "$preset" = "$EXPECTED_RESET_COUNT" ] || fail "pending reset_count mismatch (want $EXPECTED_RESET_COUNT)"
}
tpm_epoch() {
    local out val
    out=$(run_sudo tpm2_readclock -T "$TCTI" 2>/dev/null) || return 1
    val=$(printf '%s\n' "$out" | grep -E '^[[:space:]]*(reset_count|resetCount):[[:space:]]*[0-9]+' \
        | head -n 1 | awk '{print $2}') || return 1
    case "$val" in ''|*[!0-9]*) return 1 ;; esac
    printf '%s\n' "$val"
}
nv_read_hex() {
    local idx=$1 hex
    hex=$(run_sudo tpm2_nvread -T "$TCTI" -C "$idx" -s 32 "$idx" 2>/dev/null \
        | od -An -tx1 | tr -d ' \n') || return 1
    is_hex64 "$hex" || return 1
    printf '%s' "$hex"
}
normalize_handles() {
    local raw canon dup
    raw=$(grep -oE '0x[0-9a-zA-Z]*' || true)
    [ -n "$raw" ] || return 3
    if printf '%s\n' "$raw" | grep -qvE '^0x[0-9a-fA-F]{1,8}$'; then return 2; fi
    canon=$(printf '%s\n' "$raw" | while read -r h; do printf '0x%08x\n' "$h"; done)
    dup=$(printf '%s\n' "$canon" | sort | uniq -d)
    [ -z "$dup" ] || return 2
    printf '%s\n' "$canon" | sort -u
}
check_inventories() {
    local nv_live pers_live baseline_nv baseline_pers
    if [ "$TEST_MODE" -eq 1 ]; then
        baseline_nv="0x01500137 0x01500138"
        baseline_pers="0x81000137 0x81000138"
    else
        baseline_nv="0x01410001 0x01410002 0x01410003 0x01410005 0x0160c013 0x01800100 0x01810008 0x01820002 0x01820003 0x01880001 0x01880002 0x01880011 0x0197b6f9 0x01c00002 0x01c0000a 0x01c00016 0x01c00100 0x01c00101 0x01c10102 0x01c10104 0x01c10106 0x01c101c0 0x01d10200 0x01d10201 0x01d10202 0x01500137 0x01500138"
        baseline_pers="0x81000001 0x81000002 0x81000009 0x81010001 0x81800000 0x81800001 0x81000137 0x81000138"
    fi
    nv_live=$(run_sudo tpm2_getcap -T "$TCTI" handles-nv-index 2>/dev/null | normalize_handles) \
        || fail "cannot read/canonicalize NV inventory"
    [ "$nv_live" = "$(printf '%s\n' $baseline_nv | normalize_handles)" ] \
        || fail "NV inventory differs from Gate 7 baseline + fixture indices"
    pers_live=$(run_sudo tpm2_getcap -T "$TCTI" handles-persistent 2>/dev/null | normalize_handles) \
        || fail "cannot read/canonicalize persistent inventory"
    [ "$pers_live" = "$(printf '%s\n' $baseline_pers | normalize_handles)" ] \
        || fail "persistent inventory differs from Gate 7 baseline + fixture keys"
    echo "ok: NV/persistent inventories match expected sets (Gate 7 baseline + fixture in physical mode)"
}
key_name() {
    local handle=$1 out name
    out=$(run_sudo tpm2_readpublic -T "$TCTI" -c "$handle" 2>/dev/null) || return 1
    name=$(printf '%s\n' "$out" | grep -iE '^[[:space:]]*name:' | head -n 1 | awk '{print $2}') || return 1
    name=${name#0x}; name=${name#0X}
    name=$(printf '%s' "$name" | tr 'A-F' 'a-f')
    if [ "${#name}" -eq 68 ]; then name=${name:4}; fi
    is_hex64 "$name" || return 1
    printf '%s' "$name"
}
check_terminal_state() {
    check_state terminal 2 8 1
    check_pending
    local anchor witness epoch wn dn
    anchor=$(nv_read_hex "$ANCHOR_INDEX") || fail "live anchor read is not exactly 32 bytes"
    witness=$(nv_read_hex "$WITNESS_INDEX") || fail "live witness read is not exactly 32 bytes"
    [ "$anchor" = "$EXPECTED_ANCHOR_CUR" ] \
        || fail "live anchor differs from Phase B terminal anchor (predecessor expected)"
    [ "$witness" = "$EXPECTED_PENDING_WITNESS_AFTER" ] \
        || fail "live witness differs from pending witness_after"
    epoch=$(tpm_epoch) || fail "cannot read TPM resetCount"
    [ "$epoch" = "$EXPECTED_RESET_COUNT" ] \
        || fail "reset_count mismatch (want $EXPECTED_RESET_COUNT, got $epoch)"
    wn=$(key_name "$WRITER_HANDLE") || fail "cannot read writer key Name"
    dn=$(key_name "$DELETE_HANDLE") || fail "cannot read delete key Name"
    [ "$wn" = "$EXPECTED_WRITER_NAME" ] || fail "writer key Name mismatch"
    [ "$dn" = "$EXPECTED_DELETE_NAME" ] || fail "delete key Name mismatch"
    echo "ok: live NV = pending predecessor/witness_after; epoch=$epoch; key Names pinned"
}

loader_fingerprint() {
    run_sudo sh -c '
        set -eu
        test -f /boot/loader/loader.conf
        test -d /boot/loader/entries
        sha256sum -- /boot/loader/loader.conf
        found=0
        for f in /boot/loader/entries/*.conf; do
            test -f "$f"
            found=1
            sha256sum -- "$f"
        done
        test "$found" -eq 1
    '
}

check_phaseb_supervisor_evidence() {
    local dir="$EXPECTED_PHASEB_EVIDENCE_DIR" succ_sha pred_sha summary succ_pid pred_pid
    case "$dir" in "$FIXTURE_DIR"/phase-b-run.*) ;; *) fail "Phase B evidence dir pattern mismatch: $dir" ;; esac
    validate_directory "$dir" "Phase B evidence directory"
    validate_regular_file "$dir/successor.status.json" "Phase B successor status" 0
    validate_regular_file "$dir/predecessor.status.json" "Phase B predecessor status" 0
    summary=$(run_sudo python3 -c '
import json, sys
staged = sys.argv[1]
for tag, cut in (("successor", "issuer-after-anchor-extend"), ("predecessor", "issuer-after-witness-extend")):
    d = json.load(open(sys.argv[2] + "/" + tag + ".status.json"))
    assert d.get("outcome") == "marker-killed", (tag, d.get("outcome"))
    assert d.get("marker_seen") is True and d.get("signaled_via_pidfd") is True, tag
    assert d.get("coordinator_returncode") == -9, tag
    assert d.get("cut") == cut, tag
    assert d.get("coordinator_exe") == staged, tag
    cp, sp = d.get("coordinator_pid"), d.get("supervisor_pid")
    assert isinstance(cp, int) and cp > 1 and isinstance(sp, int) and sp > 1 and cp != sp, tag
    print("%s coordinator_pid=%s supervisor_pid=%s outcome=marker-killed rc=-9" % (tag, cp, sp))
' "$STAGED" "$dir") || fail "Phase B supervisor status evidence invalid (see above)"
    printf '%s\n' "$summary"
    succ_sha=$(run_sudo sha256sum -- "$dir/successor.status.json" | cut -d' ' -f1) || fail "cannot hash Phase B successor status"
    pred_sha=$(run_sudo sha256sum -- "$dir/predecessor.status.json" | cut -d' ' -f1) || fail "cannot hash Phase B predecessor status"
    printf 'phaseb_successor_status_sha256=%s\n' "$succ_sha"
    printf 'phaseb_predecessor_status_sha256=%s\n' "$pred_sha"
}

read_boot_id() {
    local v=""
    if [ -r /proc/sys/kernel/random/boot_id ]; then
        v=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || v=""
    elif [ -r /sys/kernel/boot_id ]; then
        v=$(cat /sys/kernel/boot_id 2>/dev/null) || v=""
    fi
    printf '%s' "$v" | tr -d ' \n'
}

# --- post-reboot main ---
# Mode gate: default `verify` is READ-ONLY (no reconcile/extend).
# `execute` additionally requires GATE7_C1_EXECUTE_RECOVERY=YES and
# GATE7_C1_POST_VERIFY_DIR naming a prior verify run's evidence dir
# whose recovery-verification.txt verdict is READY_FOR_RETRY in the
# same TPM epoch. The operator inspects that evidence between runs.
CURRENT_BOOT_ID=$(read_boot_id) || CURRENT_BOOT_ID=""
if [ -z "$CURRENT_BOOT_ID" ] && [ "$TEST_MODE" -eq 1 ]; then CURRENT_BOOT_ID="unavailable-test-mode"; fi
if [ "$CURRENT_BOOT_ID" != "unavailable-test-mode" ]; then
    grep -qE '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' <<<"$CURRENT_BOOT_ID" \
        || fail "current Linux boot ID malformed"
fi
MODE="${1:-verify}"
if [ "$MODE" != "verify" ] && [ "$MODE" != "execute" ]; then
    echo "FAILED: usage: $0 [verify|execute]" >&2
    exit 2
fi
VERIFY_EPOCH_PRIOR=""
PHASEB_SUCC_SHA=""
PHASEB_PRED_SHA=""
if [ "$MODE" = "execute" ]; then
    [ "${GATE7_C1_EXECUTE_RECOVERY:-}" = "YES" ] \
        || fail "execute mode requires explicit gate GATE7_C1_EXECUTE_RECOVERY=YES"
    [ -n "${GATE7_C1_POST_VERIFY_DIR:-}" ] \
        || fail "execute mode requires GATE7_C1_POST_VERIFY_DIR from the prior verify run"
    case "$GATE7_C1_POST_VERIFY_DIR" in
        "$FIXTURE_DIR"/phase-c1-post.*) ;;
        *) fail "prior verify evidence dir does not match expected pattern" ;;
    esac
    validate_directory "$GATE7_C1_POST_VERIFY_DIR" "prior verify evidence directory"
    validate_regular_file "$GATE7_C1_POST_VERIFY_DIR/recovery-verification.txt" "prior recovery verification" 0
    prior_verify_text=$(run_sudo cat -- "$GATE7_C1_POST_VERIFY_DIR/recovery-verification.txt") \
        || fail "cannot read prior recovery verification"
    printf '%s\n' "$prior_verify_text" | grep -qx 'verdict=READY_FOR_RETRY' \
        || fail "prior verification verdict is not READY_FOR_RETRY"
    VERIFY_EPOCH_PRIOR=$(printf '%s\n' "$prior_verify_text" | grep -E '^epoch_post=' | head -n 1 | cut -d= -f2-)
    case "$VERIFY_EPOCH_PRIOR" in ''|*[!0-9]*) fail "prior verification epoch malformed" ;; esac
    PRIOR_PRE_MANIFEST_SHA=$(printf '%s\n' "$prior_verify_text" | grep -E '^pre_manifest_sha256=' | head -n 1 | cut -d= -f2-)
    PRIOR_PENDING_SUCCESSOR=$(printf '%s\n' "$prior_verify_text" | grep -E '^pending_successor=' | head -n 1 | cut -d= -f2-)
    PRIOR_BOOT_ID=$(printf '%s\n' "$prior_verify_text" | grep -E '^boot_id_post=' | head -n 1 | cut -d= -f2-)
    is_hex64 "$PRIOR_PRE_MANIFEST_SHA" || fail "prior verification pre_manifest_sha256 malformed"
    [ "$PRIOR_PRE_MANIFEST_SHA" = "$(run_sudo sha256sum -- "$GATE7_C1_PRE_EVIDENCE_DIR/manifest.txt" 2>/dev/null | cut -d' ' -f1)" ] \
        || fail "prior verification is bound to a different pre-reboot manifest"
    [ "$PRIOR_PENDING_SUCCESSOR" = "$EXPECTED_PENDING_SUCCESSOR" ] \
        || fail "prior verification pending successor mismatch"
    [ "$PRIOR_BOOT_ID" = "$CURRENT_BOOT_ID" ] \
        || fail "prior verification boot ID != current boot ID; re-run verify mode in this boot"
    echo "ok: execute gate passed (prior READY_FOR_RETRY verification at epoch $VERIFY_EPOCH_PRIOR)"
fi
[ -n "${GATE7_C1_PRE_EVIDENCE_DIR:-}" ] \
    || fail "GATE7_C1_PRE_EVIDENCE_DIR must name the phase-c1-pre evidence directory from before the reboot"
PRE_EVIDENCE_DIR="$GATE7_C1_PRE_EVIDENCE_DIR"
case "$PRE_EVIDENCE_DIR" in
    "$FIXTURE_DIR"/phase-c1-pre.*) ;;
    *) fail "pre-reboot evidence dir does not match expected fixture pattern: $PRE_EVIDENCE_DIR" ;;
esac
validate_directory "$PRE_EVIDENCE_DIR" "pre-reboot evidence directory"
validate_regular_file "$PRE_EVIDENCE_DIR/manifest.txt" "pre-reboot manifest" 0
validate_regular_file "$PRE_EVIDENCE_DIR/test.session" "test session file" 0
manifest_text=$(run_sudo cat -- "$PRE_EVIDENCE_DIR/manifest.txt") \
    || fail "cannot read pre-reboot manifest"
manifest_field() {
    local key=$1 val
    val=$(printf '%s\n' "$manifest_text" | grep -E "^${key}=" | head -n 1 | cut -d= -f2-) \
        || fail "manifest missing $key"
    [ -n "$val" ] || fail "manifest field $key is empty"
    printf '%s' "$val"
}
manifest_reset=$(manifest_field reset_count)
manifest_test_handle=$(manifest_field test_session_handle)
manifest_test_sha=$(manifest_field test_session_sha256)
[ "$manifest_reset" = "$EXPECTED_RESET_COUNT" ] \
    || fail "manifest reset_count does not match pinned pre-reboot epoch"
pre_manifest_sha=$(run_sudo sha256sum -- "$PRE_EVIDENCE_DIR/manifest.txt" | cut -d' ' -f1) \
    || fail "cannot hash pre-reboot manifest"
manifest_boot_id=$(manifest_field boot_id_pre)
if [ "$TEST_MODE" -eq 0 ]; then
    [ "$CURRENT_BOOT_ID" != "$manifest_boot_id" ] \
        || fail "Linux boot ID unchanged since pre-reboot; an actual OS reboot has not occurred (or pre evidence is from this boot)"
    echo "ok: Linux boot ID changed across reboot (pre=$manifest_boot_id post=$CURRENT_BOOT_ID)"
else
    echo "note: boot ID recorded (pre=$manifest_boot_id post=$CURRENT_BOOT_ID); change enforced only in physical mode"
fi
case "$manifest_test_handle" in 0x[0-9a-f]*[!0-9a-f]*|'') fail "manifest test session handle malformed" ;; esac
manifest_test_handle=$(printf '0x%08x' "$manifest_test_handle")
test_session_sha_now=$(run_sudo sha256sum -- "$PRE_EVIDENCE_DIR/test.session" | cut -d' ' -f1) \
    || fail "cannot hash pre-reboot test session file"
[ "$test_session_sha_now" = "$manifest_test_sha" ] \
    || fail "test session file changed since pre-reboot preparation"
echo "ok: pre-reboot evidence manifest verified (test session handle=$manifest_test_handle)"

EVIDENCE_DIR=$(run_sudo mktemp -d "$FIXTURE_DIR/phase-c1-post.XXXXXXXX") \
    || fail "cannot create post-reboot evidence directory"
case "$EVIDENCE_DIR" in "$FIXTURE_DIR"/phase-c1-post.*) ;; *) fail "unexpected post evidence path" ;; esac
validate_directory "$EVIDENCE_DIR" "post-reboot evidence directory"
echo "evidence_dir=$EVIDENCE_DIR"

field() {
    printf '%s' "$1" | grep -oE "$2=[0-9a-f]{64}" | head -n 1 | cut -d= -f2
}
num_field() {
    printf '%s' "$1" | grep -oE "$2=[0-9]+" | head -n 1 | cut -d= -f2
}

echo "== C1 post-reboot: first TPM reads (loaded inventories before creating any session)"
loaded_after=$(run_sudo tpm2_getcap -T "$TCTI" handles-loaded-session 2>/dev/null) \
    || fail "cannot read post-boot loaded-session inventory"
transient_after=$(run_sudo tpm2_getcap -T "$TCTI" handles-transient 2>/dev/null) \
    || fail "cannot read post-boot transient inventory"
save_text "$EVIDENCE_DIR/loaded-sessions-after.txt" "$loaded_after"
save_text "$EVIDENCE_DIR/transient-after.txt" "$transient_after"
if printf '%s' "$loaded_after" | grep -q '0x'; then
    loaded_canon=$(printf '%s' "$loaded_after" | normalize_handles) \
        || fail "post-boot loaded-session inventory malformed/duplicate"
    if printf '%s\n' "$loaded_canon" | grep -qx "$manifest_test_handle"; then
        fail "pre-reboot test session handle $manifest_test_handle is loaded-written post-boot; quiescence not established"
    fi
fi
echo "ok: pre-reboot test session handle not in post-boot loaded-session inventory"

echo "== C1 post-reboot: coordinator quiescence (no surviving Phase B coordinator)"
procs=$(run_sudo ps -eo pid=,args=) || fail "cannot list processes"
if printf '%s\n' "$procs" | grep -F -- "$STAGED" | grep -q 'physical-extend'; then
    fail "a coordinator physical-extend process is still running; quiescence not established"
fi
echo "ok: no coordinator physical-extend process present"

echo "== C1 post-reboot: epoch and pending-state verification (read-only)"
epoch_post=$(tpm_epoch) || fail "cannot read post-boot TPM resetCount"
case "$epoch_post" in ''|*[!0-9]*) fail "post-boot resetCount malformed" ;; esac
[ "$epoch_post" -gt "$EXPECTED_RESET_COUNT" ] \
    || fail "TPM epoch did not advance across reboot (reset_count=$epoch_post, want > $EXPECTED_RESET_COUNT); reset-for-retry not permitted"
echo "ok: epoch advanced $EXPECTED_RESET_COUNT -> $epoch_post (necessary, not sufficient alone)"
check_state post-boot 2 8 1
check_pending
anchor_live=$(nv_read_hex "$ANCHOR_INDEX") || fail "live anchor read is not exactly 32 bytes"
witness_live=$(nv_read_hex "$WITNESS_INDEX") || fail "live witness read is not exactly 32 bytes"
[ "$anchor_live" = "$EXPECTED_ANCHOR_CUR" ] \
    || fail "live anchor differs from pending predecessor after reboot"
[ "$witness_live" = "$EXPECTED_PENDING_WITNESS_AFTER" ] \
    || fail "live witness differs from pending witness_after after reboot"
wn=$(key_name "$WRITER_HANDLE") || fail "cannot read writer key Name post-boot"
dn=$(key_name "$DELETE_HANDLE") || fail "cannot read delete key Name post-boot"
[ "$wn" = "$EXPECTED_WRITER_NAME" ] || fail "writer key Name mismatch post-boot"
[ "$dn" = "$EXPECTED_DELETE_NAME" ] || fail "delete key Name mismatch post-boot"
check_inventories
echo "ok: pending generation-3 identity, live NV, key Names and inventories preserved across reboot"
phaseb_summary=$(check_phaseb_supervisor_evidence) || fail "Phase B supervisor termination evidence gate failed"
PHASEB_SUCC_SHA=$(printf '%s\n' "$phaseb_summary" | grep -E '^phaseb_successor_status_sha256=' | cut -d= -f2-)
PHASEB_PRED_SHA=$(printf '%s\n' "$phaseb_summary" | grep -E '^phaseb_predecessor_status_sha256=' | cut -d= -f2-)
is_hex64 "$PHASEB_SUCC_SHA" || fail "Phase B successor status sha malformed"
is_hex64 "$PHASEB_PRED_SHA" || fail "Phase B predecessor status sha malformed"
save_text "$EVIDENCE_DIR/phaseb-supervisor-evidence.txt" "$phaseb_summary"
echo "ok: Phase B supervisor termination evidence verified (both pidfd kills reaped rc=-9)"
echo "$phaseb_summary"

if [ "$TEST_MODE" -eq 0 ]; then
    echo "== C1 post-reboot: production boot configuration unchanged (read-only)"
    prod_luks=$(lsblk -nro UUID /dev/nvme0n1p2 2>/dev/null | head -n 1) || fail "cannot read production LUKS UUID"
    [ "$prod_luks" = "2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab" ] || fail "production LUKS UUID mismatch post-boot"
    esp_uuid=$(lsblk -nro PARTUUID /dev/nvme0n1p1 2>/dev/null | head -n 1) || fail "cannot read ESP PARTUUID"
    [ "$esp_uuid" = "8bea67a7-4a79-4847-995b-59b8b9cb7f4e" ] || fail "production ESP PARTUUID mismatch post-boot"
    btrfs_uuid=$(findmnt -nro UUID / 2>/dev/null | head -n 1) || fail "cannot read root Btrfs UUID"
    [ "$btrfs_uuid" = "7039500c-76f5-48de-95a3-fc627a347d3b" ] || fail "root Btrfs UUID mismatch post-boot"
    cmdline_sha=$(sha256sum -- /proc/cmdline | cut -d' ' -f1) || fail "cannot hash kernel cmdline"
    [ "$cmdline_sha" = "$(manifest_field cmdline_sha256)" ] || fail "kernel cmdline changed across reboot"
    loader_list_now=$(loader_fingerprint) || fail "cannot fingerprint systemd-boot files post-boot (missing/unreadable entry)"
    save_text "$EVIDENCE_DIR/loader-fingerprints-post.txt" "$loader_list_now"
    loader_list_sha_now=$(printf '%s\n' "$loader_list_now" | sha256sum | cut -d' ' -f1) \
        || fail "cannot hash loader fingerprint list post-boot"
    [ "$loader_list_sha_now" = "$(manifest_field loader_list_sha256)" ] \
        || fail "systemd-boot configuration (per-file fingerprints) changed across reboot"
    efiboot_sha=$(run_sudo efibootmgr 2>/dev/null | sha256sum | cut -d' ' -f1) \
        || fail "cannot hash EFI boot entries"
    [ "$efiboot_sha" = "$(manifest_field efiboot_sha256)" ] || fail "EFI boot entries changed across reboot"
    luks_dump_now=$(run_sudo cryptsetup luksDump /dev/nvme0n1p2 2>/dev/null) \
        || fail "cannot read production LUKS header dump post-boot"
    luks_dump_sha_now=$(printf '%s' "$luks_dump_now" | sha256sum | cut -d' ' -f1) \
        || fail "cannot hash production LUKS dump post-boot"
    [ "$luks_dump_sha_now" = "$(manifest_field prod_luks_dump_sha256)" ] \
        || fail "production LUKS header/slots changed across reboot"
    [ "$(manifest_field recovery_passphrase_verified_attested)" = "yes" ] \
        || fail "pre-reboot recovery passphrase attestation missing"
    bootctl_out=$(run_sudo bootctl status 2>/dev/null) || fail "bootctl status failed post-boot"
    grep -qiE 'secure boot:.*enabled' <<<"$bootctl_out" || fail "Secure Boot not reported enabled post-boot"
    root_opts=$(findmnt -nro OPTIONS / 2>/dev/null) || fail "cannot read root mount options"
    grep -qE 'subvol=/@(,|$)' <<<"$root_opts" || fail "root Btrfs subvolume is not /@ post-boot"
    echo "ok: production boot config unchanged; Secure Boot enabled; normal root subvol=/@ mounted"
else
    echo "note: production boot checks skipped in test mode"
fi

echo "== C1 post-reboot: saved-session invalidation attempt (on a hashed copy; original preserved)"
session_copy="$EVIDENCE_DIR/test-session-$MODE.copy"
run_sudo cp -- "$PRE_EVIDENCE_DIR/test.session" "$session_copy" \
    || fail "cannot copy saved test session for attempt"
run_sudo chmod 600 -- "$session_copy" || fail "cannot chmod session copy"
validate_regular_file "$session_copy" "saved-session attempt copy" 0
copy_sha=$(run_sudo sha256sum -- "$session_copy" | cut -d' ' -f1) || fail "cannot hash session copy"
[ "$copy_sha" = "$manifest_test_sha" ] || fail "session copy hash differs from original artifact"
reuse_rc=0
reuse_out=$(run_sudo tpm2_flushcontext -T "$TCTI" "$session_copy" 2>&1) || reuse_rc=$?
save_text "$EVIDENCE_DIR/session-reuse.out" "$reuse_out"
orig_sha_after=$(run_sudo sha256sum -- "$PRE_EVIDENCE_DIR/test.session" | cut -d' ' -f1) \
    || fail "cannot re-hash original test session after attempt"
[ "$orig_sha_after" = "$manifest_test_sha" ] \
    || fail "original saved test session artifact mutated during attempt (attempt copy isolation failed)"
[ "$reuse_rc" -ne 0 ] \
    || fail "saved pre-reboot test session was usable after reboot (exit 0); session invalidation not established — do not reconcile/retry"
classify_contextload_rejection() {
grep -q 'Esys_ContextLoad' <<<"$reuse_out" \
    || { printf '%s\n' "$reuse_out" >&2; fail "saved-session reuse did not fail at Esys_ContextLoad; attribution not established"; }
reuse_code=$(printf '%s' "$reuse_out" | grep -oE 'ErrorCode \(0x[0-9a-fA-F]+\)' | head -n 1 | grep -oE '0x[0-9a-fA-F]+' || true)
[ -n "$reuse_code" ] || fail "saved-session ContextLoad rejection has no exact TPM error code"
decode_out=$(run_sudo tpm2_rc_decode "$reuse_code" 2>&1) \
    || fail "tpm2_rc_decode failed for ContextLoad error $reuse_code"
save_text "$EVIDENCE_DIR/session-reuse-decode.out" "$decode_out"
reuse_code_num=$(printf '%d' "$reuse_code")
case "$reuse_code_num" in
    2305) grep -qi 'gap for context ID is too large' <<<"$decode_out" \
        || fail "code 0x901 decode mismatch (want context-gap meaning): $decode_out" ;;
    479) grep -qi 'integrity check failed' <<<"$decode_out" \
        || fail "code 0x1df decode mismatch (want integrity meaning): $decode_out" ;;
    459) grep -qi 'the handle is not correct for the use' <<<"$decode_out" \
        || fail "code 0x1cb decode mismatch (want handle-incorrect meaning): $decode_out" ;;
    *) fail "unexpected ContextLoad TPM error code $reuse_code (decoded: $decode_out); recovery stops (exact-code classification only)" ;;
esac
}
classify_contextload_rejection
echo "ok: saved session ContextLoad rejected with exact TPM code $reuse_code ($(printf '%s' "$decode_out" | head -n 1)); original artifact sha256 unchanged; attributable to epoch context invalidation"

verification_text=$(printf '%s\n' \
    "verdict=READY_FOR_RETRY" \
    "epoch_post=$epoch_post" \
    "test_session_handle=$manifest_test_handle" \
    "session_reuse_rc=$reuse_rc" \
    "anchor=$anchor_live" \
    "witness=$witness_live" \
    "pre_evidence_dir=$PRE_EVIDENCE_DIR" \
    "boot_id_post=$CURRENT_BOOT_ID" \
    "boot_id_pre=$manifest_boot_id" \
    "pre_manifest_sha256=$pre_manifest_sha" \
    "pending_successor=$EXPECTED_PENDING_SUCCESSOR" \
    "phaseb_evidence_dir=$EXPECTED_PHASEB_EVIDENCE_DIR" \
    "phaseb_successor_status_sha256=$PHASEB_SUCC_SHA" \
    "phaseb_predecessor_status_sha256=$PHASEB_PRED_SHA")
save_text "$EVIDENCE_DIR/recovery-verification.txt" "$verification_text"
echo "recovery-verification written: $EVIDENCE_DIR/recovery-verification.txt"
run_sudo cat -- "$EVIDENCE_DIR/recovery-verification.txt"
if [ "$MODE" = "verify" ]; then
    echo "C1_POST_REBOOT_VERIFIED READY_FOR_RETRY epoch=$epoch_post evidence_dir=$EVIDENCE_DIR"
    echo "Read-only verification complete; NO reconciliation or NV mutation was performed."
    echo "Inspect $EVIDENCE_DIR/recovery-verification.txt and session-reuse.out, then (separate authorization):"
    echo "  GATE7_C1_PRE_EVIDENCE_DIR=$PRE_EVIDENCE_DIR GATE7_C1_POST_VERIFY_DIR=$EVIDENCE_DIR GATE7_C1_EXECUTE_RECOVERY=YES bash scripts/gate7-phase-c1-post-reboot.sh execute"
    exit 0
fi
[ "$VERIFY_EPOCH_PRIOR" = "$epoch_post" ] \
    || fail "prior verification epoch ($VERIFY_EPOCH_PRIOR) != current epoch ($epoch_post); re-run verify mode in this epoch first"

epoch_before_reconcile=$(tpm_epoch) || fail "cannot re-read TPM resetCount immediately before reconciliation"
[ "$epoch_before_reconcile" = "$epoch_post" ] \
    || fail "TPM epoch changed between verification and reconciliation (was $epoch_post, now $epoch_before_reconcile); re-run verify mode in the new epoch"
save_text "$EVIDENCE_DIR/epoch-before-reconcile.txt" "epoch_before_reconcile=$epoch_before_reconcile"
echo "ok: epoch rechecked immediately before reconciliation (reset_count=$epoch_before_reconcile)"

echo "== C1 post-reboot: reconcile pending attempt (reset-for-retry only)"
reconciled=$(run_fixture physical-reconcile --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
    || fail "post-reboot reconcile failed; pending attempt preserved — do not retry extends manually"
echo "$reconciled"
case "$reconciled" in
    *reset-for-retry*) echo "ok: reset-for-retry established in strictly newer epoch" ;;
    *) fail "unexpected reconcile outcome (want reset-for-retry): $reconciled" ;;
esac
check_state reset-for-retry 3 8 0
verify_out=$(run_fixture physical-verify --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
    || fail "verify after reset-for-retry failed"
echo "verify-reset-for-retry: $verify_out"
v_gen=$(num_field "$verify_out" generation) || fail "cannot parse generation after reset-for-retry"
v_writes=$(num_field "$verify_out" nv_data_writes) || fail "cannot parse writes after reset-for-retry"
v_anchor=$(field "$verify_out" anchor) || fail "cannot parse anchor after reset-for-retry"
v_witness=$(field "$verify_out" witness) || fail "cannot parse witness after reset-for-retry"
[ "$v_gen" = "3" ] && [ "$v_writes" = "8" ] || fail "state after reset-for-retry is not generation=3 writes=8"
[ "$v_anchor" = "$EXPECTED_ANCHOR_CUR" ] || fail "anchor changed during reset-for-retry"
[ "$v_witness" = "$EXPECTED_PENDING_WITNESS_AFTER" ] || fail "witness changed during reset-for-retry"

echo "== C1 post-reboot: fresh witnessed retry extend (new attempt, budget 8 -> 10)"
epoch_retry=$(tpm_epoch) || fail "cannot read TPM resetCount before retry"
[ "$epoch_retry" = "$epoch_post" ] \
    || fail "TPM epoch changed between post-boot checks and retry; stop for manual review"
extended_out=$(run_fixture physical-extend --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR" --phase transition) \
    || fail "retry extend failed; state may be pending generation 4 — do not rerun this script, inspect state first"
echo "$extended_out"
anchor_new=$(printf '%s' "$extended_out" | grep -oE 'PHYSICAL_FIXTURE_EXTENDED [0-9a-f]{64}' | awk '{print $2}') \
    || fail "cannot parse retry successor anchor"
[ -n "$anchor_new" ] || fail "retry extend did not report a successor anchor"
[ "$anchor_new" != "$EXPECTED_ANCHOR_CUR" ] || fail "retry anchor did not advance"
[ "$anchor_new" != "$EXPECTED_PENDING_SUCCESSOR" ] \
    || fail "retry submitted the old pending successor (duplicate advancement) — fresh attempt required"
verify2_out=$(run_fixture physical-verify --luks-file "$LUKS_FILE" --fixture-dir "$FIXTURE_DIR") \
    || fail "verify after retry failed"
echo "verify-retry: $verify2_out"
v2_gen=$(num_field "$verify2_out" generation) || fail "cannot parse generation after retry"
v2_writes=$(num_field "$verify2_out" nv_data_writes) || fail "cannot parse writes after retry"
v2_anchor=$(field "$verify2_out" anchor) || fail "cannot parse anchor after retry"
v2_witness=$(field "$verify2_out" witness) || fail "cannot parse witness after retry"
v2_writer=$(field "$verify2_out" writer_name) || fail "cannot parse writer_name after retry"
v2_delete=$(field "$verify2_out" delete_name) || fail "cannot parse delete_name after retry"
[ "$v2_gen" = "4" ] && [ "$v2_writes" = "10" ] \
    || fail "post-retry state is not generation=4 writes=10 (budget 12 must not be exceeded)"
[ "$v2_anchor" = "$anchor_new" ] || fail "post-retry anchor differs from extend-reported successor"
[ "$v2_witness" != "$EXPECTED_PENDING_WITNESS_AFTER" ] || fail "post-retry witness did not advance"
[ "$v2_writer" = "$EXPECTED_WRITER_NAME" ] && [ "$v2_delete" = "$EXPECTED_DELETE_NAME" ] \
    || fail "key Name mismatch after retry"
check_state retry-complete 4 10 0
epoch_final=$(tpm_epoch) || fail "cannot read final TPM resetCount"
[ "$epoch_final" = "$epoch_retry" ] || fail "TPM epoch changed during retry"

echo "PHASE_C1_RETRY_COMPLETE generation=4 anchor=$anchor_new witness=$v2_witness nv_data_writes=10 reset_count=$epoch_final"
echo "evidence_dir=$EVIDENCE_DIR pre_evidence_dir=$PRE_EVIDENCE_DIR"
echo "Phase C1 complete. Phase C2 (suspend) requires separate approval; do not delete resources."
exit 0
