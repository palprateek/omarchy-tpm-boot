#!/usr/bin/env bash
# Gate 7 Phase C1 pre-reboot preparation (READ-ONLY w.r.t. TPM NV and
# production boot configuration; creates only evidence files in the
# fixture directory and transient/saved authorization sessions in TPM
# volatile/saved-session memory — no NV writes).
#
# Pins the physical Phase B terminal state (generation 2, pending
# generation 3 transition attempt, debited writes 8/12, reset_count
# 352), records production boot-configuration hashes, creates a
# control and a test saved session (tpm2_startauthsession files;
# control is flushed same-epoch as a positive control, test session
# is left for the post-reboot invalidation attempt), and prints the
# evidence directory to pass to the post-reboot script. This script
# never reboots the machine and never retries the pending attempt.
#
# Physical mode fixes the endpoint to device:/dev/tpmrm0 and rejects
# environment overrides. OMAFAZE_PHASE_B_TEST_MODE=1 is the explicit
# swtpm-only offline gate (pins supplied by the test harness).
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
               EXPECTED_DELETE_NAME EXPECTED_RESET_COUNT; do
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

EVIDENCE_DIR=$(run_sudo mktemp -d "$FIXTURE_DIR/phase-c1-pre.XXXXXXXX") \
    || fail "cannot create evidence directory"
case "$EVIDENCE_DIR" in "$FIXTURE_DIR"/phase-c1-pre.*) ;; *) fail "unexpected evidence path" ;; esac
validate_directory "$EVIDENCE_DIR" "evidence directory"
echo "evidence_dir=$EVIDENCE_DIR"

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

read_boot_id() {
    local v=""
    if [ -r /proc/sys/kernel/random/boot_id ]; then
        v=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || v=""
    elif [ -r /sys/kernel/boot_id ]; then
        v=$(cat /sys/kernel/boot_id 2>/dev/null) || v=""
    fi
    printf '%s' "$v" | tr -d ' \n'
}

echo "== C1 pre-reboot: captured loaded-session/transient inventories (first TPM reads)"
loaded_before=$(run_sudo tpm2_getcap -T "$TCTI" handles-loaded-session 2>/dev/null) \
    || fail "cannot read loaded-session inventory"
transient_before=$(run_sudo tpm2_getcap -T "$TCTI" handles-transient 2>/dev/null) \
    || fail "cannot read transient-object inventory"
save_text "$EVIDENCE_DIR/loaded-sessions-before.txt" "$loaded_before"
save_text "$EVIDENCE_DIR/transient-before.txt" "$transient_before"

echo "== C1 pre-reboot: Phase B terminal state verification (read-only)"
check_terminal_state
check_inventories

echo "== C1 pre-reboot: saved-session preparation (no NV writes)"
session_handle_of() {
    local file=$1 out handle
    out=$(run_sudo tpm2_sessionconfig -T "$TCTI" "$file" 2>/dev/null) || return 1
    handle=$(printf '%s\n' "$out" | grep -iE 'Session-Handle:' | head -n 1 | awk '{print $2}') || return 1
    case "$handle" in 0x*) ;; *) return 1 ;; esac
    printf '0x%08x' "$handle"
}
control_start_out=$(run_sudo tpm2_startauthsession -T "$TCTI" --hmac-session -S "$EVIDENCE_DIR/control.session" 2>&1) \
    || { printf '%s\n' "$control_start_out" >&2; fail "cannot create control saved session"; }
run_sudo chmod 600 -- "$EVIDENCE_DIR/control.session" || fail "cannot chmod control session file"
validate_regular_file "$EVIDENCE_DIR/control.session" "control session file" 0
control_handle=$(session_handle_of "$EVIDENCE_DIR/control.session") || fail "cannot parse control session handle"
control_flush_out=$(run_sudo tpm2_flushcontext -T "$TCTI" "$EVIDENCE_DIR/control.session" 2>&1) \
    || { printf '%s\n' "$control_flush_out" >&2; fail "same-epoch control saved-session load/flush failed (positive control)"; }
echo "ok: control saved session handle=$control_handle loadable+flushed same-epoch"
test_start_out=$(run_sudo tpm2_startauthsession -T "$TCTI" --hmac-session -S "$EVIDENCE_DIR/test.session" 2>&1) \
    || { printf '%s\n' "$test_start_out" >&2; fail "cannot create test saved session"; }
run_sudo chmod 600 -- "$EVIDENCE_DIR/test.session" || fail "cannot chmod test session file"
validate_regular_file "$EVIDENCE_DIR/test.session" "test session file" 0
test_handle=$(session_handle_of "$EVIDENCE_DIR/test.session") || fail "cannot parse test session handle"
test_session_sha=$(run_sudo sha256sum -- "$EVIDENCE_DIR/test.session" | cut -d' ' -f1) \
    || fail "cannot hash test session file"
echo "ok: test saved session handle=$test_handle sha256=$test_session_sha (left saved for post-reboot attempt)"

boot_id_pre=$(read_boot_id) || boot_id_pre=""
if [ -z "$boot_id_pre" ] && [ "$TEST_MODE" -eq 1 ]; then boot_id_pre="unavailable-test-mode"; fi
if [ "$boot_id_pre" != "unavailable-test-mode" ]; then
    grep -qE '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' <<<"$boot_id_pre" \
        || fail "Linux boot ID malformed"
fi
boot_manifest=""
if [ "$TEST_MODE" -eq 0 ]; then
    echo "== C1 pre-reboot: production boot configuration fingerprints (read-only)"
    dmi=$(cat /sys/class/dmi/id/product_name 2>/dev/null; cat /sys/class/dmi/id/product_version 2>/dev/null) \
        || fail "cannot read DMI identity"
    prod_luks=$(lsblk -nro UUID /dev/nvme0n1p2 2>/dev/null | head -n 1) || fail "cannot read production LUKS UUID"
    esp_uuid=$(lsblk -nro PARTUUID /dev/nvme0n1p1 2>/dev/null | head -n 1) || fail "cannot read ESP PARTUUID"
    btrfs_uuid=$(findmnt -nro UUID / 2>/dev/null | head -n 1) || fail "cannot read root Btrfs UUID"
    [ "$prod_luks" = "2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab" ] || fail "production LUKS UUID mismatch"
    [ "$esp_uuid" = "8bea67a7-4a79-4847-995b-59b8b9cb7f4e" ] || fail "production ESP PARTUUID mismatch"
    [ "$btrfs_uuid" = "7039500c-76f5-48de-95a3-fc627a347d3b" ] || fail "root Btrfs UUID mismatch"
    cmdline_sha=$(sha256sum -- /proc/cmdline | cut -d' ' -f1) || fail "cannot hash kernel cmdline"
    boot_id_pre=$(read_boot_id); [ -n "$boot_id_pre" ] || fail "cannot read Linux boot ID"
    grep -qE '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' <<<"$boot_id_pre" \
        || fail "Linux boot ID malformed"
    loader_list=$(loader_fingerprint) || fail "cannot fingerprint systemd-boot files (missing/unreadable entry)"
    save_text "$EVIDENCE_DIR/loader-fingerprints-pre.txt" "$loader_list"
    loader_list_sha=$(printf '%s\n' "$loader_list" | sha256sum | cut -d' ' -f1) \
        || fail "cannot hash loader fingerprint list"
    efiboot_sha=$(run_sudo efibootmgr 2>/dev/null | sha256sum | cut -d' ' -f1) \
        || fail "cannot hash EFI boot entries"
    luks_dump=$(run_sudo cryptsetup luksDump /dev/nvme0n1p2 2>/dev/null) \
        || fail "cannot read production LUKS header dump (slots only; no key material)"
    luks_dump_sha=$(printf '%s' "$luks_dump" | sha256sum | cut -d' ' -f1) \
        || fail "cannot hash production LUKS dump"
    luks_keyslots=$(printf '%s\n' "$luks_dump" | grep -cE '^[[:space:]]*[0-9]+: luks2' || true)
    case "$luks_keyslots" in ''|*[!0-9]*) fail "cannot count production LUKS key slots" ;; esac
    [ "$luks_keyslots" -ge 1 ] || fail "no production LUKS key slots found in header dump"
    if [ ! -t 0 ]; then fail "interactive terminal required for recovery-passphrase verification attestation"; fi
    echo "Before rebooting, independently verify the production recovery passphrase in a separate terminal:"
    echo "  sudo cryptsetup open --test-passphrase /dev/nvme0n1p2"
    echo "Enter the passphrase only at that cryptsetup prompt. Do not type it into this script; it is not recorded."
    printf 'Type YES only after cryptsetup reported the passphrase verified successfully: '
    attest="" || true
    read -r attest || fail "recovery-passphrase verification attestation aborted"
    [ "$attest" = "YES" ] || fail "operator did not attest independent passphrase verification"
    echo "ok: operator attested independent interactive passphrase verification (credential not touched or recorded by this script); LUKS key slots listed=$luks_keyslots"
    boot_manifest=$(printf 'dmi=%s\nprod_luks_uuid=%s\nesp_partuuid=%s\nbtrfs_uuid=%s\ncmdline_sha256=%s\nloader_list_sha256=%s\nefiboot_sha256=%s\nprod_luks_dump_sha256=%s\nprod_luks_keyslots=%s\nrecovery_passphrase_verified_attested=yes\nboot_id_pre=%s\n' \
        "$(printf '%s' "$dmi" | tr '\n' ' ')" "$prod_luks" "$esp_uuid" "$btrfs_uuid" \
        "$cmdline_sha" "$loader_list_sha" "$efiboot_sha" "$luks_dump_sha" "$luks_keyslots" "$boot_id_pre")
    echo "ok: production device identities match records; boot fingerprints recorded"
else
    boot_manifest="skipped=test-mode"
    echo "note: production boot fingerprints skipped in test mode"
fi

manifest=$(printf '%s\n' \
    "evidence_dir=$EVIDENCE_DIR" \
    "reset_count=$EXPECTED_RESET_COUNT" \
    "test_session_handle=$test_handle" \
    "test_session_sha256=$test_session_sha" \
    "control_session_handle=$control_handle" \
    "loaded_sessions_before_sha256=$(printf '%s' "$loaded_before" | sha256sum | cut -d' ' -f1)" \
    "transient_before_sha256=$(printf '%s' "$transient_before" | sha256sum | cut -d' ' -f1)" \
    "boot_id_pre=$boot_id_pre" \
    "$boot_manifest")
save_text "$EVIDENCE_DIR/manifest.txt" "$manifest"

echo "C1_PRE_REBOOT_READY evidence_dir=$EVIDENCE_DIR"
echo "Next (separate approval): reboot the machine normally, log in, then run:"
echo "  GATE7_C1_PRE_EVIDENCE_DIR=$EVIDENCE_DIR bash scripts/gate7-phase-c1-post-reboot.sh"
echo "Do not run the post-reboot script before the reboot."
exit 0
