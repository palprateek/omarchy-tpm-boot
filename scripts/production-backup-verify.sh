#!/usr/bin/env bash
# Production backup & recovery verification (read-only by default).
#
# Verifies, before any production migration:
#   - production LUKS2 header backup exists in an operator-designated
#     protected external directory, parses, and its keyslot/token
#     structure is compared with the current header (structure only:
#     IDs/types/mappings; never salts, digests, or sealed blobs)
#   - interactive recovery-passphrase possession: the OPERATOR runs
#     `sudo cryptsetup open --test-passphrase <device>` in a separate
#     terminal (passphrase entered only at that prompt, never into
#     this script or any log) and attests YES here
#   - config/boot backups inventory (names/hashes), device/ESP/Btrfs
#     identities, and that the backup dir is protected (not in repo,
#     not on ESP, not world-readable, preferably another filesystem)
#
# Modes:
#   (default)        verify only; writes nothing except stdout
#   --restore-drill  additionally restores the backup header onto a
#                    sparse copy of the volume prefix (production device
#                    untouched), re-dumps structure from the copy, and
#                    leaves volume-key validation to the operator's
#                    separate-terminal --test-passphrase on that copy.
#                    Header/copy validation is NOT full-volume disaster
#                    recovery (no full device restore or fs check).
#   --create-backup  additionally writes a fresh LUKS header backup
#                    and config copies into BACKUP_DIR (file writes
#                    only; no LUKS/TPM/boot mutation)
#
# Physical mode pins the production device/UUID and rejects
# overrides. OMAFAZE_PHASE_B_TEST_MODE=1 is the disposable-file gate.
set -Eeuo pipefail
umask 077

TEST_MODE=0
if [ "${OMAFAZE_PHASE_B_TEST_MODE:-}" = "1" ]; then TEST_MODE=1;
elif [ -n "${OMAFAZE_PHASE_B_TEST_MODE:-}" ]; then
    echo "FAILED: OMAFAZE_PHASE_B_TEST_MODE must be unset or exactly 1" >&2; exit 1
fi
failures=0
pass() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1"; failures=$((failures + 1)); }
note() { printf 'NOTE: %s\n' "$1"; }

PROD_LUKS_DEVICE="/dev/nvme0n1p2"
EXPECTED_LUKS_UUID="2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab"
MODE="verify"
if [ "${1:-}" = "--create-backup" ]; then MODE="create";
elif [ "${1:-}" = "--restore-drill" ]; then MODE="drill";
elif [ "${1:-}" = "--risk-acceptance" ]; then MODE="risk";
elif [ "${1:-}" = "--verify-slot0" ]; then MODE="verify-slot0";
elif [ -n "${1:-}" ]; then
    echo "FAILED: usage: $0 [--create-backup|--restore-drill|--risk-acceptance|--verify-slot0]" >&2; exit 2
fi

if [ "$TEST_MODE" -eq 1 ]; then
    [ -n "${PROD_LUKS_DEVICE_OVERRIDE:-}" ] || { echo "FAILED: test mode requires PROD_LUKS_DEVICE_OVERRIDE" >&2; exit 1; }
    PROD_LUKS_DEVICE="$PROD_LUKS_DEVICE_OVERRIDE"
    [ -n "${EXPECTED_LUKS_UUID_OVERRIDE:-}" ] || { echo "FAILED: test mode requires EXPECTED_LUKS_UUID_OVERRIDE" >&2; exit 1; }
    EXPECTED_LUKS_UUID="$EXPECTED_LUKS_UUID_OVERRIDE"
else
    if [ -n "${PROD_LUKS_DEVICE_OVERRIDE:-}" ] || [ -n "${EXPECTED_LUKS_UUID_OVERRIDE:-}" ]; then
        echo "FAILED: device/UUID overrides rejected in physical mode" >&2; exit 1
    fi
fi

[ -n "${BACKUP_DIR:-}" ] || { echo "FAILED: BACKUP_DIR must name the operator-designated protected backup directory" >&2; exit 1; }
if [ "$TEST_MODE" -eq 0 ]; then
    case "$BACKUP_DIR" in
        /boot|/boot/*) bad "BACKUP_DIR is on the ESP (/boot); backups must be external/protected, not on ESP" ;;
        "$PWD"|"$PWD"/*) bad "BACKUP_DIR is inside the repository ($PWD); backups must be external" ;;
        *) pass "backup dir location not in repo/ESP: $BACKUP_DIR" ;;
    esac
else
    note "test mode: backup location checks skipped"
fi

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else
    sudo -v || { echo "FAILED: sudo authentication failed" >&2; exit 1; }
    SUDO="sudo -n"
fi
# shellcheck disable=SC2086
run_sudo() { timeout 120 $SUDO "$@"; }

if run_sudo test -d "$BACKUP_DIR"; then
    :
elif [ "$MODE" = "risk" ] || [ "$MODE" = "verify-slot0" ]; then
    note "BACKUP_DIR does not exist: $BACKUP_DIR (risk-acceptance/slot0 modes require no backup directory)"
else
    bad "BACKUP_DIR does not exist: $BACKUP_DIR"
fi
if run_sudo test -d "$BACKUP_DIR"; then
    bmeta=$(run_sudo stat -c '%U|%a' -- "$BACKUP_DIR") || bmeta="?"
    bmode=$(printf '%s' "$bmeta" | cut -d'|' -f2)
    case "$bmode" in
        700|750) pass "backup dir mode $bmode (owner/permissions protected)" ;;
        *) bad "backup dir mode $bmode is not 700/750" ;;
    esac
    bdev=$(run_sudo stat -c '%d' -- "$BACKUP_DIR" 2>/dev/null || echo "?")
    rdev=$(stat -c '%d' / 2>/dev/null || echo "?")
    if [ "$bdev" != "?" ] && [ "$bdev" = "$rdev" ]; then
        note "backup dir is on the same filesystem as / (same-device backup; external media preferred)"
    else
        pass "backup dir filesystem differs from / (external media)"
    fi
fi

echo "== production LUKS identity"
luks_uuid=$(run_sudo cryptsetup luksUUID -- "$PROD_LUKS_DEVICE" 2>/dev/null) || luks_uuid="READ-FAILED"
printf 'LUKS UUID %s expected %s\n' "$luks_uuid" "$EXPECTED_LUKS_UUID"
[ "$luks_uuid" = "$EXPECTED_LUKS_UUID" ] && pass "production LUKS UUID matches pin" || bad "production LUKS UUID mismatch"

structure_summary() {
    # stdin: luksDump --dump-json-metadata JSON. Prints IDs/types/mappings only.
    python3 -c '
import json, sys
try: meta = json.load(sys.stdin)
except Exception as exc: print(f"parse-error: {exc}"); sys.exit(1)
ks = meta.get("keyslots", {})
print("keyslots:", ",".join(sorted(ks.keys())) or "none")
for kid in sorted(ks):
    v = ks[kid] if isinstance(ks[kid], dict) else {}
    print(f" keyslot {kid} type={v.get(chr(116)+chr(121)+chr(112)+chr(101))}")
for tid in sorted(meta.get("tokens", {})):
    tok = meta["tokens"][tid] if isinstance(meta["tokens"][tid], dict) else {}
    print(f"token {tid} type={tok.get(chr(116)+chr(121)+chr(112)+chr(101))} keyslots={tok.get(chr(107)+chr(101)+chr(121)+chr(115)+chr(108)+chr(111)+chr(116)+chr(115))}")
'
}

echo "== current header structure"
current_json=$(run_sudo cryptsetup luksDump --dump-json-metadata "$PROD_LUKS_DEVICE" 2>/dev/null) \
    || bad "cannot read current LUKS JSON metadata"
current_summary=$(printf '%s' "$current_json" | structure_summary) || current_summary="parse-failed"
printf '%s\n' "$current_summary"

header_backup="$BACKUP_DIR/luks-header.img"
if [ -f "$header_backup" ] || run_sudo test -f "$header_backup" 2>/dev/null; then
    pass "LUKS header backup present: $header_backup"
    run_sudo stat -c 'backup header mtime=%y size=%s mode=%a owner=%U' -- "$header_backup" 2>&1 || true
    backup_json=$(run_sudo cryptsetup luksDump --dump-json-metadata --header-backup-file "$header_backup" "$PROD_LUKS_DEVICE" 2>/dev/null) || backup_json=""
    if [ -n "$backup_json" ]; then
        backup_summary=$(printf '%s' "$backup_json" | structure_summary) || backup_summary="parse-failed"
        printf '%s\n' "$backup_summary"
        if [ "$backup_summary" = "$current_summary" ]; then
            pass "backup header structure matches current header (keyslots/tokens)"
            note "structure match does not imply PCR policies in sealed tokens are current; compare enrollment dates before relying on it for rollback"
        elif [ "$MODE" = "risk" ] || [ "$MODE" = "verify-slot0" ]; then
            note "backup header structure differs from current header (informational in $MODE; not relied upon)"
        else
            bad "backup header structure DIFFERS from current header (stale backup; not a current rollback)"
        fi
    else
        bad "backup header JSON dump failed (unreadable/corrupt backup?)"
    fi
else
if [ "$MODE" = "create" ]; then
        note "no existing LUKS header backup at $header_backup (will create in --create-backup step below)"
    elif [ "$MODE" = "risk" ] || [ "$MODE" = "verify-slot0" ]; then
        note "no current LUKS header backup at $header_backup (operator declined backup creation; backup risk acceptance path)"
    else
        bad "no LUKS header backup at $header_backup"
    fi
fi

    if [ "$MODE" = "drill" ]; then
    echo "== restore drill (on a copy of the backup header; live volume untouched)"
    if run_sudo test -f "$header_backup"; then
        drill_dir="$BACKUP_DIR/restore-drill.$(date +%Y%m%d%H%M%S)"
        run_sudo install -d -m 0700 -- "$drill_dir" || { echo "FAILED: cannot create drill dir" >&2; exit 1; }
        run_sudo cp -- "$header_backup" "$drill_dir/header-under-test.img" \
            || { echo "FAILED: cannot copy backup header for drill" >&2; exit 1; }
        run_sudo chmod 600 -- "$drill_dir/header-under-test.img" || true
        drill_json=$(run_sudo cryptsetup luksDump --dump-json-metadata "$drill_dir/header-under-test.img" 2>/dev/null) || drill_json=""
        if [ -n "$drill_json" ]; then
            drill_summary=$(printf '%s' "$drill_json" | structure_summary) || drill_summary="parse-failed"
            printf '%s\n' "$drill_summary"
            if [ "$drill_summary" = "$current_summary" ]; then
                pass "restore-drill header structure matches current header"
            else
                bad "restore-drill header structure DIFFERS from current (stale backup)"
            fi
        else
            bad "restore-drill copy does not parse as LUKS2 header"
        fi
        # Volume validation on a sparse copy: restore the backup header
        # onto a truncated copy of the volume prefix and require the
        # copy's structure (and UUID) to match the live header. The
        # production device is never written.
        volume_ok=no
        volume_copy="$drill_dir/volume-copy.img"
        header_offset=$(printf '%s' "$current_json" | python3 -c 'import json,sys
try: print(json.load(sys.stdin)["segments"]["0"]["offset"])
except Exception: print(16777216)' 2>/dev/null || echo 16777216)
        case "$header_offset" in ''|*[!0-9]*) header_offset=16777216 ;; esac
        volume_copy_bytes=$((header_offset + 16 * 1024 * 1024))
        if run_sudo truncate -s "$volume_copy_bytes" -- "$volume_copy" 2>/dev/null \
            && run_sudo chmod 600 -- "$volume_copy" \
            && run_sudo cryptsetup luksHeaderRestore --batch-mode --header-backup-file "$drill_dir/header-under-test.img" "$volume_copy" 2>/dev/null; then
            volume_json=$(run_sudo cryptsetup luksDump --dump-json-metadata "$volume_copy" 2>/dev/null) || volume_json=""
            volume_uuid=$(run_sudo cryptsetup luksUUID -- "$volume_copy" 2>/dev/null) || volume_uuid=""
            if [ -n "$volume_json" ]; then
                volume_summary=$(printf '%s' "$volume_json" | structure_summary) || volume_summary="parse-failed"
                printf '%s\n' "$volume_summary"
                if [ "$volume_summary" = "$current_summary" ] && [ "$volume_uuid" = "$EXPECTED_LUKS_UUID" ]; then
                    pass "backup header restores onto volume copy with matching structure+UUID (production header untouched)"
                    drill_summary="$volume_summary"
                    volume_ok=yes
                else
                    bad "restored volume copy structure/UUID differs from current header"
                fi
            else
                bad "restored volume copy does not parse"
            fi
        else
            bad "volume-copy restore drill failed (truncate/header-restore)"
        fi
        note "drill validation scope: header restore onto volume-prefix copy + structure/UUID match; full-volume disaster recovery is NOT validated by this drill"
        echo "In a SEPARATE terminal run: sudo cryptsetup open --test-passphrase $volume_copy"
        echo "Enter the recovery passphrase ONLY at that cryptsetup prompt. Do not type it here."
        drill_attest=""
        if [ -t 0 ]; then
            printf 'Type YES only after cryptsetup reported success on the drill copy: '
            drill_attest=""; read -r drill_attest || drill_attest=""
            if [ "$drill_attest" = "YES" ]; then
                pass "operator attested interactive passphrase verification on restore-drill copy"
            else
                bad "operator did not attest drill-copy passphrase verification"
            fi
        else
            bad "no interactive terminal for drill attestation"
        fi
        run_sudo sh -c 'printf "drill_header_backup=%s\nstructure_match=%s\ndrill_attested=%s\nvolume_copy=%s\nvolume_copy_bytes=%s\nvolume_key_copy_validated=%s\nfull_volume_recovery_validated=no\n" "$1" "$2" "$3" "$4" "$5" "$6" > "$7/manifest.txt"' _ "$header_backup" "$([ "$drill_summary" = "$current_summary" ] && echo yes || echo no)" "$([ "$drill_attest" = "YES" ] && echo yes || echo no)" "$volume_copy" "$volume_copy_bytes" "$volume_ok" "$drill_dir" 2>/dev/null || true
        echo "NOTE: drill copy left at $drill_dir/header-under-test.img for operator removal after review (contains header metadata only, no volume data)."
    else
        bad "no header backup to drill ($header_backup missing)"
    fi
fi


if [ "$MODE" = "create" ]; then
    echo "== creating fresh header backup + config copies in BACKUP_DIR (file writes only)"
    run_sudo test -d "$BACKUP_DIR" || fail() { echo "FAILED: $1" >&2; exit 1; }
    run_sudo cryptsetup luksHeaderBackup --header-backup-file "$BACKUP_DIR/luks-header.img" "$PROD_LUKS_DEVICE" \
        || { echo "FAILED: luksHeaderBackup failed" >&2; exit 1; }
    run_sudo chmod 600 -- "$BACKUP_DIR/luks-header.img" || true
    for src in /etc/crypttab /etc/mkinitcpio.conf; do
        if run_sudo test -f "$src"; then
            run_sudo cp -- "$src" "$BACKUP_DIR/$(basename "$src").$(date +%Y%m%d%H%M%S).bak" || true
        fi
    done
    run_sudo sh -c 'sha256sum -- "$1" "$2" "$3" > "$4/manifest-sha256.txt"' _ \
        "$BACKUP_DIR/luks-header.img" /etc/crypttab /etc/mkinitcpio.conf "$BACKUP_DIR" 2>/dev/null || true
    pass "fresh header backup written to $BACKUP_DIR/luks-header.img"
fi

if [ "$MODE" = "risk" ]; then
    echo "== explicit backup risk acceptance (operator declined G0 backup)"
    echo "Consequences: there is NO current LUKS header backup. LUKS header"
    echo "corruption or loss of the header area means the encrypted volume"
    echo "cannot be recovered from backup; the Dec 6 historical backup (if"
    echo "any) carries stale PCR-policy tokens and is not a current rollback."
    echo "The slot-0 passphrase verified below remains the independent"
    echo "recovery credential for the intact volume. This script creates no"
    echo "backup and no drill attestation."
    if [ -t 0 ]; then
        printf 'Type exactly I-ACCEPT-NO-CURRENT-BACKUP to accept this risk: '
        risk_phrase=""; read -r risk_phrase || risk_phrase=""
        if [ "$risk_phrase" = "I-ACCEPT-NO-CURRENT-BACKUP" ]; then
            pass "operator explicitly accepted no-current-backup disaster-recovery risk"
        else
            bad "operator did not type the exact backup risk acceptance phrase"
        fi
    else
        bad "no interactive terminal for backup risk acceptance"
    fi
fi

echo "== interactive recovery-passphrase verification (operator, separate terminal)"
echo "In a SEPARATE terminal run:  sudo cryptsetup open --test-passphrase $PROD_LUKS_DEVICE"
echo "Enter the production recovery passphrase ONLY at that prompt. Do not type it here."
if [ -t 0 ]; then
    printf 'Type YES only after cryptsetup reported success there: '
    attest=""
    read -r attest || attest=""
    if [ "$attest" = "YES" ]; then
        pass "operator attested interactive passphrase verification (credential not touched/recorded)"
    else
        bad "operator did not attest interactive passphrase verification"
    fi
else
    bad "no interactive terminal for passphrase attestation"
fi

echo "== config/boot inventory (names + hashes only)"
for f in /etc/crypttab /etc/mkinitcpio.conf /boot/loader/loader.conf; do
    if run_sudo test -f "$f"; then
        run_sudo sha256sum -- "$f" 2>&1 | head -1 || bad "cannot hash $f (unreadable)"
    else
        echo "missing-or-unreadable: $f"
    fi
done
run_sudo sh -c 'ls -l /boot/loader/entries/ 2>/dev/null | head -15' 2>&1 || true
echo "--- backup dir inventory (names/sizes only):"
run_sudo ls -l -- "$BACKUP_DIR" 2>&1 | head -25 || true

if [ "$failures" -eq 0 ]; then
    if [ "$MODE" = "risk" ]; then
        echo "BACKUP_RISK_ACCEPTANCE_PASS backup_dir=$BACKUP_DIR (no backup created; no drill attestation fabricated; slot0 verification required above)"
    elif [ "$MODE" = "verify-slot0" ]; then
        echo "SLOT0_VERIFICATION_PASS backup_dir=$BACKUP_DIR"
    else
        echo "BACKUP_VERIFICATION_PASS backup_dir=$BACKUP_DIR"
    fi
    exit 0
fi
echo "BACKUP_VERIFICATION_DONE_WITH_FAILURES count=$failures backup_dir=$BACKUP_DIR"
exit 1
