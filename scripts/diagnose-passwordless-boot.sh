#!/usr/bin/env bash
# Read-only diagnosis of production passwordless (TPM) LUKS boot failure.
#
# Evidence gathered (no mutations: no re-enrollment, no keyslot changes,
# no initramfs rebuild, no boot-config changes, no TPM clear):
#   - production LUKS2 metadata via --dump-json-metadata, parsed and
#     printed through an allowlist (keyslot/token IDs and types,
#     token->keyslot mappings, TPM PCR selections/banks, policy and
#     signature/pcrlock presence). Sealed blobs, salts, digests and
#     credentials are never printed (long values are hashed).
#   - token-only test explicitly targeted at token 1 (--token-id 1),
#     only if token 1 exists and is type systemd-tpm2, without
#     activation (cryptsetup open --test-passphrase --token-only).
#   - Secure Boot + LoaderEntrySelected active entry (Type #1 entry
#     file with separate linux/initrd directives), kernel cmdline,
#     per-file loader fingerprints.
#   - actual active initramfs contents (lsinitcpio): cryptsetup/TPM
#     binaries and token plugins, embedded crypttab, encrypt hook,
#     plus effective mkinitcpio HOOKS incl. drop-ins.
#   - current PCRs (validated format) and event-log replay via
#     tpm2_eventlog YAML parsing, compared per-PCR.
#   - previous-boot journal cryptsetup evidence.
#   - backup header metadata comparison (structure only; a backup
#     predating enrollment changes is NOT a current rollback unless
#     structures match).
#
# Run interactively:  sudo bash scripts/diagnose-passwordless-boot.sh
# Share the full output to determine root cause. This script changes
# no system, TPM, LUKS, or boot state.
set -u
umask 077

PROD_LUKS=/dev/nvme0n1p2
EXPECTED_LUKS_UUID="2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab"
EXPECTED_ESP_PARTUUID="8bea67a7-4a79-4847-995b-59b8b9cb7f4e"
EXPECTED_BTRFS_UUID="7039500c-76f5-48de-95a3-fc627a347d3b"

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else
    sudo -v || { echo "FAILED: sudo authentication failed" >&2; exit 1; }
    SUDO="sudo -n"
fi
# shellcheck disable=SC2086
run_sudo() { timeout 120 $SUDO "$@"; }

save_text() {
    local path=$1 text=$2
    printf '%s' "$text" | run_sudo tee -- "$path" >/dev/null || { echo "FAILED: cannot save $path" >&2; exit 1; }
}

fail() { echo "FAILED: $1" >&2; exit 1; }

parse_luks_metadata() {
    # stdin: LUKS2 JSON metadata. Stdout: allowlisted summary only.
    python3 -c '
import hashlib, json, sys
try:
    meta = json.load(sys.stdin)
except Exception as exc:
    print(f"json-parse-error: {exc}")
    sys.exit(1)

def short(v):
    if isinstance(v, str) and len(v) > 40:
        return "<len=%d sha256=%s>" % (len(v), hashlib.sha256(v.encode()).hexdigest())
    return v

def walk(obj, path, depth=0):
    if depth > 6:
        return
    if isinstance(obj, dict):
        for k in sorted(obj):
            v = obj[k]
            lk = k.lower()
            if lk in ("key", "sealed", "sealed_key", "salt", "digest", "volume_key", "keyslot_key") or "signature" in lk or "seal" in lk:
                print(f"{path}.{k}: present len={len(str(v))} sha256={hashlib.sha256(str(v).encode()).hexdigest()}")
            elif isinstance(v, dict):
                walk(v, f"{path}.{k}", depth + 1)
            elif isinstance(v, list):
                if all(isinstance(x, (str, int, bool)) for x in v):
                    print(f"{path}.{k}: {[short(x) for x in v]}")
                else:
                    for i, item in enumerate(v):
                        walk(item, f"{path}.{k}[{i}]", depth + 1)
            elif isinstance(v, (str, int, bool)):
                print(f"{path}.{k}: {short(v)}")

keyslots = meta.get("keyslots", {})
print("keyslot_ids:", ",".join(sorted(keyslots.keys())) if keyslots else "none")
for kid in sorted(keyslots):
    ks = keyslots[kid] if isinstance(keyslots[kid], dict) else {}
    print(f"keyslot {kid}: type={ks.get(chr(116)+chr(121)+chr(112)+chr(101))} digest_id={ks.get(chr(100)+chr(105)+chr(103)+chr(101)+chr(115)+chr(116))}")
tokens = meta.get("tokens", {})
print("token_ids:", ",".join(sorted(tokens.keys())) if tokens else "none")
for tid in sorted(tokens):
    tok = tokens[tid] if isinstance(tokens[tid], dict) else {}
    print(f"token {tid}: type={tok.get(chr(116)+chr(121)+chr(112)+chr(101))} keyslots={tok.get(chr(107)+chr(101)+chr(121)+chr(115)+chr(108)+chr(111)+chr(116)+chr(115))}")
    walk(tok, f"token{tid}")
print("digest_ids:", ",".join(sorted(meta.get("digests", {}).keys())) or "none")
'
}

parse_loader_entry() {
    # parse_loader_entry <entry-file>: prints linux= and initrd= (one per line, repeatable)
    local f=$1
    grep -E '^(linux|initrd)[[:space:]]+' -- "$f" 2>/dev/null || true
}

replay_from_yaml() {
    # replay_from_yaml <eventlog.yaml>: prints "PCR <n> <64hex> events <count>"
    # Replay is over sha256 digests in listed order; PCRs 17-22 init to 0xff*32, others 0x00*32.
    python3 -c '
import hashlib, re, sys
text = open(sys.argv[1]).read()
pcrs = {i: (bytes([255])*32 if 17 <= i <= 22 else bytes(32)) for i in range(24)}
counts = {}
cur = None
pending_alg = None
skip_event = False
errors = 0
for line in text.splitlines():
    m = re.match(r"\s*PCRIndex:\s*(\d+)\s*$", line)
    if m:
        cur = int(m.group(1)); pending_alg = None; skip_event = False; continue
    m = re.match(r"\s*EventType:\s*(\S+)\s*$", line)
    if m:
        skip_event = (m.group(1) == "EV_NO_ACTION"); continue
    m = re.match(r"\s*-?\s*AlgorithmId:\s*(\S+)\s*$", line)
    if m:
        pending_alg = m.group(1); continue
    m = re.match(r"\s*Digest:\s*\"([0-9a-fA-F]*)\"\s*$", line)
    if m and cur is not None and pending_alg == "sha256" and not skip_event:
        d = m.group(1)
        if len(d) != 64:
            errors += 1
        else:
            pcrs[cur] = hashlib.sha256(pcrs[cur] + bytes.fromhex(d)).digest()
            counts[cur] = counts.get(cur, 0) + 1
        pending_alg = None
if errors or sum(counts.values()) == 0:
    print(f"replay-error: malformed digests={errors} sha256_events={sum(counts.values())}", file=sys.stderr)
    sys.exit(1)
for i in range(24):
    print("PCR %2d %s events %d" % (i, pcrs[i].hex().upper(), counts.get(i, 0)))
' "$1"
}

validate_pcr_file() {
    # Reused Gate 7 validator: exact sha256 bank, PCRs {0..16,23}, 64-hex digests.
    gawk '
        /^ *sha256:/ { bank=1; next }
        /^$/ { next }
        {
            if (!match($0, /^ *([0-9]+) *: *0x([0-9A-Fa-f]+) *$/, m)) { bad=1; next }
            if (length(m[2]) != 64) bad=1
            seen[m[1]]++
            n++
        }
        END {
            if (!bank || bad || n != 18) exit 1
            c=0; for (k in seen) { c++; if (seen[k] != 1) exit 1 }
            if (c != 18) exit 1
            for (i=0; i<=16; i++) if (!(i in seen)) exit 1
            if (!(23 in seen)) exit 1
            exit 0
        }' "$1" >/dev/null 2>&1
}

TMPD=$(mktemp -d "${TMPDIR:-/tmp}/diag-passwordless.XXXXXXXX") \
    || { echo "FAILED: cannot create temp dir" >&2; exit 1; }
echo "temp evidence dir: $TMPD (operator: review contents; not auto-deleted)"

echo "===== identity / boot (read-only)"
printf 'boot_id: '; cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unavailable
printf 'cmdline: '; cat /proc/cmdline 2>/dev/null || echo unavailable
echo
bootctl_out=$(run_sudo bootctl status --no-pager 2>&1) || bootctl_out="bootctl-failed"
printf '%s\n' "$bootctl_out" | sed -n '1,45p'
selected_entry=$(printf '%s\n' "$bootctl_out" | awk -F': ' '/^[[:space:]]*(LoaderEntrySelected|Current Entry):/{v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v; exit}')
echo "LoaderEntrySelected: ${selected_entry:-NOT-REPORTED}"
echo "--- EFI variable presence (dbx family; sizes + sha256 only, no values):"
run_sudo sh -c '
    for v in SecureBoot SetupMode PK KEK db dbx dbxDefault; do
        found=0
        for f in /sys/firmware/efi/efivars/${v}-*; do
            [ -f "$f" ] || continue
            found=1
            printf "%s size=%s sha256=" "$v" "$(stat -c %s "$f")"
            sha256sum -- "$f" | awk "{print \$1}"
        done
        [ "$found" -eq 1 ] || echo "${v}: ABSENT"
    done
' 2>&1 | head -20
echo "NOTE: dbxDefault presence does not by itself prove firmware enforcement when dbx is absent (B3, unverified); a revoked-binary boot test would be required and is NOT performed here."
echo "--- EFI variable presence (dbx family; sizes + sha256 only, no values beyond presence):"
run_sudo sh -c '
    for v in SecureBoot SetupMode PK KEK db dbx dbxDefault; do
        found=0
        for f in /sys/firmware/efi/efivars/${v}-*; do
            [ -f "$f" ] || continue
            found=1
            printf "%s size=%s sha256=" "$v" "$(stat -c %s "$f")"
            sha256sum -- "$f" | awk "{print \$1}"
        done
        [ "$found" -eq 1 ] || echo "${v}: ABSENT"
    done
' 2>&1 | head -20
echo "NOTE: dbxDefault presence does not by itself prove firmware enforcement when dbx is absent (B3 unverified); a revoked-binary boot test would be required and is NOT performed here."
echo "--- efibootmgr:"
run_sudo efibootmgr 2>&1 | head -15
echo "--- loader fingerprints (per-file, fail-closed):"
run_sudo sh -c '
    set -eu
    test -f /boot/loader/loader.conf
    sha256sum -- /boot/loader/loader.conf
    for f in /boot/loader/entries/*.conf; do test -f "$f"; sha256sum -- "$f"; done
' 2>&1 | head -40
echo "--- device identities:"
lsblk -nro NAME,UUID,PARTUUID,FSTYPE /dev/nvme0n1 2>/dev/null || true
findmnt -nro SOURCE,OPTIONS / 2>/dev/null || true
esp_now=$(lsblk -nro PARTUUID /dev/nvme0n1p1 2>/dev/null | head -n 1)
btrfs_now=$(findmnt -nro UUID / 2>/dev/null | head -n 1)
[ "$esp_now" = "$EXPECTED_ESP_PARTUUID" ] && echo "ESP PARTUUID matches record" || echo "WARNING: ESP PARTUUID differs from record ($esp_now)"
[ "$btrfs_now" = "$EXPECTED_BTRFS_UUID" ] && echo "root Btrfs UUID matches record" || echo "WARNING: root Btrfs UUID differs from record ($btrfs_now)"

echo "===== production LUKS2 metadata (JSON, allowlisted summary)"
luks_uuid=$(run_sudo cryptsetup luksUUID -- "$PROD_LUKS" 2>/dev/null) || luks_uuid="READ-FAILED"
echo "LUKS UUID: $luks_uuid (expected $EXPECTED_LUKS_UUID)"
luks_json=$(run_sudo cryptsetup luksDump --dump-json-metadata "$PROD_LUKS" 2>/dev/null) \
    || fail "cannot read LUKS JSON metadata"
printf '%s' "$luks_json" | parse_luks_metadata || fail "LUKS metadata parse failed"
echo "--- token 1 presence/suitability for explicit token test:"
printf '%s' "$luks_json" | python3 -c '
import json, sys
meta = json.load(sys.stdin)
tok = meta.get("tokens", {}).get("1")
if not tok:
    print("token1: ABSENT")
elif tok.get("type") == "systemd-tpm2":
    print("token1: present type=systemd-tpm2 keyslots=%s" % tok.get("keyslots"))
else:
    print("token1: present type=%s (not systemd-tpm2; skip)" % tok.get("type"))
'
echo "--- systemd-cryptenroll TPM2 device list:"
run_sudo systemd-cryptenroll --tpm2-device=list "$PROD_LUKS" 2>&1 | head -20
echo "--- systemd-cryptenroll device query (slot/token/PCR summary):"
run_sudo systemd-cryptenroll "$PROD_LUKS" 2>&1 | head -80

echo "===== token-only test explicitly --token-id 1 (no activation)"
token1_type=$(printf '%s' "$luks_json" | python3 -c '
import json, sys
print(json.load(sys.stdin).get("tokens", {}).get("1", {}).get("type", ""))
')
if [ "$token1_type" = "systemd-tpm2" ]; then
    echo "command: cryptsetup open --test-passphrase --token-only --token-id 1 $PROD_LUKS"
    token_rc=0
    token_out=$(run_sudo cryptsetup open --test-passphrase --token-only --token-id 1 "$PROD_LUKS" 2>&1) || token_rc=$?
    printf '%s\n' "$token_out"
    echo "token-id-1 test exit: $token_rc"
else
    echo "SKIP: token 1 absent or not systemd-tpm2 (generic token search intentionally NOT run)"
fi

echo "===== active loader entry + initramfs inspection"
if [ -n "$selected_entry" ] && run_sudo test -f "/boot/loader/entries/$selected_entry"; then
    echo "--- selected entry file: /boot/loader/entries/$selected_entry"
    run_sudo cat -- "/boot/loader/entries/$selected_entry" 2>&1 | head -20
    entry_text=$(run_sudo cat -- "/boot/loader/entries/$selected_entry" 2>/dev/null) || entry_text=""
    printf '%s' "$entry_text" > "$TMPD/active-entry.txt"
    chmod 644 "$TMPD/active-entry.txt" 2>/dev/null || true
    echo "--- parsed linux/initrd directives:"
    parse_loader_entry "$TMPD/active-entry.txt" || true
    initrd_rel=$(printf '%s\n' "$entry_text" | awk '$1=="initrd"{print $2; exit}')
    initrd_rel=${initrd_rel#/}
    if [ -n "$initrd_rel" ] && run_sudo test -f "/boot/$initrd_rel"; then
        echo "--- lsinitcpio relevant contents of /boot/$initrd_rel:"
        run_sudo lsinitcpio "/boot/$initrd_rel" > "$TMPD/initramfs-listing.txt" 2>&1 \
            || echo "lsinitcpio listing failed"
        grep -iE 'cryptsetup|sd-encrypt|encrypt|tpm2|fido2|pkcs11|libcryptsetup' "$TMPD/initramfs-listing.txt" 2>/dev/null | head -60 || true
        for cand in etc/crypttab hooks/encrypt usr/lib/initcpio/hooks/encrypt usr/lib/initcpio/install/encrypt; do
            if grep -Fxq "$cand" "$TMPD/initramfs-listing.txt" 2>/dev/null; then
                echo "--- extracted $cand from initramfs:"
                run_sudo sh -c 'cd "$1" && lsinitcpio -x "$2" "$3" >/dev/null 2>&1' _ "$TMPD" "/boot/$initrd_rel" "$cand" \
                    && run_sudo cat -- "$TMPD/$cand" 2>&1 | head -60 || echo "extract failed for $cand"
            else
                echo "present in initramfs: $cand -> NO"
            fi
        done
    else
        echo "WARNING: initrd file from selected entry not readable at /boot/$initrd_rel"
    fi
else
    echo "WARNING: LoaderEntrySelected unavailable or entry unreadable; active entry NOT verified"
    run_sudo ls -l /boot/loader/entries/ 2>&1 | head -20
fi
echo "--- effective mkinitcpio HOOKS (main + drop-ins, with filenames):"
run_sudo grep -HnE '^[[:space:]]*HOOKS' /etc/mkinitcpio.conf /etc/mkinitcpio.d/*.conf 2>&1 | head -20
echo "--- host /etc/crypttab:"
run_sudo cat /etc/crypttab 2>&1 | head -5

echo "===== PCRs current (validated) vs event-log replay"
pcr_out=$(run_sudo tpm2_pcrread -T device:/dev/tpmrm0 sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,23 2>/dev/null) \
    || pcr_out=""
if [ -n "$pcr_out" ]; then
    save_text "$TMPD/pcr-current.txt" "$pcr_out"
    run_sudo chmod 644 -- "$TMPD/pcr-current.txt" || echo "WARNING: cannot chmod PCR capture for comparison"
else echo "WARNING: tpm2_pcrread failed/empty"; fi
if run_sudo test -s "$TMPD/pcr-current.txt"; then
    if validate_pcr_file "$TMPD/pcr-current.txt"; then echo "current PCR file format: VALID (18 PCRs, 64-hex)"; else echo "WARNING: current PCR file format invalid"; fi
    cat "$TMPD/pcr-current.txt" 2>/dev/null | head -25
fi
run_sudo cat /sys/kernel/security/tpm0/binary_bios_measurements > "$TMPD/eventlog.bin" 2>/dev/null \
    || echo "WARNING: cannot copy event log"
if run_sudo test -s "$TMPD/eventlog.bin"; then
    run_sudo tpm2_eventlog "$TMPD/eventlog.bin" > "$TMPD/eventlog.yaml" 2>"$TMPD/eventlog.err" \
        && echo "tpm2_eventlog parse: OK" || { echo "tpm2_eventlog parse: FAILED"; cat "$TMPD/eventlog.err"; }
    if run_sudo test -s "$TMPD/eventlog.yaml"; then
        echo "--- replay (from tpm2_eventlog YAML sha256 digests):"
        replay_from_yaml "$TMPD/eventlog.yaml" | tee "$TMPD/replay.txt"
        echo "--- live vs replay comparison:"
        python3 - "$TMPD/pcr-current.txt" "$TMPD/replay.txt" <<'PYEOF'
import re, sys
cur = {}
for line in open(sys.argv[1]):
    m = re.match(r"\s*(\d+)\s*:\s*0x([0-9A-Fa-f]{64})", line)
    if m: cur[int(m.group(1))] = m.group(2).upper()
rep = {}
for line in open(sys.argv[2]):
    m = re.match(r"PCR\s*(\d+)\s+([0-9A-F]{64})\s+events\s+(\d+)", line)
    if m: rep[int(m.group(1))] = (m.group(2), int(m.group(3)))
for i in range(24):
    if i in rep and i in cur:
        init = ("FF"*32 if 17 <= i <= 22 else "00"*32)
        if rep[i][1] == 0 and cur[i] != init:
            print(f"PCR {i:2d} live-only (no firmware-log events) events=0")
        else:
            print(f"PCR {i:2d} {'MATCH' if rep[i][0]==cur[i] else 'MISMATCH'} events={rep[i][1]}")
    elif i in rep:
        print(f"PCR {i:2d} replay-only events={rep[i][1]}")
    elif i in cur:
        print(f"PCR {i:2d} live-only (no firmware-log events; e.g. OS-extended)")
PYEOF
    fi
fi
echo "note: PCR 0 mismatch (if shown) reflects CRTM/locality replay nuance not modeled here; token-relevant PCRs 4,7,9,12 are compared directly above. PCR 10 live-only is expected (OS-extended after firmware log)."

echo "===== previous-boot journal cryptsetup evidence"
for b in -1 -2 -3; do
    echo "--- boot $b:"
    run_sudo journalctl -b "$b" --no-pager 2>&1 \
        | grep -iE 'cryptsetup|failed to unlock|tpm2.token|enter passphrase|unlocking.*fail|password.*incorrect' \
        | grep -viE 'libcryptsetup|listening on|credential|enrollment service|sudo\[' | head -20
    echo "(end boot $b)"
done

echo "===== enrollment/update history + backup inventory"
grep -E 'upgraded (systemd|linux|mkinitcpio)' /var/log/pacman.log 2>/dev/null | tail -10 || echo unavailable
run_sudo sh -c 'ls -la /root/boot-migration-backup/ 2>/dev/null | head -15' 2>&1
echo "--- backup header (2026-12-06 snapshot) structure vs current (summary only):"
if run_sudo test -f /root/boot-migration-backup/luks-header.img; then
    run_sudo stat -c 'backup mtime=%y size=%s %n' /root/boot-migration-backup/luks-header.img 2>&1
    if run_sudo test -f /root/boot-migration-backup/cmdline.before-tpm; then
        cur_cmd_sha=$(sha256sum -- /proc/cmdline 2>/dev/null | awk '{print $1}')
        bak_cmd_sha=$(run_sudo sha256sum -- /root/boot-migration-backup/cmdline.before-tpm 2>/dev/null | awk '{print $1}')
        if [ -n "$cur_cmd_sha" ] && [ "$cur_cmd_sha" = "$bak_cmd_sha" ]; then
            echo "cmdline.before-tpm: IDENTICAL sha256 to current /proc/cmdline (PCR12 cmdline unchanged since backup)"
        else
            echo "cmdline.before-tpm: DIFFERS from current cmdline (cur=$cur_cmd_sha backup=$bak_cmd_sha) - PCR12 may have drifted at/after backup"
        fi
    fi
    run_sudo cryptsetup luksDump --dump-json-metadata --header-backup-file /root/boot-migration-backup/luks-header.img "$PROD_LUKS" 2>/dev/null \
        | parse_luks_metadata \
        || echo "backup header JSON dump failed (option/form may differ; structure comparison unavailable)"
    echo "NOTE: backup header is a historical snapshot at its mtime; if its token/keyslot structure differs from current, it is NOT a current rollback backup."
else
    echo "no luks-header.img in /root/boot-migration-backup"
fi

echo "===== done (read-only; no changes made)"
