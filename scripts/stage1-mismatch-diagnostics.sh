#!/usr/bin/env bash
# Stage 1 calibration mismatch diagnostics (READ-ONLY).
#
# Run as root on the physical host, ideally still inside the
# calibration boot whose PCRs mismatched the prediction:
#   sudo bash scripts/stage1-mismatch-diagnostics.sh
#
# Copies (never moves/modifies) the Stage 1 evidence into
# DIAG_OUT (default /tmp/opencode/stage1-diag) with world-readable
# permissions for offline analysis, captures live PCRs, bootctl
# state, loader/credential inventories and journal PCR lines, and
# prints UKI section digests + signing-cert fingerprints.
# It writes nothing to the ESP, firmware variables, Secure Boot
# keys, TPM objects, LUKS, boot defaults, or /var/lib/omafaze-stage1.
# It does not reboot or clean up calibration artifacts.
set -Eeuo pipefail
umask 022

[[ $EUID -eq 0 ]] || { echo "FAILED: must run as root (reads /var/lib/omafaze-stage1, TPM PCRs, journal)" >&2; exit 1; }

STAGE1_DIR="${STAGE1_DIR:-/var/lib/omafaze-stage1}"
DIAG_OUT="${DIAG_OUT:-/tmp/opencode/stage1-diag}"
mkdir -p -- "$DIAG_OUT"
chmod 0755 "$DIAG_OUT"

ts=$(date +%Y%m%d%H%M%S)
OUT="$DIAG_OUT/$ts"
mkdir -p -- "$OUT/evidence" "$OUT/observed"
chmod 0755 "$OUT" "$OUT/evidence" "$OUT/observed"

echo "== copying Stage 1 evidence (read-only) =="
for f in eventlog.yaml prediction.txt calibration-manifest.txt staged-manifest.txt candidate.efi cmdline.txt; do
    if [[ -f $STAGE1_DIR/$f ]]; then
        cp -a -- "$STAGE1_DIR/$f" "$OUT/evidence/$f"
        echo "copied evidence/$f"
    else
        echo "absent evidence/$f"
    fi
done
if [[ -d $STAGE1_DIR/observed ]]; then
    cp -a -- "$STAGE1_DIR/observed/." "$OUT/observed/"
    echo "copied observed/"
else
    echo "absent observed/"
fi
chmod -R a+rX "$OUT"
sha256sum -- "$OUT/evidence/"* "$OUT/observed/"* > "$OUT/SHA256SUMS.txt" 2>/dev/null || true

echo "== live PCRs =="
{
    echo "date: $(date -Is)"
    echo "boot_id: $(cat /proc/sys/kernel/random/boot_id)"
    echo "cmdline: $(cat /proc/cmdline)"
    tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23 2>&1 || true
} | tee "$OUT/live-pcrs.txt"

echo "== post-boot event log (YAML) =="
tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements > "$OUT/eventlog-post.yaml" 2>"$OUT/eventlog-post.err" || echo "eventlog-post capture FAILED (see .err)"
chmod a+r "$OUT/eventlog-post.yaml" 2>/dev/null || true

echo "== bootctl state =="
{
    bootctl status --no-pager 2>&1 || true
    echo ---
    bootctl list --no-pager 2>&1 || true
} > "$OUT/bootctl.txt" 2>&1
grep -E "Current Entry|Default Entry|LoaderEntrySelected|BootNext" "$OUT/bootctl.txt" | head -10 || true

echo "== loader configuration (read-only) =="
{
    echo "--- /boot/loader/loader.conf"
    cat /boot/loader/loader.conf 2>&1 || true
    echo "--- calibration entry"
    cat /boot/loader/entries/omafaze-calibration.conf 2>&1 || true
    echo "--- loader entries listing"
    ls -la /boot/loader/entries/ 2>&1 || true
    echo "--- credentials listing + hashes"
    ls -la /boot/loader/credentials/ 2>&1 || true
    sha256sum /boot/loader/credentials/* 2>/dev/null || true
    echo "--- EFI/Linux listing (names/sizes)"
    ls -la /boot/EFI/Linux/ 2>&1 | head -40 || true
} > "$OUT/loader.txt" 2>&1
chmod a+r "$OUT/loader.txt"

echo "== journal PCR/credential lines (this boot) =="
journalctl --no-pager -b -o short-iso 2>/dev/null | grep -iE "pcrphase|tpm2|credential|measure" | head -120 > "$OUT/journal-pcr.txt" || true
systemd-creds list 2>/dev/null > "$OUT/systemd-creds-list.txt" || echo "systemd-creds list unavailable" > "$OUT/systemd-creds-list.txt"
chmod a+r "$OUT/journal-pcr.txt" "$OUT/systemd-creds-list.txt" 2>/dev/null || true

echo "== UKI sections =="
python3 - "$OUT/evidence/candidate.efi" > "$OUT/uki-sections.txt" 2>&1 <<'PY' || echo "UKI section analysis failed (see uki-sections.txt)"
import hashlib, struct, sys
path = sys.argv[1]
try:
    data = open(path, "rb").read()
except OSError as e:
    print(f"cannot read candidate: {e}"); sys.exit(0)
pe = struct.unpack_from("<I", data, 0x3C)[0]
coff = pe + 4
nsec = struct.unpack_from("<H", data, coff + 2)[0]
optsize = struct.unpack_from("<H", data, coff + 16)[0]
secoff = coff + 20 + optsize
print(f"file_size={len(data)} sha256={hashlib.sha256(data).hexdigest()}")
for i in range(nsec):
    off = secoff + i * 40
    name = data[off:off+8].rstrip(b"\0").decode(errors="replace")
    vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
    payload = data[rawptr:rawptr + (vsize if vsize else rawsize)]
    print(f"section={name} vsize={vsize} rawsz={rawsize} rawptr={rawptr} payload_sha256={hashlib.sha256(payload).hexdigest()}")
PY
chmod a+r "$OUT/uki-sections.txt" 2>/dev/null || true
cat "$OUT/uki-sections.txt" | head -25

echo "== signing certificates =="
{
    for cert in /var/lib/sbctl/keys/db/db.pem /var/lib/omarchy/boot/keys/db.crt; do
        if [[ -f $cert ]]; then
            echo "--- $cert"
            openssl x509 -in "$cert" -noout -subject -issuer -fingerprint -sha256 2>&1 || true
            openssl x509 -in "$cert" -outform DER 2>/dev/null | sha256sum || true
        fi
    done
    echo "--- sbctl keys dir"
    ls -la /var/lib/sbctl/keys/db/ 2>&1 || true
    echo "--- omarchy keys dir"
    ls -la /var/lib/omarchy/boot/keys/ 2>&1 || true
} > "$OUT/certs.txt" 2>&1
chmod a+r "$OUT/certs.txt"
cat "$OUT/certs.txt"

echo "== firmware db/dbx variables presence =="
{
    for v in SecureBoot SetupMode PK KEK db dbx dbxDefault; do
        for f in /sys/firmware/efi/efivars/${v}-*; do
            [[ -f $f ]] || continue
            printf '%s size=' "$v"
            stat -c %s "$f"
            sha256sum -- "$f"
        done
    done
} > "$OUT/efivars.txt" 2>&1
chmod a+r "$OUT/efivars.txt"

echo "DIAG_OUT=$OUT"
echo "Send the operator/agent: $OUT (whole directory) for offline replay analysis."
