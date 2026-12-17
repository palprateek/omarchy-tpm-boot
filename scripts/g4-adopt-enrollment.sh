#!/usr/bin/env bash
# Adopt a verified historical enrollment bundle into canonical integration
# storage (/var/lib/omafaze-disk/enrollment, /etc/omafaze-disk/cmdline and
# the enrolled marker). G3 preparation staged these files only inside its
# sandbox, so a physically deployed host can be fully enrolled at the TPM
# while the integration registration is absent. This script closes that
# gap without re-enrollment: it proves the bundle is the one embedded in
# the finalized production UKI, then publishes canonical copies and the
# marker last. Idempotent and crash-resumable; consumes no NV debits.
#
#   sudo env OMAFAZE_G4_ADOPT_ENROLLMENT=YES-ADOPT-EXISTING-ENROLLMENT \
#     BUNDLE=/var/lib/omafaze-g3-enroll-<ts>/enrollment-bundle \
#     PRODUCTION_UKI=/boot/EFI/Linux/omafaze-<manifest>.efi \
#     EXPECTED_MANIFEST_SHA256=<finalized UKI sha256> \
#     EXPECTED_LUKS_UUID=<luks uuid> \
#     EXPECTED_ENROLLMENT_DIGEST=<receipt enrollment_bundle_sha256s> \
#     bash scripts/g4-adopt-enrollment.sh
#
# Requires omafaze-disk >= 0.1.0-3 (verify-enrollment) already installed.
set -euo pipefail
umask 077

die() { echo "Refusing enrollment adoption: $*" >&2; exit 1; }
[[ $EUID == 0 ]] || die "must run as root"
[[ ${OMAFAZE_G4_ADOPT_ENROLLMENT:-} == "YES-ADOPT-EXISTING-ENROLLMENT" ]] ||
    die "explicit gate OMAFAZE_G4_ADOPT_ENROLLMENT=YES-ADOPT-EXISTING-ENROLLMENT required"

BUNDLE="${BUNDLE:-}"
UKI="${PRODUCTION_UKI:-}"
MANIFEST="${EXPECTED_MANIFEST_SHA256:-}"
UUID="${EXPECTED_LUKS_UUID:-}"
DIGEST_EXPECTED="${EXPECTED_ENROLLMENT_DIGEST:-}"
STATE="${OMAFAZE_STATE_DIR:-/var/lib/omafaze-disk}"
ETC_DIR="${OMAFAZE_ETC_DIR:-/etc/omafaze-disk}"
BOOT_DIR="${OMAFAZE_BOOT_DIR:-/boot}"
DISK_BIN="${OMAFAZE_DISK_BIN:-/usr/bin/omafaze-disk}"
ENROLLMENT_DIR="$STATE/enrollment"
ISSUER_DIR="$STATE/issuer"
PENDING_DIR="$STATE/pending-candidate"

[[ -n $BUNDLE && -d $BUNDLE ]] || die "BUNDLE must name the historical enrollment bundle directory"
[[ -n $UKI && -s $UKI ]] || die "PRODUCTION_UKI must name the finalized production UKI"
[[ $MANIFEST =~ ^[0-9a-f]{64}$ ]] || die "EXPECTED_MANIFEST_SHA256 must be a lowercase SHA-256"
[[ $UUID =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
    die "EXPECTED_LUKS_UUID must be a canonical LUKS UUID"
[[ -x $DISK_BIN ]] || die "installed omafaze-disk not found at $DISK_BIN (install the qualified package first)"
"$DISK_BIN" --help 2>/dev/null | grep -q 'verify-enrollment' ||
    die "installed omafaze-disk lacks verify-enrollment (install omafaze-disk-integration 0.1.0-3 first)"

# Serialize with omafaze-omarchy-sync; refuse during an active rollout.
exec 9>/run/omafaze-omarchy-sync.lock
flock -x 9
[[ ! -e $STATE/active/phase.json && ! -e $STATE/active/intent.json ]] ||
    die "active rollout present; adoption is an idle-state operation"

for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    [[ -f $BUNDLE/$f && ! -L $BUNDLE/$f && -s $BUNDLE/$f ]] ||
        die "historical bundle file missing/empty/not regular: $BUNDLE/$f"
done
[[ $(sha256sum -- "$UKI" | cut -d' ' -f1) == "$MANIFEST" ]] ||
    die "production UKI hash differs from EXPECTED_MANIFEST_SHA256"

digest=$(cd -- "$BUNDLE" && sha256sum -- enrollment.json signer.pub sealed.pub sealed.priv | sha256sum | cut -d' ' -f1)
if [[ -n $DIGEST_EXPECTED ]]; then
    [[ $DIGEST_EXPECTED =~ ^[0-9a-f]{64}$ ]] || die "EXPECTED_ENROLLMENT_DIGEST malformed"
    [[ $digest == "$DIGEST_EXPECTED" ]] ||
        die "bundle digest $digest != expected receipt digest $DIGEST_EXPECTED"
fi
if [[ -s $PENDING_DIR/generation-receipt.json ]]; then
    python3 - "$PENDING_DIR/generation-receipt.json" "$MANIFEST" "$digest" <<'PY' ||
import json, re, sys
receipt = json.load(open(sys.argv[1]))
if receipt.get("candidate_manifest_sha256") != sys.argv[2]:
    sys.exit("pending receipt manifest differs from the finalized UKI")
recorded = receipt.get("enrollment_bundle_sha256s", "")
if re.fullmatch(r"[0-9a-f]{64}", recorded or "") and recorded != sys.argv[3]:
    sys.exit("pending receipt enrollment digest differs from the bundle digest")
print("receipt binding: manifest ok, enrollment digest", recorded or "absent")
PY
        die "canonical pending receipt does not bind this enrollment"
fi

# Cryptographic identity: schema/sealed policy plus byte-equality with the
# enrollment embedded in the finalized production UKI.
"$DISK_BIN" verify-enrollment --directory "$BUNDLE" --predecessor-uki "$UKI" >/dev/null ||
    die "historical bundle fails verify-enrollment against the finalized UKI"
echo "bundle verified against finalized UKI (embedded enrollment equal)"

# Cross-bind embedded enrollment metadata to the live issuer enrollment and
# the expected LUKS root / policy domain.
python3 - "$BUNDLE/enrollment.json" "$ISSUER_DIR/issuer-enrollment.json" "$UUID" <<'PY' ||
import hashlib, json, sys
enrollment = json.load(open(sys.argv[1]))
issuer = json.load(open(sys.argv[2]))
uuid_hex = sys.argv[3].replace("-", "")
def b(value):
    return bytes(value)
if b(enrollment["root_uuid"]).hex() != uuid_hex:
    sys.exit("enrollment root UUID differs from EXPECTED_LUKS_UUID")
authorities = issuer["authorities"]
if b(enrollment["signer_name"]) != b(authorities["approval_signer"]):
    sys.exit("enrollment signer differs from issuer approval signer")
if b(enrollment["policy_ref"]) != b(authorities["unseal_policy_ref"]):
    sys.exit("enrollment policy ref differs from issuer authorities")
if enrollment["nv_index"] != issuer["anchor"]["index"]:
    sys.exit("enrollment NV index differs from issuer anchor index")
if b(enrollment["nv_auth_policy"]) != b(issuer["anchor"]["authorization_policy"]):
    sys.exit("enrollment NV auth policy differs from issuer anchor policy")
prod = hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()
disp = hashlib.sha256(b"omafaze-disk/disposable/unseal-policy/v1").digest()
ref = b(enrollment["policy_ref"])
domain = "production" if ref == prod else "disposable" if ref == disp else None
if domain is None:
    sys.exit("enrollment policy ref matches neither known policy domain")
print(f"issuer/root/policy-domain binding ok (domain: {domain})")
PY
    die "enrollment does not bind to the live issuer enrollment or LUKS root"

work=$(mktemp -d "$STATE/.adopt.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
chmod 0700 "$work"

# Derive canonical cmdline from the signed .cmdline section of the
# finalized UKI (never from mutable configuration), validate every token
# rule prepare-candidate enforces, and bind omafaze.esp to the real ESP.
objcopy --dump-section ".cmdline=$work/cmdline.raw" "$UKI" "$work/pe-copy" >/dev/null 2>&1 ||
    die "cannot extract .cmdline from the production UKI"
esp_partuuid=$(python3 - "$BOOT_DIR" <<'PY'
import subprocess, sys
from pathlib import Path
target = sys.argv[1]
fstype = subprocess.run(["findmnt", "-n", "-o", "FSTYPE", "--target", target],
                        capture_output=True, text=True).stdout.strip()
src = subprocess.run(["findmnt", "-n", "-o", "SOURCE", "--target", target],
                     capture_output=True, text=True).stdout.strip()
if fstype == "vfat" and src.startswith("/dev/"):
    uevent = Path(f"/sys/class/block/{src.rsplit('/', 1)[-1]}/uevent")
    if uevent.is_file():
        for line in uevent.read_text().splitlines():
            if line.startswith("PARTUUID="):
                print(line.split("=", 1)[1])
                raise SystemExit
PY
) || esp_partuuid=""
python3 - "$work/cmdline.raw" "$work/cmdline" "$UUID" "$esp_partuuid" "$BOOT_DIR" <<'PY' ||
import re, sys
from pathlib import Path
raw = Path(sys.argv[1]).read_bytes().rstrip(b"\0")
text = raw.decode("utf-8").strip()
out_path = Path(sys.argv[2])
uuid, esp_uuid, boot_dir = sys.argv[3], sys.argv[4], Path(sys.argv[5])
if '"' in text:
    sys.exit("signed cmdline contains a quoted token")
tokens = text.split()
def values(prefix):
    return [t[len(prefix):] for t in tokens if t.startswith(prefix)]
unlock = values("omafaze.unlock=")
if unlock != ["1"]:
    sys.exit(f"omafaze.unlock must appear exactly once as 1 (found {unlock})")
esp = values("omafaze.esp=")
if len(esp) != 1 or not re.fullmatch(r"PARTUUID=[0-9a-fA-F-]{36}", esp[0]):
    sys.exit(f"omafaze.esp must appear exactly once as PARTUUID (found {esp})")
if esp_uuid and esp[0] != f"PARTUUID={esp_uuid}":
    sys.exit(f"signed cmdline ESP {esp[0]} does not bind the mounted ESP PARTUUID={esp_uuid}")
if not any(t.startswith(f"cryptdevice=UUID={uuid}:") for t in tokens):
    sys.exit("signed cmdline does not pin the expected LUKS UUID")
rootflags = values("rootflags=")
if len(rootflags) != 1 or not re.search(r"(^|,)subvol=(/@|@)(,|$)", rootflags[0]):
    sys.exit("signed cmdline must carry exactly one rootflags with subvol=@")
for bad in ("omarchy.restore=", "subvolid="):
    if any(t.startswith(bad) for t in tokens):
        sys.exit(f"signed cmdline contains forbidden {bad} token")
if any(t.startswith("subvol=") for t in tokens):
    sys.exit("signed cmdline contains a standalone subvol selector")
fallback = values("omafaze.fallback=")
if len(fallback) != 1:
    sys.exit(f"omafaze.fallback must appear exactly once (found {fallback})")
entry = fallback[0]
if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.(efi|conf)", entry) or ".." in entry:
    sys.exit(f"fallback entry id malformed: {entry}")
candidate_path = boot_dir / ("EFI/Linux" if entry.endswith(".efi") else "loader/entries") / entry
if not candidate_path.is_file():
    sys.exit(f"fallback entry not present on ESP: {candidate_path}")
out_path.write_text(text + "\n")
print(f"signed cmdline validated (fallback={entry}, esp={esp[0]})")
PY
    die "signed production cmdline failed validation"

# Stage canonical enrollment copies; check every conflict before publishing
# anything. Existing identical files are accepted (resume), differing
# files refuse.
mkdir -p -- "$ENROLLMENT_DIR" "$ETC_DIR"
chmod 0700 "$ENROLLMENT_DIR"
for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    install -m 0600 -- "$BUNDLE/$f" "$work/$f"
    sync "$work/$f"
    if [[ -e $ENROLLMENT_DIR/$f ]]; then
        [[ -f $ENROLLMENT_DIR/$f && ! -L $ENROLLMENT_DIR/$f ]] ||
            die "canonical enrollment path is not a regular file: $ENROLLMENT_DIR/$f"
        cmp -s -- "$work/$f" "$ENROLLMENT_DIR/$f" ||
            die "canonical enrollment conflicts with verified bundle: $f (refusing to overwrite)"
    fi
done
if [[ -e $ETC_DIR/cmdline ]]; then
    cmp -s -- "$work/cmdline" "$ETC_DIR/cmdline" ||
        die "existing $ETC_DIR/cmdline conflicts with the signed production cmdline (refusing to overwrite)"
fi

# Publish enrollment files, then cmdline, then the marker last (existence
# is the enrollment signal for the scriptlet, prep gate and install hook).
for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    if [[ -e $ENROLLMENT_DIR/$f ]]; then
        echo "already adopted: $f"
    else
        mv -f -- "$work/$f" "$ENROLLMENT_DIR/$f"
        sync "$ENROLLMENT_DIR/$f" "$ENROLLMENT_DIR"
        echo "adopted: $f"
    fi
done
if [[ -e $ETC_DIR/cmdline ]]; then
    echo "already adopted: cmdline"
else
    install -m 0600 -- "$work/cmdline" "$ETC_DIR/.cmdline.tmp.$$"
    sync "$ETC_DIR/.cmdline.tmp.$$"
    mv -f -- "$ETC_DIR/.cmdline.tmp.$$" "$ETC_DIR/cmdline"
    sync "$ETC_DIR/cmdline" "$ETC_DIR"
    echo "adopted: cmdline"
fi
if [[ -e $ETC_DIR/enrolled ]]; then
    [[ -f $ETC_DIR/enrolled ]] || die "enrolled marker path is not a regular file"
    echo "already adopted: enrolled marker"
else
    install -m 0644 /dev/null "$ETC_DIR/.enrolled.tmp.$$"
    sync "$ETC_DIR/.enrolled.tmp.$$"
    mv -f -- "$ETC_DIR/.enrolled.tmp.$$" "$ETC_DIR/enrolled"
    sync "$ETC_DIR/enrolled" "$ETC_DIR"
    echo "adopted: enrolled marker"
fi

# Post-publish verification against canonical storage.
"$DISK_BIN" verify-enrollment --directory "$ENROLLMENT_DIR" --predecessor-uki "$UKI" >/dev/null ||
    die "canonical enrollment failed post-publish verification"
canonical_digest=$(cd -- "$ENROLLMENT_DIR" && sha256sum -- enrollment.json signer.pub sealed.pub sealed.priv | sha256sum | cut -d' ' -f1)
[[ $canonical_digest == "$digest" ]] || die "canonical digest differs from verified bundle digest"
echo "G4_ENROLLMENT_ADOPTED digest=$canonical_digest"
echo "NOTE: candidate preparation remains available only after the Type #2 recovery checkpoint; this adoption preserves the signed Type #1 fallback identity unchanged."
