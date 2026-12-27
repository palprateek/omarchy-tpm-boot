#!/usr/bin/env bash
# G3 production candidate preparation (writes only OUT_DIR; the
# physical /etc is never written -- sync runs sandboxed, below).
#
# Runs the shipped omafaze-omarchy-sync prepare-candidate in the
# Insyde profile to build the production candidate UKI with the
# real enrollment bundle embedded, using:
#   - baseline event log: the captured Type #1 return-boot log
#     (NOT the current recovery-boot log) via OMAFAZE_EVENTLOG_BIN
#   - pinned release omafaze-disk binary (hash-verified copy;
#     sync's hardcoded /usr/bin path is redirected to the copy
#     in a staged copy of the sync script -- shipped logic is
#     otherwise verbatim)
#   - ESLs derived from live efivars into the prep state dir
#   - enrollment bundle from the completed G3 enrollment
#
# Prerequisites it checks and refuses on (named):
#   - integration installed: mkinitcpio install+hook files under
#     /etc/initcpio (package location) or /usr/lib/initcpio
#     (separate approved install step)
#   - SecureBoot db signing material: explicit SIGNING_KEY/
#     SIGNING_CERT, else validated discovery (sbctl layout
#     /var/lib/sbctl/keys/db/db.key+db.pem, then Omarchy store
#     /var/lib/omarchy/boot/keys/db.key+db.crt); key/cert
#     correspondence + enrolled-db membership verified; never
#     generates replacement keys
#   - enrollment bundle complete (enrollment.json/signer.pub/
#     sealed.pub/sealed.priv)
#   - baseline event log exists (binary)
# Stages /etc/omafaze-disk/{enrolled,cmdline} into OUT_DIR/etc-stage
# and bind-mounts them into the sync sandbox; physical marker/cmdline
# creation is a deploy-time install action, never a preparation side
# effect (enrollment presence != deployment authorization).
# No ESP writes, no TPM/NV writes (coordinator not invoked),
# no LUKS/firmware/boot-default changes.
#
#   sudo env ENROLLMENT_BUNDLE=/var/lib/omafaze-g3-enroll-<ts>/enrollment-bundle \
#     bash scripts/g3-prepare-production-candidate.sh
#
# G3_DRY_RUN=1: provenance + prerequisite classification only.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
# shellcheck source=lib-efivar-db.sh
source "$script_dir/lib-efivar-db.sh"

# Canonical qualified-release pin resolution (fail-closed):
# scripts/resolve-release-pin.py requires the manifest's
# qualified_release entry; an explicit EXPECTED_DISK_SHA256 env pin
# must EQUAL the canonical pin (never overrides it). No legacy
# fallback pin exists anymore.
_PROV_MANIFEST="$repo_root/packaging/arch/production/release-provenance.json"
TEST_MODE="${G2_TEST_MODE:-0}"
if [[ $TEST_MODE == 1 && -n ${EXPECTED_DISK_SHA256:-} ]]; then
    # Fixture test mode only: allow a stub host-side parity binary pin while
    # the embedded packaged binary keeps its own explicit pin below.
    EXPECTED_DISK_SHA256="${EXPECTED_DISK_SHA256,,}"
else
    EXPECTED_DISK_SHA256=$(python3 "$script_dir/resolve-release-pin.py" --manifest "$_PROV_MANIFEST" --env-pin "${EXPECTED_DISK_SHA256:-}") \
        || { echo "FAILED: qualified release pin resolution failed (see resolve-release-pin.py)" >&2; exit 1; }
fi
# EXPECTED_LOADER_CONF_SHA256: resolved generation-aware below (explicit env must equal derived pin).
OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g3-candidate-$(date +%Y%m%d%H%M%S)}"
ESP_DIR="${ESP_DIR:-/boot}"
DRY_RUN="${G3_DRY_RUN:-0}"

mkdir -p -- "$OUT_DIR/raw" "$OUT_DIR/verified-scripts" "$OUT_DIR/state/keys"
chmod 0700 "$OUT_DIR" "$OUT_DIR/verified-scripts"
for _h in lib-efivar-db.sh g2-policy-digests.py predict-physical-uki-pcr.py g3-baseline-epoch.py resolve-loader-conf-pin.py; do
    install -m 0600 -- "$script_dir/$_h" "$OUT_DIR/verified-scripts/$_h" \
        || { echo "FAILED: cannot stage $_h" >&2; exit 1; }
done
install -m 0600 -- "$repo_root/integrations/omarchy/mkinitcpio-production.conf" \
    "$OUT_DIR/verified-scripts/mkinitcpio-production.conf" \
    || { echo "FAILED: cannot stage private production mkinitcpio fragment" >&2; exit 1; }
install -m 0600 -- "$repo_root/integrations/omarchy/validate-initramfs.py" \
    "$OUT_DIR/verified-scripts/validate-initramfs.py" \
    || { echo "FAILED: cannot stage production initramfs validator" >&2; exit 1; }
LOG="$OUT_DIR/prepare.log"
say() { echo "$*" | tee -a "$LOG"; }
die() { say "FAILED: $*"; say "STOP: candidate preparation halted; no ESP/TPM/LUKS mutations were performed by this wrapper (sync prepare writes only its pending dir under OUT_DIR/state)."; exit 1; }
section() { say ""; say "== $* =="; }

say "g3_prepare_production_candidate=1 dry_run=$DRY_RUN out_dir=$OUT_DIR"
[[ $EUID -eq 0 ]] || die "must run as root"

# ---------- 1. binary provenance ----------
# Two distinct executables are involved, never conflated:
#  (a) HOST-SIDE repo release binary (pinned below): staged as a
#      verified copy and used via the redirected sync copy for
#      prospective-tuple computations during preparation.
#  (b) EMBEDDED packaged binary: the mkinitcpio omafaze-disk
#      install hook runs `add_binary /usr/bin/omafaze-disk`
#      against the sandbox root (host /usr read-only bind), so
#      the candidate embeds the INSTALLED packaged executable,
#      resolved and pinned separately below.
section "1. release executable provenance (host-side repo binary)"
disk_bin="${OMAFAZE_DISK_BIN:-}"
if [[ -z $disk_bin ]]; then
    for cand in "$repo_root/target/release/omafaze-disk" "/usr/bin/omafaze-disk" "$(command -v omafaze-disk || true)"; do
        if [[ -n $cand && -x $cand ]]; then disk_bin="$cand"; break; fi
    done
fi
[[ -n $disk_bin && -x $disk_bin ]] || die "omafaze-disk binary not found (build release production-issuer,tss-esapi or set OMAFAZE_DISK_BIN)"
if [[ $TEST_MODE != "1" && $disk_bin == *"/target/debug/"* ]]; then
    die "refusing debug-build omafaze-disk outside test mode: $disk_bin"
fi
disk_sha=$(sha256sum -- "$disk_bin" | awk '{print $1}')
say "omafaze-disk=$disk_bin sha256=$disk_sha expected=$EXPECTED_DISK_SHA256"
if [[ $disk_sha != "$EXPECTED_DISK_SHA256" && -s $_PROV_MANIFEST ]]; then
    read -r _pkg_file _pkg_expect < <(python3 - "$_PROV_MANIFEST" <<'PYEOF' 2>/dev/null || true
import json, os, re, stat, sys
from pathlib import Path
def unique_fields(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate field: {k}")
        out[k] = v
    return out
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 1024 * 1024:
        sys.exit(1)
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        fd = -1
        manifest = json.loads(fh.read(), object_pairs_hook=unique_fields)
finally:
    if fd >= 0:
        os.close(fd)
pkg = manifest.get("qualified_release", {}).get("package", {})
f, s = pkg.get("file", ""), pkg.get("sha256", "")
if f and Path(f).name == f and ".." not in f and re.fullmatch(r"[0-9a-f]{64}", s):
    print(f"{f} {s}")
PYEOF
    )
    if [[ -n ${_pkg_file:-} && -n ${_pkg_expect:-} ]]; then
        _pkg_dir=""
        _pkg_archive=""
        for _cand_dir in "${OMAFAZE_ARCHIVE_DIR:-}" "$repo_root/packaging/arch/production"; do
            [[ -n $_cand_dir && -f "$_cand_dir/$_pkg_file" && ! -L "$_cand_dir/$_pkg_file" ]] || continue
            _pkg_dir="$_cand_dir"
            _pkg_archive="$_cand_dir/$_pkg_file"
            break
        done
        if [[ -n $_pkg_archive ]]; then
            [[ $(sha256sum -- "$_pkg_archive" | awk '{print $1}') == "$_pkg_expect" ]] \
                || die "qualified package archive sha256 != provenance manifest qualified_release.package.sha256 (refusing unqualified archive)"
            python3 "$script_dir/resolve-release-pin.py" --manifest "$_PROV_MANIFEST" \
                --archive-dir "$_pkg_dir" >/dev/null \
                || die "qualified package archive failed provenance resolution"
            mkdir -p "$OUT_DIR/pkgbin"
            _tmp_disk="$OUT_DIR/pkgbin/.omafaze-disk.tmp.$$"
            bsdtar -xOf "$_pkg_archive" usr/bin/omafaze-disk > "$_tmp_disk" \
                || { rm -f -- "$_tmp_disk"; die "failed to extract packaged omafaze-disk"; }
            chmod 0700 "$_tmp_disk"
            _extracted_sha=$(sha256sum -- "$_tmp_disk" | awk '{print $1}')
            [[ $_extracted_sha == "$EXPECTED_DISK_SHA256" ]] \
                || { rm -f -- "$_tmp_disk"; die "extracted packaged omafaze-disk SHA-256 mismatch: $_extracted_sha != $EXPECTED_DISK_SHA256"; }
            mv -f -- "$_tmp_disk" "$OUT_DIR/pkgbin/omafaze-disk" \
                || { rm -f -- "$_tmp_disk"; die "failed to finalize extracted packaged omafaze-disk"; }
            disk_bin="$OUT_DIR/pkgbin/omafaze-disk"
            disk_sha="$_extracted_sha"
            say "parity binary taken from qualified package archive (manifest-verified): $disk_bin"
        fi
    fi
fi
[[ $disk_sha == "$EXPECTED_DISK_SHA256" ]] || die "omafaze-disk SHA-256 mismatch (provenance failure; rebuild release and re-pin after review)"
disk_copy="$OUT_DIR/verified-scripts/omafaze-disk"
install -m 0700 -- "$disk_bin" "$disk_copy" || die "cannot install verified omafaze-disk copy"
[[ $(sha256sum -- "$disk_copy" | awk '{print $1}') == "$disk_sha" ]] || die "omafaze-disk copy hash mismatch"
say "verified copy staged: $disk_copy"
say "host-side repo omafaze-disk sha256=$disk_sha (prospective computations only; NOT the embedded binary)"

# Embedded executable provenance: establish the expected hash
# BEFORE construction from an authoritative source, then require
# the installed binary the hook will embed to match it exactly.
installed_disk_bin=/usr/bin/omafaze-disk
[[ -x $installed_disk_bin ]] \
    || die "installed omafaze-disk missing at $installed_disk_bin (install hook embeds it; install the integration package first)"
installed_disk_sha=$(sha256sum -- "$installed_disk_bin" | awk '{print $1}')
if [[ $TEST_MODE == 1 && -n ${EXPECTED_EMBEDDED_DISK_SHA256:-} ]]; then
    embedded_disk_sha="${EXPECTED_EMBEDDED_DISK_SHA256,,}"
    embedded_disk_source="test-mode explicit embedded pin"
else
    embedded_disk_sha="$EXPECTED_DISK_SHA256"
    embedded_disk_source="qualified_release.components.disk"
    [[ ${EXPECTED_EMBEDDED_DISK_SHA256:-$embedded_disk_sha} == "$embedded_disk_sha" ]] ||
        die "explicit embedded executable pin conflicts with qualified release"
fi
say "embedded omafaze-disk (install-hook /usr/bin/omafaze-disk): installed sha256=$installed_disk_sha expected=$embedded_disk_sha source=$embedded_disk_source"
[[ $installed_disk_sha == "$embedded_disk_sha" ]] \
    || die "installed omafaze-disk does not match the qualified release"
export EXPECTED_EMBEDDED_DISK_SHA256="$embedded_disk_sha"

# ---------- 2. prerequisites ----------
section "2. prerequisites"
_integration_present=0
for _base in /etc/initcpio /usr/lib/initcpio; do
    if [[ -f "$_base/install/omafaze-disk" && -f "$_base/hooks/omafaze-disk" ]]; then
        _integration_present=1
        say "integration hook+installer present under $_base"
        break
    fi
done
[[ $_integration_present -eq 1 ]] \
    || die "integration not installed (mkinitcpio install+hooks missing under /etc/initcpio and /usr/lib/initcpio): install the integration package first (separate approved step)"
# --- SecureBoot signing material resolution (never generates keys) ---
cert_in_db_esl() { # $1=cert (PEM) $2=db.esl ; rc0 iff member of enrolled db
    python3 - "$1" "$2" <<'PYEOF'
import hashlib, struct, subprocess, sys
try:
    der = subprocess.run(["openssl", "x509", "-in", sys.argv[1], "-outform", "DER"],
                         capture_output=True, check=True).stdout
    esl = open(sys.argv[2], "rb").read()
except Exception:
    sys.exit(1)
h = hashlib.sha256(der).digest()
def guid_bytes(s):
    f = s.split("-")
    return struct.pack("<IHH", int(f[0], 16), int(f[1], 16), int(f[2], 16)) + bytes.fromhex("".join(f[3:]))
X509 = guid_bytes("a5c059a1-94e4-4f77-87b7-af4f827d5e96")
SHA256G = guid_bytes("c1c41626-5043-4092-aca9-41f936934328")
off = 0
found = False
while off + 24 <= len(esl):
    g = esl[off:off + 16]
    size, hsize = struct.unpack_from("<II", esl, off + 16)
    if size < 24 or off + size > len(esl):
        break
    region = esl[off + 24 + hsize:off + size]
    if g == X509 and der in region:
        found = True
    elif g == SHA256G and h in region:
        found = True
    off += size
if not found:
    found = (der in esl) or (h in esl)
sys.exit(0 if found else 1)
PYEOF
}
if [[ -n ${SIGNING_KEY:-} || -n ${SIGNING_CERT:-} ]]; then
    [[ -n ${SIGNING_KEY:-} && -n ${SIGNING_CERT:-} ]] \
        || die "SIGNING_KEY and SIGNING_CERT must be set together"
    SIGNING_LABEL="explicit-env"
else
    SIGNING_KEY=""; SIGNING_CERT=""; SIGNING_LABEL=""; _signing_first_der=""; _signing_found=0
    for _pair in \
        "sbctl:/var/lib/sbctl/keys/db/db.key:/var/lib/sbctl/keys/db/db.pem" \
        "omarchy-store:/var/lib/omarchy/boot/keys/db.key:/var/lib/omarchy/boot/keys/db.crt"; do
        _l="${_pair%%:*}"; _rest="${_pair#*:}"; _k="${_rest%%:*}"; _c="${_rest##*:}"
        [[ -s $_k && -s $_c ]] || continue
        _der=$(openssl x509 -in "$_c" -outform DER 2>/dev/null | sha256sum | awk '{print $1}') \
            || die "signing certificate unparsable during discovery: $_c"
        [[ -n $_der ]] || die "signing certificate unparsable during discovery: $_c"
        if [[ $_signing_found -eq 0 ]]; then
            SIGNING_KEY="$_k"; SIGNING_CERT="$_c"; SIGNING_LABEL="$_l"
            _signing_first_der="$_der"; _signing_found=1
        elif [[ $_der != "$_signing_first_der" ]]; then
            die "ambiguous SecureBoot signing material: distinct db certificates at $SIGNING_CERT and $_c (set SIGNING_KEY/SIGNING_CERT explicitly)"
        fi
    done
    [[ $_signing_found -eq 1 ]] \
        || die "SecureBoot signing material not found (searched sbctl /var/lib/sbctl/keys/db/db.key+db.pem and Omarchy store /var/lib/omarchy/boot/keys/db.key+db.crt; set SIGNING_KEY/SIGNING_CERT explicitly)"
fi
[[ -s $SIGNING_KEY ]] || die "SecureBoot signing key missing: $SIGNING_KEY"
[[ -s $SIGNING_CERT ]] || die "SecureBoot signing certificate missing: $SIGNING_CERT"
_key_pub=$(openssl pkey -in "$SIGNING_KEY" -pubout 2>/dev/null) \
    || die "signing private key unparsable: $SIGNING_KEY"
_cert_pub=$(openssl x509 -in "$SIGNING_CERT" -pubkey -noout 2>/dev/null) \
    || die "signing certificate unparsable: $SIGNING_CERT"
[[ $_key_pub == "$_cert_pub" ]] \
    || die "SecureBoot signing key does not correspond to certificate (key=$SIGNING_KEY cert=$SIGNING_CERT)"
say "SecureBoot db signing material: source=$SIGNING_LABEL key=$SIGNING_KEY cert=$SIGNING_CERT (key/cert correspondence verified)"

ENROLLMENT_BUNDLE="${ENROLLMENT_BUNDLE:-}"
if [[ -z $ENROLLMENT_BUNDLE ]]; then
    ENROLLMENT_BUNDLE=$(ls -dt /var/lib/omafaze-g3-enroll-*/enrollment-bundle 2>/dev/null | head -n1 || true)
fi
[[ -n $ENROLLMENT_BUNDLE && -d $ENROLLMENT_BUNDLE ]] \
    || die "ENROLLMENT_BUNDLE unresolved (set it to the G3 enrollment bundle dir)"
for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    [[ -s $ENROLLMENT_BUNDLE/$f ]] || die "enrollment bundle file missing/empty: $ENROLLMENT_BUNDLE/$f"
done
say "enrollment bundle: $ENROLLMENT_BUNDLE (4 artifacts present)"

# Epoch-aware baseline selection (same rules as the verifier):
# full trust-map equality with live efivars + different-boot provenance.
if [[ -n ${OMAFAZE_EVENTLOG_BIN:-} ]]; then
    _epoch_candidates=("$OMAFAZE_EVENTLOG_BIN")
else
    mapfile -t _epoch_candidates < <(ls -t /var/lib/omafaze-g3-return-*/eventlog.bin \
        /root/m7-recovery-evidence-*/eventlog.bin \
        /root/m7-final-production-evidence-*/eventlog.bin 2>/dev/null || true)
fi
[[ ${#_epoch_candidates[@]} -gt 0 ]] || die "baseline Type #1 event log unresolved (set OMAFAZE_EVENTLOG_BIN to a same-epoch log)"
EVENTLOG_BIN=$(python3 "$OUT_DIR/verified-scripts/g3-baseline-epoch.py" \
    --efivars-dir "$EFIVARS_DIR" --boot-id-file /proc/sys/kernel/random/boot_id \
    "${_epoch_candidates[@]}" 2>>"$LOG") \
    || die "no same-epoch different-boot baseline log matches live trust variables (set OMAFAZE_EVENTLOG_BIN)"
say "baseline eventlog (Type #1): $EVENTLOG_BIN sha256=$(sha256sum -- "$EVENTLOG_BIN" | awk '{print $1}')"

loader_conf="$ESP_DIR/loader/loader.conf"
[[ -f $loader_conf ]] || die "loader.conf missing"
# Generation-aware pin: predecessor is the current default entry;
# derived pin is rendered from that identity + finalized evidence,
# never by hashing the live file as its own pin.
_pred_entry=$(awk '$1=="default"{print $2; exit}' "$loader_conf")
[[ $_pred_entry =~ ^omafaze-[0-9a-f]{64}\.efi$ ]] || die "loader.conf default is not a digest-named production entry: $_pred_entry"
_pred_sha="${_pred_entry#omafaze-}"; _pred_sha="${_pred_sha%.efi}"
EXPECTED_LOADER_CONF_SHA256=$(python3 "$OUT_DIR/verified-scripts/resolve-loader-conf-pin.py" \
    --predecessor-sha256 "$_pred_sha" --evidence-scan /var/lib \
    --expected-pin "${EXPECTED_LOADER_CONF_SHA256:-}") \
    || die "loader.conf pin resolution failed (no matching finalized-generation evidence)"
say "loader.conf pin derived for predecessor $_pred_sha: $EXPECTED_LOADER_CONF_SHA256"
lc_sha=$(sha256sum -- "$loader_conf" | awk '{print $1}')
[[ $lc_sha == "$EXPECTED_LOADER_CONF_SHA256" ]] || die "loader.conf hash differs from pin ($lc_sha)"
default_entry=$(awk '$1=="default"{print $2; exit}' "$loader_conf")
fallback_entry=""
if [[ $default_entry == *.efi ]]; then
    # Production UKI default (post-cutover): the bounded fallback entry is the
    # preserved original entry named by the existing production cmdline.
    [[ -f /etc/omafaze-disk/cmdline ]] ||
        die "loader.conf default is a production UKI ($default_entry) and /etc/omafaze-disk/cmdline is required to name the preserved fallback entry"
    fallback_entry=$(tr ' ' '\n' </etc/omafaze-disk/cmdline | sed -n 's/^omafaze\.fallback=//p' | head -n1)
    [[ -n $fallback_entry ]] || die "existing /etc/omafaze-disk/cmdline lacks omafaze.fallback"
    case "$fallback_entry" in
        *.conf|*.efi) ;;
        *) die "existing cmdline omafaze.fallback is malformed: $fallback_entry" ;;
    esac
else
    case "$default_entry" in
        *.conf) ;;
        *) die "loader.conf default is not a production UKI or preserved Type #1 entry: $default_entry" ;;
    esac
    fallback_entry=$default_entry
fi
if [[ $fallback_entry == *.conf ]]; then
    entry_file="$ESP_DIR/loader/entries/$fallback_entry"
    [[ -f $entry_file ]] || die "fallback entry file missing: $entry_file"
    entry_options=$(awk '$1=="options"{sub(/^options[ \t]+/, ""); print; exit}' "$entry_file")
    entry_linux=$(awk '$1=="linux"{print $2; exit}' "$entry_file")
else
    [[ -s "$ESP_DIR/EFI/Linux/$fallback_entry" ]] || die "fallback UKI missing: $ESP_DIR/EFI/Linux/$fallback_entry"
    entry_options=""
    entry_linux=""
fi
say "default entry: $default_entry fallback=$fallback_entry linux=${entry_linux:-uki}"

# ESP identity discovery: PARTUUID of the device mounted at
# ESP_DIR. The initramfs hook mounts the ESP via the signed
# omafaze.esp=PARTUUID= parameter, so preparation binds exactly
# that identity (override env only for test fixtures whose ESP
# is not a real partition).
esp_partuuid=""
_esp_fstype=$(findmnt -n -o FSTYPE --target "$ESP_DIR" 2>/dev/null | head -n1 || true)
_esp_src=$(findmnt -n -o SOURCE --target "$ESP_DIR" 2>/dev/null | head -n1 || true)
[[ $_esp_fstype == "vfat" ]] || _esp_src=""
case "$_esp_src" in
    /dev/*)
        _esp_dev=${_esp_src##*/}
        if [[ -r /sys/class/block/$_esp_dev/uevent ]]; then
            esp_partuuid=$(grep '^PARTUUID=' "/sys/class/block/$_esp_dev/uevent" 2>/dev/null | head -n1 | cut -d= -f2- || true)
        fi
        ;;
esac
if [[ -z $esp_partuuid ]]; then
    if [[ -n ${OMAFAZE_ESP_PARTUUID:-} ]]; then
        esp_partuuid="$OMAFAZE_ESP_PARTUUID"
        say "ESP PARTUUID from OMAFAZE_ESP_PARTUUID override: $esp_partuuid (test/non-partition ESP_DIR=$ESP_DIR)"
    elif [[ $DRY_RUN == "1" ]]; then
        say "dry-run: ESP PARTUUID unresolved for ESP_DIR=$ESP_DIR (skipped in dry-run)"
    else
        die "ESP PARTUUID unresolved for ESP_DIR=$ESP_DIR (mount source=${_esp_src:-none}); refusing to derive a production cmdline without the ESP identity (set OMAFAZE_ESP_PARTUUID only for test fixtures)"
    fi
fi
if [[ -n $esp_partuuid ]]; then
    [[ $esp_partuuid =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] \
        || die "ESP PARTUUID malformed: $esp_partuuid"
    say "ESP PARTUUID discovered: $esp_partuuid (device=${_esp_src:-override})"
fi

# Stage enrolled marker + production cmdline into OUT_DIR/etc-stage
# (sandbox /etc overlay input; physical /etc is never written here).
mkdir -p "$OUT_DIR/etc-stage"
: >"$OUT_DIR/etc-stage/enrolled"
if [[ -f /etc/omafaze-disk/cmdline ]]; then
    grep -q "omafaze.fallback=$fallback_entry" /etc/omafaze-disk/cmdline \
        || die "existing /etc/omafaze-disk/cmdline does not name the preserved fallback entry; refusing to use it"
    if [[ -n $esp_partuuid && $DRY_RUN != "1" ]]; then
        _esp_count=$(grep -o 'omafaze\.esp=' /etc/omafaze-disk/cmdline | wc -l)
        [[ $_esp_count -eq 1 ]] \
            || die "existing production cmdline must contain omafaze.esp exactly once (found $_esp_count); refusing to use it"
        grep -q "omafaze\.esp=PARTUUID=$esp_partuuid" /etc/omafaze-disk/cmdline \
            || die "existing production cmdline omafaze.esp does not bind the discovered ESP PARTUUID=$esp_partuuid; refusing to use it"
    fi
    install -m 0600 -- /etc/omafaze-disk/cmdline "$OUT_DIR/etc-stage/cmdline" \
        || die "cannot stage existing production cmdline"
    say "staged existing production cmdline (fallback token correct)"
elif [[ $DRY_RUN == "1" ]]; then
    say "dry-run: cmdline would be derived from original entry options at real run; skipped"
else
    [[ -n $entry_options ]] || die "cannot derive production cmdline without existing /etc/omafaze-disk/cmdline and a Type #1 fallback entry"
    python3 - "$entry_options" "$fallback_entry" "$esp_partuuid" >"$OUT_DIR/etc-stage/cmdline" <<'PYEOF' \
        || die "production cmdline derivation failed"
import re, sys
opts = sys.argv[1].split()
fb = sys.argv[2]
esp_uuid = sys.argv[3]
assert esp_uuid, "ESP PARTUUID unresolved during cmdline derivation"
keep = []
for tok in opts:
    if tok.startswith("initrd=") or tok.startswith("omafaze.tpm-token=") or tok.startswith("omafaze.unlock=") or tok.startswith("omafaze.fallback=") or tok.startswith("omafaze.esp="):
        continue
    # Early-unlock activates the mapper as "omafaze-root" (hardcoded
    # in Rust + hook); rewrite Type #1 mapper tokens accordingly.
    if tok.startswith("cryptdevice=") and tok.endswith(":root"):
        tok = tok[: -len(":root")] + ":omafaze-root"
    elif tok == "root=/dev/mapper/root":
        tok = "root=/dev/mapper/omafaze-root"
    elif tok.startswith("resume=/dev/mapper/root"):
        tok = "resume=/dev/mapper/omafaze-root" + tok[len("resume=/dev/mapper/root"):]
    keep.append(tok)
joined = " ".join(keep)
assert "root=/dev/mapper/omafaze-root" in joined, "root mapper rewrite failed"
assert ":omafaze-root" in joined, "cryptdevice mapper rewrite failed"
assert "root=/dev/mapper/root " not in joined + " ", "bare Type #1 mapper token remains"
keep.append("omafaze.unlock=1")
keep.append(f"omafaze.fallback={fb}")
keep.append(f"omafaze.esp=PARTUUID={esp_uuid}")
print(" ".join(keep))
PYEOF
    chmod 0600 "$OUT_DIR/etc-stage/cmdline"
    say "staged production cmdline derived from original entry options (fallback=$fallback_entry, mapper=omafaze-root)"
fi

# ESLs derived into prep state keys (never writes system state)
extract_spec_esl() { # $1=var $2=spec-guid $3=dest $4=allow-absent(0|1) [$5=allow-empty(0|1)]
    local _name=$1 _guid=$2 _dest=$3 _allow_absent=$4 _allow_empty=${5:-0} _f _g _first="" _raw_tmp _raw_len _tmp
    for _f in "$EFIVARS_DIR/$_name"-*; do
        [[ -e $_f || -L $_f ]] || continue
        _g="${_f##*/}"; _g="${_g#"$_name"-}"
        [[ ${_g,,} == "$_guid" ]] || continue
        [[ -f $_f && ! -L $_f ]] || { [[ -n $_first ]] && rm -f -- "$_first"; die "efivar $_name ($_f) is not a regular file"; }
        _raw_tmp=$(mktemp "$OUT_DIR/esl-raw.XXXXXX") || die "cannot allocate temp file for $_name"
        cat -- "$_f" >"$_raw_tmp" || { rm -f -- "$_raw_tmp"; [[ -n $_first ]] && rm -f -- "$_first"; die "reading efivar $_name failed"; }
        _raw_len=$(wc -c <"$_raw_tmp")
        if [[ $_allow_empty == 1 ]]; then
            if [[ $_raw_len -lt 4 ]]; then
                rm -f -- "$_raw_tmp"; [[ -n $_first ]] && rm -f -- "$_first"
                die "efivar $_name ($_f) is truncated (< 4 bytes)"
            fi
        elif [[ $_raw_len -le 4 ]]; then
            rm -f -- "$_raw_tmp"; [[ -n $_first ]] && rm -f -- "$_first"
            die "efivar $_name ($_f) is truncated (<= 4 bytes)"
        fi
        _tmp=$(mktemp "$OUT_DIR/esl.XXXXXX") || { rm -f -- "$_raw_tmp"; [[ -n $_first ]] && rm -f -- "$_first"; die "cannot allocate temp file for $_name"; }
        tail -c +5 -- "$_raw_tmp" >"$_tmp" || { rm -f -- "$_raw_tmp" "$_tmp"; [[ -n $_first ]] && rm -f -- "$_first"; die "reading efivar $_name failed"; }
        rm -f -- "$_raw_tmp"
        if [[ -n $_first ]]; then
            cmp -s "$_tmp" "$_first" || { rm -f -- "$_tmp" "$_first"; die "ambiguous efivar $_name: disagreeing $_guid copies"; }
            rm -f -- "$_tmp"
        else
            _first="$_tmp"
        fi
    done
    if [[ -z $_first ]]; then
        [[ $_allow_absent == 1 ]] && return 0
        die "efivar $_name not found under UEFI spec GUID $_guid"
    fi
    mv -f -- "$_first" "$_dest" || die "storing $_dest failed"
}
for var in PK KEK; do
    extract_spec_esl "$var" "8be4df61-93ca-11d2-aa0d-00e098032b8c" "$OUT_DIR/state/keys/$var.esl" 0
done
# db ESL via the allowlisted resolver (security GUID, not global):
_db_src=$(resolve_firmware_db_var "$OUT_DIR/db-var.bin" 2>>"$LOG") || die "firmware db variable unresolved for ESL derivation"
tail -c +5 -- "$OUT_DIR/db-var.bin" >"$OUT_DIR/state/keys/db.esl" || die "deriving db.esl failed"
say "db ESL derived from firmware db variable: $_db_src"
# dbx.esl only if a spec-GUID dbx variable exists (sync treats absence as empty dbx)
extract_spec_esl dbx "d719b2cb-3d3a-4596-a3bc-dad00e67656f" "$OUT_DIR/state/keys/dbx.esl" 1 1
say "ESLs derived into prep state: $OUT_DIR/state/keys"
cert_in_db_esl "$SIGNING_CERT" "$OUT_DIR/state/keys/db.esl" \
    || die "signing certificate is not a member of the enrolled Secure Boot db (cert=$SIGNING_CERT)"
say "signing certificate membership in enrolled db: PASS"

if [[ $DRY_RUN == "1" ]]; then
    say "G3_ACQUISITION_DRY_RUN_OK prerequisites verified; no sync execution, no /etc writes"
    exit 0
fi

# ---------- 3. sync prepare (staged copy, pinned binary) ----------
section "3. sync prepare-candidate (Insyde, enrollment embedded, sandboxed)"
sync_copy="$OUT_DIR/verified-scripts/omafaze-omarchy-sync"
# Redirect to the SANDBOX path (OUT_DIR is bound at /mnt inside);
# the host absolute path would not exist in the sandbox.
sed "s|/usr/bin/omafaze-disk|/mnt/verified-scripts/omafaze-disk|g" \
    "$repo_root/integrations/omarchy/omafaze-omarchy-sync" >"$sync_copy" \
    || die "cannot stage sync copy"
chmod 0700 "$sync_copy"
say "sync copy staged (binary path redirected to verified copy; logic otherwise verbatim)"
say "private production fragment staged sha256=$(sha256sum -- "$OUT_DIR/verified-scripts/mkinitcpio-production.conf" | awk '{print $1}')"
say "production initramfs validator staged sha256=$(sha256sum -- "$OUT_DIR/verified-scripts/validate-initramfs.py" | awk '{print $1}')"
command -v bwrap >/dev/null 2>&1 || die "bwrap required for sandboxed sync preparation (physical /etc must not be written during preparation)"
# Stage copies under /mnt for stable in-sandbox paths.
mkdir -p "$OUT_DIR/bundle-stage"
cp -- "$ENROLLMENT_BUNDLE"/enrollment.json "$ENROLLMENT_BUNDLE"/signer.pub \
   "$ENROLLMENT_BUNDLE"/sealed.pub "$ENROLLMENT_BUNDLE"/sealed.priv "$OUT_DIR/bundle-stage/" \
   || die "cannot stage enrollment bundle copy"
cp -- "$EVENTLOG_BIN" "$OUT_DIR/raw/baseline-eventlog.bin" || die "cannot stage baseline eventlog copy"
cat >"$OUT_DIR/inner-sync.sh" <<'INNEREOF'
#!/usr/bin/env bash
set -uo pipefail
mkdir -p /etc/omafaze-disk
cp /mnt/etc-stage/enrolled /etc/omafaze-disk/enrolled
cp /mnt/etc-stage/cmdline /etc/omafaze-disk/cmdline
# The omafaze-disk install hook embeds enrollment from
# /var/lib/omafaze-disk/enrollment at mkinitcpio build time when
# enrolled; stage the bundle there in this private namespace.
# Sync reads the canonical dir and relies on this single hook embedding
# (appending a second enrollment segment would duplicate the
# canonical paths and fail closed in the coordinator parser).
mkdir -p /var/lib/omafaze-disk/enrollment
for _f in enrollment.json signer.pub sealed.pub sealed.priv; do
    cp "/mnt/bundle-stage/$_f" "/var/lib/omafaze-disk/enrollment/$_f"
done
exec bash /mnt/verified-scripts/omafaze-omarchy-sync prepare-candidate
INNEREOF
chmod 0700 "$OUT_DIR/inner-sync.sh"
# Bind only the resolved signing material directories read-only;
# resolved paths are propagated via SIGNING_KEY/SIGNING_CERT env.
signing_binds=()
_key_dir=$(dirname -- "$SIGNING_KEY")
_cert_dir=$(dirname -- "$SIGNING_CERT")
signing_binds+=(--ro-bind "$_key_dir" "$_key_dir")
if [[ $_cert_dir != "$_key_dir" ]]; then
    signing_binds+=(--ro-bind "$_cert_dir" "$_cert_dir")
fi
say "sandbox signing binds: $_key_dir${_cert_dir:+ (cert dir: $_cert_dir)}"
# The non-recursive host-root bind drops submounts; efivars (used
# by sync for LoaderEntrySelected) must be bound explicitly.
efivars_binds=()
if [[ -d ${EFIVARS_DIR:-/sys/firmware/efi/efivars} ]]; then
    efivars_binds+=(--ro-bind "${EFIVARS_DIR:-/sys/firmware/efi/efivars}" /sys/firmware/efi/efivars)
fi
[[ -d /mnt ]] \
    || die "sandbox workdir mountpoint /mnt missing on this host (required as the prep sandbox OUT_DIR bind destination)"
[[ -d /etc/omafaze-disk && -d /var/lib/omafaze-disk ]] \
    || die "integration state dirs /etc/omafaze-disk or /var/lib/omafaze-disk missing (install the integration package first; its post_install creates them)"
# The host /etc is bind-mounted read-only (below) so the
# candidate is built with the effective HOOKS (main conf +
# conf.d drop-ins in order plus the installed private production
# fragment, selected by the common candidate builder), the
# installed /etc/initcpio install/hook definitions, and any
# other host configuration the real hooks read. The staged
# /etc/omafaze-disk/{enrolled,cmdline} overlay via tmpfs; the
# physical /etc is never written. Without this, a tmpfs /etc
# would silently build a default-hooks image lacking the
# omafaze-disk hook entirely.
say "sandbox root: read-only host bind (real root fstype for autodetect); staged marker dir via tmpfs overlay"
# ukify runs under the sandbox PATH (/usr/bin/python3); its
# pefile requirement is the system python-pefile package
# (declared in the integration PKGBUILD), never a caller
# PYTHONPATH override.
command -v /usr/bin/python3 >/dev/null 2>&1 \
    || die "system python3 missing at /usr/bin/python3 (required by ukify in sandbox)"
/usr/bin/python3 -c 'import pefile' >/dev/null 2>&1 \
    || die "pefile unavailable for ukify under /usr/bin/python3 (install the Arch python-pefile package: sudo pacman -S python-pefile)"
bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind / / \
    --proc /proc --dev /dev --ro-bind /sys /sys --tmpfs /run --tmpfs /tmp \
    --ro-bind /etc /etc --tmpfs /etc/omafaze-disk --tmpfs /var/lib/omafaze-disk \
    --bind "$OUT_DIR" /mnt \
    --bind "$ESP_DIR" /mnt/esp \
    "${signing_binds[@]}" \
    "${efivars_binds[@]}" \
    --setenv PATH /usr/bin:/bin \
    --setenv OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES 1 \
    --setenv OMAFAZE_STATE_DIR /mnt/state \
    --setenv OMARCHY_BOOT_STORE /var/lib/omarchy/boot \
    --setenv SIGNING_KEY "$SIGNING_KEY" \
    --setenv SIGNING_CERT "$SIGNING_CERT" \
    --setenv OMAFAZE_BOOT_DIR /mnt/esp \
    --setenv OMAFAZE_FIRMWARE_PROFILE insyde-systemd-stub-v1 \
    --setenv OMAFAZE_EVENTLOG_BIN /mnt/raw/baseline-eventlog.bin \
    --setenv ENROLLMENT_BUNDLE /mnt/bundle-stage \
    /usr/bin/bash /mnt/inner-sync.sh 2>&1 | tee -a "$LOG"
rc=${PIPESTATUS[0]}
[[ $rc -eq 0 ]] || die "sync prepare-candidate failed rc=$rc (pending state under $OUT_DIR/state; investigate, do not deploy)"

pending="$OUT_DIR/state/pending-candidate"
[[ -s $pending/candidate.efi && -s $pending/prospective-tuple.json && -s $pending/target-credentials.bin ]] \
    || die "pending candidate artifacts incomplete under $pending"
say "candidate prepared: $pending/candidate.efi sha256=$(sha256sum -- "$pending/candidate.efi" | awk '{print $1}')"
# Post-build initrd inspection: the built image must embed the
# omafaze-disk hook and must NOT embed encrypt/sd-encrypt or the
# legacy tpm-unlock prototype hook (enrolled HOOKS chain omits
# encrypt before zz-tpm-unlock runs, so tpm-unlock never lands).
if command -v lsinitcpio >/dev/null 2>&1; then
    python3 - "$OUT_DIR/verified-scripts/predict-physical-uki-pcr.py" "$pending/candidate.efi" "$OUT_DIR/raw/inspect-initrd.img" <<'PYEOF' \
        || die "cannot extract candidate initrd for inspection"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
data = open(sys.argv[2], "rb").read()
secs, _ = m.pe_sections(data)
vs, rs, rp = secs[b".initrd"]
open(sys.argv[3], "wb").write(data[rp:rp + vs])
PYEOF
    lsinitcpio "$OUT_DIR/raw/inspect-initrd.img" >"$OUT_DIR/raw/inspect-listing.txt" 2>>"$LOG" \
        || die "lsinitcpio failed on built candidate initrd"
    grep -qE '(^|/)hooks/omafaze-disk$' "$OUT_DIR/raw/inspect-listing.txt" \
        || die "built initrd lacks hooks/omafaze-disk (sandbox config binds missing?)"
    for _bad in encrypt sd-encrypt tpm-unlock; do
        if grep -qE "(^|/)hooks/$_bad$" "$OUT_DIR/raw/inspect-listing.txt"; then
            die "built initrd unexpectedly embeds hooks/$_bad (legacy/interactive unlock hook in enrolled candidate)"
        fi
    done
    say "built initrd hook inspection: omafaze-disk present, encrypt/sd-encrypt/tpm-unlock absent: PASS"
else
    say "NOTE: lsinitcpio unavailable on host; built-initrd hook inspection skipped (sync listing check already ran in sandbox when available)"
fi
say "G3_CANDIDATE_PREPARED pending=$pending"
say "Next (separate gated steps): independent candidate verification (scripts/g3-verify-candidate.sh), recovery acceptance already complete, bundle assembly + stage + deploy approvals. No ESP/NV/LUKS changes were made by preparation."
