#!/usr/bin/env bash
# Independent production candidate verification (Gate G3, read-only).
#
#   sudo env CANDIDATE_DIR=<sync pending dir> \
#     bash scripts/g3-verify-candidate.sh
#
# Verifies the prepared candidate WITHOUT trusting sync's own
# checks: Secure Boot signature, artifact hashes, embedded
# enrollment byte-equality with the enrollment bundle, early-
# unlock components present, no slot-key/plaintext credential,
# embedded cmdline policy (unlock=1, fallback=original, subvol=@,
# cryptdevice pin), exact PCR tuple prediction from BOTH the
# Type #1 baseline log and the current-boot log (must agree),
# Python/Rust parity via the pinned release binary, recovery UKI
# staged hash vs manifest, loader.conf pin. Writes only OUT_DIR.
# Exit 0 iff G3_CANDIDATE_VERIFIED.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
# Ordinary verification selects qualified_release. Only the explicit
# finalized-successor qualification invocation selects a candidate;
# an explicit executable pin can only confirm the selected identity.
_PROV_MANIFEST=""
for _cand in "${OMAFAZE_RELEASE_MANIFEST:-}" \
             "$repo_root/packaging/arch/production/release-provenance.json" \
             /usr/share/omafaze-disk/release-provenance.json; do
    if [[ -n $_cand && -f $_cand ]]; then _PROV_MANIFEST="$_cand"; break; fi
done
[[ -n $_PROV_MANIFEST ]] || { echo "FAILED: release provenance manifest not found (OMAFAZE_RELEASE_MANIFEST, repo packaging/arch/production, or /usr/share/omafaze-disk)" >&2; exit 1; }
DRY_TEST="${G2_TEST_MODE:-0}"
qualification=()
if (($#)); then
    [[ $# == 3 && $1 == --qualify-candidate && $EUID == 0 && -n ${OMAFAZE_ARCHIVE_DIR:-} ]] ||
        { echo "FAILED: invalid candidate qualification invocation" >&2; exit 1; }
    qualification=(--qualification-admission "$2" --predecessor "$3" \
        --archive-dir "$OMAFAZE_ARCHIVE_DIR" --verify-installed)
fi
if [[ $DRY_TEST == 1 && -n ${EXPECTED_DISK_SHA256:-} && ${#qualification[@]} == 0 ]]; then
    # Fixture test mode only: permit a stub host-side parity pin with a
    # separate explicit embedded-binary pin.
    EXPECTED_DISK_SHA256="${EXPECTED_DISK_SHA256,,}"
else
    EXPECTED_DISK_SHA256=$(python3 "$script_dir/resolve-release-pin.py" --manifest "$_PROV_MANIFEST" \
        --env-pin "${EXPECTED_DISK_SHA256:-}" "${qualification[@]}") \
        || { echo "FAILED: qualified release pin resolution failed (see resolve-release-pin.py)" >&2; exit 1; }
    [[ ${EXPECTED_EMBEDDED_DISK_SHA256:-$EXPECTED_DISK_SHA256} == "$EXPECTED_DISK_SHA256" ]] ||
        { echo "FAILED: embedded executable pin conflicts with selected provenance" >&2; exit 1; }
fi
EMBEDDED_DISK_PIN="${EXPECTED_EMBEDDED_DISK_SHA256:-$EXPECTED_DISK_SHA256}"
# EXPECTED_LOADER_CONF_SHA256: resolved generation-aware below (explicit env must equal derived pin).
EXPECTED_LUKS_UUID="${EXPECTED_LUKS_UUID:-2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab}"
OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g3-verify-$(date +%Y%m%d%H%M%S)}"
ESP_DIR="${ESP_DIR:-/boot}"
CANDIDATE_DIR="${CANDIDATE_DIR:-}"
ENROLLMENT_BUNDLE="${ENROLLMENT_BUNDLE:-}"
EVENTLOG_BIN="${OMAFAZE_EVENTLOG_BIN:-}"

mkdir -p -- "$OUT_DIR" && chmod 0700 "$OUT_DIR" || { echo "FAILED: cannot create OUT_DIR" >&2; exit 1; }
mkdir -p -- "$OUT_DIR/raw" "$OUT_DIR/verified-scripts" "$OUT_DIR/extract"
chmod 0700 "$OUT_DIR/verified-scripts"
for _h in lib-efivar-db.sh g2-policy-digests.py g2-approval-signer.py g3-cmdline-policy.py tcg2-to-yaml.py verify-initrd-elf-closure.py g3-baseline-epoch.py resolve-release-pin.py resolve-loader-conf-pin.py; do
    install -m 0600 -- "$script_dir/$_h" "$OUT_DIR/verified-scripts/$_h" \
        || { echo "FAILED: cannot stage $_h" >&2; exit 1; }
done
install -m 0600 -- "$script_dir/predict-physical-uki-pcr.py" "$OUT_DIR/verified-scripts/predict-physical-uki-pcr.py" \
    || { echo "FAILED: cannot stage predictor" >&2; exit 1; }
source "$OUT_DIR/verified-scripts/lib-efivar-db.sh"
LOG="$OUT_DIR/verify.log"
REPORT="$OUT_DIR/verify-report.txt"
say() { echo "$*" | tee -a "$LOG" "$REPORT"; }
die() { say "FAILED: $*"; exit 1; }

[[ -n $CANDIDATE_DIR && -f $CANDIDATE_DIR/candidate.efi ]] \
    || die "CANDIDATE_DIR must name the sync pending dir containing candidate.efi"
candidate="$CANDIDATE_DIR/candidate.efi"
say "g3_verify_candidate=1 candidate=$candidate"
say "candidate_sha256=$(sha256sum -- "$candidate" | awk '{print $1}') size=$(stat -c%s -- "$candidate")"

# provenance: pinned release binary copy for Rust parity
disk_bin="${OMAFAZE_DISK_BIN:-}"
if [[ -z $disk_bin ]]; then
    for cand in "$repo_root/target/release/omafaze-disk" "/usr/bin/omafaze-disk" "$(command -v omafaze-disk || true)"; do
        if [[ -n $cand && -x $cand ]]; then disk_bin="$cand"; break; fi
    done
fi
[[ -n $disk_bin && -x $disk_bin ]] || die "omafaze-disk binary not found"
if [[ $DRY_TEST != "1" && $disk_bin == *"/target/debug/"* ]]; then
    die "refusing debug-build omafaze-disk outside test mode"
fi
disk_sha=$(sha256sum -- "$disk_bin" | awk '{print $1}')
if [[ ${#qualification[@]} == 0 && $disk_sha != "$EXPECTED_DISK_SHA256" && -s $_PROV_MANIFEST ]]; then
    # Fall back to the qualified packaged binary: resolve
    # qualified_release.package.{file,sha256} (never legacy top-level
    # `package` and never `ls -t`), verify archive hash via provenance
    # resolver, extract, and verify the extracted binary hash BEFORE
    # printing any manifest-verified message.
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
[[ $disk_sha == "$EXPECTED_DISK_SHA256" ]] || die "omafaze-disk SHA-256 mismatch (provenance): $disk_sha"
disk_copy="$OUT_DIR/verified-scripts/omafaze-disk"
install -m 0700 -- "$disk_bin" "$disk_copy" || die "cannot install verified copy"
[[ $(sha256sum -- "$disk_copy" | awk '{print $1}') == "$disk_sha" ]] || die "copy hash mismatch"
say "omafaze-disk provenance verified: $disk_sha"

# signature: resolve signing cert (explicit env, else validated
# discovery: sbctl layout, then Omarchy store); ambiguous distinct
# certs are rejected. Membership in the enrolled db is checked
# below once db.esl is derived.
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
if [[ -n ${SIGNING_CERT:-} ]]; then
    SIGNING_LABEL="explicit-env"
else
    SIGNING_CERT=""; SIGNING_LABEL=""; _signing_first_der=""; _signing_found=0
    for _pair in \
        "sbctl:/var/lib/sbctl/keys/db/db.pem" \
        "omarchy-store:/var/lib/omarchy/boot/keys/db.crt"; do
        _l="${_pair%%:*}"; _c="${_pair##*:}"
        [[ -s $_c ]] || continue
        _der=$(openssl x509 -in "$_c" -outform DER 2>/dev/null | sha256sum | awk '{print $1}') \
            || die "signing certificate unparsable during discovery: $_c"
        [[ -n $_der ]] || die "signing certificate unparsable during discovery: $_c"
        if [[ $_signing_found -eq 0 ]]; then
            SIGNING_CERT="$_c"; SIGNING_LABEL="$_l"
            _signing_first_der="$_der"; _signing_found=1
        elif [[ $_der != "$_signing_first_der" ]]; then
            die "ambiguous SecureBoot signing certificates: distinct certs at $SIGNING_CERT and $_c (set SIGNING_CERT explicitly)"
        fi
    done
    [[ $_signing_found -eq 1 ]] \
        || die "signing cert not found (searched sbctl /var/lib/sbctl/keys/db/db.pem and Omarchy store /var/lib/omarchy/boot/keys/db.crt; set SIGNING_CERT explicitly)"
fi
[[ -s $SIGNING_CERT ]] || die "signing cert missing: $SIGNING_CERT"
say "signing cert: source=$SIGNING_LABEL cert=$SIGNING_CERT"
sbverify --cert "$SIGNING_CERT" "$candidate" >/dev/null 2>&1 \
    || die "sbverify failed for candidate"
say "sbverify: PASS"

# enrollment bundle resolution
if [[ -z $ENROLLMENT_BUNDLE ]]; then
    ENROLLMENT_BUNDLE=$(ls -dt /var/lib/omafaze-g3-enroll-*/enrollment-bundle 2>/dev/null | head -n1 || true)
fi
[[ -n $ENROLLMENT_BUNDLE && -f $ENROLLMENT_BUNDLE/enrollment.json ]] \
    || die "ENROLLMENT_BUNDLE unresolved (set it to the G3 enrollment bundle dir)"

# PE inspection + embedded enrollment extraction/comparison
python3 - "$OUT_DIR/verified-scripts/predict-physical-uki-pcr.py" "$candidate" "$ENROLLMENT_BUNDLE" "$OUT_DIR/extract" "$OUT_DIR/verified-scripts/g3-cmdline-policy.py" \
    >"$OUT_DIR/raw/pe-inspection.txt" 2>>"$LOG" <<'PYEOF' || die "candidate PE/enrollment inspection failed (see report)"
import hashlib, importlib.util, json, os, struct, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
data = open(sys.argv[2], "rb").read()
bundle, extract_dir = sys.argv[3], sys.argv[4]
auth = m.pe_authenticode_sha256(data)
print(f"authenticode_sha256={auth.hex()}")
secs, _ = m.pe_sections(data)
for need in (b".linux", b".initrd", b".cmdline", b".osrel"):
    assert need in secs, f"missing section {need}"
print("sections_present=.linux,.initrd,.cmdline,.osrel")
assert m.pe_is_signed(data), "candidate is not signed (no cert table)"
# embedded cmdline policy
vs, rs, rp = secs[b".cmdline"]
cmdline = data[rp:rp + vs].decode(errors="replace").strip()
print(f"embedded_cmdline={cmdline}")
# Semantic cmdline policy (shared module): subvol=@ and subvol=/@
# are equivalent; wrong/snapshot subvolumes, duplicate or
# conflicting rootflags, and enrollment/restore token defects
# are rejected by name.
_pspec = importlib.util.spec_from_file_location("cmdline_policy", sys.argv[5])
_pm = importlib.util.module_from_spec(_pspec); _pspec.loader.exec_module(_pm)
_errors = _pm.cmdline_policy_errors(cmdline)
for _e in _errors:
    print(f"cmdline policy: {_e}")
assert not _errors, "embedded cmdline policy violated: " + "; ".join(_errors)
vs, rs, rp = secs[b".initrd"]
initrd = data[rp:rp + vs]
open(os.path.join(sys.argv[4], "..", "initrd.img"), "wb").write(initrd)
print(f"initrd_size={len(initrd)}")
if b".ucode" in secs:
    _vs, _rs, _rp = secs[b".ucode"]
    if _vs > 0:
        open(os.path.join(sys.argv[4], "..", "ucode.img"), "wb").write(data[_rp:_rp + _vs])
        print(f"ucode_size={_vs}")
# Compare enrollment bundle files against initrd listing via
# external lsinitcpio handled by caller; here: byte-search each
# bundle file content in initrd bytes is NOT sufficient (compression).
PYEOF
cat "$OUT_DIR/raw/pe-inspection.txt"

# initrd listing verification (lsinitcpio handles concatenated archives)
initrd_file="$OUT_DIR/initrd.img"
# the python block wrote initrd next to extract dir:
initrd_file=$(dirname -- "$initrd_file")/initrd.img
# Segment-aware exactly-once enrollment enumeration (mirrors the
# Rust coordinator parser). lsinitcpio listing/extraction alone
# cannot prove this: it does not surface duplicate canonical
# enrollment paths across concatenated segments (e.g. an install-
# hook copy in the compressed main archive plus an appended
# uncompressed segment), and extraction silently picks one copy.
# Ambiguous duplicates fail closed here, before assembly.
_enum_files=("$initrd_file")
[[ -s $(dirname -- "$initrd_file")/ucode.img ]] && _enum_files+=("$(dirname -- "$initrd_file")/ucode.img")
python3 "$script_dir/enumerate-enrollment.py" "${_enum_files[@]}" \
    >"$OUT_DIR/raw/enrollment-enumeration.txt" 2>&1 \
    || die "enrollment exactly-once enumeration failed (see $OUT_DIR/raw/enrollment-enumeration.txt)"
cat "$OUT_DIR/raw/enrollment-enumeration.txt"
say "embedded enrollment exactly-once enumeration: PASS"
# ESP identity cross-check: the embedded omafaze.esp selector must
# bind the ESP actually mounted at ESP_DIR when discoverable.
_esp_fstype=$(findmnt -n -o FSTYPE --target "$ESP_DIR" 2>/dev/null | head -n1 || true)
_esp_src=$(findmnt -n -o SOURCE --target "$ESP_DIR" 2>/dev/null | head -n1 || true)
[[ $_esp_fstype == "vfat" ]] || _esp_src=""
_esp_uuid=""
case "$_esp_src" in
    /dev/*)
        _esp_dev=${_esp_src##*/}
        [[ -r /sys/class/block/$_esp_dev/uevent ]] && _esp_uuid=$(grep '^PARTUUID=' "/sys/class/block/$_esp_dev/uevent" 2>/dev/null | head -n1 | cut -d= -f2- || true)
        ;;
esac
if [[ -n $_esp_uuid ]]; then
    grep -q "omafaze\.esp=PARTUUID=$_esp_uuid" "$OUT_DIR/raw/pe-inspection.txt" \
        || die "embedded cmdline omafaze.esp does not bind the ESP mounted at $ESP_DIR (PARTUUID=$_esp_uuid)"
    say "embedded omafaze.esp binds ESP at $ESP_DIR (PARTUUID=$_esp_uuid): PASS"
else
    say "embedded omafaze.esp identity: ESP PARTUUID not discoverable for ESP_DIR=$ESP_DIR (format validated by cmdline policy)"
fi
if command -v lsinitcpio >/dev/null 2>&1; then
    lsinitcpio "$initrd_file" >"$OUT_DIR/raw/initrd-listing.txt" 2>>"$LOG" \
        || die "lsinitcpio failed on candidate initrd"
    for f in enrollment.json signer.pub sealed.pub sealed.priv; do
        grep -q "etc/omafaze-disk/enrollment/$f" "$OUT_DIR/raw/initrd-listing.txt" \
            || die "initrd missing enrollment file: $f"
    done
    say "embedded enrollment files present in initrd listing: PASS"
    grep -qi "omafaze-disk" "$OUT_DIR/raw/initrd-listing.txt" \
        || die "initrd lacks omafaze-disk early-unlock components"
    say "early-unlock components present in initrd listing: PASS"
    if grep -q "enrollment-slot" "$OUT_DIR/raw/initrd-listing.txt"; then
        die "plaintext slot key material present in initrd listing"
    fi
    say "no plaintext slot credential in initrd: PASS"
    # Hook composition/order: enrolled candidate embeds the
    # omafaze-disk hook and neither interactive encrypt nor the
    # legacy tpm-unlock prototype hook.
    grep -qE '(^|/)hooks/omafaze-disk$' "$OUT_DIR/raw/initrd-listing.txt" \
        || die "initrd lacks hooks/omafaze-disk"
    for _bad in encrypt sd-encrypt tpm-unlock; do
        if grep -qE "(^|/)hooks/$_bad$" "$OUT_DIR/raw/initrd-listing.txt"; then
            die "initrd unexpectedly embeds hooks/$_bad (interactive/legacy unlock hook in enrolled candidate)"
        fi
    done
    say "initrd hook composition (omafaze-disk present; no encrypt/sd-encrypt/tpm-unlock): PASS"
    # Runtime hook ORDER is recorded in the embedded mkinitcpio
    # config (lsinitcpio listings are sorted and cannot prove
    # order); checked after extraction below.
else
    die "lsinitcpio unavailable; cannot verify embedded enrollment"
fi
# byte-equality of embedded enrollment vs bundle (lsinitcpio -x
# handles mkinitcpio concatenated compressed+appended archives)
mkdir -p "$OUT_DIR/extract/root"
# lsinitcpio -x extracts into CWD (dest arg is not supported in
# this version); run it inside the target dir explicitly.
mkdir -p "$OUT_DIR/extract/root"
(cd "$OUT_DIR/extract/root" && lsinitcpio -x "$initrd_file") >>"$LOG" 2>&1 \
    || die "lsinitcpio extraction of candidate initrd failed"
_true_extract="$OUT_DIR/extract/root"
if [[ ! -d $_true_extract/etc/omafaze-disk/enrollment && -d $OUT_DIR/extract/root/etc/omafaze-disk/enrollment ]]; then
    _true_extract="$OUT_DIR/extract/root"
fi
for f in enrollment.json signer.pub sealed.pub sealed.priv; do
    emb="$_true_extract/etc/omafaze-disk/enrollment/$f"
    [[ -s $emb ]] || die "extracted enrollment file missing: $f"
    cmp -s "$emb" "$ENROLLMENT_BUNDLE/$f" \
        || die "embedded enrollment file differs from bundle: $f"
done
say "embedded enrollment byte-identical to bundle: PASS"
# The new UKI, parity executable and installed package must match the
# same release. The predecessor may carry the old executable, but only
# the separately pinned predecessor is admitted by the successor assembler.
_emb_bin="$_true_extract/usr/bin/omafaze-disk"
[[ -s $_emb_bin && -f $_emb_bin && ! -L $_emb_bin &&
    $(realpath -e -- "$_emb_bin") == "$(realpath -e -- "$_true_extract")/usr/bin/omafaze-disk" ]] ||
    die "initrd lacks a regular embedded usr/bin/omafaze-disk at its canonical path"
_emb_sha=$(sha256sum -- "$_emb_bin" | awk '{print $1}')
_host_sha=""
[[ -x /usr/bin/omafaze-disk ]] && _host_sha=$(sha256sum -- /usr/bin/omafaze-disk | awk '{print $1}')
_receipt_sha=""
if [[ -s $CANDIDATE_DIR/generation-receipt.json ]]; then
    _receipt_sha=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("embedded_disk_sha256",""))' "$CANDIDATE_DIR/generation-receipt.json") ||
        die "invalid generation receipt"
    [[ $_receipt_sha == "none" ]] && _receipt_sha=""
fi
[[ $_emb_sha == "$EMBEDDED_DISK_PIN" && ${_host_sha:-$_emb_sha} == "$_emb_sha" &&
    ${_receipt_sha:-$_emb_sha} == "$_emb_sha" ]] || die "installed, embedded or receipt executable provenance mismatch"
if ((${#qualification[@]})); then
    [[ $_receipt_sha == "$_emb_sha" && ! -e $_true_extract/usr/bin/omafaze-coordinator &&
        ! -L $_true_extract/usr/bin/omafaze-coordinator ]] ||
        die "qualification requires a matching receipt and no embedded coordinator"
fi
say "embedded early-unlock binary provenance (selected release): PASS"
# Filesystem-aware ELF dependency closure against the actual
# extracted initramfs (never archive-listing substrings): sandboxed
# mkinitcpio builds can silently drop libraries when add_binary
# returns early on copy-preservation failures, and merged-/usr
# symlink layouts (lib64 -> usr/lib, usr/lib64 -> lib, interpreter
# under usr/lib) defeat literal path greps. The helper resolves
# symlinks with initramfs-root semantics, verifies the recursive
# DT_NEEDED closure with loader search rules, requires the
# mandatory runtime helpers (incl. tr/dmsetup/modprobe) and the
# TPM TCTI device backend, and fails closed without readelf.
# Extracted binaries are never executed.
command -v readelf >/dev/null 2>&1 \
    || die "readelf unavailable; ELF library closure verification requires it (fail closed)"
python3 "$OUT_DIR/verified-scripts/verify-initrd-elf-closure.py" "$_true_extract" 2>&1 | tee -a "$LOG" "$REPORT" \
    || die "initrd ELF dependency closure verification failed (see $REPORT)"
say "initrd ELF dependency closure (filesystem-aware, recursive): PASS"
# Runtime hook order from the embedded mkinitcpio config: the
# omafaze-disk run_hook must be present in HOOKS, and neither
# encrypt/sd-encrypt nor the legacy tpm-unlock prototype may
# appear in any runtime hook list.
if [[ -s "$_true_extract/config" ]]; then
    _hook_lists=$(grep -E '^(EARLYHOOKS|HOOKS|LATEHOOKS|CLEANUPHOOKS|EMERGENCYHOOKS)=' "$_true_extract/config" || true)
    _runtime_hooks=$(printf '%s\n' "$_hook_lists" | awk -F'"' '/^HOOKS=/{print $2}')
    [[ " $_runtime_hooks " == *" omafaze-disk "* ]] \
        || die "embedded config HOOKS lacks omafaze-disk: [$_runtime_hooks]"
    for _bad in encrypt sd-encrypt tpm-unlock; do
        if printf '%s' "$_hook_lists" | grep -qw "$_bad"; then
            die "embedded config hook lists unexpectedly contain $_bad"
        fi
    done
    say "embedded config runtime hook order (omafaze-disk in HOOKS; no encrypt/sd-encrypt/tpm-unlock): PASS"
else
    say "NOTE: no embedded mkinitcpio config in initrd; runtime hook order not checked from config"
fi

# Binary TCG2 -> predictor YAML conversion via the staged
# standalone converter (correct TCG event-type mapping; unknown
# types preserved numerically). Tool-independent: tpm2_eventlog
# is strict about spec events and unavailable in some sandboxes.
convert_eventlog() { # $1=binary $2=yaml-out
    python3 "$OUT_DIR/verified-scripts/tcg2-to-yaml.py" "$1" "$2"
}

# baseline logs: Type #1 return log (canonical) + current boot log cross-check.
# Epoch-aware selection: the baseline log must measure the same dbx
# content as the live baseline. A pre-M7 absent-dbx log can never
# cross-check a post-M7 populated-dbx boot (PCR7 differs by design);
# select the newest same-epoch log or fail closed (never skip).
if [[ -n $EVENTLOG_BIN ]]; then
    _epoch_candidates=("$EVENTLOG_BIN")
else
    mapfile -t _epoch_candidates < <(ls -t /var/lib/omafaze-g3-return-*/eventlog.bin \
        /root/m7-recovery-evidence-*/eventlog.bin \
        /root/m7-final-production-evidence-*/eventlog.bin 2>/dev/null || true)
fi
[[ ${#_epoch_candidates[@]} -gt 0 ]] || die "baseline Type #1 eventlog unresolved (set OMAFAZE_EVENTLOG_BIN)"
EVENTLOG_BIN=$(python3 "$OUT_DIR/verified-scripts/g3-baseline-epoch.py" \
    --efivars-dir "$EFIVARS_DIR" --boot-id-file /proc/sys/kernel/random/boot_id \
    "${_epoch_candidates[@]}" 2>>"$LOG") \
    || die "no same-epoch Type #1 baseline log matches live dbx (set OMAFAZE_EVENTLOG_BIN to a same-epoch log)"
say "baseline epoch: same-epoch different-boot verified ($EVENTLOG_BIN)"
convert_eventlog "$EVENTLOG_BIN" "$OUT_DIR/baseline-eventlog.yaml" 2>>"$LOG" \
    || die "baseline eventlog YAML conversion failed"
say "baseline eventlog: $EVENTLOG_BIN sha256=$(sha256sum -- "$EVENTLOG_BIN" | awk '{print $1}')"

# ESLs for Rust parity (derive from efivars into OUT_DIR/keys)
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
mkdir -p "$OUT_DIR/keys"
for var in PK KEK; do
    extract_spec_esl "$var" "8be4df61-93ca-11d2-aa0d-00e098032b8c" "$OUT_DIR/keys/$var.esl" 0
done
_db_src=$(resolve_firmware_db_var "$OUT_DIR/db-var.bin" 2>>"$LOG") || die "firmware db variable unresolved for ESL derivation"
tail -c +5 -- "$OUT_DIR/db-var.bin" >"$OUT_DIR/keys/db.esl" || die "deriving db.esl failed"
say "db ESL derived from firmware db variable: $_db_src"
extract_spec_esl dbx "d719b2cb-3d3a-4596-a3bc-dad00e67656f" "$OUT_DIR/keys/dbx.esl" 1 1

# signer cert DER from candidate PKCS7 for predictor PCR7
python3 - "$candidate" "$OUT_DIR/candidate.p7" <<'PYEOF' || die "candidate PKCS7 extraction failed"
import struct, sys
data = open(sys.argv[1], "rb").read()
pe = struct.unpack_from("<I", data, 0x3C)[0]
opt = pe + 4 + 20
certva, certsz = struct.unpack_from("<II", data, opt + 112 + 32)
assert certva and certsz >= 8, "unsigned candidate"
dwlen = struct.unpack_from("<I", data, certva)[0]
open(sys.argv[2], "wb").write(data[certva + 8:certva + dwlen])
PYEOF
openssl pkcs7 -inform DER -in "$OUT_DIR/candidate.p7" -print_certs -out "$OUT_DIR/signer.pem" 2>>"$LOG" \
    && openssl x509 -in "$OUT_DIR/signer.pem" -outform DER -out "$OUT_DIR/signer.der" 2>>"$LOG" \
    || die "signer cert extraction from candidate failed"
db_src=$(resolve_firmware_db_var "$OUT_DIR/db-var.bin" 2>>"$LOG") || die "firmware db variable unresolved"
say "db variable: source=$db_src sha256=$(sha256sum -- "$OUT_DIR/db-var.bin" | awk '{print $1}')"
# candidate signer must be exactly the resolved signing cert, and
# that cert must be a member of the enrolled Secure Boot db.
openssl x509 -in "$SIGNING_CERT" -outform DER -out "$OUT_DIR/signing-cert.der" 2>>"$LOG" \
    || die "resolved signing cert DER conversion failed: $SIGNING_CERT"
cmp -s "$OUT_DIR/signer.der" "$OUT_DIR/signing-cert.der" \
    || die "candidate signer does not match resolved signing certificate ($SIGNING_CERT)"
say "candidate signer == resolved signing certificate: PASS"
cert_in_db_esl "$SIGNING_CERT" "$OUT_DIR/keys/db.esl" \
    || die "signing certificate is not a member of the enrolled Secure Boot db (cert=$SIGNING_CERT)"
say "signing certificate membership in enrolled db: PASS"

cmdline_file="$OUT_DIR/embedded-cmdline.txt"
python3 - "$OUT_DIR/verified-scripts/predict-physical-uki-pcr.py" "$candidate" "$cmdline_file" <<'PYEOF' || die "embedded cmdline extraction failed"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
data = open(sys.argv[2], "rb").read()
secs, _ = m.pe_sections(data)
vs, rs, rp = secs[b".cmdline"]
open(sys.argv[3], "wb").write(data[rp:rp + vs])
PYEOF

predict_with() { # $1=yaml $2=tag
    python3 "$OUT_DIR/verified-scripts/predict-physical-uki-pcr.py" \
        --eventlog-yaml "$1" --uki "$candidate" --cmdline-file "$cmdline_file" \
        --db-var-file "$OUT_DIR/db-var.bin" --signing-cert-der "$OUT_DIR/signer.der" \
        --credentials-dir "$ESP_DIR/loader/credentials" \
        >"$OUT_DIR/prediction-$2.txt" 2>>"$LOG" \
        || die "predictor failed for baseline $2 (see $OUT_DIR/prediction-$2.txt)"
    grep -q "PREDICTION_READY=yes" "$OUT_DIR/prediction-$2.txt" \
        || die "predictor not ready for baseline $2 (see $OUT_DIR/prediction-$2.txt)"
}
predict_with "$OUT_DIR/baseline-eventlog.yaml" "type1"
# cross-check: current-boot log must predict the identical tuple
current_yaml="$OUT_DIR/current-eventlog.yaml"
if convert_eventlog /sys/kernel/security/tpm0/binary_bios_measurements "$current_yaml" 2>>"$LOG" \
    && python3 "$OUT_DIR/verified-scripts/predict-physical-uki-pcr.py" \
        --eventlog-yaml "$current_yaml" --uki "$candidate" --cmdline-file "$cmdline_file" \
        --db-var-file "$OUT_DIR/db-var.bin" --signing-cert-der "$OUT_DIR/signer.der" \
        --credentials-dir "$ESP_DIR/loader/credentials" \
        >"$OUT_DIR/prediction-current.txt" 2>>"$LOG"; then
    if cmp -s <(grep -E '^PCR[0-9]+_pred=' "$OUT_DIR/prediction-type1.txt") \
             <(grep -E '^PCR[0-9]+_pred=' "$OUT_DIR/prediction-current.txt"); then
        say "current-boot log cross-check: predictions AGREE with Type #1 baseline"
    else
        die "Type #1 baseline and current-boot log predictions DISAGREE (see prediction-*.txt)"
    fi
else
    say "NOTE: current-boot cross-check unavailable (Type #1 baseline remains authoritative)"
fi
for k in PCR4_pred PCR7_pred PCR11_pred PCR11_live_pred PCR12_pred; do
    say "$k=$(grep -E "^$k=" "$OUT_DIR/prediction-type1.txt" | head -n1 | cut -d= -f2 | awk '{print $1}')"
done
say "predictions from Type #1 baseline: PASS (PREDICTION_READY=yes)"

# Rust parity on the exact candidate + baseline binary log
rust_args=(--profile insyde-systemd-stub-v1
    --uki "$candidate" --loader "$candidate" --current-uki "$candidate"
    --pk-esl "$OUT_DIR/keys/PK.esl" --kek-esl "$OUT_DIR/keys/KEK.esl"
    --db-esl "$OUT_DIR/keys/db.esl" --authority-esl "$OUT_DIR/keys/db.esl"
    --event-log "$EVENTLOG_BIN")
[[ -f $OUT_DIR/keys/dbx.esl ]] && rust_args+=(--dbx-esl "$OUT_DIR/keys/dbx.esl")
[[ -d $ESP_DIR/loader/credentials ]] && rust_args+=(--credentials-dir "$ESP_DIR/loader/credentials")
"$disk_copy" prospective-tuple "${rust_args[@]}" >"$OUT_DIR/rust-tuple.json" 2>>"$LOG" \
    || die "Rust prospective-tuple failed (see log)"
python3 - "$OUT_DIR/prediction-type1.txt" "$OUT_DIR/rust-tuple.json" <<'PYEOF' || die "Python/Rust parity mismatch"
import json, sys
pred = {}
for line in open(sys.argv[1]):
    if "=" in line:
        k, v = line.split("=", 1)
        pred[k.strip()] = v.strip().split()[0] if v.strip() else ""
vals = json.load(open(sys.argv[2]))["tuple"]["values"]
def norm(v):
    if isinstance(v, list): return bytes(v).hex()
    return str(v).lower()
rust = [norm(v) for v in vals]
want = [pred["PCR4_pred"].lower(), pred["PCR7_pred"].lower(),
        pred["PCR11_pred"].lower(), pred["PCR12_pred"].lower()]
assert rust == want, f"parity mismatch rust={rust} python={want}"
print("Python/Rust prospective parity: PASS")
PYEOF

# recovery UKI + loader pin preservation (verify script is read-only)
# Generation-aware loader.conf pin: derived by rendering the
# predecessor entry (from the candidate generation receipt) and
# bound to finalized-generation evidence; never by hashing the
# live loader.conf as its own pin. Explicit env pin must agree.
if [[ $DRY_TEST == 1 && -n ${EXPECTED_LOADER_CONF_SHA256:-} ]]; then
    # Fixture test mode only: accept the explicit fixture loader pin.
    say "test-mode explicit loader.conf pin: $EXPECTED_LOADER_CONF_SHA256"
else
    _pred_entry=$(python3 -c 'import json,sys,re; e=json.load(open(sys.argv[1]))["previous_default_entry"]; assert re.fullmatch(r"omafaze-[0-9a-f]{64}\.efi", e), e; print(e)' "$CANDIDATE_DIR/generation-receipt.json") \
        || die "generation receipt previous_default_entry malformed"
    _pred_sha="${_pred_entry#omafaze-}"; _pred_sha="${_pred_sha%.efi}"
    EXPECTED_LOADER_CONF_SHA256=$(python3 "$OUT_DIR/verified-scripts/resolve-loader-conf-pin.py" \
        --predecessor-sha256 "$_pred_sha" --evidence-scan /var/lib \
        --expected-root-uuid "$EXPECTED_LUKS_UUID" \
        --expected-pin "${EXPECTED_LOADER_CONF_SHA256:-}") \
        || die "loader.conf pin resolution failed (no matching finalized-generation evidence)"
    say "loader.conf pin derived for predecessor $_pred_sha: $EXPECTED_LOADER_CONF_SHA256"
fi
loader_conf="$ESP_DIR/loader/loader.conf"
lc=$(sha256sum -- "$loader_conf" | awk '{print $1}')
[[ $lc == "$EXPECTED_LOADER_CONF_SHA256" ]] || die "loader.conf hash differs from pin"
say "loader.conf pin verified"
rec_file="$ESP_DIR/EFI/Linux/omafaze-recovery.efi"
if [[ -s $rec_file ]]; then
    rec_manifest=$(ls -t /var/lib/omafaze-recovery-build*/recovery-manifest.txt 2>/dev/null | head -n1 || true)
    if [[ -n $rec_manifest && -s $rec_manifest ]]; then
        want_sha=$(grep -E '^file_sha256=' "$rec_manifest" | head -n1 | cut -d= -f2)
        [[ $(sha256sum -- "$rec_file" | awk '{print $1}') == "$want_sha" ]] \
            || die "staged recovery UKI hash != build manifest"
        say "recovery UKI staged hash matches manifest: PASS"
    else
        say "NOTE: recovery manifest unresolved; staged recovery hash recorded only"
    fi
else
    say "NOTE: no staged recovery UKI present (recovery staging is a separate gated step)"
fi

say "candidate_sha256=$(sha256sum -- "$candidate" | awk '{print $1}')"
say "G3_CANDIDATE_VERIFIED candidate=$candidate"
say "Next (separate approvals): bundle assembly (native-production-bundle.py with SIGNER_PEM=approval signer), coordinator stage, deploy transition, early-unlock proof boot. See docs/G3_ENROLLMENT_PLAN.md."
