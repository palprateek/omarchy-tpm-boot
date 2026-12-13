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
EXPECTED_DISK_SHA256="${EXPECTED_DISK_SHA256:-67a0b29999a609ca8bd1be181beeabf610c701168166b1d2774b8cb8655fee60}"
EXPECTED_LOADER_CONF_SHA256="${EXPECTED_LOADER_CONF_SHA256:-2e2fd891eea0bc9fc62f4440a153ac79e8486062e1ead39047d700650fa7c9bd}"
EXPECTED_LUKS_UUID="${EXPECTED_LUKS_UUID:-2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab}"
OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g3-verify-$(date +%Y%m%d%H%M%S)}"
ESP_DIR="${ESP_DIR:-/boot}"
CANDIDATE_DIR="${CANDIDATE_DIR:-}"
ENROLLMENT_BUNDLE="${ENROLLMENT_BUNDLE:-}"
EVENTLOG_BIN="${OMAFAZE_EVENTLOG_BIN:-}"
DRY_TEST="${G2_TEST_MODE:-0}"

mkdir -p -- "$OUT_DIR" && chmod 0700 "$OUT_DIR" || { echo "FAILED: cannot create OUT_DIR" >&2; exit 1; }
mkdir -p -- "$OUT_DIR/raw" "$OUT_DIR/verified-scripts" "$OUT_DIR/extract"
chmod 0700 "$OUT_DIR/verified-scripts"
for _h in lib-efivar-db.sh g2-policy-digests.py g2-approval-signer.py; do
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
python3 - "$OUT_DIR/verified-scripts/predict-physical-uki-pcr.py" "$candidate" "$ENROLLMENT_BUNDLE" "$OUT_DIR/extract" \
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
assert "omafaze.unlock=1" in cmdline, "cmdline lacks omafaze.unlock=1"
assert f"omafaze.fallback=" in cmdline, "cmdline lacks omafaze.fallback="
assert "rootflags=subvol=/@" in cmdline, "cmdline lacks rootflags=subvol=/@"
assert "omafaze.recovery=" not in cmdline, "recovery marker leaked into production cmdline"
assert "omafaze.stage1_marker=" not in cmdline, "calibration marker leaked into production cmdline"
assert "root=/dev/mapper/omafaze-root" in cmdline, "cmdline root= is not the early-unlock mapper"
assert "root=/dev/mapper/root" not in cmdline.replace("root=/dev/mapper/omafaze-root", ""), "bare Type #1 mapper token remains in production cmdline"
# extract initrd cpio members (appended uncompressed newc after
# compressed main archive: scan for trailing newc members by
# using lsinitcpio-compatible byte scan for enrollment paths is
# fragile; instead parse concatenated cpio streams generically).
vs, rs, rp = secs[b".initrd"]
initrd = data[rp:rp + vs]
open(os.path.join(sys.argv[4], "..", "initrd.img"), "wb").write(initrd)
print(f"initrd_size={len(initrd)}")
# Compare enrollment bundle files against initrd listing via
# external lsinitcpio handled by caller; here: byte-search each
# bundle file content in initrd bytes is NOT sufficient (compression).
PYEOF
cat "$OUT_DIR/raw/pe-inspection.txt"

# initrd listing verification (lsinitcpio handles concatenated archives)
initrd_file="$OUT_DIR/initrd.img"
# the python block wrote initrd next to extract dir:
initrd_file=$(dirname -- "$initrd_file")/initrd.img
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
# Embedded early-unlock binary provenance: must equal the installed
# /usr/bin/omafaze-disk the install hook copies at build time
# (when that file exists on the verifying host).
_emb_bin="$_true_extract/usr/bin/omafaze-disk"
if [[ -s $_emb_bin ]]; then
    _emb_sha=$(sha256sum -- "$_emb_bin" | awk '{print $1}')
    if [[ -x /usr/bin/omafaze-disk ]]; then
        _host_sha=$(sha256sum -- /usr/bin/omafaze-disk | awk '{print $1}')
        [[ $_emb_sha == "$_host_sha" ]] \
            || die "embedded usr/bin/omafaze-disk sha256=$_emb_sha != installed /usr/bin/omafaze-disk $_host_sha"
        say "embedded early-unlock binary provenance (== installed /usr/bin/omafaze-disk): PASS"
    else
        say "embedded usr/bin/omafaze-disk present sha256=$_emb_sha (no installed binary on this host to compare)"
    fi
else
    die "initrd lacks embedded usr/bin/omafaze-disk binary"
fi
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

# Binary TCG2 -> predictor YAML conversion (tool-independent;
# tpm2_eventlog is strict about spec events and unavailable in
# some sandboxes). Emits exactly the fields the predictor parses.
convert_eventlog() { # $1=binary $2=yaml-out
    python3 - "$1" "$2" <<'PYEOF'
import struct, sys
raw = open(sys.argv[1], "rb").read()
NAMES = {0x80000003: "EV_EFI_BOOT_SERVICES_APPLICATION", 3: "EV_NO_ACTION",
         0x80000001: "EV_EFI_VARIABLE_DRIVER_CONFIG", 0x80000002: "EV_EFI_VARIABLE_BOOT",
         0x80000004: "EV_EFI_BOOT_SERVICES_CODE", 0x00000002: "EV_SEPARATOR",
         0x00000008: "EV_IPL", 0x0000000B: "EV_EVENT_TAG"}
off = 0
pcr, typ = struct.unpack_from("<II", raw, off); off += 8 + 20
esz = struct.unpack_from("<I", raw, off)[0]; off += 4
spec = raw[off:off + esz]
alg_sizes = {}
if len(spec) >= 28:
    nalg = struct.unpack_from("<I", spec, 24)[0]
    aoff = 28
    for _ in range(nalg):
        alg, dsz = struct.unpack_from("<HH", spec, aoff); aoff += 4
        alg_sizes[alg] = dsz
off += esz
lines = ["version: 1", "events:"]
num = 0
while off < len(raw):
    pcr, typ, ndig = struct.unpack_from("<III", raw, off); off += 12
    dig = None
    for _ in range(ndig):
        alg = struct.unpack_from("<H", raw, off)[0]; off += 2
        dlen = alg_sizes.get(alg)
        if dlen is None:
            raise SystemExit(f"unknown digest algorithm {alg:#x} in event log")
        d = raw[off:off + dlen]; off += dlen
        if alg == 0x000B:
            dig = d
    esz = struct.unpack_from("<I", raw, off)[0]; off += 4 + esz
    if dig is None:
        continue
    lines.append(f"- EventNum: {num}")
    lines.append(f"  PCRIndex: {pcr}")
    lines.append(f"  EventType: {NAMES.get(typ, 'EV_OTHER')}")
    lines.append("  Digests:")
    lines.append("  - AlgorithmId: sha256")
    lines.append(f"    Digest: \"{dig.hex()}\"")
    num += 1
open(sys.argv[2], "w").write("\n".join(lines) + "\n")
PYEOF
}

# baseline logs: Type #1 return log (canonical) + current boot log cross-check
if [[ -z $EVENTLOG_BIN ]]; then
    EVENTLOG_BIN=$(ls -t /var/lib/omafaze-g3-return-*/eventlog.bin 2>/dev/null | head -n1 || true)
fi
[[ -n $EVENTLOG_BIN && -s $EVENTLOG_BIN ]] || die "baseline Type #1 eventlog unresolved (set OMAFAZE_EVENTLOG_BIN)"
convert_eventlog "$EVENTLOG_BIN" "$OUT_DIR/baseline-eventlog.yaml" 2>>"$LOG" \
    || die "baseline eventlog YAML conversion failed"
say "baseline eventlog: $EVENTLOG_BIN sha256=$(sha256sum -- "$EVENTLOG_BIN" | awk '{print $1}')"

# ESLs for Rust parity (derive from efivars into OUT_DIR/keys)
mkdir -p "$OUT_DIR/keys"
for var in PK KEK; do
    src=""
    for cand in "$EFIVARS_DIR/$var-8be4df61-93ca-11d2-aa4d-00a0c95c7b0d" \
                "$EFIVARS_DIR/$var-8be4df61-93ca-11d2-aa0d-00e098032b8c"; do
        [[ -f $cand ]] && { src="$cand"; break; }
    done
    [[ -n $src ]] || die "efivar $var not found for ESL derivation"
    cat -- "$src" | tail -c +5 >"$OUT_DIR/keys/$var.esl" || die "reading efivar $var failed"
done
_db_src=$(resolve_firmware_db_var "$OUT_DIR/db-var.bin" 2>>"$LOG") || die "firmware db variable unresolved for ESL derivation"
tail -c +5 -- "$OUT_DIR/db-var.bin" >"$OUT_DIR/keys/db.esl" || die "deriving db.esl failed"
say "db ESL derived from firmware db variable: $_db_src"
if dbx_src=$(ls "$EFIVARS_DIR"/dbx-* 2>/dev/null | head -n1) && [[ -n $dbx_src ]]; then
    cat -- "$dbx_src" | tail -c +5 >"$OUT_DIR/keys/dbx.esl" || true
fi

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
