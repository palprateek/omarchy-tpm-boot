#!/usr/bin/env bash
# Stage 1 prospective calibration preparation (Gate 8): build a
# genuinely distinct calibration UKI (inert cmdline marker), verify
# signature + Python/Rust prediction parity, and record the complete
# transcript -- all before any staging decision.
#
# ONE operator command (root):
#   sudo bash scripts/stage1-prospective-prepare.sh
#
# Env (all optional except where noted):
#   OUT_DIR        NEW output dir (default
#                  /var/lib/omafaze-stage1-prospective); must not
#                  exist with contents and must not be either
#                  preserved calibration directory.
#   MARKER         inert cmdline marker token value (default
#                  stage1-prospective-1; validated by prepare).
#   SOURCE_ENTRY   Type #1 source entry filename (default
#                  omarchy-c4f909f1-linux-omarchy-11f303224825.conf
#                  on the Gate 8 host; resolution falls back to
#                  loader.conf default when unset there).
#   EVENTLOG_YAML / EVENTLOG_BIN  paired pre-boot log overrides;
#                  default: capture both YAML and binary forms of
#                  the CURRENT boot log (replacement model in both
#                  predictors handles Type #1 and UKI logs).
#   SIGNING_KEY / SIGNING_CERT    default: sbctl db material when
#                  present (/var/lib/sbctl/keys/db/), else prepare
#                  defaults.
#   ESL_DIR        PK.esl/KEK.esl/db.esl[/dbx.esl] for the Rust
#                  parity CLI (default /var/lib/omafaze-disk/keys).
#   OMAFAZE_DISK_BIN  Rust binary (default /usr/bin/omafaze-disk).
#   ESP_DIR        ESP root (default /boot).
#
# This script never writes to the ESP, never stages, never reboots,
# and never touches the preserved calibration directories. It stops
# (STOP gate) before privileged staging/reboot approval. An existing
# staged calibration UKI on the ESP is inventoried (hashes only) and
# left untouched: staging a different candidate over it requires
# separate approval (gated cleanup), never done here.
set -Eeuo pipefail
umask 077

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
prepare="$script_dir/prepare-stage1-calibration.sh"
predictor="$script_dir/predict-physical-uki-pcr.py"
for f in "$prepare" "$predictor"; do
    [[ -f $f ]] || { echo "FAILED: required script missing: $f" >&2; exit 1; }
done
for tool in python3 openssl sha256sum sbverify; do
    command -v "$tool" >/dev/null 2>&1 || { echo "FAILED: required tool not found: $tool" >&2; exit 1; }
done
[[ $EUID -eq 0 ]] || { echo "FAILED: must run as root (ESP loader entries, efivars, credentials)" >&2; exit 1; }

OUT_DIR="${OUT_DIR:-}"
# Default to a fresh timestamped directory so a retry after a
# failed attempt never collides with (or overwrites) partial
# evidence from the failed run.
if [[ -z $OUT_DIR ]]; then
    OUT_DIR="/var/lib/omafaze-stage1-prospective-$(date +%Y%m%d%H%M%S)"
fi
MARKER="${MARKER:-stage1-prospective-1}"
ESP_DIR="${ESP_DIR:-/boot}"
EFIVARS_DIR="${EFIVARS_DIR:-/sys/firmware/efi/efivars}"
export EFIVARS_DIR
ESL_DIR="${ESL_DIR:-/var/lib/omafaze-disk/keys}"
OMAFAZE_DISK_BIN="${OMAFAZE_DISK_BIN:-}"
PRESERVED_ORIGINAL="${PRESERVED_ORIGINAL:-/var/lib/omafaze-stage1}"
PRESERVED_REVALIDATION="${PRESERVED_REVALIDATION:-/var/lib/omafaze-stage1-revalidation}"

case "$OUT_DIR" in
    "$PRESERVED_ORIGINAL"|"$PRESERVED_REVALIDATION"|/boot|/boot/*)
        echo "FAILED: OUT_DIR=$OUT_DIR must be a NEW off-ESP directory distinct from preserved calibration dirs" >&2; exit 1 ;;
esac
if [[ -e $OUT_DIR && -n $(ls -A -- "$OUT_DIR" 2>/dev/null) ]]; then
    echo "FAILED: OUT_DIR=$OUT_DIR already exists and is non-empty (partial evidence from a previous attempt is preserved untouched); choose a NEW directory, e.g. OUT_DIR=${OUT_DIR}-retry" >&2
    exit 1
fi
mkdir -p -- "$OUT_DIR"
chmod 0700 "$OUT_DIR"

# Current-boot event log capture (binary for Rust, YAML for Python).
eventlog_bin="${EVENTLOG_BIN:-$OUT_DIR/eventlog.bin}"
eventlog_yaml="${EVENTLOG_YAML:-$OUT_DIR/eventlog.yaml}"
if [[ -z ${EVENTLOG_BIN:-} ]]; then
    cat -- /sys/kernel/security/tpm0/binary_bios_measurements >"$eventlog_bin" \
        || { echo "FAILED: cannot read /sys/kernel/security/tpm0/binary_bios_measurements" >&2; exit 1; }
fi
if [[ -z ${EVENTLOG_YAML:-} ]]; then
    tpm2_eventlog "$eventlog_bin" >"$eventlog_yaml" \
        || { echo "FAILED: tpm2_eventlog conversion of $eventlog_bin failed" >&2; exit 1; }
fi
[[ -f $eventlog_bin && -f $eventlog_yaml ]] \
    || { echo "FAILED: event log capture incomplete (EVENTLOG_BIN/EVENTLOG_YAML paired overrides required)" >&2; exit 1; }
echo "event log: bin=$eventlog_bin sha256=$(sha256sum -- "$eventlog_bin" | awk '{print $1}')"
echo "event log: yaml=$eventlog_yaml sha256=$(sha256sum -- "$eventlog_yaml" | awk '{print $1}')"

# Signing material defaults for the Gate 8 host.
signing_env=()
if [[ -z ${SIGNING_KEY:-} && -f /var/lib/sbctl/keys/db/db.key && -f /var/lib/sbctl/keys/db/db.pem ]]; then
    signing_env+=(SIGNING_KEY=/var/lib/sbctl/keys/db/db.key SIGNING_CERT=/var/lib/sbctl/keys/db/db.pem)
fi

echo "== building distinct prospective candidate (marker=$MARKER) =="
env "${signing_env[@]}" \
    OUT_DIR="$OUT_DIR" \
    EVENTLOG_YAML="$eventlog_yaml" \
    CANDIDATE_MARKER="$MARKER" \
    SOURCE_ENTRY="${SOURCE_ENTRY:-}" \
    bash "$prepare" --build
echo "prepare: BUILD_AND_PREDICTION_OK (PREDICTION_READY=yes enforced by prepare)"

candidate="$OUT_DIR/candidate.efi"
prediction="$OUT_DIR/prediction.txt"
[[ -f $candidate && -f $prediction ]] || { echo "FAILED: prepare outputs missing in $OUT_DIR" >&2; exit 1; }

# Signature verification (independent re-check) + signer identity.
verify_cert="${SIGNING_CERT:-}"
if [[ -z $verify_cert ]]; then
    if [[ -f /var/lib/sbctl/keys/db/db.pem ]]; then verify_cert=/var/lib/sbctl/keys/db/db.pem
    else verify_cert=/var/lib/omarchy/boot/keys/db.crt; fi
fi
sbverify --cert "$verify_cert" "$candidate" >/dev/null \
    || { echo "FAILED: sbverify of fresh candidate failed (cert=$verify_cert)" >&2; exit 1; }
echo "signature: sbverify OK"
signer_subject=""; signer_issuer=""; signer_serial=""; signer_fingerprint=""
if [[ -f $OUT_DIR/signer.pem ]]; then
    signer_subject=$(openssl x509 -in "$OUT_DIR/signer.pem" -noout -subject 2>/dev/null || true)
    signer_issuer=$(openssl x509 -in "$OUT_DIR/signer.pem" -noout -issuer 2>/dev/null || true)
    signer_serial=$(openssl x509 -in "$OUT_DIR/signer.pem" -noout -serial 2>/dev/null || true)
    signer_fingerprint=$(openssl x509 -in "$OUT_DIR/signer.pem" -noout -fingerprint -sha256 2>/dev/null || true)
fi

pred_val() { awk -F= -v k="$1" '$1==k{print $2; exit}' "$prediction" | awk '{print $1}'; }

# Distinctness vs preserved original candidate (signed content).
python3 - "$predictor" "$candidate" "$PRESERVED_ORIGINAL/candidate.efi" "$ESP_DIR/EFI/Linux/omafaze-calibration.efi" \
    >"$OUT_DIR/distinctness.txt" <<'PYEOF' || { echo "FAILED: distinctness inspection failed" >&2; exit 1; }
import hashlib, importlib.util, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
auths = []
for path in sys.argv[2:]:
    try:
        data = open(path, "rb").read()
    except OSError as exc:
        print(f"{path}: absent/unreadable ({exc.__class__.__name__})")
        auths.append(None)
        continue
    auth = mod.pe_authenticode_sha256(data).hex()
    auths.append(auth)
    print(f"{path}: file_sha256={hashlib.sha256(data).hexdigest()} authenticode_sha256={auth}")
if auths[0] is not None and len(auths) > 1 and auths[1] is not None:
    print("DISTINCT_FROM_ORIGINAL=" + ("yes" if auths[0] != auths[1] else "NO"))
if auths[0] is not None and len(auths) > 2 and auths[2] is not None:
    print("DISTINCT_FROM_STAGED=" + ("yes" if auths[0] != auths[2] else "NO"))
PYEOF
cat "$OUT_DIR/distinctness.txt"
grep -qx "DISTINCT_FROM_ORIGINAL=yes" "$OUT_DIR/distinctness.txt" \
    || { echo "FAILED: fresh candidate signed content is NOT distinct from preserved original candidate" >&2; exit 1; }

# Rust parity for this exact candidate (Insyde prospective tuple).
# Binary discovery: explicit OMAFAZE_DISK_BIN env wins; otherwise
# repo-local cargo builds, then the installed path, then PATH.
# (The physical Gate 8 host has no /usr/bin/omafaze-disk install;
# the repo target/debug build from `cargo build --features
# production-issuer` is the intended binary there.)
find_rust_binary() {
    if [[ -n ${OMAFAZE_DISK_BIN:-} ]]; then
        printf '%s' "$OMAFAZE_DISK_BIN"
        return 0
    fi
    local cand
    for cand in "$script_dir/../target/debug/omafaze-disk" \
                "$script_dir/../target/release/omafaze-disk" \
                "/usr/bin/omafaze-disk" \
                "$(command -v omafaze-disk || true)"; do
        if [[ -n $cand && -x $cand ]]; then
            printf '%s' "$cand"
            return 0
        fi
    done
    return 1
}
OMAFAZE_DISK_BIN=$(find_rust_binary) || {
    echo "FAILED: omafaze-disk Rust binary not found (tried: \$script_dir/../target/debug/omafaze-disk, \$script_dir/../target/release/omafaze-disk, /usr/bin/omafaze-disk, PATH); build it with: cargo build --locked --features production-issuer --bin omafaze-disk, or set OMAFAZE_DISK_BIN=<path>" >&2
    exit 1
}
[[ -x $OMAFAZE_DISK_BIN ]] || { echo "FAILED: Rust binary not executable: $OMAFAZE_DISK_BIN (set OMAFAZE_DISK_BIN)" >&2; exit 1; }
echo "rust binary: $OMAFAZE_DISK_BIN"
# ESL inputs: prefer ESL_DIR; otherwise derive signature lists from
# the live efivar blobs (strip the 4-byte attributes) into OUT_DIR.
# The Insyde Rust path consumes db/dbx/authority; PK/KEK are CLI-
# required but unused there, and are derived for completeness.
esl_note="ESL_DIR=$ESL_DIR"
if [[ ! -f $ESL_DIR/PK.esl || ! -f $ESL_DIR/KEK.esl || ! -f $ESL_DIR/db.esl ]]; then
    derived_esl="$OUT_DIR/esl"
    mkdir -p -- "$derived_esl"
    efivar_strip() { # $1=variable name $2=dest
        local _guid="8be4df61-93ca-11d2-aa0d-00e098032b8c"
        if [[ $1 == dbx ]]; then _guid="d719b2cb-3d3a-4596-a3bc-dad00e67656f"; fi
        local _f _g _first="" _tmp
        for _f in "$EFIVARS_DIR/$1"-*; do
            [[ -e $_f || -L $_f ]] || continue
            _g="${_f##*/}"; _g="${_g#"$1"-}"; _g="${_g,,}"
            if [[ $_g != "$_guid" ]]; then
                echo "NOTE: ignoring non-spec GUID $_g for efivar $1 ($_f)" >&2
                continue
            fi
            if [[ ! -f $_f || -L $_f ]]; then
                [[ -n $_first ]] && rm -f -- "$_first"
                echo "FAILED: efivar $1 ($_f) is not a regular file" >&2
                exit 1
            fi
            _tmp=$(mktemp "$OUT_DIR/esl.XXXXXX") || exit 1
            cat -- "$_f" | tail -c +5 >"$_tmp" || { rm -f -- "$_tmp"; [[ -n $_first ]] && rm -f -- "$_first"; exit 1; }
            if [[ -n $_first ]]; then
                if ! cmp -s "$_tmp" "$_first"; then
                    rm -f -- "$_tmp" "$_first"
                    echo "FAILED: ambiguous efivar $1: disagreeing $_guid copies" >&2
                    exit 1
                fi
                rm -f -- "$_tmp"
            else
                _first="$_tmp"
            fi
        done
        [[ -n $_first ]] || return 1
        mv -f -- "$_first" "$2"
    }
    efivar_strip PK "$derived_esl/PK.esl" || { cp -- "$OUT_DIR/db-var.bin" "$derived_esl/PK.esl.tmp" && tail -c +5 "$derived_esl/PK.esl.tmp" >"$derived_esl/PK.esl" && rm -f -- "$derived_esl/PK.esl.tmp"; echo "NOTE: PK efivar not found; PK.esl placeholder derived from db (unused by Insyde path)"; }
    efivar_strip KEK "$derived_esl/KEK.esl" || { tail -c +5 "$OUT_DIR/db-var.bin" >"$derived_esl/KEK.esl"; echo "NOTE: KEK efivar not found; KEK.esl placeholder derived from db (unused by Insyde path)"; }
    tail -c +5 "$OUT_DIR/db-var.bin" >"$derived_esl/db.esl"
    if efivar_strip dbx "$derived_esl/dbx.esl"; then :; fi
    ESL_DIR="$derived_esl"
    esl_note="derived-from-efivars=$derived_esl (ESL_DIR override was incomplete)"
    echo "ESL inputs derived from live efivars into $derived_esl"
fi
rust_args=(--profile insyde-systemd-stub-v1
    --uki "$candidate" --loader "$candidate" --current-uki "$candidate"
    --pk-esl "$ESL_DIR/PK.esl" --kek-esl "$ESL_DIR/KEK.esl"
    --db-esl "$ESL_DIR/db.esl" --authority-esl "$ESL_DIR/db.esl"
    --event-log "$eventlog_bin")
if [[ -f $ESL_DIR/dbx.esl ]]; then
    rust_args+=(--dbx-esl "$ESL_DIR/dbx.esl")
fi
if [[ -d $ESP_DIR/loader/credentials ]]; then
    rust_args+=(--credentials-dir "$ESP_DIR/loader/credentials")
fi
"$OMAFAZE_DISK_BIN" prospective-tuple "${rust_args[@]}" >"$OUT_DIR/rust-tuple.json" \
    || { echo "FAILED: Rust prospective-tuple (Insyde) failed; see $OUT_DIR/rust-tuple.json" >&2; exit 1; }
echo "rust prospective-tuple: OK ($OUT_DIR/rust-tuple.json)"

parity_ok=1
for spec in "PCR4_pred 0" "PCR7_pred 1" "PCR11_pred 2" "PCR12_pred 3"; do
    read -r key idx <<<"$spec"
    py_val=$(pred_val "$key")
    rust_val=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tuple"]["values"][int(sys.argv[2])])' \
        "$OUT_DIR/rust-tuple.json" "$idx")
    # Rust JSON encodes Hash as byte array or hex depending on serde;
    # normalise both ways.
    rust_hex=$(python3 - "$rust_val" <<'PYEOF'
import sys
v = sys.argv[1].strip()
if v.startswith("["):
    import json
    print(bytes(json.loads(v)).hex())
else:
    print(v.lower())
PYEOF
)
    if [[ -n $py_val && $py_val == "$rust_hex" ]]; then
        echo "PARITY $key MATCH $py_val"
    else
        echo "PARITY $key MISMATCH python=${py_val:-missing} rust=${rust_hex:-missing}"
        parity_ok=0
    fi
done
[[ $parity_ok -eq 1 ]] || { echo "FAILED: Python/Rust prediction parity mismatch for this candidate" >&2; exit 1; }

# Credential inventory (names/sizes/hashes only -- never contents).
cred_inventory="$OUT_DIR/credential-inventory.txt"
{
    echo "credentials_dir=$ESP_DIR/loader/credentials"
    if [[ -d $ESP_DIR/loader/credentials ]]; then
        for f in "$ESP_DIR"/loader/credentials/*.cred; do
            [[ -f $f ]] || continue
            echo "cred name=$(basename -- "$f") size=$(stat -c%s -- "$f") sha256=$(sha256sum -- "$f" | awk '{print $1}')"
        done
    else
        echo "cred none (directory absent)"
    fi
    echo "boot_secret_mixin_present=$([[ -f $ESP_DIR/loader/boot-secret-mixin ]] && echo yes || echo no)"
} >"$cred_inventory"
cat "$cred_inventory"

# External pre-unlock input inventory (audit evidence, read-only).
{
    echo "esp_external_inputs:"
    if [[ -n ${SOURCE_ENTRY:-} && -f $ESP_DIR/loader/entries/$SOURCE_ENTRY ]]; then
        echo "source_entry=$SOURCE_ENTRY"
        grep -E "^(linux|initrd|options)" "$ESP_DIR/loader/entries/$SOURCE_ENTRY" \
            | sed -E 's/^(options).*/\1 <redacted-values-count-only>/' || true
    fi
    for d in addons extensions confext; do
        if [[ -d $ESP_DIR/loader/$d ]]; then
            echo "loader/$d present files=$(find "$ESP_DIR/loader/$d" -type f | wc -l)"
        else
            echo "loader/$d absent"
        fi
    done
    extra_d=$( { find "$ESP_DIR/EFI/Linux" -maxdepth 1 -name '*.extra.d' 2>/dev/null || true; } | wc -l )
    echo "uki_extra_d_dirs=$extra_d"
} >"$OUT_DIR/external-inputs.txt"
cat "$OUT_DIR/external-inputs.txt"

# Existing staged calibration UKI accounting (never modified here).
staged_accounting="$OUT_DIR/staged-accounting.txt"
{
    uki="$ESP_DIR/EFI/Linux/omafaze-calibration.efi"
    entry="$ESP_DIR/loader/entries/omafaze-calibration.conf"
    if [[ -f $uki ]]; then
        echo "staged_uki_present=yes path=$uki sha256=$(sha256sum -- "$uki" | awk '{print $1}')"
    else
        echo "staged_uki_present=no path=$uki"
    fi
    if [[ -f $entry ]]; then
        echo "staged_entry_present=yes path=$entry sha256=$(sha256sum -- "$entry" | awk '{print $1}')"
    else
        echo "staged_entry_present=no path=$entry"
    fi
    grep -E "^DISTINCT_FROM_STAGED=" "$OUT_DIR/distinctness.txt" || echo "DISTINCT_FROM_STAGED=unchecked (no staged UKI readable)"
} >"$staged_accounting"
cat "$staged_accounting"

# Complete transcript (recorded before any boot).
transcript="$OUT_DIR/prospective-transcript.txt"
{
    echo "stage1_prospective_transcript=1"
    echo "marker=$MARKER"
    echo "out_dir=$OUT_DIR"
    echo "candidate_file=$candidate"
    echo "candidate_file_sha256=$(sha256sum -- "$candidate" | awk '{print $1}')"
    echo "candidate_size=$(stat -c%s -- "$candidate")"
    echo "candidate_authenticode_sha256=$(pred_val UKI_authenticode_sha256)"
    echo "signer_subject=$signer_subject"
    echo "signer_issuer=$signer_issuer"
    echo "signer_serial=$signer_serial"
    echo "signer_fingerprint_sha256=$signer_fingerprint"
    echo "signature_verification=sbverify-ok"
    echo "cmdline_file=$OUT_DIR/cmdline.txt"
    echo "cmdline_sha256=$(sha256sum -- "$OUT_DIR/cmdline.txt" | awk '{print $1}')"
    for k in PCR4_pred PCR7_pred PCR9_pred PCR11_pred PCR11_live_pred PCR12_pred PREDICTION_READY; do
        echo "$k=$(pred_val "$k")"
    done
    echo "eventlog_bin_sha256=$(sha256sum -- "$eventlog_bin" | awk '{print $1}')"
    echo "eventlog_yaml_sha256=$(sha256sum -- "$eventlog_yaml" | awk '{print $1}')"
    echo "db_var_source=$(awk -F= '$1=="db_var_source"{print $2}' "$OUT_DIR/calibration-manifest.txt" 2>/dev/null || echo unknown)"
    echo "esl_inputs=$esl_note"
    echo "rust_binary=$OMAFAZE_DISK_BIN"
    echo "rust_tuple_file=rust-tuple.json"
    echo "rust_tuple_sha256=$(sha256sum -- "$OUT_DIR/rust-tuple.json" | awk '{print $1}')"
    echo "parity=python-rust-match (PCR4/7/11/12)"
    echo "distinct_from_original=$(grep '^DISTINCT_FROM_ORIGINAL=' "$OUT_DIR/distinctness.txt" | cut -d= -f2)"
    echo "credential_inventory_file=credential-inventory.txt"
    echo "external_inputs_file=external-inputs.txt"
    echo "staged_accounting_file=staged-accounting.txt"
    echo "prediction_file=prediction.txt"
    echo "prediction_sha256=$(sha256sum -- "$prediction" | awk '{print $1}')"
} >"$transcript"
chmod 0600 "$transcript" "$OUT_DIR/rust-tuple.json" "$OUT_DIR/distinctness.txt" \
    "$cred_inventory" "$OUT_DIR/external-inputs.txt" "$staged_accounting" 2>/dev/null || true
echo "transcript: $transcript sha256=$(sha256sum -- "$transcript" | awk '{print $1}')"
cat "$transcript"

echo "PROSPECTIVE_CANDIDATE_READY candidate=$candidate authenticode=$(pred_val UKI_authenticode_sha256) prediction_ready=yes parity=match"
echo "STOP: privileged staging/reboot approval required next. Nothing was written to the ESP; preserved calibration dirs were only read; any existing staged calibration UKI was inventoried, not modified."
echo "Future staging note: if staged_accounting shows a present staged UKI distinct from this candidate, staging requires separate approval for the gated cleanup/replacement path first (stage script refuses to overwrite differing contents)."
