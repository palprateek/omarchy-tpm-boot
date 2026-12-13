#!/usr/bin/env bash
# Stage 1 retrospective revalidation diagnostic (Gate 8).
#
# One read-only operator command that revalidates the preserved
# calibration evidence WITHOUT rebuilding, rebooting, staging, or
# writing to the ESP or either calibration directory:
#
#   sudo bash scripts/stage1-revalidation-diagnose.sh
#
# It resolves the firmware `db` EFI variable (allowlisted GUIDs,
# sequential cat read -- see lib-efivar-db.sh), extracts the signer
# certificate from the preserved candidate UKI, re-runs the
# calibrated predictor against the preserved candidate + pre-boot
# event log, compares mandatory PCR predictions (4/7/11/12) against
# operator-supplied observed values when provided, and explains any
# raw file-hash difference between the original and rebuilt
# candidates by PE/Authenticode inspection (signed content vs the
# WIN_CERTIFICATE table, which sbsign regenerates per run).
#
# Optional env:
#   CALIB_DIR           preserved original calibration dir
#                       (default /var/lib/omafaze-stage1)
#   REVALIDATION_DIR    rebuilt candidate dir, for PE comparison
#                       (default /var/lib/omafaze-stage1-revalidation)
#   OUT_DIR             diagnostics output (default mktemp under /tmp)
#   ESP_DIR             ESP root for loader credentials (default /boot)
#   DB_VAR_FILE         explicit db variable copy (skip discovery)
#   OBSERVED_FILE       file with PCR4=/PCR7=/PCR11=/PCR12= hex lines
#   EXPECTED_PCR4/7/11/12  observed values (override OBSERVED_FILE)
# Outputs go only to OUT_DIR. This script never stages or boots
# anything and emits no staging instructions.
set -Eeuo pipefail
umask 077

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
predictor="$script_dir/predict-physical-uki-pcr.py"
[[ -f $predictor ]] || { echo "FAILED: predictor not found beside script: $predictor" >&2; exit 1; }
# shellcheck source=lib-efivar-db.sh
source "$script_dir/lib-efivar-db.sh"

for tool in python3 openssl sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || { echo "FAILED: required tool not found: $tool" >&2; exit 1; }
done

CALIB_DIR="${CALIB_DIR:-/var/lib/omafaze-stage1}"
REVALIDATION_DIR="${REVALIDATION_DIR:-/var/lib/omafaze-stage1-revalidation}"
ESP_DIR="${ESP_DIR:-/boot}"
OBSERVED_FILE="${OBSERVED_FILE:-}"
OUT_DIR="${OUT_DIR:-}"
if [[ -z $OUT_DIR ]]; then
    OUT_DIR=$(mktemp -d /tmp/omafaze-stage1-diagnose.XXXXXXXX)
fi
mkdir -p -- "$OUT_DIR"
chmod 0700 "$OUT_DIR"

if [[ $EUID -ne 0 ]]; then
    echo "NOTE: not running as root; loader credentials under $ESP_DIR/loader/credentials may be unreadable (PCR12 will report unavailable and readiness will fail closed)"
fi

candidate="$CALIB_DIR/candidate.efi"
eventlog="$CALIB_DIR/eventlog.yaml"
[[ -f $candidate ]] || { echo "FAILED: preserved candidate UKI missing: $candidate (CALIB_DIR=$CALIB_DIR)" >&2; exit 1; }
[[ -f $eventlog ]] || { echo "FAILED: preserved pre-boot event log missing: $eventlog (CALIB_DIR=$CALIB_DIR)" >&2; exit 1; }
echo "preserved candidate: $candidate sha256=$(sha256sum -- "$candidate" | awk '{print $1}')"
echo "preserved eventlog : $eventlog sha256=$(sha256sum -- "$eventlog" | awk '{print $1}')"

# Firmware db variable: explicit copy or allowlisted discovery.
if [[ -n ${DB_VAR_FILE:-} ]]; then
    [[ -f $DB_VAR_FILE ]] || { echo "FAILED: DB_VAR_FILE file missing: $DB_VAR_FILE" >&2; exit 1; }
    if [[ $DB_VAR_FILE != "$OUT_DIR/db-var.bin" ]]; then
        cat -- "$DB_VAR_FILE" >"$OUT_DIR/db-var.bin" \
            || { echo "FAILED: reading DB_VAR_FILE=$DB_VAR_FILE failed" >&2; exit 1; }
    fi
    db_var_source="env:DB_VAR_FILE=$DB_VAR_FILE"
else
    db_var_source=$(resolve_firmware_db_var "$OUT_DIR/db-var.bin") \
        || { echo "FAILED: firmware db variable unavailable; PCR 7 cannot be revalidated" >&2; exit 1; }
fi
echo "firmware db variable: source=$db_var_source sha256=$(sha256sum -- "$OUT_DIR/db-var.bin" | awk '{print $1}') size=$(stat -c%s -- "$OUT_DIR/db-var.bin")"

# Extract signer cert DER from the preserved candidate PKCS7.
signer_der="$OUT_DIR/signer.der"
if python3 - "$candidate" "$OUT_DIR/candidate.p7" <<'PYEOF' \
    && openssl pkcs7 -inform DER -in "$OUT_DIR/candidate.p7" -print_certs -out "$OUT_DIR/signer.pem" 2>/dev/null \
    && openssl x509 -in "$OUT_DIR/signer.pem" -outform DER -out "$signer_der" 2>/dev/null; then
import struct, sys
data = open(sys.argv[1], "rb").read()
pe = struct.unpack_from("<I", data, 0x3C)[0]
opt = pe + 4 + 20
certva, certsz = struct.unpack_from("<II", data, opt + 112 + 32)
if certva and certsz >= 8:
    dwlen = struct.unpack_from("<I", data, certva)[0]
    open(sys.argv[2], "wb").write(data[certva + 8:certva + dwlen])
else:
    sys.exit(1)
PYEOF
    echo "signer certificate extracted from preserved candidate PKCS7"
else
    echo "NOTE: signer certificate extraction failed; predictor signed-UKI detection will mark PCR7 unavailable"
    rm -f -- "$signer_der"
fi

predictor_args=(--eventlog-yaml "$eventlog" --uki "$candidate" --db-var-file "$OUT_DIR/db-var.bin")
if [[ -f $signer_der ]]; then
    predictor_args+=(--signing-cert-der "$signer_der")
fi
if [[ -f $CALIB_DIR/cmdline.txt ]]; then
    predictor_args+=(--cmdline-file "$CALIB_DIR/cmdline.txt")
fi
if [[ -d $ESP_DIR/loader/credentials ]]; then
    predictor_args+=(--credentials-dir "$ESP_DIR/loader/credentials")
fi
if [[ -f $ESP_DIR/loader/boot-secret-mixin ]]; then
    predictor_args+=(--boot-secret-present)
fi

predictor_rc=0
python3 "$predictor" "${predictor_args[@]}" >"$OUT_DIR/prediction.txt" || predictor_rc=$?
cat "$OUT_DIR/prediction.txt"

# PE / Authenticode inspection: explain raw file-hash differences.
{
    echo "== PE inspection (signed content vs certificate table) =="
    python3 - "$predictor" "$candidate" "$REVALIDATION_DIR/candidate.efi" <<'PYEOF'
import hashlib, importlib.util, struct, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

infos = []
for path in sys.argv[2:]:
    try:
        data = open(path, "rb").read()
    except OSError as exc:
        print(f"{path}: unreadable ({exc})")
        continue
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    timestamp = struct.unpack_from("<I", data, pe + 4 + 4)[0]
    certva, certsz = mod.pe_cert_table(data)
    cert_sha = hashlib.sha256(data[certva:certva + certsz]).hexdigest() if certva else "-"
    secs, _order = mod.pe_sections(data)
    sec_info = {}
    for name in sorted(secs):
        _vs, rs, rp = secs[name]
        sec_info[name] = hashlib.sha256(data[rp:rp + rs]).hexdigest()
    info = {
        "path": path,
        "size": len(data),
        "file_sha256": hashlib.sha256(data).hexdigest(),
        "authenticode": mod.pe_authenticode_sha256(data).hex(),
        "coff_timestamp": f"0x{timestamp:08x}",
        "cert_table": f"va={certva} size={certsz} sha256={cert_sha}",
        "sections": sec_info,
    }
    infos.append(info)
    print(f"{path}:")
    print(f"  file_sha256={info['file_sha256']} size={info['size']}")
    print(f"  authenticode_sha256={info['authenticode']}")
    print(f"  coff_timestamp={info['coff_timestamp']} cert_table[{info['cert_table']}]")
    for name in sorted(sec_info):
        print(f"  section {name.decode(errors='replace')} raw_sha256={sec_info[name]}")

if len(infos) == 2:
    a, b = infos
    if a["authenticode"] == b["authenticode"] and a["sections"] == b["sections"]:
        print("FILE-HASH-EXPLANATION: Authenticode (signed content: headers except")
        print("CheckSum/security-directory plus all sections) and every section payload")
        print("are IDENTICAL. The raw file-hash difference is confined to regions the")
        print("Authenticode hash excludes: the PE CheckSum field, the security data-")
        print("directory entry, and the WIN_CERTIFICATE (PKCS7) table at EOF, which")
        print("sbsign regenerates on every signing run (signingTime authenticated")
        print("attribute and signature bytes). Byte-for-byte reproducibility of the")
        print("signed file is therefore NOT expected and NOT claimed; equality of")
        print("Authenticode + section payloads is the correct equivalence criterion.")
    elif a["authenticode"] == b["authenticode"]:
        print("FILE-HASH-EXPLANATION: Authenticode identical but section payload set")
        print("differs in raw padding/metadata outside measured payloads; inspect")
        print("per-section raw hashes above. Do not claim byte-for-byte reproducibility.")
    else:
        print("FILE-HASH-EXPLANATION: Authenticode DIFFERS; signed content is not")
        print("equivalent. Investigate before any use.")
PYEOF
} | tee "$OUT_DIR/pe-inspection.txt"

# Observed-value comparison (only when the operator supplies values).
observed_for() {
    local pcr="PCR$1" val=""
    local env_name="EXPECTED_PCR$1"
    val="${!env_name:-}"
    if [[ -z $val && -n $OBSERVED_FILE && -f $OBSERVED_FILE ]]; then
        val=$(awk -v k="$pcr" '$0 ~ "^"k"=?" {print}' "$OBSERVED_FILE" \
            | grep -oE '[0-9a-fA-F]{64}' | head -n 1 || true)
    fi
    printf '%s' "$val"
}

mismatch=0
for i in 4 7 11 12; do
    pred=$(grep "^PCR${i}_pred=" "$OUT_DIR/prediction.txt" 2>/dev/null | grep -oE '[0-9a-fA-F]{64}' | head -n 1 || true)
    want=$(observed_for "$i")
    if [[ -z $pred ]]; then
        echo "PCR$i: prediction unavailable"
    elif [[ -z $want ]]; then
        echo "PCR$i: predicted=$pred observed=UNCHECKED (supply EXPECTED_PCR$i or OBSERVED_FILE)"
    elif [[ $pred == "$want" ]]; then
        echo "PCR$i: MATCH pred=$pred"
    else
        echo "PCR$i: MISMATCH pred=$pred observed=$want"
        mismatch=1
    fi
done

prediction_ready="no"
case "$(grep '^PREDICTION_READY=' "$OUT_DIR/prediction.txt" | tail -n 1 || true)" in
    PREDICTION_READY=yes) prediction_ready="yes" ;;
esac

{
    echo "diagnostic_out_dir=$OUT_DIR"
    echo "db_var_source=$db_var_source"
    echo "predictor_rc=$predictor_rc"
    echo "prediction_ready=$prediction_ready"
} >"$OUT_DIR/diagnosis-manifest.txt"

if [[ $prediction_ready != "yes" ]]; then
    echo "FAILED: retrospective prediction incomplete (predictor_rc=$predictor_rc); calibration readiness NOT established" >&2
    echo "This diagnostic emits no staging instructions and changed nothing on the ESP or in $CALIB_DIR / $REVALIDATION_DIR." >&2
    exit 1
fi
if [[ $mismatch -ne 0 ]]; then
    echo "FAILED: predicted PCRs diverge from supplied observed values" >&2
    exit 1
fi
echo "STAGE1_REVALIDATION_READY prediction_ready=yes out_dir=$OUT_DIR"
echo "Nothing was rebuilt, staged, booted, or written to the ESP; preserved directories were only read."
echo "Next physical validation (fresh build/boot) requires separate approval."
