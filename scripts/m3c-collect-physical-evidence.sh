#!/usr/bin/env bash
# M3C.1 read-only physical Insyde evidence collection.
#
# Operator command (from the repository root):
#   sudo bash scripts/m3c-collect-physical-evidence.sh
#
# The script must run as root. It writes only to a fresh private directory
# under /tmp/opencode, then returns ownership to the invoking unprivileged
# user so the coding agent can read the results. It performs only reads:
# TPM PCR_Read/eventlog copies, efivarfs reads, and regular-file copies from
# the ESP. It does not write EFI variables, ESP files, TPM NV, disks, or
# packages, and it does not collect private keys or credential contents.
# PCR 12 credential evidence is limited to names, sizes, SHA-256 digests,
# the canonical credentials-archive SHA-256, and the predicted PCR 12.
set -Eeuo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
predictor="$script_dir/predict-physical-uki-pcr.py"
tcg2_to_yaml="$script_dir/tcg2-to-yaml.py"

EFIVARS_DIR="${EFIVARS_DIR:-/sys/firmware/efi/efivars}"
DMI_DIR="${DMI_DIR:-/sys/class/dmi/id}"
EVENTLOG_SRC="${EVENTLOG_SRC:-/sys/kernel/security/tpm0/binary_bios_measurements}"
PCR_SYSFS_DIR="${PCR_SYSFS_DIR:-/sys/class/tpm/tpm0/pcr-sha256}"
TPM2_PCRREAD_BIN="${TPM2_PCRREAD_BIN:-tpm2_pcrread}"
BOOT_ID_FILE="${BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
ESP_DIR="${ESP_DIR:-/boot}"
OUT_BASE="${M3C_EVIDENCE_BASE:-/tmp/opencode}"

GLOBAL_CANONICAL_GUID="8be4df61-93ca-11d2-aa4d-00a0c95c7b0d"
GLOBAL_INSYDE_GUID="8be4df61-93ca-11d2-aa0d-00e098032b8c"
SECURITY_DB_GUID="d719b2cb-3d3a-4596-a3bc-dad00e67656f"
LOADER_GUID="4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"

OUT_DIR=""
OWNER=""
GROUP=""
BLOCKERS=()

cleanup_owner() {
    if [[ -n $OUT_DIR && -d $OUT_DIR && -n $OWNER && -n $GROUP ]]; then
        chown -R -- "$OWNER:$GROUP" "$OUT_DIR" 2>/dev/null || true
        chmod 0700 -- "$OUT_DIR" 2>/dev/null || true
    fi
}
trap cleanup_owner EXIT

say() {
    printf '%s\n' "$*" | tee -a "${STATUS_LOG:-/dev/stderr}"
}

block() {
    BLOCKERS+=("$1")
    printf 'BLOCKER: %s\n' "$1" | tee -a "${STATUS_LOG:-/dev/stderr}" >&2
}

sha256_file() {
    sha256sum -- "$1" | awk '{print $1}'
}

record_file() {
    local label=$1 path=$2 size hash
    size=$(stat -c%s -- "$path")
    hash=$(sha256_file "$path")
    printf '%s path=%s size=%s sha256=%s\n' "$label" "$path" "$size" "$hash" >>"$MANIFEST"
}

run_capture() {
    local label=$1 out=$2 err=$3 rc=0
    shift 3
    timeout 60 "$@" >"$out" 2>"$err" || rc=$?
    printf '%s rc=%s\n' "$label" "$rc" >>"$STATUS_LOG"
    return "$rc"
}

copy_regular() {
    local label=$1 src=$2 dest=$3
    if [[ ! -f $src || -L $src ]]; then
        block "$label source is missing or not a regular non-symlink file: $src"
        return 1
    fi
    install -o "$OWNER" -g "$GROUP" -m 0600 -- "$src" "$dest"
    record_file "$label" "$dest"
}

if [[ $EUID -ne 0 ]]; then
    echo "M3C evidence collection must be run elevated. Exact command:" >&2
    echo "  cd ~/Projects/omafaze-disk && sudo bash scripts/m3c-collect-physical-evidence.sh" >&2
    exit 2
fi

OWNER=${SUDO_USER:-}
if [[ -z $OWNER || $OWNER == "root" ]]; then
    echo "Refusing to create root-owned evidence. Run the exact sudo command from the unprivileged operator account." >&2
    exit 2
fi
id -u -- "$OWNER" >/dev/null 2>&1 || { echo "Invoking owner does not exist: $OWNER" >&2; exit 2; }
GROUP=$(id -gn -- "$OWNER")

for tool in python3 sha256sum stat findmnt timeout install cat tail tr grep awk sort xargs openssl; do
    command -v "$tool" >/dev/null 2>&1 || block "required tool missing: $tool"
done
command -v -- "$TPM2_PCRREAD_BIN" >/dev/null 2>&1 || block "required tool missing: $TPM2_PCRREAD_BIN"
if ((${#BLOCKERS[@]})); then
    printf 'M3C evidence collection aborted before creating evidence: %s blocker(s)\n' "${#BLOCKERS[@]}" >&2
    exit 1
fi

[[ -d $OUT_BASE && ! -L $OUT_BASE ]] || { echo "Evidence base is missing or a symlink: $OUT_BASE" >&2; exit 1; }
OUT_DIR=$(mktemp -d -- "$OUT_BASE/omafaze-m3c-physical.XXXXXXXX")
chmod 0700 -- "$OUT_DIR"
chown -- "$OWNER:$GROUP" "$OUT_DIR"
mkdir -m 0700 -- "$OUT_DIR/efivars" "$OUT_DIR/certs" "$OUT_DIR/recovery-candidates"
STATUS_LOG="$OUT_DIR/collection-status.txt"
MANIFEST="$OUT_DIR/manifest.txt"
ERRLOG="$OUT_DIR/stderr.log"
: >"$STATUS_LOG"
: >"$MANIFEST"
: >"$ERRLOG"

say "m3c_physical_evidence=1 out_dir=$OUT_DIR owner=$OWNER"
printf 'collected_at_utc=%s\n' "$(date -u +%FT%TZ)" >>"$MANIFEST"
printf 'evidence_dir=%s\n' "$OUT_DIR" >>"$MANIFEST"
printf 'script=%s\n' "$BASH_SOURCE" >>"$MANIFEST"
if git_head=$(git -C "$script_dir" rev-parse HEAD 2>/dev/null); then
    printf 'git_head=%s\n' "$git_head" >>"$MANIFEST"
else
    printf 'git_head=unavailable\n' >>"$MANIFEST"
fi
printf 'kernel=%s\n' "$(uname -r)" >>"$MANIFEST"

# --- Firmware/boot identity (allowlisted DMI fields only) ---
for field in sys_vendor product_name product_version bios_vendor bios_version bios_date; do
    if [[ -r $DMI_DIR/$field ]]; then
        value=$(cat -- "$DMI_DIR/$field")
        printf 'dmi_%s=%s\n' "$field" "$value" >>"$MANIFEST"
    else
        block "DMI field unreadable: $DMI_DIR/$field"
    fi
done
dmi_vendor=$(cat -- "$DMI_DIR/sys_vendor" 2>/dev/null || true)
dmi_product=$(cat -- "$DMI_DIR/product_name" 2>/dev/null || true)
dmi_bios_vendor=$(cat -- "$DMI_DIR/bios_vendor" 2>/dev/null || true)
dmi_bios_version=$(cat -- "$DMI_DIR/bios_version" 2>/dev/null || true)
[[ $dmi_vendor == *LENOVO* ]] || block "unexpected DMI sys_vendor: $dmi_vendor"
[[ $dmi_product == *83UR* || $dmi_product == *IdeaPad* ]] || block "unexpected DMI product_name: $dmi_product"
[[ $dmi_bios_vendor == *Insyde* || $dmi_bios_vendor == *LENOVO* ]] || block "unexpected DMI bios_vendor: $dmi_bios_vendor"
[[ $dmi_bios_version == TTCN19WW ]] || block "unexpected DMI bios_version: $dmi_bios_version"

boot_id=$(cat -- "$BOOT_ID_FILE" 2>>"$ERRLOG" || true)
printf 'boot_id=%s\n' "$boot_id" >>"$MANIFEST"
[[ $boot_id =~ ^[0-9a-fA-F-]{36}$ ]] || block "current boot ID unreadable or malformed"

esp_target=$(findmnt -nro TARGET -- "$ESP_DIR" 2>>"$ERRLOG" || true)
esp_fstype=$(findmnt -nro FSTYPE -- "$ESP_DIR" 2>>"$ERRLOG" || true)
printf 'esp_dir=%s esp_target=%s esp_fstype=%s\n' "$ESP_DIR" "$esp_target" "$esp_fstype" >>"$MANIFEST"
[[ $esp_target == "$ESP_DIR" && $esp_fstype == "vfat" ]] || block "ESP_DIR is not the mounted FAT ESP: $ESP_DIR"
[[ -d $ESP_DIR/EFI/Linux && ! -L $ESP_DIR/EFI/Linux ]] || block "ESP Linux directory missing: $ESP_DIR/EFI/Linux"
[[ -d $ESP_DIR/EFI/systemd && ! -L $ESP_DIR/EFI/systemd ]] || block "ESP systemd directory missing: $ESP_DIR/EFI/systemd"

# --- Exact booted production UKI and loader ---
selected_entry=""
selected_file="$EFIVARS_DIR/LoaderEntrySelected-$LOADER_GUID"
if [[ -r $selected_file && ! -L $selected_file ]]; then
    selected_entry=$(tail -c +5 -- "$selected_file" 2>>"$ERRLOG" | tr -d '\000' || true)
else
    block "LoaderEntrySelected EFI variable unreadable: $selected_file"
fi
printf 'loader_entry_selected=%s\n' "$selected_entry" >>"$MANIFEST"
production_src=""
if [[ $selected_entry =~ ^omafaze-([0-9a-f]{64})\.efi$ ]]; then
    production_src="$ESP_DIR/EFI/Linux/$selected_entry"
    production_hash=$(sha256_file "$production_src" 2>>"$ERRLOG" || true)
    printf 'production_entry=%s production_raw_sha256=%s\n' "$selected_entry" "$production_hash" >>"$MANIFEST"
    [[ $production_hash == "${BASH_REMATCH[1]}" ]] || block "production UKI raw SHA-256 does not match LoaderEntrySelected"
    copy_regular "production_uki" "$production_src" "$OUT_DIR/production.efi" || true
else
    block "LoaderEntrySelected is not a digest-named Omafaze UKI: $selected_entry"
fi

loader_rel=""
loader_id_file="$EFIVARS_DIR/LoaderImageIdentifier-$LOADER_GUID"
if [[ -r $loader_id_file && ! -L $loader_id_file ]]; then
    loader_rel=$(python3 - "$loader_id_file" 2>>"$ERRLOG" <<'PYEOF' || true
import sys
raw = open(sys.argv[1], "rb").read()
if len(raw) < 4:
    raise SystemExit("truncated LoaderImageIdentifier")
print(raw[4:].decode("utf-16-le").rstrip("\x00").replace("\\", "/"))
PYEOF
)
else
    block "LoaderImageIdentifier EFI variable unreadable: $loader_id_file"
fi
printf 'loader_image_identifier=%s\n' "$loader_rel" >>"$MANIFEST"
loader_src=""
if [[ $loader_rel =~ ^/EFI/[A-Za-z0-9._/-]+\.efi$ && $loader_rel != *".."* ]]; then
    loader_src="$ESP_DIR$loader_rel"
    copy_regular "booted_loader" "$loader_src" "$OUT_DIR/loader.efi" || true
else
    block "LoaderImageIdentifier is not a safe ESP EFI path: $loader_rel"
fi
if [[ -f /usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed && ! -L /usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed ]]; then
    copy_regular "installed_signed_loader_copy" "/usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed" "$OUT_DIR/loader-installed-signed.efi" || true
else
    printf 'installed_signed_loader_copy=absent\n' >>"$MANIFEST"
fi

# --- All digest-named recovery candidates (exact copies; select hardened later) ---
shopt -s nullglob
recovery_candidates=("$ESP_DIR"/EFI/Linux/omafaze-recovery-*.efi)
shopt -u nullglob
recovery_copied=0
for src in "${recovery_candidates[@]}"; do
    base=${src##*/}
    if [[ ! $base =~ ^omafaze-recovery-([0-9a-f]{64})\.efi$ ]]; then
        printf 'recovery_candidate_rejected_non_digest_name=%s\n' "$base" >>"$MANIFEST"
        continue
    fi
    digest=${BASH_REMATCH[1]}
    if [[ ! -f $src || -L $src ]]; then
        printf 'recovery_candidate_rejected_non_regular=%s\n' "$base" >>"$MANIFEST"
        continue
    fi
    actual=$(sha256_file "$src")
    if [[ $actual != "$digest" ]]; then
        printf 'recovery_candidate_rejected_digest_mismatch=%s actual=%s\n' "$base" "$actual" >>"$MANIFEST"
        continue
    fi
    dest="$OUT_DIR/recovery-candidates/recovery-$digest.efi"
    copy_regular "recovery_candidate" "$src" "$dest" || true
    recovery_copied=$((recovery_copied + 1))
done
printf 'recovery_candidates_copied=%s\n' "$recovery_copied" >>"$MANIFEST"
((recovery_copied > 0)) || block "no digest-named recovery UKI candidates matched their filename SHA-256"

# Record PE section names/sizes/digests (not section contents) for copied PEs.
pe_sections_file="$OUT_DIR/pe-sections.txt"
: >"$pe_sections_file"
for pe in "$OUT_DIR/production.efi" "$OUT_DIR/loader.efi" "$OUT_DIR"/recovery-candidates/*.efi; do
    [[ -f $pe ]] || continue
    python3 - "$predictor" "$pe" 2>>"$ERRLOG" <<'PYEOF' >>"$pe_sections_file" || block "PE section inventory failed: $pe"
import hashlib
import importlib.util
import sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
path = sys.argv[2]
data = open(path, "rb").read()
print(f"PE {path}")
for name, (vsize, raw_size, raw_ptr) in sorted(mod.pe_sections(data)[0].items()):
    payload = data[raw_ptr:raw_ptr + vsize]
    print(f"  {name.decode(errors='replace')} vsize={vsize} sha256={hashlib.sha256(payload).hexdigest()}")
PYEOF
done
record_file "pe_sections" "$pe_sections_file" || true

if command -v sbverify >/dev/null 2>&1; then
    for pe in "$OUT_DIR/production.efi" "$OUT_DIR/loader.efi" "$OUT_DIR"/recovery-candidates/*.efi; do
        [[ -f $pe ]] || continue
        label=sbverify-$(basename -- "$pe" .efi)
        run_capture "$label" "$OUT_DIR/$label.txt" "$OUT_DIR/$label.err" sbverify --list "$pe" || true
    done
else
    printf 'sbverify=absent\n' >>"$MANIFEST"
fi

# --- Secure Boot EFI variables (allowlisted GUIDs; sequential cat reads) ---
copy_efivar() {
    local var=$1 guid=$2 required=$3 src dest
    src="$EFIVARS_DIR/$var-$guid"
    dest="$OUT_DIR/efivars/$var-$guid.raw"
    if [[ -f $src && ! -L $src ]]; then
        if ! cat -- "$src" >"$dest" 2>>"$ERRLOG"; then
            block "failed reading EFI variable $var-$guid"
            return 1
        fi
        record_file "efivar_$var" "$dest"
        return 0
    fi
    printf 'efivar_absent=%s-%s\n' "$var" "$guid" >>"$MANIFEST"
    if [[ $required == "1" ]]; then
        block "required EFI variable absent under allowlisted GUID: $var-$guid"
    fi
    return 1
}
for spec in \
    "SecureBoot $GLOBAL_CANONICAL_GUID 0" "SecureBoot $GLOBAL_INSYDE_GUID 0" \
    "SetupMode $GLOBAL_CANONICAL_GUID 0" "SetupMode $GLOBAL_INSYDE_GUID 0" \
    "PK $GLOBAL_CANONICAL_GUID 0" "PK $GLOBAL_INSYDE_GUID 0" \
    "KEK $GLOBAL_CANONICAL_GUID 0" "KEK $GLOBAL_INSYDE_GUID 0" \
    "db $SECURITY_DB_GUID 0" \
    "dbx $SECURITY_DB_GUID 0" \
    "dbxDefault $GLOBAL_CANONICAL_GUID 0" "dbxDefault $GLOBAL_INSYDE_GUID 0" \
    "LoaderEntrySelected $LOADER_GUID 0" "LoaderImageIdentifier $LOADER_GUID 0"; do
    # shellcheck disable=SC2086
    copy_efivar $spec || true
done

# Require at least one allowlisted copy of each core variable; copied copies
# are compared by the analysis step. `db` is canonical-security-GUID only here.
for var in SecureBoot SetupMode PK KEK db; do
    if ! compgen -G "$OUT_DIR/efivars/$var-*.raw" >/dev/null; then
        block "no allowlisted EFI variable copy collected for $var"
    fi
done

# --- Public X.509 certificates extracted from copied PK/KEK/db ESLs ---
cert_manifest="$OUT_DIR/certs-manifest.txt"
: >"$cert_manifest"
if ! python3 - "$OUT_DIR/efivars" "$OUT_DIR/certs" 2>>"$ERRLOG" <<'PYEOF' >>"$cert_manifest"
import hashlib
import struct
import sys
import uuid
from pathlib import Path

efivars = Path(sys.argv[1])
certs = Path(sys.argv[2])
x509_guid = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072").bytes_le
for raw_path in sorted(efivars.glob("*.raw")):
    var = raw_path.name.split("-", 1)[0]
    if var not in {"PK", "KEK", "db"}:
        continue
    body = raw_path.read_bytes()[4:]
    pos = 0
    while pos < len(body):
        if pos + 28 > len(body):
            raise SystemExit(f"truncated ESL in {raw_path}")
        kind = body[pos:pos + 16]
        size, header, entry = struct.unpack_from("<III", body, pos + 16)
        if size < 28 + header or entry < 16 or pos + size > len(body) or (size - 28 - header) % entry:
            raise SystemExit(f"malformed ESL in {raw_path}")
        if kind == x509_guid:
            for off in range(pos + 28 + header, pos + size, entry):
                record = body[off:off + entry]
                cert = record[16:]
                digest = hashlib.sha256(cert).hexdigest()
                dest = certs / f"{var}-{digest}.der"
                if not dest.exists():
                    dest.write_bytes(cert)
                print(f"cert var={var} source={raw_path.name} sha256={digest} size={len(cert)} file={dest.name}")
        pos += size
PYEOF
then
    block "public certificate extraction from PK/KEK/db failed"
fi
record_file "certs_manifest" "$cert_manifest" || true

# Public signer certificates only: explicit PEM/DER allowlist, never *.key.
for pubcert in "/var/lib/sbctl/keys/db/db.pem" "/var/lib/omarchy/boot/keys/db.crt" "/var/lib/omarchy/boot/keys/db.pem"; do
    [[ -f $pubcert && ! -L $pubcert ]] || continue
    case $pubcert in
        *.key) block "refusing to copy key-like file: $pubcert" ;;
        *)
            dest="$OUT_DIR/certs/public-$(basename -- "$pubcert")"
            copy_regular "public_signer_certificate" "$pubcert" "$dest" || true
            ;;
    esac
done
while IFS= read -r cert; do
    case $cert in
        *.pem) inform=PEM ;;
        *.der) inform=DER ;;
        *) continue ;;
    esac
    printf 'cert_openssl file=%s ' "$(basename -- "$cert")" >>"$cert_manifest"
    openssl x509 -inform "$inform" -in "$cert" -noout -fingerprint -sha256 -subject -issuer 2>>"$ERRLOG" \
        | tr '\n' ' ' >>"$cert_manifest" || printf 'openssl_parse_failed=1' >>"$cert_manifest"
    printf '\n' >>"$cert_manifest"
done < <(find "$OUT_DIR/certs" -type f \( -name '*.pem' -o -name '*.der' \) -print | sort)

# --- PCRs and event log, bracketed (read-only TPM commands only) ---
write_sysfs_pcrs() {
    local dest=$1 pcr value
    : >"$dest"
    for pcr in 4 7 11 12; do
        value=$(cat -- "$PCR_SYSFS_DIR/$pcr" 2>>"$ERRLOG" || true)
        value=${value//[[:space:]]/}
        value=$(printf '%s' "$value" | tr 'A-F' 'a-f')
        printf 'PCR%s=%s\n' "$pcr" "$value" >>"$dest"
        [[ $value =~ ^[0-9a-f]{64}$ ]] || block "sysfs PCR$pcr unreadable or malformed"
    done
}
write_sysfs_pcrs "$OUT_DIR/pcr-sysfs-before.txt"
run_capture "tpm-pcr-before" "$OUT_DIR/pcr-before.txt" "$OUT_DIR/pcr-before.err" \
    "$TPM2_PCRREAD_BIN" -T device:/dev/tpmrm0 sha256:4,7,11,12 || block "TPM PCR read before event-log copy failed"
if [[ -r $EVENTLOG_SRC && ! -L $EVENTLOG_SRC ]]; then
    if cat -- "$EVENTLOG_SRC" >"$OUT_DIR/eventlog.bin" 2>>"$ERRLOG"; then
        record_file "eventlog" "$OUT_DIR/eventlog.bin"
    else
        block "failed reading binary TPM event log: $EVENTLOG_SRC"
    fi
else
    block "binary TPM event log unreadable: $EVENTLOG_SRC"
fi
run_capture "tpm-pcr-after" "$OUT_DIR/pcr-after.txt" "$OUT_DIR/pcr-after.err" \
    "$TPM2_PCRREAD_BIN" -T device:/dev/tpmrm0 sha256:4,7,11,12 || block "TPM PCR read after event-log copy failed"
write_sysfs_pcrs "$OUT_DIR/pcr-sysfs-after.txt"
if ! cmp -s -- "$OUT_DIR/pcr-before.txt" "$OUT_DIR/pcr-after.txt" ||
   ! cmp -s -- "$OUT_DIR/pcr-sysfs-before.txt" "$OUT_DIR/pcr-sysfs-after.txt"; then
    block "bracketing PCR reads differ; reacquire evidence in a stable boot phase"
fi
if ! python3 - "$OUT_DIR/pcr-before.txt" "$OUT_DIR/pcr-sysfs-before.txt" "$OUT_DIR/pcr-normalized.txt" 2>>"$ERRLOG" <<'PYEOF'
import re
import sys
from pathlib import Path

def parse_tpm2(path):
    out = {}
    for line in Path(path).read_text(errors="replace").splitlines():
        m = re.match(r"\s*(4|7|11|12)\s*:\s*0x([0-9a-fA-F]{64})\s*$", line)
        if m:
            out[int(m.group(1))] = m.group(2).lower()
    return out

def parse_sysfs(path):
    out = {}
    for line in Path(path).read_text(errors="replace").splitlines():
        m = re.match(r"PCR(4|7|11|12)=([0-9a-f]{64})$", line.strip())
        if m:
            out[int(m.group(1))] = m.group(2).lower()
    return out

tpm = parse_tpm2(sys.argv[1])
sysfs = parse_sysfs(sys.argv[2])
if set(tpm) != {4, 7, 11, 12} or tpm != sysfs:
    raise SystemExit(f"tpm2_pcrread/sysfs PCR mismatch: tpm={tpm} sysfs={sysfs}")
Path(sys.argv[3]).write_text("".join(f"PCR{i}={tpm[i]}\n" for i in (4, 7, 11, 12)))
PYEOF
then
    block "TPM PCR output does not match sysfs PCR values for 4/7/11/12"
fi
record_file "pcr_normalized" "$OUT_DIR/pcr-normalized.txt" || true

if [[ -s $OUT_DIR/eventlog.bin ]]; then
    if [[ -f $tcg2_to_yaml ]]; then
        run_capture "tcg2-to-yaml" "$OUT_DIR/eventlog-yaml.stdout" "$OUT_DIR/eventlog-yaml.err" \
            python3 "$tcg2_to_yaml" "$OUT_DIR/eventlog.bin" "$OUT_DIR/eventlog.yaml" \
            || block "TCG2-to-YAML conversion failed (see eventlog-yaml.err)"
    else
        block "TCG2 converter missing beside collector: $tcg2_to_yaml"
    fi
    if command -v tpm2_eventlog >/dev/null 2>&1; then
        run_capture "tpm2-eventlog" "$OUT_DIR/eventlog-tpm2.yaml" "$OUT_DIR/eventlog-tpm2.err" \
            tpm2_eventlog "$OUT_DIR/eventlog.bin" || true
    fi
fi

# --- PCR 12 credential measurement evidence (hashes only, no contents copied) ---
cred_file="$OUT_DIR/credentials-evidence.txt"
: >"$cred_file"
if ! python3 - "$predictor" "$ESP_DIR/loader/credentials" 2>>"$ERRLOG" <<'PYEOF' >>"$cred_file"
import hashlib
import importlib.util
import re
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cred_dir = Path(sys.argv[2])
zero = bytes(32).hex()
if not cred_dir.exists():
    print("credentials_dir=absent")
    print("credentials_count=0")
    print("credentials_archive_sha256=none")
    print(f"predicted_pcr12={zero}")
    raise SystemExit(0)
if not cred_dir.is_dir() or cred_dir.is_symlink():
    raise SystemExit(f"credentials path is not a directory: {cred_dir}")
files = []
total = 0
for path in sorted(cred_dir.iterdir(), key=lambda p: p.name):
    if not path.name.endswith(".cred"):
        continue
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"credential entry is not a regular non-symlink file: {path.name}")
    if hasattr(mod, "_cred_name_valid") and not mod._cred_name_valid(path.name):
        raise SystemExit(f"invalid credential filename: {path.name}")
    data = path.read_bytes()
    total += len(data)
    files.append((path.name, data))
    print(f"credential name={path.name} size={len(data)} sha256={hashlib.sha256(data).hexdigest()}")
print(f"credentials_count={len(files)}")
print(f"credentials_total_bytes={total}")
if files:
    archive = mod.credentials_archive(files)
    archive_sha = hashlib.sha256(archive).digest()
    predicted = hashlib.sha256(bytes(32) + archive_sha).hexdigest()
    print(f"credentials_archive_sha256={archive_sha.hex()}")
    print(f"predicted_pcr12={predicted}")
else:
    print("credentials_archive_sha256=none")
    print(f"predicted_pcr12={zero}")
PYEOF
then
    block "PCR 12 credential measurement evidence failed (see $cred_file/$ERRLOG)"
fi
record_file "credentials_evidence" "$cred_file" || true

# Final inventory hashes (the hash list itself is excluded).
(
    cd -- "$OUT_DIR"
    find . -type f ! -name artifact-hashes.txt -print0 | sort -z | xargs -0 -r sha256sum
) >"$OUT_DIR/artifact-hashes.txt"

if ((${#BLOCKERS[@]})); then
    printf 'M3C evidence collection finished with %s blocker(s); evidence preserved at %s\n' "${#BLOCKERS[@]}" "$OUT_DIR" >&2
    exit 1
fi

printf 'M3C_EVIDENCE_COLLECTED out_dir=%s\n' "$OUT_DIR"
printf 'No EFI variables, TPM NV, ESP files, disks, or packages were written by this collector.\n'
