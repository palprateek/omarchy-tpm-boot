#!/usr/bin/env bash
# Shared firmware `db` EFI variable discovery for Stage 1 tooling.
# Sourced, not executed. Mirrors the Rust production-issuer efivar
# selection policy (src/tpm/native/issuer.rs & src/boot/firmware_policy.rs):
# the canonical UEFI security-database GUID is always allowlisted; the
# InsydeH2O namespace GUID is accepted only when bound to the
# monotonically-gated firmware identity policy
# (/etc/omafaze-disk/firmware-policy.json, defaulting to Lenovo
# 83UR/IdeaPad, BIOS TTCN19WW). Unknown-GUID variables are never
# trusted by prefix match, and disagreeing allowlisted copies are a
# hard failure.
#
# efivarfs files cannot be copied with GNU cp (it fails with
# "cannot lseek ... Illegal seek"); they must be read sequentially
# with cat. This library always reads with cat and verifies size.
#
# Env overrides (tests / operator): EFIVARS_DIR (default
# /sys/firmware/efi/efivars), DMI_DIR (default /sys/class/dmi/id),
# FIRMWARE_POLICY_FILE (default /etc/omafaze-disk/firmware-policy.json).

EFIVARS_DIR="${EFIVARS_DIR:-/sys/firmware/efi/efivars}"
DMI_DIR="${DMI_DIR:-/sys/class/dmi/id}"
FIRMWARE_POLICY_FILE="${FIRMWARE_POLICY_FILE:-/etc/omafaze-disk/firmware-policy.json}"
EFI_SECURITY_DB_GUID="d719b2cb-3d3a-4596-a3bc-dad00e67656f"
INSYDE_VARIABLE_GUID="8be4df61-93ca-11d2-aa0d-00e098032b8c"

efivar_db_insyde_trusted() {
    python3 - "$DMI_DIR" "$FIRMWARE_POLICY_FILE" <<'PY' >/dev/null 2>&1
import json, os, re, stat, sys
from pathlib import Path

dmi_dir = Path(sys.argv[1])
policy_path = Path(sys.argv[2])
default_policy = {
    "schema_version": 1,
    "sys_vendor": "LENOVO",
    "product_tokens": ["83UR", "IdeaPad"],
    "bios_vendors": ["LENOVO", "Insyde"],
    "bios_version_prefix": "TTCN",
    "bios_version_suffix": "WW",
    "min_bios_version": "TTCN19WW",
    "allowed_bios_versions": ["TTCN19WW"],
    "promotion_count": 0,
    "last_promoted_epoch_secs": 0,
}

def parse_ver(ver, prefix, suffix):
    if not isinstance(ver, str) or not ver.isascii():
        return None
    if not ver.startswith(prefix) or not ver.endswith(suffix):
        return None
    body = ver[len(prefix):len(ver) - len(suffix)]
    if not re.fullmatch(r"[0-9]{2,4}", body):
        return None
    n = int(body)
    return n if n > 0 else None

try:
    if os.path.lexists(policy_path):
        st = os.lstat(policy_path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 16384:
            raise SystemExit(1)
        if policy_path == Path("/etc/omafaze-disk/firmware-policy.json"):
            pst = os.lstat(policy_path.parent)
            if pst.st_uid != 0 or (pst.st_mode & 0o022) != 0:
                raise SystemExit(1)
            if st.st_uid != 0 or (st.st_mode & 0o022) != 0:
                raise SystemExit(1)
        policy = json.loads(policy_path.read_text())
        if not isinstance(policy, dict):
            raise SystemExit(1)
        allowed_keys = {
            "schema_version", "sys_vendor", "product_tokens", "bios_vendors",
            "bios_version_prefix", "bios_version_suffix", "min_bios_version",
            "allowed_bios_versions", "promotion_count", "last_promoted_epoch_secs",
            "previous_bios_version", "last_tpm_version", "last_dbx_sha256",
            "last_promotion_source",
        }
        if not set(policy.keys()).issubset(allowed_keys):
            raise SystemExit(1)
    else:
        policy = default_policy

    if (
        policy.get("schema_version") != 1
        or policy.get("sys_vendor") != "LENOVO"
        or policy.get("bios_version_prefix") != "TTCN"
        or policy.get("bios_version_suffix") != "WW"
    ):
        raise SystemExit(1)
    ptoks = policy.get("product_tokens")
    bvendors = policy.get("bios_vendors")
    if (
        not isinstance(ptoks, list) or not ptoks
        or any(t not in ("83UR", "IdeaPad") for t in ptoks)
        or not isinstance(bvendors, list) or not bvendors
        or any(v not in ("LENOVO", "Insyde") for v in bvendors)
    ):
        raise SystemExit(1)
    min_num = parse_ver(policy.get("min_bios_version"), "TTCN", "WW")
    allowed = policy.get("allowed_bios_versions")
    if min_num is None or min_num < 19 or not isinstance(allowed, list) or not allowed or len(allowed) > 8:
        raise SystemExit(1)
    for av in allowed:
        an = parse_ver(av, "TTCN", "WW")
        if an is None or an < min_num:
            raise SystemExit(1)
    vendor = (dmi_dir / "sys_vendor").read_text().strip()
    product = (dmi_dir / "product_name").read_text().strip()
    bios_vendor = (dmi_dir / "bios_vendor").read_text().strip()
    bios_version = (dmi_dir / "bios_version").read_text().strip()
    cur_num = parse_ver(bios_version, "TTCN", "WW")
    ok = (
        vendor == "LENOVO"
        and any(t in product for t in ptoks)
        and any(v in bios_vendor for v in bvendors)
        and cur_num is not None
        and cur_num >= min_num
        and bios_version in allowed
    )
    raise SystemExit(0 if ok else 1)
except SystemExit:
    raise
except Exception:
    raise SystemExit(1)
PY
}

# Print allowlisted candidate paths (one per line), canonical first.
efivar_db_candidates() {
    local path="$EFIVARS_DIR/db-$EFI_SECURITY_DB_GUID"
    [[ -f $path ]] && printf '%s\n' "$path"
    if efivar_db_insyde_trusted; then
        path="$EFIVARS_DIR/db-$INSYDE_VARIABLE_GUID"
        [[ -f $path ]] && printf '%s\n' "$path"
    fi
    return 0
}

# resolve_firmware_db_var <dest-file>
# Reads the firmware db variable sequentially (cat; efivarfs is not
# seekable) into dest with size verification. Prints the source path
# on stdout; diagnostics name the exact failure on stderr.
# Returns nonzero on: no allowlisted variable, read failure,
# truncated variable, or disagreeing allowlisted copies.
resolve_firmware_db_var() {
    local dest="$1" tmpdir src tmp size first=""
    local -a candidates=()
    while IFS= read -r src; do
        candidates+=("$src")
    done < <(efivar_db_candidates)

    if [[ ${#candidates[@]} -eq 0 ]]; then
        echo "FAILED: firmware db EFI variable not found under an allowlisted GUID in $EFIVARS_DIR (canonical db-$EFI_SECURITY_DB_GUID$(efivar_db_insyde_trusted && echo " or Insyde db-$INSYDE_VARIABLE_GUID (DMI-trusted)" || echo "; Insyde namespace not DMI-trusted"))" >&2
        return 1
    fi

    tmpdir=$(dirname -- "$dest")
    tmp="$tmpdir/.db-var.tmp.$$"
    trap 'rm -f -- "$tmp"' RETURN

    for src in "${candidates[@]}"; do
        if ! cat -- "$src" >"$tmp" 2>/dev/null; then
            echo "FAILED: reading firmware db variable $src failed (efivarfs reads must be sequential)" >&2
            return 1
        fi
        size=$(stat -c%s -- "$tmp" 2>/dev/null || echo 0)
        if [[ $size -le 4 ]]; then
            echo "FAILED: firmware db variable $src is truncated (${size} bytes, need >4 incl. attrs)" >&2
            return 1
        fi
        if [[ -z $first ]]; then
            first="$tmp"
            mv -- "$tmp" "$dest" || { echo "FAILED: cannot write firmware db copy to $dest" >&2; return 1; }
            first="$dest"
        elif ! cmp -s -- "$dest" "$tmp"; then
            echo "FAILED: ambiguous firmware db variables: $src disagrees with the canonical copy; refusing" >&2
            return 1
        fi
        printf '%s\n' "$src"
    done
    return 0
}
