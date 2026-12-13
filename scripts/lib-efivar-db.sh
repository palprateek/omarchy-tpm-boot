#!/usr/bin/env bash
# Shared firmware `db` EFI variable discovery for Stage 1 tooling.
# Sourced, not executed. Mirrors the Rust production-issuer efivar
# selection policy (src/tpm/native/issuer.rs): the canonical UEFI
# security-database GUID is always allowlisted; the InsydeH2O
# namespace GUID is accepted only when bound to the recorded Gate 7
# DMI identity (Lenovo 83UR/IdeaPad, BIOS TTCN19WW). Unknown-GUID
# variables are never trusted by prefix match, and disagreeing
# allowlisted copies are a hard failure.
#
# efivarfs files cannot be copied with GNU cp (it fails with
# "cannot lseek ... Illegal seek"); they must be read sequentially
# with cat. This library always reads with cat and verifies size.
#
# Env overrides (tests / operator): EFIVARS_DIR (default
# /sys/firmware/efi/efivars), DMI_DIR (default /sys/class/dmi/id).

EFIVARS_DIR="${EFIVARS_DIR:-/sys/firmware/efi/efivars}"
DMI_DIR="${DMI_DIR:-/sys/class/dmi/id}"
EFI_SECURITY_DB_GUID="d719b2cb-3d3a-4596-a3bc-dad00e67656f"
INSYDE_VARIABLE_GUID="8be4df61-93ca-11d2-aa0d-00e098032b8c"

efivar_db_insyde_trusted() {
    local vendor product bios_vendor bios_version
    vendor=$(cat -- "$DMI_DIR/sys_vendor" 2>/dev/null || true)
    product=$(cat -- "$DMI_DIR/product_name" 2>/dev/null || true)
    bios_vendor=$(cat -- "$DMI_DIR/bios_vendor" 2>/dev/null || true)
    bios_version=$(cat -- "$DMI_DIR/bios_version" 2>/dev/null || true)
    [[ $vendor == *LENOVO* ]] || return 1
    [[ $product == *83UR* || $product == *IdeaPad* ]] || return 1
    [[ $bios_vendor == *Insyde* || $bios_vendor == *LENOVO* ]] || return 1
    [[ $bios_version == TTCN19WW ]]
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
