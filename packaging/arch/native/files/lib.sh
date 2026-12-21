# Shared protected-ownership helpers for the patched native Omarchy boot
# commands and the native-profile adapter. Sourced, never executed.
# shellcheck shell=bash

OBP_PROTECTION_DIR=/usr/lib/omarchy/boot-protection
OBP_CANONICAL_STORE=/var/lib/omarchy/boot
OBP_OWNERSHIP_FILE=$OBP_CANONICAL_STORE/omafaze-ownership.conf
OBP_QUALIFIED_FILE=$OBP_CANONICAL_STORE/omafaze-qualified-recovery
OBP_STATE=""
OBP_CFG_STORE=""
OBP_CFG_ESP=""
OBP_CFG_BOOT=""
OBP_CFG_BUILDER=""
OBP_CFG_VALIDATOR=""
OBP_CFG_POLICY=""
OBP_CFG_CA_PEM=""
OBP_CFG_CA_SHA256=""
OBP_CFG_TEST_MODE=""
OBP_QR_ENTRY=""
OBP_QR_IMAGE=""
OBP_QR_KERNEL_SHA256=""
OBP_QR_INITRAMFS_SHA256=""
OBP_QR_KVER=""

obp_die() {
    echo "omarchy-boot-protection: $*" >&2
    return 1
}

obp_safe_abs_path() {
    local p=$1
    [[ $p =~ ^/[A-Za-z0-9._/+@-]*$ && $p != *"/../"* && $p != *"/.." && $p != *"//"* ]]
}

obp_regular_root_file() {
    local f=$1 mode
    [[ -f $f && ! -L $f && -r $f ]] || return 1
    [[ $(stat -c '%u' -- "$f" 2>/dev/null) == "0" ]] || return 1
    mode=$(stat -c '%a' -- "$f" 2>/dev/null) || return 1
    (( (8#$mode & 8#022) == 0 ))
}

obp_parse_ownership_file() {
    local file=$OBP_OWNERSHIP_FILE line key value
    local -A seen=()
    OBP_CFG_STORE="" OBP_CFG_ESP="" OBP_CFG_BOOT=""
    OBP_CFG_BUILDER="" OBP_CFG_VALIDATOR="" OBP_CFG_POLICY=""
    OBP_CFG_CA_PEM="" OBP_CFG_CA_SHA256=""
    [[ -e $file || -L $file ]] || return 1
    obp_regular_root_file "$file" || { echo "invalid ownership file type/owner/mode" >&2; return 1; }
    [[ $(stat -c '%s' -- "$file") -le 65536 ]] || { echo "ownership file too large" >&2; return 1; }
    while IFS= read -r line || [[ -n $line ]]; do
        [[ -z $line ]] && continue
        [[ $line != \#* ]] || continue
        [[ $line == *=* ]] || { echo "malformed ownership line" >&2; return 1; }
        key=${line%%=*}
        value=${line#*=}
        [[ $key =~ ^[A-Z][A-Z0-9_]*$ ]] || { echo "invalid ownership key" >&2; return 1; }
        [[ -z ${seen[$key]:-} ]] || { echo "duplicate ownership key $key" >&2; return 1; }
        seen[$key]=1
        case $key in
            SCHEMA) [[ $value == 1 ]] || { echo "unsupported ownership schema" >&2; return 1; } ;;
            OWNER) [[ $value == omafaze-disk ]] || { echo "unexpected ownership owner" >&2; return 1; } ;;
            MODE) [[ $value == protected ]] || { echo "unexpected ownership mode" >&2; return 1; } ;;
            STORE) OBP_CFG_STORE=$value ;;
            ESP) OBP_CFG_ESP=$value ;;
            BOOT) OBP_CFG_BOOT=$value ;;
            BUILDER) OBP_CFG_BUILDER=$value ;;
            VALIDATOR) OBP_CFG_VALIDATOR=$value ;;
            POLICY) OBP_CFG_POLICY=$value ;;
            CA_PEM) OBP_CFG_CA_PEM=$value ;;
            CA_SHA256) OBP_CFG_CA_SHA256=$value ;;
            TEST_MODE) [[ $value == 1 ]] || { echo "invalid ownership TEST_MODE" >&2; return 1; }; OBP_CFG_TEST_MODE=$value ;;
            INTEGRATION_VERSION|NATIVE_VERSION) ;;
            *) echo "unknown ownership key $key" >&2; return 1 ;;
        esac
    done <"$file"
    for key in SCHEMA OWNER MODE STORE ESP BOOT BUILDER VALIDATOR POLICY CA_PEM CA_SHA256; do
        [[ -n ${seen[$key]:-} ]] || { echo "missing ownership key $key" >&2; return 1; }
    done
    [[ $OBP_CFG_STORE == "$OBP_CANONICAL_STORE" ]] || { echo "ownership STORE is not the canonical boot store" >&2; return 1; }
    obp_safe_abs_path "$OBP_CFG_ESP" && [[ $OBP_CFG_ESP != / ]] || { echo "invalid ownership ESP path" >&2; return 1; }
    obp_safe_abs_path "$OBP_CFG_BOOT" && [[ $OBP_CFG_BOOT != / ]] || { echo "invalid ownership BOOT path" >&2; return 1; }
    [[ $OBP_CFG_BUILDER == "$OBP_PROTECTION_DIR/adapter-mkinitcpio" ]] || { echo "unexpected ownership builder" >&2; return 1; }
    [[ $OBP_CFG_VALIDATOR == "$OBP_PROTECTION_DIR/validate-initramfs.py" ]] || { echo "unexpected ownership validator" >&2; return 1; }
    [[ $OBP_CFG_POLICY == "$OBP_PROTECTION_DIR/verify-efi-policy.py" ]] || { echo "unexpected ownership policy" >&2; return 1; }
    obp_safe_abs_path "$OBP_CFG_CA_PEM" || { echo "invalid ownership CA_PEM path" >&2; return 1; }
    [[ $OBP_CFG_CA_SHA256 =~ ^[0-9a-f]{64}$ ]] || { echo "invalid ownership CA_SHA256" >&2; return 1; }
    local f
    for f in "$OBP_CFG_BUILDER" "$OBP_CFG_VALIDATOR" "$OBP_CFG_POLICY" "$OBP_CFG_CA_PEM"; do
        obp_regular_root_file "$f" || { echo "protected helper missing or unsafe: $f" >&2; return 1; }
    done
    [[ -x $OBP_CFG_BUILDER ]] || { echo "protected builder is not executable" >&2; return 1; }
    return 0
}

obp_protected_artifacts_present() {
    local conf default
    for conf in /boot/loader/loader.conf /efi/loader/loader.conf; do
        [[ -r $conf ]] || continue
        default=$(sed -nE 's/^default[[:space:]]+([^[:space:]]+).*/\1/p' "$conf" | tail -1)
        case $default in
            omafaze-*.efi) return 0 ;;
        esac
    done
    local d
    for d in /boot/approval /efi/approval; do
        if [[ -d $d ]] && [[ -n $(find "$d" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null) ]]; then
            return 0
        fi
    done
    [[ -e $OBP_QUALIFIED_FILE || -L $OBP_QUALIFIED_FILE ]] && return 0
    return 1
}

obp_load_ownership() {
    OBP_STATE=unowned
    OBP_CFG_STORE="" OBP_CFG_ESP="" OBP_CFG_BOOT=""
    OBP_CFG_BUILDER="" OBP_CFG_VALIDATOR="" OBP_CFG_POLICY=""
    OBP_CFG_CA_PEM="" OBP_CFG_CA_SHA256="" OBP_CFG_TEST_MODE=""
    if [[ -e $OBP_OWNERSHIP_FILE || -L $OBP_OWNERSHIP_FILE ]]; then
        if obp_parse_ownership_file; then
            OBP_STATE=protected
            return 0
        fi
        OBP_STATE=invalid
        return 1
    fi
    if obp_protected_artifacts_present; then
        OBP_STATE=ambiguous
        return 1
    fi
    return 0
}

obp_require_state() {
    obp_load_ownership || {
        obp_die "refusing mutation: protected ownership state is $OBP_STATE"
        return 1
    }
    return 0
}

obp_is_protected() {
    [[ $OBP_STATE == protected ]]
}

obp_apply_protected_paths() {
    obp_is_protected || return 0
    if [[ -n ${OMARCHY_BOOT_STORE:-} && $OMARCHY_BOOT_STORE != "$OBP_CFG_STORE" ]]; then
        obp_die "refusing incompatible OMARCHY_BOOT_STORE override under protected ownership"
        return 1
    fi
    if [[ -n ${OMARCHY_BOOT_ESP:-} && $OMARCHY_BOOT_ESP != "$OBP_CFG_ESP" ]]; then
        obp_die "refusing incompatible OMARCHY_BOOT_ESP override under protected ownership"
        return 1
    fi
    if [[ -n ${OMARCHY_BOOT_XBOOTLDR:-} && $OMARCHY_BOOT_XBOOTLDR != "$OBP_CFG_BOOT" ]]; then
        obp_die "refusing incompatible OMARCHY_BOOT_XBOOTLDR override under protected ownership"
        return 1
    fi
    STORE=$OBP_CFG_STORE
    ESP=$OBP_CFG_ESP
    BOOT=$OBP_CFG_BOOT
}

obp_parse_qualified_recovery() {
    local file=${1:-$OBP_QUALIFIED_FILE} line key value
    local -A seen=()
    OBP_QR_ENTRY="" OBP_QR_IMAGE="" OBP_QR_KERNEL_SHA256="" OBP_QR_INITRAMFS_SHA256="" OBP_QR_KVER=""
    [[ -e $file || -L $file ]] || return 2
    obp_regular_root_file "$file" || { echo "invalid qualified recovery record type/owner/mode" >&2; return 1; }
    while IFS= read -r line || [[ -n $line ]]; do
        [[ -z $line ]] && continue
        [[ $line != \#* ]] || continue
        [[ $line == *=* ]] || { echo "malformed qualified recovery line" >&2; return 1; }
        key=${line%%=*}; value=${line#*=}
        [[ -z ${seen[$key]:-} ]] || { echo "duplicate qualified recovery key" >&2; return 1; }
        seen[$key]=1
        case $key in
            SCHEMA) [[ $value == 1 ]] || return 1 ;;
            ENTRY) OBP_QR_ENTRY=$value ;;
            IMAGE) OBP_QR_IMAGE=$value ;;
            KERNEL_SHA256) OBP_QR_KERNEL_SHA256=$value ;;
            INITRAMFS_SHA256) OBP_QR_INITRAMFS_SHA256=$value ;;
            KVER) OBP_QR_KVER=$value ;;
            QUALIFIED_AT|EVIDENCE) ;;
            *) return 1 ;;
        esac
    done <"$file"
    for key in SCHEMA ENTRY IMAGE KERNEL_SHA256 INITRAMFS_SHA256; do
        [[ -n ${seen[$key]:-} ]] || return 1
    done
    [[ $OBP_QR_ENTRY =~ ^omarchy-[0-9a-f]{8}-[A-Za-z0-9._-]+\.(conf|efi)$ ]] || return 1
    [[ $OBP_QR_IMAGE =~ ^[A-Za-z0-9._-]+$ ]] || return 1
    [[ $OBP_QR_KERNEL_SHA256 =~ ^[0-9a-f]{64}$ ]] || return 1
    [[ $OBP_QR_INITRAMFS_SHA256 =~ ^[0-9a-f]{64}$ ]] || return 1
    return 0
}

obp_qualified_status() {
    local rc
    if [[ ! -e $OBP_QUALIFIED_FILE && ! -L $OBP_QUALIFIED_FILE ]]; then
        echo none
        return 0
    fi
    if obp_parse_qualified_recovery "$OBP_QUALIFIED_FILE"; then
        echo valid
        return 0
    fi
    echo invalid
    return 1
}

obp_require_qualified_record() {
    local status
    status=$(obp_qualified_status) || {
        obp_die "qualified recovery retention record is invalid; refusing mutation"
        return 1
    }
    [[ $status == none ]] || [[ $status == valid ]] || return 1
    return 0
}

obp_protected_snapshot() {
    local esp=${1:-${ESP:-/boot}}
    {
        local f
        for f in "$esp/loader/loader.conf" "$esp/EFI/systemd/systemd-bootx64.efi" \
                 "$esp/EFI/BOOT/BOOTX64.EFI"; do
            [[ -e $f || -L $f ]] && sha256sum -- "$f" 2>/dev/null || true
        done
        for f in "$esp"/EFI/Linux/omafaze-*.efi; do
            [[ -e $f || -L $f ]] && sha256sum -- "$f" 2>/dev/null || true
        done
        if [[ -d $esp/approval ]]; then
            find "$esp/approval" -mindepth 1 -maxdepth 1 -type f -print0 2>/dev/null |
                sort -z | xargs -0 -r sha256sum --
        fi
    } | LC_ALL=C sort
}

obp_pacman_lock() {
    if obp_is_protected; then
        printf '%s\n' /var/lib/pacman/db.lck
    else
        printf '%s\n' "${OMARCHY_PACMAN_LOCK:-/var/lib/pacman/db.lck}"
    fi
}

obp_durable_sync() {
    sync -- "$@"
}

obp_is_test_fixture() {
    [[ $OBP_STATE == protected && $OBP_CFG_TEST_MODE == 1 ]]
}

obp_verify_native_publishers() {
    local name p
    for name in 50-mkinitcpio.install 90-uki-copy.install; do
        if [[ -e /usr/lib/kernel/install.d/$name ]]; then
            p=/etc/kernel/install.d/$name
            if [[ ! -L $p || $(readlink "$p") != /dev/null ]]; then
                obp_die "active non-native kernel-install publisher /usr/lib/kernel/install.d/$name is not masked at $p; refusing protected mutation"
                return 1
            fi
        fi
    done
    return 0
}
