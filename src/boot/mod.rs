pub mod approval;
pub mod authenticode;
#[cfg(feature = "initramfs")]
pub mod early_unlock;
pub mod evidence;
pub mod expectation;
pub mod firmware_policy;
pub mod measurements;
pub mod nv_identity;
pub mod omarchy_staging;
pub mod prospective;
#[cfg(feature = "tss-esapi")]
pub(crate) mod tuple_handoff;

/// UEFI Specification Section 3.3 `EFI_GLOBAL_VARIABLE_GUID`.
/// Authoritative namespace for `SecureBoot`, `SetupMode`, `PK`, and `KEK`.
pub const EFI_GLOBAL_VARIABLE_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
/// UEFI Specification Section 32.6.1 `EFI_IMAGE_SECURITY_DATABASE_GUID`.
/// Authoritative namespace for `db` and `dbx`.
pub const EFI_IMAGE_SECURITY_DATABASE_GUID: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";
/// systemd EFI stub / boot-loader interface variable GUID (`LoaderEntrySelected`).
pub const SYSTEMD_LOADER_GUID: &str = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// Select an EFI global variable payload strictly from `EFI_GLOBAL_VARIABLE_GUID`.
///
/// Matching is case-insensitive on the GUID suffix so Linux efivarfs
/// case-variant duplicates cannot silently override each other:
/// disagreeing copies fail closed, unknown-GUID variables (including the
/// erroneous legacy `aa4d` GUID) are never accepted, and prefix
/// collisions such as `SecureBootData-*` never match `SecureBoot-`.
#[allow(dead_code)]
pub fn select_global_efivar_value<'a>(
    entries: &'a [(String, Vec<u8>)],
    name: &str,
) -> anyhow::Result<&'a [u8]> {
    let prefix = format!("{name}-");
    let mut matched: Option<&'a [u8]> = None;
    for (file_name, value) in entries {
        let Some(guid) = file_name.strip_prefix(&prefix) else {
            continue;
        };
        if !guid.eq_ignore_ascii_case(EFI_GLOBAL_VARIABLE_GUID) {
            continue;
        }
        match matched {
            None => matched = Some(value.as_slice()),
            Some(prev) => anyhow::ensure!(
                prev == value.as_slice(),
                "Ambiguous EFI variable {name}: multiple {EFI_GLOBAL_VARIABLE_GUID} copies disagree; refusing"
            ),
        }
    }
    matched.ok_or_else(|| {
        anyhow::anyhow!(
            "EFI variable {name} not found under UEFI spec GUID {EFI_GLOBAL_VARIABLE_GUID}; refusing"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_efivar_selection_uses_uefi_spec_guid_only() {
        let spec = EFI_GLOBAL_VARIABLE_GUID;
        let spec_upper = spec.to_ascii_uppercase();
        let bogus_aa4d = "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d";
        let e = |g: &str, v: u8| (format!("SecureBoot-{g}"), vec![v]);

        assert_eq!(
            select_global_efivar_value(&[e(spec, 1)], "SecureBoot").unwrap(),
            &[1]
        );
        // Bogus non-spec GUID alone is refused.
        assert!(select_global_efivar_value(&[e(bogus_aa4d, 1)], "SecureBoot").is_err());
        // Unknown GUID alone is refused.
        assert!(
            select_global_efivar_value(
                &[e("11111111-2222-3333-4444-555555555555", 1)],
                "SecureBoot"
            )
            .is_err()
        );
        // Disagreeing case-variant spec GUID copies fail closed; agreeing copies pass.
        assert_eq!(
            select_global_efivar_value(&[e(spec, 1), e(&spec_upper, 1)], "SecureBoot").unwrap(),
            &[1]
        );
        assert!(
            select_global_efivar_value(&[e(spec, 1), e(&spec_upper, 0)], "SecureBoot").is_err()
        );
        // Non-spec GUID cannot override the spec GUID value.
        assert_eq!(
            select_global_efivar_value(&[e(spec, 0), e(bogus_aa4d, 1)], "SecureBoot").unwrap(),
            &[0]
        );
        // Prefix collision must never match.
        let data = (
            "SecureBootData-aa1305b9-01f3-4afb-920e-c9b979a852fd".to_owned(),
            vec![9u8],
        );
        assert!(select_global_efivar_value(&[data], "SecureBoot").is_err());
        assert!(select_global_efivar_value(&[], "SecureBoot").is_err());
    }
}
