//! Prototype contract for staged Secure Boot UKI generation, generation-checked
//! commit, and non-reapproving snapshot policy matching `docs/DECISIONS.md`.

use super::{
    approval::{Approval, MAX_TPM_BLOB, RootBinding, SignedApprovalBundle, uki_generation_file},
    prospective::{uki_pcr11_sha256, verify_signed_pe_with_db, verify_signed_uki},
};
use crate::policy::Hash;
#[cfg(feature = "tss-esapi")]
use crate::{
    boot::approval::detached_approval_digest,
    policy::tuple::{Sha256Name, approval_message, approved_policy},
    tpm::{
        anchor::AnchorDefinition,
        native::{NativeTpm, parse_canonical_signature, parse_sized_public},
    },
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, path::PathBuf};

pub const STAGING_RECEIPT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedSnapshot {
    pub number: u64,
    pub image_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageGeneration {
    pub pkgbase: String,
    pub kver: String,
    pub image_id: String,
    pub cmdline_sha256: Hash,
    pub previous_image: Option<String>,
    pub uki_inputs_sha256: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotGeneration {
    pub pinned_snapshots: Vec<PinnedSnapshot>,
    pub restore_state: Option<String>,
    pub backup_image: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmarchyGeneration {
    pub package: PackageGeneration,
    pub snapshot: SnapshotGeneration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedCandidateReceipt {
    pub schema_version: u32,
    pub stage_id: String,
    pub entry_id: String,
    pub profile_id: String,
    pub uki_path: PathBuf,
    pub uki_sha256: Hash,
    pub uki_size: u64,
    pub loader_path: PathBuf,
    pub loader_sha256: Hash,
    pub generation: OmarchyGeneration,
    pub previous_entry_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotDisposition {
    pub auto_tpm_approved: Vec<PinnedSnapshot>,
    pub recovery_only: Vec<PinnedSnapshot>,
}

fn validate_safe_entry_id(entry_id: &str) -> Result<()> {
    ensure!(
        entry_id.len() > ".efi".len()
            && entry_id.len() <= 200
            && entry_id.ends_with(".efi")
            && !entry_id.contains("..")
            && entry_id
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && entry_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
        "Invalid staged UKI entry identifier"
    );
    Ok(())
}

impl StagedCandidateReceipt {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == STAGING_RECEIPT_VERSION,
            "Unsupported Omarchy staging receipt version"
        );
        ensure!(
            !self.stage_id.is_empty()
                && self.stage_id != "."
                && self.stage_id != ".."
                && self.stage_id.len() <= 128
                && self
                    .stage_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "Invalid stage identifier"
        );
        validate_safe_entry_id(&self.entry_id)?;
        if let Some(prev) = &self.previous_entry_id {
            validate_safe_entry_id(prev)?;
        }
        ensure!(
            !self.profile_id.is_empty() && !self.profile_id.contains('/'),
            "Invalid UKI profile identifier"
        );
        ensure!(
            self.uki_path.is_absolute() && self.loader_path.is_absolute(),
            "Staged receipt paths must be absolute"
        );
        ensure!(self.uki_size > 0, "Staged UKI cannot be empty");
        Ok(())
    }
}

/// Validate commit preconditions before publishing a staged UKI to `$BOOT`:
/// 1. The transition TPM anchor must already be committed.
/// 2. Live package and snapshot generation must exactly match `receipt.generation`.
/// 3. Final signed UKI bytes must match `receipt.uki_sha256` and `uki_size`,
///    verify as signed PE32+ UKI without `.pcrsig`, and match the transition
///    approval's prospective PCR 11 measurement.
/// 4. The staged transition approval must preserve a distinct previous boot
///    (`old != Some(candidate)`).
pub fn verify_commit_preconditions(
    receipt: &StagedCandidateReceipt,
    live_generation: &OmarchyGeneration,
    staged_uki_bytes: &[u8],
    transition_approval: &Approval,
    tpm_transition_committed: bool,
) -> Result<()> {
    receipt.validate()?;
    transition_approval.validate()?;
    ensure!(
        tpm_transition_committed,
        "Refusing to commit candidate before TPM transition anchor is committed"
    );
    ensure!(
        &receipt.generation == live_generation,
        "Omarchy package or snapshot generation changed since candidate staging"
    );
    ensure!(
        staged_uki_bytes.len() as u64 == receipt.uki_size
            && Sha256::digest(staged_uki_bytes).as_slice() == receipt.uki_sha256,
        "Staged UKI bytes do not match staged receipt digest"
    );
    let _ = verify_signed_uki(staged_uki_bytes)?;
    let pcr11 = uki_pcr11_sha256(staged_uki_bytes)?;
    ensure!(
        transition_approval.candidate.values[2] == pcr11,
        "Transition approval PCR 11 does not match staged UKI bytes"
    );
    ensure!(
        transition_approval.artifacts_sha256 == receipt.uki_sha256,
        "Transition approval does not bind staged UKI bytes"
    );
    ensure!(
        transition_approval
            .old
            .is_some_and(|old| old != transition_approval.candidate),
        "Commit requires a transition approval preserving a distinct previous boot until finalization"
    );
    Ok(())
}

/// Extended firmware-aware commit check verifying `staged_uki_bytes` against
/// enrolled Secure Boot `db`/`dbx` `(db_esl, dbx_esl)` and loader PCR 4 measurement.
pub fn verify_commit_preconditions_with_db(
    receipt: &StagedCandidateReceipt,
    live_generation: &OmarchyGeneration,
    staged_uki_bytes: &[u8],
    transition_approval: &Approval,
    tpm_transition_committed: bool,
    (db_esl, dbx_esl): (&[u8], &[u8]),
    expected_loader_pcr4_pre: Hash,
) -> Result<()> {
    verify_commit_preconditions(
        receipt,
        live_generation,
        staged_uki_bytes,
        transition_approval,
        tpm_transition_committed,
    )?;
    let verified = verify_signed_pe_with_db(staged_uki_bytes, db_esl, dbx_esl)?;
    let pcr4 = crate::boot::prospective::sha256_extend(
        expected_loader_pcr4_pre,
        verified.authenticode_sha256,
    );
    ensure!(
        transition_approval.candidate.values[0] == pcr4,
        "Transition approval PCR 4 does not match staged UKI Authenticode measurement"
    );
    Ok(())
}

/// Verify commit preconditions from a coordinator `SignedApprovalBundle`
/// envelope and require unified `omafaze-<sha256>.efi` boot-entry ownership,
/// expected LUKS root binding, and non-empty detached signatures.
#[allow(clippy::too_many_arguments)]
pub fn verify_commit_bundle_preconditions(
    receipt: &StagedCandidateReceipt,
    live_generation: &OmarchyGeneration,
    staged_uki_bytes: &[u8],
    transition_bundle_bytes: &[u8],
    expected_transition_anchor: Hash,
    expected_root: &RootBinding,
    expected_header_bytes: u64,
    tpm_transition_committed: bool,
    db_and_dbx: (&[u8], &[u8]),
    expected_loader_pcr4_pre: Hash,
) -> Result<Approval> {
    let expected_entry = uki_generation_file(receipt.uki_sha256);
    ensure!(
        receipt.entry_id == expected_entry,
        "Staged Omarchy entry {} must use unified owner naming {}",
        receipt.entry_id,
        expected_entry
    );
    let (approval_raw, meta_sig, policy_sig) =
        SignedApprovalBundle::decode_bytes(transition_bundle_bytes)?;
    ensure!(
        !meta_sig.is_empty()
            && meta_sig.len() <= MAX_TPM_BLOB
            && !policy_sig.is_empty()
            && policy_sig.len() <= MAX_TPM_BLOB,
        "SignedApprovalBundle carries empty or oversized detached signatures"
    );
    let approval: Approval = serde_json::from_slice(&approval_raw)?;
    ensure!(
        approval.anchor == expected_transition_anchor,
        "SignedApprovalBundle anchor does not match expected transition anchor"
    );
    ensure!(
        &approval.root == expected_root && approval.header_bytes == expected_header_bytes,
        "SignedApprovalBundle does not match enrolled LUKS root binding"
    );
    verify_commit_preconditions_with_db(
        receipt,
        live_generation,
        staged_uki_bytes,
        &approval,
        tpm_transition_committed,
        db_and_dbx,
        expected_loader_pcr4_pre,
    )?;
    Ok(approval)
}

/// Cryptographically verify a staged `SignedApprovalBundle` against the live
/// TPM anchor, expected approval signer, and `policy_ref` before publication.
#[cfg(feature = "tss-esapi")]
#[allow(clippy::too_many_arguments)]
pub fn verify_commit_bundle_with_tpm(
    tpm: &mut NativeTpm,
    definition: &AnchorDefinition,
    approval_signer_pub: &[u8],
    expected_signer_name: Sha256Name,
    policy_ref: Hash,
    receipt: &StagedCandidateReceipt,
    live_generation: &OmarchyGeneration,
    staged_uki_bytes: &[u8],
    transition_bundle_bytes: &[u8],
    expected_root: &RootBinding,
    expected_header_bytes: u64,
    db_and_dbx: (&[u8], &[u8]),
    expected_loader_pcr4_pre: Hash,
) -> Result<Approval> {
    let live_anchor = tpm.read_rollout_anchor(definition)?;
    let approval = verify_commit_bundle_preconditions(
        receipt,
        live_generation,
        staged_uki_bytes,
        transition_bundle_bytes,
        live_anchor.value,
        expected_root,
        expected_header_bytes,
        true,
        db_and_dbx,
        expected_loader_pcr4_pre,
    )?;
    let (approval_raw, meta_sig, policy_sig) =
        SignedApprovalBundle::decode_bytes(transition_bundle_bytes)?;
    let signer_public = parse_sized_public(approval_signer_pub)?;
    let meta_digest = detached_approval_digest(&approval_raw);
    tpm.verify_external_signature(
        &signer_public,
        expected_signer_name,
        meta_digest,
        parse_canonical_signature(&meta_sig)?,
    )?;
    let policy_digest = approval_message(
        approved_policy(
            approval.old,
            approval.candidate,
            live_anchor.name,
            approval.anchor,
        ),
        policy_ref,
    );
    tpm.verify_external_signature(
        &signer_public,
        expected_signer_name,
        policy_digest,
        parse_canonical_signature(&policy_sig)?,
    )?;
    Ok(approval)
}

/// Classify pinned snapshots so obsolete measurements remain accessible only
/// through explicit authenticated recovery and are never silently reapproved.
pub fn classify_snapshots(
    snapshots: &[PinnedSnapshot],
    approved_images: &BTreeSet<String>,
) -> SnapshotDisposition {
    let mut auto_tpm_approved = Vec::new();
    let mut recovery_only = Vec::new();
    for snapshot in snapshots {
        if approved_images.contains(&snapshot.image_id) {
            auto_tpm_approved.push(snapshot.clone());
        } else {
            recovery_only.push(snapshot.clone());
        }
    }
    SnapshotDisposition {
        auto_tpm_approved,
        recovery_only,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{boot::approval::RootBinding, policy::tuple::UkiTuple};

    fn sample_generation(image_id: &str, snap_image: &str) -> OmarchyGeneration {
        OmarchyGeneration {
            package: PackageGeneration {
                pkgbase: "linux-omarchy".into(),
                kver: "7.3.6-11-omarchy".into(),
                image_id: image_id.into(),
                cmdline_sha256: [0x11; 32],
                previous_image: Some("linux-omarchy-old".into()),
                uki_inputs_sha256: [0x22; 32],
            },
            snapshot: SnapshotGeneration {
                pinned_snapshots: vec![PinnedSnapshot {
                    number: 12,
                    image_id: snap_image.into(),
                }],
                restore_state: None,
                backup_image: None,
            },
        }
    }

    fn minimal_pe_uki() -> Vec<u8> {
        let payload = b"kernel";
        let mut pe = vec![0u8; 0x200];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        let opt = coff + 20;
        pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let sec = opt + 240;
        pe[sec..sec + 6].copy_from_slice(b".linux");
        pe[sec + 8..sec + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        pe[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe.resize(0x400, 0);
        pe[0x200..0x200 + payload.len()].copy_from_slice(payload);
        pe
    }

    #[test]
    fn commit_rejects_generation_drift_uncommitted_tpm_and_digest_mismatch() {
        use super::super::authenticode::test_support::{build_signed_pe, generate_self_signed_rsa};

        let (key, cert) = generate_self_signed_rsa("Omarchy-Stage-Test", 2048, false);
        let unsigned_uki = minimal_pe_uki();
        let uki = build_signed_pe(&unsigned_uki, &key, &cert, &[]);
        let uki_sha: Hash = Sha256::digest(&uki).into();
        let pcr11 = uki_pcr11_sha256(&uki).unwrap();
        let generation = sample_generation("linux-omarchy-new", "linux-omarchy-old");
        let receipt = StagedCandidateReceipt {
            schema_version: 1,
            stage_id: "stage-001".into(),
            entry_id: "omarchy-12345678-linux-omarchy-new.efi".into(),
            profile_id: "omarchy".into(),
            uki_path: PathBuf::from("/staged/candidate.efi"),
            uki_sha256: uki_sha,
            uki_size: uki.len() as u64,
            loader_path: PathBuf::from("/esp/EFI/systemd/systemd-bootx64.efi"),
            loader_sha256: [0x33; 32],
            generation: generation.clone(),
            previous_entry_id: Some("omarchy-12345678-linux-omarchy-old.efi".into()),
        };
        let approval = Approval {
            schema_version: 1,
            anchor: [0x44; 32],
            old: Some(UkiTuple {
                values: [[1; 32]; 4],
            }),
            candidate: UkiTuple {
                values: [[2; 32], [3; 32], pcr11, [4; 32]],
            },
            artifacts_sha256: uki_sha,
            root: RootBinding {
                uuid: [0x55; 16],
                slot: 1,
                header_sha256: [0x66; 32],
            },
            header_bytes: 16 * 1024 * 1024,
        };

        verify_commit_preconditions(&receipt, &generation, &uki, &approval, true).unwrap();
        assert!(
            verify_commit_preconditions(&receipt, &generation, &uki, &approval, false).is_err()
        );

        // Reject unsigned UKI even if receipt/approval point at its SHA-256.
        let unsigned_sha: Hash = Sha256::digest(&unsigned_uki).into();
        let unsigned_receipt = StagedCandidateReceipt {
            uki_sha256: unsigned_sha,
            uki_size: unsigned_uki.len() as u64,
            ..receipt.clone()
        };
        let unsigned_approval = Approval {
            artifacts_sha256: unsigned_sha,
            ..approval.clone()
        };
        assert!(
            verify_commit_preconditions(
                &unsigned_receipt,
                &generation,
                &unsigned_uki,
                &unsigned_approval,
                true,
            )
            .is_err()
        );

        // Reject PCR 11 mismatch between UKI and transition approval.
        let mut wrong_pcr11 = approval.clone();
        wrong_pcr11.candidate.values[2][0] ^= 1;
        assert!(
            verify_commit_preconditions(&receipt, &generation, &uki, &wrong_pcr11, true).is_err()
        );

        // Reject transition approval where old == candidate.
        let mut collapsed_old = approval.clone();
        collapsed_old.old = Some(approval.candidate);
        assert!(
            verify_commit_preconditions(&receipt, &generation, &uki, &collapsed_old, true).is_err()
        );

        // Reject invalid receipt entry_id (".efi" or traversal).
        let mut bad_entry = receipt.clone();
        bad_entry.entry_id = ".efi".into();
        assert!(bad_entry.validate().is_err());

        let drifted_pkg = sample_generation("linux-omarchy-newer", "linux-omarchy-old");
        assert!(
            verify_commit_preconditions(&receipt, &drifted_pkg, &uki, &approval, true).is_err()
        );

        let mut drifted_snap = generation.clone();
        drifted_snap.snapshot.restore_state = Some("pending".into());
        assert!(
            verify_commit_preconditions(&receipt, &drifted_snap, &uki, &approval, true).is_err()
        );

        let mut tampered_uki = uki.clone();
        tampered_uki[0x200] ^= 1;
        assert!(
            verify_commit_preconditions(&receipt, &generation, &tampered_uki, &approval, true)
                .is_err()
        );

        let mut final_only = approval.clone();
        final_only.old = None;
        assert!(
            verify_commit_preconditions(&receipt, &generation, &uki, &final_only, true).is_err()
        );
    }

    #[test]
    fn obsolete_snapshots_are_never_reapproved_for_automatic_tpm_unlock() {
        let snapshots = vec![
            PinnedSnapshot {
                number: 10,
                image_id: "linux-omarchy-obsolete".into(),
            },
            PinnedSnapshot {
                number: 11,
                image_id: "linux-omarchy-current".into(),
            },
        ];
        let approved = BTreeSet::from(["linux-omarchy-current".to_owned()]);
        let disposition = classify_snapshots(&snapshots, &approved);
        assert_eq!(
            disposition.auto_tpm_approved,
            vec![PinnedSnapshot {
                number: 11,
                image_id: "linux-omarchy-current".into(),
            }]
        );
        assert_eq!(
            disposition.recovery_only,
            vec![PinnedSnapshot {
                number: 10,
                image_id: "linux-omarchy-obsolete".into(),
            }]
        );
    }

    #[test]
    fn commit_bundle_requires_unified_entry_and_anchor_envelope() {
        use super::super::authenticode::test_support::{
            build_signed_pe, generate_self_signed_rsa, make_esl_list,
        };
        const X509_GUID_LE: [u8; 16] = [
            0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b,
            0xf0, 0x72,
        ];
        let (key, cert) = generate_self_signed_rsa("Omarchy-Bundle-Test", 2048, false);
        let db = make_esl_list(&X509_GUID_LE, &[&cert]);
        let uki = build_signed_pe(&minimal_pe_uki(), &key, &cert, &[]);
        let uki_sha: Hash = Sha256::digest(&uki).into();
        let auth_hash = crate::boot::prospective::pe_authenticode_sha256(&uki).unwrap();
        let pre_pcr4 = [0x12; 32];
        let pcr4 = crate::boot::prospective::sha256_extend(pre_pcr4, auth_hash);
        let pcr11 = uki_pcr11_sha256(&uki).unwrap();
        let generation = sample_generation("linux-omarchy-new", "linux-omarchy-old");
        let transition_anchor = [0x44; 32];
        let approval = Approval {
            schema_version: 1,
            anchor: transition_anchor,
            old: Some(UkiTuple {
                values: [[1; 32]; 4],
            }),
            candidate: UkiTuple {
                values: [pcr4, [3; 32], pcr11, [4; 32]],
            },
            artifacts_sha256: uki_sha,
            root: RootBinding {
                uuid: [0x55; 16],
                slot: 1,
                header_sha256: [0x66; 32],
            },
            header_bytes: 16 * 1024 * 1024,
        };
        let bundle = SignedApprovalBundle::encode(
            &serde_json::to_vec(&approval).unwrap(),
            b"meta-sig",
            b"pol-sig",
        )
        .unwrap();

        let unified_entry = uki_generation_file(uki_sha);
        let mut bad_receipt = StagedCandidateReceipt {
            schema_version: 1,
            stage_id: "stage-002".into(),
            entry_id: "omarchy-12345678-linux-omarchy-new.efi".into(),
            profile_id: "omarchy".into(),
            uki_path: PathBuf::from("/staged/candidate.efi"),
            uki_sha256: uki_sha,
            uki_size: uki.len() as u64,
            loader_path: PathBuf::from("/esp/EFI/systemd/systemd-bootx64.efi"),
            loader_sha256: [0x33; 32],
            generation: generation.clone(),
            previous_entry_id: None,
        };
        let expected_root = RootBinding {
            uuid: [0x55; 16],
            slot: 1,
            header_sha256: [0x66; 32],
        };
        assert!(
            verify_commit_bundle_preconditions(
                &bad_receipt,
                &generation,
                &uki,
                &bundle,
                transition_anchor,
                &expected_root,
                16 * 1024 * 1024,
                true,
                (&db, &[]),
                pre_pcr4,
            )
            .is_err()
        );
        bad_receipt.entry_id = unified_entry;
        assert!(
            verify_commit_bundle_preconditions(
                &bad_receipt,
                &generation,
                &uki,
                &bundle,
                [0x99; 32],
                &expected_root,
                16 * 1024 * 1024,
                true,
                (&db, &[]),
                pre_pcr4,
            )
            .is_err()
        );
        assert!(
            verify_commit_bundle_preconditions(
                &bad_receipt,
                &generation,
                &uki,
                &bundle,
                transition_anchor,
                &RootBinding {
                    uuid: [0x99; 16],
                    ..expected_root
                },
                16 * 1024 * 1024,
                true,
                (&db, &[]),
                pre_pcr4,
            )
            .is_err()
        );
        assert!(
            verify_commit_bundle_preconditions(
                &bad_receipt,
                &generation,
                &uki,
                &serde_json::to_vec(&approval).unwrap(),
                transition_anchor,
                &expected_root,
                16 * 1024 * 1024,
                true,
                (&db, &[]),
                pre_pcr4,
            )
            .is_err()
        );
        verify_commit_bundle_preconditions(
            &bad_receipt,
            &generation,
            &uki,
            &bundle,
            transition_anchor,
            &expected_root,
            16 * 1024 * 1024,
            true,
            (&db, &[]),
            pre_pcr4,
        )
        .unwrap();
    }
}
