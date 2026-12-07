//! Prototype contract for staged Secure Boot UKI generation, generation-checked
//! commit, and non-reapproving snapshot policy matching `docs/DECISIONS.md`.

use super::{
    approval::Approval,
    prospective::{pe_authenticode_sha256, uki_pcr11_sha256},
};
use crate::policy::Hash;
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

impl StagedCandidateReceipt {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == STAGING_RECEIPT_VERSION,
            "Unsupported Omarchy staging receipt version"
        );
        ensure!(!self.stage_id.is_empty(), "Missing stage identifier");
        ensure!(
            self.entry_id.ends_with(".efi") && !self.entry_id.contains('/'),
            "Invalid staged UKI entry identifier"
        );
        ensure!(
            !self.profile_id.is_empty(),
            "Missing UKI profile identifier"
        );
        ensure!(self.uki_size > 0, "Staged UKI cannot be empty");
        Ok(())
    }
}

/// Validate commit preconditions before publishing a staged UKI to `$BOOT`:
/// 1. The transition TPM anchor must already be committed.
/// 2. Live package and snapshot generation must exactly match `receipt.generation`.
/// 3. Final signed UKI bytes must match `receipt.uki_sha256` and `uki_size`,
///    parse cleanly as PE32+, and contain no embedded `.pcrsig`.
/// 4. The staged transition approval must bind `receipt.uki_sha256`.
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
    let _ = pe_authenticode_sha256(staged_uki_bytes)?;
    let _ = uki_pcr11_sha256(staged_uki_bytes)?;
    ensure!(
        transition_approval.artifacts_sha256 == receipt.uki_sha256,
        "Transition approval does not bind staged UKI bytes"
    );
    ensure!(
        transition_approval.old.is_some(),
        "Commit requires a transition approval preserving the previous boot until finalization"
    );
    Ok(())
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
        let uki = minimal_pe_uki();
        let uki_sha: Hash = Sha256::digest(&uki).into();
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
                values: [[2; 32]; 4],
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
}
