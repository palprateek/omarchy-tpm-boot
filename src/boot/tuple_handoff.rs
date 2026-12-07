//! Read-side checks for the authenticated initramfs handoff. The producing
//! trusted helper must publish only after activating the expected LUKS slot
//! and closing the one-shot TPM session and PCR phase. No authorization to
//! mutate the TPM is issued by this module.

use super::approval::RootBinding;
use crate::{
    platform::linux::current_boot_id,
    policy::{
        Hash,
        tuple::{Sha256Name, UkiTuple},
    },
    tpm::{
        anchor::{Anchor, AnchorDefinition},
        native::NativeTpm,
    },
    transaction::{storage::Storage, tuple_rollout::BootId},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
};

pub(crate) const HANDOFF_DIRECTORY: &str = "/run/omafaze-disk/boot";
pub(crate) const MAPPER_NAME: &str = "omafaze-root";
const MAX_HANDOFF: usize = 8 * 1024;

fn require_live_mapping(root: RootBinding) -> Result<()> {
    let mapping = fs::metadata(Path::new("/dev/mapper").join(MAPPER_NAME))
        .context("The handoff's root mapping is unavailable")?;
    ensure!(
        mapping.file_type().is_block_device(),
        "Root mapping is not a block device"
    );
    let dev = mapping.rdev();
    let (major, minor) = (rustix::fs::major(dev), rustix::fs::minor(dev));
    let mut uuid = String::new();
    File::open(format!("/sys/dev/block/{major}:{minor}/dm/uuid"))?
        .take(128)
        .read_to_string(&mut uuid)?;
    let expected = format!("CRYPT-LUKS2-{}-{MAPPER_NAME}\n", hex::encode(root.uuid));
    ensure!(
        uuid == expected,
        "The active LUKS mapping has the wrong identity"
    );
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Handoff {
    pub schema_version: u32,
    pub boot_id: BootId,
    pub manifest_sha256: Hash,
    pub root: RootBinding,
    pub unlock_anchor: Anchor,
    pub unlock_tuple: UkiTuple,
    pub approval_source: BootApprovalSource,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BootApprovalSource {
    pub device: u64,
    pub directory_inode: u64,
    pub signer: Sha256Name,
    pub policy_ref: Hash,
}

impl Handoff {
    pub(crate) fn read_current() -> Result<Self> {
        let boot = boot_id_bytes(&current_boot_id()?)?;
        let storage = Storage::acquire_protected(Path::new(HANDOFF_DIRECTORY))?;
        let handoff: Self = serde_json::from_slice(
            &storage
                .read_with_limit("handoff.json", MAX_HANDOFF)?
                .context("No successful trusted boot handoff")?,
        )?;
        ensure!(
            handoff.schema_version == 2 && handoff.boot_id == boot,
            "Boot approval source is unavailable or stale"
        );
        require_live_mapping(handoff.root)?;
        Ok(handoff)
    }
}

pub(crate) fn boot_id_bytes(boot_id: &str) -> Result<BootId> {
    let boot_bytes: String = boot_id.chars().filter(|&c| c != '-').collect();
    let mut boot = [0; 16];
    hex::decode_to_slice(boot_bytes, &mut boot)?;
    Ok(boot)
}

pub(crate) struct ExpectedHandoff {
    pub publication_boot: BootId,
    pub manifest_sha256: Hash,
    pub root: RootBinding,
    pub anchor: Anchor,
    pub unlock_tuple: UkiTuple,
}

impl ExpectedHandoff {
    fn verify(
        &self,
        handoff: &Handoff,
        boot: BootId,
        live_tuple: UkiTuple,
        live_anchor: Anchor,
    ) -> Result<()> {
        ensure!(
            handoff.schema_version == 2,
            "Unsupported boot handoff format"
        );
        ensure!(
            boot != [0; 16] && handoff.boot_id == boot && self.publication_boot != boot,
            "Boot handoff is stale or belongs to the publication boot"
        );
        ensure!(
            handoff.manifest_sha256 == self.manifest_sha256,
            "Boot handoff belongs to a different manifest"
        );
        ensure!(
            handoff.root == self.root,
            "Unexpected unlocked root binding"
        );
        ensure!(
            handoff.unlock_anchor == self.anchor && live_anchor == self.anchor,
            "Boot handoff does not match the live transition anchor"
        );
        ensure!(
            handoff.unlock_tuple == self.unlock_tuple && live_tuple == self.unlock_tuple.closed(),
            "Boot handoff does not match the exact closed candidate phase"
        );
        Ok(())
    }

    pub(crate) fn verify_live(
        &self,
        tpm: &mut NativeTpm,
        anchor_definition: &AnchorDefinition,
    ) -> Result<()> {
        let before = current_boot_id()?;
        let boot = boot_id_bytes(&before)?;

        let handoff = Handoff::read_current()?;
        let (live_tuple, live_anchor) = tpm.read_uki_observation(anchor_definition)?;
        ensure!(
            current_boot_id()? == before,
            "Boot identity changed during handoff observation"
        );
        self.verify(&handoff, boot, live_tuple, live_anchor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_published_candidate_handoff_in_its_closed_phase_matches() {
        let expected = ExpectedHandoff {
            publication_boot: [1; 16],
            manifest_sha256: [2; 32],
            root: RootBinding {
                uuid: [3; 16],
                slot: 1,
                header_sha256: [4; 32],
            },
            anchor: Anchor {
                name: Sha256Name::from_digest([5; 32]),
                value: [6; 32],
            },
            unlock_tuple: UkiTuple {
                values: [[7; 32]; 4],
            },
        };
        let mut handoff = Handoff {
            schema_version: 2,
            boot_id: [9; 16],
            manifest_sha256: expected.manifest_sha256,
            root: expected.root,
            unlock_anchor: expected.anchor,
            unlock_tuple: expected.unlock_tuple,
            approval_source: BootApprovalSource {
                device: 1,
                directory_inode: 1,
                signer: Sha256Name::from_digest([1; 32]),
                policy_ref: [2; 32],
            },
        };
        let closed = expected.unlock_tuple.closed();
        assert!(
            expected
                .verify(&handoff, handoff.boot_id, closed, expected.anchor)
                .is_ok()
        );
        assert!(
            expected
                .verify(&handoff, [8; 16], closed, expected.anchor)
                .is_err()
        );
        assert!(
            expected
                .verify(
                    &handoff,
                    handoff.boot_id,
                    expected.unlock_tuple,
                    expected.anchor
                )
                .is_err()
        );
        assert!(
            expected
                .verify(
                    &handoff,
                    handoff.boot_id,
                    closed,
                    Anchor {
                        value: [0; 32],
                        ..expected.anchor
                    }
                )
                .is_err()
        );
        handoff.root.header_sha256 = [0; 32];
        assert!(
            expected
                .verify(&handoff, handoff.boot_id, closed, expected.anchor)
                .is_err()
        );
        handoff.root = expected.root;
        handoff.boot_id = expected.publication_boot;
        assert!(
            expected
                .verify(&handoff, handoff.boot_id, closed, expected.anchor)
                .is_err()
        );
    }
}
