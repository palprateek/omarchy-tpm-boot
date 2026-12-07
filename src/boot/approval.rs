//! Shared signed-approval and root-binding types for early unlock and
//! coordinator transactional staging.

use crate::policy::{Hash, tuple::UkiTuple};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const APPROVAL_SCHEMA_VERSION: u32 = 1;
pub const MAX_APPROVAL_METADATA: usize = 16 * 1024;
pub const MAX_TPM_BLOB: usize = 4096;
pub const MIN_HEADER_BYTES: u64 = 4096;
pub const MAX_HEADER_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RootBinding {
    pub uuid: [u8; 16],
    pub slot: u32,
    pub header_sha256: Hash,
}

impl RootBinding {
    pub fn validate(self) -> Result<()> {
        ensure!(self.uuid != [0; 16], "Invalid LUKS root UUID");
        ensure!(self.slot < 32, "Invalid LUKS keyslot");
        ensure!(self.header_sha256 != [0; 32], "Invalid LUKS header digest");
        Ok(())
    }

    pub fn bind_manifest(self, artifacts: Hash) -> Hash {
        let mut digest = Sha256::new();
        digest.update(b"omafaze-disk/rollout-manifest/v1\0");
        digest.update(artifacts);
        digest.update(self.uuid);
        digest.update(self.slot.to_be_bytes());
        digest.update(self.header_sha256);
        digest.finalize().into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub schema_version: u32,
    pub anchor: Hash,
    pub old: Option<UkiTuple>,
    pub candidate: UkiTuple,
    pub artifacts_sha256: Hash,
    pub root: RootBinding,
    pub header_bytes: u64,
}

impl Approval {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == APPROVAL_SCHEMA_VERSION,
            "Unsupported early unlock metadata version"
        );
        self.root.validate()?;
        ensure!(
            (MIN_HEADER_BYTES..=MAX_HEADER_BYTES).contains(&self.header_bytes),
            "Unexpected LUKS header span"
        );
        Ok(())
    }
}

pub fn detached_approval_digest(raw_json: &[u8]) -> Hash {
    let mut metadata = Sha256::new();
    metadata.update(b"omafaze-disk/detached-approval/v1\0");
    metadata.update(raw_json);
    metadata.finalize().into()
}
