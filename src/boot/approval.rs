//! Shared signed-approval and root-binding types for early unlock and
//! coordinator transactional staging.

use crate::policy::{
    Hash,
    tuple::{Sha256Name, UkiTuple},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub const APPROVAL_SCHEMA_VERSION: u32 = 1;
pub fn approval_generation_file(anchor: Hash) -> String {
    format!("{}.bundle", hex::encode(anchor))
}

pub fn uki_generation_file(uki_sha256: Hash) -> String {
    format!("omafaze-{}.efi", hex::encode(uki_sha256))
}
pub const MAX_APPROVAL_METADATA: usize = 16 * 1024;
pub const MAX_APPROVAL_BUNDLE: usize = 32 * 1024;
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
pub struct EmbeddedEnrollment {
    pub schema_version: u32,
    pub nv_index: u32,
    pub nv_auth_policy: Hash,
    pub parent_handle: u32,
    pub parent_name: Sha256Name,
    pub signer_name: Sha256Name,
    pub policy_ref: Hash,
    pub device: PathBuf,
    pub root_uuid: [u8; 16],
}

impl EmbeddedEnrollment {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1,
            "Unsupported early unlock metadata version"
        );
        ensure!(
            (0x0100_0000..=0x01ff_ffff).contains(&self.nv_index),
            "Invalid enrolled NV index"
        );
        ensure!(
            self.nv_auth_policy != [0; 32],
            "Missing enrolled NV authorization policy"
        );
        ensure!(
            (0x8100_0000..=0x81ff_ffff).contains(&self.parent_handle),
            "Invalid enrolled persistent parent handle"
        );
        ensure!(
            !self.parent_name.is_zero() && !self.signer_name.is_zero(),
            "Missing enrolled parent or approval signer name"
        );
        ensure!(
            self.policy_ref != [0; 32],
            "Missing enrolled unseal policy reference"
        );
        ensure!(
            self.device.is_absolute()
                && self.device.starts_with("/dev")
                && !self.device.components().any(|c| matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )),
            "Enrolled root device is outside canonical /dev"
        );
        ensure!(self.root_uuid != [0; 16], "Invalid enrolled LUKS root UUID");
        Ok(())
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

/// Single-file approval envelope. The signed metadata and signatures are
/// published together under the exact anchor's generation filename.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedApprovalBundle {
    pub schema_version: u32,
    pub approval_json_b64: String,
    pub metadata_sig_b64: String,
    pub policy_sig_b64: String,
}

impl SignedApprovalBundle {
    pub fn encode(approval_json: &[u8], metadata_sig: &[u8], policy_sig: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            approval_json.len() <= MAX_APPROVAL_METADATA,
            "Approval metadata exceeds limit"
        );
        ensure!(
            metadata_sig.len() <= MAX_TPM_BLOB && policy_sig.len() <= MAX_TPM_BLOB,
            "Approval signature exceeds limit"
        );
        let bundle = Self {
            schema_version: APPROVAL_SCHEMA_VERSION,
            approval_json_b64: STANDARD.encode(approval_json),
            metadata_sig_b64: STANDARD.encode(metadata_sig),
            policy_sig_b64: STANDARD.encode(policy_sig),
        };
        let encoded = serde_json::to_vec(&bundle)?;
        ensure!(
            encoded.len() <= MAX_APPROVAL_BUNDLE,
            "Encoded approval bundle exceeds limit"
        );
        Ok(encoded)
    }

    pub fn decode_bytes(raw: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        ensure!(
            raw.len() <= MAX_APPROVAL_BUNDLE,
            "Approval bundle exceeds limit"
        );
        let parsed: Self = serde_json::from_slice(raw)?;
        ensure!(
            parsed.schema_version == APPROVAL_SCHEMA_VERSION,
            "Unsupported approval bundle schema version"
        );
        let approval_json = STANDARD
            .decode(parsed.approval_json_b64)
            .context("Invalid base64 in approval_json_b64")?;
        let metadata_sig = STANDARD
            .decode(parsed.metadata_sig_b64)
            .context("Invalid base64 in metadata_sig_b64")?;
        let policy_sig = STANDARD
            .decode(parsed.policy_sig_b64)
            .context("Invalid base64 in policy_sig_b64")?;
        ensure!(
            approval_json.len() <= MAX_APPROVAL_METADATA,
            "Decoded approval metadata exceeds limit"
        );
        ensure!(
            metadata_sig.len() <= MAX_TPM_BLOB && policy_sig.len() <= MAX_TPM_BLOB,
            "Decoded approval signature exceeds limit"
        );
        Ok((approval_json, metadata_sig, policy_sig))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_manifest_matches_rust_generated_vector() {
        let artifacts: Hash =
            hex::decode("fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5")
                .unwrap()
                .try_into()
                .unwrap();
        let root = RootBinding {
            uuid: hex::decode("2635bc5f83594e9ba9ff8ec5cb7a8cab")
                .unwrap()
                .try_into()
                .unwrap(),
            slot: 3,
            header_sha256: [0x42; 32],
        };
        root.validate().unwrap();
        assert_eq!(
            hex::encode(root.bind_manifest(artifacts)),
            "cded16482074414293448fde97d89022cf9a01593adbd3717d4a92b338974bba"
        );
        let next: Hash =
            hex::decode("1d0a8edf342efff10e26c89299d265c04cb3163275f974e9dacadef5904e3e8f")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(
            hex::encode(root.bind_manifest(next)),
            "fef77b684b74b2f3c213e258d825a040cf3667c394bb7f9b269281ec3f138d02"
        );
    }
}
