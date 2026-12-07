use super::measurements::validate_hex;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NvIdentity {
    pub index: u32,
    pub name: String,
    pub name_algorithm: u16,
    pub attributes: u32,
    pub data_size: u16,
    pub authorization_policy: String,
}

impl NvIdentity {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (0x01000000..=0x01ffffff).contains(&self.index),
            "Invalid TPM NV index"
        );

        ensure!(
            self.name_algorithm == 0x000b,
            "Unsupported NV name algorithm"
        );

        ensure!(self.data_size == 34, "Unexpected NV policy size");

        ensure!(self.attributes == 0x20021008, "Unexpected NV attributes");

        validate_hex(&self.name, 34)?;
        validate_hex(&self.authorization_policy, 32)?;

        let policy = hex::decode(&self.authorization_policy)?;

        // Marshal TPMS_NV_PUBLIC in TPM wire order.
        let mut public = Vec::new();

        public.extend_from_slice(&self.index.to_be_bytes());

        public.extend_from_slice(&self.name_algorithm.to_be_bytes());

        public.extend_from_slice(&self.attributes.to_be_bytes());

        public.extend_from_slice(&(policy.len() as u16).to_be_bytes());

        public.extend_from_slice(&policy);

        public.extend_from_slice(&self.data_size.to_be_bytes());

        let digest = Sha256::digest(&public);

        let calculated = format!("{:04x}{}", self.name_algorithm, hex::encode(digest));

        ensure!(
            calculated == self.name,
            "NV public name calculation mismatch"
        );

        Ok(())
    }

    pub fn verify_exact(&self, expected: &Self) -> Result<()> {
        self.validate()?;
        expected.validate()?;

        ensure!(self == expected, "NV public identity mismatch");

        Ok(())
    }
}
