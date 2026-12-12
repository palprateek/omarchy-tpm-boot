//! Public definition and observed value for the extend-only rollback index.

use crate::policy::{Hash, tuple::Sha256Name};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const POLICY_WRITE: u32 = 0x0000_0008;
const EXTEND: u32 = 0x0000_0040;
const POLICY_DELETE: u32 = 0x0000_0400;
const AUTH_READ: u32 = 0x0004_0000;
const WRITTEN: u32 = 0x2000_0000;
const PLATFORM_CREATE: u32 = 0x4000_0000;
pub const UNWRITTEN_ATTRIBUTES: u32 =
    POLICY_WRITE | EXTEND | POLICY_DELETE | AUTH_READ | PLATFORM_CREATE;
pub const ACTIVE_ATTRIBUTES: u32 = UNWRITTEN_ATTRIBUTES | WRITTEN;
pub const ANCHOR_BYTES: u16 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub name: Sha256Name,
    pub value: Hash,
}

/// Enrollment configuration must come from the authenticated installation
/// configuration. An NV Name alone does not prove historical continuity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorDefinition {
    pub index: u32,
    pub authorization_policy: Hash,
}

impl AnchorDefinition {
    fn name_with_attributes(&self, attributes: u32) -> Result<Sha256Name> {
        ensure!(self.index >> 24 == 0x01, "Invalid rollback NV index");
        ensure!(
            self.authorization_policy != [0; 32],
            "Missing rollback NV authorization policy"
        );
        let mut public = Sha256::new();
        public.update(self.index.to_be_bytes());
        public.update(0x000bu16.to_be_bytes()); // TPM_ALG_SHA256
        public.update(attributes.to_be_bytes());
        public.update((self.authorization_policy.len() as u16).to_be_bytes());
        public.update(self.authorization_policy);
        public.update(ANCHOR_BYTES.to_be_bytes());
        Ok(Sha256Name::from_digest(public.finalize().into()))
    }

    pub fn initial_name(&self) -> Result<Sha256Name> {
        self.name_with_attributes(UNWRITTEN_ATTRIBUTES)
    }

    pub fn active_name(&self) -> Result<Sha256Name> {
        self.name_with_attributes(ACTIVE_ATTRIBUTES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialized_rollback_index_public_name() {
        let definition = AnchorDefinition {
            index: 0x01020304,
            authorization_policy: [0x22; 32],
        };
        assert_eq!(
            hex::encode(definition.active_name().unwrap().bytes()),
            "000b969f98d33f569c017c89684c5af50f7d252c8180f520a8e27d4f95351312e725"
        );
    }

    #[test]
    fn invalid_index_or_empty_authorization_is_rejected() {
        for (index, authorization_policy) in [(0x80000000, [0x22; 32]), (0x01020304, [0; 32])] {
            assert!(
                AnchorDefinition {
                    index,
                    authorization_policy,
                }
                .active_name()
                .is_err()
            );
        }
    }
}
