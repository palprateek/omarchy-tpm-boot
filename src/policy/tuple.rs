//! SHA-256 policy transcript for the proposed signed-UKI unlock path.
//!
//! These functions calculate digests. Only a TPM policy session can satisfy
//! the TPM's assertions.

use super::{Hash, TPM_ALG_SHA256, ZERO, policy_or, policy_pcr};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const UKI_PCRS: [u8; 4] = [4, 7, 11, 12];
pub const EARLY_UNLOCK_CLOSED_EVENT: &[u8] = b"omafaze-disk/early-unlock-closed/v1";
const TPM_CC_POLICY_NV: u32 = 0x0000_0149;
const TPM_CC_POLICY_AUTHORIZE: u32 = 0x0000_016a;
const TPM_CC_POLICY_COMMAND_CODE: u32 = 0x0000_016c;
const TPM_CC_UNSEAL: u32 = 0x0000_015e;
const TPM_EO_EQ: u16 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UkiTuple {
    /// SHA-256 PCR values in [`UKI_PCRS`] order, observed before unseal.
    pub values: [Hash; UKI_PCRS.len()],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sha256Name(Hash);

impl Sha256Name {
    /// The SHA-256 digest part of an NV public definition or signing key Name.
    pub const fn from_digest(digest: Hash) -> Self {
        Self(digest)
    }

    pub fn bytes(self) -> [u8; 34] {
        let mut name = [0; 34];
        name[..2].copy_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        name[2..].copy_from_slice(&self.0);
        name
    }
}

fn hash_parts(parts: &[&[u8]]) -> Hash {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().into()
}

impl UkiTuple {
    pub(crate) fn branch(self) -> Hash {
        let values: BTreeMap<_, _> = UKI_PCRS.into_iter().zip(self.values).collect();
        policy_pcr(&ZERO, &values)
    }

    /// Tuple immediately after the trusted helper closes the unlock window.
    /// The handoff collector must run before any later PCR 11 extensions.
    pub fn closed(self) -> Self {
        let [pcr4, pcr7, pcr11, pcr12] = self.values;
        let closed = hash_parts(&[&pcr11, &Sha256::digest(EARLY_UNLOCK_CLOSED_EVENT)]);
        Self {
            values: [pcr4, pcr7, closed, pcr12],
        }
    }
}

pub(crate) fn branches(old: Option<UkiTuple>, candidate: UkiTuple) -> Option<[Hash; 2]> {
    old.filter(|tuple| *tuple != candidate)
        .map(|tuple| [tuple.branch(), candidate.branch()])
}

/// Calculate the digest immediately before `PolicyAuthorize`. Old and
/// candidate are complete tuples. `None` means the candidate-only policy.
pub fn approved_policy(
    old: Option<UkiTuple>,
    candidate: UkiTuple,
    anchor_name: Sha256Name,
    anchor_value: Hash,
) -> Hash {
    let candidate_branch = candidate.branch();
    let pcr_digest = match branches(old, candidate) {
        Some(branches) => policy_or(&branches),
        None => candidate_branch,
    };

    // TPM2_PolicyNV hashes raw operand bytes, UINT16 offset, then TPM_EO.
    let args = hash_parts(&[&anchor_value, &0u16.to_be_bytes(), &TPM_EO_EQ.to_be_bytes()]);
    hash_parts(&[
        &pcr_digest,
        &TPM_CC_POLICY_NV.to_be_bytes(),
        &args,
        &anchor_name.bytes(),
    ])
}

/// Digest submitted to the installation's authorized signing key.
pub fn approval_message(approved: Hash, policy_ref: Hash) -> Hash {
    hash_parts(&[&approved, &policy_ref])
}

/// Constant authPolicy of the policy-only sealed LUKS token object.
pub fn unseal_policy(signer: Sha256Name, policy_ref: Hash) -> Hash {
    let authorize = hash_parts(&[
        &ZERO,
        &TPM_CC_POLICY_AUTHORIZE.to_be_bytes(),
        &signer.bytes(),
    ]);
    let authorize = hash_parts(&[&authorize, &policy_ref]);
    hash_parts(&[
        &authorize,
        &TPM_CC_POLICY_COMMAND_CODE.to_be_bytes(),
        &TPM_CC_UNSEAL.to_be_bytes(),
    ])
}

/// Compute the result of `TPM2_NV_Extend` on an initialized SHA-256 index.
pub fn extended_anchor(current: Hash, commitment: Hash) -> Hash {
    hash_parts(&[&current, &commitment])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tuple(seed: u8) -> UkiTuple {
        UkiTuple {
            values: [[seed; 32], [seed + 1; 32], [seed + 2; 32], [seed + 3; 32]],
        }
    }

    #[test]
    fn reference_transcript_vectors() {
        // Independent hashlib/struct vectors from the Microsoft TPM command
        // reference. These are digest checks, not TPM conformance tests.
        let name = Sha256Name::from_digest([0x33; 32]);
        let signer = Sha256Name::from_digest([0x44; 32]);
        let policy_ref = [0x55; 32];
        let anchor = [0x66; 32];
        let transition = approved_policy(Some(tuple(1)), tuple(11), name, anchor);
        let final_policy = approved_policy(None, tuple(11), name, anchor);

        for (actual, expected) in [
            (
                transition,
                "b368afbc5eec68ba954f4ff1ed96edef645d706b96c02460c8900b8c4f5c1ed7",
            ),
            (
                final_policy,
                "54930e0373118d45c33fd7f7b31e7b07631f256b1140259ab0ac59e6d237ad82",
            ),
            (
                approval_message(transition, policy_ref),
                "eb9a0e41ef0a56fcbde2117a2b11200c3630f3c769dc6c83b5d8f63df5556981",
            ),
            (
                unseal_policy(signer, policy_ref),
                "882b175d6d331531c57485eaac14a398aa4bf9c965fe639d481c02b4d2e71653",
            ),
            (
                extended_anchor(anchor, [0x77; 32]),
                "d97c01a61ac2fc9039d811d6066e880b53635c2b582086fcdfbb91c4720f43cd",
            ),
        ] {
            assert_eq!(hex::encode(actual), expected);
        }
    }

    #[test]
    fn every_mixed_tuple_misses_both_policy_or_branches() {
        let old = tuple(1);
        let candidate = tuple(11);
        let branches = [old.branch(), candidate.branch()];
        for mask in 1..(1 << UKI_PCRS.len()) - 1 {
            let mut mixed = old;
            for i in 0..UKI_PCRS.len() {
                if mask & (1 << i) != 0 {
                    mixed.values[i] = candidate.values[i];
                }
            }
            assert!(!branches.contains(&mixed.branch()));
        }
    }

    #[test]
    fn equal_tuples_use_one_tpm_policy_pcr() {
        let name = Sha256Name::from_digest([4; 32]);
        let tuple = tuple(1);
        assert_eq!(
            approved_policy(Some(tuple), tuple, name, [3; 32]),
            approved_policy(None, tuple, name, [3; 32])
        );
    }
}
