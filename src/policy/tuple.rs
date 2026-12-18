//! SHA-256 policy transcript for the proposed signed-UKI unlock path and
//! close-gated rollback-anchor writer.
//!
//! These functions calculate digests. Only a TPM policy session can satisfy
//! the TPM's assertions.

use super::{Hash, TPM_ALG_SHA256, ZERO, policy_or, policy_pcr};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const UKI_PCRS: [u8; 4] = [4, 7, 11, 12];
pub const EARLY_UNLOCK_CLOSED_EVENT: &[u8] = b"omafaze-disk/early-unlock-closed/v1";
/// systemd PCR11 phase barrier events (systemd-pcrphase / systemd-pcrphase-initrd).
pub const PCR11_PHASE_SYSINIT: &[u8] = b"sysinit";
pub const PCR11_PHASE_READY: &[u8] = b"ready";
const TPM_CC_NV_UNDEFINE_SPACE_SPECIAL: u32 = 0x0000_011f;
const TPM_CC_NV_EXTEND: u32 = 0x0000_0136;
const TPM_CC_POLICY_NV: u32 = 0x0000_0149;
const TPM_CC_UNSEAL: u32 = 0x0000_015e;
const TPM_CC_POLICY_SIGNED: u32 = 0x0000_0160;
const TPM_CC_POLICY_AUTHORIZE: u32 = 0x0000_016a;
const TPM_CC_POLICY_COMMAND_CODE: u32 = 0x0000_016c;
const TPM_CC_POLICY_CP_HASH: u32 = 0x0000_016e;
const TPM_CC_POLICY_NV_WRITTEN: u32 = 0x0000_018f;
const TPM_RH_PLATFORM: u32 = 0x4000_000c;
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

    pub fn is_zero(self) -> bool {
        self.0 == ZERO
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

    fn extend_pcr11(mut self, event_digest: Hash) -> Self {
        let current = self.values[2];
        self.values[2] = hash_parts(&[&current, &event_digest]);
        self
    }

    /// Recovery runtime tuple reached when systemd stops at `sysinit`
    /// (e.g., emergency mode before `ready` phase barrier).
    pub fn genesis_sysinit(self) -> Self {
        self.extend_pcr11(Sha256::digest(PCR11_PHASE_SYSINIT).into())
    }

    /// Genesis recovery runtime tuple: the signed (stub) tuple after
    /// systemd's userspace phase barriers extend PCR11 with `sysinit`
    /// then `ready`. The recovery boot executes no early-unlock
    /// closure (and does not mask the phase services), so this is
    /// the deterministic live PCR11 state a genesis predecessor
    /// presents to userspace transaction boundaries. Derived
    /// independently of `closed()`; never a substitute for it at
    /// unseal time.
    pub fn genesis_runtime(self) -> Self {
        self.genesis_sysinit()
            .extend_pcr11(Sha256::digest(PCR11_PHASE_READY).into())
    }
}

pub(crate) fn branches(old: Option<UkiTuple>, candidate: UkiTuple) -> Option<[Hash; 2]> {
    old.filter(|tuple| *tuple != candidate)
        .map(|tuple| [tuple.branch(), candidate.branch()])
}

fn policy_nv_digest(previous: &Hash, anchor_name: Sha256Name, anchor_value: Hash) -> Hash {
    // TPM2_PolicyNV hashes raw operand bytes, UINT16 offset, then TPM_EO.
    let args = hash_parts(&[&anchor_value, &0u16.to_be_bytes(), &TPM_EO_EQ.to_be_bytes()]);
    hash_parts(&[
        previous,
        &TPM_CC_POLICY_NV.to_be_bytes(),
        &args,
        &anchor_name.bytes(),
    ])
}

fn policy_authorize_digest(signer: Sha256Name, policy_ref: Hash) -> Hash {
    let authorize = hash_parts(&[
        &ZERO,
        &TPM_CC_POLICY_AUTHORIZE.to_be_bytes(),
        &signer.bytes(),
    ]);
    hash_parts(&[&authorize, &policy_ref])
}

fn policy_signed_digest(previous: &Hash, signer: Sha256Name, policy_ref: Hash) -> Hash {
    let inner = hash_parts(&[
        previous,
        &TPM_CC_POLICY_SIGNED.to_be_bytes(),
        &signer.bytes(),
    ]);
    hash_parts(&[&inner, &policy_ref])
}

fn policy_cp_hash_digest(previous: &Hash, cp_hash: Hash) -> Hash {
    hash_parts(&[previous, &TPM_CC_POLICY_CP_HASH.to_be_bytes(), &cp_hash])
}

fn policy_nv_written_digest(previous: &Hash, written_set: bool) -> Hash {
    hash_parts(&[
        previous,
        &TPM_CC_POLICY_NV_WRITTEN.to_be_bytes(),
        &[u8::from(written_set)],
    ])
}

fn policy_command_code(previous: &Hash, command_code: u32) -> Hash {
    hash_parts(&[
        previous,
        &TPM_CC_POLICY_COMMAND_CODE.to_be_bytes(),
        &command_code.to_be_bytes(),
    ])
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

    policy_nv_digest(&pcr_digest, anchor_name, anchor_value)
}

/// Digest submitted to the installation's authorized signing key.
pub fn approval_message(approved: Hash, policy_ref: Hash) -> Hash {
    hash_parts(&[&approved, &policy_ref])
}

/// Canonical production unseal policy reference: deterministic
/// domain-separated derivation, identical across provisioning,
/// enrollment, updates, and recovery (mirrored by
/// scripts/g2-policy-digests.py; cross-checked in e2e tests).
pub fn canonical_unseal_policy_ref() -> Hash {
    hash_parts(&[b"omafaze-disk/production/unseal-policy/v1"])
}

/// Disposable guest unseal policy reference, strictly separated from the
/// production domain so production sealed objects and TPM state cannot
/// authorize disposable migration paths.
pub fn disposable_unseal_policy_ref() -> Hash {
    hash_parts(&[b"omafaze-disk/disposable/unseal-policy/v1"])
}

/// Constant authPolicy of the policy-only sealed LUKS token object.
pub fn unseal_policy(signer: Sha256Name, policy_ref: Hash) -> Hash {
    let authorize = policy_authorize_digest(signer, policy_ref);
    policy_command_code(&authorize, TPM_CC_UNSEAL)
}

/// Compute the result of `TPM2_NV_Extend` on an initialized SHA-256 index.
pub fn extended_anchor(current: Hash, commitment: Hash) -> Hash {
    hash_parts(&[&current, &commitment])
}

/// Exact command-parameter hash (`cpHash`) for `TPM2_NV_Extend` using the
/// NV index itself as `authHandle`.
pub fn nv_extend_cphash(anchor_name: Sha256Name, commitment: Hash) -> Hash {
    hash_parts(&[
        &TPM_CC_NV_EXTEND.to_be_bytes(),
        &anchor_name.bytes(),
        &anchor_name.bytes(),
        &(commitment.len() as u16).to_be_bytes(),
        &commitment,
    ])
}

/// Exact command-parameter hash (`cpHash`) for `TPM2_NV_UndefineSpaceSpecial`
/// authorized under Platform + policy session.
pub fn nv_undefine_space_special_cphash(anchor_name: Sha256Name) -> Hash {
    hash_parts(&[
        &TPM_CC_NV_UNDEFINE_SPACE_SPECIAL.to_be_bytes(),
        &anchor_name.bytes(),
        &TPM_RH_PLATFORM.to_be_bytes(),
    ])
}

/// Approved write policy digest (`PolicyPCR -> PolicyNV -> PolicyCpHash`)
/// authorized by `writer_signer` before `PolicyAuthorize`.
pub fn write_approved_policy(
    closed_tuple: UkiTuple,
    anchor_name: Sha256Name,
    predecessor: Hash,
    commitment: Hash,
) -> Hash {
    let pcr = closed_tuple.branch();
    let nv = policy_nv_digest(&pcr, anchor_name, predecessor);
    policy_cp_hash_digest(&nv, nv_extend_cphash(anchor_name, commitment))
}

/// Raw message signed by the external authority for `TPM2_PolicySigned`.
pub fn writer_grant_tbs(
    nonce_tpm: &[u8],
    expiration_secs: i32,
    cp_hash: Option<Hash>,
    grant_ref: Hash,
) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(nonce_tpm.len() + 4 + cp_hash.map_or(0, |h| h.len()) + grant_ref.len());
    message.extend_from_slice(nonce_tpm);
    message.extend_from_slice(&expiration_secs.to_be_bytes());
    if let Some(cp_hash) = cp_hash {
        message.extend_from_slice(&cp_hash);
    }
    message.extend_from_slice(&grant_ref);
    message
}

/// Production-intended `authPolicy` branches for the extend-only rollback
/// anchor: one-shot genesis (`PolicyNvWritten(NO)`), close-gated runtime extend
/// (`PolicyAuthorize` + nonce-bound `PolicySigned`), and offline deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorPolicy {
    pub writer_signer: Sha256Name,
    pub delete_signer: Sha256Name,
    pub genesis_ref: Hash,
    pub write_policy_ref: Hash,
    pub grant_ref: Hash,
    pub delete_ref: Hash,
}

impl AnchorPolicy {
    /// Enforce distinct non-zero writer/deletion authorities and domain refs.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.writer_signer.is_zero() && !self.delete_signer.is_zero(),
            "Writer and deletion authorities must be non-zero"
        );
        ensure!(
            self.writer_signer != self.delete_signer,
            "Writer and deletion authorities must be distinct"
        );
        let refs = [
            self.genesis_ref,
            self.write_policy_ref,
            self.grant_ref,
            self.delete_ref,
        ];
        ensure!(
            refs.into_iter().all(|reference| reference != ZERO),
            "Missing anchor policy domain reference"
        );
        for i in 0..refs.len() {
            for j in (i + 1)..refs.len() {
                ensure!(
                    refs[i] != refs[j],
                    "Anchor policy references must be pairwise distinct"
                );
            }
        }
        Ok(())
    }

    /// One-shot initialization branch; permanently unreachable after `WRITTEN=1`.
    pub fn genesis_branch(&self) -> Hash {
        let written = policy_nv_written_digest(&ZERO, false);
        let signed = policy_signed_digest(&written, self.writer_signer, self.genesis_ref);
        policy_command_code(&signed, TPM_CC_NV_EXTEND)
    }

    /// Close-gated transition/finalization branch (`PolicyAuthorize` + `PolicySigned`).
    pub fn extend_branch(&self) -> Hash {
        let authorized = policy_authorize_digest(self.writer_signer, self.write_policy_ref);
        let signed = policy_signed_digest(&authorized, self.writer_signer, self.grant_ref);
        policy_command_code(&signed, TPM_CC_NV_EXTEND)
    }

    /// Separate offline deletion branch (`NV_UndefineSpaceSpecial`).
    pub fn delete_branch(&self) -> Hash {
        let signed = policy_signed_digest(&ZERO, self.delete_signer, self.delete_ref);
        policy_command_code(&signed, TPM_CC_NV_UNDEFINE_SPACE_SPECIAL)
    }

    /// Ordered `PolicyOR` branches for the NV index `authPolicy`.
    pub fn branches(&self) -> [Hash; 3] {
        [
            self.genesis_branch(),
            self.extend_branch(),
            self.delete_branch(),
        ]
    }

    /// Final `authPolicy` placed in `TPMS_NV_PUBLIC` at provisioning time.
    pub fn authorization_policy(&self) -> Hash {
        policy_or(&self.branches())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tuple(seed: u8) -> UkiTuple {
        UkiTuple {
            values: [[seed; 32], [seed + 1; 32], [seed + 2; 32], [seed + 3; 32]],
        }
    }

    fn hex32(s: &str) -> Hash {
        let mut out = [0u8; 32];
        for (i, b) in s.as_bytes().chunks(2).enumerate() {
            out[i] = u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap();
        }
        out
    }

    #[test]
    fn genesis_runtime_matches_physical_recovery_pcr11() {
        // Exact physical vectors (G3 genesis deploy, 2026-12-14):
        // signed stub PCR11 -> sysinit -> ready == live TPM PCR11 in
        // the BusyBox recovery boot (no early-unlock closure).
        let base = UkiTuple {
            values: [
                hex32("a951445432059a9e3f73d96103b88fd9b9445a1d75cf080e059fedac9e0af7a4"),
                hex32("6aaeea42181bedc1aec6edb12e59fdf39f188579710e36fc2a7f399a7797a031"),
                hex32("c3844136db6089314b8821db3a171109d36258c73516215c7147942015ca3df6"),
                hex32("2dd27ad8702a36fe6e01553f0d0cb5e2b0c419eae7792f966728104eb43fe64b"),
            ],
        };
        let sysinit = base.extend_pcr11(Sha256::digest(PCR11_PHASE_SYSINIT).into());
        assert_eq!(
            hex::encode(sysinit.values[2]),
            "8dae12bf04cf474ae04f026fabceb40c30d5f144bad8da7fe46370414b58a609"
        );
        let runtime = base.genesis_runtime();
        assert_eq!(
            hex::encode(runtime.values[2]),
            "1f51db79e0642580039be8a84907941db3897aa2fb1d6b01fcb9a0138c714f68"
        );
        // PCR4/7/12 untouched; runtime form is distinct from closed.
        assert_eq!(runtime.values[0], base.values[0]);
        assert_eq!(runtime.values[1], base.values[1]);
        assert_eq!(runtime.values[3], base.values[3]);
        assert_ne!(runtime, base.closed());
        assert_ne!(runtime, base);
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
    fn writer_transcript_primitives_match_tpm_command_reference() {
        let signer = Sha256Name::from_digest([0x44; 32]);
        let nvw = policy_nv_written_digest(&ZERO, false);
        assert_eq!(
            hex::encode(nvw),
            "3c326323670e28ad37bd57f63b4cc34d26ab205ef22f275c58d47fab2485466e"
        );
        let signed = policy_signed_digest(&nvw, signer, [0x11; 32]);
        let cph = policy_cp_hash_digest(&signed, [0x77; 32]);
        let cc = policy_command_code(&cph, TPM_CC_NV_EXTEND);
        assert_ne!(signed, nvw);
        assert_ne!(cph, signed);
        assert_ne!(cc, cph);
    }

    #[test]
    fn anchor_policy_requires_distinct_authorities_and_domain_refs() {
        let writer = Sha256Name::from_digest([0x11; 32]);
        let delete = Sha256Name::from_digest([0x22; 32]);
        let valid = AnchorPolicy {
            writer_signer: writer,
            delete_signer: delete,
            genesis_ref: [0x01; 32],
            write_policy_ref: [0x02; 32],
            grant_ref: [0x03; 32],
            delete_ref: [0x04; 32],
        };
        valid.validate().unwrap();
        assert_ne!(valid.genesis_branch(), valid.extend_branch());
        assert_ne!(valid.extend_branch(), valid.delete_branch());

        assert!(
            AnchorPolicy {
                delete_signer: writer,
                ..valid
            }
            .validate()
            .is_err()
        );
        assert!(
            AnchorPolicy {
                grant_ref: valid.write_policy_ref,
                ..valid
            }
            .validate()
            .is_err()
        );
        assert!(
            AnchorPolicy {
                genesis_ref: ZERO,
                ..valid
            }
            .validate()
            .is_err()
        );
        assert!(
            AnchorPolicy {
                delete_ref: valid.grant_ref,
                ..valid
            }
            .validate()
            .is_err()
        );
        assert!(
            AnchorPolicy {
                writer_signer: Sha256Name::from_digest(ZERO),
                ..valid
            }
            .validate()
            .is_err()
        );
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
