use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

pub type Hash = [u8; 32];
pub type NvPolicy = [u8; 34];

const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_CC_POLICY_PCR: u32 = 0x0000017F;
const TPM_CC_POLICY_OR: u32 = 0x00000171;
const EXPECTED_PCRS: [u8; 4] = [4, 7, 9, 12];
const ZERO: Hash = [0; 32];

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("Invalid JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Ambiguous or incomplete policy document")]
    InvalidDocument,

    #[error("Duplicate digest alternative for PCR {0}")]
    DuplicateAlternative(u8),

    #[error("Unsupported PCR bank")]
    UnsupportedBank,

    #[error("Unexpected PCR protection mask")]
    InvalidMask,

    #[error("Duplicate PCR record: {0}")]
    DuplicatePcr(u8),

    #[error("Invalid digest for PCR {0}")]
    InvalidDigest(u8),

    #[error("Invalid alternative count for PCR {0}")]
    InvalidAlternatives(u8),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PcrRecord {
    pcr: u8,
    values: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PolicyDocument {
    #[serde(rename = "pcrBank")]
    bank: Option<String>,

    #[serde(rename = "pcrValues")]
    values: Option<Vec<PcrRecord>>,

    sha256: Option<Vec<PcrRecord>>,
}

fn policy_pcr(previous: &Hash, values: &BTreeMap<u8, Hash>) -> Hash {
    let mut bitmap = [0u8; 3];
    let mut combined = Sha256::new();

    for (&pcr, value) in values {
        bitmap[usize::from(pcr / 8)] |= 1 << (pcr % 8);
        combined.update(value);
    }

    let mut digest = Sha256::new();

    digest.update(previous);
    digest.update(TPM_CC_POLICY_PCR.to_be_bytes());
    digest.update(1u32.to_be_bytes());
    digest.update(TPM_ALG_SHA256.to_be_bytes());
    digest.update([3u8]);
    digest.update(bitmap);
    digest.update(combined.finalize());

    digest.finalize().into()
}

fn policy_or(branches: &[Hash]) -> Hash {
    let mut digest = Sha256::new();

    digest.update(ZERO);
    digest.update(TPM_CC_POLICY_OR.to_be_bytes());

    for branch in branches {
        digest.update(branch);
    }

    digest.finalize().into()
}

fn parse_policy(json: &[u8]) -> Result<BTreeMap<u8, Vec<Hash>>, PolicyError> {
    let document: PolicyDocument = serde_json::from_slice(json)?;

    let records = match (document.bank, document.values, document.sha256) {
        (Some(bank), Some(values), None) => {
            if bank != "sha256" {
                return Err(PolicyError::UnsupportedBank);
            }

            values
        }
        (None, None, Some(values)) => values,
        _ => return Err(PolicyError::InvalidDocument),
    };

    let mut values: BTreeMap<u8, Vec<Hash>> = BTreeMap::new();

    for record in records {
        if !EXPECTED_PCRS.contains(&record.pcr) {
            return Err(PolicyError::InvalidMask);
        }

        if values.contains_key(&record.pcr) {
            return Err(PolicyError::DuplicatePcr(record.pcr));
        }

        if !(1..=8).contains(&record.values.len()) {
            return Err(PolicyError::InvalidAlternatives(record.pcr));
        }

        let mut alternatives = Vec::new();

        for value in record.values {
            let mut digest = ZERO;

            hex::decode_to_slice(&value, &mut digest)
                .map_err(|_| PolicyError::InvalidDigest(record.pcr))?;

            // Preserve systemd's branch insertion order.
            if alternatives.contains(&digest) {
                return Err(PolicyError::DuplicateAlternative(record.pcr));
            }

            alternatives.push(digest);
        }

        values.insert(record.pcr, alternatives);
    }

    if !values.keys().copied().eq(EXPECTED_PCRS) {
        return Err(PolicyError::InvalidMask);
    }

    Ok(values)
}

pub fn calculate_nv(json: &[u8]) -> Result<NvPolicy, PolicyError> {
    let values = parse_policy(json)?;

    let singletons: BTreeMap<u8, Hash> = values
        .iter()
        .filter(|(_, alternatives)| alternatives.len() == 1)
        .map(|(&pcr, alternatives)| (pcr, alternatives[0]))
        .collect();

    let mut digest = ZERO;

    if !singletons.is_empty() {
        digest = policy_pcr(&digest, &singletons);
    }

    for (&pcr, alternatives) in &values {
        if alternatives.len() == 1 {
            continue;
        }

        let branches: Vec<Hash> = alternatives
            .iter()
            .map(|value| policy_pcr(&digest, &BTreeMap::from([(pcr, *value)])))
            .collect();

        digest = policy_or(&branches);
    }

    let mut nv = [0u8; 34];

    nv[..2].copy_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    nv[2..].copy_from_slice(&digest);

    Ok(nv)
}

pub fn authorizes_tuple(json: &[u8], tuple: &BTreeMap<u8, Hash>) -> Result<bool, PolicyError> {
    let values = parse_policy(json)?;

    if !tuple.keys().copied().eq(EXPECTED_PCRS) {
        return Err(PolicyError::InvalidMask);
    }

    Ok(values.iter().all(|(pcr, alternatives)| {
        tuple
            .get(pcr)
            .is_some_and(|value| alternatives.contains(value))
    }))
}

pub fn authorizes_only_tuple(json: &[u8], tuple: &BTreeMap<u8, Hash>) -> Result<bool, PolicyError> {
    let values = parse_policy(json)?;

    if !tuple.keys().copied().eq(EXPECTED_PCRS) {
        return Err(PolicyError::InvalidMask);
    }

    Ok(values.iter().all(|(pcr, alternatives)| {
        alternatives.len() == 1 && tuple.get(pcr) == alternatives.first()
    }))
}
