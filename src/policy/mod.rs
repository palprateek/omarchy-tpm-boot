use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

pub mod tuple;

pub type Hash = [u8; 32];
pub type NvPolicy = [u8; 34];
pub const MAX_POLICY_BYTES: usize = 32 * 1024;

const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_CC_POLICY_PCR: u32 = 0x0000017F;
const TPM_CC_POLICY_OR: u32 = 0x00000171;
const EXPECTED_PCRS: [u8; 4] = [4, 7, 9, 12];
const ZERO: Hash = [0; 32];

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("Invalid JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Policy document exceeds {MAX_POLICY_BYTES} bytes")]
    TooLarge,

    #[error("Invalid systemd PCR-lock metadata")]
    InvalidMetadata,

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

#[derive(Deserialize)]
#[serde(untagged)]
enum PolicyDocument {
    Snapshot(PredictionSnapshot),
    Projection(PredictionProjection),
    Systemd(SystemdPolicy),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PredictionSnapshot {
    sha256: Vec<PcrRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PredictionProjection {
    pcr_bank: String,
    pcr_values: Vec<PcrRecord>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SystemdPolicy {
    pcr_bank: String,
    pcr_values: Vec<PcrRecord>,
    nv_index: u32,
    nv_handle: String,
    nv_public: String,
    srk_handle: String,
    pin_public: String,
    pin_private: String,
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
    if json.len() > MAX_POLICY_BYTES {
        return Err(PolicyError::TooLarge);
    }
    let document: PolicyDocument = serde_json::from_slice(json)?;

    let (bank, records) = match document {
        PolicyDocument::Snapshot(snapshot) => ("sha256".into(), snapshot.sha256),
        PolicyDocument::Projection(projection) => (projection.pcr_bank, projection.pcr_values),
        PolicyDocument::Systemd(policy) => {
            use base64::{Engine, engine::general_purpose::STANDARD};
            let valid_index = policy.nv_index >> 24 == 0x01;
            let valid_blobs = [
                policy.nv_handle,
                policy.nv_public,
                policy.srk_handle,
                policy.pin_public,
                policy.pin_private,
            ]
            .iter()
            .all(|blob| !blob.is_empty() && STANDARD.decode(blob).is_ok());
            if !valid_index || !valid_blobs {
                return Err(PolicyError::InvalidMetadata);
            }
            (policy.pcr_bank, policy.pcr_values)
        }
    };
    if bank != "sha256" {
        return Err(PolicyError::UnsupportedBank);
    }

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

/// Compute the stock systemd PCR prediction digest. This does not establish
/// the trust, TPM identity, or usability of any accompanying serialized objects.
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
