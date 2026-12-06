use crate::policy::NvPolicy;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NvState {
    NotCommitted,
    NvCommitted,
    NoChange,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JournalState {
    Prepared,
    Committing,
    NvCommitted,
    CandidateValidated,
    AwaitingBoot,
    BootValidated,
    Committed,
}

#[derive(Debug, Error)]
pub enum StateError {
    #[error("Invalid NV data length: {0}")]
    InvalidLength(usize),

    #[error("Unsupported NV hash algorithm")]
    UnsupportedAlgorithm,
}

pub fn parse_nv(data: &[u8]) -> Result<NvPolicy, StateError> {
    let nv: NvPolicy = data
        .try_into()
        .map_err(|_| StateError::InvalidLength(data.len()))?;

    if nv[..2] != [0x00, 0x0b] {
        return Err(StateError::UnsupportedAlgorithm);
    }

    Ok(nv)
}

pub fn classify(previous: &[u8], candidate: &[u8], actual: &[u8]) -> Result<NvState, StateError> {
    let previous = parse_nv(previous)?;
    let candidate = parse_nv(candidate)?;
    let actual = parse_nv(actual)?;

    Ok(if previous == candidate && candidate == actual {
        NvState::NoChange
    } else if actual == candidate {
        NvState::NvCommitted
    } else if actual == previous {
        NvState::NotCommitted
    } else {
        NvState::Unknown
    })
}
