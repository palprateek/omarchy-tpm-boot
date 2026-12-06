use super::planner::TransactionKind;
use super::state::{JournalState, parse_nv};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum JournalError {
    #[error("Unsupported journal schema version")]
    UnsupportedVersion,

    #[error("Invalid transaction identifier")]
    InvalidId,

    #[error("Invalid NV policy encoding")]
    InvalidNv,

    #[error("Invalid journal state for transaction kind")]
    InvalidState,

    #[error("Illegal state transition: {0:?} -> {1:?}")]
    IllegalTransition(JournalState, JournalState),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub schema_version: u32,
    pub transaction_id: String,
    pub kind: TransactionKind,
    pub state: JournalState,
    pub previous_nv: String,
    pub candidate_nv: String,
}

impl Journal {
    pub fn validate(&self) -> Result<(), JournalError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(JournalError::UnsupportedVersion);
        }

        if self.transaction_id.len() != 32
            || !self
                .transaction_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(JournalError::InvalidId);
        }

        for value in [&self.previous_nv, &self.candidate_nv] {
            let decoded = hex::decode(value).map_err(|_| JournalError::InvalidNv)?;

            parse_nv(&decoded).map_err(|_| JournalError::InvalidNv)?;
        }

        match (self.kind, self.state) {
            (TransactionKind::Transition, JournalState::Committed) => {
                Err(JournalError::InvalidState)
            }

            (
                TransactionKind::Finalization,
                JournalState::AwaitingBoot | JournalState::BootValidated,
            ) => Err(JournalError::InvalidState),

            _ => Ok(()),
        }
    }

    pub fn advance(&mut self, next: JournalState) -> Result<(), JournalError> {
        self.validate()?;

        use JournalState::*;

        if self.state == next {
            return Ok(());
        }

        let allowed = matches!(
            (self.kind, self.state, next),
            (_, Prepared, Committing)
                | (_, Committing, NvCommitted)
                | (_, NvCommitted, CandidateValidated)
                | (
                    TransactionKind::Transition,
                    CandidateValidated,
                    AwaitingBoot
                )
                | (TransactionKind::Transition, AwaitingBoot, BootValidated)
                | (TransactionKind::Transition, BootValidated, AwaitingBoot)
                | (TransactionKind::Finalization, CandidateValidated, Committed)
        );

        if !allowed {
            return Err(JournalError::IllegalTransition(self.state, next));
        }

        self.state = next;

        Ok(())
    }
}
