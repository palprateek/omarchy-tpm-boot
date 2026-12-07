use super::{
    measurements::{PcrMeasurements, validate_hex},
    nv_identity::NvIdentity,
};
use crate::{
    policy::{authorizes_tuple, calculate_nv},
    transaction::{planner::TransactionKind, repository::TransactionSnapshot},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub const EXPECTATION_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootExpectation {
    pub schema_version: u32,
    pub transaction_id: String,
    pub measurements: PcrMeasurements,
    pub identity: NvIdentity,
    pub nv_policy: String,
}

impl BootExpectation {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == EXPECTATION_VERSION,
            "Unsupported boot expectation version"
        );

        validate_hex(&self.transaction_id, 16)?;
        validate_hex(&self.nv_policy, 34)?;

        self.measurements.validate()?;
        self.identity.validate()?;

        crate::transaction::state::parse_nv(&hex::decode(&self.nv_policy)?)?;

        Ok(())
    }

    pub fn from_transaction(transaction: &TransactionSnapshot) -> Result<Self> {
        transaction.record.verify(
            &transaction.journal,
            &transaction.manifest,
            &transaction.files,
        )?;

        ensure!(
            transaction.journal.kind == TransactionKind::Transition,
            "Boot expectation requires a transition"
        );

        let bytes = transaction
            .files
            .get("boot-expectation.json")
            .context("Missing boot expectation")?;

        let expectation: Self = serde_json::from_slice(bytes)?;

        expectation.validate()?;

        ensure!(
            expectation.transaction_id == transaction.journal.transaction_id,
            "Boot expectation transaction mismatch"
        );

        let candidate = transaction
            .files
            .get("candidate.json")
            .context("Missing candidate policy")?;

        ensure!(
            expectation.nv_policy == hex::encode(calculate_nv(candidate)?),
            "Boot expectation NV policy mismatch"
        );

        ensure!(
            authorizes_tuple(candidate, &expectation.measurements.as_tuple()?,)?,
            "Candidate policy does not authorize expected boot"
        );

        Ok(expectation)
    }
}
