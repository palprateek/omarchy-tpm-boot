use super::{
    expectation::BootExpectation,
    measurements::{PcrMeasurements, validate_hex},
    nv_identity::NvIdentity,
};
use crate::{
    tpm::reader::TpmSnapshot,
    transaction::{
        authorization::parent_record_digest,
        planner::TransactionKind,
        repository::TransactionSnapshot,
        state::{JournalState, parse_nv},
    },
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const EVIDENCE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootEvidence {
    pub schema_version: u32,
    pub transaction_id: String,
    pub parent_record_sha256: String,
    pub boot_id: String,
    pub measurements: PcrMeasurements,
    pub identity: NvIdentity,
    pub nv_policy: String,
}

pub fn validate_boot_id(value: &str) -> Result<()> {
    let bytes = value.as_bytes();

    ensure!(bytes.len() == 36, "Invalid boot identifier length");

    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            ensure!(*byte == b'-', "Invalid boot identifier");
        } else {
            ensure!(
                byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase(),
                "Invalid boot identifier"
            );
        }
    }

    ensure!(
        value != "00000000-0000-0000-0000-000000000000",
        "Nil boot identifier"
    );

    Ok(())
}

impl BootEvidence {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == EVIDENCE_VERSION,
            "Unsupported boot evidence version"
        );

        validate_hex(&self.transaction_id, 16)?;
        validate_hex(&self.parent_record_sha256, 32)?;
        validate_hex(&self.nv_policy, 34)?;
        validate_boot_id(&self.boot_id)?;

        self.measurements.validate()?;
        self.identity.validate()?;

        parse_nv(&hex::decode(&self.nv_policy)?)?;

        Ok(())
    }

    pub fn collect(
        parent: &TransactionSnapshot,
        observed: &TpmSnapshot,
        boot_id: &str,
    ) -> Result<Self> {
        let evidence = Self {
            schema_version: EVIDENCE_VERSION,
            transaction_id: parent.journal.transaction_id.clone(),
            parent_record_sha256: parent_record_digest(parent)?,
            boot_id: boot_id.into(),
            measurements: observed.measurements.clone(),
            identity: observed.identity.clone(),
            nv_policy: hex::encode(observed.nv_policy),
        };

        evidence.verify_consistency(parent, observed, boot_id)?;

        Ok(evidence)
    }

    pub fn verify_consistency(
        &self,
        parent: &TransactionSnapshot,
        observed: &TpmSnapshot,
        current_boot_id: &str,
    ) -> Result<()> {
        self.validate()?;
        observed.validate()?;
        validate_boot_id(current_boot_id)?;

        ensure!(
            parent.journal.kind == TransactionKind::Transition,
            "Evidence requires a transition"
        );

        ensure!(
            matches!(
                parent.journal.state,
                JournalState::AwaitingBoot | JournalState::BootValidated
            ),
            "Unexpected parent journal state"
        );

        let expected = BootExpectation::from_transaction(parent)?;

        ensure!(
            self.transaction_id == expected.transaction_id,
            "Evidence transaction mismatch"
        );

        ensure!(
            self.parent_record_sha256 == parent_record_digest(parent)?,
            "Evidence parent record mismatch"
        );

        ensure!(
            self.boot_id == current_boot_id,
            "Evidence belongs to another boot"
        );

        self.measurements.verify_exact(&expected.measurements)?;

        self.measurements.verify_exact(&observed.measurements)?;

        self.identity.verify_exact(&expected.identity)?;
        self.identity.verify_exact(&observed.identity)?;

        ensure!(
            self.nv_policy == expected.nv_policy,
            "Evidence NV policy differs from expectation"
        );

        ensure!(
            self.nv_policy == hex::encode(observed.nv_policy),
            "Evidence NV policy differs from live TPM"
        );

        Ok(())
    }
}
