use crate::{
    boot::{measurements::PcrMeasurements, nv_identity::NvIdentity},
    policy::NvPolicy,
    transaction::state::parse_nv,
};
use anyhow::{Result, ensure};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcrObservation {
    pub measurements: PcrMeasurements,
    pub update_counter: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmSnapshot {
    pub measurements: PcrMeasurements,
    pub identity: NvIdentity,
    pub nv_policy: NvPolicy,
}

impl TpmSnapshot {
    pub fn validate(&self) -> Result<()> {
        self.measurements.validate()?;
        self.identity.validate()?;
        parse_nv(&self.nv_policy)?;

        Ok(())
    }
}

pub trait TpmReader {
    fn read_pcrs(&mut self) -> Result<PcrObservation>;

    fn read_nv_identity(&mut self, index: u32) -> Result<NvIdentity>;

    fn read_nv_policy(&mut self, index: u32) -> Result<NvPolicy>;

    fn read_snapshot(&mut self, index: u32) -> Result<TpmSnapshot> {
        let before = self.read_pcrs()?;
        before.measurements.validate()?;

        let identity_a = self.read_nv_identity(index)?;
        identity_a.validate()?;

        ensure!(identity_a.index == index, "Unexpected NV index");

        let policy_a = self.read_nv_policy(index)?;
        parse_nv(&policy_a)?;

        let identity_b = self.read_nv_identity(index)?;
        identity_b.validate()?;

        let policy_b = self.read_nv_policy(index)?;
        parse_nv(&policy_b)?;

        let after = self.read_pcrs()?;
        after.measurements.validate()?;

        ensure!(
            before.update_counter == after.update_counter,
            "PCR update counter changed during observation"
        );

        ensure!(
            before.measurements == after.measurements,
            "PCR measurements changed during observation"
        );

        ensure!(
            identity_a == identity_b,
            "NV identity changed during observation"
        );

        ensure!(policy_a == policy_b, "NV policy changed during observation");

        let snapshot = TpmSnapshot {
            measurements: after.measurements,
            identity: identity_b,
            nv_policy: policy_b,
        };

        snapshot.validate()?;

        Ok(snapshot)
    }
}
