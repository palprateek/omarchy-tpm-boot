use crate::{
    boot::{measurements::PcrMeasurements, nv_identity::NvIdentity},
    policy::NvPolicy,
    transaction::state::parse_nv,
};
use anyhow::{Result, ensure};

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
    fn read_pcrs(&mut self) -> Result<PcrMeasurements>;

    fn read_nv_identity(&mut self, index: u32) -> Result<NvIdentity>;

    fn read_nv_policy(&mut self, index: u32) -> Result<NvPolicy>;

    fn read_snapshot(&mut self, index: u32) -> Result<TpmSnapshot> {
        let first = TpmSnapshot {
            measurements: self.read_pcrs()?,
            identity: self.read_nv_identity(index)?,
            nv_policy: self.read_nv_policy(index)?,
        };

        first.validate()?;

        ensure!(first.identity.index == index, "Unexpected NV index");

        let second = TpmSnapshot {
            measurements: self.read_pcrs()?,
            identity: self.read_nv_identity(index)?,
            nv_policy: self.read_nv_policy(index)?,
        };

        second.validate()?;

        ensure!(first == second, "TPM state changed during observation");

        Ok(second)
    }
}
