use super::reader::{PcrObservation, TpmReader, TpmSnapshot};
use crate::{boot::nv_identity::NvIdentity, policy::NvPolicy};
use anyhow::{Result, ensure};

#[derive(Debug, Clone)]
pub struct MockTpm {
    snapshot: TpmSnapshot,
}

impl MockTpm {
    pub fn new(snapshot: TpmSnapshot) -> Result<Self> {
        snapshot.validate()?;
        Ok(Self { snapshot })
    }

    pub fn replace_snapshot(&mut self, snapshot: TpmSnapshot) -> Result<()> {
        snapshot.validate()?;
        self.snapshot = snapshot;
        Ok(())
    }
}

impl TpmReader for MockTpm {
    fn read_pcrs(&mut self) -> Result<PcrObservation> {
        Ok(PcrObservation {
            measurements: self.snapshot.measurements.clone(),
            update_counter: 0,
        })
    }

    fn read_nv_identity(&mut self, index: u32) -> Result<NvIdentity> {
        ensure!(
            index == self.snapshot.identity.index,
            "Unknown mock NV index"
        );
        Ok(self.snapshot.identity.clone())
    }

    fn read_nv_policy(&mut self, index: u32) -> Result<NvPolicy> {
        ensure!(
            index == self.snapshot.identity.index,
            "Unknown mock NV index"
        );
        Ok(self.snapshot.nv_policy)
    }
}
