use super::linux::current_boot_id;
use crate::{
    boot::{evidence::BootEvidence, expectation::BootExpectation},
    tpm::{native::NativeTpm, reader::TpmReader},
    transaction::repository::TransactionSnapshot,
};
use anyhow::{Result, ensure};

pub fn collect_live_boot_evidence(parent: &TransactionSnapshot) -> Result<BootEvidence> {
    let expectation = BootExpectation::from_transaction(parent)?;

    let boot_before = current_boot_id()?;

    let mut tpm = NativeTpm::connect()?;

    let observed = tpm.read_snapshot(expectation.identity.index)?;

    let boot_after = current_boot_id()?;

    ensure!(
        boot_before == boot_after,
        "Boot identity changed during observation"
    );

    BootEvidence::collect(parent, &observed, &boot_after)
}
