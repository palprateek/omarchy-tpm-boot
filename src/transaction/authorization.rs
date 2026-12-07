use super::{planner::TransactionKind, repository::TransactionSnapshot, state::JournalState};
use crate::{
    boot::{measurements::PcrMeasurements, nv_identity::NvIdentity},
    policy::{authorizes_only_tuple, authorizes_tuple, calculate_nv},
    tpm::reader::TpmSnapshot,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

pub fn parent_record_digest(parent: &TransactionSnapshot) -> Result<String> {
    parent
        .record
        .verify(&parent.journal, &parent.manifest, &parent.files)?;

    Ok(hex::encode(Sha256::digest(serde_json::to_vec(
        &parent.record,
    )?)))
}

pub fn verify_finalization_precommit(
    parent: &TransactionSnapshot,
    child: &TransactionSnapshot,
    observed: &TpmSnapshot,
    expected_identity: &NvIdentity,
    expected_boot: &PcrMeasurements,
) -> Result<()> {
    parent
        .record
        .verify(&parent.journal, &parent.manifest, &parent.files)?;

    child
        .record
        .verify(&child.journal, &child.manifest, &child.files)?;

    observed.validate()?;

    ensure!(
        parent.journal.kind == TransactionKind::Transition,
        "Parent must be a transition"
    );

    ensure!(
        parent.journal.state == JournalState::BootValidated,
        "Parent boot is not validated"
    );

    ensure!(
        child.journal.kind == TransactionKind::Finalization,
        "Child must be a finalization"
    );

    ensure!(
        child.journal.state == JournalState::Prepared,
        "Child must be PREPARED"
    );

    ensure!(
        parent.record.transaction_id != child.record.transaction_id,
        "Parent and child identifiers must differ"
    );

    let binding = child
        .files
        .get("parent-record.sha256")
        .context("Missing parent record binding")?;

    ensure!(
        binding.as_slice() == parent_record_digest(parent)?.as_bytes(),
        "Parent record binding mismatch"
    );

    ensure!(
        child.record.previous_nv == parent.record.candidate_nv,
        "Parent-child NV continuity mismatch"
    );

    observed.identity.verify_exact(expected_identity)?;

    observed.measurements.verify_exact(expected_boot)?;

    let parent_policy = parent
        .files
        .get("candidate.json")
        .context("Missing parent candidate policy")?;

    let child_previous = child
        .files
        .get("previous.json")
        .context("Missing child previous policy")?;

    let child_candidate = child
        .files
        .get("candidate.json")
        .context("Missing child candidate policy")?;

    ensure!(
        child_previous == parent_policy,
        "Parent-child policy metadata mismatch"
    );

    ensure!(
        calculate_nv(parent_policy)? == observed.nv_policy,
        "Live NV policy differs from parent candidate"
    );

    let tuple = observed.measurements.as_tuple()?;

    ensure!(
        authorizes_tuple(parent_policy, &tuple)?,
        "Parent policy does not authorize current boot"
    );

    ensure!(
        authorizes_only_tuple(child_candidate, &tuple)?,
        "Finalization must authorize only current boot"
    );

    Ok(())
}
