//! Disposable guest-owned authorization. No caller-supplied signer or TCTI.
use super::{
    NativeTpm,
    writer::{AnchorExtendRequest, ExtendOutcome},
};
use crate::{
    policy::{
        Hash,
        tuple::{AnchorPolicy, UkiTuple, extended_anchor},
    },
    tpm::anchor::{Anchor, AnchorDefinition},
    transaction::{
        storage::Storage,
        tuple_repository::{
            FilesystemCandidatePublisher, IssuerPlan, RolloutAuthorities, RolloutPaths,
            VerifiedIssuerPreparation, with_issuer_preparation,
        },
    },
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::path::Path;

const ENROLLMENT: &str = "issuer-enrollment.json";
const LEDGER: &str = "issuer-attempt.json";
const MAX_RECORD: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    anchor: AnchorDefinition,
    witness: AnchorDefinition,
    witness_policy: AnchorPolicy,
    authorities: RolloutAuthorities,
    writer_handle: u32,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    generation: u64,
    nonce: Hash,
    reset_count: u32,
    enrollment: Hash,
    preparation: VerifiedIssuerPreparation,
    witness_before: Anchor,
    commitment: Hash,
    phase: String,
    closed_tuple: UkiTuple,
}

impl Attempt {
    fn witness_commitment(&self) -> Result<Hash> {
        let mut digest = Sha256::new();
        digest.update(b"omafaze-disk/disposable-issuer-attempt/v1\0");
        digest.update(serde_json::to_vec(self)?);
        Ok(digest.finalize().into())
    }

    fn witness_after(&self) -> Result<Anchor> {
        Ok(Anchor {
            name: self.witness_before.name,
            value: extended_anchor(self.witness_before.value, self.witness_commitment()?),
        })
    }

    fn verify_committed(&self, observed_anchor: Anchor, observed_witness: Anchor) -> Result<()> {
        let witness_after = self.witness_after()?;
        if observed_anchor == self.preparation.successor && observed_witness == witness_after {
            return Ok(());
        }
        if observed_anchor == self.preparation.predecessor {
            if observed_witness == self.witness_before {
                anyhow::bail!(
                    "Pending issuer attempt did not observe witness advancement; verified recovery is required"
                );
            }
            if observed_witness == witness_after {
                anyhow::bail!(
                    "Live witness matches a pending predecessor; verified supervisor recovery is required"
                );
            }
        }
        anyhow::bail!("Live anchor and witness contradict the durable issuer attempt")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Ledger {
    Idle {
        generation: u64,
        anchor: Anchor,
        witness: Anchor,
        enrollment: Hash,
    },
    Pending {
        attempt: Box<Attempt>,
    },
}

fn load<T: DeserializeOwned>(storage: &Storage, name: &str) -> Result<(T, Hash)> {
    ensure!(
        !storage.has_pending_publication(name, MAX_RECORD)?,
        "Unresolved issuer storage publication: {name}"
    );
    let raw = storage
        .read_with_limit(name, MAX_RECORD)?
        .with_context(|| format!("Missing provisioned issuer record: {name}"))?;
    Ok((serde_json::from_slice(&raw)?, Sha256::digest(raw).into()))
}

fn persist(storage: &Storage, ledger: &Ledger) -> Result<()> {
    storage.publish(LEDGER, &serde_json::to_vec(ledger)?)?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerOutcome {
    Extended(Anchor),
    Reconciled(Anchor),
}

/// Before driving the guest journal, reconcile an outstanding successor.
/// This never submits a TPM mutation or clears a pending predecessor.
pub fn reconcile_committed(issuer_directory: &Path, identity: (Hash, Hash)) -> Result<()> {
    require_disposable_guest()?;
    let storage = Storage::acquire_protected(issuer_directory)?;
    let (enrollment, fingerprint) = load::<Enrollment>(&storage, ENROLLMENT)?;
    let (ledger, _) = load::<Ledger>(&storage, LEDGER)?;
    let mut tpm = NativeTpm::connect()?;
    let observed_anchor = tpm.read_rollout_anchor(&enrollment.anchor)?;
    let observed_witness = tpm.read_rollout_anchor(&enrollment.witness)?;
    match ledger {
        Ledger::Idle {
            anchor,
            witness,
            enrollment,
            ..
        } => ensure!(
            fingerprint == enrollment && anchor == observed_anchor && witness == observed_witness,
            "Issuer ledger does not match live anchor and witness"
        ),
        Ledger::Pending { attempt } => {
            ensure!(
                attempt.enrollment == fingerprint
                    && (
                        attempt.preparation.plan.intent_sha256,
                        attempt.preparation.plan.manifest
                    ) == identity,
                "Pending issuer attempt belongs to different enrollment or rollout"
            );
            attempt.verify_committed(observed_anchor, observed_witness)?;
            persist(
                &storage,
                &Ledger::Idle {
                    generation: attempt.generation,
                    anchor: observed_anchor,
                    witness: observed_witness,
                    enrollment: fingerprint,
                },
            )?;
        }
    }
    Ok(())
}

fn require_disposable_guest() -> Result<()> {
    ensure!(
        std::fs::read_to_string("/sys/class/dmi/id/sys_vendor")?.trim() == "QEMU",
        "Disposable issuer requires its QEMU guest environment"
    );
    Ok(())
}

/// Advance one already authenticated and durably prepared generation in an
/// explicitly disposable QEMU guest. A pending attempt is never replayed by
/// this entry point; predecessor recovery needs a verified restart boundary.
///
/// Enrollment and the initial ledger are installed separately inside the
/// protected guest. Never initialize a missing ledger from live NV state.
pub fn execute_prepared(
    paths: &RolloutPaths,
    publisher: &FilesystemCandidatePublisher,
    issuer_directory: &Path,
    plan: IssuerPlan,
) -> Result<IssuerOutcome> {
    require_disposable_guest()?;
    let storage = Storage::acquire_protected(issuer_directory)?;
    let (enrollment, fingerprint) = load::<Enrollment>(&storage, ENROLLMENT)?;
    let (ledger, _) = load::<Ledger>(&storage, LEDGER)?;
    ensure!(
        enrollment.anchor.index != enrollment.witness.index,
        "Issuer anchor and witness must be distinct"
    );
    let mut tpm = NativeTpm::connect()?;
    let observed_anchor = tpm.read_rollout_anchor(&enrollment.anchor)?;
    let observed_witness = tpm.read_rollout_anchor(&enrollment.witness)?;
    let previous_generation = match ledger {
        Ledger::Idle {
            generation,
            anchor,
            witness,
            enrollment,
        } => {
            ensure!(
                fingerprint == enrollment
                    && anchor == observed_anchor
                    && witness == observed_witness,
                "Issuer ledger does not match live anchor and witness"
            );
            generation
        }
        Ledger::Pending { attempt } => {
            ensure!(
                attempt.enrollment == fingerprint && attempt.preparation.plan == plan,
                "Pending issuer attempt belongs to different enrollment or rollout"
            );
            attempt.verify_committed(observed_anchor, observed_witness)?;
            persist(
                &storage,
                &Ledger::Idle {
                    generation: attempt.generation,
                    anchor: observed_anchor,
                    witness: observed_witness,
                    enrollment: fingerprint,
                },
            )?;
            return Ok(IssuerOutcome::Reconciled(observed_anchor));
        }
    };
    with_issuer_preparation(
        paths,
        &mut tpm,
        publisher,
        plan,
        &enrollment.anchor,
        &enrollment.authorities,
        |tpm, preparation, request| {
            ensure!(
                preparation.predecessor == observed_anchor
                    && tpm.read_rollout_anchor(&enrollment.witness)? == observed_witness,
                "Issuer observations changed during preparation"
            );
            let attempt = Attempt {
                generation: previous_generation
                    .checked_add(1)
                    .context("Issuer generation overflow")?,
                nonce: tpm
                    .context
                    .get_random(32)?
                    .as_ref()
                    .try_into()
                    .context("TPM did not return a full issuer attempt nonce")?,
                reset_count: tpm.context.read_clock()?.clock_info().reset_count(),
                enrollment: fingerprint,
                preparation,
                witness_before: observed_witness,
                commitment: request.commitment,
                phase: request.phase.to_owned(),
                closed_tuple: request.closed_tuple,
            };
            let reservation = Ledger::Pending {
                attempt: Box::new(attempt),
            };
            persist(&storage, &reservation)?;
            let (pending, _) = load::<Ledger>(&storage, LEDGER)?;
            let (Ledger::Pending { attempt }, Ledger::Pending { attempt: admitted }) =
                (pending, reservation)
            else {
                anyhow::bail!("Issuer reservation did not persist");
            };
            ensure!(attempt == admitted, "Persisted issuer reservation changed");
            let witness_commitment = attempt.witness_commitment()?;
            let expected_witness = attempt.witness_after()?;
            let signature = tpm.authorize_issuer_witness(
                enrollment.witness,
                enrollment.witness_policy,
                &request,
                observed_witness,
                witness_commitment,
                enrollment.writer_handle,
            )?;
            let witness_outcome = tpm.extend_with_enrolled_writer(
                AnchorExtendRequest {
                    definition: enrollment.witness,
                    anchor_policy: enrollment.witness_policy,
                    writer_signer: request.writer_signer,
                    closed_tuple: request.closed_tuple,
                    predecessor: observed_witness.value,
                    commitment: witness_commitment,
                    write_policy_signature: signature,
                    phase: request.phase,
                    grant_ttl_secs: None,
                },
                enrollment.writer_handle,
            )?;
            ensure!(
                witness_outcome == ExtendOutcome::Extended(expected_witness)
                    && tpm.context.read_clock()?.clock_info().reset_count() == attempt.reset_count,
                "Witness advancement or TPM epoch is uncertain"
            );
            let outcome = tpm.extend_with_enrolled_writer(request, enrollment.writer_handle)?;
            ensure!(
                outcome == ExtendOutcome::Extended(preparation.successor)
                    && tpm.read_rollout_anchor(&enrollment.witness)? == expected_witness,
                "Issuer advancement or witness outcome is uncertain"
            );
            persist(
                &storage,
                &Ledger::Idle {
                    generation: attempt.generation,
                    anchor: preparation.successor,
                    witness: expected_witness,
                    enrollment: fingerprint,
                },
            )?;
            Ok(IssuerOutcome::Extended(preparation.successor))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tuple::Sha256Name;

    #[test]
    fn witness_commits_to_generation_epoch_and_exact_preparation() -> Result<()> {
        let anchor = Anchor {
            name: Sha256Name::from_digest([1; 32]),
            value: [2; 32],
        };
        let mut attempt = Attempt {
            generation: 7,
            nonce: [11; 32],
            reset_count: 2,
            enrollment: [3; 32],
            preparation: VerifiedIssuerPreparation {
                plan: IssuerPlan {
                    intent_sha256: [4; 32],
                    manifest: [5; 32],
                    predecessor: anchor.value,
                },
                predecessor: anchor,
                successor: Anchor {
                    value: [6; 32],
                    ..anchor
                },
            },
            witness_before: Anchor {
                name: Sha256Name::from_digest([7; 32]),
                value: [8; 32],
            },
            commitment: [9; 32],
            phase: "transition".to_owned(),
            closed_tuple: UkiTuple {
                values: [[10; 32]; 4],
            },
        };
        let expected_witness = attempt.witness_after()?;
        attempt.generation += 1;
        assert_ne!(expected_witness, attempt.witness_after()?);
        attempt.generation -= 1;
        attempt.reset_count += 1;
        assert_ne!(expected_witness, attempt.witness_after()?);
        attempt.reset_count -= 1;
        attempt.preparation.plan.manifest[0] ^= 1;
        assert_ne!(expected_witness, attempt.witness_after()?);
        attempt.preparation.plan.manifest[0] ^= 1;
        assert_eq!(expected_witness, attempt.witness_after()?);
        assert!(
            attempt
                .verify_committed(attempt.preparation.successor, expected_witness)
                .is_ok()
        );
        for (anchor, witness) in [
            (attempt.preparation.predecessor, attempt.witness_before),
            (attempt.preparation.predecessor, expected_witness),
            (attempt.preparation.successor, attempt.witness_before),
        ] {
            assert!(attempt.verify_committed(anchor, witness).is_err());
        }
        Ok(())
    }
}
