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

#[cfg(debug_assertions)]
const FIXTURE_WRITER: u32 = 0x8100_0137;

/// Debug-only: sign one exact digest with the enrolled TPM writer. The
/// caller (trusted guest root in the disposable fixture) supplies the
/// digest; execution still re-derives and verifies it internally.
#[cfg(debug_assertions)]
pub fn sign_writer_digest(issuer_directory: &Path, digest: Hash) -> Result<Vec<u8>> {
    use tss_esapi::traits::Marshall;
    require_disposable_guest()?;
    let storage = Storage::acquire_protected(issuer_directory)?;
    let (enrollment, _) = load::<Enrollment>(&storage, ENROLLMENT)?;
    let mut tpm = NativeTpm::connect()?;
    let signature = super::writer::sign_with_enrolled_writer(
        &mut tpm.context,
        FIXTURE_WRITER,
        enrollment.authorities.anchor_policy.writer_signer,
        digest,
    )?;
    Ok(signature.marshall()?)
}

#[cfg(debug_assertions)]
pub fn create_disposable_writer(issuer_directory: &Path) -> Result<()> {
    require_disposable_guest()?;
    let mut tpm = NativeTpm::connect()?;
    create_fresh_writer(&mut tpm, issuer_directory)
}

#[cfg(debug_assertions)]
pub(super) fn create_fresh_writer(tpm: &mut NativeTpm, issuer_directory: &Path) -> Result<()> {
    use tss_esapi::{
        handles::PersistentTpmHandle,
        interface_types::{
            algorithm::HashingAlgorithm,
            data_handles::Persistent,
            key_bits::RsaKeyBits,
            reserved_handles::{Hierarchy, Provision},
        },
        structures::{HashScheme, PublicBuffer, RsaExponent, RsaScheme},
        traits::Marshall,
        utils::create_unrestricted_signing_rsa_public,
    };

    let storage = Storage::acquire_protected(issuer_directory)?;
    for name in [ENROLLMENT, LEDGER, "writer-public.bin"] {
        ensure!(
            !storage.has_pending_publication(name, MAX_RECORD)?
                && storage.read_with_limit(name, MAX_RECORD)?.is_none(),
            "Writer provisioning requires fresh protected storage"
        );
    }
    let template = create_unrestricted_signing_rsa_public(
        RsaScheme::RsaSsa(HashScheme::new(HashingAlgorithm::Sha256)),
        RsaKeyBits::Rsa2048,
        RsaExponent::default(),
    )?;
    let created = tpm.context.execute_with_nullauth_session(|ctx| {
        ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
    })?;
    let result = (|| {
        let mut persisted = tpm.context.execute_with_nullauth_session(|ctx| {
            ctx.evict_control(
                Provision::Owner,
                created.key_handle.into(),
                Persistent::Persistent(PersistentTpmHandle::new(FIXTURE_WRITER)?),
            )
        })?;
        tpm.context.tr_close(&mut persisted)?;
        let bytes = PublicBuffer::try_from(created.out_public)?.marshall()?;
        storage.publish("writer-public.bin", &bytes)?;
        Ok(())
    })();
    super::cleanup(result, tpm.context.flush_context(created.key_handle.into()))
}

#[derive(Deserialize, Serialize)]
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
        match self.classify(observed_anchor, observed_witness, self.reset_count)? {
            RecoveryAction::ReconcileCommitted => Ok(()),
            RecoveryAction::ResetForRetry => {
                anyhow::bail!(
                    "Pending issuer attempt is at the predecessor; verified recovery is required"
                )
            }
            RecoveryAction::Refuse => {
                anyhow::bail!("Live anchor and witness contradict the durable issuer attempt")
            }
        }
    }

    /// Classify live TPM observations against this durable attempt. A
    /// predecessor retry is permitted only in a strictly newer TPM epoch
    /// (resetCount advanced past the attempt's epoch), which is the
    /// guest-observable evidence that the supervisor stopped the old
    /// simulator process and restarted it with Startup(CLEAR): saved
    /// authorization contexts from the old epoch no longer load.
    fn classify(
        &self,
        observed_anchor: Anchor,
        observed_witness: Anchor,
        observed_reset_count: u32,
    ) -> Result<RecoveryAction> {
        let witness_after = self.witness_after()?;
        if observed_anchor == self.preparation.successor && observed_witness == witness_after {
            return Ok(RecoveryAction::ReconcileCommitted);
        }
        if observed_anchor == self.preparation.predecessor
            && (observed_witness == self.witness_before || observed_witness == witness_after)
        {
            return Ok(if observed_reset_count > self.reset_count {
                RecoveryAction::ResetForRetry
            } else {
                RecoveryAction::Refuse
            });
        }
        Ok(RecoveryAction::Refuse)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryAction {
    ReconcileCommitted,
    ResetForRetry,
    Refuse,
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

/// Recover a pending attempt using guest-observable TPM evidence only.
///
/// - Verified successor (anchor and witness at the attempt's expected
///   values): persist idle at that generation without resubmission.
/// - Verified predecessor in a strictly newer TPM epoch: the old
///   simulator process is gone (its sessions and saved contexts cannot
///   load after Startup(CLEAR)), so reset to idle at the attempt
///   generation; the next execution creates a fresh witnessed attempt.
/// - Anything else, including a predecessor in the same epoch: refuse.
///
/// This never submits a TPM mutation itself.
pub fn recover_pending(issuer_directory: &Path, identity: (Hash, Hash)) -> Result<()> {
    require_disposable_guest()?;
    let storage = Storage::acquire_protected(issuer_directory)?;
    let (enrollment, fingerprint) = load::<Enrollment>(&storage, ENROLLMENT)?;
    let (ledger, _) = load::<Ledger>(&storage, LEDGER)?;
    let mut tpm = NativeTpm::connect()?;
    let observed_anchor = tpm.read_rollout_anchor(&enrollment.anchor)?;
    let observed_witness = tpm.read_rollout_anchor(&enrollment.witness)?;
    let observed_reset_count = tpm.context.read_clock()?.clock_info().reset_count();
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
            match attempt.classify(observed_anchor, observed_witness, observed_reset_count)? {
                RecoveryAction::ReconcileCommitted | RecoveryAction::ResetForRetry => {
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
                RecoveryAction::Refuse => {
                    anyhow::bail!(
                        "Pending issuer attempt cannot be recovered from live TPM state; \
                         verified supervisor restart and witnessed retry required"
                    );
                }
            }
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

/// One-shot provisioning for a fresh debug disposable guest. The TPM writer
/// key must already exist; the supplied authorities must name it. Interrupted
/// provisioning leaves the fixture incomplete and is not safe to retry.
#[cfg(debug_assertions)]
pub fn provision_disposable(issuer_directory: &Path, enrollment_bytes: &[u8]) -> Result<()> {
    require_disposable_guest()?;
    let mut tpm = NativeTpm::connect()?;
    provision_from_template(&mut tpm, issuer_directory, enrollment_bytes)
}

#[cfg(debug_assertions)]
pub(super) fn provision_from_template(
    tpm: &mut NativeTpm,
    issuer_directory: &Path,
    enrollment_bytes: &[u8],
) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct FixtureEnrollment {
        anchor_index: u32,
        witness_index: u32,
        witness_policy: AnchorPolicy,
        authorities: RolloutAuthorities,
    }
    let fixture: FixtureEnrollment = serde_json::from_slice(enrollment_bytes)?;
    let enrollment = Enrollment {
        anchor: AnchorDefinition {
            index: fixture.anchor_index,
            authorization_policy: fixture.authorities.anchor_policy.authorization_policy(),
        },
        witness: AnchorDefinition {
            index: fixture.witness_index,
            authorization_policy: fixture.witness_policy.authorization_policy(),
        },
        witness_policy: fixture.witness_policy,
        authorities: fixture.authorities,
        writer_handle: FIXTURE_WRITER,
    };
    provision_fresh(tpm, issuer_directory, &serde_json::to_vec(&enrollment)?)
}

#[cfg(debug_assertions)]
pub(super) fn provision_fresh(
    tpm: &mut NativeTpm,
    issuer_directory: &Path,
    enrollment_bytes: &[u8],
) -> Result<()> {
    use tss_esapi::{
        handles::{KeyHandle, PersistentTpmHandle, TpmHandle},
        traits::Marshall,
    };

    ensure!(
        enrollment_bytes.len() <= MAX_RECORD,
        "Oversized issuer enrollment"
    );
    let enrollment: Enrollment = serde_json::from_slice(enrollment_bytes)?;
    let storage = Storage::acquire_protected(issuer_directory)?;
    for name in [ENROLLMENT, LEDGER] {
        ensure!(
            !storage.has_pending_publication(name, MAX_RECORD)?
                && storage.read_with_limit(name, MAX_RECORD)?.is_none(),
            "Issuer provisioning requires fresh protected storage"
        );
    }
    enrollment.authorities.validate()?;
    enrollment.witness_policy.validate()?;
    let anchor_policy = enrollment.authorities.anchor_policy;
    ensure!(
        enrollment.anchor.index != enrollment.witness.index
            && enrollment.anchor.authorization_policy == anchor_policy.authorization_policy()
            && enrollment.witness.authorization_policy
                == enrollment.witness_policy.authorization_policy()
            && enrollment.witness_policy.writer_signer == anchor_policy.writer_signer
            && enrollment.witness_policy.write_policy_ref != anchor_policy.write_policy_ref
            && enrollment.witness_policy.grant_ref != anchor_policy.grant_ref
            && enrollment.witness_policy.genesis_ref != anchor_policy.genesis_ref,
        "Invalid or aliased issuer enrollment policies"
    );
    let mut key = tpm.context.execute_without_session(|ctx| {
        ctx.tr_from_tpm_public(TpmHandle::Persistent(PersistentTpmHandle::new(
            enrollment.writer_handle,
        )?))
    })?;
    let public = tpm.context.execute_without_session(|ctx| {
        ctx.read_public(KeyHandle::from(key))
            .map(|(public, _, _)| public)
    });
    let public = super::cleanup(public.map_err(Into::into), tpm.context.tr_close(&mut key))?;
    let expected_name =
        crate::policy::tuple::Sha256Name::from_digest(Sha256::digest(public.marshall()?).into());
    ensure!(
        expected_name == anchor_policy.writer_signer,
        "Enrolled writer key name differs"
    );
    let fingerprint = Sha256::digest(enrollment_bytes).into();
    storage.publish(ENROLLMENT, enrollment_bytes)?;
    let define = |tpm: &mut NativeTpm, definition: AnchorDefinition, policy: &AnchorPolicy| {
        tpm.define_rollout_anchor(definition.index, policy)
            .and_then(|created| {
                ensure!(
                    created == definition,
                    "Created NV definition differs from enrollment"
                );
                let commitment = tpm
                    .context
                    .get_random(32)?
                    .as_ref()
                    .try_into()
                    .context("TPM did not return a full genesis nonce")?;
                tpm.genesis_with_enrolled_writer(
                    &definition,
                    policy,
                    &public,
                    commitment,
                    enrollment.writer_handle,
                )
            })
    };
    let anchor = define(tpm, enrollment.anchor, &anchor_policy)?;
    let witness = define(tpm, enrollment.witness, &enrollment.witness_policy)?;
    persist(
        &storage,
        &Ledger::Idle {
            generation: 0,
            anchor,
            witness,
            enrollment: fingerprint,
        },
    )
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
            crate::transaction::tuple_repository::rollout_fault_point(
                "issuer-after-witness-extend",
            );
            let outcome = tpm.extend_with_enrolled_writer(request, enrollment.writer_handle)?;
            crate::transaction::tuple_repository::rollout_fault_point("issuer-after-anchor-extend");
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
        // Recovery classification: successor reconciles in any epoch;
        // predecessor retries only in a strictly newer epoch.
        let pred = attempt.preparation.predecessor;
        let succ = attempt.preparation.successor;
        for (epoch, expected) in [
            (attempt.reset_count, RecoveryAction::Refuse),
            (attempt.reset_count + 1, RecoveryAction::ResetForRetry),
        ] {
            assert_eq!(
                attempt.classify(pred, attempt.witness_before, epoch)?,
                expected
            );
            assert_eq!(attempt.classify(pred, expected_witness, epoch)?, expected);
        }
        assert_eq!(
            attempt.classify(succ, expected_witness, attempt.reset_count)?,
            RecoveryAction::ReconcileCommitted
        );
        assert_eq!(
            attempt.classify(succ, attempt.witness_before, attempt.reset_count + 1)?,
            RecoveryAction::Refuse
        );
        assert_eq!(
            attempt.classify(
                pred,
                Anchor {
                    value: [0xee; 32],
                    ..pred
                },
                attempt.reset_count + 1
            )?,
            RecoveryAction::Refuse
        );
        Ok(())
    }
}
