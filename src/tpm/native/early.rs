use super::{AnchorDefinition, NativeTpm, NvAuth};
use crate::policy::{
    Hash,
    tuple::{
        EARLY_UNLOCK_CLOSED_EVENT, Sha256Name, UkiTuple, approval_message, approved_policy,
        branches, unseal_policy,
    },
};
use anyhow::{Context as _, Result, ensure};
use sha2::{Digest as _, Sha256};
use tss_esapi::{
    attributes::SessionAttributesBuilder,
    constants::{CapabilityType, CommandCode, PcrPropertyTag, SessionType},
    handles::{KeyHandle, PcrHandle, PersistentTpmHandle, SessionHandle, TpmHandle},
    interface_types::{
        ArithmeticComparison, algorithm::HashingAlgorithm, reserved_handles::Hierarchy,
        session_handles::PolicySession,
    },
    structures::{
        CapabilityData, Digest, DigestList, DigestValues, Nonce, PcrSelectionListBuilder, PcrSlot,
        Private, Public, SensitiveData, Signature, SymmetricDefinition,
    },
};

const SLOTS: [PcrSlot; 4] = [
    PcrSlot::Slot4,
    PcrSlot::Slot7,
    PcrSlot::Slot11,
    PcrSlot::Slot12,
];

pub(crate) struct UnlockEnrollment {
    pub parent: u32,
    pub parent_name: Sha256Name,
    pub signer_name: Sha256Name,
    pub signer: Public,
    pub policy_ref: Hash,
    pub sealed_public: Public,
    pub sealed_private: Private,
}

pub(crate) struct UnlockApproval {
    pub old: Option<UkiTuple>,
    pub candidate: UkiTuple,
    pub anchor: Hash,
    pub metadata_digest: Hash,
    pub metadata_signature: Signature,
    pub policy_signature: Signature,
}

pub(crate) struct EarlyPcrObservation {
    pub tuple: UkiTuple,
    pub update_counter: u32,
}

impl NativeTpm {
    pub(crate) fn verify_phase_counter_support(&mut self) -> Result<()> {
        let tag = PcrPropertyTag::NoIncrement;
        let (capability, _) = self.context.execute_without_session(|ctx| {
            ctx.get_capability(CapabilityType::PcrProperties, tag.into(), 1)
        })?;
        let CapabilityData::PcrProperties(properties) = capability else {
            anyhow::bail!("TPM returned the wrong PCR capability");
        };
        ensure!(
            !properties
                .find(tag)
                .is_some_and(|property| property.selected_pcrs().contains(&PcrSlot::Slot11)),
            "PCR 11 is marked NO_INCREMENT"
        );
        Ok(())
    }

    pub(crate) fn close_early_unlock(&mut self) -> Result<()> {
        let event = Sha256::digest(EARLY_UNLOCK_CLOSED_EVENT);
        let mut digests = DigestValues::new();
        digests.set(HashingAlgorithm::Sha256, Digest::from_bytes(&event)?);
        self.context
            .execute_with_nullauth_session(|ctx| ctx.pcr_extend(PcrHandle::Pcr11, digests))?;
        Ok(())
    }

    pub(crate) fn early_pcr_observation(&mut self) -> Result<EarlyPcrObservation> {
        let (values, update_counter) = self.read_sha256_pcrs(SLOTS)?;
        ensure!(
            update_counter != 0,
            "TPM PCR update counter does not bind policy sessions"
        );
        Ok(EarlyPcrObservation {
            tuple: UkiTuple { values },
            update_counter,
        })
    }

    /// Replay the exact policy without saving policy sessions or returning a
    /// plaintext credential except as TSS's zeroizing SensitiveData.
    pub(crate) fn unseal_early<T>(
        &mut self,
        definition: &AnchorDefinition,
        enrollment: UnlockEnrollment,
        approval: UnlockApproval,
        prepare: impl FnOnce() -> Result<T>,
    ) -> Result<(SensitiveData, T)> {
        let (tuple, anchor) = self.read_uki_observation(definition)?;
        ensure!(
            anchor.value == approval.anchor,
            "Detached approval is for a stale anchor"
        );
        ensure!(
            tuple == approval.candidate || approval.old == Some(tuple),
            "Boot is outside the early unlock phase or outside the approved tuples"
        );
        let sealed_attributes = enrollment.sealed_public.object_attributes();
        ensure!(
            sealed_attributes.fixed_tpm()
                && sealed_attributes.fixed_parent()
                && !sealed_attributes.user_with_auth()
                && enrollment.sealed_public.auth_policy().as_ref()
                    == unseal_policy(enrollment.signer_name, enrollment.policy_ref),
            "Unexpected sealed object policy"
        );
        let anchor_name = anchor.name;
        self.with_nv_handle(definition.index, |ctx, nv| {
            let signer = ctx.execute_without_session(|ctx| {
                ctx.load_external(None, enrollment.signer.clone(), Hierarchy::Owner)
            })?;
            let result = (|| {
                let name = ctx.tr_get_name(signer.into())?;
                ensure!(
                    name.value() == enrollment.signer_name.bytes(),
                    "Unexpected signer"
                );
                ctx.execute_without_session(|ctx| {
                    ctx.verify_signature(
                        signer,
                        Digest::from_bytes(&approval.metadata_digest)?,
                        approval.metadata_signature,
                    )
                })?;
                let approved = approved_policy(
                    approval.old,
                    approval.candidate,
                    anchor_name,
                    approval.anchor,
                );
                let message = approval_message(approved, enrollment.policy_ref);
                let ticket = ctx.execute_without_session(|ctx| {
                    ctx.verify_signature(
                        signer,
                        Digest::from_bytes(&message)?,
                        approval.policy_signature,
                    )
                })?;
                Ok((name, approved, ticket))
            })();
            let (name, approved, ticket) = cleanup(result, ctx.flush_context(signer.into()))?;
            let prepared = prepare()?;

            let mut parent = ctx.execute_without_session(|ctx| {
                ctx.tr_from_tpm_public(TpmHandle::Persistent(PersistentTpmHandle::new(
                    enrollment.parent,
                )?))
            })?;
            let result = (|| {
                ensure!(
                    ctx.tr_get_name(parent)?.value() == enrollment.parent_name.bytes(),
                    "Unexpected storage parent"
                );
                let object = ctx.execute_with_nullauth_session(|ctx| {
                    ctx.load(
                        KeyHandle::from(parent),
                        enrollment.sealed_private,
                        enrollment.sealed_public,
                    )
                })?;
                let result = (|| {
                    let session = ctx
                        .execute_without_session(|ctx| {
                            ctx.start_auth_session(
                                Some(KeyHandle::from(parent)),
                                None,
                                None,
                                SessionType::Policy,
                                SymmetricDefinition::AES_128_CFB,
                                HashingAlgorithm::Sha256,
                            )
                        })?
                        .context("TPM did not return a policy session")?;
                    let result = (|| {
                        let policy = PolicySession::try_from(session)?;
                        let selection = PcrSelectionListBuilder::new()
                            .with_selection(HashingAlgorithm::Sha256, &SLOTS)
                            .build()?;
                        let mut expected_pcr = Sha256::new();
                        for value in tuple.values {
                            expected_pcr.update(value);
                        }
                        ctx.execute_without_session(|ctx| {
                            ctx.policy_pcr(
                                policy,
                                Digest::from_bytes(&expected_pcr.finalize())?,
                                selection,
                            )
                        })?;
                        if let Some(branch_hashes) = branches(approval.old, approval.candidate) {
                            let mut list = DigestList::new();
                            for branch in branch_hashes {
                                list.add(Digest::from_bytes(&branch)?)?;
                            }
                            ctx.execute_without_session(|ctx| ctx.policy_or(policy, list))?;
                        }
                        ctx.execute_with_nullauth_session(|ctx| {
                            ctx.policy_nv(
                                policy,
                                NvAuth::NvIndex(nv),
                                nv,
                                Digest::from_bytes(&approval.anchor)?,
                                0,
                                ArithmeticComparison::Eq,
                            )
                        })?;
                        ctx.execute_without_session(|ctx| {
                            ctx.policy_authorize(
                                policy,
                                Digest::from_bytes(&approved)?,
                                Nonce::from_bytes(&enrollment.policy_ref)?,
                                &name,
                                ticket,
                            )
                        })?;
                        ctx.execute_without_session(|ctx| {
                            ctx.policy_command_code(policy, CommandCode::Unseal)
                        })?;
                        let (attributes, mask) = SessionAttributesBuilder::new()
                            .with_continue_session(true)
                            .with_encrypt(true)
                            .build();
                        ctx.tr_sess_set_attributes(session, attributes, mask)?;
                        Ok(ctx
                            .execute_with_session(Some(session), |ctx| ctx.unseal(object.into()))?)
                    })();
                    cleanup(
                        result,
                        ctx.flush_context(SessionHandle::from(session).into()),
                    )
                })();
                cleanup(result, ctx.flush_context(object.into()))
            })();
            let secret = cleanup(result, ctx.tr_close(&mut parent))?;
            Ok((secret, prepared))
        })
    }
}

fn cleanup<T>(operation: Result<T>, cleanup_result: tss_esapi::Result<()>) -> Result<T> {
    match (operation, cleanup_result) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error.into()),
        (Err(error), Err(cleanup)) => {
            Err(error.context(format!("TPM cleanup also failed: {cleanup}")))
        }
    }
}
