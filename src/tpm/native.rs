use super::anchor::{ACTIVE_ATTRIBUTES, ANCHOR_BYTES, Anchor, AnchorDefinition};
use super::reader::{PcrObservation, TpmReader};
use crate::{
    boot::{measurements::PcrMeasurements, nv_identity::NvIdentity},
    policy::{
        Hash, NvPolicy,
        tuple::{Sha256Name, UkiTuple},
    },
    transaction::state::parse_nv,
};
use anyhow::{Context as _, Result, ensure};
use sha2::{Digest as _, Sha256};
use tss_esapi::{
    Context, TctiNameConf,
    constants::{CapabilityType, PcrPropertyTag},
    handles::{
        KeyHandle, NvIndexHandle, NvIndexTpmHandle, ObjectHandle, PersistentTpmHandle, TpmHandle,
    },
    interface_types::{
        algorithm::HashingAlgorithm,
        reserved_handles::{Hierarchy, NvAuth},
    },
    structures::{
        CapabilityData, Digest, KeyedHashScheme, PcrSelectionListBuilder, PcrSlot, Private, Public,
        PublicBuffer, PublicKeyedHashParameters, Signature, VerifiedTicket,
    },
    traits::{Marshall, UnMarshall},
};

#[cfg(feature = "initramfs")]
pub(crate) mod early;
#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
pub mod issuer;
#[cfg(feature = "physical-fixture")]
pub mod physical_fixture;
#[cfg(feature = "disposable-issuer")]
pub mod supervisor;
pub mod writer;

pub const UKI_PCR_SLOTS: [PcrSlot; 4] = [
    PcrSlot::Slot4,
    PcrSlot::Slot7,
    PcrSlot::Slot11,
    PcrSlot::Slot12,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EarlyPcrObservation {
    pub tuple: UkiTuple,
    pub update_counter: u32,
}

pub(crate) fn cleanup<T>(operation: Result<T>, cleanup_result: tss_esapi::Result<()>) -> Result<T> {
    match (operation, cleanup_result) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error.into()),
        (Err(error), Err(cleanup)) => {
            Err(error.context(format!("TPM cleanup also failed: {cleanup}")))
        }
    }
}

pub fn parse_sized_public(bytes: &[u8]) -> Result<Public> {
    let (size, body) = bytes
        .split_at_checked(2)
        .context("Truncated TPM public blob")?;
    ensure!(
        usize::from(u16::from_be_bytes(size.try_into()?)) == body.len(),
        "Invalid TPM public blob size"
    );
    let public = Public::try_from(PublicBuffer::try_from(body)?)?;
    ensure!(public.marshall()? == body, "Noncanonical TPM public object");
    Ok(public)
}

pub fn parse_canonical_signature(bytes: &[u8]) -> Result<Signature> {
    let signature = Signature::unmarshall(bytes)?;
    ensure!(signature.marshall()? == bytes, "Noncanonical TPM signature");
    Ok(signature)
}

pub(crate) fn tuple_pcr_digest(tuple: UkiTuple) -> Result<Digest> {
    let mut expected_pcr = Sha256::new();
    for value in tuple.values {
        expected_pcr.update(value);
    }
    Ok(Digest::from_bytes(&expected_pcr.finalize())?)
}

pub struct NativeTpm {
    context: Context,
}

impl NativeTpm {
    pub fn connect() -> Result<Self> {
        Self::connect_tcti("device:/dev/tpmrm0")
    }

    pub fn connect_tcti(tcti: &str) -> Result<Self> {
        let configuration: TctiNameConf = tcti.parse()?;

        Ok(Self {
            context: Context::new(configuration)?,
        })
    }

    pub fn verify_phase_counter_support(&mut self) -> Result<()> {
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

    pub fn early_pcr_observation(&mut self) -> Result<EarlyPcrObservation> {
        let (values, update_counter) = self.read_sha256_pcrs(UKI_PCR_SLOTS)?;
        ensure!(
            update_counter != 0,
            "TPM PCR update counter does not bind policy sessions"
        );
        Ok(EarlyPcrObservation {
            tuple: UkiTuple { values },
            update_counter,
        })
    }

    pub fn verify_external_signature(
        &mut self,
        signer: &Public,
        expected_signer_name: Sha256Name,
        digest: Hash,
        signature: Signature,
    ) -> Result<()> {
        let handle = self.context.execute_without_session(|ctx| {
            ctx.load_external(None, signer.clone(), Hierarchy::Owner)
        })?;
        let result = (|| {
            let name = self.context.tr_get_name(handle.into())?;
            ensure!(
                name.value() == expected_signer_name.bytes(),
                "Unexpected signer"
            );
            let _: VerifiedTicket = self.context.execute_without_session(|ctx| {
                ctx.verify_signature(handle, Digest::from_bytes(&digest)?, signature)
            })?;
            Ok(())
        })();
        cleanup(
            result,
            self.context.flush_context(ObjectHandle::from(handle)),
        )
    }

    /// Verify that `parent_handle` resolves on this TPM to `expected_parent_name`
    /// and that `(sealed_private_body, sealed_public)` loads under it as a valid
    /// non-duplicable `KeyedHashScheme::Null` sealed data object.
    pub fn verify_sealed_enrollment(
        &mut self,
        parent_handle: u32,
        expected_parent_name: Sha256Name,
        sealed_public: &Public,
        sealed_private_body: &[u8],
    ) -> Result<()> {
        ensure!(
            (0x8100_0000..=0x81ff_ffff).contains(&parent_handle),
            "Invalid enrolled persistent parent handle"
        );
        let sealed_attrs = sealed_public.object_attributes();
        ensure!(
            matches!(
                sealed_public,
                Public::KeyedHash {
                    parameters,
                    name_hashing_algorithm: HashingAlgorithm::Sha256,
                    ..
                } if *parameters == PublicKeyedHashParameters::new(KeyedHashScheme::Null)
            ) && !sealed_attrs.decrypt()
                && !sealed_attrs.sign_encrypt()
                && !sealed_attrs.restricted(),
            "Candidate sealed.pub is not a pure KeyedHash Null sealed data object"
        );
        let sealed_private = Private::from_bytes(sealed_private_body)?;
        let expected_sealed_name =
            Sha256Name::from_digest(Sha256::digest(sealed_public.marshall()?).into());
        let mut parent = self.context.execute_without_session(|ctx| {
            ctx.tr_from_tpm_public(TpmHandle::Persistent(PersistentTpmHandle::new(
                parent_handle,
            )?))
        })?;
        let result = (|| {
            let parent_name = self.context.tr_get_name(parent)?;
            ensure!(
                parent_name.value() == expected_parent_name.bytes(),
                "Enrolled TPM parent handle public name does not match live TPM"
            );
            let object = self.context.execute_with_nullauth_session(|ctx| {
                ctx.load(
                    KeyHandle::from(parent),
                    sealed_private,
                    sealed_public.clone(),
                )
            })?;
            let load_check = (|| {
                let loaded_name = self.context.tr_get_name(object.into())?;
                ensure!(
                    loaded_name.value() == expected_sealed_name.bytes(),
                    "Loaded sealed object TPM Name mismatch"
                );
                Ok(())
            })();
            cleanup(
                load_check,
                self.context.flush_context(ObjectHandle::from(object)),
            )
        })();
        match (result, self.context.tr_close(&mut parent)) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(err), Ok(())) => Err(err),
            (Ok(()), Err(close_err)) => Err(close_err.into()),
            (Err(err), Err(close_err)) => {
                Err(err.context(format!("Parent handle cleanup also failed: {close_err}")))
            }
        }
    }

    /// Read the initialized extend-only anchor. Keep this independent of the
    /// systemd PCR-lock index and its distinct size and authorization.
    pub fn read_rollout_anchor(&mut self, expected: &AnchorDefinition) -> Result<Anchor> {
        let expected_name = expected.active_name()?;
        self.with_nv_handle(expected.index, |ctx, handle| {
            let verify_public = |ctx: &mut Context| -> Result<()> {
                let (public, name) =
                    ctx.execute_without_session(|ctx| ctx.nv_read_public(handle))?;
                ensure!(
                    u32::from(public.nv_index()) == expected.index
                        && public.name_algorithm() == HashingAlgorithm::Sha256
                        && public.attributes().0 == ACTIVE_ATTRIBUTES
                        && public.data_size() == usize::from(ANCHOR_BYTES)
                        && public.authorization_policy().as_ref() == expected.authorization_policy
                        && name.value() == expected_name.bytes(),
                    "Unexpected rollback NV definition"
                );
                Ok(())
            };
            let read = |ctx: &mut Context| -> Result<[u8; 32]> {
                let data = ctx.execute_with_nullauth_session(|ctx| {
                    ctx.nv_read(NvAuth::NvIndex(handle), handle, ANCHOR_BYTES, 0)
                })?;
                Ok(data.as_ref().try_into()?)
            };

            verify_public(ctx)?;
            let value = read(ctx)?;
            ensure!(
                value == read(ctx)?,
                "Rollback anchor changed during observation"
            );
            verify_public(ctx)?;
            Ok(Anchor {
                name: expected_name,
                value,
            })
        })
    }

    fn with_nv_handle<T>(
        &mut self,
        index: u32,
        operation: impl FnOnce(&mut Context, NvIndexHandle) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            (0x01000000..=0x01ffffff).contains(&index),
            "Invalid NV index"
        );

        let tpm_handle = NvIndexTpmHandle::new(index)?;

        let mut object = self.context.execute_without_session(|ctx| {
            ctx.tr_from_tpm_public(TpmHandle::NvIndex(tpm_handle))
        })?;

        let result = operation(&mut self.context, object.into());

        let cleanup = self.context.tr_close(&mut object);

        match (result, cleanup) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(error), Ok(())) => Err(error),
            (Err(error), Err(cleanup)) => {
                Err(error.context(format!("NV handle cleanup also failed: {cleanup}")))
            }
            (Ok(_), Err(error)) => Err(error.into()),
        }
    }
    fn read_sha256_pcrs(&mut self, slots: [PcrSlot; 4]) -> Result<([Hash; 4], u32)> {
        let selection = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &slots)
            .build()?;

        let (update_counter, returned, digests) = self
            .context
            .execute_without_session(|ctx| ctx.pcr_read(selection))?;

        let selections = returned.get_selections();

        ensure!(selections.len() == 1, "Unexpected PCR bank count");

        ensure!(
            selections[0].hashing_algorithm() == HashingAlgorithm::Sha256,
            "Unexpected PCR bank"
        );

        ensure!(
            selections[0].selected().as_slice() == slots,
            "Incomplete or unexpected PCR selection"
        );

        let values = digests.value();

        ensure!(values.len() == 4, "Unexpected PCR digest count");

        let mut hashes = [[0; 32]; 4];
        for (hash, value) in hashes.iter_mut().zip(values) {
            *hash = value.as_ref().try_into()?;
        }

        Ok((hashes, update_counter))
    }

    pub(crate) fn read_uki_observation(
        &mut self,
        expected: &AnchorDefinition,
    ) -> Result<(UkiTuple, Anchor)> {
        let before = self.read_sha256_pcrs(UKI_PCR_SLOTS)?;
        ensure!(
            before.1 != 0,
            "TPM PCR update counter does not bind policy sessions"
        );
        let anchor = self.read_rollout_anchor(expected)?;
        ensure!(
            before == self.read_sha256_pcrs(UKI_PCR_SLOTS)?,
            "Boot PCRs changed during handoff observation"
        );
        Ok((UkiTuple { values: before.0 }, anchor))
    }
}

impl TpmReader for NativeTpm {
    fn read_pcrs(&mut self) -> Result<PcrObservation> {
        let ([pcr4, pcr7, pcr9, pcr12], update_counter) = self.read_sha256_pcrs([
            PcrSlot::Slot4,
            PcrSlot::Slot7,
            PcrSlot::Slot9,
            PcrSlot::Slot12,
        ])?;
        let measurements = PcrMeasurements {
            pcr4: hex::encode(pcr4),
            pcr7: hex::encode(pcr7),
            pcr9: hex::encode(pcr9),
            pcr12: hex::encode(pcr12),
        };

        measurements.validate()?;

        Ok(PcrObservation {
            measurements,
            update_counter,
        })
    }

    fn read_nv_identity(&mut self, index: u32) -> Result<NvIdentity> {
        self.with_nv_handle(index, |ctx, handle| {
            let (public, name) = ctx.execute_without_session(|ctx| ctx.nv_read_public(handle))?;

            let identity = NvIdentity {
                index: public.nv_index().into(),
                name: hex::encode(name.value()),
                name_algorithm: public.name_algorithm().into(),
                attributes: public.attributes().0,
                data_size: u16::try_from(public.data_size())?,
                authorization_policy: hex::encode(public.authorization_policy().as_ref()),
            };

            identity.validate()?;

            ensure!(identity.index == index, "Unexpected NV index");

            Ok(identity)
        })
    }

    fn read_nv_policy(&mut self, index: u32) -> Result<NvPolicy> {
        self.with_nv_handle(index, |ctx, handle| {
            let buffer =
                ctx.execute_with_nullauth_session(|ctx| ctx.nv_read(NvAuth::Owner, handle, 34, 0))?;

            Ok(parse_nv(buffer.as_ref())?)
        })
    }
}
