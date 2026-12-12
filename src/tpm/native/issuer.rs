//! Issuer-owned TPM authorization. Disposable guest builds require a QEMU
//! guest; production builds (`production-issuer`) require a physical host
//! with Secure Boot. No caller-supplied signer or TCTI in release builds.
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
use tss_esapi::structures::Public;

const ENROLLMENT: &str = "issuer-enrollment.json";
const LEDGER: &str = "issuer-attempt.json";
const MAX_RECORD: usize = 16 * 1024;

/// Conservative production NV write budget (debited writes).
/// Genesis debits 2; each completed or reserved generation debits 2
/// more (witness + anchor). Until manufacturer endurance data is
/// obtained this hard cap is 200 debited writes (~99 generations).
/// The count is derived from the generation, which is bound to the
/// live anchor value: ledger rollback/loss cannot silently reset it
/// (live-anchor mismatch or missing-ledger load fails closed first).
#[cfg(feature = "production-issuer")]
const PRODUCTION_WRITE_BUDGET: u64 = 200;

#[cfg(feature = "production-issuer")]
fn production_write_debits(generation: u64, pending: bool) -> u64 {
    2 + 2 * generation + if pending { 2 } else { 0 }
}

#[cfg(debug_assertions)]
const FIXTURE_WRITER: u32 = 0x8100_0137;

/// Fixture-only signing oracle: sign one caller-supplied digest with the
/// enrolled TPM writer. Enabled only by the explicit `fixture-signing`
/// feature (never in packaged builds); the caller is trusted guest root.
/// Protected execution does not depend on this command.
#[cfg(feature = "fixture-signing")]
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
    let storage = Storage::acquire_protected(issuer_directory)?;
    for name in [ENROLLMENT, LEDGER, "writer-public.bin"] {
        ensure!(
            !storage.has_pending_publication(name, MAX_RECORD)?
                && storage.read_with_limit(name, MAX_RECORD)?.is_none(),
            "Writer provisioning requires fresh protected storage"
        );
    }
    create_persistent_signer(
        tpm,
        &storage,
        FIXTURE_WRITER,
        "writer-public.bin",
        tss_esapi::interface_types::key_bits::RsaKeyBits::Rsa2048,
    )?;
    Ok(())
}

/// Create one unrestricted RSA signing primary, persist it at `handle`,
/// and publish its TPMS_PUBLIC marshalling as `file_name` in storage.
#[cfg(any(
    debug_assertions,
    feature = "physical-fixture",
    feature = "production-issuer"
))]
pub(super) fn create_persistent_signer(
    tpm: &mut NativeTpm,
    storage: &Storage,
    handle: u32,
    file_name: &str,
    key_bits: tss_esapi::interface_types::key_bits::RsaKeyBits,
) -> Result<Public> {
    use tss_esapi::{
        handles::PersistentTpmHandle,
        interface_types::{
            algorithm::HashingAlgorithm,
            data_handles::Persistent,
            reserved_handles::{Hierarchy, Provision},
        },
        structures::{HashScheme, PublicBuffer, RsaExponent, RsaScheme},
        traits::Marshall,
        utils::create_unrestricted_signing_rsa_public,
    };

    ensure!(
        !storage.has_pending_publication(file_name, MAX_RECORD)?
            && storage.read_with_limit(file_name, MAX_RECORD)?.is_none(),
        "Signer provisioning requires fresh protected storage"
    );
    ensure!(
        (0x8100_0000..=0x81ff_ffff).contains(&handle),
        "Invalid persistent handle for fixture signer"
    );
    let template = create_unrestricted_signing_rsa_public(
        RsaScheme::RsaSsa(HashScheme::new(HashingAlgorithm::Sha256)),
        key_bits,
        RsaExponent::default(),
    )?;
    let created = tpm.context.execute_with_nullauth_session(|ctx| {
        ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
    })?;
    let public = created.out_public.clone();
    let result = (|| {
        let mut persisted = tpm.context.execute_with_nullauth_session(|ctx| {
            ctx.evict_control(
                Provision::Owner,
                created.key_handle.into(),
                Persistent::Persistent(PersistentTpmHandle::new(handle)?),
            )
        })?;
        tpm.context.tr_close(&mut persisted)?;
        let bytes = PublicBuffer::try_from(public.clone())?.marshall()?;
        storage.publish(file_name, &bytes)?;
        Ok(())
    })();
    super::cleanup(result, tpm.context.flush_context(created.key_handle.into()))?;
    Ok(public)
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
            return Ok(if observed_reset_count >= self.reset_count {
                RecoveryAction::ReconcileCommitted
            } else {
                RecoveryAction::Refuse
            });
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
    require_issuer_host()?;
    let storage = Storage::acquire_protected(issuer_directory)?;
    let (enrollment, fingerprint) = load::<Enrollment>(&storage, ENROLLMENT)?;
    let (ledger, _) = load::<Ledger>(&storage, LEDGER)?;
    let mut tpm = connect_issuer_tpm()?;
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

#[cfg(feature = "production-issuer")]
fn require_issuer_host() -> Result<()> {
    require_production_host()
}

#[cfg(not(feature = "production-issuer"))]
fn require_issuer_host() -> Result<()> {
    require_disposable_guest()
}

#[cfg(feature = "production-issuer")]
const EFI_VARIABLE_GUIDS: [&str; 2] = [
    // Canonical EFI_GLOBAL_VARIABLE_GUID.
    "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d",
    // Insyde variant observed on the physical Gate 7 host.
    "8be4df61-93ca-11d2-aa0d-00e098032b8c",
];

/// Select an EFI variable value by name from allowlisted GUIDs only.
/// Ambiguity (multiple allowlisted variables disagreeing) or an
/// unknown-GUID same-name variable is a hard refusal: the directory
/// scan never trusts the first prefix match.
#[cfg(feature = "production-issuer")]
fn select_efivar_value(entries: &[(String, u8)], name: &str) -> Result<u8> {
    let prefix = format!("{name}-");
    let mut values = Vec::new();
    for (file_name, value) in entries {
        let Some(guid) = file_name.strip_prefix(&prefix) else {
            continue;
        };
        if EFI_VARIABLE_GUIDS.contains(&guid.to_ascii_lowercase().as_str()) {
            values.push(*value);
        }
    }
    ensure!(
        !values.is_empty(),
        "EFI variable {name} not found under an allowlisted GUID; refusing"
    );
    let first = values[0];
    ensure!(
        values.iter().all(|v| *v == first),
        "Ambiguous EFI variable {name}: allowlisted GUIDs disagree; refusing"
    );
    Ok(first)
}

#[cfg(feature = "production-issuer")]
fn read_efivar_byte(name: &str) -> Result<u8> {
    let dir = "/sys/firmware/efi/efivars";
    let mut entries = Vec::new();
    for entry in
        std::fs::read_dir(dir).with_context(|| format!("Cannot list EFI variables at {dir}"))?
    {
        let entry = entry?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if !file_name.starts_with(&format!("{name}-")) {
            continue;
        }
        let bytes = std::fs::read(entry.path())
            .with_context(|| format!("Cannot read EFI variable {name}"))?;
        ensure!(bytes.len() >= 5, "EFI variable {name} is truncated");
        entries.push((file_name, bytes[4]));
    }
    select_efivar_value(&entries, name)
}

#[cfg(feature = "production-issuer")]
fn require_production_host() -> Result<()> {
    let vendor = std::fs::read_to_string("/sys/class/dmi/id/sys_vendor")?;
    ensure!(
        vendor.trim() != "QEMU",
        "Production issuer refuses the disposable QEMU environment; use the disposable-issuer build there"
    );
    ensure!(
        read_efivar_byte("SecureBoot")? == 1,
        "Production issuer requires Secure Boot enabled"
    );
    ensure!(
        read_efivar_byte("SetupMode")? == 0,
        "Production issuer requires Setup Mode disabled"
    );
    Ok(())
}

/// TPM connection for issuer paths. Debug builds may select a disposable
/// swtpm endpoint via OMAFAZE_TEST_TCTI (offline tests only); release
/// builds refuse any override and always use /dev/tpmrm0.
fn connect_issuer_tpm() -> Result<NativeTpm> {
    #[cfg(debug_assertions)]
    if let Ok(tcti) = std::env::var("OMAFAZE_TEST_TCTI") {
        return NativeTpm::connect_tcti(&tcti);
    }
    #[cfg(not(debug_assertions))]
    if std::env::var_os("OMAFAZE_TEST_TCTI").is_some() {
        anyhow::bail!("OMAFAZE_TEST_TCTI override refused in release build");
    }
    NativeTpm::connect()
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
    ensure!(
        enrollment.witness_policy.genesis_ref != enrollment.authorities.anchor_policy.genesis_ref
            && enrollment.witness_policy.write_policy_ref
                != enrollment.authorities.anchor_policy.write_policy_ref
            && enrollment.witness_policy.grant_ref
                != enrollment.authorities.anchor_policy.grant_ref,
        "Issuer witness and anchor policies must use distinct domain references"
    );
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

#[cfg(feature = "production-issuer")]
const PRODUCTION_PROVISION_ENV: &str = "OMAFAZE_PRODUCTION_PROVISION";
#[cfg(feature = "production-issuer")]
const PRODUCTION_PROVISION_VALUE: &str = "YES-PROVISION-PRODUCTION-ISSUER";
#[cfg(feature = "production-issuer")]
const SIGNER_INTENT: &str = "production-signer-intent.json";
#[cfg(feature = "production-issuer")]
const PROVISION_INTENT: &str = "production-provision-intent.json";
#[cfg(feature = "production-issuer")]
const HT_NV_INDEX_PROD: u32 = 0x0100_0000;
#[cfg(feature = "production-issuer")]
const HT_PERSISTENT_PROD: u32 = 0x8100_0000;

#[cfg(feature = "production-issuer")]
fn require_production_gate() -> Result<()> {
    ensure!(
        std::env::var(PRODUCTION_PROVISION_ENV).as_deref() == Ok(PRODUCTION_PROVISION_VALUE),
        "Production provisioning requires explicit authorization gate \
         {PRODUCTION_PROVISION_VALUE} via {PRODUCTION_PROVISION_ENV}"
    );
    Ok(())
}

#[cfg(feature = "production-issuer")]
fn list_handles_prod(tpm: &mut NativeTpm, kind: u32) -> Result<Vec<u32>> {
    use tss_esapi::constants::CapabilityType;
    let (capability, _) = tpm
        .context
        .execute_without_session(|ctx| ctx.get_capability(CapabilityType::Handles, kind, 64))?;
    let tss_esapi::structures::CapabilityData::Handles(handles) = capability else {
        anyhow::bail!("TPM returned unexpected capability data for handles");
    };
    Ok(handles.iter().map(|h| u32::from(*h)).collect())
}

#[cfg(feature = "production-issuer")]
fn persistent_public_and_name(
    tpm: &mut NativeTpm,
    handle: u32,
) -> Result<Option<(Public, crate::policy::tuple::Sha256Name)>> {
    use tss_esapi::{
        handles::{KeyHandle, PersistentTpmHandle, TpmHandle},
        traits::Marshall,
    };
    if !list_handles_prod(tpm, HT_PERSISTENT_PROD)?.contains(&handle) {
        return Ok(None);
    }
    let mut object = tpm.context.execute_without_session(|ctx| {
        ctx.tr_from_tpm_public(TpmHandle::Persistent(PersistentTpmHandle::new(handle)?))
    })?;
    let (public, name, _) = tpm
        .context
        .execute_without_session(|ctx| ctx.read_public(KeyHandle::from(object)))?;
    let result_name =
        crate::policy::tuple::Sha256Name::from_digest(Sha256::digest(public.marshall()?).into());
    ensure!(
        name.value()[2..] == result_name.bytes()[2..],
        "Persistent key Name does not match its public area"
    );
    let _ = tpm.context.tr_close(&mut object);
    Ok(Some((public, result_name)))
}

#[cfg(feature = "production-issuer")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerIntent {
    writer_handle: u32,
    delete_handle: u32,
    writer_name: Option<crate::policy::tuple::Sha256Name>,
    delete_name: Option<crate::policy::tuple::Sha256Name>,
}

#[cfg(feature = "production-issuer")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProductionIntent {
    enrollment_sha256: Hash,
    writer_handle: u32,
    delete_handle: u32,
    anchor_commitment: Option<Hash>,
    witness_commitment: Option<Hash>,
    anchor_genesis_done: bool,
    witness_genesis_done: bool,
    complete: bool,
}

#[cfg(feature = "production-issuer")]
fn ensure_signer_key(
    tpm: &mut NativeTpm,
    storage: &Storage,
    handle: u32,
    file_name: &str,
    bits: tss_esapi::interface_types::key_bits::RsaKeyBits,
    expected: Option<crate::policy::tuple::Sha256Name>,
) -> Result<(Public, crate::policy::tuple::Sha256Name)> {
    use tss_esapi::traits::Marshall;
    match persistent_public_and_name(tpm, handle)? {
        Some((public, name)) => {
            if let Some(exp) = expected {
                ensure!(
                    name == exp,
                    "Existing signer at {handle:#010x} has unexpected Name {} (collision); expected {}; refusing",
                    hex::encode(&name.bytes()[2..]),
                    hex::encode(&exp.bytes()[2..])
                );
            }
            let bytes =
                tss_esapi::structures::PublicBuffer::try_from(public.clone())?.marshall()?;
            if let Some(existing) = storage.read_with_limit(file_name, MAX_RECORD)? {
                ensure!(
                    existing == bytes,
                    "Stored signer public mismatch for {file_name}; refusing"
                );
            } else {
                storage.publish(file_name, &bytes)?;
            }
            Ok((public, name))
        }
        None => {
            ensure!(
                expected.is_none(),
                "Expected signer absent at handle {handle:#010x}; run create-production-signer-keys first"
            );
            ensure!(
                storage.read_with_limit(file_name, MAX_RECORD)?.is_none()
                    && !storage.has_pending_publication(file_name, MAX_RECORD)?,
                "Signer public record exists but TPM handle is free; inconsistent storage, refusing"
            );
            let public = create_persistent_signer(tpm, storage, handle, file_name, bits)?;
            let name = crate::policy::tuple::Sha256Name::from_digest(
                Sha256::digest(public.marshall()?).into(),
            );
            Ok((public, name))
        }
    }
}

/// Create (or adopt on resume) the production writer (RSA-2048) and
/// delete signer (RSA-3072) persistent keys. Explicitly gated;
/// collision with a mismatched existing key is a hard refusal.
#[cfg(feature = "production-issuer")]
pub fn create_production_signer_keys(
    issuer_directory: &Path,
    writer_handle: u32,
    delete_handle: u32,
) -> Result<(
    crate::policy::tuple::Sha256Name,
    crate::policy::tuple::Sha256Name,
)> {
    use tss_esapi::interface_types::key_bits::RsaKeyBits;
    require_production_gate()?;
    require_issuer_host()?;
    ensure!(
        writer_handle != delete_handle
            && (0x8100_0000..=0x81ff_ffff).contains(&writer_handle)
            && (0x8100_0000..=0x81ff_ffff).contains(&delete_handle),
        "Invalid or aliased production signer handles"
    );
    let storage = Storage::acquire_protected(issuer_directory)?;
    let mut tpm = connect_issuer_tpm()?;
    let mut intent: SignerIntent = match storage.read_with_limit(SIGNER_INTENT, MAX_RECORD)? {
        Some(bytes) => {
            let intent: SignerIntent = serde_json::from_slice(&bytes)?;
            ensure!(
                intent.writer_handle == writer_handle && intent.delete_handle == delete_handle,
                "Signer intent handles differ from requested handles; refusing"
            );
            intent
        }
        None => {
            let intent = SignerIntent {
                writer_handle,
                delete_handle,
                writer_name: None,
                delete_name: None,
            };
            storage.publish(SIGNER_INTENT, &serde_json::to_vec(&intent)?)?;
            intent
        }
    };
    let (_, writer_name) = ensure_signer_key(
        &mut tpm,
        &storage,
        writer_handle,
        "writer-public.bin",
        RsaKeyBits::Rsa2048,
        intent.writer_name,
    )?;
    intent.writer_name = Some(writer_name);
    storage.publish(SIGNER_INTENT, &serde_json::to_vec(&intent)?)?;
    let (_, delete_name) = ensure_signer_key(
        &mut tpm,
        &storage,
        delete_handle,
        "delete-public.bin",
        RsaKeyBits::Rsa3072,
        intent.delete_name,
    )?;
    intent.delete_name = Some(delete_name);
    storage.publish(SIGNER_INTENT, &serde_json::to_vec(&intent)?)?;
    Ok((writer_name, delete_name))
}

#[cfg(feature = "production-issuer")]
enum ProdProbe {
    Absent,
    Unwritten,
    Active(Anchor),
}

#[cfg(feature = "production-issuer")]
fn probe_production_index(tpm: &mut NativeTpm, definition: &AnchorDefinition) -> Result<ProdProbe> {
    if !list_handles_prod(tpm, HT_NV_INDEX_PROD)?.contains(&definition.index) {
        return Ok(ProdProbe::Absent);
    }
    let initial_name = definition.initial_name()?;
    let active_name = definition.active_name()?;
    tpm.with_nv_handle(definition.index, |ctx, handle| {
        let (public, name) = ctx.execute_without_session(|ctx| ctx.nv_read_public(handle))?;
        ensure!(
            u32::from(public.nv_index()) == definition.index
                && public.name_algorithm()
                    == tss_esapi::interface_types::algorithm::HashingAlgorithm::Sha256
                && public.data_size() == 32
                && public.authorization_policy().as_ref() == definition.authorization_policy,
            "Production NV index has unexpected public definition (collision); refusing"
        );
        if name.value() == initial_name.bytes() {
            return Ok(ProdProbe::Unwritten);
        }
        ensure!(
            name.value() == active_name.bytes(),
            "Production NV index has unexpected Name (collision); refusing"
        );
        let data = ctx.execute_with_nullauth_session(|ctx| {
            ctx.nv_read(
                tss_esapi::interface_types::reserved_handles::NvAuth::NvIndex(handle),
                handle,
                32,
                0,
            )
        })?;
        Ok(ProdProbe::Active(Anchor {
            name: active_name,
            value: data.as_ref().try_into()?,
        }))
    })
}

#[cfg(feature = "production-issuer")]
#[allow(clippy::too_many_arguments)]
fn ensure_production_genesis(
    tpm: &mut NativeTpm,
    storage: &Storage,
    intent: &mut ProductionIntent,
    definition: &AnchorDefinition,
    policy: &AnchorPolicy,
    writer_public: &Public,
    writer_handle: u32,
    is_anchor: bool,
) -> Result<Anchor> {
    let existing_commitment = if is_anchor {
        intent.anchor_commitment
    } else {
        intent.witness_commitment
    };
    match probe_production_index(tpm, definition)? {
        ProdProbe::Active(anchor) => {
            let commitment = existing_commitment
                .context("Active production index without intent commitment; refusing")?;
            ensure!(
                anchor.value == extended_anchor([0; 32], commitment),
                "Active production index value does not match intent commitment; refusing"
            );
            if is_anchor {
                intent.anchor_genesis_done = true;
            } else {
                intent.witness_genesis_done = true;
            }
            storage.publish(PROVISION_INTENT, &serde_json::to_vec(&*intent)?)?;
            Ok(anchor)
        }
        probe => {
            let commitment = match existing_commitment {
                Some(c) => c,
                None => {
                    let c: Hash = tpm
                        .context
                        .get_random(32)?
                        .as_ref()
                        .try_into()
                        .context("TPM did not return a full genesis nonce")?;
                    if is_anchor {
                        intent.anchor_commitment = Some(c);
                    } else {
                        intent.witness_commitment = Some(c);
                    }
                    storage.publish(PROVISION_INTENT, &serde_json::to_vec(&*intent)?)?;
                    c
                }
            };
            if matches!(probe, ProdProbe::Absent) {
                let created = tpm.define_rollout_anchor(definition.index, policy)?;
                ensure!(
                    created == *definition,
                    "Created production NV definition differs from enrollment"
                );
            }
            let anchor = tpm.genesis_with_enrolled_writer(
                definition,
                policy,
                writer_public,
                commitment,
                writer_handle,
            )?;
            if is_anchor {
                intent.anchor_genesis_done = true;
            } else {
                intent.witness_genesis_done = true;
            }
            storage.publish(PROVISION_INTENT, &serde_json::to_vec(&*intent)?)?;
            Ok(anchor)
        }
    }
}

/// Production provisioning additionally requires a completed backup
/// restore drill (scripts/production-backup-verify.sh --restore-drill):
/// GATE7_BACKUP_VERIFIED_DIR must name a drill evidence directory whose
/// manifest records structure_match=yes and drill_attested=yes.
#[cfg(feature = "production-issuer")]
fn require_backup_drill() -> Result<()> {
    let dir = std::env::var("GATE7_BACKUP_VERIFIED_DIR").context(
        "Production provisioning requires GATE7_BACKUP_VERIFIED_DIR from a completed restore drill",
    )?;
    let manifest = std::fs::read_to_string(format!("{dir}/manifest.txt"))
        .context("Cannot read backup drill manifest")?;
    ensure!(
        manifest.lines().any(|l| l == "structure_match=yes")
            && manifest.lines().any(|l| l == "drill_attested=yes"),
        "Backup drill manifest does not record structure_match=yes and drill_attested=yes; refusing provisioning"
    );
    Ok(())
}

/// Provision the production issuer from an operator-supplied enrollment
/// template. Explicitly gated, collision-rejecting, and resumable via
/// durable per-index genesis intents. Returns "provisioned" or
/// "already-provisioned".
#[cfg(feature = "production-issuer")]
pub fn provision_production(issuer_directory: &Path, template_bytes: &[u8]) -> Result<String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ProductionTemplate {
        anchor_index: u32,
        witness_index: u32,
        writer_handle: u32,
        delete_handle: u32,
        witness_policy: AnchorPolicy,
        authorities: RolloutAuthorities,
    }
    require_production_gate()?;
    require_issuer_host()?;
    require_backup_drill()?;
    ensure!(
        template_bytes.len() <= MAX_RECORD,
        "Oversized production enrollment template"
    );
    let template: ProductionTemplate = serde_json::from_slice(template_bytes)?;
    let enrollment = Enrollment {
        anchor: AnchorDefinition {
            index: template.anchor_index,
            authorization_policy: template.authorities.anchor_policy.authorization_policy(),
        },
        witness: AnchorDefinition {
            index: template.witness_index,
            authorization_policy: template.witness_policy.authorization_policy(),
        },
        witness_policy: template.witness_policy,
        authorities: template.authorities.clone(),
        writer_handle: template.writer_handle,
    };
    enrollment.authorities.validate()?;
    enrollment.witness_policy.validate()?;
    let anchor_policy = enrollment.authorities.anchor_policy;
    ensure!(
        template.anchor_index != template.witness_index
            && template.writer_handle != template.delete_handle
            && enrollment.anchor.authorization_policy == anchor_policy.authorization_policy()
            && enrollment.witness.authorization_policy
                == enrollment.witness_policy.authorization_policy()
            && enrollment.witness_policy.writer_signer == anchor_policy.writer_signer
            && enrollment.witness_policy.delete_signer == anchor_policy.delete_signer
            && enrollment.witness_policy.genesis_ref != anchor_policy.genesis_ref
            && enrollment.witness_policy.write_policy_ref != anchor_policy.write_policy_ref
            && enrollment.witness_policy.grant_ref != anchor_policy.grant_ref
            && enrollment.witness_policy.delete_ref != anchor_policy.delete_ref,
        "Invalid or aliased production enrollment policies"
    );
    let enrollment_bytes = serde_json::to_vec(&enrollment)?;
    let fingerprint: Hash = Sha256::digest(&enrollment_bytes).into();
    let storage = Storage::acquire_protected(issuer_directory)?;
    let mut tpm = connect_issuer_tpm()?;

    // Already fully provisioned: verify and report without mutation.
    if let Some(existing) = storage.read_with_limit(LEDGER, MAX_RECORD)? {
        let ledger: Ledger = serde_json::from_slice(&existing)?;
        ensure!(
            storage.read_with_limit(ENROLLMENT, MAX_RECORD)? == Some(enrollment_bytes.clone()),
            "Stored enrollment differs from template; refusing"
        );
        let Ledger::Idle {
            anchor,
            witness,
            enrollment: fp,
            ..
        } = ledger
        else {
            anyhow::bail!("Issuer ledger is pending; reconcile before re-provisioning");
        };
        ensure!(fp == fingerprint, "Ledger enrollment fingerprint mismatch");
        ensure!(
            tpm.read_rollout_anchor(&enrollment.anchor)? == anchor
                && tpm.read_rollout_anchor(&enrollment.witness)? == witness,
            "Live anchors differ from provisioned ledger"
        );
        return Ok("already-provisioned".to_owned());
    }

    let mut intent: ProductionIntent =
        match storage.read_with_limit(PROVISION_INTENT, MAX_RECORD)? {
            Some(bytes) => {
                let intent: ProductionIntent = serde_json::from_slice(&bytes)?;
                ensure!(
                    intent.enrollment_sha256 == fingerprint
                        && intent.writer_handle == template.writer_handle
                        && intent.delete_handle == template.delete_handle,
                    "Provision intent differs from template; refusing"
                );
                intent
            }
            None => {
                let intent = ProductionIntent {
                    enrollment_sha256: fingerprint,
                    writer_handle: template.writer_handle,
                    delete_handle: template.delete_handle,
                    anchor_commitment: None,
                    witness_commitment: None,
                    anchor_genesis_done: false,
                    witness_genesis_done: false,
                    complete: false,
                };
                storage.publish(PROVISION_INTENT, &serde_json::to_vec(&intent)?)?;
                intent
            }
        };

    let (writer_public, writer_name) = ensure_signer_key(
        &mut tpm,
        &storage,
        template.writer_handle,
        "writer-public.bin",
        tss_esapi::interface_types::key_bits::RsaKeyBits::Rsa2048,
        Some(anchor_policy.writer_signer),
    )?;
    ensure!(
        writer_name == anchor_policy.writer_signer,
        "Writer key Name does not match enrollment"
    );
    let (_, delete_name) = ensure_signer_key(
        &mut tpm,
        &storage,
        template.delete_handle,
        "delete-public.bin",
        tss_esapi::interface_types::key_bits::RsaKeyBits::Rsa3072,
        Some(anchor_policy.delete_signer),
    )?;
    ensure!(
        delete_name == anchor_policy.delete_signer,
        "Delete key Name does not match enrollment"
    );

    if let Some(existing) = storage.read_with_limit(ENROLLMENT, MAX_RECORD)? {
        ensure!(
            existing == enrollment_bytes,
            "Stored enrollment differs from template; refusing"
        );
    } else {
        storage.publish(ENROLLMENT, &enrollment_bytes)?;
    }

    let anchor = ensure_production_genesis(
        &mut tpm,
        &storage,
        &mut intent,
        &enrollment.anchor,
        &anchor_policy,
        &writer_public,
        template.writer_handle,
        true,
    )?;
    let witness = ensure_production_genesis(
        &mut tpm,
        &storage,
        &mut intent,
        &enrollment.witness,
        &enrollment.witness_policy,
        &writer_public,
        template.writer_handle,
        false,
    )?;
    persist(
        &storage,
        &Ledger::Idle {
            generation: 0,
            anchor,
            witness,
            enrollment: fingerprint,
        },
    )?;
    intent.complete = true;
    storage.publish(PROVISION_INTENT, &serde_json::to_vec(&intent)?)?;
    Ok("provisioned".to_owned())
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
    require_issuer_host()?;
    let storage = Storage::acquire_protected(issuer_directory)?;
    let (enrollment, fingerprint) = load::<Enrollment>(&storage, ENROLLMENT)?;
    enrollment.authorities.validate()?;
    enrollment.witness_policy.validate()?;
    let (ledger, _) = load::<Ledger>(&storage, LEDGER)?;
    ensure!(
        enrollment.anchor.index != enrollment.witness.index,
        "Issuer anchor and witness must be distinct"
    );
    let mut tpm = connect_issuer_tpm()?;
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
            #[cfg(feature = "production-issuer")]
            ensure!(
                production_write_debits(previous_generation, false) + 2 <= PRODUCTION_WRITE_BUDGET,
                "Production NV write budget exhausted (cap {PRODUCTION_WRITE_BUDGET}); refusing further generations"
            );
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
            // Placeholder: extend_with_enrolled_writer recomputes the exact
            // write-approval signature internally for this request.
            let signature = request.write_policy_signature.clone();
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
    #[cfg(feature = "production-issuer")]
    #[test]
    fn efivar_selection_allowlist_and_ambiguity() {
        let canon = "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d";
        let insyde = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
        let e = |g: &str, v: u8| (format!("SecureBoot-{g}"), v);
        assert_eq!(
            select_efivar_value(&[e(canon, 1)], "SecureBoot").unwrap(),
            1
        );
        assert_eq!(
            select_efivar_value(&[e(insyde, 1)], "SecureBoot").unwrap(),
            1
        );
        assert_eq!(
            select_efivar_value(&[e(canon, 1), e(insyde, 1)], "SecureBoot").unwrap(),
            1
        );
        assert!(select_efivar_value(&[e(canon, 1), e(insyde, 0)], "SecureBoot").is_err());
        assert!(
            select_efivar_value(
                &[e("11111111-2222-3333-4444-555555555555", 1)],
                "SecureBoot"
            )
            .is_err()
        );
        assert!(select_efivar_value(&[], "SecureBoot").is_err());
        // SecureBootData must not match the SecureBoot- prefix selection.
        let data = (
            "SecureBootData-aa1305b9-01f3-4afb-920e-c9b979a852fd".to_owned(),
            9u8,
        );
        assert!(select_efivar_value(&[data], "SecureBoot").is_err());
    }

    #[cfg(feature = "production-issuer")]
    #[test]
    fn production_write_budget_accounting() {
        assert_eq!(production_write_debits(0, false), 2);
        assert_eq!(production_write_debits(0, true), 4);
        assert_eq!(production_write_debits(1, false), 4);
        assert_eq!(production_write_debits(98, false) + 2, 200);
        assert!(production_write_debits(99, false) + 2 > PRODUCTION_WRITE_BUDGET);
    }
}
