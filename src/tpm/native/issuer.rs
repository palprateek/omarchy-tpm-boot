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
/// Accounting is cumulative and durable: `nv_debits` is persisted in
/// the issuer ledger (and, during provisioning, in the provision
/// intent) *before* each potentially mutating TPM extend, and is
/// never refunded -- an interrupted or ambiguous attempt keeps its
/// reservation through reconciliation and predecessor retry. The
/// generation-derived value `2 + 2*generation` is only a *minimum*
/// cross-check: a ledger whose recorded debits fall below it (e.g.
/// rollback) fails closed, as does a missing ledger or intent.
/// Repeated predecessor interruptions therefore accumulate debits
/// even though the anchor generation does not advance.
/// Until manufacturer endurance data is obtained the hard cap is
/// 200 debited writes.
#[cfg(feature = "production-issuer")]
const PRODUCTION_WRITE_BUDGET: u64 = 200;

fn minimum_nv_debits(generation: u64) -> Option<u64> {
    2u64.checked_add(generation.checked_mul(2)?)
}

/// Reserve one attempt against the cumulative debit total: two writes
/// (witness + anchor) are debited before any TPM mutation for the
/// attempt and are never returned, whatever the outcome.
fn reserve_attempt_debits(before: u64, budget: Option<u64>) -> Result<u64> {
    let total = before
        .checked_add(2)
        .context("Issuer cumulative NV debits overflow")?;
    if let Some(cap) = budget {
        ensure!(
            total <= cap,
            "Production NV write budget exhausted (cumulative debits {total} exceed cap {cap}); refusing further attempts"
        );
    }
    Ok(total)
}

#[cfg(feature = "production-issuer")]
fn production_budget() -> Option<u64> {
    Some(PRODUCTION_WRITE_BUDGET)
}

#[cfg(not(feature = "production-issuer"))]
fn production_budget() -> Option<u64> {
    None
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
        enrollment.writer_handle,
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
    /// Cumulative debited writes including this attempt's reservation.
    /// Persisted before the witness extend; never refunded on retry.
    nv_debits: u64,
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
        nv_debits: u64,
    },
    Pending {
        attempt: Box<Attempt>,
    },
}

fn ledger_generation(ledger: &Ledger) -> u64 {
    match ledger {
        Ledger::Idle { generation, .. } => *generation,
        Ledger::Pending { attempt } => attempt.generation,
    }
}

fn ledger_nv_debits(ledger: &Ledger) -> u64 {
    match ledger {
        Ledger::Idle { nv_debits, .. } => *nv_debits,
        Ledger::Pending { attempt } => attempt.nv_debits,
    }
}

/// Fail closed when recorded debits cannot account for the ledger's
/// own generation (rollback/loss tampering undercounts real writes).
fn ensure_ledger_accounting(ledger: &Ledger) -> Result<()> {
    let generation = ledger_generation(ledger);
    let debits = ledger_nv_debits(ledger);
    let minimum = minimum_nv_debits(generation).context("Issuer generation overflow")?;
    ensure!(
        debits >= minimum,
        "Issuer NV debit accounting undercounts generation {generation} (recorded {debits}, minimum {minimum}); refusing"
    );
    Ok(())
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
/// Generation recorded in the idle ledger after recovering a pending
/// attempt. Committed successor advances the generation; predecessor
/// reset-for-retry does NOT (the anchor generation did not move), so
/// cumulative debits after a reset exceed `2 + 2*generation` by the
/// wasted reservations.
fn idle_generation_after_recovery(attempt_generation: u64, committed: bool) -> Result<u64> {
    if committed {
        Ok(attempt_generation)
    } else {
        attempt_generation
            .checked_sub(1)
            .context("Pending attempt generation underflow")
    }
}

pub fn recover_pending(issuer_directory: &Path, identity: (Hash, Hash)) -> Result<()> {
    require_issuer_host()?;
    let storage = Storage::acquire_protected(issuer_directory)?;
    let (enrollment, fingerprint) = load::<Enrollment>(&storage, ENROLLMENT)?;
    let (ledger, _) = load::<Ledger>(&storage, LEDGER)?;
    ensure_ledger_accounting(&ledger)?;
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
                RecoveryAction::ReconcileCommitted => {
                    persist(
                        &storage,
                        &Ledger::Idle {
                            generation: idle_generation_after_recovery(attempt.generation, true)?,
                            anchor: observed_anchor,
                            witness: observed_witness,
                            enrollment: fingerprint,
                            nv_debits: attempt.nv_debits,
                        },
                    )?;
                }
                RecoveryAction::ResetForRetry => {
                    // The anchor did not advance: generation stays at the
                    // predecessor generation, while the attempt's debits
                    // are kept (never refunded). Cumulative debits thus
                    // exceed `2 + 2*generation` by exactly the wasted
                    // reservations, which is what makes the cumulative
                    // accounting stricter than the generation minimum.
                    persist(
                        &storage,
                        &Ledger::Idle {
                            generation: idle_generation_after_recovery(attempt.generation, false)?,
                            anchor: observed_anchor,
                            witness: observed_witness,
                            enrollment: fingerprint,
                            nv_debits: attempt.nv_debits,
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

#[allow(dead_code)]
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

/// Canonical EFI_GLOBAL_VARIABLE_GUID (UEFI Specification, Global
/// Variable GUID): authoritative namespace for SecureBoot/SetupMode.
#[cfg(feature = "production-issuer")]
const EFI_GLOBAL_VARIABLE_GUID: &str = "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d";
/// InsydeH2O firmware namespace observed exclusively on the Gate 7
/// host (Lenovo 83UR, Insyde BIOS TTCN19WW). This GUID is NOT a UEFI
/// specification GUID; it is accepted only when bound to that exact
/// DMI identity (see `insyde_namespace_trusted`), never generally.
#[cfg(feature = "production-issuer")]
const INSYDE_VARIABLE_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// The Insyde variable namespace is trusted only on the recorded
/// Gate 7 firmware identity. Any other host must expose SecureBoot /
/// SetupMode under the canonical UEFI GUID.
#[cfg(feature = "production-issuer")]
fn insyde_namespace_trusted() -> bool {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let vendor = read("/sys/class/dmi/id/sys_vendor");
    let product = read("/sys/class/dmi/id/product_name");
    let bios_vendor = read("/sys/class/dmi/id/bios_vendor");
    let bios_version = read("/sys/class/dmi/id/bios_version");
    vendor.contains("LENOVO")
        && (product.contains("83UR") || product.contains("IdeaPad"))
        // Gate 7 host reports bios_vendor=LENOVO (Insyde H2O platform
        // version TTCN19WW); accept either reporting vendor with the
        // remaining exact identity fields.
        && (bios_vendor.contains("Insyde") || bios_vendor.contains("LENOVO"))
        && bios_version.trim() == "TTCN19WW"
}

/// Select an EFI variable value by name from allowlisted GUIDs only.
/// Ambiguity (multiple allowlisted variables disagreeing) or an
/// unknown-GUID same-name variable is a hard refusal: the directory
/// scan never trusts the first prefix match.
#[cfg(feature = "production-issuer")]
fn select_efivar_value(entries: &[(String, u8)], name: &str, insyde_trusted: bool) -> Result<u8> {
    let prefix = format!("{name}-");
    let mut values = Vec::new();
    for (file_name, value) in entries {
        let Some(guid) = file_name.strip_prefix(&prefix) else {
            continue;
        };
        let guid = guid.to_ascii_lowercase();
        let allowed =
            guid == EFI_GLOBAL_VARIABLE_GUID || (insyde_trusted && guid == INSYDE_VARIABLE_GUID);
        if allowed {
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
    select_efivar_value(&entries, name, insyde_namespace_trusted())
}

/// Explicit isolated-test bypass for the physical-host gate. Compiled
/// only with `isolated-production-test` AND debug assertions, so a
/// release binary built with the feature still enforces the real
/// host gate. Requires the operator-set env gate; never set in
/// production packaging or deployment.
#[cfg(all(feature = "isolated-production-test", debug_assertions))]
fn isolated_production_test_allowed() -> bool {
    std::env::var("OMAFAZE_ISOLATED_PRODUCTION_TEST").as_deref()
        == Ok("YES-ISOLATED-PRODUCTION-TEST")
}

#[cfg(feature = "production-issuer")]
fn require_production_host() -> Result<()> {
    #[cfg(all(feature = "isolated-production-test", debug_assertions))]
    if isolated_production_test_allowed() {
        eprintln!(
            "WARNING: isolated production test harness host-gate bypass active (debug build only)"
        );
        return Ok(());
    }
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
            nv_debits: 2,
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
    /// Cumulative genesis debits recorded in this intent (one per index,
    /// persisted before the corresponding genesis extend). The ledger's
    /// `nv_debits` is restored from here if the ledger file is lost, so
    /// provisioning interruption cannot reset the write budget.
    nv_debits: u64,
    anchor_debited: bool,
    witness_debited: bool,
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
            ensure!(
                if is_anchor {
                    intent.anchor_debited
                } else {
                    intent.witness_debited
                },
                "Active production index without a recorded genesis debit; accounting cannot be reconstructed, refusing"
            );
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
            // Debit this genesis write durably before submitting it.
            // The flag makes resume idempotent: an already-active index
            // (above) is never re-debited, and an unwritten index whose
            // debit was recorded keeps that debit even if the previous
            // submit never reached the TPM.
            let debited = if is_anchor {
                intent.anchor_debited
            } else {
                intent.witness_debited
            };
            if !debited {
                let total = intent
                    .nv_debits
                    .checked_add(1)
                    .context("Production genesis debit overflow")?;
                if let Some(cap) = production_budget() {
                    ensure!(
                        total <= cap,
                        "Production NV write budget exhausted during genesis provisioning"
                    );
                }
                intent.nv_debits = total;
                if is_anchor {
                    intent.anchor_debited = true;
                } else {
                    intent.witness_debited = true;
                }
                storage.publish(PROVISION_INTENT, &serde_json::to_vec(&*intent)?)?;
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

/// Explicit operator risk-acceptance env gate value: the operator has
/// declined current backup/restore-drill creation and accepts the
/// disaster-recovery risk in writing (deployment documentation). This
/// is an operator assertion in the invoking shell, never fabricated by
/// tooling; no backup or drill attestation is generated or implied.
#[cfg(feature = "production-issuer")]
const BACKUP_RISK_ACCEPTANCE_ENV: &str = "OMAFAZE_ACCEPT_NO_BACKUP_RISK";
#[cfg(feature = "production-issuer")]
const BACKUP_RISK_ACCEPTANCE_VALUE: &str = "YES-ACCEPT-NO-CURRENT-BACKUP";

/// Pure backup-gate decision: either a completed restore-drill
/// manifest (structure_match + drill_attested) OR the explicit
/// risk-acceptance env assertion satisfies the gate. Anything else
/// (missing/invalid manifest, wrong env value) fails closed. The
/// drill path remains available for operators who do create backups;
/// neither path permits fabricating the other path's evidence.
#[cfg(feature = "production-issuer")]
fn backup_gate_satisfied(drill_manifest: Option<&str>, risk_env: Option<&str>) -> bool {
    if risk_env == Some(BACKUP_RISK_ACCEPTANCE_VALUE) {
        return true;
    }
    drill_manifest.is_some_and(|manifest| {
        manifest.lines().any(|l| l == "structure_match=yes")
            && manifest.lines().any(|l| l == "drill_attested=yes")
    })
}

/// Production provisioning requires one of two explicit operator
/// paths: (a) a completed backup restore drill
/// (GATE7_BACKUP_VERIFIED_DIR manifest with structure_match=yes and
/// drill_attested=yes), or (b) the explicit risk-acceptance env gate
/// above for operators who decline backup creation. Interactive
/// slot-0 passphrase verification remains a mandatory procedural step
/// (scripts/production-backup-verify.sh) before provisioning; it is
/// not represented by either env value and must not be skipped.
#[cfg(feature = "production-issuer")]
fn require_backup_drill() -> Result<()> {
    let risk_env = std::env::var(BACKUP_RISK_ACCEPTANCE_ENV).ok();
    let drill_manifest = std::env::var("GATE7_BACKUP_VERIFIED_DIR")
        .ok()
        .and_then(|dir| std::fs::read_to_string(format!("{dir}/manifest.txt")).ok());
    ensure!(
        backup_gate_satisfied(drill_manifest.as_deref(), risk_env.as_deref()),
        "Production provisioning requires either a completed restore drill          (GATE7_BACKUP_VERIFIED_DIR manifest with structure_match=yes and drill_attested=yes)          or explicit operator risk acceptance ({BACKUP_RISK_ACCEPTANCE_ENV}={BACKUP_RISK_ACCEPTANCE_VALUE}); refusing"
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
        ensure_ledger_accounting(&ledger)?;
        let ledger_debits = ledger_nv_debits(&ledger);
        if let Some(intent_bytes) = storage.read_with_limit(PROVISION_INTENT, MAX_RECORD)? {
            let intent: ProductionIntent = serde_json::from_slice(&intent_bytes)?;
            // The intent records genesis debits only; a live ledger may
            // legitimately have advanced beyond them through executed
            // generations. What must never happen is the ledger claiming
            // FEWER debits than genesis consumed (rollback).
            ensure!(
                ledger_debits >= intent.nv_debits,
                "Ledger debits ({ledger_debits}) below provision intent genesis debits ({}); refusing",
                intent.nv_debits
            );
        }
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
                    nv_debits: 0,
                    anchor_debited: false,
                    witness_debited: false,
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
    ensure!(
        intent.nv_debits >= 2 && intent.anchor_debited && intent.witness_debited,
        "Provision completed without both genesis debits recorded; refusing to persist ledger"
    );
    // Ledger restoration from intent is permitted ONLY for genesis-only
    // TPM state: both live values must equal the genesis extensions of
    // the intent commitments. Any post-genesis execution has advanced
    // at least the witness (and usually the anchor) past genesis, so a
    // lost post-genesis ledger can never be reconstructed from the
    // genesis intent (debits would undercount) -- provisioning refuses
    // instead and the operator must recover the ledger by other means.
    ensure!(
        anchor.value
            == extended_anchor(
                [0; 32],
                intent
                    .anchor_commitment
                    .context("Anchor genesis commitment missing")?
            )
            && witness.value
                == extended_anchor(
                    [0; 32],
                    intent
                        .witness_commitment
                        .context("Witness genesis commitment missing")?
                ),
        "Live anchor/witness are not at genesis values; refusing to reconstruct ledger from provision intent"
    );
    persist(
        &storage,
        &Ledger::Idle {
            generation: 0,
            anchor,
            witness,
            enrollment: fingerprint,
            nv_debits: intent.nv_debits,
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
    ensure_ledger_accounting(&ledger)?;
    ensure!(
        enrollment.anchor.index != enrollment.witness.index,
        "Issuer anchor and witness must be distinct"
    );
    let mut tpm = connect_issuer_tpm()?;
    let observed_anchor = tpm.read_rollout_anchor(&enrollment.anchor)?;
    let observed_witness = tpm.read_rollout_anchor(&enrollment.witness)?;
    let (previous_generation, previous_debits) = match ledger {
        Ledger::Idle {
            generation,
            anchor,
            witness,
            enrollment,
            nv_debits,
        } => {
            ensure!(
                fingerprint == enrollment
                    && anchor == observed_anchor
                    && witness == observed_witness,
                "Issuer ledger does not match live anchor and witness"
            );
            (generation, nv_debits)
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
                    nv_debits: attempt.nv_debits,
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
            // Debited before the witness extend below and persisted in
            // the Pending ledger; never refunded on interruption/retry.
            let reserved_debits = reserve_attempt_debits(previous_debits, production_budget())?;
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
                nv_debits: reserved_debits,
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
                    nv_debits: attempt.nv_debits,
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
            nv_debits: 16,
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
        // Canonical UEFI GUID is always authoritative.
        assert_eq!(
            select_efivar_value(&[e(canon, 1)], "SecureBoot", false).unwrap(),
            1
        );
        assert_eq!(
            select_efivar_value(&[e(canon, 1)], "SecureBoot", true).unwrap(),
            1
        );
        // Insyde namespace only with DMI-bound trust (Gate 7 host).
        assert_eq!(
            select_efivar_value(&[e(insyde, 1)], "SecureBoot", true).unwrap(),
            1
        );
        assert!(select_efivar_value(&[e(insyde, 1)], "SecureBoot", false).is_err());
        // Both namespaces agreeing is accepted; disagreeing is ambiguous.
        assert_eq!(
            select_efivar_value(&[e(canon, 1), e(insyde, 1)], "SecureBoot", true).unwrap(),
            1
        );
        assert!(select_efivar_value(&[e(canon, 1), e(insyde, 0)], "SecureBoot", true).is_err());
        // Untrusted Insyde duplicate cannot override canonical value.
        assert_eq!(
            select_efivar_value(&[e(canon, 0), e(insyde, 1)], "SecureBoot", false).unwrap(),
            0
        );
        // Spoofed unknown-GUID same-name variable is never selected.
        assert!(
            select_efivar_value(
                &[e("11111111-2222-3333-4444-555555555555", 1)],
                "SecureBoot",
                true
            )
            .is_err()
        );
        assert!(select_efivar_value(&[], "SecureBoot", true).is_err());
        // SecureBootData must not match the SecureBoot- selection.
        let data = (
            "SecureBootData-aa1305b9-01f3-4afb-920e-c9b979a852fd".to_owned(),
            9u8,
        );
        assert!(select_efivar_value(&[data], "SecureBoot", true).is_err());
    }

    #[cfg(feature = "production-issuer")]
    #[test]
    fn backup_gate_risk_acceptance_or_drill_only() {
        let good_drill = "structure_match=yes\ndrill_attested=yes\n";
        let bad_drill = "structure_match=yes\ndrill_attested=no\n";
        // Drill path.
        assert!(backup_gate_satisfied(Some(good_drill), None));
        assert!(!backup_gate_satisfied(Some(bad_drill), None));
        assert!(!backup_gate_satisfied(None, None));
        // Risk-acceptance path (explicit env assertion only).
        assert!(backup_gate_satisfied(
            None,
            Some("YES-ACCEPT-NO-CURRENT-BACKUP")
        ));
        assert!(!backup_gate_satisfied(None, Some("yes")));
        assert!(!backup_gate_satisfied(None, Some("")));
        // Risk acceptance does not fabricate drill evidence: a manifest
        // claiming drill success without attestation still fails when
        // the risk env is absent, and is irrelevant when it is present.
        assert!(!backup_gate_satisfied(Some(bad_drill), Some("wrong")));
        assert!(backup_gate_satisfied(
            Some(bad_drill),
            Some("YES-ACCEPT-NO-CURRENT-BACKUP")
        ));
    }

    #[test]
    fn cumulative_write_budget_accounting() {
        // Minimum cross-check derived from generation.
        assert_eq!(minimum_nv_debits(0), Some(2));
        assert_eq!(minimum_nv_debits(98), Some(198));
        // Reservation is cumulative and capped only in production.
        assert_eq!(reserve_attempt_debits(2, Some(200)).unwrap(), 4);
        assert_eq!(reserve_attempt_debits(198, Some(200)).unwrap(), 200);
        assert!(reserve_attempt_debits(199, Some(200)).is_err());
        assert!(reserve_attempt_debits(200, Some(200)).is_err());
        assert_eq!(reserve_attempt_debits(10_000, None).unwrap(), 10_002);
    }

    #[test]
    fn repeated_predecessor_interruptions_accumulate_debits() {
        // Each interrupted attempt reserves 2 before submitting and the
        // reservation survives ResetForRetry, even though the anchor
        // generation's *value* does not advance on the TPM.
        let mut debits = 2u64; // genesis
        for expected in [4u64, 6, 8, 10] {
            debits = reserve_attempt_debits(debits, Some(200)).unwrap();
            assert_eq!(debits, expected);
        }
        // Generation semantics: committed advances, reset-for-retry does
        // not -- so after one interruption debits (8) exceed the
        // generation minimum for the predecessor generation (2+2*2=6).
        assert_eq!(idle_generation_after_recovery(3, true).unwrap(), 3);
        assert_eq!(idle_generation_after_recovery(3, false).unwrap(), 2);
        assert!(idle_generation_after_recovery(0, false).is_err());
        let after_reset_minimum =
            minimum_nv_debits(idle_generation_after_recovery(3, false).unwrap()).unwrap();
        assert_eq!(after_reset_minimum, 6);
        assert!(8 > after_reset_minimum);
        // A rolled-back ledger that forgets those debits fails closed.
        let rolled_back = Ledger::Idle {
            generation: 1,
            anchor: Anchor {
                name: Sha256Name::from_digest([1; 32]),
                value: [2; 32],
            },
            witness: Anchor {
                name: Sha256Name::from_digest([3; 32]),
                value: [4; 32],
            },
            enrollment: [5; 32],
            nv_debits: 2,
        };
        assert!(ensure_ledger_accounting(&rolled_back).is_err());
        let mut honest = rolled_back;
        if let Ledger::Idle { nv_debits, .. } = &mut honest {
            *nv_debits = 10;
        }
        assert!(ensure_ledger_accounting(&honest).is_ok());
        // Pending attempt accounting counts its own reservation.
        let pending = Ledger::Pending {
            attempt: Box::new(Attempt {
                generation: 3,
                nonce: [1; 32],
                reset_count: 1,
                enrollment: [2; 32],
                preparation: VerifiedIssuerPreparation {
                    plan: IssuerPlan {
                        intent_sha256: [3; 32],
                        manifest: [4; 32],
                        predecessor: [5; 32],
                    },
                    predecessor: Anchor {
                        name: Sha256Name::from_digest([1; 32]),
                        value: [2; 32],
                    },
                    successor: Anchor {
                        name: Sha256Name::from_digest([1; 32]),
                        value: [6; 32],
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
                nv_debits: 7,
            }),
        };
        // generation 3 requires at least 8 debits; 7 undercounts.
        assert!(ensure_ledger_accounting(&pending).is_err());
    }
    /// Real-swtpm regression for cumulative debit accounting and the
    /// genesis-only ledger-restoration guard. Ignored by default:
    /// requires OMAFAZE_TEST_TCTI pointing at a disposable swtpm, a
    /// root-owned (uid 0) protected issuer directory (run under the
    /// isolated harness bwrap), the production provision env gate, a
    /// backup-drill manifest, and (for the QEMU-vendor sandbox) the
    /// isolated-production-test debug bypass.
    #[cfg(all(feature = "production-issuer", debug_assertions))]
    #[test]
    #[ignore = "requires disposable swtpm + uid0 protected storage (isolated harness)"]
    fn production_debits_repeated_interruption_and_genesis_only_restore() -> Result<()> {
        use sha2::Digest as _;
        use tss_esapi::traits::UnMarshall as _;

        let Ok(tcti) = std::env::var("OMAFAZE_TEST_TCTI") else {
            return Ok(());
        };
        let base = tempfile::tempdir()?;
        let issuer_dir = base.path().join("issuer");
        let drill_dir = base.path().join("drill");
        std::fs::create_dir_all(&issuer_dir)?;
        std::fs::create_dir_all(&drill_dir)?;
        // Protected storage requires mode 0700.
        for d in [&issuer_dir, &drill_dir] {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
        }
        std::fs::write(
            drill_dir.join("manifest.txt"),
            "structure_match=yes\ndrill_attested=yes\n",
        )?;
        // SAFETY: this ignored test is run single-threaded (`--exact`)
        // only inside the isolated harness sandbox.
        unsafe {
            std::env::set_var(PRODUCTION_PROVISION_ENV, PRODUCTION_PROVISION_VALUE);
            std::env::set_var("GATE7_BACKUP_VERIFIED_DIR", &drill_dir);
            std::env::set_var(
                "OMAFAZE_ISOLATED_PRODUCTION_TEST",
                "YES-ISOLATED-PRODUCTION-TEST",
            );
        }

        let (writer_name, delete_name) =
            create_production_signer_keys(&issuer_dir, 0x8100_0151, 0x8100_0152)?;
        let policy = |ws: Sha256Name, ds: Sha256Name, a: u8, b: u8, c: u8, d: u8| {
            serde_json::json!({
                "writer_signer": list(&ws.bytes()[2..]),
                "delete_signer": list(&ds.bytes()[2..]),
                "genesis_ref": vec![a; 32], "write_policy_ref": vec![b; 32],
                "grant_ref": vec![c; 32], "delete_ref": vec![d; 32],
            })
        };
        fn list(b: &[u8]) -> Vec<u8> {
            b.to_vec()
        }
        let writer_handle: u32 = 0x8100_0151;
        let delete_handle: u32 = 0x8100_0152;
        let template = serde_json::json!({
            "anchor_index": 0x0150_0151,
            "witness_index": 0x0150_0152,
            "writer_handle": writer_handle,
            "delete_handle": delete_handle,
            "witness_policy": policy(writer_name, delete_name, 0x51, 0x52, 0x53, 0x54),
            "authorities": {
                "schema_version": 1,
                "approval_signer": list(Sha256::digest(b"debits-test-approval").as_slice()),
                "unseal_policy_ref": vec![0x99u8; 32],
                "anchor_policy": policy(writer_name, delete_name, 0x11, 0x12, 0x13, 0x14),
                "header_bytes": 16777216,
            },
        });
        let template_bytes = serde_json::to_vec(&template)?;
        assert_eq!(
            provision_production(&issuer_dir, &template_bytes)?,
            "provisioned"
        );

        let ledger_path = issuer_dir.join(LEDGER);
        let read_ledger = |path: &std::path::Path| -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
        };
        let d = read_ledger(&ledger_path);
        assert_eq!(d["generation"], 0);
        assert_eq!(d["nv_debits"], 2);

        // Ledger loss at genesis-only state: resume restores debits=2.
        std::fs::remove_file(&ledger_path)?;
        assert_eq!(
            provision_production(&issuer_dir, &template_bytes)?,
            "provisioned"
        );
        let d = read_ledger(&ledger_path);
        assert_eq!(d["generation"], 0);
        assert_eq!(d["nv_debits"], 2);

        // Advance both indices one real generation (witness+anchor extends).
        let storage = Storage::acquire_protected(&issuer_dir)?;
        let (enrollment, fingerprint) = load::<Enrollment>(&storage, ENROLLMENT)?;
        let writer_pub_bytes = std::fs::read(issuer_dir.join("writer-public.bin"))?;
        let writer_pub = crate::tpm::native::parse_sized_public(&writer_pub_bytes)?;
        let mut tpm = NativeTpm::connect_tcti(&tcti)?;
        // Extend PCR11 once with the closed-phase event from zero.
        {
            let conf: tss_esapi::TctiNameConf = tcti.parse()?;
            let mut ctx = tss_esapi::Context::new(conf)?;
            let mut digests = tss_esapi::structures::DigestValues::new();
            digests.set(
                tss_esapi::interface_types::algorithm::HashingAlgorithm::Sha256,
                tss_esapi::structures::Digest::from_bytes(&Sha256::digest(
                    crate::policy::tuple::EARLY_UNLOCK_CLOSED_EVENT,
                ))?,
            );
            ctx.execute_with_nullauth_session(|c| {
                c.pcr_extend(tss_esapi::handles::PcrHandle::Pcr11, digests)
            })?;
        }
        // After the single PCR11 closed-event extend, the LIVE tuple is
        // already the closed-form tuple the writer checks against.
        let closed_tuple = tpm.early_pcr_observation()?.tuple;
        let dummy_sig = {
            let mut v = vec![0x00, 0x14, 0x00, 0x0b, 0x01, 0x00];
            v.extend_from_slice(&[0u8; 256]);
            tss_esapi::structures::Signature::unmarshall(&v)?
        };
        let genesis_anchor = tpm.read_rollout_anchor(&enrollment.anchor)?;
        let genesis_witness = tpm.read_rollout_anchor(&enrollment.witness)?;
        for (definition, pol, predecessor, commitment) in [
            (
                enrollment.witness,
                enrollment.witness_policy,
                genesis_witness.value,
                [0xAA; 32],
            ),
            (
                enrollment.anchor,
                enrollment.authorities.anchor_policy,
                genesis_anchor.value,
                [0xBB; 32],
            ),
        ] {
            let outcome = tpm.extend_with_enrolled_writer(
                AnchorExtendRequest {
                    definition,
                    anchor_policy: pol,
                    writer_signer: &writer_pub,
                    closed_tuple,
                    predecessor,
                    commitment,
                    write_policy_signature: dummy_sig.clone(),
                    phase: "transition",
                    grant_ttl_secs: None,
                },
                enrollment.writer_handle,
            )?;
            assert!(matches!(outcome, ExtendOutcome::Extended(_)));
        }

        drop(storage);
        // Ledger loss post-genesis: provisioning must REFUSE to
        // reconstruct a cumulative budget from genesis intent.
        std::fs::remove_file(&ledger_path)?;
        let refused = provision_production(&issuer_dir, &template_bytes);
        assert!(
            refused.is_err(),
            "post-genesis ledger loss must refuse, got {refused:?}"
        );

        // Repeated predecessor interruptions accumulate debits while the
        // generation stays at the predecessor generation.
        // Restore the ledger by re-provisioning is impossible now (TPM is
        // post-genesis), so install a hand-built idle ledger matching the
        // live post-advance state at generation 1 / debits 4, exactly as
        // a committed attempt would have persisted.
        let live_anchor = tpm.read_rollout_anchor(&enrollment.anchor)?;
        let live_witness = tpm.read_rollout_anchor(&enrollment.witness)?;
        let identity = ([7u8; 32], [8u8; 32]);
        let attempt_reset_count = tpm.context.read_clock()?.clock_info().reset_count() - 1;
        let mk_attempt = |generation: u64, nv_debits: u64, witness_before: Anchor| -> Attempt {
            let successor = Anchor {
                name: live_anchor.name,
                value: extended_anchor(live_anchor.value, [0xCC; 32]),
            };
            Attempt {
                generation,
                nonce: [0xD0 + generation as u8; 32],
                reset_count: attempt_reset_count,
                enrollment: fingerprint,
                preparation: VerifiedIssuerPreparation {
                    plan: IssuerPlan {
                        intent_sha256: identity.0,
                        manifest: identity.1,
                        predecessor: live_anchor.value,
                    },
                    predecessor: live_anchor,
                    successor,
                },
                witness_before,
                commitment: [0xCC; 32],
                phase: "transition".to_owned(),
                closed_tuple,
                nv_debits,
            }
        };
        let mut debits = 4u64;
        for _ in 0..2 {
            let attempt = mk_attempt(2, debits + 2, live_witness);
            {
                let storage = Storage::acquire_protected(&issuer_dir)?;
                persist(
                    &storage,
                    &Ledger::Pending {
                        attempt: Box::new(attempt),
                    },
                )?;
            }
            recover_pending(&issuer_dir, identity)?;
            let d = read_ledger(&ledger_path);
            assert_eq!(d["state"], "idle");
            assert_eq!(d["generation"], 1, "reset must not advance generation");
            debits += 2;
            assert_eq!(
                d["nv_debits"], debits,
                "interrupted reservation must be kept"
            );
            assert!(debits > minimum_nv_debits(1).unwrap());
        }
        // Post-genesis ledger (debits beyond genesis intent) re-provision
        // reports already-provisioned instead of refusing on intent debits.
        assert_eq!(
            provision_production(&issuer_dir, &template_bytes)?,
            "already-provisioned"
        );
        Ok(())
    }
}
