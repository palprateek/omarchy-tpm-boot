//! Issuer-owned TPM authorization. Disposable guest builds require a QEMU
//! guest; production builds (`production-issuer`) require a physical host
//! with Secure Boot. No caller-supplied signer or TCTI in release builds.
use super::{
    NativeTpm,
    writer::{AnchorExtendRequest, ExtendOutcome},
};
#[cfg(feature = "production-issuer")]
use crate::policy::tuple::Sha256Name;
use crate::{
    policy::{
        Hash,
        tuple::{AnchorPolicy, UkiTuple, extended_anchor},
    },
    tpm::anchor::{Anchor, AnchorDefinition},
    transaction::{
        storage::Storage,
        tuple_repository::{
            DEFAULT_ISSUER_WRITE_BUDGET, FilesystemCandidatePublisher, IssuerLedgerSnapshot,
            IssuerPlan, RolloutAuthorities, RolloutPaths, VerifiedIssuerPreparation,
            with_issuer_preparation_for_issuer,
        },
    },
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::path::Path;
#[cfg(feature = "production-issuer")]
use std::path::PathBuf;
#[cfg(any(
    test,
    debug_assertions,
    feature = "physical-fixture",
    feature = "production-issuer"
))]
use tss_esapi::structures::Public;

const ENROLLMENT: &str = "issuer-enrollment.json";
const LEDGER: &str = "issuer-attempt.json";
const MAX_RECORD: usize = 16 * 1024;

/// Conservative protected issuer NV write budget (debited writes).
/// Accounting is cumulative and durable: `nv_debits` is persisted in
/// the issuer ledger (and, during provisioning, in the provision
/// intent) *before* each potentially mutating TPM extend, and is
/// never refunded or reset -- an interrupted or ambiguous attempt
/// keeps its reservation through reconciliation and predecessor retry.
/// The generation-derived value `2 + 2*generation` is only a *minimum*
/// cross-check: a ledger whose recorded debits fall below it (e.g.
/// rollback) fails closed, as does a missing ledger or intent.
/// Repeated predecessor interruptions therefore accumulate debits
/// even though the anchor generation does not advance.
///
/// The initial cap is 200 debited writes. Safe rate-limited budget
/// renewal (`rotate_nv_budget`) raises only the separate `budget_cap`
/// in `issuer-budget.json` by +200 per >= 30-day cooldown (up to the
/// `BUDGET_MAX_CAP` safety fuse), never lowering or resetting `nv_debits`.
const ISSUER_WRITE_BUDGET: u64 = DEFAULT_ISSUER_WRITE_BUDGET;
const BUDGET_FILE: &str = "issuer-budget.json";
const BUDGET_SCHEMA_VERSION: u32 = 1;
const BUDGET_ROTATE_STEP: u64 = 200;
const BUDGET_ROTATE_THRESHOLD_REMAINING: u64 = 20;
#[cfg(any(test, feature = "production-issuer"))]
const BUDGET_ROTATE_MIN_INTERVAL_SECS: u64 = 30 * 24 * 60 * 60;
const BUDGET_MAX_CAP: u64 = 10_000;
#[cfg(feature = "production-issuer")]
const ROTATE_GATE_ENV: &str = "OMAFAZE_ROTATE_NV_BUDGET";
#[cfg(feature = "production-issuer")]
const ROTATE_GATE_VALUE: &str = "YES-ROTATE-NV-BUDGET";
#[cfg(feature = "production-issuer")]
const PROMOTE_FW_GATE_ENV: &str = "OMAFAZE_PROMOTE_FIRMWARE_POLICY";
#[cfg(feature = "production-issuer")]
const PROMOTE_FW_GATE_VALUE: &str = "YES-PROMOTE-FIRMWARE-POLICY";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetState {
    schema_version: u32,
    enrollment: Hash,
    budget_cap: u64,
    rotation_count: u64,
    last_rotated_epoch_secs: u64,
    last_rotated_at_debits: u64,
    last_rotated_from_cap: u64,
}

#[cfg(any(test, feature = "production-issuer"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BudgetRotationResult {
    old_cap: u64,
    new_cap: u64,
    nv_debits: u64,
    remaining: u64,
    rotation_count: u64,
    last_rotated_epoch_secs: u64,
    min_interval_days: u64,
}

fn minimum_nv_debits(generation: u64) -> Option<u64> {
    2u64.checked_add(generation.checked_mul(2)?)
}

/// Reserve one attempt against the cumulative debit total: two writes
/// (witness + anchor) are debited before any TPM mutation for the
/// attempt and are never returned, whatever the outcome.
fn reserve_attempt_debits_with_cap(before: u64, budget_cap: u64) -> Result<u64> {
    let total = before
        .checked_add(2)
        .context("Issuer cumulative NV debits overflow")?;
    ensure!(
        total <= budget_cap,
        "Issuer NV write budget exhausted (cumulative debits {total} exceed cap {budget_cap}); refusing further attempts"
    );
    Ok(total)
}

#[cfg(test)]
fn reserve_attempt_debits(before: u64) -> Result<u64> {
    reserve_attempt_debits_with_cap(before, ISSUER_WRITE_BUDGET)
}

/// Validate and load the durable budget-cap window (`issuer-budget.json`).
/// Absence returns the conservative default cap of `ISSUER_WRITE_BUDGET`.
fn load_effective_budget(
    storage: &Storage,
    fingerprint: Hash,
    nv_debits: u64,
) -> Result<(u64, Option<BudgetState>)> {
    ensure!(
        !storage.has_pending_publication(BUDGET_FILE, MAX_RECORD)?,
        "Unresolved issuer storage publication: {BUDGET_FILE}"
    );
    let Some(raw) = storage.read_with_limit(BUDGET_FILE, MAX_RECORD)? else {
        return Ok((ISSUER_WRITE_BUDGET, None));
    };
    let state: BudgetState = serde_json::from_slice(&raw)
        .with_context(|| format!("Invalid issuer budget record: {BUDGET_FILE}"))?;
    ensure!(
        state.schema_version == BUDGET_SCHEMA_VERSION,
        "Unsupported issuer budget schema version {}",
        state.schema_version
    );
    ensure!(
        state.enrollment == fingerprint,
        "Issuer budget record belongs to a different enrollment"
    );
    ensure!(
        state.rotation_count >= 1
            && state.budget_cap >= ISSUER_WRITE_BUDGET
            && state.budget_cap <= BUDGET_MAX_CAP,
        "Issuer budget record cap or rotation count out of bounds"
    );
    let expected_cap = state
        .rotation_count
        .checked_mul(BUDGET_ROTATE_STEP)
        .and_then(|inc| ISSUER_WRITE_BUDGET.checked_add(inc))
        .context("Issuer budget cap arithmetic overflow")?;
    ensure!(
        state.budget_cap == expected_cap,
        "Issuer budget cap {} disagrees with rotation_count {} (expected {expected_cap})",
        state.budget_cap,
        state.rotation_count
    );
    let expected_prev_cap = state
        .budget_cap
        .checked_sub(BUDGET_ROTATE_STEP)
        .context("Issuer budget previous cap underflow")?;
    ensure!(
        state.last_rotated_from_cap == expected_prev_cap,
        "Issuer budget last_rotated_from_cap {} disagrees with expected {expected_prev_cap}",
        state.last_rotated_from_cap
    );
    let min_debits_for_rotation =
        expected_prev_cap.saturating_sub(BUDGET_ROTATE_THRESHOLD_REMAINING);
    ensure!(
        state.last_rotated_epoch_secs > 0
            && state.last_rotated_at_debits >= min_debits_for_rotation,
        "Issuer budget rotation timestamp or debit threshold invalid"
    );
    ensure!(
        nv_debits >= state.last_rotated_at_debits,
        "Issuer NV debits {nv_debits} fell below last rotation snapshot {}; refusing",
        state.last_rotated_at_debits
    );
    Ok((state.budget_cap, Some(state)))
}

#[cfg(any(test, feature = "production-issuer"))]
fn rotate_nv_budget_in(
    storage: &Storage,
    fingerprint: Hash,
    ledger: &Ledger,
    now_epoch_secs: u64,
) -> Result<BudgetRotationResult> {
    ensure_ledger_accounting(ledger)?;
    let nv_debits = match ledger {
        Ledger::Idle {
            enrollment,
            nv_debits,
            ..
        } => {
            ensure!(
                *enrollment == fingerprint,
                "Issuer ledger belongs to a different enrollment"
            );
            *nv_debits
        }
        Ledger::Pending { .. } => {
            anyhow::bail!("Issuer ledger has a pending attempt; refusing NV budget rotation")
        }
    };
    ensure!(
        now_epoch_secs > 0,
        "System clock returned epoch 0; refusing"
    );
    let (current_cap, prev) = load_effective_budget(storage, fingerprint, nv_debits)?;
    let remaining = current_cap.saturating_sub(nv_debits);
    ensure!(
        remaining <= BUDGET_ROTATE_THRESHOLD_REMAINING,
        "Issuer NV budget rotation not due ({remaining} debits remaining, threshold {BUDGET_ROTATE_THRESHOLD_REMAINING})"
    );
    if let Some(ref p) = prev {
        ensure!(
            now_epoch_secs >= p.last_rotated_epoch_secs,
            "System clock moved backwards relative to last NV budget rotation ({now_epoch_secs} < {})",
            p.last_rotated_epoch_secs
        );
        let elapsed = now_epoch_secs - p.last_rotated_epoch_secs;
        ensure!(
            elapsed >= BUDGET_ROTATE_MIN_INTERVAL_SECS,
            "Issuer NV budget rotation cooldown active ({elapsed}s elapsed, need {BUDGET_ROTATE_MIN_INTERVAL_SECS}s)"
        );
    }
    let next_cap = current_cap
        .checked_add(BUDGET_ROTATE_STEP)
        .context("Issuer NV budget cap overflow")?;
    ensure!(
        next_cap <= BUDGET_MAX_CAP,
        "Issuer NV budget ceiling {BUDGET_MAX_CAP} reached; manual endurance review required"
    );
    let rotation_count = prev
        .as_ref()
        .map_or(0, |p| p.rotation_count)
        .checked_add(1)
        .context("Issuer NV budget rotation count overflow")?;
    let next_state = BudgetState {
        schema_version: BUDGET_SCHEMA_VERSION,
        enrollment: fingerprint,
        budget_cap: next_cap,
        rotation_count,
        last_rotated_epoch_secs: now_epoch_secs,
        last_rotated_at_debits: nv_debits,
        last_rotated_from_cap: current_cap,
    };
    storage.publish(BUDGET_FILE, &serde_json::to_vec(&next_state)?)?;
    Ok(BudgetRotationResult {
        old_cap: current_cap,
        new_cap: next_cap,
        nv_debits,
        remaining: next_cap.saturating_sub(nv_debits),
        rotation_count,
        last_rotated_epoch_secs: now_epoch_secs,
        min_interval_days: BUDGET_ROTATE_MIN_INTERVAL_SECS / (24 * 60 * 60),
    })
}

/// Rate-limited renewal of the cumulative issuer NV budget cap.
/// Never resets `nv_debits`, never modifies `issuer-attempt.json`, and
/// never touches TPM NV definitions. Verifies live anchor/witness match
/// the idle ledger before publishing `issuer-budget.json`.
#[cfg(feature = "production-issuer")]
pub fn rotate_nv_budget(issuer_directory: &Path) -> Result<String> {
    require_issuer_host()?;
    ensure!(
        std::env::var(ROTATE_GATE_ENV).ok().as_deref() == Some(ROTATE_GATE_VALUE),
        "NV budget rotation requires explicit gate {ROTATE_GATE_ENV}={ROTATE_GATE_VALUE}"
    );
    let storage = Storage::acquire_protected(issuer_directory)?;
    let (enrollment, fingerprint) = load::<Enrollment>(&storage, ENROLLMENT)?;
    enrollment.authorities.validate()?;
    enrollment.witness_policy.validate()?;
    let (ledger, _) = load::<Ledger>(&storage, LEDGER)?;
    ensure_ledger_accounting(&ledger)?;
    let mut tpm = connect_issuer_tpm()?;
    let observed_anchor = tpm.read_rollout_anchor(&enrollment.anchor)?;
    let observed_witness = tpm.read_rollout_anchor(&enrollment.witness)?;
    match &ledger {
        Ledger::Idle {
            anchor,
            witness,
            enrollment: ledger_enrollment,
            ..
        } => {
            ensure!(
                fingerprint == *ledger_enrollment
                    && *anchor == observed_anchor
                    && *witness == observed_witness,
                "Issuer ledger does not match live anchor and witness"
            );
        }
        Ledger::Pending { .. } => {
            anyhow::bail!("Issuer ledger has a pending attempt; refusing NV budget rotation")
        }
    }
    let now_epoch_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("System clock precedes Unix epoch")?
        .as_secs();
    let result = rotate_nv_budget_in(&storage, fingerprint, &ledger, now_epoch_secs)?;
    Ok(serde_json::to_string(&result)?)
}

/// Monotonically promote `/etc/omafaze-disk/firmware-policy.json` (or
/// `policy_path`) to the currently booted Lenovo `83UR` BIOS version.
/// Refuses DMI mismatches, downgrades, backwards clocks, cooldown
/// violations, and missing operator/host gates.
#[cfg(feature = "production-issuer")]
pub fn promote_firmware_policy(
    policy_path: &Path,
    new_version: &str,
    source: &str,
    dbx_sha256: Option<String>,
    tpm_version: Option<String>,
) -> Result<String> {
    use crate::boot::firmware_policy;
    require_issuer_host()?;
    ensure!(
        std::env::var(PROMOTE_FW_GATE_ENV).ok().as_deref() == Some(PROMOTE_FW_GATE_VALUE),
        "Firmware policy promotion requires explicit gate {PROMOTE_FW_GATE_ENV}={PROMOTE_FW_GATE_VALUE}"
    );
    let now_epoch_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("System clock precedes Unix epoch")?
        .as_secs();
    let result = firmware_policy::promote_firmware_policy_on_disk(
        policy_path,
        Path::new(firmware_policy::DEFAULT_DMI_DIR),
        new_version,
        now_epoch_secs,
        source,
        firmware_policy::POLICY_PROMOTE_MIN_INTERVAL_SECS,
        dbx_sha256,
        tpm_version,
        true,
    )?;
    Ok(serde_json::to_string(&result)?)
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
        interface_types::{algorithm::HashingAlgorithm, reserved_handles::Hierarchy},
        structures::{HashScheme, RsaExponent, RsaScheme},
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
    persist_created_primary(tpm, storage, handle, file_name, created)
}

#[cfg(any(
    debug_assertions,
    feature = "physical-fixture",
    feature = "production-issuer"
))]
pub(super) fn persist_created_primary(
    tpm: &mut NativeTpm,
    storage: &Storage,
    handle: u32,
    file_name: &str,
    created: tss_esapi::structures::CreatePrimaryKeyResult,
) -> Result<Public> {
    use tss_esapi::{
        handles::PersistentTpmHandle, interface_types::data_handles::Persistent,
        structures::PublicBuffer, traits::Marshall,
    };
    let public = created.out_public.clone();
    let result = (|| {
        let mut persisted = tpm.context.execute_with_nullauth_session(|ctx| {
            ctx.evict_control(
                tss_esapi::interface_types::reserved_handles::Provision::Owner,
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

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryOrigin {
    intent_sha256: Hash,
    origin_witness: Hash,
    current_witness: Hash,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_origin: Option<RetryOrigin>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_origin: Option<Box<RetryOrigin>>,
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

/// Inspect the protected issuer enrollment + idle ledger and cross-check
/// against live TPM anchor and witness NV values.
pub fn read_idle_issuer_snapshot(
    issuer_directory: &Path,
    tpm: &mut NativeTpm,
) -> Result<IssuerLedgerSnapshot> {
    let storage = Storage::acquire_protected(issuer_directory)?;
    read_idle_issuer_snapshot_from_storage(&storage, tpm)
}

#[cfg(any(
    all(feature = "disposable-issuer", not(feature = "production-issuer")),
    all(feature = "production-issuer", not(feature = "disposable-issuer"))
))]
#[allow(dead_code)]
pub(crate) fn with_recovery_issuer_snapshot<T>(
    issuer_directory: &Path,
    authorities: &RolloutAuthorities,
    tpm: &mut NativeTpm,
    stage: impl FnOnce(&IssuerLedgerSnapshot, &mut NativeTpm) -> Result<T>,
) -> Result<T> {
    require_issuer_host()?;
    let storage = Storage::acquire_protected(issuer_directory)?;
    let (enrollment, _) = load::<Enrollment>(&storage, ENROLLMENT)?;
    ensure!(
        enrollment.authorities == *authorities,
        "Recovery bundle authorities differ from the issuer enrollment"
    );
    let snapshot = read_idle_issuer_snapshot_from_storage(&storage, tpm)?;
    stage(&snapshot, tpm)
}

fn read_idle_issuer_snapshot_from_storage(
    storage: &Storage,
    tpm: &mut NativeTpm,
) -> Result<IssuerLedgerSnapshot> {
    let (enrollment, fingerprint) = load::<Enrollment>(storage, ENROLLMENT)?;
    enrollment.authorities.validate()?;
    enrollment.witness_policy.validate()?;
    let (ledger, _) = load::<Ledger>(storage, LEDGER)?;
    ensure_ledger_accounting(&ledger)?;
    let observed_anchor = tpm.read_rollout_anchor(&enrollment.anchor)?;
    let observed_witness = tpm.read_rollout_anchor(&enrollment.witness)?;
    match ledger {
        Ledger::Idle {
            generation,
            anchor,
            witness,
            enrollment: ledger_enrollment,
            nv_debits,
            retry_origin,
        } => {
            ensure!(
                fingerprint == ledger_enrollment
                    && anchor == observed_anchor
                    && witness == observed_witness,
                "Issuer ledger does not match live anchor and witness"
            );
            let (budget_cap, _) = load_effective_budget(storage, fingerprint, nv_debits)?;
            Ok(IssuerLedgerSnapshot {
                generation,
                anchor,
                witness,
                enrollment_fingerprint: fingerprint,
                witness_index: enrollment.witness.index,
                witness_auth_policy: enrollment.witness.authorization_policy,
                witness_name: enrollment.witness.active_name()?,
                nv_debits,
                nv_budget_cap: budget_cap,
                retry_origin_witness: retry_origin
                    .map(|r| (r.intent_sha256, r.origin_witness, r.current_witness)),
            })
        }
        Ledger::Pending { .. } => {
            anyhow::bail!("Issuer ledger has a pending attempt; recover pending state first")
        }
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
                            retry_origin: None,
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
                    let next_retry_origin = attempt.retry_origin.map(|origin| RetryOrigin {
                        current_witness: observed_witness.value,
                        ..origin
                    });
                    persist(
                        &storage,
                        &Ledger::Idle {
                            generation: idle_generation_after_recovery(attempt.generation, false)?,
                            anchor: observed_anchor,
                            witness: observed_witness,
                            enrollment: fingerprint,
                            nv_debits: attempt.nv_debits,
                            retry_origin: next_retry_origin.map(Box::new),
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
/// InsydeH2O firmware namespace observed on Lenovo 83UR / IdeaPad
/// systems (starting with BIOS TTCN19WW). This GUID is NOT a UEFI
/// specification GUID; it is accepted only when bound to the
/// monotonically-gated firmware identity policy
/// (`/etc/omafaze-disk/firmware-policy.json`, defaulting to exact
/// Lenovo 83UR/TTCN19WW when absent), never generally.
#[cfg(feature = "production-issuer")]
const INSYDE_VARIABLE_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// The Insyde variable namespace is trusted only when the live DMI
/// identity satisfies the versioned, monotonically-gated firmware
/// policy. Any other host or unpromoted/downgraded BIOS must expose
/// SecureBoot / SetupMode under the canonical UEFI GUID.
#[cfg(feature = "production-issuer")]
fn insyde_namespace_trusted() -> bool {
    crate::boot::firmware_policy::is_live_insyde_dmi_trusted()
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
            retry_origin: None,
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
const STORAGE_INTENT: &str = "production-storage-intent.json";
#[cfg(feature = "production-issuer")]
const STORAGE_PUBLIC: &str = "storage-public.bin";

#[cfg(feature = "production-issuer")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageIntent {
    handle: u32,
    name: Option<Sha256Name>,
}

/// Create (or adopt) the production storage parent: a restricted
/// decryption RSA-2048 persistent primary under the owner
/// hierarchy, used solely as the parent for sealed enrollment
/// objects. Signing keys cannot parent Create (TPM_RC_TYPE);
/// the guest-proven model uses a dedicated storage primary.
/// Explicitly gated (same production provision gate); collision
/// with a mismatched existing key Name is a hard refusal.
#[cfg(feature = "production-issuer")]
pub fn create_production_storage_parent(
    issuer_directory: &Path,
    handle: u32,
) -> Result<Sha256Name> {
    use sha2::Digest as _;
    use tss_esapi::{
        interface_types::{
            algorithm::SymmetricMode,
            key_bits::{AesKeyBits, RsaKeyBits},
            reserved_handles::Hierarchy,
        },
        structures::SymmetricDefinitionObject,
        structures::{PublicBuffer, RsaExponent},
        traits::Marshall as _,
        utils::create_restricted_decryption_rsa_public,
    };
    require_production_gate()?;
    require_issuer_host()?;
    ensure!(
        (0x8100_0000..=0x81ff_ffff).contains(&handle),
        "Invalid production storage parent handle"
    );
    let storage = Storage::acquire_protected(issuer_directory)?;
    let mut intent: StorageIntent = match storage.read_with_limit(STORAGE_INTENT, MAX_RECORD)? {
        Some(bytes) => {
            let intent: StorageIntent = serde_json::from_slice(&bytes)?;
            ensure!(
                intent.handle == handle,
                "Storage intent handle differs from requested handle; refusing"
            );
            intent
        }
        None => {
            let intent = StorageIntent { handle, name: None };
            storage.publish(STORAGE_INTENT, &serde_json::to_vec(&intent)?)?;
            intent
        }
    };
    let mut tpm = connect_issuer_tpm()?;
    if let Some((public, name)) = persistent_public_and_name(&mut tpm, handle)? {
        // Adoption is only valid for a restricted-decryption storage
        // key: a signing/decrypt-free collision (e.g. a stray signer
        // at this handle) must refuse, never be adopted as parent.
        let attrs = public.object_attributes();
        ensure!(
            attrs.restricted() && attrs.decrypt() && !attrs.sign_encrypt(),
            "Existing key at storage handle {handle:#010x} is not a restricted-decryption storage key (collision); refusing"
        );
        if let Some(expected) = intent.name {
            ensure!(
                name == expected,
                "Existing storage parent at {handle:#010x} has unexpected Name (collision); expected {} got {}; refusing",
                hex::encode(&expected.bytes()[2..]),
                hex::encode(&name.bytes()[2..])
            );
        }
        let bytes = PublicBuffer::try_from(public)?.marshall()?;
        match storage.read_with_limit(STORAGE_PUBLIC, MAX_RECORD)? {
            Some(existing) => {
                ensure!(
                    existing == bytes,
                    "Stored storage public mismatch; refusing"
                );
            }
            None => {
                storage.publish(STORAGE_PUBLIC, &bytes)?;
            }
        }
        if intent.name.is_none() {
            intent.name = Some(name);
            storage.publish(STORAGE_INTENT, &serde_json::to_vec(&intent)?)?;
        }
        return Ok(name);
    }
    ensure!(
        intent.name.is_none(),
        "Storage intent records a Name but the persistent handle is absent; refusing (possible eviction/tamper)"
    );
    ensure!(
        storage
            .read_with_limit(STORAGE_PUBLIC, MAX_RECORD)?
            .is_none()
            && !storage.has_pending_publication(STORAGE_PUBLIC, MAX_RECORD)?,
        "Storage public record exists but TPM handle is free; inconsistent storage, refusing"
    );
    let template = create_restricted_decryption_rsa_public(
        SymmetricDefinitionObject::Aes {
            key_bits: AesKeyBits::Aes128,
            mode: SymmetricMode::Cfb,
        },
        RsaKeyBits::Rsa2048,
        RsaExponent::default(),
    )?;
    let created = tpm.context.execute_with_nullauth_session(|ctx| {
        ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
    })?;
    let public = persist_created_primary(&mut tpm, &storage, handle, STORAGE_PUBLIC, created)?;
    let name =
        crate::policy::tuple::Sha256Name::from_digest(Sha256::digest(public.marshall()?).into());
    intent.name = Some(name);
    storage.publish(STORAGE_INTENT, &serde_json::to_vec(&intent)?)?;
    Ok(name)
}

#[cfg(feature = "production-issuer")]
fn load_storage_parent(
    tpm: &mut NativeTpm,
    storage: &Storage,
) -> Result<(u32, crate::policy::tuple::Sha256Name)> {
    let intent: StorageIntent = serde_json::from_slice(
        &storage
            .read_with_limit(STORAGE_INTENT, MAX_RECORD)?
            .context("Production storage parent intent missing; create it before enrollment")?,
    )?;
    let name = intent
        .name
        .context("Storage intent has no recorded Name; refusing enrollment")?;
    let (_public, live_name) = persistent_public_and_name(tpm, intent.handle)?
        .context("Storage parent persistent key missing at recorded handle")?;
    ensure!(
        live_name == name,
        "Live storage parent Name does not match recorded intent"
    );
    Ok((intent.handle, name))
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
                ensure!(
                    total <= ISSUER_WRITE_BUDGET,
                    "Production NV write budget exhausted during genesis provisioning"
                );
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
            retry_origin: None,
        },
    )?;
    intent.complete = true;
    storage.publish(PROVISION_INTENT, &serde_json::to_vec(&intent)?)?;
    Ok("provisioned".to_owned())
}

#[cfg(feature = "production-issuer")]
const ENROLL_GATE_ENV: &str = "OMAFAZE_PRODUCTION_ENROLL";
#[cfg(feature = "production-issuer")]
const ENROLL_GATE_VALUE: &str = "YES-ENROLL-PRODUCTION-ISSUER";
#[cfg(feature = "production-issuer")]
const ENROLL_INTENT: &str = "production-enroll-intent.json";
#[cfg(feature = "production-issuer")]
const ENROLL_SLOT_KEY: &str = "enrollment-slot.key";

#[cfg(feature = "production-issuer")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollIntent {
    luks_device: String,
    slot: u32,
    root_uuid: Vec<u8>,
    approval_digest: Vec<u8>,
    stage: String,
}

#[cfg(feature = "production-issuer")]
pub struct EnrollParams {
    pub luks_device: PathBuf,
    pub slot: u32,
    pub recovery_passphrase_file: PathBuf,
    pub approval_pub_file: PathBuf,
    pub out_dir: PathBuf,
}

#[cfg(feature = "production-issuer")]
fn run_cryptsetup(args: &[&str]) -> Result<String> {
    let output = std::process::Command::new("cryptsetup")
        .args(args)
        .output()
        .context("Spawning cryptsetup failed")?;
    ensure!(
        output.status.success(),
        "cryptsetup {:?} failed: {}",
        args.first().copied().unwrap_or(""),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(feature = "production-issuer")]
fn luks_uuid_of(device: &Path) -> Result<[u8; 16]> {
    let text = run_cryptsetup(&["luksUUID", &device.display().to_string()])?;
    let cleaned: String = text.trim().to_string();
    let hexpart: String = cleaned.chars().filter(|c| *c != '-').collect();
    ensure!(
        hexpart.len() == 32,
        "Unexpected LUKS UUID format: {cleaned}"
    );
    let bytes = (0..32)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hexpart[i..i + 2], 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .map_err(|_| anyhow::anyhow!("LUKS UUID is not hex: {cleaned}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("LUKS UUID is not 16 bytes"))
}

#[cfg(feature = "production-issuer")]
fn luks_keyslots(device: &Path) -> Result<std::collections::BTreeSet<u32>> {
    let text = run_cryptsetup(&[
        "luksDump",
        "--dump-json-metadata",
        &device.display().to_string(),
    ])?;
    let parsed: serde_json::Value = serde_json::from_str(&text)?;
    let mut slots = std::collections::BTreeSet::new();
    if let Some(obj) = parsed.get("keyslots").and_then(|v| v.as_object()) {
        for key in obj.keys() {
            if let Ok(n) = key.parse::<u32>() {
                slots.insert(n);
            }
        }
    }
    Ok(slots)
}

#[cfg(feature = "production-issuer")]
fn luks_test_passphrase(device: &Path, slot: u32, key_file: &Path) -> Result<()> {
    run_cryptsetup(&[
        "open",
        "--test-passphrase",
        "--key-slot",
        &slot.to_string(),
        "--key-file",
        &key_file.display().to_string(),
        &device.display().to_string(),
        "omafaze-enroll-test",
    ])?;
    Ok(())
}

/// Create the production LUKS enrollment: a policy-sealed slot
/// passphrase under the writer parent, plus LUKS slot addition.
/// Durable intent stages (key_generated -> sealed_created ->
/// slot_added -> complete) make every boundary resumable without
/// duplicate genesis-like extends or slot regeneration. The slot
/// passphrase exists only transiently in protected issuer storage
/// and is shredded after completion; it is never logged.
#[cfg(feature = "production-issuer")]
pub fn enroll_production(issuer_directory: &Path, params: &EnrollParams) -> Result<String> {
    use crate::policy::tuple::{canonical_unseal_policy_ref, unseal_policy};
    use std::io::Write as _;
    use tss_esapi::{
        attributes::ObjectAttributesBuilder,
        handles::{KeyHandle, PersistentTpmHandle, TpmHandle},
        interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm},
        structures::{
            Digest, KeyedHashScheme, PublicBuffer, PublicBuilder, PublicKeyedHashParameters,
            SensitiveData,
        },
        traits::Marshall as _,
    };

    ensure!(
        std::env::var(ENROLL_GATE_ENV).as_deref() == Ok(ENROLL_GATE_VALUE),
        "Production enrollment requires explicit authorization gate {ENROLL_GATE_VALUE} via {ENROLL_GATE_ENV}"
    );
    require_issuer_host()?;
    require_backup_drill()?;
    ensure!(
        params.slot >= 1 && params.slot <= 31,
        "Invalid LUKS enrollment slot {}",
        params.slot
    );
    ensure!(
        params.luks_device.is_absolute() && params.slot != 0,
        "Enrollment slot 0 is the preserved recovery slot and is never modified"
    );
    ensure!(
        params.recovery_passphrase_file.is_file(),
        "Recovery passphrase file missing: {}",
        params.recovery_passphrase_file.display()
    );

    let storage = Storage::acquire_protected(issuer_directory)?;
    let (enrollment, _fp) = load::<Enrollment>(&storage, ENROLLMENT)?;
    enrollment.authorities.validate()?;
    let canonical_ref = canonical_unseal_policy_ref();
    ensure!(
        enrollment.authorities.unseal_policy_ref == canonical_ref,
        "Enrolled unseal policy ref is not the canonical production derivation; refusing"
    );

    // Approval signer: parse the operator-held public key and bind
    // its independently derived Name digest to the enrollment.
    let approval_blob = std::fs::read(&params.approval_pub_file).with_context(|| {
        format!(
            "Reading approval signer pub {}",
            params.approval_pub_file.display()
        )
    })?;
    let approval_public = crate::tpm::native::parse_sized_public(&approval_blob)?;
    let approval_digest: Hash = Sha256::digest(approval_public.marshall()?).into();
    let approval_name = crate::policy::tuple::Sha256Name::from_digest(approval_digest);
    ensure!(
        approval_name == enrollment.authorities.approval_signer,
        "Approval signer Name does not match enrollment authorities"
    );

    let root_uuid = luks_uuid_of(&params.luks_device)?;

    let mut intent: EnrollIntent = match storage.read_with_limit(ENROLL_INTENT, MAX_RECORD)? {
        Some(bytes) => {
            let intent: EnrollIntent = serde_json::from_slice(&bytes)?;
            ensure!(
                intent.luks_device == params.luks_device.display().to_string()
                    && intent.slot == params.slot
                    && intent.root_uuid == root_uuid.to_vec()
                    && intent.approval_digest == approval_digest.to_vec(),
                "Enroll intent differs from requested enrollment; refusing"
            );
            intent
        }
        None => {
            let intent = EnrollIntent {
                luks_device: params.luks_device.display().to_string(),
                slot: params.slot,
                root_uuid: root_uuid.to_vec(),
                approval_digest: approval_digest.to_vec(),
                stage: "started".to_owned(),
            };
            storage.publish(ENROLL_INTENT, &serde_json::to_vec(&intent)?)?;
            intent
        }
    };
    let stage_rank = |s: &str| match s {
        "started" => 0,
        "key_generated" => 1,
        "sealed_created" => 2,
        "slot_added" => 3,
        "complete" => 4,
        _ => u8::MAX,
    };
    ensure!(
        stage_rank(&intent.stage) != u8::MAX,
        "Unknown enroll intent stage {}",
        intent.stage
    );

    let mut tpm = connect_issuer_tpm()?;
    let (storage_handle, storage_name) = load_storage_parent(&mut tpm, &storage)?;
    // Verify live writer/delete against enrollment (no mutation).
    let (_writer_public, writer_name) =
        persistent_public_and_name(&mut tpm, enrollment.writer_handle)?
            .context("Production writer key missing at enrolled handle; refusing enrollment")?;
    ensure!(
        writer_name == enrollment.authorities.anchor_policy.writer_signer,
        "Live writer Name does not match enrollment"
    );

    let slot_key_path = issuer_directory.join(ENROLL_SLOT_KEY);
    let sealed_pub_path = params.out_dir.join("sealed.pub");
    let sealed_priv_path = params.out_dir.join("sealed.priv");

    // Stage: slot key generation (TPM RNG, persisted before use).
    if stage_rank(&intent.stage) < 1 {
        let random = tpm
            .context
            .execute_without_session(|ctx| ctx.get_random(32))?;
        ensure!(random.len() == 32, "TPM returned short random for slot key");
        storage.publish(ENROLL_SLOT_KEY, random.as_ref())?;
        intent.stage = "key_generated".to_owned();
        storage.publish(ENROLL_INTENT, &serde_json::to_vec(&intent)?)?;
    }
    // The slot key is only needed through the slot_added stage;
    // at/after slot_added it may already have been shredded.
    let slot_key: Vec<u8> = if stage_rank(&intent.stage) < 3 {
        let key = storage
            .read_with_limit(ENROLL_SLOT_KEY, MAX_RECORD)?
            .context(
                "Enrollment slot key missing after key_generated stage; refusing to regenerate",
            )?;
        ensure!(key.len() == 32, "Enrollment slot key has unexpected length");
        key
    } else {
        Vec::new()
    };

    // Stage: sealed object creation under the writer parent.
    if stage_rank(&intent.stage) < 2 {
        let sealed_ok = sealed_pub_path.is_file() && sealed_priv_path.is_file();
        if sealed_ok {
            // Adopt pre-existing outputs: same Name derivation check
            // is performed by verify_sealed_enrollment below at
            // final verification time; creation is skipped only
            // when both files are present and loadable.
            let pub_bytes = std::fs::read(&sealed_pub_path)?;
            let priv_bytes = std::fs::read(&sealed_priv_path)?;
            let pub_parsed = crate::tpm::native::parse_sized_public(&pub_bytes)?;
            let policy_ok =
                pub_parsed.auth_policy().as_ref() == unseal_policy(approval_name, canonical_ref);
            if !policy_ok {
                anyhow::bail!(
                    "Pre-existing sealed.pub has unexpected authPolicy; refusing to adopt"
                );
            }
            let _ = priv_bytes;
        } else {
            // Guest-proven sealed template: fixedTPM|fixedParent only.
            // sensitiveDataOrigin must stay CLEAR (the sensitive is
            // caller-supplied slot key material, not TPM-generated),
            // otherwise Create fails RC_ATTRIBUTES on inPublic.
            let attrs = ObjectAttributesBuilder::new()
                .with_fixed_tpm(true)
                .with_fixed_parent(true)
                .with_sensitive_data_origin(false)
                .with_user_with_auth(false)
                .with_sign_encrypt(false)
                .with_restricted(false)
                .with_decrypt(false)
                .build()?;
            let auth_policy = unseal_policy(approval_name, canonical_ref);
            let template = PublicBuilder::new()
                .with_public_algorithm(PublicAlgorithm::KeyedHash)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
                .with_object_attributes(attrs)
                .with_auth_policy(Digest::from_bytes(&auth_policy)?)
                .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
                .with_keyed_hash_unique_identifier(Digest::default())
                .build()?;
            std::fs::create_dir_all(&params.out_dir)?;
            let mut parent = tpm.context.execute_without_session(|ctx| {
                ctx.tr_from_tpm_public(TpmHandle::Persistent(PersistentTpmHandle::new(
                    storage_handle,
                )?))
            })?;
            let created = tpm.context.execute_with_nullauth_session(|ctx| {
                ctx.create(
                    KeyHandle::from(parent),
                    template,
                    None,
                    Some(SensitiveData::try_from(slot_key.clone())?),
                    None,
                    None,
                )
            });
            let created = match created {
                Ok(v) => v,
                Err(e) => {
                    let _ = tpm.context.tr_close(&mut parent);
                    return Err(anyhow::Error::new(e));
                }
            };
            let _ = tpm.context.tr_close(&mut parent);
            ensure!(
                created.out_public.auth_policy().as_ref() == auth_policy,
                "Created sealed object authPolicy mismatch"
            );
            let pub_blob = PublicBuffer::try_from(created.out_public)?.marshall()?;
            let priv_blob = created.out_private.marshall()?;
            for (path, bytes) in [
                (&sealed_pub_path, &pub_blob),
                (&sealed_priv_path, &priv_blob),
            ] {
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    opts.mode(0o600);
                }
                let mut f = opts.open(path)?;
                f.write_all(bytes)?;
                f.sync_all()?;
            }
        }
        intent.stage = "sealed_created".to_owned();
        storage.publish(ENROLL_INTENT, &serde_json::to_vec(&intent)?)?;
    }

    // Stage: LUKS slot addition (idempotent via test-unlock probe).
    if stage_rank(&intent.stage) < 3 {
        let slots = luks_keyslots(&params.luks_device)?;
        if slots.contains(&params.slot) {
            luks_test_passphrase(&params.luks_device, params.slot, &slot_key_path)
                .context("Enrollment slot already occupied by a different key; refusing")?;
        } else {
            run_cryptsetup(&[
                "luksAddKey",
                "--batch-mode",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
                "--key-file",
                &params.recovery_passphrase_file.display().to_string(),
                "--new-key-slot",
                &params.slot.to_string(),
                &params.luks_device.display().to_string(),
                &slot_key_path.display().to_string(),
            ])?;
            luks_test_passphrase(&params.luks_device, params.slot, &slot_key_path)
                .context("New LUKS slot failed test-unlock after addition")?;
        }
        intent.stage = "slot_added".to_owned();
        storage.publish(ENROLL_INTENT, &serde_json::to_vec(&intent)?)?;
    }

    // Verify the sealed object loads under the storage parent
    // before recording completion (catches phantom creates).
    if stage_rank(&intent.stage) < 4 {
        let sealed_pub_bytes =
            std::fs::read(&sealed_pub_path).context("sealed.pub missing at verification stage")?;
        let sealed_priv_bytes = std::fs::read(&sealed_priv_path)
            .context("sealed.priv missing at verification stage")?;
        let sealed_public = super::parse_sized_public(&sealed_pub_bytes)?;
        let sealed_private_body = sealed_priv_bytes
            .get(2..)
            .context("sealed.priv truncated")?;
        tpm.verify_sealed_enrollment(
            storage_handle,
            storage_name,
            &sealed_public,
            sealed_private_body,
        )?;
    }

    // Stage: embedded enrollment record + complete.
    if stage_rank(&intent.stage) < 4 {
        let embedded = crate::boot::approval::EmbeddedEnrollment {
            schema_version: 1,
            nv_index: enrollment.anchor.index,
            nv_auth_policy: enrollment.anchor.authorization_policy,
            parent_handle: storage_handle,
            parent_name: storage_name,
            signer_name: approval_name,
            policy_ref: canonical_ref,
            device: params.luks_device.clone(),
            root_uuid,
        };
        embedded.validate()?;
        std::fs::create_dir_all(&params.out_dir)?;
        let write600 = |path: &Path, bytes: &[u8]| -> Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut f = opts.open(path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            Ok(())
        };
        write600(
            &params.out_dir.join("enrollment.json"),
            &serde_json::to_vec(&embedded)?,
        )?;
        write600(&params.out_dir.join("signer.pub"), &approval_blob)?;
        intent.stage = "complete".to_owned();
        storage.publish(ENROLL_INTENT, &serde_json::to_vec(&intent)?)?;
    }

    // Shred the transient slot key now that enrollment is complete
    // and the sealed object is the sole carrier.
    if slot_key_path.is_file() {
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&slot_key_path)?;
            f.write_all(&vec![0u8; slot_key.len()])?;
            f.sync_all()?;
        }
        std::fs::remove_file(&slot_key_path)?;
    }
    Ok(format!(
        "slot={} uuid={}",
        params.slot,
        hex::encode(root_uuid)
    ))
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
    let (previous_generation, previous_debits, previous_retry_origin) = match ledger {
        Ledger::Idle {
            generation,
            anchor,
            witness,
            enrollment,
            nv_debits,
            retry_origin,
        } => {
            ensure!(
                fingerprint == enrollment
                    && anchor == observed_anchor
                    && witness == observed_witness,
                "Issuer ledger does not match live anchor and witness"
            );
            (generation, nv_debits, retry_origin)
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
                    retry_origin: None,
                },
            )?;
            return Ok(IssuerOutcome::Reconciled(observed_anchor));
        }
    };
    let (budget_cap, _) = load_effective_budget(&storage, fingerprint, previous_debits)?;
    let issuer_snapshot = IssuerLedgerSnapshot {
        generation: previous_generation,
        anchor: observed_anchor,
        witness: observed_witness,
        enrollment_fingerprint: fingerprint,
        witness_index: enrollment.witness.index,
        witness_auth_policy: enrollment.witness.authorization_policy,
        witness_name: enrollment.witness.active_name()?,
        nv_debits: previous_debits,
        nv_budget_cap: budget_cap,
        retry_origin_witness: previous_retry_origin
            .map(|r| (r.intent_sha256, r.origin_witness, r.current_witness)),
    };
    with_issuer_preparation_for_issuer(
        paths,
        Some(&issuer_snapshot),
        &mut tpm,
        publisher,
        plan,
        &enrollment.anchor,
        &enrollment.authorities,
        |tpm, preparation, request, pre_nv_recheck, recovery_witness| {
            ensure!(
                preparation.predecessor == observed_anchor
                    && tpm.read_rollout_anchor(&enrollment.witness)? == observed_witness,
                "Issuer observations changed during preparation"
            );
            // Debited before the witness extend below and persisted in
            // the Pending ledger; never refunded on interruption/retry.
            let reserved_debits = reserve_attempt_debits_with_cap(previous_debits, budget_cap)?;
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
                retry_origin: recovery_witness.map(|origin_witness| RetryOrigin {
                    intent_sha256: plan.intent_sha256,
                    origin_witness,
                    current_witness: observed_witness.value,
                }),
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
            // Placeholder: extend_with_enrolled_writer_guarded recomputes the
            // exact write-approval signature internally for this request.
            let signature = request.write_policy_signature.clone();
            pre_nv_recheck("before-witness-extend")?;
            #[cfg(all(
                feature = "fault-injection",
                feature = "disposable-issuer",
                not(feature = "production-issuer"),
                debug_assertions
            ))]
            crate::transaction::tuple_repository::rollout_fault_point(
                "qualification-before-witness",
            );
            let witness_outcome = tpm.extend_with_enrolled_writer_guarded(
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
                &mut |cp: &str| {
                    #[cfg(all(
                        feature = "fault-injection",
                        feature = "disposable-issuer",
                        not(feature = "production-issuer"),
                        debug_assertions
                    ))]
                    if cp == "qualification-before-writer-flush" {
                        return Ok(());
                    }
                    pre_nv_recheck(cp)
                },
            )?;
            ensure!(
                witness_outcome == ExtendOutcome::Extended(expected_witness)
                    && tpm.context.read_clock()?.clock_info().reset_count() == attempt.reset_count,
                "Witness advancement or TPM epoch is uncertain"
            );
            crate::transaction::tuple_repository::rollout_fault_point(
                "issuer-after-witness-extend",
            );
            let outcome = tpm.extend_with_enrolled_writer_guarded(
                request,
                enrollment.writer_handle,
                &mut |cp: &str| {
                    #[cfg(all(
                        feature = "fault-injection",
                        feature = "disposable-issuer",
                        not(feature = "production-issuer"),
                        debug_assertions
                    ))]
                    if cp == "qualification-before-writer-flush" {
                        crate::transaction::tuple_repository::rollout_fault_point(
                            "qualification-before-anchor-session-retirement",
                        );
                        return Ok(());
                    }
                    pre_nv_recheck(cp)
                },
            )?;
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
                    retry_origin: None,
                },
            )?;
            pre_nv_recheck("after-nv-response")?;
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
            retry_origin: None,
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

        // Cancellation attempts bind phase="cancel" into the witness commitment
        // and classify identical interrupted-epoch vs committed rules without dropping debits.
        attempt.phase = "cancel".to_owned();
        let cancel_witness = attempt.witness_after()?;
        assert_ne!(cancel_witness, expected_witness);
        assert_eq!(
            attempt.classify(pred, attempt.witness_before, attempt.reset_count)?,
            RecoveryAction::Refuse
        );
        assert_eq!(
            attempt.classify(pred, cancel_witness, attempt.reset_count + 1)?,
            RecoveryAction::ResetForRetry
        );
        assert_eq!(
            attempt.classify(succ, cancel_witness, attempt.reset_count)?,
            RecoveryAction::ReconcileCommitted
        );
        assert_eq!(
            idle_generation_after_recovery(attempt.generation, false)?,
            attempt.generation - 1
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
        // The disposable and production executors use the same cap.
        assert_eq!(reserve_attempt_debits(2).unwrap(), 4);
        assert_eq!(reserve_attempt_debits(198).unwrap(), 200);
        assert!(reserve_attempt_debits(199).is_err());
        assert!(reserve_attempt_debits(200).is_err());
    }

    #[test]
    fn repeated_predecessor_interruptions_accumulate_debits() {
        // Each interrupted attempt reserves 2 before submitting and the
        // reservation survives ResetForRetry, even though the anchor
        // generation's *value* does not advance on the TPM.
        let mut debits = 2u64; // genesis
        for expected in [4u64, 6, 8, 10] {
            debits = reserve_attempt_debits(debits).unwrap();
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
            retry_origin: None,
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
                retry_origin: None,
            }),
        };
        // generation 3 requires at least 8 debits; 7 undercounts.
        assert!(ensure_ledger_accounting(&pending).is_err());
    }

    #[test]
    fn retry_origin_serialization_is_backward_compatible_and_survives_witness_resets() {
        let legacy_idle = Ledger::Idle {
            generation: 4,
            anchor: Anchor {
                name: Sha256Name::from_digest([1; 32]),
                value: [2; 32],
            },
            witness: Anchor {
                name: Sha256Name::from_digest([3; 32]),
                value: [4; 32],
            },
            enrollment: [5; 32],
            nv_debits: 10,
            retry_origin: None,
        };
        let encoded_legacy = serde_json::to_value(&legacy_idle).unwrap();
        assert!(
            encoded_legacy.get("retry_origin").is_none(),
            "Absent retry_origin must omit JSON key to preserve pre-M4 ledger compatibility"
        );
        let decoded_legacy: Ledger =
            serde_json::from_slice(&serde_json::to_vec(&legacy_idle).unwrap()).unwrap();
        assert_eq!(
            serde_json::to_value(&decoded_legacy).unwrap(),
            encoded_legacy
        );

        let origin = RetryOrigin {
            intent_sha256: [0xaa; 32],
            origin_witness: [0xbb; 32],
            current_witness: [0xcc; 32],
        };
        let reset_idle = Ledger::Idle {
            generation: 4,
            anchor: Anchor {
                name: Sha256Name::from_digest([1; 32]),
                value: [2; 32],
            },
            witness: Anchor {
                name: Sha256Name::from_digest([3; 32]),
                value: [0xcc; 32],
            },
            enrollment: [5; 32],
            nv_debits: 12,
            retry_origin: Some(Box::new(origin)),
        };
        assert!(ensure_ledger_accounting(&reset_idle).is_ok());
        let expected_reset = serde_json::to_value(&reset_idle).unwrap();
        let decoded_reset: Ledger =
            serde_json::from_slice(&serde_json::to_vec(&reset_idle).unwrap()).unwrap();
        assert_eq!(
            serde_json::to_value(&decoded_reset).unwrap(),
            expected_reset
        );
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
                    write_policy_signature: Some(dummy_sig.clone()),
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
                retry_origin: None,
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
    /// Full-chain enrollment proof on a real (software) TPM:
    /// provision -> generate approval signer (external PEM) ->
    /// enroll (sealed object + LUKS slot 3) -> operator approvals
    /// -> early unseal -> LUKS test-unlock with the unsealed secret.
    /// Ignored by default: requires disposable swtpm via
    /// OMAFAZE_TEST_TCTI, cryptsetup + openssl binaries, and the
    /// isolated harness sandbox (uid 0 protected storage).
    #[cfg(all(feature = "production-issuer", feature = "initramfs", debug_assertions))]
    #[test]
    #[ignore = "requires disposable swtpm + cryptsetup + openssl (isolated harness)"]
    fn production_enrollment_seal_unseal_swtpm() -> Result<()> {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        use tss_esapi::structures::Private;

        let Ok(tcti) = std::env::var("OMAFAZE_TEST_TCTI") else {
            return Ok(());
        };
        let _ = tcti;
        let base = tempfile::tempdir()?;
        let issuer_dir = base.path().join("issuer");
        let drill_dir = base.path().join("drill");
        let out_dir = base.path().join("enrollment-out");
        std::fs::create_dir_all(&issuer_dir)?;
        std::fs::create_dir_all(&drill_dir)?;
        std::fs::create_dir_all(&out_dir)?;
        {
            use std::os::unix::fs::PermissionsExt as _;
            for d in [&issuer_dir, &drill_dir] {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        std::fs::write(
            drill_dir.join("manifest.txt"),
            "structure_match=yes\ndrill_attested=yes\n",
        )?;
        // SAFETY: ignored test run single-threaded in the harness sandbox.
        unsafe {
            std::env::set_var(PRODUCTION_PROVISION_ENV, PRODUCTION_PROVISION_VALUE);
            std::env::set_var(ENROLL_GATE_ENV, ENROLL_GATE_VALUE);
            std::env::set_var("GATE7_BACKUP_VERIFIED_DIR", &drill_dir);
            std::env::set_var(
                "OMAFAZE_ISOLATED_PRODUCTION_TEST",
                "YES-ISOLATED-PRODUCTION-TEST",
            );
        }

        let run = |prog: &str, args: &[&str], stdin: Option<&[u8]>| -> Result<Vec<u8>> {
            let mut cmd = Command::new(prog);
            cmd.args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn()?;
            if let Some(data) = stdin {
                child.stdin.take().unwrap().write_all(data)?;
            }
            let out = child.wait_with_output()?;
            ensure!(
                out.status.success(),
                "{prog} {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            Ok(out.stdout)
        };

        // Approval signer (external PEM) + TPMT_PUBLIC via the repo tool.
        let approval_dir = base.path().join("issuer-approval");
        let approval_pem = approval_dir.join("signer.pem");
        let approval_pub = approval_dir.join("approval-signer.pub");
        std::fs::create_dir_all(&approval_dir)?;
        let repo_root =
            std::env::var("G3_REPO_ROOT").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").to_owned());
        let tool = format!("{repo_root}/scripts/g2-approval-signer.py");
        let gen_out = run(
            "python3",
            &[
                "python3",
                &tool,
                "generate",
                "--pem",
                approval_pem.to_str().unwrap(),
                "--pub",
                approval_pub.to_str().unwrap(),
            ][1..],
            None,
        )?;
        let gen_text = String::from_utf8_lossy(&gen_out);
        let approval_digest_hex = gen_text
            .lines()
            .find_map(|l| l.strip_prefix("name_digest_hex="))
            .context("approval tool did not print name_digest_hex")?
            .to_owned();
        let approval_digest: Hash = (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(&approval_digest_hex[i..i + 2], 16))
            .collect::<std::result::Result<Vec<u8>, _>>()?
            .try_into()
            .map_err(|_| anyhow::anyhow!("approval digest length"))?;
        let approval_name = crate::policy::tuple::Sha256Name::from_digest(approval_digest);

        // Provision production issuer (handles 0x81000161/162 here to
        // stay independent of the debits regression allocation).
        let (writer_name, delete_name) =
            create_production_signer_keys(&issuer_dir, 0x8100_0161, 0x8100_0162)?;
        let canonical_ref = crate::policy::tuple::canonical_unseal_policy_ref();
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
        let template = serde_json::json!({
            "anchor_index": 22020449u32,
            "witness_index": 22020450u32,
            "writer_handle": 2164261217u32,
            "delete_handle": 2164261218u32,
            "witness_policy": policy(writer_name, delete_name, 0x61, 0x62, 0x63, 0x64),
            "authorities": {
                "schema_version": 1,
                "approval_signer": list(&approval_digest),
                "unseal_policy_ref": list(&canonical_ref),
                "anchor_policy": policy(writer_name, delete_name, 0x21, 0x22, 0x23, 0x24),
                "header_bytes": 16777216,
            },
        });
        let template_bytes = serde_json::to_vec(&template)?;
        assert_eq!(
            provision_production(&issuer_dir, &template_bytes)?,
            "provisioned"
        );
        // Collision: a signing key already at the storage handle must
        // be refused for adoption as storage parent.
        {
            let issuer2 = base.path().join("issuer-collision");
            std::fs::create_dir_all(&issuer2)?;
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&issuer2, std::fs::Permissions::from_mode(0o700))?;
            }
            let storage2 = Storage::acquire_protected(&issuer2)?;
            let mut tpm2 = connect_issuer_tpm()?;
            create_persistent_signer(
                &mut tpm2,
                &storage2,
                0x8100_0164,
                "collide-public.bin",
                tss_esapi::interface_types::key_bits::RsaKeyBits::Rsa2048,
            )?;
            drop(storage2);
            let refused = create_production_storage_parent(&issuer2, 0x8100_0164);
            assert!(
                refused.is_err(),
                "signing-key collision must refuse storage adoption"
            );
        }
        let storage_name = create_production_storage_parent(&issuer_dir, 0x8100_0163)?;
        let storage_handle: u32 = 0x8100_0163;
        {
            let mut tpm_chk = connect_issuer_tpm()?;
            let (pub_chk, name_chk) = persistent_public_and_name(&mut tpm_chk, storage_handle)?
                .context("storage parent missing after creation")?;
            assert_eq!(name_chk, storage_name);
            let attrs = pub_chk.object_attributes();
            assert!(
                attrs.restricted() && attrs.decrypt() && !attrs.sign_encrypt(),
                "storage parent template attrs mismatch: {attrs:?}"
            );
        }

        // Disposable LUKS volume with slot-0 recovery passphrase.
        let luks_file = std::env::var("G3_TEST_LUKS_DEVICE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| base.path().join("volume.img"));
        {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&luks_file)?;
            f.set_len(64 * 1024 * 1024)?;
        }
        let recovery_pass = base.path().join("recovery.pass");
        std::fs::write(&recovery_pass, b"recovery-test-passphrase")?;
        run(
            "cryptsetup",
            &[
                "luksFormat",
                "--batch-mode",
                "--type",
                "luks2",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
                "--key-file",
                recovery_pass.to_str().unwrap(),
                luks_file.to_str().unwrap(),
            ],
            None,
        )?;

        // Enroll: sealed object + LUKS slot 3.
        let summary = enroll_production(
            &issuer_dir,
            &EnrollParams {
                luks_device: luks_file.clone(),
                slot: 3,
                recovery_passphrase_file: recovery_pass.clone(),
                approval_pub_file: approval_pub.clone(),
                out_dir: out_dir.clone(),
            },
        )?;
        assert!(summary.contains("slot=3"), "{summary}");
        assert!(
            !issuer_dir.join(ENROLL_SLOT_KEY).exists(),
            "slot key must be shredded after completion"
        );
        let dump = run(
            "cryptsetup",
            &[
                "luksDump",
                "--dump-json-metadata",
                luks_file.to_str().unwrap(),
            ],
            None,
        )?;
        let dump_json: serde_json::Value = serde_json::from_slice(&dump)?;
        let slots: Vec<u32> = dump_json["keyslots"]
            .as_object()
            .unwrap()
            .keys()
            .filter_map(|k| k.parse().ok())
            .collect();
        assert!(slots.contains(&0) && slots.contains(&3), "slots: {slots:?}");
        let header_bytes: usize = {
            let off: u64 = dump_json["segments"]["0"]["offset"]
                .as_str()
                .unwrap()
                .parse()?;
            usize::try_from(off)?
        };

        // Approval signatures with the external approval PEM.
        let sign = |preimage: &[u8]| -> Result<tss_esapi::structures::Signature> {
            let raw = run(
                "openssl",
                &["dgst", "-sha256", "-sign", approval_pem.to_str().unwrap()],
                Some(preimage),
            )?;
            let mut framed = Vec::with_capacity(raw.len() + 6);
            framed.extend_from_slice(&0x0014u16.to_be_bytes());
            framed.extend_from_slice(&0x000Bu16.to_be_bytes());
            framed.extend_from_slice(&(raw.len() as u16).to_be_bytes());
            framed.extend_from_slice(&raw);
            crate::tpm::native::parse_canonical_signature(&framed)
        };

        let enrollment: Enrollment = {
            let storage = Storage::acquire_protected(&issuer_dir)?;
            load::<Enrollment>(&storage, ENROLLMENT)?.0
        };
        let mut tpm = connect_issuer_tpm()?;
        let anchor = tpm.read_rollout_anchor(&enrollment.anchor)?;

        let zero_tuple = crate::policy::tuple::UkiTuple {
            values: [[0; 32]; 4],
        };
        let uuid_text = run(
            "cryptsetup",
            &["luksUUID", luks_file.to_str().unwrap()],
            None,
        )?;
        let uuid_hex: String = String::from_utf8_lossy(&uuid_text)
            .trim()
            .chars()
            .filter(|c| *c != '-')
            .collect();
        let mut uuid = [0u8; 16];
        for i in 0..16 {
            uuid[i] = u8::from_str_radix(&uuid_hex[i * 2..i * 2 + 2], 16)?;
        }
        let header_sha: Hash = {
            use std::io::Read as _;
            let mut buf = vec![0u8; header_bytes];
            let mut f = std::fs::File::open(&luks_file)?;
            f.read_exact(&mut buf)?;
            Sha256::digest(&buf).into()
        };
        let approval = crate::boot::approval::Approval {
            schema_version: 1,
            anchor: anchor.value,
            old: None,
            candidate: zero_tuple,
            artifacts_sha256: [7; 32],
            root: crate::boot::approval::RootBinding {
                uuid,
                slot: 3,
                header_sha256: header_sha,
            },
            header_bytes: header_bytes as u64,
        };
        let approval_json = serde_json::to_vec(&approval)?;
        let metadata_digest = crate::boot::approval::detached_approval_digest(&approval_json);
        let mut meta_preimage = b"omafaze-disk/detached-approval/v1\0".to_vec();
        meta_preimage.extend_from_slice(&approval_json);
        let approved =
            crate::policy::tuple::approved_policy(None, zero_tuple, anchor.name, anchor.value);
        let mut policy_preimage = approved.to_vec();
        policy_preimage.extend_from_slice(&canonical_ref);
        let unlock_approval = crate::tpm::native::early::UnlockApproval {
            old: None,
            candidate: zero_tuple,
            anchor: anchor.value,
            metadata_digest,
            metadata_signature: sign(&meta_preimage)?,
            policy_signature: sign(&policy_preimage)?,
        };
        let sealed_pub_bytes = std::fs::read(out_dir.join("sealed.pub"))?;
        let sealed_priv_bytes = std::fs::read(out_dir.join("sealed.priv"))?;
        let unlock_enrollment = crate::tpm::native::early::UnlockEnrollment {
            parent: storage_handle,
            parent_name: storage_name,
            signer_name: approval_name,
            signer: crate::tpm::native::parse_sized_public(&std::fs::read(&approval_pub)?)?,
            policy_ref: canonical_ref,
            sealed_public: crate::tpm::native::parse_sized_public(&sealed_pub_bytes)?,
            sealed_private: Private::from_bytes(
                sealed_priv_bytes
                    .get(2..)
                    .context("sealed.priv truncated")?,
            )?,
        };
        let (secret, ()) = tpm.unseal_early(
            &enrollment.anchor,
            unlock_enrollment,
            unlock_approval,
            || Ok(()),
        )?;
        let secret_file = base.path().join("unsealed.slotkey");
        std::fs::write(&secret_file, secret.as_ref())?;
        run(
            "cryptsetup",
            &[
                "open",
                "--test-passphrase",
                "--key-slot",
                "3",
                "--key-file",
                secret_file.to_str().unwrap(),
                luks_file.to_str().unwrap(),
                "enroll-test-map",
            ],
            None,
        )?;

        // Interruption resume: kill slot 3, roll intent back to
        // sealed_created, restore the slot key from the unsealed
        // secret, and resume -- slot must be re-added identically
        // without touching slot 0 (or sealed objects).
        run(
            "cryptsetup",
            &[
                "luksKillSlot",
                "--batch-mode",
                "--key-file",
                recovery_pass.to_str().unwrap(),
                luks_file.to_str().unwrap(),
                "3",
            ],
            None,
        )?;
        {
            let secret_bytes = std::fs::read(&secret_file)?;
            let storage = Storage::acquire_protected(&issuer_dir)?;
            storage.publish(ENROLL_SLOT_KEY, &secret_bytes)?;
            let mut intent_json: serde_json::Value = serde_json::from_slice(
                &storage.read_with_limit(ENROLL_INTENT, MAX_RECORD)?.unwrap(),
            )?;
            intent_json["stage"] = serde_json::json!("sealed_created");
            storage.publish(ENROLL_INTENT, &serde_json::to_vec(&intent_json)?)?;
        }
        let resumed = enroll_production(
            &issuer_dir,
            &EnrollParams {
                luks_device: luks_file.clone(),
                slot: 3,
                recovery_passphrase_file: recovery_pass.clone(),
                approval_pub_file: approval_pub.clone(),
                out_dir: out_dir.clone(),
            },
        )?;
        assert!(resumed.contains("slot=3"), "{resumed}");
        let dump2 = run(
            "cryptsetup",
            &[
                "luksDump",
                "--dump-json-metadata",
                luks_file.to_str().unwrap(),
            ],
            None,
        )?;
        let dump2_json: serde_json::Value = serde_json::from_slice(&dump2)?;
        let slots2: Vec<u32> = dump2_json["keyslots"]
            .as_object()
            .unwrap()
            .keys()
            .filter_map(|k| k.parse().ok())
            .collect();
        assert!(
            slots2.contains(&0) && slots2.contains(&3),
            "slots after resume: {slots2:?}"
        );

        // Interruption boundary: sealed objects lost after
        // key generation -- resume must recreate sealed objects
        // under the storage parent (slot key restored from the
        // unsealed secret) and adopt the existing LUKS slot via
        // test-unlock probe, without touching slot 0.
        let secret_bytes2 = std::fs::read(&secret_file)?;
        {
            let storage = Storage::acquire_protected(&issuer_dir)?;
            storage.publish(ENROLL_SLOT_KEY, &secret_bytes2)?;
            let mut intent_json: serde_json::Value = serde_json::from_slice(
                &storage.read_with_limit(ENROLL_INTENT, MAX_RECORD)?.unwrap(),
            )?;
            intent_json["stage"] = serde_json::json!("key_generated");
            storage.publish(ENROLL_INTENT, &serde_json::to_vec(&intent_json)?)?;
        }
        std::fs::remove_file(out_dir.join("sealed.priv"))?;
        let resealed = enroll_production(
            &issuer_dir,
            &EnrollParams {
                luks_device: luks_file.clone(),
                slot: 3,
                recovery_passphrase_file: recovery_pass.clone(),
                approval_pub_file: approval_pub.clone(),
                out_dir: out_dir.clone(),
            },
        )?;
        assert!(resealed.contains("slot=3"), "{resealed}");
        assert!(
            out_dir.join("sealed.priv").is_file(),
            "sealed.priv must be recreated"
        );
        assert!(
            out_dir.join("sealed.pub").is_file(),
            "sealed.pub must be recreated"
        );

        // Interruption boundary: enrollment record lost after
        // slot_added -- resume rewrites enrollment.json without
        // needing the (already shredded) slot key.
        std::fs::remove_file(out_dir.join("enrollment.json"))?;
        {
            let storage = Storage::acquire_protected(&issuer_dir)?;
            let mut intent_json: serde_json::Value = serde_json::from_slice(
                &storage.read_with_limit(ENROLL_INTENT, MAX_RECORD)?.unwrap(),
            )?;
            intent_json["stage"] = serde_json::json!("slot_added");
            storage.publish(ENROLL_INTENT, &serde_json::to_vec(&intent_json)?)?;
        }
        let rewritten = enroll_production(
            &issuer_dir,
            &EnrollParams {
                luks_device: luks_file.clone(),
                slot: 3,
                recovery_passphrase_file: recovery_pass.clone(),
                approval_pub_file: approval_pub.clone(),
                out_dir: out_dir.clone(),
            },
        )?;
        assert!(rewritten.contains("slot=3"), "{rewritten}");
        assert!(
            out_dir.join("enrollment.json").is_file(),
            "enrollment.json must be rewritten"
        );

        // Idempotent rerun: complete stage, no slot key present.
        let again = enroll_production(
            &issuer_dir,
            &EnrollParams {
                luks_device: luks_file.clone(),
                slot: 3,
                recovery_passphrase_file: recovery_pass.clone(),
                approval_pub_file: approval_pub.clone(),
                out_dir: out_dir.clone(),
            },
        )?;
        assert!(again.contains("slot=3"), "{again}");
        Ok(())
    }

    #[test]
    fn budget_rotation_enforces_threshold_cooldown_monotonicity_and_ceiling() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::acquire(dir.path()).unwrap();
        let fp = [0x11; 32];
        let mk_idle = |generation: u64, nv_debits: u64| Ledger::Idle {
            generation,
            anchor: Anchor {
                name: Sha256Name::from_digest([1; 32]),
                value: [2; 32],
            },
            witness: Anchor {
                name: Sha256Name::from_digest([3; 32]),
                value: [4; 32],
            },
            enrollment: fp,
            nv_debits,
            retry_origin: None,
        };
        let t0 = 1_800_000_000u64;

        // Default cap before any rotation file exists.
        assert_eq!(
            load_effective_budget(&storage, fp, 50).unwrap(),
            (200, None)
        );
        // Not due when remaining == 21 (179/200).
        assert!(rotate_nv_budget_in(&storage, fp, &mk_idle(88, 179), t0).is_err());
        assert_eq!(
            load_effective_budget(&storage, fp, 179).unwrap(),
            (200, None)
        );

        // First rotation succeeds at 180/200 without resetting nv_debits.
        let r1 = rotate_nv_budget_in(&storage, fp, &mk_idle(89, 180), t0).unwrap();
        assert_eq!(r1.old_cap, 200);
        assert_eq!(r1.new_cap, 400);
        assert_eq!(r1.nv_debits, 180);
        assert_eq!(r1.remaining, 220);
        assert_eq!(r1.rotation_count, 1);
        assert_eq!(
            reserve_attempt_debits_with_cap(198, r1.new_cap).unwrap(),
            200
        );
        assert_eq!(
            reserve_attempt_debits_with_cap(200, r1.new_cap).unwrap(),
            202
        );
        assert!(reserve_attempt_debits_with_cap(399, r1.new_cap).is_err());

        // Cooldown blocks second rotation even at 380/400 before 30 days.
        assert!(
            rotate_nv_budget_in(
                &storage,
                fp,
                &mk_idle(189, 380),
                t0 + BUDGET_ROTATE_MIN_INTERVAL_SECS - 1
            )
            .is_err()
        );
        // Backwards clock also fails closed.
        assert!(rotate_nv_budget_in(&storage, fp, &mk_idle(189, 380), t0 - 1).is_err());
        // Undercounted debits (< last_rotated_at_debits) fail closed.
        assert!(load_effective_budget(&storage, fp, 179).is_err());
        // Wrong enrollment fingerprint fails closed.
        assert!(load_effective_budget(&storage, [0x22; 32], 180).is_err());

        // Pending ledger cannot rotate.
        let pending = Ledger::Pending {
            attempt: Box::new(Attempt {
                generation: 190,
                nonce: [1; 32],
                reset_count: 1,
                enrollment: fp,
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
                    name: Sha256Name::from_digest([3; 32]),
                    value: [4; 32],
                },
                commitment: [7; 32],
                phase: "transition".into(),
                closed_tuple: UkiTuple {
                    values: [[8; 32]; 4],
                },
                nv_debits: 382,
                retry_origin: None,
            }),
        };
        assert!(
            rotate_nv_budget_in(&storage, fp, &pending, t0 + BUDGET_ROTATE_MIN_INTERVAL_SECS)
                .is_err()
        );

        // Second rotation succeeds once remaining <= 20 AND >= 30 days elapsed.
        let r2 = rotate_nv_budget_in(
            &storage,
            fp,
            &mk_idle(189, 380),
            t0 + BUDGET_ROTATE_MIN_INTERVAL_SECS,
        )
        .unwrap();
        assert_eq!(r2.old_cap, 400);
        assert_eq!(r2.new_cap, 600);
        assert_eq!(r2.rotation_count, 2);

        // Tampered budget_cap disagreeing with rotation_count fails closed.
        let tampered = BudgetState {
            schema_version: BUDGET_SCHEMA_VERSION,
            enrollment: fp,
            budget_cap: 1000,
            rotation_count: 2,
            last_rotated_epoch_secs: t0 + BUDGET_ROTATE_MIN_INTERVAL_SECS,
            last_rotated_at_debits: 380,
            last_rotated_from_cap: 400,
        };
        storage
            .publish(BUDGET_FILE, &serde_json::to_vec(&tampered).unwrap())
            .unwrap();
        assert!(load_effective_budget(&storage, fp, 380).is_err());

        // Ceiling at BUDGET_MAX_CAP refuses further rotation.
        let at_cap_rotations = (BUDGET_MAX_CAP - ISSUER_WRITE_BUDGET) / BUDGET_ROTATE_STEP;
        let at_cap = BudgetState {
            schema_version: BUDGET_SCHEMA_VERSION,
            enrollment: fp,
            budget_cap: BUDGET_MAX_CAP,
            rotation_count: at_cap_rotations,
            last_rotated_epoch_secs: t0 + BUDGET_ROTATE_MIN_INTERVAL_SECS,
            last_rotated_at_debits: BUDGET_MAX_CAP - 20,
            last_rotated_from_cap: BUDGET_MAX_CAP - BUDGET_ROTATE_STEP,
        };
        storage
            .publish(BUDGET_FILE, &serde_json::to_vec(&at_cap).unwrap())
            .unwrap();
        assert!(
            rotate_nv_budget_in(
                &storage,
                fp,
                &mk_idle((BUDGET_MAX_CAP / 2) - 1, BUDGET_MAX_CAP),
                t0 + 2 * BUDGET_ROTATE_MIN_INTERVAL_SECS,
            )
            .is_err()
        );
    }
}
