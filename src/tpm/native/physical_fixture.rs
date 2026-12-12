//! Disposable physical-TPM fixture: exact-resource provisioning,
//! issuer-owned extends, epoch-bound reconciliation and authorized
//! deletion of fixture-only NV indices/keys.
//!
//! This module is compiled only with the explicit `physical-fixture`
//! feature and additionally requires runtime env confirmations plus a
//! disposable (non-production) LUKS file identity check. It has no
//! production issuance path: indices, handles, and policies are fixed
//! constants, and every entry point refuses the production LUKS UUID.
use super::{
    NativeTpm, parse_sized_public,
    writer::{AnchorExtendRequest, ExtendOutcome},
};
use crate::{
    policy::{
        Hash,
        tuple::{
            AnchorPolicy, Sha256Name, UkiTuple, approval_message, extended_anchor,
            write_approved_policy,
        },
    },
    tpm::anchor::{Anchor, AnchorDefinition},
    transaction::storage::Storage,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{path::Path, process::Command};
use tss_esapi::traits::Marshall;

pub const ANCHOR_INDEX: u32 = 0x0150_0137;
pub const WITNESS_INDEX: u32 = 0x0150_0138;
pub const WRITER_HANDLE: u32 = 0x8100_0137;
pub const DELETE_HANDLE: u32 = 0x8100_0138;
pub const PRODUCTION_LUKS_UUID: &str = "2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab";

const STATE_FILE: &str = "physical-state.json";
const WRITER_PUBLIC: &str = "writer-public.bin";
const DELETE_PUBLIC: &str = "delete-public.bin";
const MAX_STATE: usize = 16 * 1024;
const ENV_CONFIRM: &str = "DISPOSABLE-PHYSICAL-FIXTURE";
const ENV_DELETE: &str = "DELETE-DISPOSABLE-INDICES";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingState {
    generation: u64,
    phase: String,
    predecessor: Anchor,
    successor: Anchor,
    witness_before: Anchor,
    witness_after: Anchor,
    commitment: Hash,
    closed_tuple: UkiTuple,
    reset_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PhysicalState {
    generation: u64,
    anchor_policy: AnchorPolicy,
    witness_policy: AnchorPolicy,
    anchor: Anchor,
    witness: Anchor,
    deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<PendingState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryAction {
    ReconcileCommitted,
    ResetForRetry,
    Refuse,
}

#[allow(clippy::too_many_arguments)]
fn classify_pending(
    predecessor: Anchor,
    successor: Anchor,
    witness_before: Anchor,
    witness_after: Anchor,
    pending_reset_count: u32,
    observed_anchor: Anchor,
    observed_witness: Anchor,
    observed_reset_count: u32,
) -> RecoveryAction {
    if observed_anchor == successor && observed_witness == witness_after {
        return if observed_reset_count >= pending_reset_count {
            RecoveryAction::ReconcileCommitted
        } else {
            RecoveryAction::Refuse
        };
    }
    if observed_anchor == predecessor
        && (observed_witness == witness_before || observed_witness == witness_after)
    {
        return if observed_reset_count > pending_reset_count {
            RecoveryAction::ResetForRetry
        } else {
            RecoveryAction::Refuse
        };
    }
    RecoveryAction::Refuse
}

fn fixture_ref(label: &str) -> Hash {
    let mut d = Sha256::new();
    d.update(b"omafaze-physical-fixture/v1\0");
    d.update(label.as_bytes());
    d.finalize().into()
}

fn fixture_policies(
    writer_name: Sha256Name,
    delete_name: Sha256Name,
) -> Result<(AnchorPolicy, AnchorPolicy)> {
    let anchor_policy = AnchorPolicy {
        writer_signer: writer_name,
        delete_signer: delete_name,
        genesis_ref: fixture_ref("anchor-genesis"),
        write_policy_ref: fixture_ref("anchor-write"),
        grant_ref: fixture_ref("anchor-grant"),
        delete_ref: fixture_ref("anchor-delete"),
    };
    let witness_policy = AnchorPolicy {
        writer_signer: writer_name,
        delete_signer: delete_name,
        genesis_ref: fixture_ref("witness-genesis"),
        write_policy_ref: fixture_ref("witness-write"),
        grant_ref: fixture_ref("witness-grant"),
        delete_ref: fixture_ref("witness-delete"),
    };
    anchor_policy.validate()?;
    witness_policy.validate()?;
    ensure!(
        witness_policy.genesis_ref != anchor_policy.genesis_ref
            && witness_policy.write_policy_ref != anchor_policy.write_policy_ref
            && witness_policy.grant_ref != anchor_policy.grant_ref
            && witness_policy.delete_ref != anchor_policy.delete_ref,
        "Fixture policies must use distinct domain references"
    );
    Ok((anchor_policy, witness_policy))
}

fn anchor_definition(policy: &AnchorPolicy) -> AnchorDefinition {
    AnchorDefinition {
        index: ANCHOR_INDEX,
        authorization_policy: policy.authorization_policy(),
    }
}

fn witness_definition(policy: &AnchorPolicy) -> AnchorDefinition {
    AnchorDefinition {
        index: WITNESS_INDEX,
        authorization_policy: policy.authorization_policy(),
    }
}

fn require_env() -> Result<()> {
    ensure!(
        std::env::var("OMAFAZE_PHYSICAL_FIXTURE").as_deref() == Ok(ENV_CONFIRM),
        "Physical fixture requires OMAFAZE_PHYSICAL_FIXTURE={ENV_CONFIRM}"
    );
    Ok(())
}

fn assert_disposable_uuid(uuid: &str) -> Result<()> {
    ensure!(
        !uuid.eq_ignore_ascii_case(PRODUCTION_LUKS_UUID),
        "Refusing to operate fixture tooling on the production LUKS volume"
    );
    Ok(())
}

fn luks_uuid_of_file(path: &Path) -> Result<String> {
    let output = Command::new("cryptsetup")
        .args(["luksUUID", "--"])
        .arg(path)
        .output()
        .context("Failed to run cryptsetup luksUUID")?;
    ensure!(
        output.status.success(),
        "cryptsetup luksUUID failed for fixture file"
    );
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn check_fixture_dir(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "Fixture directory must be absolute");
    ensure!(
        path != Path::new("/var/lib/omafaze-disk/issuer")
            && path != Path::new("/var/lib/omafaze-disk"),
        "Fixture directory must not be a production issuer path"
    );
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    ensure!(
        base.contains("physical-fixture"),
        "Fixture directory name must contain 'physical-fixture'"
    );
    Ok(())
}

fn guard(fixture_dir: &Path, luks_file: &Path) -> Result<()> {
    require_env()?;
    check_fixture_dir(fixture_dir)?;
    assert_disposable_uuid(&luks_uuid_of_file(luks_file)?)
}

fn load_state(storage: &Storage) -> Result<PhysicalState> {
    ensure!(
        !storage.has_pending_publication(STATE_FILE, MAX_STATE)?,
        "Unresolved fixture state publication"
    );
    let raw = storage
        .read_with_limit(STATE_FILE, MAX_STATE)?
        .context("Fixture state is missing; provision first")?;
    Ok(serde_json::from_slice(&raw)?)
}

fn persist_state(storage: &Storage, state: &PhysicalState) -> Result<()> {
    storage.publish(STATE_FILE, &serde_json::to_vec(state)?)?;
    Ok(())
}

fn name_of(public: &tss_esapi::structures::Public) -> Result<Sha256Name> {
    Ok(Sha256Name::from_digest(
        Sha256::digest(public.marshall()?).into(),
    ))
}

fn list_handles(tpm: &mut NativeTpm, kind: u32) -> Result<Vec<u32>> {
    use tss_esapi::constants::CapabilityType;
    let (capability, _) = tpm
        .context
        .execute_without_session(|ctx| ctx.get_capability(CapabilityType::Handles, kind, 64))?;
    let tss_esapi::structures::CapabilityData::Handles(handles) = capability else {
        anyhow::bail!("TPM returned unexpected capability data for handles");
    };
    Ok(handles.iter().map(|h| u32::from(*h)).collect())
}

/// TPM_HT_NV_INDEX = 0x01, TPM_HT_PERSISTENT = 0x81 (high byte of handle).
const HT_NV_INDEX: u32 = 0x0100_0000;
const HT_PERSISTENT: u32 = 0x8100_0000;

/// Read-only availability report. Requires the env confirmation; performs
/// no mutation.
pub fn preflight(tpm: &mut NativeTpm, fixture_dir: &Path, luks_file: &Path) -> Result<String> {
    guard(fixture_dir, luks_file)?;
    let nv = list_handles(tpm, HT_NV_INDEX)?;
    let persistent = list_handles(tpm, HT_PERSISTENT)?;
    ensure!(
        !nv.contains(&ANCHOR_INDEX) && !nv.contains(&WITNESS_INDEX),
        "Proposed fixture NV indices are already allocated"
    );
    ensure!(
        !persistent.contains(&WRITER_HANDLE) && !persistent.contains(&DELETE_HANDLE),
        "Proposed fixture persistent handles are already allocated"
    );
    let clock = tpm.context.read_clock()?;
    Ok(format!(
        "PREFLIGHT_OK anchor=0x{ANCHOR_INDEX:08x} witness=0x{WITNESS_INDEX:08x} writer=0x{WRITER_HANDLE:08x} delete=0x{DELETE_HANDLE:08x} reset_count={}",
        clock.clock_info().reset_count()
    ))
}

fn sign_digest(
    tpm: &mut NativeTpm,
    handle: u32,
    name: Sha256Name,
    digest: Hash,
) -> Result<tss_esapi::structures::Signature> {
    super::writer::sign_with_enrolled_writer(&mut tpm.context, handle, name, digest)
}

fn write_digest(
    closed: UkiTuple,
    name: Sha256Name,
    predecessor: Hash,
    commitment: Hash,
    policy_ref: Hash,
) -> Hash {
    approval_message(
        write_approved_policy(closed, name, predecessor, commitment),
        policy_ref,
    )
}

/// Provision writer/delete keys and genesis both fixture indices.
/// Requires fresh protected storage in `fixture_dir`.
pub fn provision(tpm: &mut NativeTpm, fixture_dir: &Path, luks_file: &Path) -> Result<()> {
    guard(fixture_dir, luks_file)?;
    let _ = preflight(tpm, fixture_dir, luks_file)?;
    let storage = Storage::acquire_protected(fixture_dir)?;
    ensure!(
        storage.read_with_limit(STATE_FILE, MAX_STATE)?.is_none(),
        "Fixture state already exists; refusing to re-provision"
    );
    let writer_public = super::issuer::create_persistent_signer(
        tpm,
        &storage,
        WRITER_HANDLE,
        WRITER_PUBLIC,
        tss_esapi::interface_types::key_bits::RsaKeyBits::Rsa2048,
    )?;
    let delete_public = super::issuer::create_persistent_signer(
        tpm,
        &storage,
        DELETE_HANDLE,
        DELETE_PUBLIC,
        tss_esapi::interface_types::key_bits::RsaKeyBits::Rsa3072,
    )?;
    let writer_name = name_of(&writer_public)?;
    let delete_name = name_of(&delete_public)?;
    let (anchor_policy, witness_policy) = fixture_policies(writer_name, delete_name)?;
    let anchor_def = anchor_definition(&anchor_policy);
    let witness_def = witness_definition(&witness_policy);
    tpm.define_rollout_anchor(ANCHOR_INDEX, &anchor_policy)?;
    tpm.define_rollout_anchor(WITNESS_INDEX, &witness_policy)?;
    let anchor_commitment: Hash = tpm
        .context
        .get_random(32)?
        .as_ref()
        .try_into()
        .context("TPM did not return a full genesis nonce")?;
    let anchor = tpm.genesis_with_enrolled_writer(
        &anchor_def,
        &anchor_policy,
        &writer_public,
        anchor_commitment,
        WRITER_HANDLE,
    )?;
    let witness_commitment: Hash = tpm
        .context
        .get_random(32)?
        .as_ref()
        .try_into()
        .context("TPM did not return a full genesis nonce")?;
    let witness = tpm.genesis_with_enrolled_writer(
        &witness_def,
        &witness_policy,
        &writer_public,
        witness_commitment,
        WRITER_HANDLE,
    )?;
    persist_state(
        &storage,
        &PhysicalState {
            generation: 0,
            anchor_policy,
            witness_policy,
            anchor,
            witness,
            deleted: false,
            pending: None,
        },
    )
}

fn witness_commitment(pending: &PendingState) -> Hash {
    let mut d = Sha256::new();
    d.update(b"omafaze-physical-fixture-witness/v1\0");
    d.update(pending.generation.to_be_bytes());
    d.update(pending.phase.as_bytes());
    d.update(pending.predecessor.value);
    d.update(pending.successor.value);
    d.update(pending.witness_before.value);
    d.update(pending.commitment);
    for value in pending.closed_tuple.values {
        d.update(value);
    }
    d.finalize().into()
}

/// Execute one witnessed extend pair (witness then anchor) for the exact
/// admitted phase. Persists the pending attempt before any mutation.
pub fn extend(
    tpm: &mut NativeTpm,
    fixture_dir: &Path,
    luks_file: &Path,
    phase: &str,
) -> Result<Anchor> {
    guard(fixture_dir, luks_file)?;
    ensure!(
        matches!(phase, "transition" | "finalization"),
        "Invalid fixture extend phase"
    );
    let storage = Storage::acquire_protected(fixture_dir)?;
    let mut state = load_state(&storage)?;
    ensure!(!state.deleted, "Fixture resources were deleted");
    ensure!(
        state.pending.is_none(),
        "Fixture attempt already pending; reconcile first"
    );
    let anchor_def = anchor_definition(&state.anchor_policy);
    let witness_def = witness_definition(&state.witness_policy);
    let live_anchor = tpm.read_rollout_anchor(&anchor_def)?;
    let live_witness = tpm.read_rollout_anchor(&witness_def)?;
    ensure!(
        live_anchor == state.anchor && live_witness == state.witness,
        "Live fixture NV state differs from recorded state"
    );
    let closed = tpm.early_pcr_observation()?.tuple;
    let commitment: Hash = tpm
        .context
        .get_random(32)?
        .as_ref()
        .try_into()
        .context("TPM did not return a full attempt nonce")?;
    let successor = Anchor {
        name: state.anchor.name,
        value: extended_anchor(state.anchor.value, commitment),
    };
    let generation = state
        .generation
        .checked_add(1)
        .context("Fixture generation overflow")?;
    let pending = PendingState {
        generation,
        phase: phase.to_owned(),
        predecessor: state.anchor,
        successor,
        witness_before: state.witness,
        witness_after: state.witness, // replaced below
        commitment,
        closed_tuple: closed,
        reset_count: tpm.context.read_clock()?.clock_info().reset_count(),
    };
    let wc = witness_commitment(&pending);
    let witness_after = Anchor {
        name: state.witness.name,
        value: extended_anchor(state.witness.value, wc),
    };
    let pending = PendingState {
        witness_after,
        ..pending
    };
    state.pending = Some(pending.clone());
    persist_state(&storage, &state)?;

    let writer_bytes = storage
        .read_with_limit(WRITER_PUBLIC, MAX_STATE)?
        .context("Fixture writer public key missing")?;
    let writer_public = parse_sized_public(&writer_bytes)?;
    let writer_name = state.anchor_policy.writer_signer;

    let witness_sig = sign_digest(
        tpm,
        WRITER_HANDLE,
        writer_name,
        write_digest(
            closed,
            witness_def.active_name()?,
            state.witness.value,
            wc,
            state.witness_policy.write_policy_ref,
        ),
    )?;
    let witness_outcome = tpm.extend_with_enrolled_writer(
        AnchorExtendRequest {
            definition: witness_def,
            anchor_policy: state.witness_policy,
            writer_signer: &writer_public,
            closed_tuple: closed,
            predecessor: state.witness.value,
            commitment: wc,
            write_policy_signature: witness_sig,
            phase,
            grant_ttl_secs: None,
        },
        WRITER_HANDLE,
    )?;
    ensure!(
        witness_outcome == ExtendOutcome::Extended(witness_after),
        "Fixture witness extend outcome mismatch"
    );
    crate::transaction::tuple_repository::rollout_fault_point("issuer-after-witness-extend");

    let anchor_sig = sign_digest(
        tpm,
        WRITER_HANDLE,
        writer_name,
        write_digest(
            closed,
            anchor_def.active_name()?,
            state.anchor.value,
            commitment,
            state.anchor_policy.write_policy_ref,
        ),
    )?;
    let outcome = tpm.extend_with_enrolled_writer(
        AnchorExtendRequest {
            definition: anchor_def,
            anchor_policy: state.anchor_policy,
            writer_signer: &writer_public,
            closed_tuple: closed,
            predecessor: state.anchor.value,
            commitment,
            write_policy_signature: anchor_sig,
            phase,
            grant_ttl_secs: None,
        },
        WRITER_HANDLE,
    )?;
    crate::transaction::tuple_repository::rollout_fault_point("issuer-after-anchor-extend");
    ensure!(
        outcome == ExtendOutcome::Extended(successor),
        "Fixture anchor extend outcome mismatch"
    );
    state.generation = generation;
    state.anchor = successor;
    state.witness = witness_after;
    state.pending = None;
    persist_state(&storage, &state)?;
    Ok(successor)
}

/// Reconcile a pending fixture attempt from live TPM observations.
/// Successor: persist idle without resubmission. Predecessor in a newer
/// epoch: reset to idle at the pending generation (next extend is a fresh
/// witnessed attempt). Same-epoch predecessor: refuse (command quiescence
/// and session invalidation are not established by resetCount alone in
/// general; on this fixture class it is the documented gate).
pub fn reconcile(tpm: &mut NativeTpm, fixture_dir: &Path, luks_file: &Path) -> Result<String> {
    guard(fixture_dir, luks_file)?;
    let storage = Storage::acquire_protected(fixture_dir)?;
    let mut state = load_state(&storage)?;
    let anchor_def = anchor_definition(&state.anchor_policy);
    let witness_def = witness_definition(&state.witness_policy);
    let live_anchor = tpm.read_rollout_anchor(&anchor_def)?;
    let live_witness = tpm.read_rollout_anchor(&witness_def)?;
    let Some(pending) = state.pending.clone() else {
        ensure!(
            live_anchor == state.anchor && live_witness == state.witness,
            "Live fixture NV state differs from recorded idle state"
        );
        return Ok("idle".to_owned());
    };
    let reset_count = tpm.context.read_clock()?.clock_info().reset_count();
    match classify_pending(
        pending.predecessor,
        pending.successor,
        pending.witness_before,
        pending.witness_after,
        pending.reset_count,
        live_anchor,
        live_witness,
        reset_count,
    ) {
        RecoveryAction::ReconcileCommitted => {
            state.generation = pending.generation;
            state.anchor = live_anchor;
            state.witness = live_witness;
            state.pending = None;
            persist_state(&storage, &state)?;
            Ok("reconciled-successor".to_owned())
        }
        RecoveryAction::ResetForRetry => {
            state.generation = pending.generation;
            state.anchor = live_anchor;
            state.witness = live_witness;
            state.pending = None;
            persist_state(&storage, &state)?;
            Ok("reset-for-retry".to_owned())
        }
        RecoveryAction::Refuse => {
            anyhow::bail!("Fixture pending attempt cannot be recovered from live TPM state")
        }
    }
}

/// Delete exactly the fixture NV indices and evict fixture keys.
/// Requires the separate delete env confirmation and re-verifies live
/// NV identities against recorded definitions first.
pub fn delete(tpm: &mut NativeTpm, fixture_dir: &Path, luks_file: &Path) -> Result<()> {
    guard(fixture_dir, luks_file)?;
    ensure!(
        std::env::var("OMAFAZE_PHYSICAL_DELETE").as_deref() == Ok(ENV_DELETE),
        "Physical deletion requires OMAFAZE_PHYSICAL_DELETE={ENV_DELETE}"
    );
    let storage = Storage::acquire_protected(fixture_dir)?;
    let mut state = load_state(&storage)?;
    ensure!(!state.deleted, "Fixture resources already deleted");
    ensure!(
        state.pending.is_none(),
        "Fixture attempt pending; reconcile before deletion"
    );
    let anchor_def = anchor_definition(&state.anchor_policy);
    let witness_def = witness_definition(&state.witness_policy);
    let live_anchor = tpm.read_rollout_anchor(&anchor_def)?;
    let live_witness = tpm.read_rollout_anchor(&witness_def)?;
    ensure!(
        live_anchor == state.anchor && live_witness == state.witness,
        "Live fixture NV identities differ from recorded state; refusing deletion"
    );
    let delete_bytes = storage
        .read_with_limit(DELETE_PUBLIC, MAX_STATE)?
        .context("Fixture delete public key missing")?;
    let delete_public = parse_sized_public(&delete_bytes)?;
    tpm.delete_with_enrolled_writer(
        &witness_def,
        &state.witness_policy,
        &delete_public,
        DELETE_HANDLE,
    )?;
    tpm.delete_with_enrolled_writer(
        &anchor_def,
        &state.anchor_policy,
        &delete_public,
        DELETE_HANDLE,
    )?;
    ensure!(
        tpm.read_rollout_anchor(&anchor_def).is_err()
            && tpm.read_rollout_anchor(&witness_def).is_err(),
        "Fixture NV indices still present after deletion"
    );
    for handle in [WRITER_HANDLE, DELETE_HANDLE] {
        let mut object = tpm.context.execute_without_session(|ctx| {
            ctx.tr_from_tpm_public(tss_esapi::handles::TpmHandle::Persistent(
                tss_esapi::handles::PersistentTpmHandle::new(handle)?,
            ))
        })?;
        let result = tpm.context.execute_with_nullauth_session(|ctx| {
            ctx.evict_control(
                tss_esapi::interface_types::reserved_handles::Provision::Owner,
                object,
                tss_esapi::interface_types::data_handles::Persistent::Persistent(
                    tss_esapi::handles::PersistentTpmHandle::new(handle)?,
                ),
            )
        });
        let _ = tpm.context.tr_close(&mut object);
        result?;
    }
    state.deleted = true;
    persist_state(&storage, &state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_uuid_is_refused() {
        assert!(assert_disposable_uuid(PRODUCTION_LUKS_UUID).is_err());
        assert!(assert_disposable_uuid("00000000-0000-0000-0000-000000000000").is_ok());
    }

    #[test]
    fn fixture_dir_rejects_production_paths() {
        assert!(check_fixture_dir(Path::new("/var/lib/omafaze-disk/issuer")).is_err());
        assert!(check_fixture_dir(Path::new("/root/omafaze-physical-fixture")).is_ok());
        assert!(check_fixture_dir(Path::new("/tmp/other")).is_err());
    }

    #[test]
    fn recovery_classification_matrix() {
        let pred = Anchor {
            name: Sha256Name::from_digest([1; 32]),
            value: [2; 32],
        };
        let succ = Anchor {
            value: [3; 32],
            ..pred
        };
        let w_before = Anchor {
            name: Sha256Name::from_digest([4; 32]),
            value: [5; 32],
        };
        let w_after = Anchor {
            value: [6; 32],
            ..w_before
        };
        let other = Anchor {
            value: [7; 32],
            ..pred
        };
        let c = |a: Anchor, w: Anchor, rc: u32| {
            classify_pending(pred, succ, w_before, w_after, 10, a, w, rc)
        };
        assert_eq!(c(succ, w_after, 10), RecoveryAction::ReconcileCommitted);
        assert_eq!(c(succ, w_after, 11), RecoveryAction::ReconcileCommitted);
        assert_eq!(c(succ, w_after, 9), RecoveryAction::Refuse);
        assert_eq!(c(pred, w_before, 10), RecoveryAction::Refuse);
        assert_eq!(c(pred, w_after, 10), RecoveryAction::Refuse);
        assert_eq!(c(pred, w_before, 11), RecoveryAction::ResetForRetry);
        assert_eq!(c(pred, w_after, 11), RecoveryAction::ResetForRetry);
        assert_eq!(c(other, w_after, 11), RecoveryAction::Refuse);
        assert_eq!(c(succ, w_before, 11), RecoveryAction::Refuse);
    }

    #[test]
    fn fixture_policies_are_valid_and_distinct() -> Result<()> {
        let (a, w) = fixture_policies(
            Sha256Name::from_digest([1; 32]),
            Sha256Name::from_digest([2; 32]),
        )?;
        assert_ne!(a.genesis_ref, w.genesis_ref);
        assert_ne!(a.write_policy_ref, w.write_policy_ref);
        assert_ne!(a.grant_ref, w.grant_ref);
        assert_ne!(a.delete_ref, w.delete_ref);
        Ok(())
    }
}
