//! Disposable physical-TPM fixture: exact-resource provisioning with
//! resumable staged persistence, genesis, issuer-owned witnessed
//! extends, epoch-bound reconciliation and authorized deletion of
//! fixture-only NV indices/keys.
//!
//! Compiled only with the explicit `physical-fixture` feature and
//! additionally gated by runtime env confirmations plus a disposable
//! (non-production) LUKS identity check. There is no production
//! issuance path: indices, handles, and policies are fixed constants.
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
use std::{fs::OpenOptions, path::Path, process::Command};
use tss_esapi::traits::Marshall;

pub const ANCHOR_INDEX: u32 = 0x0150_0137;
pub const WITNESS_INDEX: u32 = 0x0150_0138;
pub const WRITER_HANDLE: u32 = 0x8100_0137;
pub const DELETE_HANDLE: u32 = 0x8100_0138;
pub const PRODUCTION_LUKS_UUID: &str = "2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab";

const STATE_FILE: &str = "physical-state.json";
const LUKS_SETUP_FILE: &str = "luks-setup.json";
const WRITER_PUBLIC: &str = "writer-public.bin";
const DELETE_PUBLIC: &str = "delete-public.bin";
const MAX_STATE: usize = 16 * 1024;
const ENV_CONFIRM: &str = "DISPOSABLE-PHYSICAL-FIXTURE";
const ENV_DELETE: &str = "DELETE-DISPOSABLE-INDICES";
/// Phase A budget: genesis data writes only.
const PHASE_A_GENESIS_BUDGET: u64 = 2;
/// Total fixture data-write budget across all phases (persisted).
const TOTAL_WRITE_BUDGET: u64 = 12;
const DISPOSABLE_LUKS_BYTES: u64 = 256 * 1024 * 1024;

/// Gate 7 baseline inventories (2026-12-12 privileged inspection).
/// Verification requires these to remain allocated unchanged.
const BASELINE_NV: [u32; 25] = [
    0x0141_0001,
    0x0141_0002,
    0x0141_0003,
    0x0141_0005,
    0x0160_C013,
    0x0180_0100,
    0x0181_0008,
    0x0182_0002,
    0x0182_0003,
    0x0188_0001,
    0x0188_0002,
    0x0188_0011,
    0x0197_B6F9,
    0x01C0_0002,
    0x01C0_000A,
    0x01C0_0016,
    0x01C0_0100,
    0x01C0_0101,
    0x01C1_0102,
    0x01C1_0104,
    0x01C1_0106,
    0x01C1_01C0,
    0x01D1_0200,
    0x01D1_0201,
    0x01D1_0202,
];
const BASELINE_PERSISTENT: [u32; 6] = [
    0x8100_0001,
    0x8100_0002,
    0x8100_0009,
    0x8101_0001,
    0x8180_0000,
    0x8180_0001,
];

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
    stage: String,
    writer_name: Option<Sha256Name>,
    delete_name: Option<Sha256Name>,
    anchor_policy: Option<AnchorPolicy>,
    witness_policy: Option<AnchorPolicy>,
    anchor: Option<Anchor>,
    witness: Option<Anchor>,
    anchor_genesis_commitment: Option<Hash>,
    witness_genesis_commitment: Option<Hash>,
    nv_data_writes: u64,
    deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<PendingState>,
}

impl PhysicalState {
    fn fresh() -> Self {
        Self {
            generation: 0,
            stage: "initialized".to_owned(),
            writer_name: None,
            delete_name: None,
            anchor_policy: None,
            witness_policy: None,
            anchor: None,
            witness: None,
            anchor_genesis_commitment: None,
            witness_genesis_commitment: None,
            nv_data_writes: 0,
            deleted: false,
            pending: None,
        }
    }

    fn anchor_def(&self) -> Result<AnchorDefinition> {
        Ok(AnchorDefinition {
            index: ANCHOR_INDEX,
            authorization_policy: self
                .anchor_policy
                .as_ref()
                .context("Fixture anchor policy not yet recorded")?
                .authorization_policy(),
        })
    }

    fn witness_def(&self) -> Result<AnchorDefinition> {
        Ok(AnchorDefinition {
            index: WITNESS_INDEX,
            authorization_policy: self
                .witness_policy
                .as_ref()
                .context("Fixture witness policy not yet recorded")?
                .authorization_policy(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LuksSetup {
    uuid: String,
    header_backup_sha256: String,
    passphrase_verified: bool,
    header_restore_verified: bool,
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
    let mut branches = Vec::new();
    for policy in [&anchor_policy, &witness_policy] {
        branches.extend(policy.branches());
    }
    ensure!(
        witness_policy.genesis_ref != anchor_policy.genesis_ref
            && witness_policy.write_policy_ref != anchor_policy.write_policy_ref
            && witness_policy.grant_ref != anchor_policy.grant_ref
            && witness_policy.delete_ref != anchor_policy.delete_ref,
        "Fixture policies must use distinct domain references"
    );
    for i in 0..branches.len() {
        for j in (i + 1)..branches.len() {
            ensure!(
                branches[i] != branches[j],
                "Fixture policy branches must be distinct"
            );
        }
    }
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

fn load_state(storage: &Storage) -> Result<Option<PhysicalState>> {
    if storage.has_pending_publication(STATE_FILE, MAX_STATE)? {
        anyhow::bail!("Unresolved fixture state publication");
    }
    match storage.read_with_limit(STATE_FILE, MAX_STATE)? {
        None => Ok(None),
        Some(raw) => Ok(Some(serde_json::from_slice(&raw)?)),
    }
}

fn persist_state(storage: &Storage, state: &PhysicalState) -> Result<()> {
    storage.publish(STATE_FILE, &serde_json::to_vec(state)?)?;
    Ok(())
}

fn load_setup(storage: &Storage) -> Result<LuksSetup> {
    ensure!(
        !storage.has_pending_publication(LUKS_SETUP_FILE, MAX_STATE)?,
        "Unresolved LUKS setup publication"
    );
    let raw = storage
        .read_with_limit(LUKS_SETUP_FILE, MAX_STATE)?
        .context("Disposable LUKS setup record missing; run physical-init-luks first")?;
    Ok(serde_json::from_slice(&raw)?)
}

fn name_of(public: &tss_esapi::structures::Public) -> Result<Sha256Name> {
    Ok(Sha256Name::from_digest(
        Sha256::digest(public.marshall()?).into(),
    ))
}

/// TPM_HT_NV_INDEX = 0x01, TPM_HT_PERSISTENT = 0x81 (high byte of handle).
const HT_NV_INDEX: u32 = 0x0100_0000;
const HT_PERSISTENT: u32 = 0x8100_0000;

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

enum IndexState {
    Absent,
    DefinedUnwritten,
    Active(Anchor),
}

fn probe_index(tpm: &mut NativeTpm, definition: &AnchorDefinition) -> Result<IndexState> {
    if !list_handles(tpm, HT_NV_INDEX)?.contains(&definition.index) {
        return Ok(IndexState::Absent);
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
            "Fixture NV index has unexpected public definition"
        );
        if name.value() == initial_name.bytes() {
            return Ok(IndexState::DefinedUnwritten);
        }
        ensure!(
            name.value() == active_name.bytes(),
            "Fixture NV index has unexpected Name"
        );
        let data = ctx.execute_with_nullauth_session(|ctx| {
            ctx.nv_read(
                tss_esapi::interface_types::reserved_handles::NvAuth::NvIndex(handle),
                handle,
                32,
                0,
            )
        })?;
        Ok(IndexState::Active(Anchor {
            name: active_name,
            value: data.as_ref().try_into()?,
        }))
    })
}

fn persistent_key_name(tpm: &mut NativeTpm, handle: u32) -> Result<Option<Sha256Name>> {
    if !list_handles(tpm, HT_PERSISTENT)?.contains(&handle) {
        return Ok(None);
    }
    let mut object = tpm.context.execute_without_session(|ctx| {
        ctx.tr_from_tpm_public(tss_esapi::handles::TpmHandle::Persistent(
            tss_esapi::handles::PersistentTpmHandle::new(handle)?,
        ))
    })?;
    let (_, name, _) = tpm
        .context
        .execute_without_session(|ctx| ctx.read_public(object.into()))?;
    let result = Sha256Name::from_digest(name.value()[2..].try_into()?);
    let _ = tpm.context.tr_close(&mut object);
    Ok(Some(result))
}

fn check_baseline_preserved(tpm: &mut NativeTpm, state: &PhysicalState) -> Result<()> {
    let nv = list_handles(tpm, HT_NV_INDEX)?;
    let persistent = list_handles(tpm, HT_PERSISTENT)?;
    // The recorded baseline applies only to the physical target TPM. On a
    // fresh simulator none of it exists; there the invariant is simply
    // "no handles beyond the recorded fixture resources".
    let baseline_present = BASELINE_NV.iter().any(|h| nv.contains(h))
        || BASELINE_PERSISTENT.iter().any(|h| persistent.contains(h));
    let mut expected_nv: Vec<u32> = if baseline_present {
        for handle in BASELINE_NV {
            ensure!(
                nv.contains(&handle),
                "Pre-existing NV index 0x{handle:08x} missing"
            );
        }
        BASELINE_NV.to_vec()
    } else {
        Vec::new()
    };
    let mut expected_persistent: Vec<u32> = if baseline_present {
        for handle in BASELINE_PERSISTENT {
            ensure!(
                persistent.contains(&handle),
                "Pre-existing persistent handle 0x{handle:08x} missing"
            );
        }
        BASELINE_PERSISTENT.to_vec()
    } else {
        Vec::new()
    };
    // Fixture handles are expected only once their creation stage has
    // been recorded; earlier stages legitimately do not have them yet.
    let stage_rank = [
        "initialized",
        "writer-created",
        "delete-created",
        "policies-recorded",
        "signers-verified",
        "anchor-defined",
        "witness-defined",
        "anchor-genesis-intent",
        "anchor-genesis",
        "provisioned",
    ]
    .iter()
    .position(|&stage| stage == state.stage)
    .unwrap_or(0);
    if !state.deleted {
        if stage_rank >= 1 {
            expected_persistent.push(WRITER_HANDLE);
        }
        if stage_rank >= 2 {
            expected_persistent.push(DELETE_HANDLE);
        }
        if stage_rank >= 5 {
            expected_nv.push(ANCHOR_INDEX);
        }
        if stage_rank >= 6 {
            expected_nv.push(WITNESS_INDEX);
        }
    }
    expected_nv.sort_unstable();
    expected_persistent.sort_unstable();
    let mut live_nv = nv.clone();
    live_nv.sort_unstable();
    let mut live_persistent = persistent.clone();
    live_persistent.sort_unstable();
    ensure!(
        live_nv == expected_nv,
        "NV handle inventory drifted from baseline plus recorded fixture resources"
    );
    ensure!(
        live_persistent == expected_persistent,
        "Persistent handle inventory drifted from baseline plus recorded fixture resources"
    );
    Ok(())
}

/// Read-only availability report. Requires the env confirmation; performs
/// no mutation. With no recorded state, all four handles must be free.
pub fn preflight(tpm: &mut NativeTpm, fixture_dir: &Path, luks_file: &Path) -> Result<String> {
    guard(fixture_dir, luks_file)?;
    let storage = Storage::acquire_protected(fixture_dir)?;
    let state = load_state(&storage)?;
    match &state {
        None => {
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
        }
        Some(state) => check_baseline_preserved(tpm, state)?,
    }
    let clock = tpm.context.read_clock()?;
    Ok(format!(
        "PREFLIGHT_OK anchor=0x{ANCHOR_INDEX:08x} witness=0x{WITNESS_INDEX:08x} writer=0x{WRITER_HANDLE:08x} delete=0x{DELETE_HANDLE:08x} reset_count={}",
        clock.clock_info().reset_count()
    ))
}

fn cryptsetup_run(args: &[&str], path: &Path, key_file: Option<&Path>) -> Result<()> {
    let mut cmd = Command::new("cryptsetup");
    cmd.args(args);
    if let Some(kf) = key_file {
        cmd.arg("--key-file").arg(kf);
    }
    cmd.arg(path);
    let status = cmd.status().context("Failed to run cryptsetup")?;
    ensure!(status.success(), "cryptsetup {args:?} failed");
    Ok(())
}

fn test_key_file() -> Option<std::path::PathBuf> {
    // Test-only convenience for headless disposable tests; production
    // operator runs interactively without this variable.
    std::env::var_os("OMAFAZE_FIXTURE_PASSPHRASE_FILE").map(std::path::PathBuf::from)
}

/// Create and verify the disposable LUKS volume. Refuses to overwrite any
/// existing fixture LUKS file, header backup, or restore copy. Passphrase
/// prompts are interactive unless the test-only key-file env var is set.
pub fn init_luks(fixture_dir: &Path, luks_file: &Path) -> Result<String> {
    require_env()?;
    check_fixture_dir(fixture_dir)?;
    let header_backup = fixture_dir.join("disposable-luks.header");
    let restore_copy = fixture_dir.join("restore-test.img");
    for existing in [luks_file, &header_backup, &restore_copy] {
        ensure!(
            !existing.exists() && !existing.is_symlink(),
            "Refusing to overwrite existing fixture file: {}",
            existing.display()
        );
    }
    {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(luks_file)?;
        f.set_len(DISPOSABLE_LUKS_BYTES)?;
        f.sync_all()?;
    }
    let key_file = test_key_file();
    cryptsetup_run(
        &["luksFormat", "--type", "luks2"],
        luks_file,
        key_file.as_deref(),
    )?;
    cryptsetup_run(
        &[
            "luksHeaderBackup",
            "--header-backup-file",
            header_backup
                .to_str()
                .context("Invalid header backup path")?,
        ],
        luks_file,
        key_file.as_deref(),
    )?;
    let uuid = luks_uuid_of_file(luks_file)?;
    assert_disposable_uuid(&uuid)?;
    cryptsetup_run(
        &["open", "--test-passphrase"],
        luks_file,
        key_file.as_deref(),
    )?;
    {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&restore_copy)?;
        f.set_len(DISPOSABLE_LUKS_BYTES)?;
        f.sync_all()?;
    }
    cryptsetup_run(
        &[
            "luksHeaderRestore",
            "--header-backup-file",
            header_backup
                .to_str()
                .context("Invalid header backup path")?,
        ],
        &restore_copy,
        key_file.as_deref(),
    )?;
    cryptsetup_run(
        &["open", "--test-passphrase"],
        &restore_copy,
        key_file.as_deref(),
    )?;
    let header_sha = Sha256::digest(std::fs::read(&header_backup)?)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let storage = Storage::acquire_protected(fixture_dir)?;
    storage.publish(
        LUKS_SETUP_FILE,
        &serde_json::to_vec(&LuksSetup {
            uuid: uuid.clone(),
            header_backup_sha256: header_sha,
            passphrase_verified: true,
            header_restore_verified: true,
        })?,
    )?;
    Ok(uuid)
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

fn random_hash(tpm: &mut NativeTpm) -> Result<Hash> {
    let bytes = tpm.context.get_random(32)?;
    bytes
        .as_ref()
        .try_into()
        .context("TPM did not return a full random value")
}

fn self_test_signer(
    tpm: &mut NativeTpm,
    public: &tss_esapi::structures::Public,
    handle: u32,
    name: Sha256Name,
) -> Result<()> {
    let digest = fixture_ref("signer-selftest");
    let signature = sign_digest(tpm, handle, name, digest)?;
    tpm.verify_external_signature(public, name, digest, signature)
}

fn genesis_one(
    tpm: &mut NativeTpm,
    definition: &AnchorDefinition,
    policy: &AnchorPolicy,
    writer_public: &tss_esapi::structures::Public,
    commitment_slot: &mut Option<Hash>,
) -> Result<Anchor> {
    let expected = Anchor {
        name: definition.active_name()?,
        value: extended_anchor(
            [0; 32],
            (*commitment_slot).context("Genesis commitment missing")?,
        ),
    };
    match probe_index(tpm, definition)? {
        IndexState::Active(live) => {
            ensure!(live == expected, "Genesis landed with unexpected value");
            Ok(live)
        }
        IndexState::DefinedUnwritten => {
            let commitment = (*commitment_slot).context("Genesis commitment missing")?;
            let anchor = tpm.genesis_with_enrolled_writer(
                definition,
                policy,
                writer_public,
                commitment,
                WRITER_HANDLE,
            )?;
            ensure!(anchor == expected, "Genesis value mismatch");
            Ok(anchor)
        }
        IndexState::Absent => anyhow::bail!("Fixture index disappeared during provisioning"),
    }
}

/// Provision all four fixture resources with resumable staged persistence.
/// Each created resource is recorded (identities + stage) before the next
/// step begins. A crash between steps resumes by verifying recorded
/// resources; a genesis intent (commitment + write-budget debit) is
/// persisted before the genesis extend is submitted, so retries never
/// rewrite genesis. Allocation failure aborts without deleting anything.
pub fn provision(tpm: &mut NativeTpm, fixture_dir: &Path, luks_file: &Path) -> Result<()> {
    guard(fixture_dir, luks_file)?;
    let storage = Storage::acquire_protected(fixture_dir)?;
    let setup = load_setup(&storage)?;
    ensure!(
        setup.passphrase_verified && setup.header_restore_verified,
        "Disposable LUKS recovery not verified; run physical-init-luks first"
    );
    ensure!(
        setup
            .uuid
            .eq_ignore_ascii_case(&luks_uuid_of_file(luks_file)?),
        "Disposable LUKS UUID differs from setup record"
    );
    let mut state = load_state(&storage)?.unwrap_or_else(PhysicalState::fresh);
    ensure!(!state.deleted, "Fixture resources were deleted");
    if state.stage != "provisioned" {
        let _ = preflight(tpm, fixture_dir, luks_file).or_else(|_| -> Result<String> {
            // Resume path: recorded resources legitimately occupy handles;
            // baseline preservation is the invariant instead.
            check_baseline_preserved(tpm, &state)?;
            Ok(String::new())
        })?;
    }

    // Stage: writer key.
    if state.writer_name.is_none() {
        let public = if storage.read_with_limit(WRITER_PUBLIC, MAX_STATE)?.is_some() {
            parse_sized_public(
                &storage
                    .read_with_limit(WRITER_PUBLIC, MAX_STATE)?
                    .context("Writer public file vanished")?,
            )?
        } else {
            super::issuer::create_persistent_signer(
                tpm,
                &storage,
                WRITER_HANDLE,
                WRITER_PUBLIC,
                tss_esapi::interface_types::key_bits::RsaKeyBits::Rsa2048,
            )?
        };
        state.writer_name = Some(name_of(&public)?);
        state.stage = "writer-created".to_owned();
        persist_state(&storage, &state)?;
    }
    // Stage: delete key (distinct RSA-3072 primary).
    if state.delete_name.is_none() {
        let public = if storage.read_with_limit(DELETE_PUBLIC, MAX_STATE)?.is_some() {
            parse_sized_public(
                &storage
                    .read_with_limit(DELETE_PUBLIC, MAX_STATE)?
                    .context("Delete public file vanished")?,
            )?
        } else {
            super::issuer::create_persistent_signer(
                tpm,
                &storage,
                DELETE_HANDLE,
                DELETE_PUBLIC,
                tss_esapi::interface_types::key_bits::RsaKeyBits::Rsa3072,
            )?
        };
        state.delete_name = Some(name_of(&public)?);
        state.stage = "delete-created".to_owned();
        persist_state(&storage, &state)?;
    }
    let writer_name = state.writer_name.context("Writer identity missing")?;
    let delete_name = state.delete_name.context("Delete identity missing")?;
    let writer_bytes = storage
        .read_with_limit(WRITER_PUBLIC, MAX_STATE)?
        .context("Writer public file missing")?;
    let writer_public = parse_sized_public(&writer_bytes)?;
    ensure!(
        name_of(&writer_public)? == writer_name,
        "Writer public identity drift"
    );
    let delete_bytes = storage
        .read_with_limit(DELETE_PUBLIC, MAX_STATE)?
        .context("Delete public file missing")?;
    let delete_public = parse_sized_public(&delete_bytes)?;
    ensure!(
        name_of(&delete_public)? == delete_name,
        "Delete public identity drift"
    );

    // Stage: policies + signer self-tests (before any NV allocation).
    if state.anchor_policy.is_none() || state.witness_policy.is_none() {
        let (anchor_policy, witness_policy) = fixture_policies(writer_name, delete_name)?;
        state.anchor_policy = Some(anchor_policy);
        state.witness_policy = Some(witness_policy);
        state.stage = "policies-recorded".to_owned();
        persist_state(&storage, &state)?;
    }
    let anchor_policy = state.anchor_policy.context("Anchor policy missing")?;
    let witness_policy = state.witness_policy.context("Witness policy missing")?;
    self_test_signer(tpm, &writer_public, WRITER_HANDLE, writer_name)?;
    self_test_signer(tpm, &delete_public, DELETE_HANDLE, delete_name)?;
    state.stage = "signers-verified".to_owned();
    persist_state(&storage, &state)?;

    let anchor_def = anchor_definition(&anchor_policy);
    let witness_def = witness_definition(&witness_policy);

    // Stage: define indices (verified on resume; never redefined).
    if matches!(probe_index(tpm, &anchor_def)?, IndexState::Absent) {
        tpm.define_rollout_anchor(ANCHOR_INDEX, &anchor_policy)?;
    } else {
        probe_index(tpm, &anchor_def)?;
    }
    state.stage = "anchor-defined".to_owned();
    persist_state(&storage, &state)?;
    if matches!(probe_index(tpm, &witness_def)?, IndexState::Absent) {
        tpm.define_rollout_anchor(WITNESS_INDEX, &witness_policy)?;
    } else {
        probe_index(tpm, &witness_def)?;
    }
    state.stage = "witness-defined".to_owned();
    persist_state(&storage, &state)?;

    // Stage: genesis intents (budget debited + persisted before submit).
    if state.anchor_genesis_commitment.is_none() {
        ensure!(
            state.nv_data_writes + 2 <= PHASE_A_GENESIS_BUDGET,
            "Phase A genesis write budget exhausted"
        );
        state.anchor_genesis_commitment = Some(random_hash(tpm)?);
        state.nv_data_writes += 1;
        state.stage = "anchor-genesis-intent".to_owned();
        persist_state(&storage, &state)?;
    }
    if state.witness_genesis_commitment.is_none() {
        ensure!(
            state.nv_data_writes < PHASE_A_GENESIS_BUDGET,
            "Phase A genesis write budget exhausted"
        );
        state.witness_genesis_commitment = Some(random_hash(tpm)?);
        state.nv_data_writes += 1;
        persist_state(&storage, &state)?;
    }
    let anchor = genesis_one(
        tpm,
        &anchor_def,
        &anchor_policy,
        &writer_public,
        &mut state.anchor_genesis_commitment,
    )?;
    state.anchor = Some(anchor);
    state.stage = "anchor-genesis".to_owned();
    persist_state(&storage, &state)?;
    let witness = genesis_one(
        tpm,
        &witness_def,
        &witness_policy,
        &writer_public,
        &mut state.witness_genesis_commitment,
    )?;
    state.witness = Some(witness);
    state.stage = "provisioned".to_owned();
    persist_state(&storage, &state)?;
    check_baseline_preserved(tpm, &state)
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
/// admitted phase. The pending attempt (with budget debited) is persisted
/// before any mutation. Not part of Phase A authorization.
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
    let mut state = load_state(&storage)?.context("Fixture not provisioned")?;
    ensure!(!state.deleted, "Fixture resources were deleted");
    ensure!(
        state.stage == "provisioned",
        "Fixture provisioning incomplete"
    );
    ensure!(
        state.pending.is_none(),
        "Fixture attempt already pending; reconcile first"
    );
    ensure!(
        state.nv_data_writes + 2 <= TOTAL_WRITE_BUDGET,
        "Fixture NV write budget exhausted"
    );
    let anchor_def = state.anchor_def()?;
    let witness_def = state.witness_def()?;
    let anchor_policy = state.anchor_policy.context("Anchor policy missing")?;
    let witness_policy = state.witness_policy.context("Witness policy missing")?;
    let recorded_anchor = state.anchor.context("Anchor value missing")?;
    let recorded_witness = state.witness.context("Witness value missing")?;
    let live_anchor = tpm.read_rollout_anchor(&anchor_def)?;
    let live_witness = tpm.read_rollout_anchor(&witness_def)?;
    ensure!(
        live_anchor == recorded_anchor && live_witness == recorded_witness,
        "Live fixture NV state differs from recorded state"
    );
    let closed = tpm.early_pcr_observation()?.tuple;
    let commitment = random_hash(tpm)?;
    let successor = Anchor {
        name: recorded_anchor.name,
        value: extended_anchor(recorded_anchor.value, commitment),
    };
    let generation = state
        .generation
        .checked_add(1)
        .context("Fixture generation overflow")?;
    let mut pending = PendingState {
        generation,
        phase: phase.to_owned(),
        predecessor: recorded_anchor,
        successor,
        witness_before: recorded_witness,
        witness_after: recorded_witness,
        commitment,
        closed_tuple: closed,
        reset_count: tpm.context.read_clock()?.clock_info().reset_count(),
    };
    let wc = witness_commitment(&pending);
    pending.witness_after = Anchor {
        name: recorded_witness.name,
        value: extended_anchor(recorded_witness.value, wc),
    };
    let witness_after = pending.witness_after;
    state.nv_data_writes += 2;
    state.pending = Some(pending.clone());
    persist_state(&storage, &state)?;

    let writer_bytes = storage
        .read_with_limit(WRITER_PUBLIC, MAX_STATE)?
        .context("Fixture writer public key missing")?;
    let writer_public = parse_sized_public(&writer_bytes)?;
    let writer_name = anchor_policy.writer_signer;

    let witness_sig = sign_digest(
        tpm,
        WRITER_HANDLE,
        writer_name,
        write_digest(
            closed,
            witness_def.active_name()?,
            recorded_witness.value,
            wc,
            witness_policy.write_policy_ref,
        ),
    )?;
    let witness_outcome = tpm.extend_with_enrolled_writer(
        AnchorExtendRequest {
            definition: witness_def,
            anchor_policy: witness_policy,
            writer_signer: &writer_public,
            closed_tuple: closed,
            predecessor: recorded_witness.value,
            commitment: wc,
            write_policy_signature: Some(witness_sig),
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
            recorded_anchor.value,
            commitment,
            anchor_policy.write_policy_ref,
        ),
    )?;
    let outcome = tpm.extend_with_enrolled_writer(
        AnchorExtendRequest {
            definition: anchor_def,
            anchor_policy,
            writer_signer: &writer_public,
            closed_tuple: closed,
            predecessor: recorded_anchor.value,
            commitment,
            write_policy_signature: Some(anchor_sig),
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
    state.anchor = Some(successor);
    state.witness = Some(witness_after);
    state.pending = None;
    persist_state(&storage, &state)?;
    Ok(successor)
}

/// Reconcile a pending fixture attempt from live TPM observations.
pub fn reconcile(tpm: &mut NativeTpm, fixture_dir: &Path, luks_file: &Path) -> Result<String> {
    guard(fixture_dir, luks_file)?;
    let storage = Storage::acquire_protected(fixture_dir)?;
    let mut state = load_state(&storage)?.context("Fixture not provisioned")?;
    let anchor_def = state.anchor_def()?;
    let witness_def = state.witness_def()?;
    let live_anchor = tpm.read_rollout_anchor(&anchor_def)?;
    let live_witness = tpm.read_rollout_anchor(&witness_def)?;
    let Some(pending) = state.pending.clone() else {
        ensure!(
            Some(live_anchor) == state.anchor && Some(live_witness) == state.witness,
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
        RecoveryAction::ReconcileCommitted | RecoveryAction::ResetForRetry => {
            state.generation = pending.generation;
            state.anchor = Some(live_anchor);
            state.witness = Some(live_witness);
            state.pending = None;
            persist_state(&storage, &state)?;
            Ok(
                if matches!(
                    classify_pending(
                        pending.predecessor,
                        pending.successor,
                        pending.witness_before,
                        pending.witness_after,
                        pending.reset_count,
                        live_anchor,
                        live_witness,
                        reset_count
                    ),
                    RecoveryAction::ReconcileCommitted
                ) {
                    "reconciled-successor".to_owned()
                } else {
                    "reset-for-retry".to_owned()
                },
            )
        }
        RecoveryAction::Refuse => {
            anyhow::bail!("Fixture pending attempt cannot be recovered from live TPM state")
        }
    }
}

/// Read-only genesis verification: live identities, policies, values,
/// persistent key identities, and preservation of the Gate 7 baseline.
pub fn verify(tpm: &mut NativeTpm, fixture_dir: &Path, luks_file: &Path) -> Result<String> {
    guard(fixture_dir, luks_file)?;
    let storage = Storage::acquire_protected(fixture_dir)?;
    let state = load_state(&storage)?.context("Fixture not provisioned")?;
    ensure!(
        state.stage == "provisioned",
        "Fixture provisioning incomplete"
    );
    check_baseline_preserved(tpm, &state)?;
    let anchor_def = state.anchor_def()?;
    let witness_def = state.witness_def()?;
    let live_anchor = tpm.read_rollout_anchor(&anchor_def)?;
    let live_witness = tpm.read_rollout_anchor(&witness_def)?;
    ensure!(
        Some(live_anchor) == state.anchor && Some(live_witness) == state.witness,
        "Live fixture NV values differ from recorded state"
    );
    ensure!(
        persistent_key_name(tpm, WRITER_HANDLE)? == state.writer_name,
        "Writer key identity drift"
    );
    ensure!(
        persistent_key_name(tpm, DELETE_HANDLE)? == state.delete_name,
        "Delete key identity drift"
    );
    Ok(format!(
        "VERIFY_OK generation={} anchor={} witness={} writer_name={} delete_name={} nv_data_writes={}",
        state.generation,
        hex_lower(&live_anchor.value),
        hex_lower(&live_witness.value),
        state
            .writer_name
            .map(|n| hex_lower(&n.bytes()[2..]))
            .unwrap_or_default(),
        state
            .delete_name
            .map(|n| hex_lower(&n.bytes()[2..]))
            .unwrap_or_default(),
        state.nv_data_writes
    ))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
    let mut state = load_state(&storage)?.context("Fixture not provisioned")?;
    ensure!(!state.deleted, "Fixture resources already deleted");
    ensure!(
        state.pending.is_none(),
        "Fixture attempt pending; reconcile before deletion"
    );
    let anchor_def = state.anchor_def()?;
    let witness_def = state.witness_def()?;
    let anchor_policy = state.anchor_policy.context("Anchor policy missing")?;
    let witness_policy = state.witness_policy.context("Witness policy missing")?;
    let live_anchor = tpm.read_rollout_anchor(&anchor_def)?;
    let live_witness = tpm.read_rollout_anchor(&witness_def)?;
    ensure!(
        Some(live_anchor) == state.anchor && Some(live_witness) == state.witness,
        "Live fixture NV identities differ from recorded state; refusing deletion"
    );
    let delete_bytes = storage
        .read_with_limit(DELETE_PUBLIC, MAX_STATE)?
        .context("Fixture delete public key missing")?;
    let delete_public = parse_sized_public(&delete_bytes)?;
    tpm.delete_with_enrolled_writer(&witness_def, &witness_policy, &delete_public, DELETE_HANDLE)?;
    crate::transaction::tuple_repository::rollout_fault_point(
        "physical-delete-after-witness-undefined",
    );
    tpm.delete_with_enrolled_writer(&anchor_def, &anchor_policy, &delete_public, DELETE_HANDLE)?;
    ensure!(
        tpm.read_rollout_anchor(&anchor_def).is_err()
            && tpm.read_rollout_anchor(&witness_def).is_err(),
        "Fixture NV indices still present after deletion"
    );
    crate::transaction::tuple_repository::rollout_fault_point("physical-delete-after-nv-undefined");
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
        if handle == WRITER_HANDLE {
            crate::transaction::tuple_repository::rollout_fault_point(
                "physical-delete-after-writer-evicted",
            );
        }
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
