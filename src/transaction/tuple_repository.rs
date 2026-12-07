//! Protected acquisition and coordinated execution of the tuple-rollout
//! repository with transactional staged approvals and close-gated TPM anchor
//! extension.

use super::{
    storage::{MAX_FILE_BYTES, Storage, temporary_name},
    tuple_rollout::{
        AnchorPosition, BootId, Observations, ObservedBoot, Phase, Rollout, UnlockMethod,
    },
};
use crate::{
    boot::{
        approval::{
            APPROVAL_BUNDLE_FILE, Approval, MAX_APPROVAL_BUNDLE, MAX_APPROVAL_METADATA,
            MAX_TPM_BLOB, RootBinding, SignedApprovalBundle, detached_approval_digest,
        },
        prospective::{uki_pcr11_sha256, verify_signed_uki},
        tuple_handoff::{ExpectedHandoff, boot_id_bytes},
    },
    platform::{
        linux::current_boot_id, lock::GlobalTransactionLock, protected::open_protected_directory,
    },
    policy::{
        Hash,
        tuple::{
            AnchorPolicy, Sha256Name, UkiTuple, approval_message, approved_policy,
            write_approved_policy,
        },
    },
    tpm::{
        anchor::{Anchor, AnchorDefinition},
        native::{
            NativeTpm, parse_canonical_signature, parse_sized_public,
            writer::{AnchorExtendRequest, WriterGrantAuthority},
        },
    },
};
use anyhow::{Context, Result, ensure};
use rustix::fs::{Mode, OFlags, fsync, mkdirat, open, openat, renameat, unlinkat};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Component, Path, PathBuf},
};
use tss_esapi::structures::{Public, Signature};

const LOCK_DIRECTORY: &str = "/run/omafaze-disk";
const ACTIVE_DIRECTORY: &str = "/var/lib/omafaze-disk/active";
const INTENT: &str = "intent.json";
const JOURNAL: &str = "phase.json";
const AUTHORITIES: &str = "authorities.json";
const APPROVAL_SIGNER_PUB: &str = "approval-signer.pub";
const WRITER_SIGNER_PUB: &str = "writer-signer.pub";
const CANDIDATE_UKI: &str = "candidate.efi";
const TRANSITION_APPROVAL: &str = "transition-approval.json";
const TRANSITION_METADATA_SIG: &str = "transition-metadata.sig";
const TRANSITION_POLICY_SIG: &str = "transition-policy.sig";
const TRANSITION_WRITE_SIG: &str = "transition-write.sig";
const FINAL_APPROVAL: &str = "final-approval.json";
const FINAL_METADATA_SIG: &str = "final-metadata.sig";
const FINAL_POLICY_SIG: &str = "final-policy.sig";
const FINAL_WRITE_SIG: &str = "final-write.sig";
const MAX_METADATA: usize = 16 * 1024;
const MAX_ACTIVE_INVENTORY: usize = 32;

const ALLOWED_ACTIVE_FILES: [(&str, usize); 14] = [
    (INTENT, MAX_METADATA),
    (JOURNAL, MAX_METADATA),
    (AUTHORITIES, MAX_METADATA),
    (APPROVAL_SIGNER_PUB, MAX_TPM_BLOB),
    (WRITER_SIGNER_PUB, MAX_TPM_BLOB),
    (CANDIDATE_UKI, MAX_FILE_BYTES),
    (TRANSITION_APPROVAL, MAX_APPROVAL_METADATA),
    (TRANSITION_METADATA_SIG, MAX_TPM_BLOB),
    (TRANSITION_POLICY_SIG, MAX_TPM_BLOB),
    (TRANSITION_WRITE_SIG, MAX_TPM_BLOB),
    (FINAL_APPROVAL, MAX_APPROVAL_METADATA),
    (FINAL_METADATA_SIG, MAX_TPM_BLOB),
    (FINAL_POLICY_SIG, MAX_TPM_BLOB),
    (FINAL_WRITE_SIG, MAX_TPM_BLOB),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub schema_version: u32,
    pub nv_index: u32,
    pub nv_auth_policy: Hash,
    pub predecessor: Hash,
    pub nonce: Hash,
    pub manifest: Hash,
    pub previous_boot_tuple: UkiTuple,
    pub candidate_tuple: UkiTuple,
    pub publication_boot: BootId,
    pub root: RootBinding,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub schema_version: u32,
    pub intent_sha256: Hash,
    pub phase: Phase,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutAuthorities {
    pub schema_version: u32,
    pub approval_signer: Sha256Name,
    pub unseal_policy_ref: Hash,
    pub anchor_policy: AnchorPolicy,
    pub header_bytes: u64,
}

struct ActiveRollout {
    anchor_definition: AnchorDefinition,
    rollout: Rollout,
    phase: Phase,
    handoff: ExpectedHandoff,
    intent: Intent,
    intent_sha256: Hash,
}

#[derive(Debug, Serialize)]
pub struct RolloutStatus {
    pub phase: Phase,
    pub anchor_position: AnchorPosition,
    pub phase_consistent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff_consistent: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloutStepOutcome {
    AwaitingCandidateBoot,
    Complete,
}

impl RolloutAuthorities {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1,
            "Unsupported rollout authorities version"
        );
        self.anchor_policy.validate()?;
        ensure!(
            !self.approval_signer.is_zero(),
            "Approval signer authority must be non-zero"
        );
        ensure!(
            self.approval_signer != self.anchor_policy.writer_signer
                && self.approval_signer != self.anchor_policy.delete_signer,
            "Approval, writer, and deletion authorities must be pairwise distinct"
        );
        ensure!(
            self.unseal_policy_ref != [0; 32],
            "Missing unseal policy domain reference"
        );
        ensure!(
            ![
                self.anchor_policy.genesis_ref,
                self.anchor_policy.write_policy_ref,
                self.anchor_policy.grant_ref,
                self.anchor_policy.delete_ref,
            ]
            .contains(&self.unseal_policy_ref),
            "Unseal policy reference must be distinct from anchor policy references"
        );
        Ok(())
    }
}

pub trait CandidatePublisher {
    fn is_candidate_published(
        &mut self,
        expected_uki_sha256: Hash,
        accepted_approvals: &[(&[u8], &[u8], &[u8])],
    ) -> Result<bool>;
    fn is_candidate_uki_present(&mut self, expected_uki_sha256: Hash) -> Result<bool> {
        let _ = expected_uki_sha256;
        Ok(false)
    }
    fn publish_transition(
        &mut self,
        uki_bytes: &[u8],
        approval_raw: &[u8],
        metadata_sig: &[u8],
        policy_sig: &[u8],
    ) -> Result<()>;
    fn publish_final(
        &mut self,
        approval_raw: &[u8],
        metadata_sig: &[u8],
        policy_sig: &[u8],
    ) -> Result<()>;
}

pub struct FilesystemCandidatePublisher {
    esp_uki_path: PathBuf,
    esp_approval_dir: PathBuf,
}

fn open_dir_nofollow(path: &Path, create_missing: bool) -> Result<File> {
    let mut components = path.components().peekable();
    let mut current = match components.peek() {
        Some(Component::RootDir) => {
            components.next();
            File::from(open(
                "/",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?)
        }
        Some(_) => File::from(open(
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?),
        None => anyhow::bail!("Empty directory path"),
    };
    for component in components {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => {
                let name_str = name
                    .to_str()
                    .context("Non-UTF-8 directory path component")?;
                let created = if create_missing {
                    match mkdirat(&current, name_str, Mode::from_bits_truncate(0o700)) {
                        Ok(()) => true,
                        Err(rustix::io::Errno::EXIST) => false,
                        Err(error) => return Err(error.into()),
                    }
                } else {
                    false
                };
                if created {
                    fsync(&current)?;
                }
                current = File::from(openat(
                    &current,
                    name_str,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )?);
            }
            _ => anyhow::bail!("Unsafe path component in {}", path.display()),
        }
    }
    Ok(current)
}

impl FilesystemCandidatePublisher {
    pub fn new(esp_uki_path: impl Into<PathBuf>, esp_approval_dir: impl Into<PathBuf>) -> Self {
        Self {
            esp_uki_path: esp_uki_path.into(),
            esp_approval_dir: esp_approval_dir.into(),
        }
    }

    fn read_if_present(path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
        let Some(parent) = path.parent() else {
            anyhow::bail!("Missing parent directory: {}", path.display());
        };
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            anyhow::bail!("Invalid filename: {}", path.display());
        };
        let dir = match open_dir_nofollow(parent, false) {
            Ok(dir) => dir,
            Err(error)
                if error
                    .downcast_ref::<rustix::io::Errno>()
                    .is_some_and(|e| *e == rustix::io::Errno::NOENT) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        Self::read_opened(&dir, file_name, path, limit).map(|value| value.map(|(_, data)| data))
    }

    fn read_opened(
        dir: &File,
        file_name: &str,
        path: &Path,
        limit: usize,
    ) -> Result<Option<(File, Vec<u8>)>> {
        let entry = match openat(
            dir,
            file_name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let meta = entry.metadata()?;
        ensure!(
            meta.is_file() && meta.nlink() == 1,
            "Unsafe ESP file (non-regular or hardlinked): {}",
            path.display()
        );
        let fd_path = format!("/proc/self/fd/{}", entry.as_raw_fd());
        let file = File::open(fd_path)?;
        let opened_meta = file.metadata()?;
        ensure!(
            opened_meta.dev() == meta.dev() && opened_meta.ino() == meta.ino(),
            "ESP file changed while opening: {}",
            path.display()
        );
        let mut data = Vec::new();
        (&file).take(limit as u64 + 1).read_to_end(&mut data)?;
        ensure!(
            data.len() <= limit,
            "Oversized ESP file: {}",
            path.display()
        );
        Ok(Some((file, data)))
    }

    fn publish_atomic(path: &Path, data: &[u8], limit: usize) -> Result<()> {
        ensure!(
            data.len() <= limit,
            "Oversized ESP replacement: {}",
            path.display()
        );
        let parent = path
            .parent()
            .context("Missing parent directory for ESP file")?;
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .context("Invalid ESP filename")?;
        let dir = open_dir_nofollow(parent, true)?;
        if let Some((file, existing)) = Self::read_opened(&dir, file_name, path, limit)?
            && existing.as_slice() == data
        {
            fsync(&file)?;
            fsync(&dir)?;
            return Ok(());
        }
        let temp_name = temporary_name(file_name);
        let _ = unlinkat(&dir, temp_name.as_str(), rustix::fs::AtFlags::empty());
        let mut temp = File::from(openat(
            &dir,
            temp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )?);
        temp.write_all(data)?;
        fsync(&temp)?;
        renameat(&dir, temp_name.as_str(), &dir, file_name)?;
        fsync(&temp)?;
        fsync(&dir)?;
        Ok(())
    }
}

impl CandidatePublisher for FilesystemCandidatePublisher {
    fn is_candidate_uki_present(&mut self, expected_uki_sha256: Hash) -> Result<bool> {
        let Some(uki) = Self::read_if_present(&self.esp_uki_path, MAX_FILE_BYTES)? else {
            return Ok(false);
        };
        Ok(Sha256::digest(&uki).as_slice() == expected_uki_sha256)
    }

    fn is_candidate_published(
        &mut self,
        expected_uki_sha256: Hash,
        accepted_approvals: &[(&[u8], &[u8], &[u8])],
    ) -> Result<bool> {
        if !self.is_candidate_uki_present(expected_uki_sha256)? {
            return Ok(false);
        }
        let Some(raw_bundle) = Self::read_if_present(
            &self.esp_approval_dir.join(APPROVAL_BUNDLE_FILE),
            MAX_APPROVAL_BUNDLE,
        )?
        else {
            return Ok(false);
        };
        let Ok((approval, meta, policy)) = SignedApprovalBundle::decode_bytes(&raw_bundle) else {
            return Ok(false);
        };
        Ok(accepted_approvals.iter().any(|&(a, m, p)| {
            approval.as_slice() == a && meta.as_slice() == m && policy.as_slice() == p
        }))
    }

    fn publish_transition(
        &mut self,
        uki_bytes: &[u8],
        approval_raw: &[u8],
        metadata_sig: &[u8],
        policy_sig: &[u8],
    ) -> Result<()> {
        // Publish transition approval bundle FIRST (covers old | candidate) before swapping UKI bytes.
        self.publish_final(approval_raw, metadata_sig, policy_sig)?;
        Self::publish_atomic(&self.esp_uki_path, uki_bytes, MAX_FILE_BYTES)
    }

    fn publish_final(
        &mut self,
        approval_raw: &[u8],
        metadata_sig: &[u8],
        policy_sig: &[u8],
    ) -> Result<()> {
        let encoded = SignedApprovalBundle::encode(approval_raw, metadata_sig, policy_sig)?;
        Self::publish_atomic(
            &self.esp_approval_dir.join(APPROVAL_BUNDLE_FILE),
            &encoded,
            MAX_APPROVAL_BUNDLE,
        )
    }
}

pub struct RolloutPaths {
    pub lock_dir: PathBuf,
    pub active_dir: PathBuf,
    pub protected: bool,
}

impl Default for RolloutPaths {
    fn default() -> Self {
        Self {
            lock_dir: PathBuf::from(LOCK_DIRECTORY),
            active_dir: PathBuf::from(ACTIVE_DIRECTORY),
            protected: true,
        }
    }
}

pub struct StagedRolloutInputs<'a> {
    pub intent: &'a Intent,
    pub authorities: &'a RolloutAuthorities,
    pub approval_signer_pub: &'a [u8],
    pub writer_signer_pub: &'a [u8],
    pub candidate_uki: &'a [u8],
    pub transition_approval_json: &'a [u8],
    pub transition_metadata_sig: &'a [u8],
    pub transition_policy_sig: &'a [u8],
    pub transition_write_sig: &'a [u8],
    pub final_approval_json: &'a [u8],
    pub final_metadata_sig: &'a [u8],
    pub final_policy_sig: &'a [u8],
    pub final_write_sig: &'a [u8],
}

struct VerifiedStageBundle {
    authorities: RolloutAuthorities,
    writer_signer: Public,
    candidate_uki: Vec<u8>,
    transition_approval_raw: Vec<u8>,
    transition_metadata_sig: Vec<u8>,
    transition_policy_sig: Vec<u8>,
    transition_write_sig: Signature,
    final_approval_raw: Vec<u8>,
    final_metadata_sig: Vec<u8>,
    final_policy_sig: Vec<u8>,
    final_write_sig: Signature,
}

fn validate_active_inventory(storage: &Storage) -> Result<()> {
    let entries = storage.inventory(MAX_ACTIVE_INVENTORY)?;
    let mut allowed: BTreeMap<String, (usize, bool)> = BTreeMap::new();
    for &(name, limit) in &ALLOWED_ACTIVE_FILES {
        allowed.insert(name.to_owned(), (limit, false));
        allowed.insert(temporary_name(name), (limit, true));
    }
    for entry in &entries {
        let name = std::str::from_utf8(entry).context("Non-UTF-8 active repository entry")?;
        let &(limit, is_temp) = allowed
            .get(name)
            .with_context(|| format!("Unexpected active-rollout repository entry: {name:?}"))?;
        let ok = if is_temp {
            storage.inspect_temporary(name, limit)?
        } else {
            storage.inspect_file(name, limit)?
        };
        ensure!(ok, "Active-rollout entry disappeared: {name}");
    }
    for required in [INTENT, JOURNAL] {
        ensure!(
            entries.iter().any(|entry| entry == required.as_bytes()),
            "Missing canonical active-rollout entry: {required}"
        );
    }
    Ok(())
}

fn build_active_rollout(
    intent: Intent,
    intent_sha256: Hash,
    phase: Phase,
) -> Result<ActiveRollout> {
    ensure!(intent.schema_version == 1, "Unsupported intent format");
    intent.root.validate()?;
    let anchor_definition = AnchorDefinition {
        index: intent.nv_index,
        authorization_policy: intent.nv_auth_policy,
    };
    let bound_manifest = intent.root.bind_manifest(intent.manifest);
    let rollout = Rollout::new(
        Anchor {
            name: anchor_definition.active_name()?,
            value: intent.predecessor,
        },
        intent.nonce,
        bound_manifest,
        intent.previous_boot_tuple,
        intent.candidate_tuple,
        intent.publication_boot,
    )?;
    let handoff = ExpectedHandoff {
        publication_boot: intent.publication_boot,
        manifest_sha256: bound_manifest,
        root: intent.root,
        anchor: rollout.transition_anchor(),
        unlock_tuple: intent.candidate_tuple,
    };
    Ok(ActiveRollout {
        anchor_definition,
        rollout,
        phase,
        handoff,
        intent,
        intent_sha256,
    })
}

impl ActiveRollout {
    fn load(storage: &Storage) -> Result<Self> {
        validate_active_inventory(storage)?;

        let intent_raw = storage
            .read_with_limit(INTENT, MAX_METADATA)?
            .context("Missing active rollout intent")?;
        let journal: Journal = serde_json::from_slice(
            &storage
                .read_with_limit(JOURNAL, MAX_METADATA)?
                .context("Missing active rollout phase")?,
        )?;
        ensure!(journal.schema_version == 1, "Unsupported phase format");
        let intent_sha256: Hash = Sha256::digest(&intent_raw).into();
        ensure!(
            journal.intent_sha256 == intent_sha256,
            "Phase does not match current rollout intent"
        );
        let intent: Intent = serde_json::from_slice(&intent_raw)?;
        build_active_rollout(intent, intent_sha256, journal.phase)
    }

    fn status(&self, anchor: Anchor) -> RolloutStatus {
        let anchor_position = self.rollout.anchor_position(anchor);
        RolloutStatus {
            phase: self.phase,
            anchor_position,
            phase_consistent: self.phase.permits(anchor_position),
            handoff_consistent: None,
        }
    }
}

fn acquire_lock_and_storage(paths: &RolloutPaths) -> Result<(GlobalTransactionLock, Storage)> {
    if paths.protected {
        let lock = GlobalTransactionLock::acquire()?;
        let storage = Storage::acquire_protected(&paths.active_dir)?;
        Ok((lock, storage))
    } else {
        let dir = open_unprivileged_dir(&paths.lock_dir)?;
        let uid = dir.metadata()?.uid();
        let lock = GlobalTransactionLock::acquire_in_dir(&dir, uid)?;
        let storage = Storage::acquire(&paths.active_dir)?;
        Ok((lock, storage))
    }
}

fn open_unprivileged_dir(path: &Path) -> Result<File> {
    Ok(File::from(rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?))
}

fn publish_journal(storage: &mut Storage, intent_sha256: Hash, phase: Phase) -> Result<()> {
    storage.recover_orphan(JOURNAL)?;
    let bytes = serde_json::to_vec(&Journal {
        schema_version: 1,
        intent_sha256,
        phase,
    })?;
    storage.publish(JOURNAL, &bytes)?;
    Ok(())
}

fn read_required_blob(storage: &Storage, name: &str, limit: usize) -> Result<Vec<u8>> {
    storage
        .read_with_limit(name, limit)?
        .with_context(|| format!("Missing staged rollout artifact: {name}"))
}

fn verify_stage_inputs(
    active: &ActiveRollout,
    tpm: &mut NativeTpm,
    inputs: &StagedRolloutInputs<'_>,
) -> Result<(Public, Signature, Signature)> {
    let authorities = inputs.authorities;
    authorities.validate()?;
    ensure!(
        authorities.anchor_policy.authorization_policy() == active.intent.nv_auth_policy,
        "Staged anchor policy does not match rollout intent"
    );

    let approval_signer = parse_sized_public(inputs.approval_signer_pub)?;
    let writer_signer = parse_sized_public(inputs.writer_signer_pub)?;

    ensure!(
        Sha256::digest(inputs.candidate_uki).as_slice() == active.intent.manifest,
        "Staged candidate UKI digest mismatches rollout intent"
    );
    let _ = verify_signed_uki(inputs.candidate_uki)?;
    ensure!(
        uki_pcr11_sha256(inputs.candidate_uki)? == active.intent.candidate_tuple.values[2],
        "Staged candidate UKI PCR 11 measurement mismatches rollout intent"
    );

    let anchor_name = active.anchor_definition.active_name()?;
    let transition_anchor = active.rollout.transition_anchor().value;
    let final_anchor = active.rollout.final_anchor().value;

    let verify_epoch_approval = |tpm: &mut NativeTpm,
                                 raw: &[u8],
                                 meta_sig: &[u8],
                                 pol_sig: &[u8],
                                 expected_anchor: Hash,
                                 expected_old: Option<UkiTuple>|
     -> Result<()> {
        let parsed: Approval = serde_json::from_slice(raw)?;
        parsed.validate()?;
        ensure!(
            parsed.anchor == expected_anchor
                && parsed.old == expected_old
                && parsed.candidate == active.intent.candidate_tuple
                && parsed.artifacts_sha256 == active.intent.manifest
                && parsed.root == active.intent.root
                && parsed.header_bytes == authorities.header_bytes,
            "Staged approval metadata does not match rollout intent"
        );
        tpm.verify_external_signature(
            &approval_signer,
            authorities.approval_signer,
            detached_approval_digest(raw),
            parse_canonical_signature(meta_sig)?,
        )?;
        let approved = approved_policy(
            expected_old,
            active.intent.candidate_tuple,
            anchor_name,
            expected_anchor,
        );
        tpm.verify_external_signature(
            &approval_signer,
            authorities.approval_signer,
            approval_message(approved, authorities.unseal_policy_ref),
            parse_canonical_signature(pol_sig)?,
        )?;
        Ok(())
    };

    verify_epoch_approval(
        tpm,
        inputs.transition_approval_json,
        inputs.transition_metadata_sig,
        inputs.transition_policy_sig,
        transition_anchor,
        Some(active.intent.previous_boot_tuple),
    )?;
    verify_epoch_approval(
        tpm,
        inputs.final_approval_json,
        inputs.final_metadata_sig,
        inputs.final_policy_sig,
        final_anchor,
        None,
    )?;

    let transition_commitment = match active.rollout.reconcile(
        Phase::TransitionIntent,
        &Observations {
            anchor: Some(Anchor {
                name: anchor_name,
                value: active.intent.predecessor,
            }),
            storage_reconciled: true,
            candidate_staged: true,
            candidate_published: false,
            final_policy_staged: false,
            current_boot: Some(active.intent.publication_boot),
            boot: None,
            unlock_phase_closed: true,
        },
    ) {
        super::tuple_rollout::Action::ExtendTransition { commitment } => commitment,
        _ => anyhow::bail!("Unable to derive transition commitment from rollout intent"),
    };
    let final_commitment = match active.rollout.reconcile(
        Phase::FinalizationIntent,
        &Observations {
            anchor: Some(active.rollout.transition_anchor()),
            storage_reconciled: true,
            candidate_staged: true,
            candidate_published: true,
            final_policy_staged: true,
            current_boot: Some([0xff; 16]),
            boot: Some(ObservedBoot {
                id: [0xff; 16],
                tuple: active.intent.candidate_tuple,
                method: UnlockMethod::IntendedTpmToken,
                unlock_anchor: active.rollout.transition_anchor(),
            }),
            unlock_phase_closed: true,
        },
    ) {
        super::tuple_rollout::Action::ExtendFinalization { commitment } => commitment,
        _ => anyhow::bail!("Unable to derive finalization commitment from rollout intent"),
    };

    let transition_write_sig = parse_canonical_signature(inputs.transition_write_sig)?;
    tpm.verify_external_signature(
        &writer_signer,
        authorities.anchor_policy.writer_signer,
        approval_message(
            write_approved_policy(
                active.intent.previous_boot_tuple.closed(),
                anchor_name,
                active.intent.predecessor,
                transition_commitment,
            ),
            authorities.anchor_policy.write_policy_ref,
        ),
        transition_write_sig.clone(),
    )?;

    let final_write_sig = parse_canonical_signature(inputs.final_write_sig)?;
    tpm.verify_external_signature(
        &writer_signer,
        authorities.anchor_policy.writer_signer,
        approval_message(
            write_approved_policy(
                active.intent.candidate_tuple.closed(),
                anchor_name,
                transition_anchor,
                final_commitment,
            ),
            authorities.anchor_policy.write_policy_ref,
        ),
        final_write_sig.clone(),
    )?;

    Ok((writer_signer, transition_write_sig, final_write_sig))
}

fn load_and_verify_staged(
    storage: &Storage,
    active: &ActiveRollout,
    tpm: &mut NativeTpm,
) -> Result<VerifiedStageBundle> {
    let authorities: RolloutAuthorities =
        serde_json::from_slice(&read_required_blob(storage, AUTHORITIES, MAX_METADATA)?)?;
    let approval_signer_pub = read_required_blob(storage, APPROVAL_SIGNER_PUB, MAX_TPM_BLOB)?;
    let writer_signer_pub = read_required_blob(storage, WRITER_SIGNER_PUB, MAX_TPM_BLOB)?;
    let candidate_uki = read_required_blob(storage, CANDIDATE_UKI, MAX_FILE_BYTES)?;
    let transition_approval_raw =
        read_required_blob(storage, TRANSITION_APPROVAL, MAX_APPROVAL_METADATA)?;
    let transition_metadata_sig =
        read_required_blob(storage, TRANSITION_METADATA_SIG, MAX_TPM_BLOB)?;
    let transition_policy_sig = read_required_blob(storage, TRANSITION_POLICY_SIG, MAX_TPM_BLOB)?;
    let transition_write_raw = read_required_blob(storage, TRANSITION_WRITE_SIG, MAX_TPM_BLOB)?;
    let final_approval_raw = read_required_blob(storage, FINAL_APPROVAL, MAX_APPROVAL_METADATA)?;
    let final_metadata_sig = read_required_blob(storage, FINAL_METADATA_SIG, MAX_TPM_BLOB)?;
    let final_policy_sig = read_required_blob(storage, FINAL_POLICY_SIG, MAX_TPM_BLOB)?;
    let final_write_raw = read_required_blob(storage, FINAL_WRITE_SIG, MAX_TPM_BLOB)?;

    let (writer_signer, transition_write_sig, final_write_sig) = verify_stage_inputs(
        active,
        tpm,
        &StagedRolloutInputs {
            intent: &active.intent,
            authorities: &authorities,
            approval_signer_pub: &approval_signer_pub,
            writer_signer_pub: &writer_signer_pub,
            candidate_uki: &candidate_uki,
            transition_approval_json: &transition_approval_raw,
            transition_metadata_sig: &transition_metadata_sig,
            transition_policy_sig: &transition_policy_sig,
            transition_write_sig: &transition_write_raw,
            final_approval_json: &final_approval_raw,
            final_metadata_sig: &final_metadata_sig,
            final_policy_sig: &final_policy_sig,
            final_write_sig: &final_write_raw,
        },
    )?;

    Ok(VerifiedStageBundle {
        authorities,
        writer_signer,
        candidate_uki,
        transition_approval_raw,
        transition_metadata_sig,
        transition_policy_sig,
        transition_write_sig,
        final_approval_raw,
        final_metadata_sig,
        final_policy_sig,
        final_write_sig,
    })
}

/// Stage a complete, signed rollout transaction inside the active repository
/// after validating all staged approvals against the TPM's signature checks.
pub fn stage_rollout(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    inputs: &StagedRolloutInputs<'_>,
) -> Result<()> {
    let (_lock, mut storage) = acquire_lock_and_storage(paths)?;
    ensure!(
        storage.read_with_limit(JOURNAL, MAX_METADATA)?.is_none(),
        "An active rollout transaction already exists; reconcile it before staging new work"
    );

    let intent_bytes = serde_json::to_vec(inputs.intent)?;
    let intent_sha256: Hash = Sha256::digest(&intent_bytes).into();
    let authorities_bytes = serde_json::to_vec(inputs.authorities)?;
    let active = build_active_rollout(inputs.intent.clone(), intent_sha256, Phase::Prepared)?;
    verify_stage_inputs(&active, tpm, inputs)?;
    let live_anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
    ensure!(
        live_anchor.value == active.intent.predecessor,
        "Live rollback anchor does not match staged rollout predecessor"
    );

    // Since `phase.json` is absent, sweep any leftover uncommitted staging artifacts
    // (or interrupted clears) after validating the candidate bundle above.
    let allowed_sweep: BTreeMap<String, usize> = ALLOWED_ACTIVE_FILES
        .into_iter()
        .flat_map(|(name, limit)| [(name.to_owned(), limit), (temporary_name(name), limit)])
        .collect();
    for entry in storage.inventory(MAX_ACTIVE_INVENTORY)? {
        let name = std::str::from_utf8(&entry).context("Non-UTF-8 active repository entry")?;
        ensure!(
            allowed_sweep.contains_key(name),
            "Unexpected entry in active rollout directory: {name:?}"
        );
        match unlinkat(storage.directory(), name, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }
    }
    fsync(storage.directory())?;

    for (name, bytes) in [
        (INTENT, intent_bytes.as_slice()),
        (AUTHORITIES, authorities_bytes.as_slice()),
        (APPROVAL_SIGNER_PUB, inputs.approval_signer_pub),
        (WRITER_SIGNER_PUB, inputs.writer_signer_pub),
        (CANDIDATE_UKI, inputs.candidate_uki),
        (TRANSITION_APPROVAL, inputs.transition_approval_json),
        (TRANSITION_METADATA_SIG, inputs.transition_metadata_sig),
        (TRANSITION_POLICY_SIG, inputs.transition_policy_sig),
        (TRANSITION_WRITE_SIG, inputs.transition_write_sig),
        (FINAL_APPROVAL, inputs.final_approval_json),
        (FINAL_METADATA_SIG, inputs.final_metadata_sig),
        (FINAL_POLICY_SIG, inputs.final_policy_sig),
        (FINAL_WRITE_SIG, inputs.final_write_sig),
    ] {
        storage.recover_orphan(name)?;
        storage.publish(name, bytes)?;
    }

    publish_journal(&mut storage, intent_sha256, Phase::Prepared)?;
    let verified = ActiveRollout::load(&storage)?;
    load_and_verify_staged(&storage, &verified, tpm)?;
    Ok(())
}

/// Reconcile and execute the active staged rollout under the global transaction
/// lock, gating every TPM NV write on the closed PCR phase, staged signature
/// verification, and fresh nonce-bound writer grant.
pub fn execute_active_rollout(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    authority: &mut impl WriterGrantAuthority,
    publisher: &mut impl CandidatePublisher,
    grant_ttl_secs: Option<i32>,
) -> Result<RolloutStepOutcome> {
    use super::tuple_rollout::Action;

    let (_lock, mut storage) = acquire_lock_and_storage(paths)?;
    for &(name, _) in &ALLOWED_ACTIVE_FILES {
        storage.recover_orphan(name)?;
    }
    let _ = &open_protected_directory; // Keep protected path boundary linked across all feature sets.

    for _ in 0..8 {
        let active = ActiveRollout::load(&storage)?;
        let bundle = load_and_verify_staged(&storage, &active, tpm)?;
        let anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
        let position = active.rollout.anchor_position(anchor);

        tpm.verify_phase_counter_support()?;
        let live_pcrs = tpm.early_pcr_observation()?;
        let closed_for_anchor = match position {
            AnchorPosition::Predecessor => {
                live_pcrs.tuple == active.intent.previous_boot_tuple.closed()
            }
            AnchorPosition::Transition | AnchorPosition::Final => {
                live_pcrs.tuple == active.intent.candidate_tuple.closed()
            }
            AnchorPosition::Unexpected => false,
        };

        let boot_id = boot_id_bytes(&current_boot_id()?)?;
        let candidate_published = match (active.phase, position) {
            (Phase::FinalizationIntent, AnchorPosition::Final) => {
                publisher.is_candidate_uki_present(active.intent.manifest)?
            }
            (Phase::Complete, AnchorPosition::Final) => publisher.is_candidate_published(
                active.intent.manifest,
                &[(
                    &bundle.final_approval_raw,
                    &bundle.final_metadata_sig,
                    &bundle.final_policy_sig,
                )],
            )?,
            _ => publisher.is_candidate_published(
                active.intent.manifest,
                &[(
                    &bundle.transition_approval_raw,
                    &bundle.transition_metadata_sig,
                    &bundle.transition_policy_sig,
                )],
            )?,
        };

        let observed_boot = if boot_id != active.intent.publication_boot
            && active
                .handoff
                .verify_live(tpm, &active.anchor_definition)
                .is_ok()
        {
            Some(ObservedBoot {
                id: boot_id,
                tuple: active.intent.candidate_tuple,
                method: UnlockMethod::IntendedTpmToken,
                unlock_anchor: active.rollout.transition_anchor(),
            })
        } else {
            None
        };

        let observations = Observations {
            anchor: Some(anchor),
            storage_reconciled: true,
            candidate_staged: true,
            candidate_published,
            final_policy_staged: true,
            current_boot: Some(boot_id),
            boot: observed_boot,
            unlock_phase_closed: closed_for_anchor,
        };

        match active.rollout.reconcile(active.phase, &observations) {
            Action::RecordTransitionIntent => {
                publish_journal(&mut storage, active.intent_sha256, Phase::TransitionIntent)?;
            }
            Action::ExtendTransition { commitment } => {
                tpm.extend_rollout_anchor(
                    AnchorExtendRequest {
                        definition: active.anchor_definition,
                        anchor_policy: bundle.authorities.anchor_policy,
                        writer_signer: &bundle.writer_signer,
                        closed_tuple: active.intent.previous_boot_tuple.closed(),
                        predecessor: active.intent.predecessor,
                        commitment,
                        write_policy_signature: bundle.transition_write_sig,
                        phase: "transition",
                        grant_ttl_secs,
                    },
                    authority,
                )?;
            }
            Action::PublishCandidate => {
                publisher.publish_transition(
                    &bundle.candidate_uki,
                    &bundle.transition_approval_raw,
                    &bundle.transition_metadata_sig,
                    &bundle.transition_policy_sig,
                )?;
            }
            Action::RecordAwaitingBoot => {
                publish_journal(&mut storage, active.intent_sha256, Phase::AwaitingBoot)?;
            }
            Action::AwaitTrustedCandidateBoot => {
                return Ok(RolloutStepOutcome::AwaitingCandidateBoot);
            }
            Action::RecordFinalizationIntent => {
                publish_journal(
                    &mut storage,
                    active.intent_sha256,
                    Phase::FinalizationIntent,
                )?;
            }
            Action::ExtendFinalization { commitment } => {
                tpm.extend_rollout_anchor(
                    AnchorExtendRequest {
                        definition: active.anchor_definition,
                        anchor_policy: bundle.authorities.anchor_policy,
                        writer_signer: &bundle.writer_signer,
                        closed_tuple: active.intent.candidate_tuple.closed(),
                        predecessor: active.rollout.transition_anchor().value,
                        commitment,
                        write_policy_signature: bundle.final_write_sig,
                        phase: "finalization",
                        grant_ttl_secs,
                    },
                    authority,
                )?;
            }
            Action::RecordComplete => {
                publisher.publish_final(
                    &bundle.final_approval_raw,
                    &bundle.final_metadata_sig,
                    &bundle.final_policy_sig,
                )?;
                publish_journal(&mut storage, active.intent_sha256, Phase::Complete)?;
            }
            Action::Complete => {
                return Ok(RolloutStepOutcome::Complete);
            }
            Action::StageCandidate | Action::StageFinalPolicy | Action::StopForRecovery => {
                anyhow::bail!(
                    "Rollout requires recovery (phase={:?}, anchor_position={:?}, phase_closed={})",
                    active.phase,
                    active.rollout.anchor_position(anchor),
                    closed_for_anchor,
                );
            }
        }
    }

    anyhow::bail!("Rollout reconciliation exceeded step bound")
}

/// Remove a verified `Complete` rollout from the active repository so a future
/// rollout can stage cleanly. Refuses any incomplete or mismatched state.
pub fn clear_completed_rollout(paths: &RolloutPaths, tpm: &mut NativeTpm) -> Result<()> {
    let (_lock, storage) = acquire_lock_and_storage(paths)?;
    let active = ActiveRollout::load(&storage)?;
    let anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
    ensure!(
        active.phase == Phase::Complete
            && active.rollout.anchor_position(anchor) == AnchorPosition::Final,
        "Cannot clear an active or unfinalized rollout"
    );
    let dir = storage.directory();
    // Unlink JOURNAL first so `phase.json` absent always indicates uncommitted/cleared work.
    for target in [JOURNAL, &temporary_name(JOURNAL)] {
        match unlinkat(dir, target, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }
    }
    for &(name, _) in &ALLOWED_ACTIVE_FILES {
        if name == JOURNAL {
            continue;
        }
        for target in [name, &temporary_name(name)] {
            match unlinkat(dir, target, rustix::fs::AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    fsync(dir)?;
    Ok(())
}

/// Acquire the global lock before opening protected persistent state, then
/// collect the anchor internally. Matching disk metadata remains only a
/// consistency observation, even when the phase and anchor agree.
pub fn inspect_active_rollout(check_handoff: bool) -> Result<RolloutStatus> {
    let _global_lock = GlobalTransactionLock::acquire()?;
    let storage = Storage::acquire_protected(Path::new(ACTIVE_DIRECTORY))?;
    let active = ActiveRollout::load(&storage)?;
    let mut tpm = NativeTpm::connect()?;
    let anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
    let mut status = active.status(anchor);
    if check_handoff {
        ensure!(
            status.anchor_position == AnchorPosition::Transition
                && matches!(
                    active.phase,
                    Phase::AwaitingBoot | Phase::FinalizationIntent
                ),
            "The active rollout is not awaiting candidate handoff verification"
        );
        active
            .handoff
            .verify_live(&mut tpm, &active.anchor_definition)?;
        status.handoff_consistent = Some(true);
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn final_approval_replaces_larger_transition_approval() {
        let dir = tempfile::tempdir().unwrap();
        let uki = dir.path().join("candidate.efi");
        let mut publisher = FilesystemCandidatePublisher::new(&uki, dir.path());
        let transition = br#"{"old":[4,7,11,12],"candidate":[4,7,11,12]}"#;
        let final_approval = br#"{"old":null,"candidate":[4,7,11,12]}"#;

        publisher
            .publish_transition(b"candidate", transition, b"meta", b"policy")
            .unwrap();
        publisher
            .publish_final(final_approval, b"meta", b"policy")
            .unwrap();
        assert_eq!(
            std::fs::read(dir.path().join(APPROVAL_BUNDLE_FILE)).unwrap(),
            SignedApprovalBundle::encode(final_approval, b"meta", b"policy").unwrap()
        );
    }

    fn fixture(path: &Path) -> (Storage, Vec<u8>) {
        let storage = Storage::acquire(path).unwrap();
        let tuple = UkiTuple {
            values: [[7; 32]; 4],
        };
        let intent = serde_json::to_vec(&json!({
            "schema_version": 1, "nv_index": 0x01000001, "nv_auth_policy": vec![1; 32],
            "predecessor": vec![2; 32], "nonce": vec![3; 32], "manifest": vec![4; 32],
            "previous_boot_tuple": tuple,
            "candidate_tuple": UkiTuple { values: [[8; 32]; 4] },
            "publication_boot": vec![6; 16],
            "root": { "uuid": vec![8; 16], "slot": 1, "header_sha256": vec![9; 32] }
        }))
        .unwrap();
        storage.publish(INTENT, &intent).unwrap();
        (storage, intent)
    }

    fn phase(storage: &Storage, phase: Phase, intent_bytes: &[u8]) {
        let intent_sha256: Hash = Sha256::digest(intent_bytes).into();
        storage
            .publish(
                JOURNAL,
                &serde_json::to_vec(
                    &json!({ "schema_version": 1, "phase": phase, "intent_sha256": intent_sha256 }),
                )
                .unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn recovered_transition_classifies_but_restored_journal_is_inconsistent() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, intent) = fixture(dir.path());
        phase(&storage, Phase::TransitionIntent, &intent);
        let loaded = ActiveRollout::load(&storage).unwrap();
        let active = loaded.rollout.transition_anchor();
        assert!(loaded.status(active).phase_consistent);
        assert_eq!(
            loaded.status(active).anchor_position,
            AnchorPosition::Transition
        );
        phase(&storage, Phase::Prepared, &intent);
        assert!(
            !ActiveRollout::load(&storage)
                .unwrap()
                .status(active)
                .phase_consistent
        );
    }

    #[test]
    fn missing_journal_and_unbound_journal_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, _) = fixture(dir.path());
        assert!(ActiveRollout::load(&storage).is_err());
        phase(&storage, Phase::Prepared, b"a different record");
        assert!(ActiveRollout::load(&storage).is_err());
    }
}
