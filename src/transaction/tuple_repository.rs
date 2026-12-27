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
            Approval, EmbeddedEnrollment, MAX_APPROVAL_BUNDLE, MAX_APPROVAL_METADATA, MAX_TPM_BLOB,
            RootBinding, SignedApprovalBundle, approval_generation_file, detached_approval_digest,
            uki_generation_file,
        },
        prospective::{
            FirmwarePreflightRequest, FirmwareProfile, MAX_CREDENTIAL_NAME, MAX_CREDENTIALS_COUNT,
            extract_candidate_enrollment, extract_uki_cmdline, insyde_credentials_archive,
            insyde_prospective_uki_tuple, insyde_verified_baseline, ovmf_verified_baseline,
            prospective_uki_tuple, sha256_extend, uki_pcr11_sha256, validate_credential_file,
            validate_historical_root_cmdline, validate_normal_root_cmdline,
            verify_firmware_preflight, verify_ovmf_dbx_migration,
            verify_ovmf_dbx_migration_preflight, verify_signed_uki,
        },
        tuple_handoff::{
            ExpectedHandoff, HANDOFF_DIRECTORY, Handoff, boot_id_bytes, verify_esp_mount,
        },
    },
    platform::{
        linux::current_boot_id, lock::GlobalTransactionLock, protected::open_protected_directory,
    },
    policy::{
        Hash,
        tuple::{
            AnchorPolicy, Sha256Name, UkiTuple, approval_message, approved_policy,
            canonical_unseal_policy_ref, disposable_unseal_policy_ref, unseal_policy,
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
use rustix::fs::{
    AtFlags, Mode, OFlags, RenameFlags, fstatfs, fsync, open, openat, renameat_with, statat,
    unlinkat,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Component, Path, PathBuf},
};
use tss_esapi::{
    interface_types::algorithm::HashingAlgorithm,
    structures::{Public, Signature},
    traits::Marshall,
};

const LOCK_DIRECTORY: &str = "/run/omafaze-disk";
const ACTIVE_DIRECTORY: &str = "/var/lib/omafaze-disk/active";
const INTENT: &str = "intent.json";
const JOURNAL: &str = "phase.json";
const MIGRATION_OWNERSHIP: &str = "migration-ownership.json";
const ESP_WRITEBACK_FAULT: &str = "esp-preparation";
const RECOVERY_AUTH: &str = "recovery-auth.json";
const RECOVERY_AUTH_SIG: &str = "recovery-auth.sig";
const RECOVERY_FORENSIC: &str = "recovery-forensic.json";
const AUTHORITIES: &str = "authorities.json";
const APPROVAL_SIGNER_PUB: &str = "approval-signer.pub";
const WRITER_SIGNER_PUB: &str = "writer-signer.pub";
const CANDIDATE_UKI: &str = "candidate.efi";
const TARGET_BASELINE: &str = "target-baseline.json";
const TARGET_LOADER: &str = "target-loader.efi";
const TARGET_PK_ESL: &str = "target-pk.esl";
const TARGET_KEK_ESL: &str = "target-kek.esl";
const TARGET_DB_ESL: &str = "target-db.esl";
const TARGET_DBX_ESL: &str = "target-dbx.esl";
const TARGET_DBX_PREDECESSOR_ESL: &str = "target-dbx-predecessor.esl";
const TARGET_DBX_UPDATE: &str = "target-dbx-update.bin";
const TARGET_DBX_RECOVERY: &str = "target-dbx-recovery.efi";
const TARGET_AUTHORITY_ESL: &str = "target-authority.esl";
const TARGET_EVENT_LOG: &str = "target-event-log.bin";
const TARGET_CREDENTIALS: &str = "target-credentials.bin";
const TARGET_CURRENT_UKI: &str = "target-current.efi";
const TRANSITION_APPROVAL: &str = "transition-approval.json";
const TRANSITION_METADATA_SIG: &str = "transition-metadata.sig";
const TRANSITION_POLICY_SIG: &str = "transition-policy.sig";
const TRANSITION_WRITE_SIG: &str = "transition-write.sig";
const FINAL_APPROVAL: &str = "final-approval.json";
const FINAL_METADATA_SIG: &str = "final-metadata.sig";
const FINAL_POLICY_SIG: &str = "final-policy.sig";
const FINAL_WRITE_SIG: &str = "final-write.sig";
const CANCEL_APPROVAL: &str = "cancel-approval.json";
const CANCEL_METADATA_SIG: &str = "cancel-metadata.sig";
const CANCEL_POLICY_SIG: &str = "cancel-policy.sig";
const CANCEL_WRITE_SIG: &str = "cancel-write.sig";
const MAX_METADATA: usize = 16 * 1024;
const MAX_ESL_BYTES: usize = 4 * 1024 * 1024;
const MAX_EVENT_LOG_BYTES: usize = 1024 * 1024;
const MAX_STAGED_ACTIVE_BYTES: usize = 512 * 1024 * 1024;
const MAX_ACTIVE_INVENTORY: usize = 72;
/// Loader-credential bundle (`target-credentials.bin`): magic +
/// u32le count + per-file u32le name_len/name/u32le data_len/data.
/// Carries the ESP loader credential files (ciphertext blobs) whose
/// packed cpio archive is measured into PCR 12 on Insyde firmware.
/// Shared byte format with omafaze-omarchy-sync (producer) and
/// scripts/native-production-bundle.py (pass-through).
const CREDENTIALS_BUNDLE_MAGIC: &[u8; 8] = b"OMFCRD1\0";
pub use crate::boot::prospective::MAX_CREDENTIALS_BUNDLE;
const PROC_SUPER_MAGIC: u64 = 0x9fa0;
const EFIVARFS_MAGIC: u64 = 0xde5e_81e4;
#[cfg(any(
    test,
    all(feature = "disposable-issuer", not(feature = "production-issuer"))
))]
const FS_IMMUTABLE_FL: std::ffi::c_long = 0x0000_0010;
#[cfg(any(
    test,
    all(feature = "disposable-issuer", not(feature = "production-issuer"))
))]
const FS_IOC_GETFLAGS_OP: rustix::ioctl::Opcode =
    rustix::ioctl::opcode::read::<std::ffi::c_long>(b'f', 1);
#[cfg(any(
    test,
    all(feature = "disposable-issuer", not(feature = "production-issuer"))
))]
const FS_IOC_SETFLAGS_OP: rustix::ioctl::Opcode =
    rustix::ioctl::opcode::write::<std::ffi::c_long>(b'f', 2);

const ALLOWED_ACTIVE_FILES: [(&str, usize); 36] = [
    (INTENT, MAX_METADATA),
    (JOURNAL, MAX_METADATA),
    (MIGRATION_OWNERSHIP, MAX_METADATA),
    (ESP_WRITEBACK_FAULT, MAX_METADATA),
    (RECOVERY_AUTH, MAX_METADATA),
    (RECOVERY_AUTH_SIG, MAX_TPM_BLOB),
    (RECOVERY_FORENSIC, MAX_METADATA),
    (AUTHORITIES, MAX_METADATA),
    (APPROVAL_SIGNER_PUB, MAX_TPM_BLOB),
    (WRITER_SIGNER_PUB, MAX_TPM_BLOB),
    (CANDIDATE_UKI, MAX_FILE_BYTES),
    (TARGET_BASELINE, MAX_METADATA),
    (TARGET_LOADER, MAX_FILE_BYTES),
    (TARGET_PK_ESL, MAX_ESL_BYTES),
    (TARGET_KEK_ESL, MAX_ESL_BYTES),
    (TARGET_DB_ESL, MAX_ESL_BYTES),
    (TARGET_DBX_ESL, MAX_ESL_BYTES),
    (TARGET_DBX_PREDECESSOR_ESL, MAX_ESL_BYTES),
    (TARGET_DBX_UPDATE, MAX_ESL_BYTES),
    (TARGET_DBX_RECOVERY, MAX_FILE_BYTES),
    (TARGET_AUTHORITY_ESL, MAX_ESL_BYTES),
    (TARGET_EVENT_LOG, MAX_EVENT_LOG_BYTES),
    (TARGET_CREDENTIALS, MAX_CREDENTIALS_BUNDLE),
    (TARGET_CURRENT_UKI, MAX_FILE_BYTES),
    (TRANSITION_APPROVAL, MAX_APPROVAL_METADATA),
    (TRANSITION_METADATA_SIG, MAX_TPM_BLOB),
    (TRANSITION_POLICY_SIG, MAX_TPM_BLOB),
    (TRANSITION_WRITE_SIG, MAX_TPM_BLOB),
    (FINAL_APPROVAL, MAX_APPROVAL_METADATA),
    (FINAL_METADATA_SIG, MAX_TPM_BLOB),
    (FINAL_POLICY_SIG, MAX_TPM_BLOB),
    (FINAL_WRITE_SIG, MAX_TPM_BLOB),
    (CANCEL_APPROVAL, MAX_APPROVAL_METADATA),
    (CANCEL_METADATA_SIG, MAX_TPM_BLOB),
    (CANCEL_POLICY_SIG, MAX_TPM_BLOB),
    (CANCEL_WRITE_SIG, MAX_TPM_BLOB),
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutAuthorities {
    pub schema_version: u32,
    pub approval_signer: Sha256Name,
    pub unseal_policy_ref: Hash,
    pub anchor_policy: AnchorPolicy,
    pub header_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetBaseline {
    pub schema_version: u32,
    pub profile: FirmwareProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationOwnership {
    PreUpdateCancelable,
    CancellationInProgress,
    FirmwareUpdateCommitted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationOwnershipRecord {
    pub schema_version: u32,
    pub intent_sha256: Hash,
    pub manifest: Hash,
    pub transition_anchor: Hash,
    pub cancel_anchor: Hash,
    pub final_anchor: Hash,
    pub predecessor_dbx_sha256: Hash,
    pub target_dbx_sha256: Hash,
    pub dbx_update_sha256: Hash,
    pub ownership: MigrationOwnership,
}

pub const RECOVERY_AUTH_SCHEMA_VERSION: u32 = 1;
pub const RECOVERY_INTENT_SCHEMA_VERSION: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryMode {
    TransitionUnexpectedBaseline,
    TransitionFirmwareRejected,
    CancelPostNvDrift,
    IdleUnexpectedBaseline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailedTransactionBinding {
    pub intent_sha256: Hash,
    pub manifest: Hash,
    pub intent_schema_version: u32,
    pub phase: Phase,
    pub migration_ownership: Option<MigrationOwnership>,
    pub target_dbx_sha256: Option<Hash>,
    pub dbx_update_sha256: Option<Hash>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedBaselineBinding {
    pub profile: FirmwareProfile,
    pub loader_sha256: Hash,
    pub pk_esl_sha256: Hash,
    pub kek_esl_sha256: Hash,
    pub db_esl_sha256: Hash,
    pub dbx_esl_sha256: Hash,
    pub authority_esl_sha256: Hash,
    pub credentials_bundle_sha256: Option<Hash>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryAuthorization {
    pub schema_version: u32,
    pub mode: RecoveryMode,
    pub nv_index: u32,
    pub nv_auth_policy: Hash,
    pub anchor_name: Sha256Name,
    pub witness_index: u32,
    pub witness_auth_policy: Hash,
    pub witness_name: Sha256Name,
    pub approval_signer: Sha256Name,
    pub writer_signer: Sha256Name,
    pub unseal_policy_ref: Hash,
    pub root: RootBinding,
    pub header_bytes: u64,
    pub predecessor_generation: u64,
    pub predecessor_anchor: Hash,
    pub predecessor_witness: Hash,
    pub ledger_enrollment: Hash,
    pub failed_transaction: Option<FailedTransactionBinding>,
    pub recovery_uki_sha256: Hash,
    pub recovery_base_tuple: UkiTuple,
    pub recovery_runtime_tuple: UkiTuple,
    pub baseline: TrustedBaselineBinding,
    pub candidate_manifest: Hash,
    pub candidate_tuple: UkiTuple,
    pub publication_boot: BootId,
    pub nonce: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForensicSourceRecord {
    pub schema_version: u32,
    pub failed_transaction: FailedTransactionBinding,
    pub archived_dir_name: String,
    pub preserved_at_anchor: Hash,
    pub preserved_at_generation: u64,
}

pub const DEFAULT_ISSUER_WRITE_BUDGET: u64 = 200;

fn default_issuer_write_budget() -> u64 {
    DEFAULT_ISSUER_WRITE_BUDGET
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerLedgerSnapshot {
    pub generation: u64,
    pub anchor: Anchor,
    pub witness: Anchor,
    pub enrollment_fingerprint: Hash,
    pub witness_index: u32,
    pub witness_auth_policy: Hash,
    pub witness_name: Sha256Name,
    pub nv_debits: u64,
    #[serde(default = "default_issuer_write_budget")]
    pub nv_budget_cap: u64,
    pub retry_origin_witness: Option<(Hash, Hash, Hash)>,
}

pub fn detached_recovery_auth_digest(raw_json: &[u8]) -> Hash {
    let mut digest = Sha256::new();
    digest.update(b"omafaze-disk/recovery-authorization/v1\0");
    digest.update(raw_json);
    digest.finalize().into()
}

pub fn recovery_intent_nonce(raw_json: &[u8], auth_nonce: Hash) -> Hash {
    let mut digest = Sha256::new();
    digest.update(b"omafaze-disk/recovery-intent-nonce/v1\0");
    digest.update(detached_recovery_auth_digest(raw_json));
    digest.update(auth_nonce);
    digest.finalize().into()
}

struct ActiveRollout {
    anchor_definition: AnchorDefinition,
    rollout: Rollout,
    phase: Phase,
    handoff: ExpectedHandoff,
    intent: Intent,
    intent_sha256: Hash,
    migration_ownership: Option<MigrationOwnershipRecord>,
    forensic_source: Option<ForensicSourceRecord>,
}

#[derive(Debug, Serialize)]
pub struct RolloutStatus {
    pub phase: Phase,
    pub anchor_position: AnchorPosition,
    pub phase_consistent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub migration_ownership: Option<MigrationOwnership>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff_consistent: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloutStepOutcome {
    AwaitingCandidateBoot,
    Complete,
}

#[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationDbxApplyOutcome {
    Applied,
    AlreadyTarget,
}

/// Identifies the exact installed rollout a disposable issuer is asked to
/// advance. Digests and predecessor come from an authenticated caller plan;
/// the issuer verifies them against the protected repository and live TPM.
#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerPlan {
    pub intent_sha256: Hash,
    pub manifest: Hash,
    pub predecessor: Hash,
}

#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedIssuerPreparation {
    pub plan: IssuerPlan,
    pub predecessor: Anchor,
    pub successor: Anchor,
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

pub struct FilesystemCandidatePublisher {
    esp_uki_dir: PathBuf,
    esp_approval_dir: PathBuf,
    uki_dir: File,
    approval_dir: File,
}

#[cfg(all(feature = "fault-injection", debug_assertions))]
pub(crate) fn rollout_fault_point(point: &str) {
    if std::env::var("OMAFAZE_ROLLOUT_CUT").as_deref() == Ok(point) {
        eprintln!("OMAFAZE_ROLLOUT_CUT:{point}");
        loop {
            std::thread::park();
        }
    }
}

#[cfg(not(all(feature = "fault-injection", debug_assertions)))]
pub(crate) fn rollout_fault_point(_point: &str) {}

#[derive(Debug, thiserror::Error)]
#[error("ESP synchronization failed at {0}; authenticated repair is required")]
struct EspWritebackError(&'static str, #[source] rustix::io::Errno);

#[derive(Debug, thiserror::Error)]
#[error("ESP rejected temporary file preparation")]
struct TempPublicationRejected(#[source] std::io::Error);

fn temp_publication_error(error: std::io::Error) -> anyhow::Error {
    match error.raw_os_error() {
        Some(code)
            if code == rustix::io::Errno::NOSPC.raw_os_error()
                || code == rustix::io::Errno::ROFS.raw_os_error() =>
        {
            TempPublicationRejected(error).into()
        }
        _ => error.into(),
    }
}

fn sync_esp(file: &File, point: &'static str) -> Result<()> {
    #[cfg(all(feature = "fault-injection", debug_assertions))]
    if std::env::var("OMAFAZE_ROLLOUT_FAIL_SYNC").as_deref() == Ok(point) {
        return Err(EspWritebackError(point, rustix::io::Errno::IO).into());
    }
    fsync(file).map_err(|error| EspWritebackError(point, error))?;
    Ok(())
}

fn open_dir_nofollow(path: &Path) -> Result<File> {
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
    pub fn new(
        esp_uki_dir: impl Into<PathBuf>,
        esp_approval_dir: impl Into<PathBuf>,
    ) -> Result<Self> {
        let esp_uki_dir = esp_uki_dir.into();
        let esp_approval_dir = esp_approval_dir.into();
        Ok(Self {
            uki_dir: open_dir_nofollow(&esp_uki_dir)?,
            approval_dir: open_dir_nofollow(&esp_approval_dir)?,
            esp_uki_dir,
            esp_approval_dir,
        })
    }

    fn read_if_present(dir: &File, path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            anyhow::bail!("Invalid filename: {}", path.display());
        };
        let Some(mut file) = Self::open_existing(dir, file_name, path, limit)? else {
            return Ok(None);
        };
        let mut data = Vec::new();
        (&mut file).take(limit as u64 + 1).read_to_end(&mut data)?;
        ensure!(
            data.len() <= limit,
            "Oversized ESP file: {}",
            path.display()
        );
        Ok(Some(data))
    }

    fn open_existing(
        dir: &File,
        file_name: &str,
        path: &Path,
        limit: usize,
    ) -> Result<Option<File>> {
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
        let proc_dir = File::from(open(
            "/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(
            fstatfs(&proc_dir)?.f_type as u64 == PROC_SUPER_MAGIC,
            "/proc is not procfs"
        );
        let fd_path = format!("/proc/self/fd/{}", entry.as_raw_fd());
        let file = File::open(fd_path)?;
        let opened_meta = file.metadata()?;
        ensure!(
            opened_meta.is_file()
                && opened_meta.nlink() == 1
                && opened_meta.dev() == meta.dev()
                && opened_meta.ino() == meta.ino(),
            "ESP file changed while opening: {}",
            path.display()
        );
        ensure!(
            opened_meta.len() <= limit as u64,
            "Oversized ESP file: {}",
            path.display()
        );
        Ok(Some(file))
    }

    fn stream_matches(file: &mut File, expected: &[u8]) -> Result<bool> {
        let mut buf = [0u8; 16 * 1024];
        let mut offset = 0usize;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                return Ok(offset == expected.len());
            }
            let Some(end) = offset.checked_add(n) else {
                return Ok(false);
            };
            if end > expected.len() || buf[..n] != expected[offset..end] {
                return Ok(false);
            }
            offset = end;
        }
    }

    fn stream_sha256(file: &mut File, limit: usize) -> Result<Hash> {
        let mut buf = [0u8; 16 * 1024];
        let mut hasher = Sha256::new();
        let mut total = 0usize;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total.checked_add(n).context("ESP file size overflow")?;
            ensure!(total <= limit, "Oversized ESP file");
            hasher.update(&buf[..n]);
        }
        Ok(hasher.finalize().into())
    }

    fn publish_immutable(dir: &File, path: &Path, data: &[u8], limit: usize) -> Result<()> {
        ensure!(
            data.len() <= limit,
            "Oversized ESP replacement: {}",
            path.display()
        );
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .context("Invalid ESP filename")?;
        if let Some(mut file) = Self::open_existing(dir, file_name, path, limit)? {
            ensure!(
                Self::stream_matches(&mut file, data)?,
                "Conflicting immutable ESP file: {}",
                path.display()
            );
            sync_esp(&file, "esp-existing-file")?;
            sync_esp(dir, "esp-existing-directory")?;
            return Ok(());
        }
        let temp_name = temporary_name(file_name);
        match unlinkat(dir, temp_name.as_str(), rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(temp_publication_error(error.into())),
        }
        rollout_fault_point("esp-before-create");
        let mut temp = File::from(
            openat(
                dir,
                temp_name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_bits_truncate(0o600),
            )
            .map_err(|error| temp_publication_error(error.into()))?,
        );
        if let Err(error) = temp.write_all(data) {
            let _ = unlinkat(dir, temp_name.as_str(), AtFlags::empty());
            return Err(temp_publication_error(error));
        }
        rollout_fault_point("esp-after-create");
        rollout_fault_point("esp-before-temp-sync");
        sync_esp(&temp, "esp-temp-file")?;
        rollout_fault_point("esp-after-temp-sync");
        rollout_fault_point("esp-before-rename");
        if let Err(error) = renameat_with(
            dir,
            temp_name.as_str(),
            dir,
            file_name,
            RenameFlags::NOREPLACE,
        ) {
            let _ = unlinkat(dir, temp_name.as_str(), AtFlags::empty());
            return Err(temp_publication_error(error.into()));
        }
        rollout_fault_point("esp-after-rename");
        sync_esp(&temp, "esp-renamed-file")?;
        rollout_fault_point("esp-before-directory-sync");
        sync_esp(dir, "esp-directory")?;
        rollout_fault_point("esp-after-directory-sync");
        let mut readback =
            Self::open_existing(dir, file_name, path, limit)?.with_context(|| {
                format!("Published ESP file missing after sync: {}", path.display())
            })?;
        ensure!(
            Self::stream_matches(&mut readback, data)?,
            "Published ESP file is not independently readable: {}",
            path.display()
        );
        rollout_fault_point("esp-after-readback");
        Ok(())
    }
    fn read_approval(&self, anchor: Hash) -> Result<Option<Vec<u8>>> {
        Self::read_if_present(
            &self.approval_dir,
            &self.esp_approval_dir.join(approval_generation_file(anchor)),
            MAX_APPROVAL_BUNDLE,
        )
    }

    fn uki_present(&self, expected: Hash) -> Result<bool> {
        let path = self.esp_uki_dir.join(uki_generation_file(expected));
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            anyhow::bail!("Invalid filename: {}", path.display());
        };
        let Some(mut file) = Self::open_existing(&self.uki_dir, file_name, &path, MAX_FILE_BYTES)?
        else {
            return Ok(false);
        };
        Ok(Self::stream_sha256(&mut file, MAX_FILE_BYTES)? == expected)
    }

    fn prepare_uki(&self, expected: Hash, uki: &[u8]) -> Result<()> {
        ensure!(
            Sha256::digest(uki).as_slice() == expected,
            "Candidate UKI digest mismatch"
        );
        Self::publish_immutable(
            &self.uki_dir,
            &self.esp_uki_dir.join(uki_generation_file(expected)),
            uki,
            MAX_FILE_BYTES,
        )
    }

    fn prepare_approval(&self, anchor: Hash, encoded: &[u8]) -> Result<()> {
        Self::publish_immutable(
            &self.approval_dir,
            &self.esp_approval_dir.join(approval_generation_file(anchor)),
            encoded,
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
    pub target_baseline: &'a TargetBaseline,
    pub target_loader: &'a [u8],
    pub target_pk_esl: &'a [u8],
    pub target_kek_esl: &'a [u8],
    pub target_db_esl: &'a [u8],
    pub target_dbx_esl: &'a [u8],
    /// OVMF prospective dbx migration (M3A): observed predecessor dbx
    /// and the authenticated update blob. Both must be present together
    /// to enter migration mode; both absent is ordinary mode.
    pub target_dbx_predecessor_esl: Option<&'a [u8]>,
    pub target_dbx_update: Option<&'a [u8]>,
    pub target_dbx_recovery: Option<&'a [u8]>,
    pub target_authority_esl: &'a [u8],
    pub target_event_log: Option<&'a [u8]>,
    pub target_current_uki: Option<&'a [u8]>,
    pub transition_approval_json: &'a [u8],
    pub transition_metadata_sig: &'a [u8],
    pub transition_policy_sig: &'a [u8],
    pub transition_write_sig: Option<&'a [u8]>,
    pub final_approval_json: &'a [u8],
    pub final_metadata_sig: &'a [u8],
    pub final_policy_sig: &'a [u8],
    pub final_write_sig: Option<&'a [u8]>,
    /// Forward-cancel bundle (old-only approval at the deterministic cancel
    /// anchor + cancel write approval). The production `stage` command
    /// requires all four; legacy test fixtures may omit the whole bundle,
    /// in which case cancel execution fails closed.
    pub cancel_approval_json: Option<&'a [u8]>,
    pub cancel_metadata_sig: Option<&'a [u8]>,
    pub cancel_policy_sig: Option<&'a [u8]>,
    pub cancel_write_sig: Option<&'a [u8]>,
    pub recovery_auth_json: Option<&'a [u8]>,
    pub recovery_auth_sig: Option<&'a [u8]>,
    /// Insyde profile only: loader credential files (name, contents)
    /// whose packed archive is measured into PCR 12. None = none.
    pub insyde_credentials: Option<&'a [(String, Vec<u8>)]>,
}

/// Encode loader credential files into the staged-bundle blob
/// format (see CREDENTIALS_BUNDLE_MAGIC). Names must be unique
/// plain filenames; total size is capped.
pub fn encode_insyde_credentials_bundle(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    ensure!(
        files.len() <= MAX_CREDENTIALS_COUNT,
        "Too many credential files in bundle"
    );
    let mut names = BTreeSet::new();
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(CREDENTIALS_BUNDLE_MAGIC);
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for (name, contents) in files {
        validate_credential_file(name, contents.len())?;
        ensure!(
            names.insert(name.clone()),
            "Duplicate credential filename: {name}"
        );
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(contents.len() as u32).to_le_bytes());
        out.extend_from_slice(contents);
    }
    ensure!(
        out.len() <= MAX_CREDENTIALS_BUNDLE,
        "Credentials bundle exceeds maximum size"
    );
    Ok(out)
}

/// Strictly decode a staged credentials bundle. Rejects truncation,
/// trailing bytes, duplicate/invalid names, and over-limit records.
pub fn decode_insyde_credentials_bundle(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    ensure!(
        bytes.len() <= MAX_CREDENTIALS_BUNDLE,
        "Credentials bundle exceeds maximum size"
    );
    ensure!(
        bytes.len() >= 12 && &bytes[..8] == CREDENTIALS_BUNDLE_MAGIC,
        "Invalid credentials bundle magic"
    );
    let count = u32::from_le_bytes(bytes[8..12].try_into()?) as usize;
    ensure!(
        count <= MAX_CREDENTIALS_COUNT,
        "Too many credential files in bundle"
    );
    let mut cursor = 12usize;
    let mut names = BTreeSet::new();
    let mut files = Vec::with_capacity(count);
    for _ in 0..count {
        ensure!(cursor + 4 <= bytes.len(), "Truncated credentials bundle");
        let name_len = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into()?) as usize;
        cursor += 4;
        ensure!(
            name_len <= MAX_CREDENTIAL_NAME && cursor + name_len <= bytes.len(),
            "Truncated or oversized credential filename"
        );
        let name = std::str::from_utf8(&bytes[cursor..cursor + name_len])
            .context("Credential filename is not valid UTF-8")?
            .to_owned();
        cursor += name_len;
        ensure!(cursor + 4 <= bytes.len(), "Truncated credentials bundle");
        let data_len = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into()?) as usize;
        cursor += 4;
        validate_credential_file(&name, data_len)?;
        ensure!(
            names.insert(name.clone()),
            "Duplicate credential filename: {name}"
        );
        ensure!(
            cursor + data_len <= bytes.len(),
            "Truncated credential file contents"
        );
        files.push((name, bytes[cursor..cursor + data_len].to_vec()));
        cursor += data_len;
    }
    ensure!(
        cursor == bytes.len(),
        "Trailing bytes in credentials bundle"
    );
    Ok(files)
}

struct StagedBaselineInputs {
    target_baseline: TargetBaseline,
    target_loader: Vec<u8>,
    target_pk_esl: Vec<u8>,
    target_kek_esl: Vec<u8>,
    target_db_esl: Vec<u8>,
    target_dbx_esl: Vec<u8>,
    target_dbx_predecessor_esl: Option<Vec<u8>>,
    target_dbx_recovery: Option<Vec<u8>>,
    target_authority_esl: Vec<u8>,
    target_event_log: Option<Vec<u8>>,
    insyde_credentials: Option<Vec<(String, Vec<u8>)>>,
}

impl StagedBaselineInputs {
    fn derive_uki_tuple(&self, uki_bytes: &[u8]) -> Result<UkiTuple> {
        let (tuple, _) = derive_uki_tuple_from_baseline(
            self.target_baseline.profile,
            uki_bytes,
            &self.target_loader,
            &self.target_pk_esl,
            &self.target_kek_esl,
            &self.target_db_esl,
            &self.target_dbx_esl,
            &self.target_authority_esl,
            self.target_event_log.as_deref(),
            self.insyde_credentials.as_deref(),
        )?;
        Ok(tuple)
    }

    fn derive_predecessor_ovmf_tuple(&self, uki_bytes: &[u8]) -> Result<UkiTuple> {
        ensure!(
            self.target_baseline.profile == FirmwareProfile::OvmfSystemdStubV1,
            "Predecessor dbx OVMF baseline derivation requires OVMF profile"
        );
        let predecessor_dbx = self
            .target_dbx_predecessor_esl
            .as_deref()
            .context("Missing staged predecessor dbx ESL")?;
        let (tuple, _) = derive_uki_tuple_from_baseline(
            FirmwareProfile::OvmfSystemdStubV1,
            uki_bytes,
            &self.target_loader,
            &self.target_pk_esl,
            &self.target_kek_esl,
            &self.target_db_esl,
            predecessor_dbx,
            &self.target_authority_esl,
            self.target_event_log.as_deref(),
            self.insyde_credentials.as_deref(),
        )?;
        Ok(tuple)
    }
}

struct VerifiedStageBundle {
    authorities: RolloutAuthorities,
    approval_signer: Public,
    writer_signer: Public,
    candidate_uki: Vec<u8>,
    baseline: StagedBaselineInputs,
    dbx_update_sha256: Option<Hash>,
    recovery_auth: Option<SignedRecoveryAuthorization>,
    transition_approval_raw: Vec<u8>,
    transition_metadata_sig: Vec<u8>,
    transition_policy_sig: Vec<u8>,
    transition_write_sig: Option<Signature>,
    final_approval_raw: Vec<u8>,
    final_metadata_sig: Vec<u8>,
    final_policy_sig: Vec<u8>,
    final_write_sig: Option<Signature>,
    cancel_approval_raw: Option<Vec<u8>>,
    cancel_metadata_sig: Option<Vec<u8>>,
    cancel_policy_sig: Option<Vec<u8>>,
    cancel_write_sig: Option<Signature>,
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

fn validate_migration_ownership_phase(phase: Phase, ownership: MigrationOwnership) -> Result<()> {
    match ownership {
        MigrationOwnership::PreUpdateCancelable => ensure!(
            matches!(
                phase,
                Phase::Prepared | Phase::TransitionIntent | Phase::AwaitingBoot
            ),
            "Migration ownership pre_update_cancelable is incompatible with phase {phase:?}"
        ),
        MigrationOwnership::CancellationInProgress => ensure!(
            matches!(
                phase,
                Phase::AwaitingBoot | Phase::CancelIntent | Phase::Complete
            ),
            "Migration ownership cancellation_in_progress is incompatible with phase {phase:?}"
        ),
        MigrationOwnership::FirmwareUpdateCommitted => ensure!(
            matches!(
                phase,
                Phase::AwaitingBoot | Phase::FinalizationIntent | Phase::Complete
            ),
            "Migration ownership firmware_update_committed is incompatible with phase {phase:?}"
        ),
    }
    Ok(())
}

fn load_verified_migration_ownership(
    storage: &Storage,
    intent_sha256: Hash,
    intent: &Intent,
    rollout: &Rollout,
    phase: Phase,
) -> Result<Option<MigrationOwnershipRecord>> {
    let raw = storage.read_with_limit(MIGRATION_OWNERSHIP, MAX_METADATA)?;
    if intent.schema_version != 2 {
        ensure!(
            raw.is_none(),
            "Non-migration rollout must not carry migration ownership state"
        );
        return Ok(None);
    }
    let bytes = raw.context("Missing durable migration ownership record")?;
    let record: MigrationOwnershipRecord = serde_json::from_slice(&bytes)?;
    ensure!(
        record.schema_version == 1,
        "Unsupported migration ownership record version"
    );
    ensure!(
        record.intent_sha256 == intent_sha256
            && record.manifest == intent.manifest
            && record.transition_anchor == rollout.transition_anchor().value
            && record.cancel_anchor == rollout.cancel_anchor().value
            && record.final_anchor == rollout.final_anchor().value,
        "Migration ownership record does not match the protected rollout identity"
    );
    validate_migration_ownership_phase(phase, record.ownership)?;
    Ok(Some(record))
}

fn publish_migration_ownership(
    storage: &mut Storage,
    active: &ActiveRollout,
    predecessor_dbx: &[u8],
    target_dbx: &[u8],
    dbx_update: &[u8],
    ownership: MigrationOwnership,
) -> Result<()> {
    validate_migration_ownership_phase(active.phase, ownership)?;
    storage.recover_orphan(MIGRATION_OWNERSHIP)?;
    let record = MigrationOwnershipRecord {
        schema_version: 1,
        intent_sha256: active.intent_sha256,
        manifest: active.intent.manifest,
        transition_anchor: active.rollout.transition_anchor().value,
        cancel_anchor: active.rollout.cancel_anchor().value,
        final_anchor: active.rollout.final_anchor().value,
        predecessor_dbx_sha256: Sha256::digest(predecessor_dbx).into(),
        target_dbx_sha256: Sha256::digest(target_dbx).into(),
        dbx_update_sha256: Sha256::digest(dbx_update).into(),
        ownership,
    };
    storage.publish(MIGRATION_OWNERSHIP, &serde_json::to_vec(&record)?)?;
    Ok(())
}

fn recovery_archive_name(intent_sha256: Hash, generation: u64) -> String {
    format!(
        "recovery-forensic-{}-gen{generation}",
        hex::encode(intent_sha256)
    )
}

fn load_verified_forensic_source(
    storage: &Storage,
    intent: &Intent,
) -> Result<Option<ForensicSourceRecord>> {
    let raw = storage.read_with_limit(RECOVERY_FORENSIC, MAX_METADATA)?;
    if intent.schema_version != RECOVERY_INTENT_SCHEMA_VERSION {
        ensure!(
            raw.is_none(),
            "Non-recovery rollout must not carry recovery forensic state"
        );
        return Ok(None);
    }
    let Some(bytes) = raw else {
        return Ok(None);
    };
    let record: ForensicSourceRecord = serde_json::from_slice(&bytes)?;
    ensure!(
        record.schema_version == 1
            && record.archived_dir_name
                == recovery_archive_name(
                    record.failed_transaction.intent_sha256,
                    record.preserved_at_generation,
                ),
        "Malformed recovery forensic source record"
    );
    Ok(Some(record))
}

fn build_active_rollout(
    intent: Intent,
    intent_sha256: Hash,
    phase: Phase,
    migration_ownership: Option<MigrationOwnershipRecord>,
) -> Result<ActiveRollout> {
    ensure!(
        matches!(intent.schema_version, 1..=3),
        "Unsupported intent format"
    );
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
        migration_ownership,
        forensic_source: None,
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
        ensure!(
            matches!(intent.schema_version, 1..=3),
            "Unsupported active intent format"
        );
        if intent.schema_version != RECOVERY_INTENT_SCHEMA_VERSION {
            ensure!(
                storage
                    .read_with_limit(RECOVERY_AUTH, MAX_METADATA)?
                    .is_none()
                    && storage
                        .read_with_limit(RECOVERY_AUTH_SIG, MAX_TPM_BLOB)?
                        .is_none(),
                "Non-recovery rollout must not carry recovery authorization artifacts"
            );
        }
        let mut active = build_active_rollout(intent, intent_sha256, journal.phase, None)?;
        active.migration_ownership = load_verified_migration_ownership(
            storage,
            intent_sha256,
            &active.intent,
            &active.rollout,
            active.phase,
        )?;
        active.forensic_source = load_verified_forensic_source(storage, &active.intent)?;
        Ok(active)
    }

    fn status(&self, anchor: Anchor) -> RolloutStatus {
        let anchor_position = self.rollout.anchor_position(anchor);
        RolloutStatus {
            phase: self.phase,
            anchor_position,
            phase_consistent: self.phase.permits(anchor_position),
            migration_ownership: self.migration_ownership.as_ref().map(|r| r.ownership),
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
    rollout_fault_point("before-journal");
    storage.publish(JOURNAL, &bytes)?;
    rollout_fault_point("after-journal");
    Ok(())
}

fn require_no_writeback_fault(storage: &Storage) -> Result<()> {
    let temp = temporary_name(ESP_WRITEBACK_FAULT);
    let temp_missing = match statat(
        storage.directory(),
        temp.as_str(),
        AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Err(rustix::io::Errno::NOENT) => true,
        Ok(_) => false,
        Err(error) => return Err(error.into()),
    };
    ensure!(
        storage
            .read_with_limit(ESP_WRITEBACK_FAULT, MAX_METADATA)?
            .is_none()
            && temp_missing,
        "Unresolved ESP preparation requires authenticated repair before proceeding"
    );
    Ok(())
}

fn prepare_esp(storage: &mut Storage, prepare: impl FnOnce() -> Result<()>) -> Result<()> {
    // A kill or ambiguous I/O result must not turn cached equality into
    // authority. Close this record only after the durability barrier.
    storage.publish(
        ESP_WRITEBACK_FAULT,
        b"ESP preparation in progress; preserve the live approval and verify repair independently.\n",
    )?;
    let result = prepare();
    let known_rejection = result
        .as_ref()
        .is_err_and(|error| error.is::<TempPublicationRejected>());
    if result.is_ok() || known_rejection {
        unlinkat(storage.directory(), ESP_WRITEBACK_FAULT, AtFlags::empty())?;
        fsync(storage.directory())?;
    }
    result
}

struct StagedReadBudget {
    used: usize,
    limit: usize,
}

impl StagedReadBudget {
    fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }

    fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.used)
    }

    fn charge(&mut self, len: usize) -> Result<()> {
        let next = self
            .used
            .checked_add(len)
            .context("Staged rollout aggregate read size overflow")?;
        ensure!(
            next <= self.limit,
            "Staged rollout aggregate read exceeds {} bytes",
            self.limit
        );
        self.used = next;
        Ok(())
    }

    fn check_slice_lengths(limit: usize, lengths: &[usize]) -> Result<()> {
        let mut budget = Self::new(limit);
        for &len in lengths {
            budget.charge(len)?;
        }
        Ok(())
    }

    fn read_required(&mut self, storage: &Storage, name: &str, limit: usize) -> Result<Vec<u8>> {
        let capped = limit.min(self.remaining());
        let bytes = read_required_blob(storage, name, capped)?;
        self.charge(bytes.len())?;
        Ok(bytes)
    }

    fn read_optional(
        &mut self,
        storage: &Storage,
        name: &str,
        limit: usize,
    ) -> Result<Option<Vec<u8>>> {
        let capped = limit.min(self.remaining());
        let bytes = storage.read_with_limit(name, capped)?;
        if let Some(ref data) = bytes {
            self.charge(data.len())?;
        }
        Ok(bytes)
    }
}

fn read_required_blob(storage: &Storage, name: &str, limit: usize) -> Result<Vec<u8>> {
    storage
        .read_with_limit(name, limit)?
        .with_context(|| format!("Missing staged rollout artifact: {name}"))
}

/// Cmdline admission context. `Strict` is for new candidate
/// admission (stage, transition, finalization): every current
/// mandatory parameter (including omafaze.esp) must be present.
/// `HistoricalRevocation` is scoped to authenticated
/// cancellation / terminal cleanup of an already-committed
/// rollout: it tolerates only the *absence* of omafaze.esp in a
/// candidate admitted before that contract existed. All other
/// checks (unlock, subvol, snapshot/quotes, esp-format-if-present)
/// are identical in both modes. This is never a generic bypass:
/// callers derive it from durable phase + verified anchor
/// position, and it cannot authorize a new transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmdlineAdmission {
    Strict,
    HistoricalRevocation,
}

fn cmdline_admission_for_phase(phase: Phase) -> CmdlineAdmission {
    match phase {
        Phase::CancelIntent | Phase::Complete => CmdlineAdmission::HistoricalRevocation,
        _ => CmdlineAdmission::Strict,
    }
}

fn validate_cmdline_for_admission(cmdline: &str, admission: CmdlineAdmission) -> Result<()> {
    match admission {
        CmdlineAdmission::Strict => validate_normal_root_cmdline(cmdline),
        CmdlineAdmission::HistoricalRevocation => validate_historical_root_cmdline(cmdline),
    }
}

fn verify_candidate_enrollment(
    tpm: &mut NativeTpm,
    active: &ActiveRollout,
    authorities: &RolloutAuthorities,
    approval_signer_pub: &[u8],
    candidate_uki: &[u8],
    admission: CmdlineAdmission,
) -> Result<()> {
    let cmdline = extract_uki_cmdline(candidate_uki)?;
    ensure!(
        !cmdline.contains("omarchy.restore=")
            && !cmdline.contains("subvolid=")
            && !cmdline.contains("/.snapshots"),
        "Refusing candidate UKI whose embedded .cmdline selects a snapshot or restore path"
    );
    // Native candidates carry a subvolume selector; enforce the exact
    // shared invariant here so every path (stage, legacy execute, issuer)
    // rejects before any ESP publication. Synthetic fixtures omit it
    // (protected staging and issuer preparation always enforce it).
    if cmdline.contains("subvol") {
        validate_cmdline_for_admission(&cmdline, admission)?;
    }
    let extracted = extract_candidate_enrollment(candidate_uki)?;
    let enrollment: EmbeddedEnrollment = serde_json::from_slice(&extracted.enrollment_json)?;
    enrollment.validate()?;
    ensure!(
        enrollment.nv_index == active.intent.nv_index
            && enrollment.nv_auth_policy == active.intent.nv_auth_policy
            && enrollment.signer_name == authorities.approval_signer
            && enrollment.policy_ref == authorities.unseal_policy_ref
            && enrollment.root_uuid == active.intent.root.uuid,
        "Candidate UKI embedded enrollment does not match rollout authorities or root UUID"
    );
    ensure!(
        extracted.signer_pub == approval_signer_pub,
        "Candidate UKI embedded signer public key does not match staged approval signer"
    );
    let sealed_pub = parse_sized_public(&extracted.sealed_pub)?;
    let sealed_attrs = sealed_pub.object_attributes();
    ensure!(
        sealed_pub.name_hashing_algorithm() == HashingAlgorithm::Sha256
            && sealed_attrs.fixed_tpm()
            && sealed_attrs.fixed_parent()
            && !sealed_attrs.user_with_auth()
            && sealed_pub.auth_policy().as_ref()
                == unseal_policy(authorities.approval_signer, authorities.unseal_policy_ref),
        "Candidate UKI embedded sealed object policy does not match enrollment"
    );
    let (priv_size, priv_body) = extracted
        .sealed_priv
        .split_at_checked(2)
        .context("Truncated candidate sealed.priv")?;
    ensure!(
        usize::from(u16::from_be_bytes(priv_size.try_into()?)) == priv_body.len()
            && !priv_body.is_empty(),
        "Invalid candidate sealed.priv TPM blob"
    );
    tpm.verify_sealed_enrollment(
        enrollment.parent_handle,
        enrollment.parent_name,
        &sealed_pub,
        priv_body,
    )?;
    Ok(())
}

struct StageVerifiedSignatures {
    writer_signer: Public,
    transition_write_sig: Option<Signature>,
    final_write_sig: Option<Signature>,
    cancel_write_sig: Option<Signature>,
    recovery_auth: Option<SignedRecoveryAuthorization>,
}

type SignedRecoveryAuthorization = (RecoveryAuthorization, Vec<u8>, Vec<u8>);

/// Named live-phase diagnostic for a tuple/PCR mismatch. Identifies
/// each PCR by index with the authorized forms' PCR11 values; never
/// substitutes live values into signed tuples.
fn phase_mismatch_diagnostic(
    what: &str,
    live: &UkiTuple,
    expected: &UkiTuple,
    forms: &[(&str, UkiTuple)],
) -> String {
    let forms_s = forms
        .iter()
        .map(|(name, f)| format!("{name} PCR11={}", hex::encode(f.values[2])))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "Live TPM {what} PCRs do not match staged tuple: \
         PCR4 {} (live {}, expected {}); PCR7 {} (live {}, expected {}); \
         PCR11 live {} matches no authorized phase ({forms_s}); \
         PCR12 {} (live {}, expected {})",
        if live.values[0] == expected.values[0] {
            "match"
        } else {
            "MISMATCH"
        },
        hex::encode(live.values[0]),
        hex::encode(expected.values[0]),
        if live.values[1] == expected.values[1] {
            "match"
        } else {
            "MISMATCH"
        },
        hex::encode(live.values[1]),
        hex::encode(expected.values[1]),
        hex::encode(live.values[2]),
        if live.values[3] == expected.values[3] {
            "match"
        } else {
            "MISMATCH"
        },
        hex::encode(live.values[3]),
        hex::encode(expected.values[3]),
    )
}

/// Authorized live form of a predecessor tuple at a userspace
/// transaction boundary. Genesis predecessors (recovery boot, no
/// early-unlock closure, phase services unmasked) present either
/// the closed form (if a closure happened) or the deterministic
/// genesis-runtime form (stub -> sysinit -> ready). Enrolled
/// predecessors present the closed form exactly: the initramfs
/// hook masks the userspace phase services to preserve it, and
/// the supported Omarchy initramfs has no systemd hook (hence no
/// enter/leave-initrd or os-separator extensions). The returned
/// form is the live tuple itself, for use as the extend request's
/// closed_tuple (PolicyPCR binds the actual form).
fn predecessor_phase_form(live: &UkiTuple, previous: &UkiTuple, genesis: bool) -> Result<UkiTuple> {
    let closed = previous.closed();
    if genesis {
        let runtime = ("genesis-runtime", previous.genesis_runtime());
        if *live == closed || *live == runtime.1 {
            return Ok(*live);
        }
        anyhow::bail!(
            "{}",
            phase_mismatch_diagnostic(
                "predecessor",
                live,
                previous,
                &[("closed", closed), runtime],
            )
        );
    }
    if *live == closed {
        return Ok(*live);
    }
    anyhow::bail!(
        "{}",
        phase_mismatch_diagnostic("predecessor", live, previous, &[("closed", closed)],)
    );
}

fn matches_recovery_runtime_forms(live: &UkiTuple, base: &UkiTuple) -> bool {
    *live == base.closed() || *live == base.genesis_runtime() || *live == base.genesis_sysinit()
}

fn extract_fallback_uki_entry(cmdline: &str) -> Result<Option<String>> {
    let mut found: Option<&str> = None;
    for token in cmdline.split_whitespace() {
        let Some(value) = token.strip_prefix("omafaze.fallback=") else {
            continue;
        };
        ensure!(
            found.is_none(),
            "Duplicate omafaze.fallback entry in candidate cmdline"
        );
        ensure!(
            !value.is_empty()
                && !value.starts_with('.')
                && !value.contains("..")
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
            "Malformed omafaze.fallback entry identifier"
        );
        found = Some(value);
    }
    Ok(found.filter(|v| v.ends_with(".efi")).map(str::to_owned))
}

#[allow(clippy::too_many_arguments)]
fn derive_uki_tuple_from_baseline(
    profile: FirmwareProfile,
    uki_bytes: &[u8],
    target_loader: &[u8],
    target_pk_esl: &[u8],
    target_kek_esl: &[u8],
    target_db_esl: &[u8],
    target_dbx_esl: &[u8],
    target_authority_esl: &[u8],
    target_event_log: Option<&[u8]>,
    insyde_credentials: Option<&[(String, Vec<u8>)]>,
) -> Result<(UkiTuple, Option<(Hash, Hash)>)> {
    let _ = verify_signed_uki(uki_bytes)?;
    match profile {
        FirmwareProfile::OvmfSystemdStubV1 => {
            let baseline = ovmf_verified_baseline(
                target_pk_esl,
                target_kek_esl,
                target_db_esl,
                target_dbx_esl,
                target_authority_esl,
                target_loader,
                uki_bytes,
            )?;
            // OVMF PCR 12: zero unless loader credentials are
            // staged, in which case the single credentials-archive
            // extend (same canonical packing as Insyde).
            let creds: &[(String, Vec<u8>)] = insyde_credentials.unwrap_or(&[]);
            let pcr12: Hash = if creds.is_empty() {
                [0u8; 32]
            } else {
                sha256_extend(
                    [0u8; 32],
                    Sha256::digest(insyde_credentials_archive(creds)?).into(),
                )
            };
            let derived =
                prospective_uki_tuple(baseline.pre_uki_pcr4, baseline.pcr7, pcr12, uki_bytes)?;
            Ok((derived, Some((baseline.pre_uki_pcr4, baseline.pcr7))))
        }
        FirmwareProfile::InsydeSystemdStubV1 => {
            let log = target_event_log
                .context("Insyde profile requires the target event log for baseline derivation")?;
            let credentials: &[(String, Vec<u8>)] = insyde_credentials.unwrap_or(&[]);
            let baseline = insyde_verified_baseline(
                log,
                uki_bytes,
                target_db_esl,
                target_dbx_esl,
                target_authority_esl,
                credentials,
            )?;
            let derived = insyde_prospective_uki_tuple(&baseline, uki_bytes)?;
            // Preflight values are checked against the log replay below;
            // encode the baseline (prefix, pcr7) for the shared check.
            Ok((derived, Some((baseline.pcr4_prefix, baseline.pcr7))))
        }
    }
}

/// Authorize live boot PCRs for forward cancellation at the transition
/// anchor: accepts the closed candidate boot, or (when recovery-activated
/// and predecessor publication verifies) either the predecessor recovery/closed
/// forms or the authenticated `omafaze.fallback=` recovery UKI named in
/// the staged candidate cmdline.
fn verify_migration_predecessor_uki(
    publisher: &FilesystemCandidatePublisher,
    bundle: &VerifiedStageBundle,
    predecessor_manifest: Hash,
) -> Result<()> {
    let predecessor_dbx = bundle
        .baseline
        .target_dbx_predecessor_esl
        .as_deref()
        .context("Missing staged predecessor dbx ESL")?;
    let path = publisher
        .esp_uki_dir
        .join(uki_generation_file(predecessor_manifest));
    let predecessor_bytes =
        FilesystemCandidatePublisher::read_if_present(&publisher.uki_dir, &path, MAX_FILE_BYTES)?
            .context("Missing independently selectable predecessor UKI on ESP")?;
    ensure!(
        Sha256::digest(&predecessor_bytes).as_slice() == predecessor_manifest,
        "Predecessor UKI bytes on ESP do not match signed cancel approval"
    );
    crate::boot::prospective::verify_signed_pe_with_db(
        &predecessor_bytes,
        &bundle.baseline.target_db_esl,
        predecessor_dbx,
    )
    .context("Predecessor UKI failed predecessor db/dbx signature verification")?;
    Ok(())
}

fn authorize_cancel_boot_phase_in(
    efivars_dir: &Path,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    active: &ActiveRollout,
    bundle: &VerifiedStageBundle,
    live: &UkiTuple,
    predecessor_anchor: Anchor,
) -> Result<UkiTuple> {
    let is_migration = active.intent.schema_version == 2;
    if is_migration {
        ensure_migration_predecessor_dbx_active_in(efivars_dir, bundle)?;
    }
    if candidate_phase_form(live, &active.intent.candidate_tuple).is_ok() {
        return Ok(*live);
    }
    if is_migration
        && predecessor_phase_form(live, &active.intent.previous_boot_tuple, false).is_ok()
    {
        let predecessor_manifest =
            verify_predecessor_publication(tpm, publisher, active, bundle, predecessor_anchor)?;
        verify_migration_predecessor_uki(publisher, bundle, predecessor_manifest)?;
        return Ok(*live);
    }
    let recovery = recovery_activation_for(active);
    ensure!(
        recovery,
        "Cancel preparation is in neither the closed candidate phase nor a recovery context"
    );
    let predecessor_manifest =
        verify_predecessor_publication(tpm, publisher, active, bundle, predecessor_anchor)?;
    if is_migration {
        verify_migration_predecessor_uki(publisher, bundle, predecessor_manifest)?;
    }
    if matches_recovery_runtime_forms(live, &active.intent.previous_boot_tuple) {
        return Ok(*live);
    }
    let candidate_cmdline = extract_uki_cmdline(&bundle.candidate_uki)?;
    if let Some(entry) = extract_fallback_uki_entry(&candidate_cmdline)? {
        let path = publisher.esp_uki_dir.join(&entry);
        let Some(fallback_bytes) = FilesystemCandidatePublisher::read_if_present(
            &publisher.uki_dir,
            &path,
            MAX_FILE_BYTES,
        )?
        else {
            anyhow::bail!("Configured fallback UKI {entry} is missing from the ESP");
        };
        let expected_digest = entry
            .strip_prefix("omafaze-recovery-")
            .and_then(|name| name.strip_suffix(".efi"));
        if let Some(expected_digest) = expected_digest {
            ensure!(
                hex::encode(Sha256::digest(&fallback_bytes)) == expected_digest,
                "Fallback UKI content does not match the signed recovery selector"
            );
        } else if bundle.authorities.unseal_policy_ref
            == crate::policy::tuple::canonical_unseal_policy_ref()
        {
            anyhow::bail!("Production Type #2 fallback must be named by its UKI digest");
        }
        if is_migration {
            let expected_recovery = bundle
                .baseline
                .target_dbx_recovery
                .as_deref()
                .context("Missing staged migration recovery UKI")?;
            ensure!(
                Sha256::digest(&fallback_bytes) == Sha256::digest(expected_recovery),
                "Fallback recovery UKI differs from staged migration recovery image"
            );
        }
        let fallback_cmdline = extract_uki_cmdline(&fallback_bytes)?;
        ensure!(
            !fallback_cmdline
                .split_whitespace()
                .any(|t| t.starts_with("omafaze.unlock=")),
            "Configured fallback UKI {entry} unexpectedly carries omafaze.unlock"
        );
        let fallback_tuple = if is_migration {
            bundle
                .baseline
                .derive_predecessor_ovmf_tuple(&fallback_bytes)?
        } else {
            bundle.baseline.derive_uki_tuple(&fallback_bytes)?
        };
        if matches_recovery_runtime_forms(live, &fallback_tuple) {
            return Ok(*live);
        }
    }
    predecessor_phase_form(live, &active.intent.previous_boot_tuple, recovery)
}

/// Authorized live form of a candidate tuple at finalization/cancel
/// preparation in an enrolled boot: the closed form exactly (the
/// initramfs hook masks the phase services to preserve it).
/// Handoff verification remains separately required by callers;
/// a runtime match alone never authorizes.
fn candidate_phase_form(live: &UkiTuple, candidate: &UkiTuple) -> Result<UkiTuple> {
    let closed = candidate.closed();
    if *live == closed {
        return Ok(*live);
    }
    anyhow::bail!(
        "{}",
        phase_mismatch_diagnostic("candidate", live, candidate, &[("closed", closed)],)
    );
}

/// Stage-time predecessor phase admission: exact signed tuple, its
/// closed form, or the genesis/enrolled runtime form appropriate
/// to the predecessor kind. Exact PCR4/PCR7/PCR12 equality is
/// required in every case (the forms share those values).
fn stage_predecessor_phase(live: &UkiTuple, previous: &UkiTuple, genesis: bool) -> Result<()> {
    if *live == *previous {
        return Ok(());
    }
    predecessor_phase_form(live, previous, genesis).map(|_| ())
}

/// Shared live-state validation for stage and the read-only
/// validate-bundle --live-check readiness gate: predecessor PCR
/// phase (named diagnostics) then live anchor value. Creates no
/// transaction state and advances no TPM NV.
fn verify_live_stage_state(tpm: &mut NativeTpm, active: &ActiveRollout) -> Result<()> {
    let live_pcrs = tpm.early_pcr_observation()?;
    stage_predecessor_phase(
        &live_pcrs.tuple,
        &active.intent.previous_boot_tuple,
        recovery_activation_for(active),
    )?;
    let live_anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
    ensure!(
        live_anchor.value == active.intent.predecessor,
        "Live rollback anchor does not match staged rollout predecessor"
    );
    Ok(())
}

const DEFAULT_EFIVARS_DIRECTORY: &str = "/sys/firmware/efi/efivars";
use crate::boot::{
    EFI_GLOBAL_VARIABLE_GUID as EFI_GLOBAL_VARIABLE,
    EFI_IMAGE_SECURITY_DATABASE_GUID as EFI_IMAGE_SECURITY_DATABASE, select_global_efivar_value,
};

#[inline]
const fn disposable_migration_execution_compiled() -> bool {
    cfg!(all(
        feature = "disposable-issuer",
        not(feature = "production-issuer")
    ))
}

/// Physical Insyde recovery-first execution, enabled for the qualified
/// candidate production build (M6.2) after the M5/M6/M6.1 qualification
/// gates. Enabling this flag permits protected execution only for the
/// canonical-enrollment `InsydeSystemdStubV1` profile in
/// production-exclusive builds when the live DMI identity satisfies the
/// monotonically-gated firmware identity policy
/// (`/etc/omafaze-disk/firmware-policy.json`, defaulting to exact
/// Lenovo 83UR/TTCN19WW); every other gate (explicit signed
/// authorization, exact baseline/tuple, anchor/witness/generation/ledger
/// binding, sealed-enrollment preservation, forward-only advancement) is
/// unchanged. No runtime bypass flag exists.
const PHYSICAL_INSYDE_RECOVERY_EXECUTION_ENABLED: bool = true;

#[inline]
const fn physical_insyde_recovery_compiled() -> bool {
    cfg!(all(
        feature = "production-issuer",
        not(feature = "disposable-issuer")
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryProfile {
    DisposableOvmf,
    PhysicalInsyde,
}

fn recovery_profile_for(
    authorities: &RolloutAuthorities,
    baseline: &TargetBaseline,
) -> Result<RecoveryProfile> {
    ensure!(
        baseline.schema_version == 1,
        "Unsupported target baseline schema version"
    );
    match (
        authorities.unseal_policy_ref == disposable_unseal_policy_ref(),
        authorities.unseal_policy_ref == canonical_unseal_policy_ref(),
        baseline.profile,
    ) {
        (true, false, FirmwareProfile::OvmfSystemdStubV1) => Ok(RecoveryProfile::DisposableOvmf),
        (false, true, FirmwareProfile::InsydeSystemdStubV1) => Ok(RecoveryProfile::PhysicalInsyde),
        _ => anyhow::bail!("Recovery authorization domain does not match its firmware profile"),
    }
}

fn insyde_dmi_trusted() -> bool {
    crate::boot::firmware_policy::is_live_insyde_dmi_trusted()
}

fn require_recovery_runtime(
    protected: bool,
    authorities: &RolloutAuthorities,
    baseline: &TargetBaseline,
) -> Result<RecoveryProfile> {
    let profile = recovery_profile_for(authorities, baseline)?;
    match profile {
        RecoveryProfile::DisposableOvmf => {
            ensure!(
                disposable_migration_execution_compiled(),
                "Disposable OVMF recovery is disabled outside disposable guest builds"
            );
            if protected {
                let vendor = std::fs::read_to_string("/sys/class/dmi/id/sys_vendor").context(
                    "Cannot read /sys/class/dmi/id/sys_vendor for disposable migration gate",
                )?;
                ensure!(
                    vendor.trim() == "QEMU",
                    "Disposable OVMF recovery requires the QEMU guest environment"
                );
            }
        }
        RecoveryProfile::PhysicalInsyde => {
            ensure!(
                physical_insyde_recovery_compiled(),
                "Physical Insyde recovery is disabled outside production issuer builds"
            );
            if protected {
                ensure!(
                    insyde_dmi_trusted(),
                    "Physical Insyde recovery requires an allowed Lenovo 83UR DMI identity under firmware-policy.json"
                );
            }
        }
    }
    Ok(profile)
}

fn require_recovery_execution(
    protected: bool,
    authorities: &RolloutAuthorities,
    baseline: &TargetBaseline,
) -> Result<RecoveryProfile> {
    let profile = require_recovery_runtime(protected, authorities, baseline)?;
    ensure!(
        profile != RecoveryProfile::PhysicalInsyde
            || !protected
            || PHYSICAL_INSYDE_RECOVERY_EXECUTION_ENABLED,
        "Physical Insyde recovery execution is disabled pending separate security review"
    );
    Ok(profile)
}

fn require_disposable_migration_runtime(
    protected: bool,
    authorities: &RolloutAuthorities,
    baseline: &TargetBaseline,
) -> Result<()> {
    ensure!(
        disposable_migration_execution_compiled(),
        "Protected migration deployment is disabled outside disposable-issuer guest builds"
    );
    ensure!(
        authorities.unseal_policy_ref == disposable_unseal_policy_ref()
            && authorities.unseal_policy_ref != canonical_unseal_policy_ref(),
        "Migration execution requires disposable guest unseal-policy domain separation"
    );
    ensure!(
        baseline.schema_version == 1 && baseline.profile == FirmwareProfile::OvmfSystemdStubV1,
        "Protected migration execution supports only the OVMF guest profile"
    );
    if protected {
        let vendor = std::fs::read_to_string("/sys/class/dmi/id/sys_vendor")
            .context("Cannot read /sys/class/dmi/id/sys_vendor for disposable migration gate")?;
        ensure!(
            vendor.trim() == "QEMU",
            "Protected migration execution requires the disposable QEMU guest environment"
        );
    }
    Ok(())
}

fn verify_efivars_dir(efivars_dir: &Path, require_efivarfs: bool) -> Result<bool> {
    let dir_fd = File::from(open(
        efivars_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let is_efivarfs = fstatfs(&dir_fd)?.f_type as u64 == EFIVARFS_MAGIC;
    if require_efivarfs {
        ensure!(
            is_efivarfs,
            "Target EFI variable directory {} is not mounted as efivarfs",
            efivars_dir.display()
        );
    }
    Ok(is_efivarfs)
}

#[cfg(any(
    test,
    all(feature = "disposable-issuer", not(feature = "production-issuer"))
))]
struct EfivarImmutableGuard<'a> {
    dir_fd: &'a File,
    file_name: &'a str,
    restore_flags: Option<std::ffi::c_long>,
}

#[cfg(any(
    test,
    all(feature = "disposable-issuer", not(feature = "production-issuer"))
))]
impl Drop for EfivarImmutableGuard<'_> {
    fn drop(&mut self) {
        let Some(mut flags) = self.restore_flags else {
            return;
        };
        if let Ok(fd) = openat(
            self.dir_fd,
            self.file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            let file = File::from(fd);
            // SAFETY: FS_IOC_SETFLAGS expects a pointer to c_long inode flags.
            unsafe {
                let _ = rustix::ioctl::ioctl(
                    &file,
                    rustix::ioctl::Updater::<FS_IOC_SETFLAGS_OP, std::ffi::c_long>::new(&mut flags),
                );
            }
        }
    }
}

#[cfg(any(
    test,
    all(feature = "disposable-issuer", not(feature = "production-issuer"))
))]
fn write_authenticated_efivar_append_in(
    efivars_dir: &Path,
    name: &str,
    guid: &str,
    attributes: u32,
    authenticated_blob: &[u8],
    require_efivarfs: bool,
) -> Result<()> {
    let dir_fd = File::from(open(
        efivars_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let is_efivarfs = fstatfs(&dir_fd)?.f_type as u64 == EFIVARFS_MAGIC;
    if require_efivarfs {
        ensure!(
            is_efivarfs,
            "Target EFI variable directory {} is not mounted as efivarfs",
            efivars_dir.display()
        );
    }
    let file_name = format!("{name}-{guid}");
    let mut restore_flags = None;
    let existed = match openat(
        &dir_fd,
        file_name.as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let file = File::from(fd);
            ensure!(
                file.metadata()?.is_file(),
                "Live EFI variable {name} is not a regular file"
            );
            if is_efivarfs {
                let mut orig_flags: std::ffi::c_long = 0;
                // SAFETY: FS_IOC_GETFLAGS writes the inode flags word into orig_flags.
                unsafe {
                    rustix::ioctl::ioctl(
                        &file,
                        rustix::ioctl::Updater::<FS_IOC_GETFLAGS_OP, std::ffi::c_long>::new(
                            &mut orig_flags,
                        ),
                    )
                    .with_context(|| format!("Querying efivarfs flags for {name}"))?;
                }
                if (orig_flags & FS_IMMUTABLE_FL) != 0 {
                    let mut unlocked = orig_flags & !FS_IMMUTABLE_FL;
                    // SAFETY: FS_IOC_SETFLAGS reads a single c_long flags word.
                    unsafe {
                        rustix::ioctl::ioctl(
                            &file,
                            rustix::ioctl::Updater::<FS_IOC_SETFLAGS_OP, std::ffi::c_long>::new(
                                &mut unlocked,
                            ),
                        )
                        .with_context(|| format!("Clearing immutable flag for {name}"))?;
                    }
                    restore_flags = Some(orig_flags);
                }
            }
            true
        }
        Err(rustix::io::Errno::NOENT) => false,
        Err(err) => {
            return Err(anyhow::Error::from(err))
                .with_context(|| format!("Inspecting live EFI variable {name} before update"));
        }
    };
    let _immutable_guard = EfivarImmutableGuard {
        dir_fd: &dir_fd,
        file_name: file_name.as_str(),
        restore_flags,
    };

    let mut payload = Vec::with_capacity(4 + authenticated_blob.len());
    payload.extend_from_slice(&attributes.to_le_bytes());
    payload.extend_from_slice(authenticated_blob);

    let open_flags = if existed {
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC
    } else {
        OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC
    };
    let write_fd = openat(
        &dir_fd,
        file_name.as_str(),
        open_flags,
        Mode::from_bits_truncate(0o644),
    )
    .with_context(|| format!("Opening EFI variable {name} for authenticated append"))?;
    let written = rustix::io::write(&write_fd, &payload)
        .with_context(|| format!("Submitting authenticated EFI variable update for {name}"))?;
    ensure!(
        written == payload.len(),
        "Short write submitting authenticated EFI variable update for {name} ({written}/{} bytes)",
        payload.len()
    );
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum DbxBaselinePosition {
    Predecessor,
    Target,
    Unexpected,
}

fn classify_dbx_baseline(
    observed: Option<&[u8]>,
    predecessor: &[u8],
    target: &[u8],
) -> DbxBaselinePosition {
    // Missing and an existing zero-length variable are different states.
    // Compare the complete bytes, including order and signature owner GUIDs.
    match observed {
        None if predecessor.is_empty() => DbxBaselinePosition::Predecessor,
        Some(bytes) if bytes.starts_with(&0x27u32.to_le_bytes()) => {
            let data = &bytes[4..];
            if !predecessor.is_empty() && data == predecessor {
                DbxBaselinePosition::Predecessor
            } else if !target.is_empty() && data == target {
                DbxBaselinePosition::Target
            } else {
                DbxBaselinePosition::Unexpected
            }
        }
        _ => DbxBaselinePosition::Unexpected,
    }
}

fn read_migration_efivar_in(
    efivars_dir: &Path,
    name: &str,
    guid: &str,
    limit: usize,
) -> Result<Option<Vec<u8>>> {
    let path = efivars_dir.join(format!("{name}-{guid}"));
    let fd = match open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(err) => {
            return Err(anyhow::Error::from(err))
                .with_context(|| format!("Reading live EFI variable {name}"));
        }
    };
    let file = File::from(fd);
    ensure!(
        file.metadata()?.is_file(),
        "Live EFI variable {name} is not a regular file"
    );
    let mut observed = Vec::new();
    file.take((limit + 5) as u64).read_to_end(&mut observed)?;
    Ok(Some(observed))
}

fn read_global_efivar_in(efivars_dir: &Path, name: &str, limit: usize) -> Result<Option<Vec<u8>>> {
    let prefix = format!("{name}-");
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(efivars_dir)
        .with_context(|| format!("Cannot list EFI variables at {}", efivars_dir.display()))?
    {
        let entry = entry?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let Some(guid) = file_name.strip_prefix(&prefix) else {
            continue;
        };
        if !guid.eq_ignore_ascii_case(EFI_GLOBAL_VARIABLE) {
            continue;
        }
        if let Some(bytes) = read_migration_efivar_in(efivars_dir, name, guid, limit)? {
            entries.push((file_name, bytes));
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }
    Ok(Some(select_global_efivar_value(&entries, name)?.to_vec()))
}

fn read_allowlisted_efivar_in(
    efivars_dir: &Path,
    name: &str,
    expected_guid: &str,
    limit: usize,
) -> Result<Option<Vec<u8>>> {
    let prefix = format!("{name}-");
    let mut matched: Option<Vec<u8>> = None;
    for entry in std::fs::read_dir(efivars_dir)
        .with_context(|| format!("Cannot list EFI variables at {}", efivars_dir.display()))?
    {
        let entry = entry?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let Some(guid) = file_name.strip_prefix(&prefix) else {
            continue;
        };
        if !guid.eq_ignore_ascii_case(expected_guid) {
            continue;
        }
        if let Some(bytes) = read_migration_efivar_in(efivars_dir, name, guid, limit)? {
            match &matched {
                None => matched = Some(bytes),
                Some(prev) => ensure!(
                    prev == &bytes,
                    "Ambiguous EFI variable {name}: multiple {expected_guid} copies disagree; refusing"
                ),
            }
        }
    }
    Ok(matched)
}

fn read_live_dbx_baseline_values_in(
    efivars_dir: &Path,
    target_pk_esl: &[u8],
    target_kek_esl: &[u8],
    target_db_esl: &[u8],
    predecessor_dbx: &[u8],
    target_dbx: &[u8],
) -> Result<DbxBaselinePosition> {
    for (name, expected) in [("SecureBoot", 1u8), ("SetupMode", 0u8)] {
        let observed = read_global_efivar_in(efivars_dir, name, 1)?;
        let valid = observed.as_deref().is_some_and(|bytes| {
            bytes.len() == 5
                && (bytes.starts_with(&0x06u32.to_le_bytes())
                    || bytes.starts_with(&0x07u32.to_le_bytes()))
                && bytes[4] == expected
        });
        ensure!(
            valid,
            "Live EFI variable {name} differs from the authorized migration baseline"
        );
    }
    for (name, expected) in [("PK", target_pk_esl), ("KEK", target_kek_esl)] {
        let observed = read_global_efivar_in(efivars_dir, name, expected.len())?;
        let valid = observed.as_deref().is_some_and(|bytes| {
            bytes.starts_with(&0x27u32.to_le_bytes()) && bytes.get(4..) == Some(expected)
        });
        ensure!(
            valid,
            "Live EFI variable {name} differs from the authorized migration baseline"
        );
    }
    let observed = read_allowlisted_efivar_in(
        efivars_dir,
        "db",
        EFI_IMAGE_SECURITY_DATABASE,
        target_db_esl.len(),
    )?;
    let valid = observed.as_deref().is_some_and(|bytes| {
        bytes.starts_with(&0x27u32.to_le_bytes()) && bytes.get(4..) == Some(target_db_esl)
    });
    ensure!(
        valid,
        "Live EFI variable db differs from the authorized migration baseline"
    );
    let observed = read_allowlisted_efivar_in(
        efivars_dir,
        "dbx",
        EFI_IMAGE_SECURITY_DATABASE,
        predecessor_dbx.len().max(target_dbx.len()),
    )?;
    Ok(classify_dbx_baseline(
        observed.as_deref(),
        predecessor_dbx,
        target_dbx,
    ))
}

/// Call only after verifying the migration files, candidate and both tuples
/// through `verify_stage_inputs`. The EFI variable read is independent of
/// the event log and detects a same-boot dbx write before any PCR changes.
fn read_live_dbx_baseline_in(
    efivars_dir: &Path,
    inputs: &StagedRolloutInputs<'_>,
) -> Result<DbxBaselinePosition> {
    let predecessor = inputs
        .target_dbx_predecessor_esl
        .context("Missing predecessor dbx")?;
    read_live_dbx_baseline_values_in(
        efivars_dir,
        inputs.target_pk_esl,
        inputs.target_kek_esl,
        inputs.target_db_esl,
        predecessor,
        inputs.target_dbx_esl,
    )
}

fn read_bundle_dbx_position_in(
    efivars_dir: &Path,
    bundle: &VerifiedStageBundle,
) -> Result<DbxBaselinePosition> {
    let predecessor = bundle
        .baseline
        .target_dbx_predecessor_esl
        .as_deref()
        .context("Missing staged predecessor dbx")?;
    read_live_dbx_baseline_values_in(
        efivars_dir,
        &bundle.baseline.target_pk_esl,
        &bundle.baseline.target_kek_esl,
        &bundle.baseline.target_db_esl,
        predecessor,
        &bundle.baseline.target_dbx_esl,
    )
}

fn ensure_migration_predecessor_dbx_active_in(
    efivars_dir: &Path,
    bundle: &VerifiedStageBundle,
) -> Result<()> {
    match read_bundle_dbx_position_in(efivars_dir, bundle)? {
        DbxBaselinePosition::Predecessor => Ok(()),
        DbxBaselinePosition::Target => {
            anyhow::bail!("Migration cancellation refused: authorized target dbx is already active")
        }
        DbxBaselinePosition::Unexpected => {
            anyhow::bail!("Migration cancellation refused: live dbx is neither authorized baseline")
        }
    }
}

fn ensure_migration_target_dbx_active_in(
    efivars_dir: &Path,
    bundle: &VerifiedStageBundle,
) -> Result<()> {
    match read_bundle_dbx_position_in(efivars_dir, bundle)? {
        DbxBaselinePosition::Target => Ok(()),
        DbxBaselinePosition::Predecessor => {
            anyhow::bail!("Migration execution refused: authorized target dbx is not active")
        }
        DbxBaselinePosition::Unexpected => {
            anyhow::bail!("Migration execution refused: live dbx is neither authorized baseline")
        }
    }
}

fn ensure_migration_dbx_not_unexpected_in(
    efivars_dir: &Path,
    bundle: &VerifiedStageBundle,
) -> Result<DbxBaselinePosition> {
    let pos = read_bundle_dbx_position_in(efivars_dir, bundle)?;
    ensure!(
        pos != DbxBaselinePosition::Unexpected,
        "Migration execution refused: live dbx is neither authorized baseline"
    );
    Ok(pos)
}

fn verify_migration_runtime_ownership_and_digests<'a>(
    active: &'a ActiveRollout,
    expected_identity: (Hash, Hash),
    bundle: &VerifiedStageBundle,
) -> Result<Option<&'a MigrationOwnershipRecord>> {
    ensure!(
        (active.intent_sha256, active.intent.manifest) == expected_identity,
        "Active rollout differs from the verified migration identity"
    );
    if active.intent.schema_version == 1 {
        return Ok(None);
    }
    let ownership = active
        .migration_ownership
        .as_ref()
        .context("Missing durable migration ownership record")?;
    let pred = bundle
        .baseline
        .target_dbx_predecessor_esl
        .as_deref()
        .context("Missing staged predecessor dbx")?;
    let pred_sha: Hash = Sha256::digest(pred).into();
    let target_sha: Hash = Sha256::digest(&bundle.baseline.target_dbx_esl).into();
    let update_sha = bundle
        .dbx_update_sha256
        .context("Missing staged dbx update digest")?;
    ensure!(
        ownership.predecessor_dbx_sha256 == pred_sha
            && ownership.target_dbx_sha256 == target_sha
            && ownership.dbx_update_sha256 == update_sha,
        "Migration ownership record does not match staged dbx artifacts"
    );
    Ok(Some(ownership))
}

fn verify_active_migration_cancel_runtime_in(
    storage: &Storage,
    efivars_dir: &Path,
    expected_identity: (Hash, Hash),
    bundle: &VerifiedStageBundle,
) -> Result<()> {
    let active = ActiveRollout::load(storage)?;
    let Some(ownership) =
        verify_migration_runtime_ownership_and_digests(&active, expected_identity, bundle)?
    else {
        return Ok(());
    };
    match ownership.ownership {
        MigrationOwnership::CancellationInProgress => {}
        MigrationOwnership::FirmwareUpdateCommitted => {
            anyhow::bail!(
                "Migration cancellation refused: firmware update commitment is irreversible"
            );
        }
        MigrationOwnership::PreUpdateCancelable => {
            anyhow::bail!(
                "Migration cancellation refused: cancellation ownership has not been committed"
            );
        }
    }
    ensure!(
        matches!(active.phase, Phase::CancelIntent | Phase::Complete),
        "Migration cancellation runtime check requires cancel_intent or complete phase (got {:?})",
        active.phase
    );
    ensure_migration_predecessor_dbx_active_in(efivars_dir, bundle)
}

fn verify_active_migration_forward_pre_update_in(
    storage: &Storage,
    efivars_dir: &Path,
    protected: bool,
    expected_identity: (Hash, Hash),
    bundle: &VerifiedStageBundle,
) -> Result<()> {
    let active = ActiveRollout::load(storage)?;
    let Some(ownership) =
        verify_migration_runtime_ownership_and_digests(&active, expected_identity, bundle)?
    else {
        return Ok(());
    };
    require_disposable_migration_runtime(
        protected,
        &bundle.authorities,
        &bundle.baseline.target_baseline,
    )?;
    ensure!(
        ownership.ownership == MigrationOwnership::PreUpdateCancelable
            && matches!(
                active.phase,
                Phase::Prepared | Phase::TransitionIntent | Phase::AwaitingBoot
            ),
        "Migration pre-update runtime check failed ({:?}, {:?})",
        active.phase,
        ownership.ownership
    );
    ensure_migration_predecessor_dbx_active_in(efivars_dir, bundle)
}

fn verify_active_migration_finalize_runtime_in(
    storage: &Storage,
    efivars_dir: &Path,
    protected: bool,
    expected_identity: (Hash, Hash),
    bundle: &VerifiedStageBundle,
    allow_awaiting_boot: bool,
) -> Result<()> {
    let active = ActiveRollout::load(storage)?;
    let Some(ownership) =
        verify_migration_runtime_ownership_and_digests(&active, expected_identity, bundle)?
    else {
        return Ok(());
    };
    require_disposable_migration_runtime(
        protected,
        &bundle.authorities,
        &bundle.baseline.target_baseline,
    )?;
    let phase_ok = matches!(active.phase, Phase::FinalizationIntent | Phase::Complete)
        || (allow_awaiting_boot && active.phase == Phase::AwaitingBoot);
    ensure!(
        ownership.ownership == MigrationOwnership::FirmwareUpdateCommitted && phase_ok,
        "Migration finalization requires FirmwareUpdateCommitted ownership (got {:?}, {:?})",
        active.phase,
        ownership.ownership
    );
    ensure_migration_target_dbx_active_in(efivars_dir, bundle)
}

fn require_dbx_cancel_predecessor(
    baseline: DbxBaselinePosition,
    live: &UkiTuple,
    predecessor: &UkiTuple,
) -> Result<()> {
    match baseline {
        DbxBaselinePosition::Predecessor => {
            predecessor_phase_form(live, predecessor, false).map(|_| ())
        }
        DbxBaselinePosition::Target => {
            anyhow::bail!("Migration cancellation refused: authorized target dbx is already active")
        }
        DbxBaselinePosition::Unexpected => {
            anyhow::bail!("Migration cancellation refused: live dbx is neither authorized baseline")
        }
    }
}

fn sha256_hash(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

#[allow(clippy::too_many_arguments)]
fn verify_recovery_baseline_hashes(
    binding: &TrustedBaselineBinding,
    profile: FirmwareProfile,
    loader: &[u8],
    pk_esl: &[u8],
    kek_esl: &[u8],
    db_esl: &[u8],
    dbx_esl: &[u8],
    authority_esl: &[u8],
    insyde_credentials: Option<&[(String, Vec<u8>)]>,
) -> Result<()> {
    let creds_sha = match insyde_credentials {
        Some(files) if !files.is_empty() => {
            Some(sha256_hash(&encode_insyde_credentials_bundle(files)?))
        }
        _ => None,
    };
    ensure!(
        binding.profile == profile
            && binding.loader_sha256 == sha256_hash(loader)
            && binding.pk_esl_sha256 == sha256_hash(pk_esl)
            && binding.kek_esl_sha256 == sha256_hash(kek_esl)
            && binding.db_esl_sha256 == sha256_hash(db_esl)
            && binding.dbx_esl_sha256 == sha256_hash(dbx_esl)
            && binding.authority_esl_sha256 == sha256_hash(authority_esl)
            && binding.credentials_bundle_sha256 == creds_sha,
        "Staged target baseline does not match signed recovery authorization"
    );
    Ok(())
}

fn verify_staged_recovery_metadata(
    active: &ActiveRollout,
    tpm: &mut NativeTpm,
    authorities: &RolloutAuthorities,
    approval_signer: &Public,
    anchor_name: Sha256Name,
    inputs: &StagedRolloutInputs<'_>,
) -> Result<Option<SignedRecoveryAuthorization>> {
    if active.intent.schema_version != RECOVERY_INTENT_SCHEMA_VERSION {
        ensure!(
            inputs.recovery_auth_json.is_none() && inputs.recovery_auth_sig.is_none(),
            "Non-recovery rollout cannot carry recovery authorization inputs"
        );
        return Ok(None);
    }
    let raw = inputs
        .recovery_auth_json
        .context("Recovery recalibration requires signed recovery-auth.json")?;
    let sig_raw = inputs
        .recovery_auth_sig
        .context("Recovery recalibration requires signed recovery-auth.sig")?;
    ensure!(
        inputs.target_dbx_predecessor_esl.is_none() && inputs.target_dbx_update.is_none(),
        "Recovery recalibration cannot carry prospective dbx migration update inputs"
    );
    ensure!(
        inputs.cancel_approval_json.is_none()
            && inputs.cancel_metadata_sig.is_none()
            && inputs.cancel_policy_sig.is_none()
            && inputs.cancel_write_sig.is_none(),
        "Recovery recalibration cannot carry backward cancel approvals"
    );
    match recovery_profile_for(authorities, inputs.target_baseline)? {
        RecoveryProfile::DisposableOvmf => ensure!(
            disposable_migration_execution_compiled(),
            "Disposable OVMF recovery is disabled outside disposable guest builds"
        ),
        RecoveryProfile::PhysicalInsyde => ensure!(
            physical_insyde_recovery_compiled(),
            "Physical Insyde recovery verification is disabled outside production issuer builds"
        ),
    }
    let auth: RecoveryAuthorization = serde_json::from_slice(raw)?;
    ensure!(
        auth.schema_version == RECOVERY_AUTH_SCHEMA_VERSION,
        "Unsupported recovery authorization schema version"
    );
    ensure!(
        auth.nonce != [0; 32],
        "Missing recovery authorization nonce"
    );
    tpm.verify_external_signature(
        approval_signer,
        authorities.approval_signer,
        detached_recovery_auth_digest(raw),
        parse_canonical_signature(sig_raw)?,
    )?;
    ensure!(
        auth.nv_index == active.intent.nv_index
            && auth.nv_auth_policy == active.intent.nv_auth_policy
            && auth.anchor_name == anchor_name
            && auth.approval_signer == authorities.approval_signer
            && auth.writer_signer == authorities.anchor_policy.writer_signer
            && auth.unseal_policy_ref == authorities.unseal_policy_ref
            && auth.root == active.intent.root
            && auth.header_bytes == authorities.header_bytes
            && auth.predecessor_anchor == active.intent.predecessor
            && auth.recovery_base_tuple == active.intent.previous_boot_tuple
            && auth.recovery_runtime_tuple == auth.recovery_base_tuple.genesis_runtime()
            && auth.candidate_manifest == active.intent.manifest
            && auth.candidate_tuple == active.intent.candidate_tuple
            && auth.publication_boot == active.intent.publication_boot
            && active.intent.nonce == recovery_intent_nonce(raw, auth.nonce),
        "Signed recovery authorization disagrees with rollout authorities or intent"
    );
    let mode_matches_failed = match auth.mode {
        RecoveryMode::IdleUnexpectedBaseline => auth.failed_transaction.is_none(),
        RecoveryMode::TransitionUnexpectedBaseline
        | RecoveryMode::TransitionFirmwareRejected
        | RecoveryMode::CancelPostNvDrift => auth.failed_transaction.is_some(),
    };
    ensure!(
        mode_matches_failed,
        "Recovery authorization mode {:?} disagrees with failed_transaction presence",
        auth.mode
    );
    verify_recovery_baseline_hashes(
        &auth.baseline,
        inputs.target_baseline.profile,
        inputs.target_loader,
        inputs.target_pk_esl,
        inputs.target_kek_esl,
        inputs.target_db_esl,
        inputs.target_dbx_esl,
        inputs.target_authority_esl,
        inputs.insyde_credentials,
    )?;
    Ok(Some((auth, raw.to_vec(), sig_raw.to_vec())))
}

fn verify_recovery_artifacts_and_event_log(
    auth: &RecoveryAuthorization,
    inputs: &StagedRolloutInputs<'_>,
    require_protected_baseline: bool,
    preflight_baseline_ok: Option<(Hash, Hash)>,
) -> Result<()> {
    let recovery_uki = inputs
        .target_dbx_recovery
        .context("Recovery recalibration requires the signed recovery UKI")?;
    ensure!(
        sha256_hash(recovery_uki) == auth.recovery_uki_sha256,
        "Staged recovery UKI digest mismatches signed recovery authorization"
    );
    let recovery_cmdline = extract_uki_cmdline(recovery_uki)?;
    ensure!(
        !recovery_cmdline
            .split_whitespace()
            .any(|token| token.starts_with("omafaze.unlock=")),
        "Recovery UKI unexpectedly carries omafaze.unlock"
    );
    ensure!(
        recovery_cmdline
            .split_whitespace()
            .any(|token| token == "omafaze.recovery=1"),
        "Recovery UKI must carry explicit omafaze.recovery=1 identity"
    );
    let selector = extract_fallback_uki_entry(&extract_uki_cmdline(inputs.candidate_uki)?)?;
    ensure!(
        selector
            == Some(format!(
                "omafaze-recovery-{}.efi",
                hex::encode(auth.recovery_uki_sha256)
            )),
        "Recovery candidate fallback selector differs from signed recovery UKI"
    );
    let _ = crate::boot::prospective::verify_signed_pe_with_db(
        recovery_uki,
        inputs.target_db_esl,
        inputs.target_dbx_esl,
    )
    .context("Recovery UKI failed target db/dbx Secure Boot verification")?;
    let _ = crate::boot::prospective::verify_signed_pe_with_db(
        inputs.candidate_uki,
        inputs.target_db_esl,
        inputs.target_dbx_esl,
    )
    .context("Recovery candidate UKI failed target db/dbx Secure Boot verification")?;
    let _ = crate::boot::prospective::verify_signed_pe_with_db(
        inputs.target_loader,
        inputs.target_db_esl,
        inputs.target_dbx_esl,
    )
    .context("Recovery loader failed target db/dbx Secure Boot verification")?;
    let (derived_recovery, _) = derive_uki_tuple_from_baseline(
        inputs.target_baseline.profile,
        recovery_uki,
        inputs.target_loader,
        inputs.target_pk_esl,
        inputs.target_kek_esl,
        inputs.target_db_esl,
        inputs.target_dbx_esl,
        inputs.target_authority_esl,
        inputs.target_event_log,
        inputs.insyde_credentials,
    )?;
    ensure!(
        derived_recovery == auth.recovery_base_tuple,
        "Staged recovery UKI measurements disagree with signed recovery authorization"
    );
    if let Some(current_uki) = inputs.target_current_uki {
        ensure!(
            current_uki == recovery_uki,
            "Recovery target-current UKI disagrees with staged recovery UKI"
        );
    }
    match inputs.target_event_log {
        Some(log) => {
            let preflight = verify_firmware_preflight(&FirmwarePreflightRequest {
                profile: inputs.target_baseline.profile,
                event_log: log,
                pk_esl: inputs.target_pk_esl,
                kek_esl: inputs.target_kek_esl,
                db_esl: inputs.target_db_esl,
                dbx_esl: inputs.target_dbx_esl,
                authority_esl: Some(inputs.target_authority_esl),
                loader_pe: inputs.target_loader,
                current_uki_pe: recovery_uki,
                observed_pcrs: None,
                insyde_credentials: inputs.insyde_credentials,
            })?;
            if inputs.target_baseline.profile == FirmwareProfile::InsydeSystemdStubV1 {
                ensure!(
                    preflight.observed_pcr4 == auth.recovery_base_tuple.values[0]
                        && preflight.observed_pcr7 == auth.recovery_base_tuple.values[1]
                        && preflight.current_pcr11 == auth.recovery_base_tuple.values[2]
                        && preflight.observed_pcr12 == auth.recovery_base_tuple.values[3],
                    "Staged Insyde recovery measured-boot event log disagrees with signed recovery baseline"
                );
            } else {
                let (_, cand_pcr7) =
                    preflight_baseline_ok.context("Missing OVMF candidate preflight baseline")?;
                let rec_baseline = ovmf_verified_baseline(
                    inputs.target_pk_esl,
                    inputs.target_kek_esl,
                    inputs.target_db_esl,
                    inputs.target_dbx_esl,
                    inputs.target_authority_esl,
                    inputs.target_loader,
                    recovery_uki,
                )?;
                ensure!(
                    preflight.pre_uki_pcr4 == rec_baseline.pre_uki_pcr4
                        && preflight.observed_pcr7 == rec_baseline.pcr7
                        && preflight.observed_pcr7 == cand_pcr7
                        && preflight.observed_pcr4 == auth.recovery_base_tuple.values[0]
                        && preflight.observed_pcr7 == auth.recovery_base_tuple.values[1]
                        && preflight.current_pcr11 == auth.recovery_base_tuple.values[2]
                        && preflight.observed_pcr12 == auth.recovery_base_tuple.values[3],
                    "Staged recovery measured-boot event log disagrees with live recovery baseline"
                );
            }
        }
        None => {
            ensure!(
                !require_protected_baseline,
                "Protected recovery recalibration requires the live recovery measured-boot event log"
            );
        }
    }
    Ok(())
}

fn verify_recovery_live_efivars_in(
    efivars_dir: &Path,
    target_pk_esl: &[u8],
    target_kek_esl: &[u8],
    target_db_esl: &[u8],
    target_dbx_esl: &[u8],
) -> Result<()> {
    let pos = read_live_dbx_baseline_values_in(
        efivars_dir,
        target_pk_esl,
        target_kek_esl,
        target_db_esl,
        target_dbx_esl,
        target_dbx_esl,
    )?;
    ensure!(
        pos == DbxBaselinePosition::Predecessor,
        "Live EFI Secure Boot databases do not match the signed recovery target baseline"
    );
    Ok(())
}

fn verify_issuer_snapshot_for_recovery(
    auth: &RecoveryAuthorization,
    intent_sha256: Hash,
    anchor: Anchor,
    rollout: &Rollout,
    is_initial_stage: bool,
    snapshot: &IssuerLedgerSnapshot,
) -> Result<()> {
    ensure!(
        auth.witness_index == snapshot.witness_index
            && auth.witness_auth_policy == snapshot.witness_auth_policy
            && auth.witness_name == snapshot.witness_name
            && auth.ledger_enrollment == snapshot.enrollment_fingerprint,
        "Recovery authorization issuer enrollment binding disagrees with live issuer ledger"
    );
    match rollout.anchor_position(anchor) {
        AnchorPosition::Predecessor => {
            ensure!(
                snapshot.generation == auth.predecessor_generation
                    && snapshot.anchor.value == auth.predecessor_anchor,
                "Recovery authorization generation or anchor disagrees with live issuer ledger"
            );
            if is_initial_stage {
                ensure!(
                    snapshot.witness.value == auth.predecessor_witness,
                    "Recovery authorization predecessor witness disagrees with live issuer ledger"
                );
            } else {
                let witness_ok = snapshot.witness.value == auth.predecessor_witness
                    || snapshot.retry_origin_witness
                        == Some((
                            intent_sha256,
                            auth.predecessor_witness,
                            snapshot.witness.value,
                        ));
                ensure!(
                    witness_ok,
                    "Recovery authorization predecessor witness disagrees with live issuer ledger"
                );
            }
            ensure!(
                snapshot.nv_budget_cap >= DEFAULT_ISSUER_WRITE_BUDGET
                    && snapshot
                        .nv_debits
                        .checked_add(4)
                        .is_some_and(|t| t <= snapshot.nv_budget_cap),
                "Insufficient issuer NV write budget for 2-step recovery recalibration"
            );
        }
        AnchorPosition::Transition => {
            ensure!(
                !is_initial_stage,
                "Initial recovery staging requires live anchor at predecessor position"
            );
            let expected_gen = auth
                .predecessor_generation
                .checked_add(1)
                .context("Recovery generation overflow")?;
            ensure!(
                snapshot.generation == expected_gen
                    && snapshot.anchor == rollout.transition_anchor(),
                "Transition recovery ledger generation or anchor mismatch"
            );
        }
        AnchorPosition::Final => {
            ensure!(
                !is_initial_stage,
                "Initial recovery staging requires live anchor at predecessor position"
            );
            let expected_gen = auth
                .predecessor_generation
                .checked_add(2)
                .context("Recovery generation overflow")?;
            ensure!(
                snapshot.generation == expected_gen && snapshot.anchor == rollout.final_anchor(),
                "Final recovery ledger generation or anchor mismatch"
            );
        }
        other => anyhow::bail!("Unexpected live anchor position {other:?} for recovery rollout"),
    }
    Ok(())
}

fn failed_binding_from_active(
    storage: &Storage,
    active: &ActiveRollout,
) -> Result<FailedTransactionBinding> {
    let target_dbx_sha256 = storage
        .read_with_limit(TARGET_DBX_ESL, MAX_ESL_BYTES)?
        .map(|b| sha256_hash(&b));
    let dbx_update_sha256 = active
        .migration_ownership
        .as_ref()
        .map(|r| r.dbx_update_sha256)
        .or(storage
            .read_with_limit(TARGET_DBX_UPDATE, MAX_ESL_BYTES)?
            .map(|b| sha256_hash(&b)));
    Ok(FailedTransactionBinding {
        intent_sha256: active.intent_sha256,
        manifest: active.intent.manifest,
        intent_schema_version: active.intent.schema_version,
        phase: active.phase,
        migration_ownership: active.migration_ownership.as_ref().map(|r| r.ownership),
        target_dbx_sha256,
        dbx_update_sha256,
    })
}

fn check_predecessor_baseline_intact_in(efivars_dir: &Path, storage: &Storage) -> Result<bool> {
    let pk = storage
        .read_with_limit(TARGET_PK_ESL, MAX_ESL_BYTES)?
        .context("Failed rollout missing target PK")?;
    let kek = storage
        .read_with_limit(TARGET_KEK_ESL, MAX_ESL_BYTES)?
        .context("Failed rollout missing target KEK")?;
    let db = storage
        .read_with_limit(TARGET_DB_ESL, MAX_ESL_BYTES)?
        .context("Failed rollout missing target db")?;
    let pred_dbx = storage
        .read_with_limit(TARGET_DBX_PREDECESSOR_ESL, MAX_ESL_BYTES)?
        .context("Failed migration rollout missing predecessor dbx")?;
    let target_dbx = storage
        .read_with_limit(TARGET_DBX_ESL, MAX_ESL_BYTES)?
        .context("Failed rollout missing target dbx")?;
    Ok(matches!(
        read_live_dbx_baseline_values_in(efivars_dir, &pk, &kek, &db, &pred_dbx, &target_dbx),
        Ok(DbxBaselinePosition::Predecessor)
    ))
}

fn validate_failed_active_for_recovery_mode_in(
    efivars_dir: &Path,
    storage: &Storage,
    active: &ActiveRollout,
    live_anchor: Anchor,
    live_pcrs: &UkiTuple,
    auth: &RecoveryAuthorization,
) -> Result<FailedTransactionBinding> {
    let pos = active.rollout.anchor_position(live_anchor);
    match auth.mode {
        RecoveryMode::TransitionUnexpectedBaseline => {
            ensure!(
                pos == AnchorPosition::Transition
                    && matches!(
                        active.phase,
                        Phase::TransitionIntent | Phase::AwaitingBoot | Phase::FinalizationIntent
                    ),
                "TransitionUnexpectedBaseline requires failed active rollout at transition position"
            );
            ensure!(
                candidate_phase_form(live_pcrs, &active.intent.candidate_tuple).is_err(),
                "Live boot already matches active candidate phase; unexpected baseline recovery not applicable"
            );
            if active.intent.schema_version == 2
                && active
                    .migration_ownership
                    .as_ref()
                    .is_some_and(|r| r.ownership == MigrationOwnership::FirmwareUpdateCommitted)
                && check_predecessor_baseline_intact_in(efivars_dir, storage)?
            {
                anyhow::bail!(
                    "Post-commit C3 state with predecessor dbx intact must use retry or TransitionFirmwareRejected"
                );
            }
            if active.intent.schema_version == 2
                && active
                    .migration_ownership
                    .as_ref()
                    .is_some_and(|r| r.ownership == MigrationOwnership::PreUpdateCancelable)
            {
                ensure!(
                    !check_predecessor_baseline_intact_in(efivars_dir, storage)?,
                    "Pre-update transition with predecessor dbx intact remains cancelable via request-cancel"
                );
            }
        }
        RecoveryMode::TransitionFirmwareRejected => {
            ensure!(
                active.intent.schema_version == 2
                    && pos == AnchorPosition::Transition
                    && active.phase == Phase::AwaitingBoot
                    && active
                        .migration_ownership
                        .as_ref()
                        .is_some_and(|r| r.ownership == MigrationOwnership::FirmwareUpdateCommitted),
                "TransitionFirmwareRejected requires schema_version 2 awaiting_boot with FirmwareUpdateCommitted at transition anchor"
            );
            ensure!(
                check_predecessor_baseline_intact_in(efivars_dir, storage)?,
                "TransitionFirmwareRejected requires predecessor dbx baseline to remain active"
            );
        }
        RecoveryMode::CancelPostNvDrift => {
            ensure!(
                pos == AnchorPosition::Cancel
                    && matches!(active.phase, Phase::CancelIntent | Phase::Complete),
                "CancelPostNvDrift requires active rollout at Cancel anchor in cancel_intent or complete phase"
            );
            if active.intent.schema_version == 2 {
                ensure!(
                    active
                        .migration_ownership
                        .as_ref()
                        .is_some_and(|r| r.ownership == MigrationOwnership::CancellationInProgress),
                    "CancelPostNvDrift for migration requires CancellationInProgress ownership"
                );
                ensure!(
                    !check_predecessor_baseline_intact_in(efivars_dir, storage)?,
                    "Cancel rollout with predecessor dbx intact should complete via normal clear-complete"
                );
            }
        }
        RecoveryMode::IdleUnexpectedBaseline => {
            anyhow::bail!(
                "Cannot execute IdleUnexpectedBaseline while an active transaction exists"
            );
        }
    }
    let binding = failed_binding_from_active(storage, active)?;
    ensure!(
        auth.failed_transaction.as_ref() == Some(&binding),
        "Signed recovery authorization failed_transaction disagrees with live failed active state"
    );
    Ok(binding)
}

fn active_dir_presence(storage: &Storage) -> Result<(bool, bool, bool)> {
    let entries = storage.inventory(MAX_ACTIVE_INVENTORY)?;
    let names: Vec<String> = entries
        .iter()
        .map(|e| String::from_utf8_lossy(e).into_owned())
        .collect();
    let has_intent = names.iter().any(|n| n == INTENT);
    let has_journal = names.iter().any(|n| n == JOURNAL);
    let has_non_temp = names.iter().any(|n| !n.starts_with(".omafaze-"));
    Ok((has_intent, has_journal, has_non_temp))
}

#[allow(clippy::too_many_arguments)]
fn verify_recovery_live_preconditions_in(
    efivars_dir: &Path,
    paths: &RolloutPaths,
    storage: &Storage,
    snapshot: &IssuerLedgerSnapshot,
    tpm: &mut NativeTpm,
    publisher: Option<&FilesystemCandidatePublisher>,
    auth: &RecoveryAuthorization,
    inputs: &StagedRolloutInputs<'_>,
    is_initial_stage: bool,
) -> Result<Option<FailedTransactionBinding>> {
    verify_efivars_dir(efivars_dir, paths.protected)?;
    verify_recovery_live_efivars_in(
        efivars_dir,
        inputs.target_pk_esl,
        inputs.target_kek_esl,
        inputs.target_db_esl,
        inputs.target_dbx_esl,
    )?;
    let live_anchor = tpm.read_rollout_anchor(&AnchorDefinition {
        index: auth.nv_index,
        authorization_policy: auth.nv_auth_policy,
    })?;
    let intent_sha256 = sha256_hash(&serde_json::to_vec(inputs.intent)?);
    let anchor_def = AnchorDefinition {
        index: auth.nv_index,
        authorization_policy: auth.nv_auth_policy,
    };
    let rollout = Rollout::new(
        Anchor {
            name: anchor_def.active_name()?,
            value: inputs.intent.predecessor,
        },
        inputs.intent.nonce,
        inputs.intent.root.bind_manifest(inputs.intent.manifest),
        inputs.intent.previous_boot_tuple,
        inputs.intent.candidate_tuple,
        inputs.intent.publication_boot,
    )?;
    verify_issuer_snapshot_for_recovery(
        auth,
        intent_sha256,
        live_anchor,
        &rollout,
        is_initial_stage,
        snapshot,
    )?;
    tpm.verify_phase_counter_support()?;
    let live_pcrs = tpm.early_pcr_observation()?;
    ensure!(
        live_pcrs.tuple == auth.recovery_runtime_tuple,
        "Live TPM PCRs do not match signed recovery UKI runtime measurements"
    );
    if paths.protected {
        if is_initial_stage {
            ensure!(
                inputs.intent.publication_boot == boot_id_bytes(&current_boot_id()?)?,
                "Recovery authorization must be staged in the boot it identifies"
            );
        }
        let handoff_path = Path::new(HANDOFF_DIRECTORY).join("handoff.json");
        ensure!(
            std::fs::symlink_metadata(&handoff_path)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "Unexpected or forged live handoff during recovery recalibration boot"
        );
    }
    if let Some(pub_ref) = publisher {
        let rec_name = format!(
            "omafaze-recovery-{}.efi",
            hex::encode(auth.recovery_uki_sha256)
        );
        let rec_bytes = inputs
            .target_dbx_recovery
            .context("Missing recovery UKI bytes")?;
        let mut rec_file = FilesystemCandidatePublisher::open_existing(
            &pub_ref.uki_dir,
            &rec_name,
            &pub_ref.esp_uki_dir.join(&rec_name),
            MAX_FILE_BYTES,
        )?
        .context("Signed recovery UKI missing from ESP")?;
        ensure!(
            FilesystemCandidatePublisher::stream_matches(&mut rec_file, rec_bytes)?,
            "ESP recovery UKI bytes disagree with signed recovery authorization"
        );
    }
    let failed_binding = if is_initial_stage {
        let (has_intent, has_journal, has_non_temp) = active_dir_presence(storage)?;
        if has_intent || has_journal || has_non_temp {
            let active = ActiveRollout::load(storage)?;
            ensure!(
                active.intent.root == auth.root,
                "Recovery root binding differs from the failed rollout"
            );
            Some(validate_failed_active_for_recovery_mode_in(
                efivars_dir,
                storage,
                &active,
                live_anchor,
                &live_pcrs.tuple,
                auth,
            )?)
        } else {
            ensure!(
                auth.mode == RecoveryMode::IdleUnexpectedBaseline
                    && auth.failed_transaction.is_none(),
                "Idle active directory requires IdleUnexpectedBaseline with failed_transaction=None"
            );
            None
        }
    } else {
        auth.failed_transaction.clone()
    };
    Ok(failed_binding)
}

fn verify_recovery_forensic_preserved(
    paths: &RolloutPaths,
    active: &ActiveRollout,
    auth: &RecoveryAuthorization,
) -> Result<()> {
    match (&active.forensic_source, &auth.failed_transaction) {
        (None, None) => Ok(()),
        (Some(forensic), Some(expected)) => {
            ensure!(
                &forensic.failed_transaction == expected
                    && forensic.preserved_at_anchor == auth.predecessor_anchor
                    && forensic.preserved_at_generation == auth.predecessor_generation,
                "Active forensic record disagrees with signed recovery failed_transaction"
            );
            let parent = paths
                .active_dir
                .parent()
                .context("Active directory must have a parent")?;
            let archived_path = parent.join(&forensic.archived_dir_name);
            let crash_name = format!(".recovery-stage-{}", hex::encode(active.intent_sha256));
            let crash_path = parent.join(&crash_name);
            let needs_archive = match archived_path.symlink_metadata() {
                Ok(_) => false,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                Err(error) => return Err(error.into()),
            };
            let forensic_path = if needs_archive {
                &crash_path
            } else {
                &archived_path
            };
            let archived_storage = if paths.protected {
                Storage::acquire_existing_protected(forensic_path)
            } else {
                Storage::acquire(forensic_path).map_err(anyhow::Error::from)
            }
            .with_context(|| {
                format!(
                    "Missing preserved recovery forensic directory {}",
                    forensic.archived_dir_name
                )
            })?;
            let old_active = ActiveRollout::load(&archived_storage)?;
            let actual = failed_binding_from_active(&archived_storage, &old_active)?;
            ensure!(
                actual == *expected,
                "Preserved forensic transaction contents disagree with recovery authorization"
            );
            if needs_archive {
                // Called under the transaction lock. Finish the interrupted
                // exchange only after verifying the original at its temporary name.
                let parent = open_unprivileged_dir(parent)?;
                renameat_with(
                    &parent,
                    crash_name.as_str(),
                    &parent,
                    forensic.archived_dir_name.as_str(),
                    RenameFlags::NOREPLACE,
                )?;
                fsync(&parent)?;
            }
            Ok(())
        }
        _ => anyhow::bail!(
            "Mismatch between active forensic preservation state and signed recovery authorization"
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_active_recovery_runtime_in(
    paths: &RolloutPaths,
    storage: &Storage,
    efivars_dir: &Path,
    publisher: &FilesystemCandidatePublisher,
    tpm: Option<&mut NativeTpm>,
    expected_identity: (Hash, Hash),
    bundle: &VerifiedStageBundle,
    issuer_snapshot: Option<&IssuerLedgerSnapshot>,
) -> Result<()> {
    let active = ActiveRollout::load(storage)?;
    ensure!(
        active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION
            && (active.intent_sha256, active.intent.manifest) == expected_identity,
        "Active rollout differs from verified recovery identity"
    );
    require_recovery_execution(
        paths.protected,
        &bundle.authorities,
        &bundle.baseline.target_baseline,
    )?;
    let (auth, _, _) = bundle
        .recovery_auth
        .as_ref()
        .context("Active recovery rollout missing signed recovery-auth.json")?;
    verify_efivars_dir(efivars_dir, paths.protected)?;
    verify_recovery_live_efivars_in(
        efivars_dir,
        &bundle.baseline.target_pk_esl,
        &bundle.baseline.target_kek_esl,
        &bundle.baseline.target_db_esl,
        &bundle.baseline.target_dbx_esl,
    )?;
    verify_recovery_forensic_preserved(paths, &active, auth)?;
    if let (Some(tpm_ref), Some(snapshot)) = (tpm, issuer_snapshot) {
        let live_anchor = tpm_ref.read_rollout_anchor(&active.anchor_definition)?;
        verify_issuer_snapshot_for_recovery(
            auth,
            active.intent_sha256,
            live_anchor,
            &active.rollout,
            false,
            snapshot,
        )?;
    }
    let rec_name = format!(
        "omafaze-recovery-{}.efi",
        hex::encode(auth.recovery_uki_sha256)
    );
    let rec_bytes = bundle
        .baseline
        .target_dbx_recovery
        .as_deref()
        .context("Active recovery rollout missing recovery UKI")?;
    let mut rec_file = FilesystemCandidatePublisher::open_existing(
        &publisher.uki_dir,
        &rec_name,
        &publisher.esp_uki_dir.join(&rec_name),
        MAX_FILE_BYTES,
    )?
    .context("Signed recovery UKI missing from ESP")?;
    ensure!(
        FilesystemCandidatePublisher::stream_matches(&mut rec_file, rec_bytes)?,
        "ESP recovery UKI bytes disagree with active recovery authorization"
    );
    Ok(())
}

/// Read-only bundle validation gate: deserialize and semantically
/// verify a staged bundle exactly as `stage_rollout` does (actual
/// Rust serde schemas + TPM signature verification), without any
/// storage writes, debit reservation, or TPM advancement. Used by
/// the coordinator `validate-bundle` command so assembly can be
/// proven consumable before anyone stages it. With `live_check`,
/// also runs the shared live-stage-state validation (predecessor
/// PCR phase model + live anchor) read-only.
pub fn validate_staged_bundle(
    tpm: &mut NativeTpm,
    inputs: &StagedRolloutInputs<'_>,
    live_check: bool,
) -> Result<()> {
    validate_staged_bundle_in(
        Path::new(DEFAULT_EFIVARS_DIRECTORY),
        &RolloutPaths::default(),
        None,
        tpm,
        inputs,
        live_check,
    )
}

pub fn validate_staged_bundle_with_issuer(
    tpm: &mut NativeTpm,
    issuer_snapshot: Option<&IssuerLedgerSnapshot>,
    inputs: &StagedRolloutInputs<'_>,
    live_check: bool,
) -> Result<()> {
    validate_staged_bundle_in(
        Path::new(DEFAULT_EFIVARS_DIRECTORY),
        &RolloutPaths::default(),
        issuer_snapshot,
        tpm,
        inputs,
        live_check,
    )
}

fn validate_staged_bundle_in(
    efivars_dir: &Path,
    paths: &RolloutPaths,
    issuer_snapshot: Option<&IssuerLedgerSnapshot>,
    tpm: &mut NativeTpm,
    inputs: &StagedRolloutInputs<'_>,
    live_check: bool,
) -> Result<()> {
    let intent_bytes = serde_json::to_vec(inputs.intent)?;
    let intent_sha256: Hash = Sha256::digest(&intent_bytes).into();
    let active = build_active_rollout(inputs.intent.clone(), intent_sha256, Phase::Prepared, None)?;
    if live_check && active.intent.schema_version != RECOVERY_INTENT_SCHEMA_VERSION {
        verify_live_stage_state(tpm, &active)?;
    }
    let verified = verify_stage_inputs(&active, tpm, inputs, CmdlineAdmission::Strict, true)?;
    if live_check && inputs.intent.schema_version == 2 {
        ensure!(
            inputs.intent.publication_boot == boot_id_bytes(&current_boot_id()?)?,
            "Dbx migration live-check must run in its authorized predecessor boot"
        );
        ensure!(
            read_live_dbx_baseline_in(efivars_dir, inputs)? == DbxBaselinePosition::Predecessor,
            "Live dbx differs from the authorized predecessor baseline"
        );
    }
    if live_check && inputs.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
        let snapshot = issuer_snapshot.context(
            "Recovery bundle --live-check requires a verified Idle issuer ledger snapshot",
        )?;
        let (auth, _, _) = verified
            .recovery_auth
            .as_ref()
            .context("Missing verified recovery authorization")?;
        let (_lock, storage) = acquire_lock_and_storage(paths)?;
        require_no_writeback_fault(&storage)?;
        verify_recovery_live_preconditions_in(
            efivars_dir,
            paths,
            &storage,
            snapshot,
            tpm,
            None,
            auth,
            inputs,
            true,
        )?;
    }
    Ok(())
}

/// Read-only qualification of the platform gate for an old-only migration
/// cancellation. No journal, phase flag, or caller-provided observation
/// participates. This check does not issue a grant or create a capability.
/// Active-state admission continues to reject migration transition/final deployment.
pub fn check_migration_cancel_baseline(
    tpm: &mut NativeTpm,
    inputs: &StagedRolloutInputs<'_>,
) -> Result<()> {
    check_migration_cancel_baseline_in(Path::new(DEFAULT_EFIVARS_DIRECTORY), tpm, inputs)
}

fn check_migration_cancel_baseline_in(
    efivars_dir: &Path,
    tpm: &mut NativeTpm,
    inputs: &StagedRolloutInputs<'_>,
) -> Result<()> {
    ensure!(
        inputs.intent.schema_version == 2,
        "Cancellation baseline check requires a migration bundle"
    );
    ensure!(
        inputs.cancel_approval_json.is_some(),
        "Cancellation baseline check requires the signed cancel approval"
    );
    let intent_sha256 = Sha256::digest(serde_json::to_vec(inputs.intent)?).into();
    let active = build_active_rollout(inputs.intent.clone(), intent_sha256, Phase::Prepared, None)?;
    verify_stage_inputs(&active, tpm, inputs, CmdlineAdmission::Strict, true)?;
    let anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
    ensure!(
        matches!(
            active.rollout.anchor_position(anchor),
            AnchorPosition::Predecessor | AnchorPosition::Transition
        ),
        "Live anchor does not identify the authorized predecessor or transition"
    );
    let live = tpm.early_pcr_observation()?.tuple;
    require_dbx_cancel_predecessor(
        read_live_dbx_baseline_in(efivars_dir, inputs)?,
        &live,
        &active.intent.previous_boot_tuple,
    )
}

fn verify_stage_inputs(
    active: &ActiveRollout,
    tpm: &mut NativeTpm,
    inputs: &StagedRolloutInputs<'_>,
    admission: CmdlineAdmission,
    require_protected_baseline: bool,
) -> Result<StageVerifiedSignatures> {
    let authorities = inputs.authorities;
    authorities.validate()?;
    ensure!(
        authorities.anchor_policy.authorization_policy() == active.intent.nv_auth_policy,
        "Staged anchor policy does not match rollout intent"
    );

    let approval_signer = parse_sized_public(inputs.approval_signer_pub)?;
    let writer_signer = parse_sized_public(inputs.writer_signer_pub)?;
    if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
        // Protected bundles do not carry a precomputed writer signature.
        // Check the public Name at intake even when there is no signature
        // available to perform the usual signer-name check.
        ensure!(
            writer_signer.name_hashing_algorithm() == HashingAlgorithm::Sha256
                && Sha256Name::from_digest(sha256_hash(&writer_signer.marshall()?))
                    == authorities.anchor_policy.writer_signer,
            "Recovery writer public key differs from the enrolled writer"
        );
    }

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

    // SR-08: Authenticate signed epoch approvals and write policies BEFORE
    // parsing untrusted PE/Authenticode/X.509/cpio candidate payloads.
    let is_recovery = active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION;
    let verified_recovery_auth = verify_staged_recovery_metadata(
        active,
        tpm,
        authorities,
        &approval_signer,
        anchor_name,
        inputs,
    )?;
    let expected_transition_old = if is_recovery {
        None
    } else {
        Some(active.intent.previous_boot_tuple)
    };
    verify_epoch_approval(
        tpm,
        inputs.transition_approval_json,
        inputs.transition_metadata_sig,
        inputs.transition_policy_sig,
        transition_anchor,
        expected_transition_old,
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

    // Bundle-supplied writer signatures are optional fixture
    // artifacts: production execution recomputes the exact
    // signature inside the issuer session from the verified
    // staged intent (extend_with_enrolled_writer), so a bundle
    // without them carries no weaker authorization -- the
    // offline approval-signer approvals above remain mandatory
    // and are re-verified at execute preparation. When a bundle
    // does supply a writer signature, it is verified here.
    let transition_closed = if is_recovery {
        active.intent.previous_boot_tuple.genesis_runtime()
    } else {
        active.intent.previous_boot_tuple.closed()
    };
    let transition_write_sig = match inputs.transition_write_sig {
        Some(raw) => {
            let sig = parse_canonical_signature(raw)?;
            tpm.verify_external_signature(
                &writer_signer,
                authorities.anchor_policy.writer_signer,
                approval_message(
                    write_approved_policy(
                        transition_closed,
                        anchor_name,
                        active.intent.predecessor,
                        transition_commitment,
                    ),
                    authorities.anchor_policy.write_policy_ref,
                ),
                sig.clone(),
            )?;
            Some(sig)
        }
        None => None,
    };

    let final_write_sig = match inputs.final_write_sig {
        Some(raw) => {
            let sig = parse_canonical_signature(raw)?;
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
                sig.clone(),
            )?;
            Some(sig)
        }
        None => None,
    };

    // Forward-cancel bundle: an old-only approval at the deterministic
    // cancel anchor (candidate := previous tuple, candidate-only policy),
    // plus the cancel write approval bound to (closed candidate tuple,
    // transition predecessor, cancel commitment). Verified here whenever
    // staged; execution without it fails closed in with_issuer_preparation
    // and drive_active_rollout.
    let cancel_write_sig = match (
        inputs.cancel_approval_json,
        inputs.cancel_metadata_sig,
        inputs.cancel_policy_sig,
    ) {
        (None, None, None) => {
            ensure!(
                active.intent.schema_version != 2,
                "Dbx migration requires the signed cancel approval bundle"
            );
            ensure!(
                inputs.cancel_write_sig.is_none(),
                "Incomplete staged cancel bundle"
            );
            None
        }
        (Some(raw), Some(meta), Some(pol)) => {
            ensure!(
                !is_recovery,
                "Forward-recovery recalibration forbids backward cancel approvals"
            );
            let parsed: Approval = serde_json::from_slice(raw)?;
            parsed.validate()?;
            let cancel_anchor = active.rollout.cancel_anchor();
            ensure!(
                parsed.anchor == cancel_anchor.value
                    && parsed.old.is_none()
                    && parsed.candidate == active.intent.previous_boot_tuple
                    && parsed.artifacts_sha256 != active.intent.manifest
                    && parsed.root == active.intent.root
                    && parsed.header_bytes == authorities.header_bytes,
                "Staged cancel approval is not an old-only approval at the cancel anchor"
            );
            tpm.verify_external_signature(
                &approval_signer,
                authorities.approval_signer,
                detached_approval_digest(raw),
                parse_canonical_signature(meta)?,
            )?;
            let approved = approved_policy(
                None,
                active.intent.previous_boot_tuple,
                anchor_name,
                cancel_anchor.value,
            );
            tpm.verify_external_signature(
                &approval_signer,
                authorities.approval_signer,
                approval_message(approved, authorities.unseal_policy_ref),
                parse_canonical_signature(pol)?,
            )?;
            match inputs.cancel_write_sig {
                Some(write_raw) => {
                    let sig = parse_canonical_signature(write_raw)?;
                    tpm.verify_external_signature(
                        &writer_signer,
                        authorities.anchor_policy.writer_signer,
                        approval_message(
                            write_approved_policy(
                                active.intent.candidate_tuple.closed(),
                                anchor_name,
                                transition_anchor,
                                active.rollout.cancel_commitment(),
                            ),
                            authorities.anchor_policy.write_policy_ref,
                        ),
                        sig.clone(),
                    )?;
                    Some(sig)
                }
                None => None,
            }
        }
        _ => anyhow::bail!("Incomplete staged cancel bundle"),
    };

    // SR-08: Verify candidate UKI digest only AFTER signed approvals and write
    // policies authenticate the rollout intent.
    ensure!(
        Sha256::digest(inputs.candidate_uki).as_slice() == active.intent.manifest,
        "Staged candidate UKI digest mismatches rollout intent"
    );

    // SR-03: Verify candidate UKI embedded enrollment against installation authorities and live TPM parent.
    verify_candidate_enrollment(
        tpm,
        active,
        authorities,
        inputs.approval_signer_pub,
        inputs.candidate_uki,
        admission,
    )?;

    // SR-04: Verify candidate UKI signature and target-bound PCRs 4, 7, 11, and 12.
    ensure!(
        inputs.target_baseline.schema_version == 1,
        "Unsupported target baseline schema version"
    );
    let _ = verify_signed_uki(inputs.candidate_uki)?;
    ensure!(
        uki_pcr11_sha256(inputs.candidate_uki)? == active.intent.candidate_tuple.values[2],
        "Staged candidate UKI PCR 11 measurement mismatches rollout intent"
    );
    let (derived_candidate, preflight_baseline_ok) = derive_uki_tuple_from_baseline(
        inputs.target_baseline.profile,
        inputs.candidate_uki,
        inputs.target_loader,
        inputs.target_pk_esl,
        inputs.target_kek_esl,
        inputs.target_db_esl,
        inputs.target_dbx_esl,
        inputs.target_authority_esl,
        inputs.target_event_log,
        inputs.insyde_credentials,
    )?;
    ensure!(
        derived_candidate == active.intent.candidate_tuple,
        "Staged candidate tuple does not match target Secure Boot firmware baseline"
    );

    // OVMF prospective dbx migration (M3A): when the authenticated update
    // and observed predecessor dbx are staged, the successor dbx must be
    // exactly the effective database derived from the verified update
    // (PK/KEK/db/authority are shared by construction, so dbx is the only
    // permitted baseline difference), and the staged event log must
    // verify against the *predecessor* baseline and tuple. Ordinary mode
    // (no migration files) is unchanged.
    let dbx_migration = match (inputs.target_dbx_predecessor_esl, inputs.target_dbx_update) {
        (Some(predecessor_dbx), Some(update_blob)) => {
            ensure!(
                active.intent.schema_version == 2,
                "Dbx migration requires intent version 2"
            );
            ensure!(
                authorities.unseal_policy_ref == disposable_unseal_policy_ref(),
                "Dbx migration qualification requires disposable enrollment"
            );
            ensure!(
                inputs.target_baseline.profile == FirmwareProfile::OvmfSystemdStubV1,
                "Prospective dbx migration mode is OVMF-only (M3A)"
            );
            let verified =
                verify_ovmf_dbx_migration(inputs.target_kek_esl, predecessor_dbx, update_blob)?;
            ensure!(
                verified.effective_dbx_esl.as_slice() == inputs.target_dbx_esl,
                "Staged target dbx does not match authenticated dbx migration effective database"
            );
            let mut commitment = Sha256::new();
            commitment.update(b"omafaze-disk/ovmf-dbx-migration/v1\0");
            commitment.update(active.intent.predecessor);
            commitment.update(active.intent.publication_boot);
            commitment.update(verified.predecessor_dbx_sha256);
            commitment.update(verified.update_blob_sha256);
            commitment.update(verified.effective_dbx_sha256);
            let nonce: Hash = commitment.finalize().into();
            ensure!(
                active.intent.nonce == nonce,
                "Signed rollout nonce does not bind the dbx migration"
            );
            let recovery = inputs
                .target_dbx_recovery
                .context("Dbx migration requires the signed recovery UKI")?;
            let selector = extract_fallback_uki_entry(&extract_uki_cmdline(inputs.candidate_uki)?)?;
            ensure!(
                selector
                    == Some(format!(
                        "omafaze-recovery-{}.efi",
                        hex::encode(Sha256::digest(recovery))
                    )),
                "Dbx migration recovery UKI does not match the candidate's signed selector"
            );
            ensure!(
                !extract_uki_cmdline(recovery)?
                    .split_whitespace()
                    .any(|arg| arg.starts_with("omafaze.unlock=")),
                "Dbx migration recovery UKI must support independent recovery"
            );
            crate::boot::prospective::verify_signed_pe_with_db(
                recovery,
                inputs.target_db_esl,
                inputs.target_dbx_esl,
            )
            .context("Recovery UKI failed successor db/dbx verification")?;
            Some((predecessor_dbx, update_blob))
        }
        (None, None) => {
            if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                ensure!(
                    inputs.target_dbx_recovery.is_some(),
                    "Recovery recalibration requires the signed recovery UKI"
                );
            } else {
                ensure!(
                    active.intent.schema_version == 1 && inputs.target_dbx_recovery.is_none(),
                    "Missing signed dbx migration inputs"
                );
            }
            None
        }
        _ => anyhow::bail!(
            "Staged dbx migration files must be supplied together (predecessor dbx ESL and authenticated update)"
        ),
    };

    if let Some((auth, _, _)) = &verified_recovery_auth {
        verify_recovery_artifacts_and_event_log(
            auth,
            inputs,
            require_protected_baseline,
            preflight_baseline_ok,
        )?;
    } else {
        match (inputs.target_event_log, inputs.target_current_uki) {
            (Some(log), Some(current_uki)) => {
                if let Some((predecessor_dbx, update_blob)) = dbx_migration {
                    let preflight = verify_ovmf_dbx_migration_preflight(
                        log,
                        inputs.target_pk_esl,
                        inputs.target_kek_esl,
                        inputs.target_db_esl,
                        inputs.target_authority_esl,
                        inputs.target_loader,
                        current_uki,
                        None,
                        inputs.insyde_credentials,
                        predecessor_dbx,
                        update_blob,
                    )?;
                    ensure!(
                        preflight.observed.observed_pcr4
                            == active.intent.previous_boot_tuple.values[0]
                            && preflight.observed.observed_pcr7
                                == active.intent.previous_boot_tuple.values[1]
                            && preflight.observed.observed_pcr7 == preflight.predecessor_pcr7
                            && preflight.observed.pre_uki_pcr4
                                == preflight.predecessor_pre_uki_pcr4
                            && preflight.observed.current_pcr11
                                == active.intent.previous_boot_tuple.values[2]
                            && active.intent.previous_boot_tuple.values[3]
                                == preflight.observed.observed_pcr12,
                        "Staged measured-boot preflight log does not match predecessor baseline (dbx migration)"
                    );
                } else {
                    let preflight = verify_firmware_preflight(&FirmwarePreflightRequest {
                        profile: inputs.target_baseline.profile,
                        event_log: log,
                        pk_esl: inputs.target_pk_esl,
                        kek_esl: inputs.target_kek_esl,
                        db_esl: inputs.target_db_esl,
                        dbx_esl: inputs.target_dbx_esl,
                        authority_esl: Some(inputs.target_authority_esl),
                        loader_pe: inputs.target_loader,
                        current_uki_pe: current_uki,
                        observed_pcrs: None,
                        insyde_credentials: inputs.insyde_credentials,
                    })?;
                    let (base_prefix, base_pcr7) = preflight_baseline_ok.unwrap();
                    ensure!(
                        preflight.pre_uki_pcr4 == base_prefix
                        // Insyde: observed PCR 7 is the actual logged-boot
                        // replay (predecessor tuple); the prospective
                        // candidate PCR 7 is bound separately via
                        // derived_candidate == candidate_tuple above.
                        && (inputs.target_baseline.profile
                            == FirmwareProfile::InsydeSystemdStubV1
                            || preflight.observed_pcr7 == base_pcr7)
                        && preflight.observed_pcr4 == active.intent.previous_boot_tuple.values[0]
                        && preflight.observed_pcr7 == active.intent.previous_boot_tuple.values[1]
                        && preflight.current_pcr11 == active.intent.previous_boot_tuple.values[2]
                        && (inputs.target_baseline.profile == FirmwareProfile::InsydeSystemdStubV1
                            || active.intent.previous_boot_tuple.values[3]
                                == preflight.observed_pcr12),
                        "Staged measured-boot preflight log does not match predecessor or target baseline"
                    );
                }
            }
            (None, None) => {
                ensure!(
                    dbx_migration.is_none(),
                    "Dbx migration mode requires the staged predecessor event log and current UKI"
                );
                if require_protected_baseline
                    && inputs.target_baseline.profile == FirmwareProfile::OvmfSystemdStubV1
                {
                    ensure!(
                        active.intent.previous_boot_tuple.values[1] == derived_candidate.values[1],
                        "OVMF bundles with different predecessor and candidate PCR 7 require measured-boot evidence"
                    );
                }
            }
            _ => anyhow::bail!("Target event log and current UKI must be supplied together"),
        }
    }

    Ok(StageVerifiedSignatures {
        writer_signer,
        transition_write_sig,
        final_write_sig,
        cancel_write_sig,
        recovery_auth: verified_recovery_auth,
    })
}

fn load_and_verify_staged(
    storage: &Storage,
    active: &ActiveRollout,
    tpm: &mut NativeTpm,
    admission: CmdlineAdmission,
) -> Result<VerifiedStageBundle> {
    let mut budget = StagedReadBudget::new(MAX_STAGED_ACTIVE_BYTES);
    let authorities: RolloutAuthorities =
        serde_json::from_slice(&budget.read_required(storage, AUTHORITIES, MAX_METADATA)?)?;
    let approval_signer_pub = budget.read_required(storage, APPROVAL_SIGNER_PUB, MAX_TPM_BLOB)?;
    let writer_signer_pub = budget.read_required(storage, WRITER_SIGNER_PUB, MAX_TPM_BLOB)?;
    let candidate_uki = budget.read_required(storage, CANDIDATE_UKI, MAX_FILE_BYTES)?;
    let target_baseline: TargetBaseline =
        serde_json::from_slice(&budget.read_required(storage, TARGET_BASELINE, MAX_METADATA)?)?;
    let target_loader = budget.read_required(storage, TARGET_LOADER, MAX_FILE_BYTES)?;
    let target_pk_esl = budget.read_required(storage, TARGET_PK_ESL, MAX_ESL_BYTES)?;
    let target_kek_esl = budget.read_required(storage, TARGET_KEK_ESL, MAX_ESL_BYTES)?;
    let target_db_esl = budget.read_required(storage, TARGET_DB_ESL, MAX_ESL_BYTES)?;
    let target_dbx_esl = budget.read_required(storage, TARGET_DBX_ESL, MAX_ESL_BYTES)?;
    let target_dbx_predecessor_esl =
        budget.read_optional(storage, TARGET_DBX_PREDECESSOR_ESL, MAX_ESL_BYTES)?;
    let target_dbx_update = budget.read_optional(storage, TARGET_DBX_UPDATE, MAX_ESL_BYTES)?;
    let target_dbx_recovery = budget.read_optional(storage, TARGET_DBX_RECOVERY, MAX_FILE_BYTES)?;
    let target_authority_esl =
        budget.read_required(storage, TARGET_AUTHORITY_ESL, MAX_ESL_BYTES)?;
    let target_event_log = budget.read_optional(storage, TARGET_EVENT_LOG, MAX_EVENT_LOG_BYTES)?;
    let target_current_uki = budget.read_optional(storage, TARGET_CURRENT_UKI, MAX_FILE_BYTES)?;
    let target_credentials =
        budget.read_optional(storage, TARGET_CREDENTIALS, MAX_CREDENTIALS_BUNDLE)?;
    let insyde_credentials = match &target_credentials {
        Some(bytes) => Some(decode_insyde_credentials_bundle(bytes)?),
        None => None,
    };
    let transition_approval_raw =
        budget.read_required(storage, TRANSITION_APPROVAL, MAX_APPROVAL_METADATA)?;
    let transition_metadata_sig =
        budget.read_required(storage, TRANSITION_METADATA_SIG, MAX_TPM_BLOB)?;
    let transition_policy_sig =
        budget.read_required(storage, TRANSITION_POLICY_SIG, MAX_TPM_BLOB)?;
    let transition_write_raw = budget.read_optional(storage, TRANSITION_WRITE_SIG, MAX_TPM_BLOB)?;
    let final_approval_raw =
        budget.read_required(storage, FINAL_APPROVAL, MAX_APPROVAL_METADATA)?;
    let final_metadata_sig = budget.read_required(storage, FINAL_METADATA_SIG, MAX_TPM_BLOB)?;
    let final_policy_sig = budget.read_required(storage, FINAL_POLICY_SIG, MAX_TPM_BLOB)?;
    let final_write_raw = budget.read_optional(storage, FINAL_WRITE_SIG, MAX_TPM_BLOB)?;
    let cancel_approval_raw =
        budget.read_optional(storage, CANCEL_APPROVAL, MAX_APPROVAL_METADATA)?;
    let cancel_metadata_sig = budget.read_optional(storage, CANCEL_METADATA_SIG, MAX_TPM_BLOB)?;
    let cancel_policy_sig = budget.read_optional(storage, CANCEL_POLICY_SIG, MAX_TPM_BLOB)?;
    let cancel_write_raw = budget.read_optional(storage, CANCEL_WRITE_SIG, MAX_TPM_BLOB)?;
    let recovery_auth_json = budget.read_optional(storage, RECOVERY_AUTH, MAX_METADATA)?;
    let recovery_auth_sig = budget.read_optional(storage, RECOVERY_AUTH_SIG, MAX_TPM_BLOB)?;
    let effective_admission = if matches!(
        active.intent.schema_version,
        2 | RECOVERY_INTENT_SCHEMA_VERSION
    ) {
        CmdlineAdmission::Strict
    } else {
        admission
    };

    let StageVerifiedSignatures {
        writer_signer,
        transition_write_sig,
        final_write_sig,
        cancel_write_sig,
        recovery_auth,
    } = verify_stage_inputs(
        active,
        tpm,
        &StagedRolloutInputs {
            intent: &active.intent,
            authorities: &authorities,
            approval_signer_pub: &approval_signer_pub,
            writer_signer_pub: &writer_signer_pub,
            candidate_uki: &candidate_uki,
            target_baseline: &target_baseline,
            target_loader: &target_loader,
            target_pk_esl: &target_pk_esl,
            target_kek_esl: &target_kek_esl,
            target_db_esl: &target_db_esl,
            target_dbx_esl: &target_dbx_esl,
            target_dbx_predecessor_esl: target_dbx_predecessor_esl.as_deref(),
            target_dbx_update: target_dbx_update.as_deref(),
            target_dbx_recovery: target_dbx_recovery.as_deref(),
            target_authority_esl: &target_authority_esl,
            target_event_log: target_event_log.as_deref(),
            target_current_uki: target_current_uki.as_deref(),
            transition_approval_json: &transition_approval_raw,
            transition_metadata_sig: &transition_metadata_sig,
            transition_policy_sig: &transition_policy_sig,
            transition_write_sig: transition_write_raw.as_deref(),
            final_approval_json: &final_approval_raw,
            final_metadata_sig: &final_metadata_sig,
            final_policy_sig: &final_policy_sig,
            final_write_sig: final_write_raw.as_deref(),
            cancel_approval_json: cancel_approval_raw.as_deref(),
            cancel_metadata_sig: cancel_metadata_sig.as_deref(),
            cancel_policy_sig: cancel_policy_sig.as_deref(),
            cancel_write_sig: cancel_write_raw.as_deref(),
            recovery_auth_json: recovery_auth_json.as_deref(),
            recovery_auth_sig: recovery_auth_sig.as_deref(),
            // Loader credentials staged with the bundle (when
            // present) drive the Insyde PCR 12 derivation; when
            // absent, Insyde verification with target credentials
            // present fails closed at the prospective-tuple
            // comparison by design.
            insyde_credentials: insyde_credentials.as_deref(),
        },
        effective_admission,
        storage.is_protected(),
    )?;

    let dbx_update_sha256 = if active.intent.schema_version == 2 {
        let ownership = active
            .migration_ownership
            .as_ref()
            .context("Missing durable migration ownership record")?;
        let pred = target_dbx_predecessor_esl
            .as_deref()
            .context("Missing staged predecessor dbx")?;
        let update = target_dbx_update
            .as_deref()
            .context("Missing staged dbx update")?;
        let pred_sha: Hash = Sha256::digest(pred).into();
        let target_sha: Hash = Sha256::digest(&target_dbx_esl).into();
        let update_sha: Hash = Sha256::digest(update).into();
        ensure!(
            ownership.predecessor_dbx_sha256 == pred_sha
                && ownership.target_dbx_sha256 == target_sha
                && ownership.dbx_update_sha256 == update_sha,
            "Migration ownership record does not match staged dbx artifacts"
        );
        Some(update_sha)
    } else {
        target_dbx_update
            .as_deref()
            .map(|b| Sha256::digest(b).into())
    };

    Ok(VerifiedStageBundle {
        approval_signer: parse_sized_public(&approval_signer_pub)?,
        authorities,
        writer_signer,
        candidate_uki,
        baseline: StagedBaselineInputs {
            target_baseline,
            target_loader,
            target_pk_esl,
            target_kek_esl,
            target_db_esl,
            target_dbx_esl,
            target_dbx_predecessor_esl,
            target_dbx_recovery,
            target_authority_esl,
            target_event_log,
            insyde_credentials,
        },
        dbx_update_sha256,
        recovery_auth,
        transition_approval_raw,
        transition_metadata_sig,
        transition_policy_sig,
        transition_write_sig,
        final_approval_raw,
        final_metadata_sig,
        final_policy_sig,
        final_write_sig,
        cancel_approval_raw,
        cancel_metadata_sig,
        cancel_policy_sig,
        cancel_write_sig,
    })
}

fn verify_predecessor_publication(
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    active: &ActiveRollout,
    bundle: &VerifiedStageBundle,
    anchor: Anchor,
) -> Result<Hash> {
    let bytes = publisher
        .read_approval(anchor.value)?
        .context("Missing live predecessor approval")?;
    let (raw, meta, policy) = SignedApprovalBundle::decode_bytes(&bytes)?;
    let approval: Approval = serde_json::from_slice(&raw)?;
    approval.validate()?;
    ensure!(
        approval.anchor == anchor.value
            && approval.old.is_none()
            && approval.candidate == active.intent.previous_boot_tuple
            && approval.root == active.intent.root
            && approval.header_bytes == bundle.authorities.header_bytes,
        "Predecessor approval does not authorize the intended fallback"
    );
    for (digest, signature) in [
        (detached_approval_digest(&raw), meta),
        (
            approval_message(
                approved_policy(None, approval.candidate, anchor.name, anchor.value),
                bundle.authorities.unseal_policy_ref,
            ),
            policy,
        ),
    ] {
        tpm.verify_external_signature(
            &bundle.approval_signer,
            bundle.authorities.approval_signer,
            digest,
            parse_canonical_signature(&signature)?,
        )?;
    }
    ensure!(
        approval.artifacts_sha256 != active.intent.manifest
            && publisher.uki_present(approval.artifacts_sha256)?,
        "Missing independently selectable predecessor UKI"
    );
    Ok(approval.artifacts_sha256)
}

/// Genesis activation scope: this rollout's predecessor anchor
/// is exactly the genesis anchor value derived from the protected
/// provision intent (`ext0(anchor_commitment)`). Only then may a
/// missing live handoff (recovery/native predecessor boot) fall
/// back to staged-intent authorization. Any doubt -> false.
fn genesis_activation_for(active: &ActiveRollout) -> bool {
    let path = "/var/lib/omafaze-disk/issuer/production-provision-intent.json";
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    let Some(commitment) = value.get("anchor_commitment").and_then(|v| v.as_array()) else {
        return false;
    };
    if commitment.len() != 32
        || commitment
            .iter()
            .any(|x| x.as_u64().is_none_or(|n| n > 255))
    {
        return false;
    }
    let commitment: [u8; 32] = commitment
        .iter()
        .map(|x| x.as_u64().unwrap() as u8)
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap_or([0; 32]);
    crate::policy::tuple::extended_anchor([0; 32], commitment) == active.intent.predecessor
}

/// Recovery-context activation: the predecessor boot is the
/// recovery/native UKI (no trusted handoff can exist), scoped to
/// exactly two anchor roots, both derived from protected issuer
/// storage (root TCB, same trust as the provision intent):
///  (a) the genesis anchor `ext0(anchor_commitment)`, and
///  (b) a post-cancellation anchor recorded in an Idle issuer
///      ledger (generation >= 2, accounting-consistent) whose
///      anchor equals this rollout's predecessor.
/// Any doubt -> false. Callers must still verify the live PCR
/// phase form and the predecessor publication cryptographically.
fn recovery_activation_for(active: &ActiveRollout) -> bool {
    if genesis_activation_for(active) {
        return true;
    }
    let path = "/var/lib/omafaze-disk/issuer/issuer-attempt.json";
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    if value.get("state").and_then(|v| v.as_str()) != Some("idle") {
        return false;
    }
    let Some(generation) = value.get("generation").and_then(|v| v.as_u64()) else {
        return false;
    };
    if generation < 2 {
        return false;
    }
    let Some(debits) = value.get("nv_debits").and_then(|v| v.as_u64()) else {
        return false;
    };
    if debits < 2 + 2 * generation {
        return false;
    }
    let Some(anchor_value) = value
        .get("anchor")
        .and_then(|a| a.get("value"))
        .and_then(|v| v.as_array())
    else {
        return false;
    };
    if anchor_value.len() != 32
        || anchor_value
            .iter()
            .any(|x| x.as_u64().is_none_or(|n| n > 255))
    {
        return false;
    }
    let ledger_anchor: Hash = anchor_value
        .iter()
        .map(|x| x.as_u64().unwrap() as u8)
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap_or([0; 32]);
    // The ledger anchor advances as this very rollout executes
    // (predecessor -> transition -> cancel/final), so acceptance
    // must cover every anchor in this intent's rollout chain --
    // otherwise a post-extend retry would lose recovery context
    // and fall through to handoff-current reads that cannot pass
    // in a recovery boot.
    ledger_anchor == active.intent.predecessor
        || ledger_anchor == active.rollout.transition_anchor().value
        || ledger_anchor == active.rollout.final_anchor().value
        || ledger_anchor == active.rollout.cancel_anchor().value
}

fn verify_guest_boot_source(
    publisher: &FilesystemCandidatePublisher,
    active: &ActiveRollout,
    authorities: &RolloutAuthorities,
    genesis_activation: bool,
) -> Result<()> {
    let esp_root = if publisher.esp_uki_dir == Path::new("/esp/EFI/Linux")
        && publisher.esp_approval_dir == Path::new("/esp/approval")
    {
        "/esp"
    } else if publisher.esp_uki_dir == Path::new("/boot/EFI/Linux")
        && publisher.esp_approval_dir == Path::new("/boot/approval")
    {
        "/boot"
    } else if publisher.esp_uki_dir == Path::new("/efi/EFI/Linux")
        && publisher.esp_approval_dir == Path::new("/efi/approval")
    {
        "/efi"
    } else {
        anyhow::bail!("Unexpected publication directories for the guest boot contract");
    };
    // Genesis activation & M4 recovery boot: before candidate proof boot
    // in a recovery/native boot there is no live handoff. In M4 recovery
    // (schema_version == 3), any handoff during Prepared/TransitionIntent is
    // strictly rejected as forged/unexpected; during FinalizationIntent/Complete
    // a verified candidate handoff is mandatory.
    let live_handoff_missing =
        std::fs::symlink_metadata(Path::new(HANDOFF_DIRECTORY).join("handoff.json"))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    let recovery_missing_allowed = if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION
    {
        if matches!(active.phase, Phase::Prepared | Phase::TransitionIntent) {
            ensure!(
                live_handoff_missing,
                "Unexpected or forged live handoff during recovery recalibration boot"
            );
            true
        } else {
            active.phase == Phase::AwaitingBoot && live_handoff_missing
        }
    } else {
        live_handoff_missing && genesis_activation
    };
    if recovery_missing_allowed {
        let approval_dir = publisher.approval_dir.metadata()?;
        let uki_dir = publisher.uki_dir.metadata()?;
        ensure!(
            approval_dir.dev() == uki_dir.dev(),
            "Publication directories are not on the same ESP device"
        );
        let reopened_approval = open_dir_nofollow(&publisher.esp_approval_dir)?.metadata()?;
        let reopened_uki = open_dir_nofollow(&publisher.esp_uki_dir)?.metadata()?;
        ensure!(
            reopened_approval.dev() == approval_dir.dev()
                && reopened_approval.ino() == approval_dir.ino()
                && reopened_uki.dev() == uki_dir.dev()
                && reopened_uki.ino() == uki_dir.ino(),
            "ESP publication directory identity changed prior to lock acquisition"
        );
        verify_esp_mount(&publisher.esp_approval_dir, esp_root, approval_dir.dev())?;
        verify_esp_mount(&publisher.esp_uki_dir, esp_root, approval_dir.dev())?;
        return Ok(());
    }
    let handoff = Handoff::read_current()?;
    let source = handoff.approval_source;
    ensure!(
        handoff.root == active.intent.root
            && handoff.unlock_anchor.name == active.anchor_definition.active_name()?
            && (active.rollout.anchor_position(handoff.unlock_anchor) != AnchorPosition::Unexpected
                // After a previous rollout finalized in this same boot, the
                // handoff anchor is that rollout's transition anchor. The
                // exact tuple/root/signer binding still identifies this boot
                // as the intended predecessor.
                || handoff.unlock_tuple == active.intent.previous_boot_tuple)
            && source.signer == authorities.approval_signer
            && source.policy_ref == authorities.unseal_policy_ref,
        "Publication does not match the trusted boot enrollment"
    );
    let approval_dir = publisher.approval_dir.metadata()?;
    let uki_dir = publisher.uki_dir.metadata()?;
    ensure!(
        approval_dir.dev() == source.device && uki_dir.dev() == source.device,
        "Publication directory is not on the ESP used for the current unlock"
    );
    // Re-open under lock and check mountinfo + MSDOS_SUPER_MAGIC to block pre-lock bind swaps.
    let reopened_approval = open_dir_nofollow(&publisher.esp_approval_dir)?.metadata()?;
    let reopened_uki = open_dir_nofollow(&publisher.esp_uki_dir)?.metadata()?;
    ensure!(
        reopened_approval.dev() == approval_dir.dev()
            && reopened_approval.ino() == approval_dir.ino()
            && reopened_uki.dev() == uki_dir.dev()
            && reopened_uki.ino() == uki_dir.ino(),
        "ESP publication directory identity changed prior to lock acquisition"
    );
    verify_esp_mount(&publisher.esp_approval_dir, esp_root, source.device)?;
    verify_esp_mount(&publisher.esp_uki_dir, esp_root, source.device)?;
    // NOTE: no cross-mount inode equality against
    // source.directory_inode: FAT inode numbers are allocated per
    // mount instance (they increment on every fresh mount, verified
    // empirically), and the finalize-time ESP mount is normally a
    // different mount instance than the unlock-time initramfs mount.
    // The binding retained here is the ESP device (st_dev) plus
    // reopen-under-lock identity and mountinfo/MSDOS_SUPER_MAGIC
    // verification above; the recorded inode remains in the handoff
    // schema for diagnostics only.
    Ok(())
}

/// Verify an already-published generation without authorizing a TPM write.
/// The enrolled authorities must be pinned independently of staged inputs.
#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
#[allow(dead_code)]
pub(crate) fn verify_issuer_preparation(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    plan: IssuerPlan,
    enrolled_definition: &AnchorDefinition,
    enrolled_authorities: &RolloutAuthorities,
) -> Result<VerifiedIssuerPreparation> {
    with_issuer_preparation(
        paths,
        tpm,
        publisher,
        plan,
        enrolled_definition,
        enrolled_authorities,
        |_, preparation, _, _| Ok(preparation),
    )
}

/// Predecessor-handoff admission for the transition extend. With a
/// live handoff, its manifest binding, anchor, and tuple must match
/// the staged intent exactly. With no live handoff (`None`, the
/// genesis-activation case: the predecessor boot is the recovery /
/// native boot, which cannot write a handoff), admission rests on
/// the caller's already-enforced closed-phase PCR match, verified
/// predecessor publication, and live predecessor anchor -- the
/// staged intent itself is integrity-protected repository state
/// re-verified at load. A present-but-invalid handoff never reaches
/// this predicate (the caller propagates its error).
#[cfg(any(feature = "disposable-issuer", feature = "production-issuer", test))]
fn predecessor_handoff_accepted(
    live: Option<&Handoff>,
    bound_manifest: Hash,
    predecessor: &Anchor,
    previous: &UkiTuple,
    genesis_activation: bool,
) -> bool {
    match live {
        Some(handoff) => {
            handoff.manifest_sha256 == bound_manifest
                && (handoff.unlock_anchor == *predecessor || handoff.unlock_tuple == *previous)
                && handoff.unlock_tuple == *previous
        }
        // Missing-handoff acceptance is scoped to genesis
        // activation only (generation 0 -> first transition from
        // a recovery/native predecessor boot that cannot write a
        // handoff). Post-genesis rollouts always have a live
        // handoff from their Omafaze predecessor boot; a missing
        // one there is corruption/tampering and fails closed.
        None => genesis_activation,
    }
}

#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
pub(crate) fn with_issuer_preparation<T>(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    plan: IssuerPlan,
    enrolled_definition: &AnchorDefinition,
    enrolled_authorities: &RolloutAuthorities,
    consume: impl FnOnce(
        &mut NativeTpm,
        VerifiedIssuerPreparation,
        AnchorExtendRequest<'_>,
        &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<T>,
) -> Result<T> {
    with_issuer_preparation_for_issuer(
        paths,
        None,
        tpm,
        publisher,
        plan,
        enrolled_definition,
        enrolled_authorities,
        |tpm, preparation, request, recheck, _| consume(tpm, preparation, request, recheck),
    )
}

#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn with_issuer_preparation_for_issuer<T>(
    paths: &RolloutPaths,
    issuer_snapshot: Option<&IssuerLedgerSnapshot>,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    plan: IssuerPlan,
    enrolled_definition: &AnchorDefinition,
    enrolled_authorities: &RolloutAuthorities,
    consume: impl FnOnce(
        &mut NativeTpm,
        VerifiedIssuerPreparation,
        AnchorExtendRequest<'_>,
        &mut dyn FnMut(&str) -> Result<()>,
        Option<Hash>,
    ) -> Result<T>,
) -> Result<T> {
    with_issuer_preparation_in(
        Path::new(DEFAULT_EFIVARS_DIRECTORY),
        paths,
        issuer_snapshot,
        tpm,
        publisher,
        plan,
        enrolled_definition,
        enrolled_authorities,
        &mut |_| Ok(()),
        consume,
    )
}

#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
#[allow(clippy::too_many_arguments)]
fn with_issuer_preparation_in<T>(
    efivars_dir: &Path,
    paths: &RolloutPaths,
    issuer_snapshot: Option<&IssuerLedgerSnapshot>,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    plan: IssuerPlan,
    enrolled_definition: &AnchorDefinition,
    enrolled_authorities: &RolloutAuthorities,
    on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
    consume: impl FnOnce(
        &mut NativeTpm,
        VerifiedIssuerPreparation,
        AnchorExtendRequest<'_>,
        &mut dyn FnMut(&str) -> Result<()>,
        Option<Hash>,
    ) -> Result<T>,
) -> Result<T> {
    ensure!(
        paths.protected,
        "Issuer preparation requires protected storage"
    );
    on_checkpoint("before-issuer-admission")?;
    let (_lock, mut storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    let active = ActiveRollout::load(&storage)?;
    ensure!(
        active.intent_sha256 == plan.intent_sha256
            && active.intent.manifest == plan.manifest
            && active.anchor_definition == *enrolled_definition,
        "Issuer plan does not match the protected active rollout"
    );
    let admission = cmdline_admission_for_phase(active.phase);
    let bundle = load_and_verify_staged(&storage, &active, tpm, admission)?;
    validate_cmdline_for_admission(&extract_uki_cmdline(&bundle.candidate_uki)?, admission)?;
    ensure!(
        bundle.authorities == *enrolled_authorities,
        "Staged authorities differ from issuer enrollment"
    );
    verify_guest_boot_source(
        publisher,
        &active,
        enrolled_authorities,
        recovery_activation_for(&active),
    )?;
    let predecessor = tpm.read_rollout_anchor(enrolled_definition)?;
    ensure!(
        predecessor.value == plan.predecessor,
        "Live TPM anchor differs from issuer plan predecessor"
    );
    if active.intent.schema_version == 2 {
        verify_efivars_dir(efivars_dir, paths.protected)?;
        let pos = active.rollout.anchor_position(predecessor);
        let is_cancel = pos == AnchorPosition::Transition
            && active.phase == Phase::CancelIntent
            && active
                .migration_ownership
                .as_ref()
                .is_some_and(|r| r.ownership == MigrationOwnership::CancellationInProgress);
        if !is_cancel {
            ensure!(
                disposable_migration_execution_compiled(),
                "Protected migration deployment is disabled; only verified pre-dbx cancellation may execute"
            );
            require_disposable_migration_runtime(
                paths.protected,
                enrolled_authorities,
                &bundle.baseline.target_baseline,
            )?;
            let is_forward_transition = pos == AnchorPosition::Predecessor
                && active.phase == Phase::TransitionIntent
                && active
                    .migration_ownership
                    .as_ref()
                    .is_some_and(|r| r.ownership == MigrationOwnership::PreUpdateCancelable);
            let is_forward_finalization = pos == AnchorPosition::Transition
                && active.phase == Phase::FinalizationIntent
                && active
                    .migration_ownership
                    .as_ref()
                    .is_some_and(|r| r.ownership == MigrationOwnership::FirmwareUpdateCommitted);
            ensure!(
                is_forward_transition || is_forward_finalization,
                "Protected migration issuer preparation refused at {:?} / {:?}",
                active.phase,
                pos
            );
            match active.phase {
                Phase::TransitionIntent => verify_active_migration_forward_pre_update_in(
                    &storage,
                    efivars_dir,
                    paths.protected,
                    (active.intent_sha256, active.intent.manifest),
                    &bundle,
                )?,
                Phase::FinalizationIntent => verify_active_migration_finalize_runtime_in(
                    &storage,
                    efivars_dir,
                    paths.protected,
                    (active.intent_sha256, active.intent.manifest),
                    &bundle,
                    false,
                )?,
                _ => {}
            }
        }
    } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
        let snapshot = issuer_snapshot
            .context("Recovery issuer preparation requires verified issuer ledger snapshot")?;
        let pos = active.rollout.anchor_position(predecessor);
        ensure!(
            (pos == AnchorPosition::Predecessor && active.phase == Phase::TransitionIntent)
                || (pos == AnchorPosition::Transition && active.phase == Phase::FinalizationIntent),
            "Protected recovery issuer preparation refused at {:?} / {:?}",
            active.phase,
            pos
        );
        verify_active_recovery_runtime_in(
            paths,
            &storage,
            efivars_dir,
            publisher,
            Some(tpm),
            (active.intent_sha256, active.intent.manifest),
            &bundle,
            Some(snapshot),
        )?;
    }
    tpm.verify_phase_counter_support()?;
    let closed = tpm.early_pcr_observation()?.tuple;
    let (successor, approval, expected_uki_hash, phase, signature, commitment) = match active
        .rollout
        .anchor_position(predecessor)
    {
        AnchorPosition::Predecessor => {
            if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                ensure!(
                    active.phase == Phase::TransitionIntent,
                    "Recovery transition preparation is outside the transition-intent phase"
                );
                let (auth, _, _) = bundle
                    .recovery_auth
                    .as_ref()
                    .context("Missing recovery authorization")?;
                ensure!(
                    closed == auth.recovery_runtime_tuple,
                    "Live TPM PCRs do not match signed recovery runtime measurements"
                );
                if paths.protected {
                    // Initial staging pins the authorizing boot. An admitted
                    // transaction can resume after a cold reset, which is
                    // required to retire interrupted TPM sessions.
                    let handoff_path = Path::new(HANDOFF_DIRECTORY).join("handoff.json");
                    ensure!(
                        std::fs::symlink_metadata(&handoff_path)
                            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                        "Unexpected live handoff during recovery transition preparation"
                    );
                }
                (
                    active.rollout.transition_anchor(),
                    SignedApprovalBundle::encode(
                        &bundle.transition_approval_raw,
                        &bundle.transition_metadata_sig,
                        &bundle.transition_policy_sig,
                    )?,
                    plan.manifest,
                    "transition",
                    bundle.transition_write_sig.clone(),
                    active.rollout.commitment_for_predecessor(predecessor)?,
                )
            } else {
                let genesis_activation = recovery_activation_for(&active);
                ensure!(
                    active.phase == Phase::TransitionIntent,
                    "Transition preparation is outside the transition-intent phase"
                );
                predecessor_phase_form(
                    &closed,
                    &active.intent.previous_boot_tuple,
                    genesis_activation,
                )?;
                let manifest =
                    verify_predecessor_publication(tpm, publisher, &active, &bundle, predecessor)?;
                // Genesis activation fallback: when no live handoff
                // exists (recovery/native boot before the first enrolled
                // rollout) but the staged expectation binds this exact
                // boot, the closed predecessor phase (ensured above),
                // the verified predecessor publication, and the staged
                // intent jointly authorize the transition. A present
                // but mismatched handoff still fails closed.
                let handoff_missing =
                    std::fs::symlink_metadata(Path::new(HANDOFF_DIRECTORY).join("handoff.json"))
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
                let handoff_ok = match Handoff::read_current() {
                    Ok(handoff) => predecessor_handoff_accepted(
                        Some(&handoff),
                        active.intent.root.bind_manifest(manifest),
                        &predecessor,
                        &active.intent.previous_boot_tuple,
                        genesis_activation,
                    ),
                    Err(_error) if handoff_missing => predecessor_handoff_accepted(
                        None,
                        active.intent.root.bind_manifest(manifest),
                        &predecessor,
                        &active.intent.previous_boot_tuple,
                        genesis_activation,
                    ),
                    Err(error) => return Err(error),
                };
                ensure!(
                    handoff_ok,
                    "Live predecessor handoff differs from the authenticated fallback"
                );
                (
                    active.rollout.transition_anchor(),
                    SignedApprovalBundle::encode(
                        &bundle.transition_approval_raw,
                        &bundle.transition_metadata_sig,
                        &bundle.transition_policy_sig,
                    )?,
                    plan.manifest,
                    "transition",
                    bundle.transition_write_sig.clone(),
                    active.rollout.commitment_for_predecessor(predecessor)?,
                )
            }
        }
        AnchorPosition::Transition if active.phase == Phase::CancelIntent => {
            ensure!(
                active.intent.schema_version != RECOVERY_INTENT_SCHEMA_VERSION,
                "Recovery recalibration rollouts cannot enter CancelIntent"
            );
            let predecessor_anchor = Anchor {
                name: predecessor.name,
                value: active.intent.predecessor,
            };
            authorize_cancel_boot_phase_in(
                efivars_dir,
                tpm,
                publisher,
                &active,
                &bundle,
                &closed,
                predecessor_anchor,
            )?;
            let raw = bundle.cancel_approval_raw.as_ref().context(
                "Forward-cancel bundle not staged; refusing to reuse the candidate approval for an old-only extension",
            )?;
            let meta = bundle
                .cancel_metadata_sig
                .as_ref()
                .context("Incomplete cancel bundle")?;
            let pol = bundle
                .cancel_policy_sig
                .as_ref()
                .context("Incomplete cancel bundle")?;
            let write_sig = bundle.cancel_write_sig.clone();
            // The old-only approval must name a predecessor UKI actually
            // present on the ESP, so the post-cancel boot can select it.
            let parsed: Approval = serde_json::from_slice(raw)?;
            parsed.validate()?;
            ensure!(
                parsed.artifacts_sha256 != active.intent.manifest
                    && publisher.uki_present(parsed.artifacts_sha256)?,
                "Cancel approval predecessor UKI is missing from the ESP"
            );
            // Candidate revocation is inherent: the cancel approval's
            // approved_policy is candidate-only for the *previous* tuple at
            // the cancel anchor, so neither the candidate tuple nor the
            // transition/final approvals satisfy PolicyNV/PolicyPCR there.
            (
                active.rollout.cancel_anchor(),
                SignedApprovalBundle::encode(raw, meta, pol)?,
                parsed.artifacts_sha256,
                "cancel",
                write_sig,
                active.rollout.cancel_commitment(),
            )
        }
        AnchorPosition::Transition => {
            ensure!(
                active.phase == Phase::FinalizationIntent,
                "Finalization preparation is outside the finalization-intent phase"
            );
            candidate_phase_form(&closed, &active.intent.candidate_tuple)?;
            active.handoff.verify_live(tpm, enrolled_definition)?;
            (
                active.rollout.final_anchor(),
                SignedApprovalBundle::encode(
                    &bundle.final_approval_raw,
                    &bundle.final_metadata_sig,
                    &bundle.final_policy_sig,
                )?,
                plan.manifest,
                "finalization",
                bundle.final_write_sig.clone(),
                active.rollout.commitment_for_predecessor(predecessor)?,
            )
        }
        _ => anyhow::bail!("Unexpected TPM anchor for issuer preparation"),
    };
    // Check both artifacts against the same open files that are synchronized.
    let approval_name = approval_generation_file(successor.value);
    let uki_name = uki_generation_file(expected_uki_hash);
    let mut approval_file = FilesystemCandidatePublisher::open_existing(
        &publisher.approval_dir,
        &approval_name,
        &publisher.esp_approval_dir.join(&approval_name),
        MAX_APPROVAL_BUNDLE,
    )?
    .context("Exact successor approval must already be published")?;
    let mut uki_file = FilesystemCandidatePublisher::open_existing(
        &publisher.uki_dir,
        &uki_name,
        &publisher.esp_uki_dir.join(&uki_name),
        MAX_FILE_BYTES,
    )?
    .context("Exact target UKI must already be published")?;
    ensure!(
        FilesystemCandidatePublisher::stream_matches(&mut approval_file, &approval)?
            && FilesystemCandidatePublisher::stream_sha256(&mut uki_file, MAX_FILE_BYTES)?
                == expected_uki_hash,
        "Issuer publication changed before synchronization"
    );
    prepare_esp(&mut storage, || {
        fsync(&approval_file)?;
        fsync(&uki_file)?;
        fsync(&publisher.approval_dir)?;
        fsync(&publisher.uki_dir)?;
        Ok(())
    })?;
    let preparation = VerifiedIssuerPreparation {
        plan,
        predecessor,
        successor,
    };
    let expected_identity = (active.intent_sha256, active.intent.manifest);
    let mut pre_nv_recheck = |checkpoint: &str| -> Result<()> {
        on_checkpoint(checkpoint)?;
        if active.intent.schema_version == 2 {
            match active.phase {
                Phase::CancelIntent => verify_active_migration_cancel_runtime_in(
                    &storage,
                    efivars_dir,
                    expected_identity,
                    &bundle,
                )?,
                Phase::TransitionIntent => verify_active_migration_forward_pre_update_in(
                    &storage,
                    efivars_dir,
                    paths.protected,
                    expected_identity,
                    &bundle,
                )?,
                Phase::FinalizationIntent => verify_active_migration_finalize_runtime_in(
                    &storage,
                    efivars_dir,
                    paths.protected,
                    expected_identity,
                    &bundle,
                    false,
                )?,
                other => {
                    anyhow::bail!("Unexpected migration phase {other:?} during issuer execution")
                }
            }
        } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
            let check_snapshot = if checkpoint == "after-nv-response" {
                None
            } else {
                issuer_snapshot
            };
            verify_active_recovery_runtime_in(
                paths,
                &storage,
                efivars_dir,
                publisher,
                None,
                expected_identity,
                &bundle,
                check_snapshot,
            )?;
        }
        Ok(())
    };
    let recovery_witness = bundle.recovery_auth.as_ref().and_then(|(auth, _, _)| {
        (active.phase == Phase::TransitionIntent).then_some(auth.predecessor_witness)
    });
    consume(
        tpm,
        preparation,
        AnchorExtendRequest {
            definition: *enrolled_definition,
            anchor_policy: enrolled_authorities.anchor_policy,
            writer_signer: &bundle.writer_signer,
            closed_tuple: closed,
            predecessor: predecessor.value,
            commitment,
            write_policy_signature: signature,
            phase,
            grant_ttl_secs: None,
        },
        &mut pre_nv_recheck,
        recovery_witness,
    )
}

fn publish_staged_active_files(
    storage: &mut Storage,
    inputs: &StagedRolloutInputs<'_>,
    intent_sha256: Hash,
    phase: Phase,
    migration_ownership: Option<MigrationOwnership>,
    forensic_source: Option<&ForensicSourceRecord>,
) -> Result<()> {
    let credentials_bytes = match inputs.insyde_credentials {
        Some(files) if !files.is_empty() => Some(encode_insyde_credentials_bundle(files)?),
        _ => None,
    };
    let intent_bytes = serde_json::to_vec(inputs.intent)?;
    let authorities_bytes = serde_json::to_vec(inputs.authorities)?;
    let target_baseline_bytes = serde_json::to_vec(inputs.target_baseline)?;
    let forensic_bytes = forensic_source.map(serde_json::to_vec).transpose()?;
    StagedReadBudget::check_slice_lengths(
        MAX_STAGED_ACTIVE_BYTES,
        &[
            authorities_bytes.len(),
            inputs.approval_signer_pub.len(),
            inputs.writer_signer_pub.len(),
            inputs.candidate_uki.len(),
            target_baseline_bytes.len(),
            inputs.target_loader.len(),
            inputs.target_pk_esl.len(),
            inputs.target_kek_esl.len(),
            inputs.target_db_esl.len(),
            inputs.target_dbx_esl.len(),
            inputs.target_dbx_predecessor_esl.map_or(0, <[u8]>::len),
            inputs.target_dbx_update.map_or(0, <[u8]>::len),
            inputs.target_dbx_recovery.map_or(0, <[u8]>::len),
            inputs.target_authority_esl.len(),
            inputs.target_event_log.map_or(0, <[u8]>::len),
            credentials_bytes.as_deref().map_or(0, <[u8]>::len),
            inputs.target_current_uki.map_or(0, <[u8]>::len),
            inputs.transition_approval_json.len(),
            inputs.transition_metadata_sig.len(),
            inputs.transition_policy_sig.len(),
            inputs.transition_write_sig.map_or(0, <[u8]>::len),
            inputs.final_approval_json.len(),
            inputs.final_metadata_sig.len(),
            inputs.final_policy_sig.len(),
            inputs.final_write_sig.map_or(0, <[u8]>::len),
            inputs.cancel_approval_json.map_or(0, <[u8]>::len),
            inputs.cancel_metadata_sig.map_or(0, <[u8]>::len),
            inputs.cancel_policy_sig.map_or(0, <[u8]>::len),
            inputs.cancel_write_sig.map_or(0, <[u8]>::len),
            inputs.recovery_auth_json.map_or(0, <[u8]>::len),
            inputs.recovery_auth_sig.map_or(0, <[u8]>::len),
            forensic_bytes.as_deref().map_or(0, <[u8]>::len),
        ],
    )?;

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
        (TARGET_BASELINE, target_baseline_bytes.as_slice()),
        (TARGET_LOADER, inputs.target_loader),
        (TARGET_PK_ESL, inputs.target_pk_esl),
        (TARGET_KEK_ESL, inputs.target_kek_esl),
        (TARGET_DB_ESL, inputs.target_db_esl),
        (TARGET_DBX_ESL, inputs.target_dbx_esl),
        (TARGET_AUTHORITY_ESL, inputs.target_authority_esl),
        (TRANSITION_APPROVAL, inputs.transition_approval_json),
        (TRANSITION_METADATA_SIG, inputs.transition_metadata_sig),
        (TRANSITION_POLICY_SIG, inputs.transition_policy_sig),
        (FINAL_APPROVAL, inputs.final_approval_json),
        (FINAL_METADATA_SIG, inputs.final_metadata_sig),
        (FINAL_POLICY_SIG, inputs.final_policy_sig),
    ] {
        storage.recover_orphan(name)?;
        storage.publish(name, bytes)?;
    }
    for (name, maybe_bytes) in [
        (
            TARGET_DBX_PREDECESSOR_ESL,
            inputs.target_dbx_predecessor_esl,
        ),
        (TARGET_DBX_UPDATE, inputs.target_dbx_update),
        (TARGET_DBX_RECOVERY, inputs.target_dbx_recovery),
        (TARGET_EVENT_LOG, inputs.target_event_log),
        (TARGET_CURRENT_UKI, inputs.target_current_uki),
        (TARGET_CREDENTIALS, credentials_bytes.as_deref()),
        (TRANSITION_WRITE_SIG, inputs.transition_write_sig),
        (FINAL_WRITE_SIG, inputs.final_write_sig),
        (CANCEL_APPROVAL, inputs.cancel_approval_json),
        (CANCEL_METADATA_SIG, inputs.cancel_metadata_sig),
        (CANCEL_POLICY_SIG, inputs.cancel_policy_sig),
        (CANCEL_WRITE_SIG, inputs.cancel_write_sig),
        (RECOVERY_AUTH, inputs.recovery_auth_json),
        (RECOVERY_AUTH_SIG, inputs.recovery_auth_sig),
        (RECOVERY_FORENSIC, forensic_bytes.as_deref()),
    ] {
        if let Some(bytes) = maybe_bytes {
            storage.recover_orphan(name)?;
            storage.publish(name, bytes)?;
        }
    }

    if let Some(ownership) = migration_ownership {
        ensure!(
            inputs.intent.schema_version == 2,
            "Ordinary rollout cannot record migration ownership"
        );
        let active = build_active_rollout(inputs.intent.clone(), intent_sha256, phase, None)?;
        let pred = inputs
            .target_dbx_predecessor_esl
            .context("Missing staged predecessor dbx")?;
        let update = inputs
            .target_dbx_update
            .context("Missing staged dbx update")?;
        publish_migration_ownership(
            storage,
            &active,
            pred,
            inputs.target_dbx_esl,
            update,
            ownership,
        )?;
    }
    publish_journal(storage, intent_sha256, phase)
}

/// Stage a complete, signed rollout transaction inside the active repository
/// after validating all staged approvals against the TPM's signature checks.
pub fn stage_rollout(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    inputs: &StagedRolloutInputs<'_>,
) -> Result<()> {
    stage_rollout_in(Path::new(DEFAULT_EFIVARS_DIRECTORY), paths, tpm, inputs)
}

fn stage_rollout_in(
    efivars_dir: &Path,
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    inputs: &StagedRolloutInputs<'_>,
) -> Result<()> {
    let is_migration = inputs.intent.schema_version != 1
        || inputs.target_dbx_predecessor_esl.is_some()
        || inputs.target_dbx_update.is_some()
        || inputs.target_dbx_recovery.is_some();
    if is_migration {
        ensure!(
            disposable_migration_execution_compiled(),
            "Prospective dbx migration is validation-only; staging is disabled"
        );
        ensure!(
            inputs.intent.schema_version == 2,
            "Unsupported migration intent schema version"
        );
        require_disposable_migration_runtime(
            paths.protected,
            inputs.authorities,
            inputs.target_baseline,
        )?;
        if paths.protected {
            ensure!(
                inputs.intent.publication_boot == boot_id_bytes(&current_boot_id()?)?,
                "Dbx migration must be staged in its authorized predecessor boot"
            );
        }
    }
    let (_lock, mut storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    rollout_fault_point("before-stage-verification");
    ensure!(
        storage.read_with_limit(JOURNAL, MAX_METADATA)?.is_none(),
        "An active rollout transaction already exists; reconcile it before staging new work"
    );

    let intent_bytes = serde_json::to_vec(inputs.intent)?;
    let intent_sha256: Hash = Sha256::digest(&intent_bytes).into();
    let active = build_active_rollout(inputs.intent.clone(), intent_sha256, Phase::Prepared, None)?;
    // Verify live TPM anchor identity/value and live PCR state BEFORE parsing untrusted inputs.
    if paths.protected {
        verify_live_stage_state(tpm, &active)?;
    } else {
        let live_anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
        ensure!(
            live_anchor.value == active.intent.predecessor,
            "Live rollback anchor does not match staged rollout predecessor"
        );
    }
    verify_stage_inputs(
        &active,
        tpm,
        inputs,
        CmdlineAdmission::Strict,
        storage.is_protected(),
    )?;
    if is_migration {
        verify_efivars_dir(efivars_dir, paths.protected)?;
        ensure!(
            read_live_dbx_baseline_in(efivars_dir, inputs)? == DbxBaselinePosition::Predecessor,
            "Live dbx differs from the authorized predecessor baseline"
        );
    }
    if paths.protected {
        // Native candidates carry a subvolume selector; synthetic fixtures
        // omit it and are governed by the enrollment check above instead.
        let cmdline = extract_uki_cmdline(inputs.candidate_uki)?;
        if cmdline.contains("subvol") {
            validate_normal_root_cmdline(&cmdline)?;
        }
    }

    // Since `phase.json` is absent, sweep any leftover uncommitted staging artifacts
    // (or interrupted clears) after validating the candidate bundle above.
    let initial_ownership = is_migration.then_some(MigrationOwnership::PreUpdateCancelable);
    publish_staged_active_files(
        &mut storage,
        inputs,
        intent_sha256,
        Phase::Prepared,
        initial_ownership,
        None,
    )?;
    let verified = ActiveRollout::load(&storage)?;
    load_and_verify_staged(&storage, &verified, tpm, CmdlineAdmission::Strict)?;
    rollout_fault_point("after-stage-verification");
    Ok(())
}

/// Stage a forward-recovery recalibration bundle (schema_version == 3) under
/// disposable guest isolation, atomically archiving any blocked/failed active
/// transaction into sibling forensic storage (`RenameFlags::EXCHANGE`).
#[cfg(any(
    all(feature = "disposable-issuer", not(feature = "production-issuer")),
    all(feature = "production-issuer", not(feature = "disposable-issuer"))
))]
pub fn stage_recovery_rollout(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    inputs: &StagedRolloutInputs<'_>,
) -> Result<()> {
    // Match execute_prepared's lock ordering: issuer -> transaction -> active.
    // A diagnostic snapshot taken before locking is not staging authority.
    crate::tpm::native::issuer::with_recovery_issuer_snapshot(
        Path::new("/var/lib/omafaze-disk/issuer"),
        inputs.authorities,
        tpm,
        |snapshot, tpm| {
            stage_recovery_rollout_in(
                Path::new(DEFAULT_EFIVARS_DIRECTORY),
                paths,
                snapshot,
                tpm,
                inputs,
                &mut |_| Ok(()),
            )
        },
    )
}

#[cfg(any(
    test,
    all(feature = "disposable-issuer", not(feature = "production-issuer")),
    all(feature = "production-issuer", not(feature = "disposable-issuer"))
))]
#[cfg_attr(
    not(all(feature = "disposable-issuer", not(feature = "production-issuer"))),
    allow(dead_code)
)]
#[allow(clippy::too_many_arguments)]
fn stage_recovery_rollout_in(
    efivars_dir: &Path,
    paths: &RolloutPaths,
    issuer_snapshot: &IssuerLedgerSnapshot,
    tpm: &mut NativeTpm,
    inputs: &StagedRolloutInputs<'_>,
    on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<()> {
    ensure!(
        inputs.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION,
        "Recovery staging requires schema_version 3 intent"
    );
    require_recovery_execution(paths.protected, inputs.authorities, inputs.target_baseline)?;
    let (_lock, mut storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    rollout_fault_point("before-stage-verification");
    let intent_bytes = serde_json::to_vec(inputs.intent)?;
    let intent_sha256: Hash = sha256_hash(&intent_bytes);
    let candidate_active =
        build_active_rollout(inputs.intent.clone(), intent_sha256, Phase::Prepared, None)?;
    let verified_sig = verify_stage_inputs(
        &candidate_active,
        tpm,
        inputs,
        CmdlineAdmission::Strict,
        storage.is_protected(),
    )?;
    let (auth, _, _) = verified_sig
        .recovery_auth
        .as_ref()
        .context("Missing verified recovery authorization")?;
    if paths.protected {
        let enrollment =
            Storage::acquire_existing_protected(Path::new("/var/lib/omafaze-disk/enrollment"))?;
        let embedded = extract_candidate_enrollment(inputs.candidate_uki)?;
        for (name, bytes, limit) in [
            (
                "enrollment.json",
                embedded.enrollment_json,
                MAX_APPROVAL_METADATA,
            ),
            ("signer.pub", embedded.signer_pub, MAX_TPM_BLOB),
            ("sealed.pub", embedded.sealed_pub, MAX_TPM_BLOB),
            ("sealed.priv", embedded.sealed_priv, MAX_TPM_BLOB),
        ] {
            ensure!(
                enrollment.read_with_limit(name, limit)?.as_deref() == Some(bytes.as_slice()),
                "Recovery candidate would replace the canonical enrollment ({name})"
            );
        }
        let cmdline = extract_uki_cmdline(inputs.candidate_uki)?;
        if cmdline.contains("subvol") {
            validate_normal_root_cmdline(&cmdline)?;
        }
    }
    let failed_binding = verify_recovery_live_preconditions_in(
        efivars_dir,
        paths,
        &storage,
        issuer_snapshot,
        tpm,
        None,
        auth,
        inputs,
        true,
    )?;
    if let Some(failed) = failed_binding {
        let parent_path = paths
            .active_dir
            .parent()
            .context("Active directory must have a parent")?;
        let active_name = paths
            .active_dir
            .file_name()
            .and_then(|s| s.to_str())
            .context("Active directory must have a UTF-8 name")?;
        let archived_dir_name =
            recovery_archive_name(failed.intent_sha256, issuer_snapshot.generation);
        let archived_path = parent_path.join(&archived_dir_name);
        ensure!(
            !archived_path.exists(),
            "Recovery forensic archive directory {} already exists",
            archived_dir_name
        );
        let prep_name = format!(".recovery-stage-{}", hex::encode(intent_sha256));
        let prep_path = parent_path.join(&prep_name);
        let parent = open_unprivileged_dir(parent_path)?;
        ensure!(
            parent.metadata()?.uid() == storage.directory().metadata()?.uid()
                && parent.metadata()?.mode() & 0o022 == 0,
            "Active repository parent directory has unsafe ownership or mode"
        );
        match rustix::fs::mkdirat(&parent, prep_name.as_str(), Mode::from_bits_truncate(0o700)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        let mut prep_storage = if paths.protected {
            Storage::acquire_protected(&prep_path)?
        } else {
            Storage::acquire(&prep_path)?
        };
        require_no_writeback_fault(&prep_storage)?;
        if prep_storage
            .read_with_limit(JOURNAL, MAX_METADATA)?
            .is_some()
        {
            let staged = ActiveRollout::load(&prep_storage)?;
            ensure!(
                staged.intent_sha256 == intent_sha256 && staged.phase == Phase::Prepared,
                "Recovery staging directory contains a different transaction"
            );
        }
        let forensic = ForensicSourceRecord {
            schema_version: 1,
            failed_transaction: failed,
            archived_dir_name: archived_dir_name.clone(),
            preserved_at_anchor: issuer_snapshot.anchor.value,
            preserved_at_generation: issuer_snapshot.generation,
        };
        publish_staged_active_files(
            &mut prep_storage,
            inputs,
            intent_sha256,
            Phase::Prepared,
            None,
            Some(&forensic),
        )?;
        let prep_active = ActiveRollout::load(&prep_storage)?;
        load_and_verify_staged(&prep_storage, &prep_active, tpm, CmdlineAdmission::Strict)?;
        fsync(prep_storage.directory())?;
        fsync(&parent)?;
        on_checkpoint("before-forensic-exchange")?;
        rollout_fault_point("before-forensic-exchange");
        renameat_with(
            &parent,
            active_name,
            &parent,
            prep_name.as_str(),
            RenameFlags::EXCHANGE,
        )?;
        fsync(&parent)?;
        on_checkpoint("after-forensic-exchange")?;
        rollout_fault_point("after-forensic-exchange");
        renameat_with(
            &parent,
            prep_name.as_str(),
            &parent,
            archived_dir_name.as_str(),
            RenameFlags::NOREPLACE,
        )?;
        fsync(&parent)?;
        // Both storage locks follow their directories through the exchange.
        // Verify the archive using its retained descriptor rather than
        // attempting to lock the same inode a second time.
        let archived = ActiveRollout::load(&storage)?;
        ensure!(
            failed_binding_from_active(&storage, &archived)? == forensic.failed_transaction,
            "Preserved forensic transaction contents disagree with recovery authorization"
        );
    } else {
        publish_staged_active_files(
            &mut storage,
            inputs,
            intent_sha256,
            Phase::Prepared,
            None,
            None,
        )?;
        let verified = ActiveRollout::load(&storage)?;
        load_and_verify_staged(&storage, &verified, tpm, CmdlineAdmission::Strict)?;
    }
    rollout_fault_point("after-stage-verification");
    Ok(())
}

/// Reconcile and execute the active staged rollout under the global transaction
/// lock, gating every TPM NV write on the closed PCR phase, staged signature
/// verification, and fresh nonce-bound writer grant.
pub fn execute_active_rollout(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    authority: &mut impl WriterGrantAuthority,
    publisher: &FilesystemCandidatePublisher,
    grant_ttl_secs: Option<i32>,
) -> Result<RolloutStepOutcome> {
    match drive_active_rollout_in(
        Path::new(DEFAULT_EFIVARS_DIRECTORY),
        paths,
        tpm,
        publisher,
        grant_ttl_secs,
        None,
        &mut |_| Ok(()),
        |tpm, _, request, pre_submit| {
            tpm.extend_rollout_anchor_guarded(request, authority, pre_submit)?;
            Ok(std::ops::ControlFlow::Continue(()))
        },
    )? {
        std::ops::ControlFlow::Continue(outcome) => Ok(outcome),
        std::ops::ControlFlow::Break(_) => unreachable!("legacy writer does not defer extensions"),
    }
}

/// Inspect the active rollout schema version under lock so coordinator CLI
/// callers route ordinary vs migration cancellation without TOCTOU assumptions.
pub fn active_intent_schema_version(paths: &RolloutPaths) -> Result<u32> {
    let (_lock, storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    Ok(ActiveRollout::load(&storage)?.intent.schema_version)
}

/// Return true only when the active protected repository already holds this
/// exact migration rollout in an active or terminal cancellation state.
pub fn active_is_migration_cancellation_only(
    paths: &RolloutPaths,
    identity: (Hash, Hash),
) -> Result<bool> {
    let (_lock, storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    if storage.read_with_limit(INTENT, MAX_METADATA)?.is_none()
        || storage.read_with_limit(JOURNAL, MAX_METADATA)?.is_none()
    {
        return Ok(false);
    }
    let active = ActiveRollout::load(&storage)?;
    Ok(active.intent.schema_version == 2
        && (active.intent_sha256, active.intent.manifest) == identity
        && active
            .migration_ownership
            .as_ref()
            .is_some_and(|r| r.ownership == MigrationOwnership::CancellationInProgress)
        && matches!(active.phase, Phase::CancelIntent | Phase::Complete))
}

/// Return true when protected reconciliation may proceed for this migration
/// intent: either active cancellation (all builds) or disposable guest
/// forward migration execution (strictly `disposable-issuer` without
/// `production-issuer`, QEMU DMI when protected, and disposable domain).
pub fn active_allows_migration_reconcile_protected(
    paths: &RolloutPaths,
    identity: (Hash, Hash),
) -> Result<bool> {
    let (_lock, storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    if storage.read_with_limit(INTENT, MAX_METADATA)?.is_none()
        || storage.read_with_limit(JOURNAL, MAX_METADATA)?.is_none()
    {
        return Ok(false);
    }
    let active = ActiveRollout::load(&storage)?;
    if active.intent.schema_version != 2
        || (active.intent_sha256, active.intent.manifest) != identity
    {
        return Ok(false);
    }
    let Some(ownership) = &active.migration_ownership else {
        return Ok(false);
    };
    if ownership.ownership == MigrationOwnership::CancellationInProgress
        && matches!(active.phase, Phase::CancelIntent | Phase::Complete)
    {
        return Ok(true);
    }
    if !disposable_migration_execution_compiled() {
        return Ok(false);
    }
    let authorities: RolloutAuthorities = serde_json::from_slice(
        &storage
            .read_with_limit(AUTHORITIES, MAX_METADATA)?
            .context("Missing active rollout authorities")?,
    )?;
    let baseline: TargetBaseline = serde_json::from_slice(
        &storage
            .read_with_limit(TARGET_BASELINE, MAX_METADATA)?
            .context("Missing active target baseline")?,
    )?;
    require_disposable_migration_runtime(paths.protected, &authorities, &baseline)?;
    Ok(matches!(
        (ownership.ownership, active.phase),
        (
            MigrationOwnership::PreUpdateCancelable,
            Phase::Prepared | Phase::TransitionIntent | Phase::AwaitingBoot
        ) | (
            MigrationOwnership::FirmwareUpdateCommitted,
            Phase::AwaitingBoot | Phase::FinalizationIntent | Phase::Complete
        )
    ))
}

/// Return true when protected reconciliation may proceed for a schema_version 3
/// forward-recovery recalibration intent. Disposable OVMF requires the
/// disposable build/QEMU domain; physical Insyde requires the production
/// build/exact DMI identity and `PHYSICAL_INSYDE_RECOVERY_EXECUTION_ENABLED`.
pub fn active_allows_recovery_reconcile_protected(
    paths: &RolloutPaths,
    identity: (Hash, Hash),
) -> Result<bool> {
    if !disposable_migration_execution_compiled() && !physical_insyde_recovery_compiled() {
        return Ok(false);
    }
    let (_lock, storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    if storage.read_with_limit(INTENT, MAX_METADATA)?.is_none()
        || storage.read_with_limit(JOURNAL, MAX_METADATA)?.is_none()
    {
        return Ok(false);
    }
    let active = ActiveRollout::load(&storage)?;
    if active.intent.schema_version != RECOVERY_INTENT_SCHEMA_VERSION
        || (active.intent_sha256, active.intent.manifest) != identity
    {
        return Ok(false);
    }
    if !matches!(
        active.phase,
        Phase::Prepared
            | Phase::TransitionIntent
            | Phase::AwaitingBoot
            | Phase::FinalizationIntent
            | Phase::Complete
    ) {
        return Ok(false);
    }
    let Some(authorities_bytes) = storage.read_with_limit(AUTHORITIES, MAX_METADATA)? else {
        return Ok(false);
    };
    let authorities: RolloutAuthorities = serde_json::from_slice(&authorities_bytes)?;
    let Some(baseline_bytes) = storage.read_with_limit(TARGET_BASELINE, MAX_METADATA)? else {
        return Ok(false);
    };
    let baseline: TargetBaseline = serde_json::from_slice(&baseline_bytes)?;
    match recovery_profile_for(&authorities, &baseline) {
        Ok(RecoveryProfile::DisposableOvmf) => {
            if !disposable_migration_execution_compiled() {
                return Ok(false);
            }
        }
        Ok(RecoveryProfile::PhysicalInsyde) => {
            if !physical_insyde_recovery_compiled()
                || (paths.protected && !PHYSICAL_INSYDE_RECOVERY_EXECUTION_ENABLED)
            {
                return Ok(false);
            }
        }
        Err(_) => return Ok(false),
    }
    require_recovery_runtime(paths.protected, &authorities, &baseline)?;
    Ok(true)
}

/// Record a forward-cancel request for an ordinary (schema_version == 1)
/// active rollout. Migration rollouts (`schema_version == 2`) refuse
/// journal-only requests and must use `request_migration_cancel` after
/// independently verifying live EFI variables, ESP publication, and TPM state.
pub fn request_cancel(paths: &RolloutPaths) -> Result<()> {
    let (_lock, mut storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    let active = ActiveRollout::load(&storage)?;
    ensure!(
        active.intent.schema_version != RECOVERY_INTENT_SCHEMA_VERSION,
        "Forward-recovery recalibration rollouts cannot be cancelled backward"
    );
    ensure!(
        active.intent.schema_version == 1,
        "Migration cancellation cannot skip live platform, TPM, and ESP verification"
    );
    ensure!(
        active.phase == Phase::AwaitingBoot,
        "Cancel requires awaiting_boot phase (got {:?}); refusing",
        active.phase
    );
    publish_journal(&mut storage, active.intent_sha256, Phase::CancelIntent)
}

/// Record a forward-cancel request after independently verifying all
/// migration cancellation prerequisites (live `dbx`, Secure Boot databases,
/// staged migration proofs, TPM anchor/PCR tuple, and ESP predecessor
/// publication). Never trusts phase markers or caller assertions.
pub fn request_migration_cancel(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
) -> Result<()> {
    request_migration_cancel_with_checkpoint_in(
        Path::new(DEFAULT_EFIVARS_DIRECTORY),
        paths,
        tpm,
        publisher,
        &mut |_| Ok(()),
    )
}

fn request_migration_cancel_with_checkpoint_in(
    efivars_dir: &Path,
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<()> {
    let (_lock, mut storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    let active = ActiveRollout::load(&storage)?;
    ensure!(
        active.intent.schema_version != RECOVERY_INTENT_SCHEMA_VERSION,
        "Forward-recovery recalibration rollouts cannot be cancelled backward"
    );
    ensure!(
        active.phase == Phase::AwaitingBoot,
        "Cancel requires awaiting_boot phase (got {:?}); refusing",
        active.phase
    );
    if active.intent.schema_version == 1 {
        return publish_journal(&mut storage, active.intent_sha256, Phase::CancelIntent);
    }
    let ownership = active
        .migration_ownership
        .as_ref()
        .context("Missing durable migration ownership record")?;
    match ownership.ownership {
        MigrationOwnership::PreUpdateCancelable | MigrationOwnership::CancellationInProgress => {}
        MigrationOwnership::FirmwareUpdateCommitted => {
            anyhow::bail!(
                "Migration cancellation refused: firmware update commitment is irreversible"
            );
        }
    }
    let bundle = load_and_verify_staged(&storage, &active, tpm, CmdlineAdmission::Strict)?;
    if paths.protected {
        verify_guest_boot_source(
            publisher,
            &active,
            &bundle.authorities,
            recovery_activation_for(&active),
        )?;
    }
    let anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
    ensure!(
        active.rollout.anchor_position(anchor) == AnchorPosition::Transition,
        "Migration cancel requires TPM anchor at transition position (got {:?})",
        active.rollout.anchor_position(anchor)
    );
    tpm.verify_phase_counter_support()?;
    let live_pcrs = tpm.early_pcr_observation()?;
    let predecessor_anchor = Anchor {
        name: anchor.name,
        value: active.intent.predecessor,
    };
    authorize_cancel_boot_phase_in(
        efivars_dir,
        tpm,
        publisher,
        &active,
        &bundle,
        &live_pcrs.tuple,
        predecessor_anchor,
    )?;
    on_checkpoint("after-baseline-validation")?;
    ensure_migration_predecessor_dbx_active_in(efivars_dir, &bundle)?;
    if ownership.ownership != MigrationOwnership::CancellationInProgress {
        let pred_dbx = bundle
            .baseline
            .target_dbx_predecessor_esl
            .as_deref()
            .context("Missing staged predecessor dbx")?;
        let update_blob = storage
            .read_with_limit(TARGET_DBX_UPDATE, MAX_ESL_BYTES)?
            .context("Missing staged dbx update")?;
        publish_migration_ownership(
            &mut storage,
            &active,
            pred_dbx,
            &bundle.baseline.target_dbx_esl,
            &update_blob,
            MigrationOwnership::CancellationInProgress,
        )?;
    }
    on_checkpoint("after-ownership-claim")?;
    ensure_migration_predecessor_dbx_active_in(efivars_dir, &bundle)?;
    publish_journal(&mut storage, active.intent_sha256, Phase::CancelIntent)
}

#[allow(dead_code)]
fn transition_to_firmware_update_committed_in(
    efivars_dir: Option<&Path>,
    expected_identity: Option<(Hash, Hash)>,
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
) -> Result<()> {
    let (_lock, mut storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    let active = ActiveRollout::load(&storage)?;
    ensure!(
        active.intent.schema_version == 2,
        "Firmware update commitment requires a schema_version 2 migration rollout"
    );
    ensure!(
        expected_identity
            .is_none_or(|expected| { (active.intent_sha256, active.intent.manifest) == expected }),
        "Active rollout differs from the requested migration identity"
    );
    ensure!(
        active.phase == Phase::AwaitingBoot,
        "Firmware update commitment requires awaiting_boot phase (got {:?})",
        active.phase
    );
    let ownership = active
        .migration_ownership
        .as_ref()
        .context("Missing durable migration ownership record")?;
    if ownership.ownership == MigrationOwnership::CancellationInProgress {
        anyhow::bail!(
            "Refusing firmware update commitment: migration cancellation is already active"
        );
    }
    let bundle = load_and_verify_staged(&storage, &active, tpm, CmdlineAdmission::Strict)?;
    if let Some(dir) = efivars_dir {
        require_disposable_migration_runtime(
            paths.protected,
            &bundle.authorities,
            &bundle.baseline.target_baseline,
        )?;
        verify_efivars_dir(dir, paths.protected)?;
        ensure!(
            verify_migration_runtime_ownership_and_digests(
                &active,
                (active.intent_sha256, active.intent.manifest),
                &bundle,
            )?
            .is_some(),
            "Missing migration ownership record"
        );
    }
    let anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
    ensure!(
        active.rollout.anchor_position(anchor) == AnchorPosition::Transition,
        "Firmware update commitment requires TPM anchor at transition position (got {:?})",
        active.rollout.anchor_position(anchor)
    );
    if ownership.ownership == MigrationOwnership::FirmwareUpdateCommitted {
        if let Some(dir) = efivars_dir {
            let _ = ensure_migration_dbx_not_unexpected_in(dir, &bundle)?;
        }
        return Ok(());
    }
    if let Some(dir) = efivars_dir {
        ensure_migration_predecessor_dbx_active_in(dir, &bundle)?;
    }
    let pred_dbx = bundle
        .baseline
        .target_dbx_predecessor_esl
        .as_deref()
        .context("Missing staged predecessor dbx")?;
    let update_blob = storage
        .read_with_limit(TARGET_DBX_UPDATE, MAX_ESL_BYTES)?
        .context("Missing staged dbx update")?;
    publish_migration_ownership(
        &mut storage,
        &active,
        pred_dbx,
        &bundle.baseline.target_dbx_esl,
        &update_blob,
        MigrationOwnership::FirmwareUpdateCommitted,
    )?;
    let reloaded = ActiveRollout::load(&storage)?;
    ensure!(
        reloaded
            .migration_ownership
            .as_ref()
            .is_some_and(|r| r.ownership == MigrationOwnership::FirmwareUpdateCommitted),
        "Failed to verify durable firmware update commitment"
    );
    Ok(())
}

/// Durably commit `FirmwareUpdateCommitted` migration ownership before applying
/// the bound authenticated firmware `dbx` update (strictly disposable OVMF
/// guest builds only). Once committed, old-baseline cancellation stays disabled.
#[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
pub fn commit_migration_firmware_update(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    identity: (Hash, Hash),
) -> Result<()> {
    transition_to_firmware_update_committed_in(
        Some(Path::new(DEFAULT_EFIVARS_DIRECTORY)),
        Some(identity),
        paths,
        tpm,
    )
}

#[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
fn apply_migration_dbx_with_writer_in(
    efivars_dir: &Path,
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    expected_identity: (Hash, Hash),
    on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
    submit_update: &mut dyn FnMut(&Path, &[u8]) -> Result<()>,
) -> Result<MigrationDbxApplyOutcome> {
    let (_lock, storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    let active = ActiveRollout::load(&storage)?;
    ensure!(
        active.intent.schema_version == 2,
        "Dbx application requires a schema_version 2 migration rollout"
    );
    ensure!(
        (active.intent_sha256, active.intent.manifest) == expected_identity,
        "Active rollout differs from the requested migration identity"
    );
    ensure!(
        active.phase == Phase::AwaitingBoot,
        "Dbx application requires awaiting_boot phase (got {:?})",
        active.phase
    );
    let ownership = active
        .migration_ownership
        .as_ref()
        .context("Missing durable migration ownership record")?;
    ensure!(
        ownership.ownership == MigrationOwnership::FirmwareUpdateCommitted,
        "Refusing authenticated dbx update: durable FirmwareUpdateCommitted ownership is required (got {:?})",
        ownership.ownership
    );
    let bundle = load_and_verify_staged(&storage, &active, tpm, CmdlineAdmission::Strict)?;
    require_disposable_migration_runtime(
        paths.protected,
        &bundle.authorities,
        &bundle.baseline.target_baseline,
    )?;
    verify_efivars_dir(efivars_dir, paths.protected)?;
    ensure!(
        verify_migration_runtime_ownership_and_digests(&active, expected_identity, &bundle)?
            .is_some(),
        "Missing migration ownership record"
    );
    let anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
    ensure!(
        active.rollout.anchor_position(anchor) == AnchorPosition::Transition,
        "Dbx application requires TPM anchor at transition position (got {:?})",
        active.rollout.anchor_position(anchor)
    );
    let pred_dbx = bundle
        .baseline
        .target_dbx_predecessor_esl
        .as_deref()
        .context("Missing staged predecessor dbx")?;
    let update_blob = storage
        .read_with_limit(TARGET_DBX_UPDATE, MAX_ESL_BYTES)?
        .context("Missing staged dbx update")?;
    let verified =
        verify_ovmf_dbx_migration(&bundle.baseline.target_kek_esl, pred_dbx, &update_blob)?;
    ensure!(
        verified.effective_dbx_esl.as_slice() == bundle.baseline.target_dbx_esl.as_slice(),
        "Staged target dbx disagrees with verified authenticated update effect"
    );

    match read_bundle_dbx_position_in(efivars_dir, &bundle)? {
        DbxBaselinePosition::Target => return Ok(MigrationDbxApplyOutcome::AlreadyTarget),
        DbxBaselinePosition::Unexpected => {
            anyhow::bail!(
                "Refusing authenticated dbx update: live dbx is neither authorized baseline"
            );
        }
        DbxBaselinePosition::Predecessor => {}
    }

    on_checkpoint("before-dbx-submit")?;
    if let Err(err) = submit_update(efivars_dir, &update_blob) {
        let post_err_state = read_bundle_dbx_position_in(efivars_dir, &bundle);
        anyhow::bail!(
            "Authenticated dbx firmware update failed after commitment (post-failure dbx state: {:?}): {err:#}",
            post_err_state
        );
    }
    on_checkpoint("after-dbx-submit")?;
    match read_bundle_dbx_position_in(efivars_dir, &bundle)? {
        DbxBaselinePosition::Target => Ok(MigrationDbxApplyOutcome::Applied),
        DbxBaselinePosition::Predecessor => {
            anyhow::bail!("Authenticated dbx update left predecessor dbx unchanged on read-back")
        }
        DbxBaselinePosition::Unexpected => {
            anyhow::bail!("Authenticated dbx update produced an unexpected database on read-back")
        }
    }
}

/// Apply the exact staged authenticated `dbx` update after durable
/// `FirmwareUpdateCommitted` ownership is recorded and verify exact firmware
/// read-back (strictly disposable OVMF guest builds only).
#[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
pub fn apply_migration_dbx_update(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    identity: (Hash, Hash),
) -> Result<MigrationDbxApplyOutcome> {
    let protected = paths.protected;
    apply_migration_dbx_with_writer_in(
        Path::new(DEFAULT_EFIVARS_DIRECTORY),
        paths,
        tpm,
        identity,
        &mut |_| Ok(()),
        &mut |dir, blob| {
            write_authenticated_efivar_append_in(
                dir,
                "dbx",
                EFI_IMAGE_SECURITY_DATABASE,
                crate::boot::prospective::DBX_APPEND_UPDATE_ATTRIBUTES,
                blob,
                protected,
            )
        },
    )
}

#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
pub fn prepare_active_for_issuer(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    identity: (Hash, Hash),
) -> Result<std::ops::ControlFlow<IssuerPlan, RolloutStepOutcome>> {
    prepare_active_for_issuer_for_issuer(paths, None, tpm, publisher, identity)
}

#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
pub fn prepare_active_for_issuer_for_issuer(
    paths: &RolloutPaths,
    issuer_snapshot: Option<&IssuerLedgerSnapshot>,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    identity: (Hash, Hash),
) -> Result<std::ops::ControlFlow<IssuerPlan, RolloutStepOutcome>> {
    ensure!(
        paths.protected,
        "Issuer preparation requires protected paths"
    );
    match drive_active_rollout_core_in(
        Path::new(DEFAULT_EFIVARS_DIRECTORY),
        paths,
        issuer_snapshot,
        tpm,
        publisher,
        None,
        Some(identity),
        false,
        &mut |_| Ok(()),
        |_, identity, request, _| {
            Ok(std::ops::ControlFlow::Break((
                identity.0,
                identity.1,
                request.predecessor,
            )))
        },
    )? {
        std::ops::ControlFlow::Continue(outcome) => Ok(std::ops::ControlFlow::Continue(outcome)),
        std::ops::ControlFlow::Break((intent_sha256, manifest, predecessor)) => {
            Ok(std::ops::ControlFlow::Break(IssuerPlan {
                intent_sha256,
                manifest,
                predecessor,
            }))
        }
    }
}

type PreparedIdentity = (Hash, Hash, Hash);

#[allow(clippy::too_many_arguments)]
fn drive_active_rollout_in(
    efivars_dir: &Path,
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    grant_ttl_secs: Option<i32>,
    expected_identity: Option<(Hash, Hash)>,
    on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
    extend: impl FnMut(
        &mut NativeTpm,
        (Hash, Hash),
        AnchorExtendRequest<'_>,
        &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<std::ops::ControlFlow<PreparedIdentity>>,
) -> Result<std::ops::ControlFlow<PreparedIdentity, RolloutStepOutcome>> {
    drive_active_rollout_core_in(
        efivars_dir,
        paths,
        None,
        tpm,
        publisher,
        grant_ttl_secs,
        expected_identity,
        false,
        on_checkpoint,
        extend,
    )
}

#[allow(clippy::too_many_arguments)]
fn drive_active_rollout_core_in(
    efivars_dir: &Path,
    paths: &RolloutPaths,
    issuer_snapshot: Option<&IssuerLedgerSnapshot>,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    grant_ttl_secs: Option<i32>,
    expected_identity: Option<(Hash, Hash)>,
    simulate_unprotected_candidate_boot: bool,
    on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
    mut extend: impl FnMut(
        &mut NativeTpm,
        (Hash, Hash),
        AnchorExtendRequest<'_>,
        &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<std::ops::ControlFlow<PreparedIdentity>>,
) -> Result<std::ops::ControlFlow<PreparedIdentity, RolloutStepOutcome>> {
    use super::tuple_rollout::Action;

    ensure!(
        !simulate_unprotected_candidate_boot || !paths.protected,
        "Protected rollouts cannot simulate candidate handoff"
    );

    let (_lock, mut storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    for &(name, _) in &ALLOWED_ACTIVE_FILES {
        storage.recover_orphan(name)?;
    }
    let _ = &open_protected_directory; // Keep protected path boundary linked across all feature sets.
    let mut extended_in_loop = false;

    for _ in 0..8 {
        let active = ActiveRollout::load(&storage)?;
        let identity = (active.intent_sha256, active.intent.manifest);
        ensure!(
            expected_identity.is_none_or(|expected| expected == identity),
            "Active rollout differs from the requested intent and manifest"
        );
        let bundle = load_and_verify_staged(
            &storage,
            &active,
            tpm,
            cmdline_admission_for_phase(active.phase),
        )?;
        if paths.protected {
            verify_guest_boot_source(
                publisher,
                &active,
                &bundle.authorities,
                recovery_activation_for(&active),
            )?;
        }
        let anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
        let position = active.rollout.anchor_position(anchor);
        let snapshot_for_pass = if extended_in_loop {
            None
        } else {
            issuer_snapshot
        };
        if active.intent.schema_version == 2 {
            verify_efivars_dir(efivars_dir, paths.protected)?;
            let is_cancel = active
                .migration_ownership
                .as_ref()
                .is_some_and(|r| r.ownership == MigrationOwnership::CancellationInProgress)
                && ((active.phase == Phase::CancelIntent
                    && matches!(
                        position,
                        AnchorPosition::Transition | AnchorPosition::Cancel
                    ))
                    || (active.phase == Phase::Complete && position == AnchorPosition::Cancel));
            if is_cancel {
                verify_active_migration_cancel_runtime_in(
                    &storage,
                    efivars_dir,
                    identity,
                    &bundle,
                )?;
            } else {
                ensure!(
                    disposable_migration_execution_compiled(),
                    "Protected migration deployment is disabled; refusing active state {:?} at anchor {:?}",
                    active.phase,
                    position
                );
                require_disposable_migration_runtime(
                    paths.protected,
                    &bundle.authorities,
                    &bundle.baseline.target_baseline,
                )?;
                let ownership =
                    verify_migration_runtime_ownership_and_digests(&active, identity, &bundle)?
                        .context("Missing durable migration ownership record")?;
                match (ownership.ownership, active.phase, position) {
                    (
                        MigrationOwnership::PreUpdateCancelable,
                        Phase::Prepared | Phase::TransitionIntent,
                        AnchorPosition::Predecessor,
                    )
                    | (
                        MigrationOwnership::PreUpdateCancelable,
                        Phase::TransitionIntent | Phase::AwaitingBoot,
                        AnchorPosition::Transition,
                    ) => {
                        ensure_migration_predecessor_dbx_active_in(efivars_dir, &bundle)?;
                    }
                    (
                        MigrationOwnership::FirmwareUpdateCommitted,
                        Phase::AwaitingBoot,
                        AnchorPosition::Transition,
                    ) => {
                        let _ = ensure_migration_dbx_not_unexpected_in(efivars_dir, &bundle)?;
                    }
                    (
                        MigrationOwnership::FirmwareUpdateCommitted,
                        Phase::FinalizationIntent,
                        AnchorPosition::Transition | AnchorPosition::Final,
                    )
                    | (
                        MigrationOwnership::FirmwareUpdateCommitted,
                        Phase::Complete,
                        AnchorPosition::Final,
                    ) => {
                        ensure_migration_target_dbx_active_in(efivars_dir, &bundle)?;
                    }
                    _ => anyhow::bail!(
                        "Refusing migration execution at {:?} / {:?} with ownership {:?}",
                        active.phase,
                        position,
                        ownership.ownership
                    ),
                }
            }
        } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
            let required_snapshot = if extended_in_loop {
                None
            } else {
                Some(
                    snapshot_for_pass
                        .context("Recovery execution requires verified issuer ledger snapshot")?,
                )
            };
            verify_active_recovery_runtime_in(
                paths,
                &storage,
                efivars_dir,
                publisher,
                Some(tpm),
                identity,
                &bundle,
                required_snapshot,
            )?;
        }

        tpm.verify_phase_counter_support()?;
        let live_pcrs = tpm.early_pcr_observation()?;
        let genesis = recovery_activation_for(&active);
        let closed_for_anchor = match position {
            AnchorPosition::Predecessor => {
                if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                    bundle
                        .recovery_auth
                        .as_ref()
                        .is_some_and(|(auth, _, _)| live_pcrs.tuple == auth.recovery_runtime_tuple)
                } else {
                    predecessor_phase_form(
                        &live_pcrs.tuple,
                        &active.intent.previous_boot_tuple,
                        genesis,
                    )
                    .is_ok()
                }
            }
            AnchorPosition::Transition if active.phase == Phase::CancelIntent => {
                if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                    false
                } else {
                    let predecessor_anchor = Anchor {
                        name: anchor.name,
                        value: active.intent.predecessor,
                    };
                    authorize_cancel_boot_phase_in(
                        efivars_dir,
                        tpm,
                        publisher,
                        &active,
                        &bundle,
                        &live_pcrs.tuple,
                        predecessor_anchor,
                    )
                    .is_ok()
                }
            }
            AnchorPosition::Transition | AnchorPosition::Final => {
                candidate_phase_form(&live_pcrs.tuple, &active.intent.candidate_tuple).is_ok()
            }
            AnchorPosition::Cancel => predecessor_phase_form(
                &live_pcrs.tuple,
                &active.intent.previous_boot_tuple,
                genesis,
            )
            .is_ok(),
            AnchorPosition::Idle | AnchorPosition::Unexpected => false,
        };

        let boot_id = boot_id_bytes(&current_boot_id()?)?;
        let transition = SignedApprovalBundle::encode(
            &bundle.transition_approval_raw,
            &bundle.transition_metadata_sig,
            &bundle.transition_policy_sig,
        )?;
        let final_approval = SignedApprovalBundle::encode(
            &bundle.final_approval_raw,
            &bundle.final_metadata_sig,
            &bundle.final_policy_sig,
        )?;
        let cancel_approval = match (
            &bundle.cancel_approval_raw,
            &bundle.cancel_metadata_sig,
            &bundle.cancel_policy_sig,
        ) {
            (Some(raw), Some(meta), Some(pol)) => {
                Some(SignedApprovalBundle::encode(raw, meta, pol)?)
            }
            (None, None, None) => None,
            _ => anyhow::bail!("Incomplete staged cancel bundle"),
        };
        let candidate_published = match position {
            AnchorPosition::Transition | AnchorPosition::Final => {
                let expected = if position == AnchorPosition::Final {
                    &final_approval
                } else {
                    &transition
                };
                publisher.read_approval(anchor.value)?.as_ref() == Some(expected)
                    && publisher.uki_present(active.intent.manifest)?
            }
            _ => false,
        };

        let mut observed_boot = if boot_id != active.intent.publication_boot
            && (active
                .handoff
                .verify_live(tpm, &active.anchor_definition)
                .is_ok()
                || (simulate_unprotected_candidate_boot
                    && !paths.protected
                    && position == AnchorPosition::Transition
                    && active.phase != Phase::CancelIntent
                    && closed_for_anchor))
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
        if active.intent.schema_version == 2
            && active
                .migration_ownership
                .as_ref()
                .is_some_and(|r| r.ownership != MigrationOwnership::FirmwareUpdateCommitted)
        {
            observed_boot = None;
        }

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
                if active.intent.schema_version == 2 {
                    on_checkpoint("before-record-transition-intent")?;
                    verify_active_migration_forward_pre_update_in(
                        &storage,
                        efivars_dir,
                        paths.protected,
                        identity,
                        &bundle,
                    )?;
                } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                    on_checkpoint("before-record-transition-intent")?;
                    verify_active_recovery_runtime_in(
                        paths,
                        &storage,
                        efivars_dir,
                        publisher,
                        Some(tpm),
                        identity,
                        &bundle,
                        snapshot_for_pass,
                    )?;
                }
                publish_journal(&mut storage, active.intent_sha256, Phase::TransitionIntent)?;
            }
            Action::ExtendTransition { commitment } => {
                if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                    on_checkpoint("before-approval-publication")?;
                    verify_active_recovery_runtime_in(
                        paths,
                        &storage,
                        efivars_dir,
                        publisher,
                        Some(tpm),
                        identity,
                        &bundle,
                        snapshot_for_pass,
                    )?;
                } else {
                    verify_predecessor_publication(tpm, publisher, &active, &bundle, anchor)?;
                    if active.intent.schema_version == 2 {
                        on_checkpoint("before-approval-publication")?;
                        verify_active_migration_forward_pre_update_in(
                            &storage,
                            efivars_dir,
                            paths.protected,
                            identity,
                            &bundle,
                        )?;
                    }
                }
                prepare_esp(&mut storage, || {
                    publisher.prepare_uki(active.intent.manifest, &bundle.candidate_uki)?;
                    rollout_fault_point("after-candidate-entry");
                    publisher
                        .prepare_approval(active.rollout.transition_anchor().value, &transition)
                })?;
                rollout_fault_point("after-transition-approval");
                let mut pre_submit = |cp: &str| -> Result<()> {
                    if active.intent.schema_version == 2 {
                        on_checkpoint(cp)?;
                        verify_active_migration_forward_pre_update_in(
                            &storage,
                            efivars_dir,
                            paths.protected,
                            identity,
                            &bundle,
                        )?;
                    } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                        on_checkpoint(cp)?;
                        let snap = if cp == "after-nv-response" {
                            None
                        } else {
                            snapshot_for_pass
                        };
                        verify_active_recovery_runtime_in(
                            paths,
                            &storage,
                            efivars_dir,
                            publisher,
                            None,
                            identity,
                            &bundle,
                            snap,
                        )?;
                    }
                    Ok(())
                };
                let transition_closed_tuple =
                    if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                        bundle
                            .recovery_auth
                            .as_ref()
                            .context("Missing recovery authorization")?
                            .0
                            .recovery_runtime_tuple
                    } else {
                        predecessor_phase_form(
                            &live_pcrs.tuple,
                            &active.intent.previous_boot_tuple,
                            genesis,
                        )
                        .unwrap_or_else(|_| active.intent.previous_boot_tuple.closed())
                    };
                if let std::ops::ControlFlow::Break(prepared) = extend(
                    tpm,
                    identity,
                    AnchorExtendRequest {
                        definition: active.anchor_definition,
                        anchor_policy: bundle.authorities.anchor_policy,
                        writer_signer: &bundle.writer_signer,
                        closed_tuple: transition_closed_tuple,
                        predecessor: active.intent.predecessor,
                        commitment,
                        write_policy_signature: bundle.transition_write_sig.clone(),
                        phase: "transition",
                        grant_ttl_secs,
                    },
                    &mut pre_submit,
                )? {
                    return Ok(std::ops::ControlFlow::Break(prepared));
                }
                extended_in_loop = true;
                if active.intent.schema_version == 2 {
                    on_checkpoint("after-nv-response")?;
                    verify_active_migration_forward_pre_update_in(
                        &storage,
                        efivars_dir,
                        paths.protected,
                        identity,
                        &bundle,
                    )?;
                } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                    on_checkpoint("after-nv-response")?;
                    verify_active_recovery_runtime_in(
                        paths,
                        &storage,
                        efivars_dir,
                        publisher,
                        Some(tpm),
                        identity,
                        &bundle,
                        None,
                    )?;
                }
            }
            Action::RecordAwaitingBoot => {
                if active.intent.schema_version == 2 {
                    on_checkpoint("before-record-awaiting-boot")?;
                    verify_active_migration_forward_pre_update_in(
                        &storage,
                        efivars_dir,
                        paths.protected,
                        identity,
                        &bundle,
                    )?;
                } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                    on_checkpoint("before-record-awaiting-boot")?;
                    verify_active_recovery_runtime_in(
                        paths,
                        &storage,
                        efivars_dir,
                        publisher,
                        Some(tpm),
                        identity,
                        &bundle,
                        snapshot_for_pass,
                    )?;
                }
                publish_journal(&mut storage, active.intent_sha256, Phase::AwaitingBoot)?;
            }
            Action::AwaitTrustedCandidateBoot => {
                return Ok(std::ops::ControlFlow::Continue(
                    RolloutStepOutcome::AwaitingCandidateBoot,
                ));
            }
            Action::RecordFinalizationIntent => {
                if active.intent.schema_version == 2 {
                    on_checkpoint("before-record-finalization-intent")?;
                    verify_active_migration_finalize_runtime_in(
                        &storage,
                        efivars_dir,
                        paths.protected,
                        identity,
                        &bundle,
                        true,
                    )?;
                } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                    on_checkpoint("before-record-finalization-intent")?;
                    verify_active_recovery_runtime_in(
                        paths,
                        &storage,
                        efivars_dir,
                        publisher,
                        Some(tpm),
                        identity,
                        &bundle,
                        snapshot_for_pass,
                    )?;
                }
                publish_journal(
                    &mut storage,
                    active.intent_sha256,
                    Phase::FinalizationIntent,
                )?;
            }
            Action::ExtendFinalization { commitment } => {
                if active.intent.schema_version == 2 {
                    on_checkpoint("before-approval-publication")?;
                    verify_active_migration_finalize_runtime_in(
                        &storage,
                        efivars_dir,
                        paths.protected,
                        identity,
                        &bundle,
                        false,
                    )?;
                } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                    on_checkpoint("before-approval-publication")?;
                    verify_active_recovery_runtime_in(
                        paths,
                        &storage,
                        efivars_dir,
                        publisher,
                        Some(tpm),
                        identity,
                        &bundle,
                        snapshot_for_pass,
                    )?;
                }
                prepare_esp(&mut storage, || {
                    publisher.prepare_approval(active.rollout.final_anchor().value, &final_approval)
                })?;
                rollout_fault_point("after-final-approval");
                let mut pre_submit = |cp: &str| -> Result<()> {
                    if active.intent.schema_version == 2 {
                        on_checkpoint(cp)?;
                        verify_active_migration_finalize_runtime_in(
                            &storage,
                            efivars_dir,
                            paths.protected,
                            identity,
                            &bundle,
                            false,
                        )?;
                    } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                        on_checkpoint(cp)?;
                        let snap = if cp == "after-nv-response" {
                            None
                        } else {
                            snapshot_for_pass
                        };
                        verify_active_recovery_runtime_in(
                            paths,
                            &storage,
                            efivars_dir,
                            publisher,
                            None,
                            identity,
                            &bundle,
                            snap,
                        )?;
                    }
                    Ok(())
                };
                if let std::ops::ControlFlow::Break(prepared) = extend(
                    tpm,
                    identity,
                    AnchorExtendRequest {
                        definition: active.anchor_definition,
                        anchor_policy: bundle.authorities.anchor_policy,
                        writer_signer: &bundle.writer_signer,
                        closed_tuple: live_pcrs.tuple,
                        predecessor: active.rollout.transition_anchor().value,
                        commitment,
                        write_policy_signature: bundle.final_write_sig.clone(),
                        phase: "finalization",
                        grant_ttl_secs,
                    },
                    &mut pre_submit,
                )? {
                    return Ok(std::ops::ControlFlow::Break(prepared));
                }
                extended_in_loop = true;
                if active.intent.schema_version == 2 {
                    on_checkpoint("after-nv-response")?;
                    verify_active_migration_finalize_runtime_in(
                        &storage,
                        efivars_dir,
                        paths.protected,
                        identity,
                        &bundle,
                        false,
                    )?;
                } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                    on_checkpoint("after-nv-response")?;
                    verify_active_recovery_runtime_in(
                        paths,
                        &storage,
                        efivars_dir,
                        publisher,
                        Some(tpm),
                        identity,
                        &bundle,
                        None,
                    )?;
                }
            }
            Action::ExtendCancel { commitment } => {
                let cancel_approval = cancel_approval.as_ref().context(
                    "Forward-cancel bundle not staged; refusing candidate-approval reuse",
                )?;
                let cancel_write_sig = bundle.cancel_write_sig.clone();
                let parsed: Approval =
                    serde_json::from_slice(bundle.cancel_approval_raw.as_ref().unwrap())?;
                parsed.validate()?;
                ensure!(
                    parsed.artifacts_sha256 != active.intent.manifest
                        && publisher.uki_present(parsed.artifacts_sha256)?,
                    "Cancel approval predecessor UKI is missing from the ESP"
                );
                on_checkpoint("before-approval-publication")?;
                verify_active_migration_cancel_runtime_in(
                    &storage,
                    efivars_dir,
                    identity,
                    &bundle,
                )?;
                prepare_esp(&mut storage, || {
                    publisher
                        .prepare_approval(active.rollout.cancel_anchor().value, cancel_approval)
                })?;
                rollout_fault_point("after-cancel-approval");
                let mut pre_submit = |cp: &str| -> Result<()> {
                    on_checkpoint(cp)?;
                    verify_active_migration_cancel_runtime_in(
                        &storage,
                        efivars_dir,
                        identity,
                        &bundle,
                    )
                };
                if let std::ops::ControlFlow::Break(prepared) = extend(
                    tpm,
                    identity,
                    AnchorExtendRequest {
                        definition: active.anchor_definition,
                        anchor_policy: bundle.authorities.anchor_policy,
                        writer_signer: &bundle.writer_signer,
                        closed_tuple: live_pcrs.tuple,
                        predecessor: active.rollout.transition_anchor().value,
                        commitment,
                        write_policy_signature: cancel_write_sig,
                        phase: "cancel",
                        grant_ttl_secs,
                    },
                    &mut pre_submit,
                )? {
                    return Ok(std::ops::ControlFlow::Break(prepared));
                }
                on_checkpoint("after-nv-response")?;
                verify_active_migration_cancel_runtime_in(
                    &storage,
                    efivars_dir,
                    identity,
                    &bundle,
                )?;
            }
            Action::RecordComplete => {
                on_checkpoint("before-record-complete")?;
                match active.phase {
                    Phase::CancelIntent => verify_active_migration_cancel_runtime_in(
                        &storage,
                        efivars_dir,
                        identity,
                        &bundle,
                    )?,
                    Phase::FinalizationIntent => {
                        if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                            verify_active_recovery_runtime_in(
                                paths,
                                &storage,
                                efivars_dir,
                                publisher,
                                Some(tpm),
                                identity,
                                &bundle,
                                snapshot_for_pass,
                            )?;
                        } else {
                            verify_active_migration_finalize_runtime_in(
                                &storage,
                                efivars_dir,
                                paths.protected,
                                identity,
                                &bundle,
                                false,
                            )?;
                        }
                    }
                    other => anyhow::bail!("Unexpected phase {other:?} at RecordComplete"),
                }
                publish_journal(&mut storage, active.intent_sha256, Phase::Complete)?;
            }
            Action::Complete => {
                return Ok(std::ops::ControlFlow::Continue(
                    RolloutStepOutcome::Complete,
                ));
            }
            Action::StageCandidate
            | Action::StageFinalPolicy
            | Action::PublishCandidate
            | Action::StopForRecovery => {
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
pub fn clear_completed_rollout(
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
) -> Result<()> {
    clear_completed_rollout_with_checkpoint_in(
        Path::new(DEFAULT_EFIVARS_DIRECTORY),
        paths,
        tpm,
        publisher,
        &mut |_| Ok(()),
    )
}

fn clear_completed_rollout_with_checkpoint_in(
    efivars_dir: &Path,
    paths: &RolloutPaths,
    tpm: &mut NativeTpm,
    publisher: &FilesystemCandidatePublisher,
    on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<()> {
    let (_lock, storage) = acquire_lock_and_storage(paths)?;
    require_no_writeback_fault(&storage)?;
    let active = ActiveRollout::load(&storage)?;
    let anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
    let position = active.rollout.anchor_position(anchor);
    ensure!(
        active.phase == Phase::Complete
            && matches!(position, AnchorPosition::Final | AnchorPosition::Cancel),
        "Cannot clear an active or unfinalized rollout"
    );
    if active.intent.schema_version == 2 {
        match (
            position,
            active.migration_ownership.as_ref().map(|r| r.ownership),
        ) {
            (AnchorPosition::Cancel, Some(MigrationOwnership::CancellationInProgress)) => {}
            (AnchorPosition::Final, Some(MigrationOwnership::FirmwareUpdateCommitted)) => {
                ensure!(
                    disposable_migration_execution_compiled(),
                    "Protected migration deployment is disabled; cannot clear a finalized migration rollout"
                );
            }
            _ => anyhow::bail!(
                "Cannot clear migration rollout at anchor {position:?} with ownership {:?}",
                active.migration_ownership.as_ref().map(|r| r.ownership)
            ),
        }
    }
    // Terminal cleanup of a completed rollout is revocation-context
    // verification, never new admission: historical candidates
    // admitted before the omafaze.esp contract must remain clearable.
    let bundle = load_and_verify_staged(
        &storage,
        &active,
        tpm,
        CmdlineAdmission::HistoricalRevocation,
    )?;
    if active.intent.schema_version == 2 {
        verify_efivars_dir(efivars_dir, paths.protected)?;
        match position {
            AnchorPosition::Cancel => {
                ensure_migration_predecessor_dbx_active_in(efivars_dir, &bundle)?;
            }
            AnchorPosition::Final => {
                require_disposable_migration_runtime(
                    paths.protected,
                    &bundle.authorities,
                    &bundle.baseline.target_baseline,
                )?;
                ensure_migration_target_dbx_active_in(efivars_dir, &bundle)?;
            }
            _ => unreachable!("position checked above"),
        }
    } else if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
        require_recovery_execution(
            paths.protected,
            &bundle.authorities,
            &bundle.baseline.target_baseline,
        )?;
        ensure!(
            position == AnchorPosition::Final,
            "Recovery rollout can only be cleared at final anchor"
        );
        verify_active_recovery_runtime_in(
            paths,
            &storage,
            efivars_dir,
            publisher,
            Some(tpm),
            (active.intent_sha256, active.intent.manifest),
            &bundle,
            None,
        )?;
    }
    if paths.protected {
        verify_guest_boot_source(
            publisher,
            &active,
            &bundle.authorities,
            recovery_activation_for(&active),
        )?;
    }
    let (expected, live_uki) = match active.rollout.anchor_position(anchor) {
        AnchorPosition::Final => (
            SignedApprovalBundle::encode(
                &bundle.final_approval_raw,
                &bundle.final_metadata_sig,
                &bundle.final_policy_sig,
            )?,
            active.intent.manifest,
        ),
        AnchorPosition::Cancel => {
            let parsed: Approval = serde_json::from_slice(
                bundle
                    .cancel_approval_raw
                    .as_ref()
                    .context("Complete cancelled rollout has no staged cancel bundle")?,
            )?;
            parsed.validate()?;
            (
                SignedApprovalBundle::encode(
                    bundle.cancel_approval_raw.as_ref().unwrap(),
                    bundle.cancel_metadata_sig.as_ref().unwrap(),
                    bundle.cancel_policy_sig.as_ref().unwrap(),
                )?,
                parsed.artifacts_sha256,
            )
        }
        _ => unreachable!("position checked above"),
    };
    ensure!(
        publisher.read_approval(anchor.value)?.as_ref() == Some(&expected)
            && publisher.uki_present(live_uki)?,
        "Cannot clear repair inputs without the exact live approval and UKI"
    );
    if position == AnchorPosition::Cancel
        || active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION
    {
        on_checkpoint("before-clear-complete")?;
        if active.intent.schema_version == 2 {
            ensure_migration_predecessor_dbx_active_in(efivars_dir, &bundle)?;
        }
        if active.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
            verify_active_recovery_runtime_in(
                paths,
                &storage,
                efivars_dir,
                publisher,
                None,
                (active.intent_sha256, active.intent.manifest),
                &bundle,
                None,
            )?;
        }
        // Swap in an empty active directory in one namespace operation.
        // The original remains available as terminal evidence. If a crash
        // precedes the exchange, the empty sibling is safe to reuse.
        let parent = paths
            .active_dir
            .parent()
            .context("Active directory must have a parent")?;
        let active_name = paths
            .active_dir
            .file_name()
            .context("Active directory must have a name")?;
        let parent = open_unprivileged_dir(parent)?;
        let archive_kind = if position == AnchorPosition::Cancel {
            "cancelled"
        } else {
            "recovered"
        };
        let archived = format!("{archive_kind}-{}", hex::encode(active.intent_sha256));
        match rustix::fs::mkdirat(&parent, archived.as_str(), Mode::from_bits_truncate(0o700)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        let empty = File::from(openat(
            &parent,
            archived.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(
            empty.metadata()?.uid() == storage.directory().metadata()?.uid()
                && empty.metadata()?.mode() & 0o777 == 0o700
                && rustix::fs::Dir::read_from(&empty)?.all(|entry| {
                    entry.is_ok_and(|entry| matches!(entry.file_name().to_bytes(), b"." | b".."))
                }),
            "Terminal archive destination is not a private empty directory"
        );
        fsync(&empty)?;
        fsync(&parent)?;
        rollout_fault_point("before-cleanup");
        renameat_with(
            &parent,
            active_name,
            &parent,
            archived.as_str(),
            RenameFlags::EXCHANGE,
        )?;
        fsync(&parent)?;
        rollout_fault_point("after-cleanup");
        return Ok(());
    }
    let dir = storage.directory();
    on_checkpoint("before-clear-complete")?;
    if active.intent.schema_version == 2 {
        ensure_migration_target_dbx_active_in(efivars_dir, &bundle)?;
    }
    rollout_fault_point("before-cleanup");
    // Unlink JOURNAL first so `phase.json` absent always indicates uncommitted/cleared work.
    for target in [JOURNAL, &temporary_name(JOURNAL)] {
        match unlinkat(dir, target, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }
    }
    fsync(dir)?;
    rollout_fault_point("after-cleanup-journal");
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
    rollout_fault_point("after-cleanup");
    Ok(())
}

/// Acquire the global lock before opening protected persistent state, then
/// collect the anchor internally. Matching disk metadata remains only a
/// consistency observation, even when the phase and anchor agree.
pub fn inspect_active_rollout(check_handoff: bool) -> Result<RolloutStatus> {
    inspect_active_rollout_at(&RolloutPaths::default(), check_handoff)
}

pub(crate) fn inspect_active_rollout_at(
    paths: &RolloutPaths,
    check_handoff: bool,
) -> Result<RolloutStatus> {
    let (_global_lock, storage) = acquire_lock_and_storage(paths)?;
    // Legitimately idle: no canonical rollout files in the active
    // repository (never staged). Partial state (exactly one of
    // intent/journal, or any other canonical file without them) is
    // corruption and falls through to the strict load below, which
    // fails closed. Temporary publication orphans are tolerated and
    // swept by the next stage.
    {
        let entries = storage.inventory(MAX_ACTIVE_INVENTORY)?;
        let names: Vec<String> = entries
            .iter()
            .map(|e| String::from_utf8_lossy(e).into_owned())
            .collect();
        let has_intent = names.iter().any(|n| n == INTENT);
        let has_journal = names.iter().any(|n| n == JOURNAL);
        let has_canonical = names
            .iter()
            .any(|n| ALLOWED_ACTIVE_FILES.iter().any(|(allowed, _)| allowed == n));
        if !has_intent && !has_journal && !has_canonical {
            ensure!(
                !check_handoff,
                "No active rollout handoff: issuer is idle (nothing staged)"
            );
            return Ok(RolloutStatus {
                phase: Phase::Idle,
                anchor_position: AnchorPosition::Idle,
                phase_consistent: true,
                migration_ownership: None,
                handoff_consistent: None,
            });
        }
    }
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

#[doc(hidden)]
#[cfg(all(debug_assertions, feature = "tss-esapi"))]
pub mod test_support {
    use super::*;

    fn default_test_ownership(phase: Phase) -> MigrationOwnership {
        match phase {
            Phase::Prepared | Phase::TransitionIntent | Phase::AwaitingBoot => {
                MigrationOwnership::PreUpdateCancelable
            }
            Phase::CancelIntent | Phase::Complete => MigrationOwnership::CancellationInProgress,
            Phase::FinalizationIntent => MigrationOwnership::FirmwareUpdateCommitted,
            Phase::Idle => MigrationOwnership::PreUpdateCancelable,
        }
    }

    pub fn stage_migration_active_for_test(
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        inputs: &StagedRolloutInputs<'_>,
        phase: Phase,
    ) -> Result<()> {
        stage_migration_active_with_ownership_for_test(
            paths,
            tpm,
            inputs,
            phase,
            Some(default_test_ownership(phase)),
        )
    }

    /// Stage migration test files with an explicit (possibly forged/omitted)
    /// `MigrationOwnership` record without validating `(phase, ownership)`.
    pub fn stage_migration_active_with_ownership_for_test(
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        inputs: &StagedRolloutInputs<'_>,
        phase: Phase,
        ownership: Option<MigrationOwnership>,
    ) -> Result<()> {
        ensure!(
            !paths.protected,
            "Test migration staging refuses protected paths"
        );
        ensure!(
            inputs.intent.schema_version == 2,
            "Test migration staging requires schema_version == 2"
        );
        let (_lock, mut storage) = acquire_lock_and_storage(paths)?;
        let intent_bytes = serde_json::to_vec(inputs.intent)?;
        let intent_sha256: Hash = Sha256::digest(&intent_bytes).into();
        let active =
            build_active_rollout(inputs.intent.clone(), intent_sha256, Phase::Prepared, None)?;
        verify_stage_inputs(&active, tpm, inputs, CmdlineAdmission::Strict, false)?;
        publish_staged_active_files(&mut storage, inputs, intent_sha256, phase, None, None)?;
        if let Some(ownership_val) = ownership {
            let pred = inputs
                .target_dbx_predecessor_esl
                .context("Missing staged predecessor dbx")?;
            let update = inputs
                .target_dbx_update
                .context("Missing staged dbx update")?;
            let record = MigrationOwnershipRecord {
                schema_version: 1,
                intent_sha256: active.intent_sha256,
                manifest: active.intent.manifest,
                transition_anchor: active.rollout.transition_anchor().value,
                cancel_anchor: active.rollout.cancel_anchor().value,
                final_anchor: active.rollout.final_anchor().value,
                predecessor_dbx_sha256: Sha256::digest(pred).into(),
                target_dbx_sha256: Sha256::digest(inputs.target_dbx_esl).into(),
                dbx_update_sha256: Sha256::digest(update).into(),
                ownership: ownership_val,
            };
            storage.publish(MIGRATION_OWNERSHIP, &serde_json::to_vec(&record)?)?;
        }
        Ok(())
    }

    pub fn write_migration_ownership_raw_for_test(
        paths: &RolloutPaths,
        bytes: &[u8],
    ) -> Result<()> {
        ensure!(!paths.protected, "Test helper refuses protected paths");
        let (_lock, storage) = acquire_lock_and_storage(paths)?;
        storage.publish(MIGRATION_OWNERSHIP, bytes)?;
        Ok(())
    }

    pub fn commit_migration_firmware_update_for_test(
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
    ) -> Result<()> {
        transition_to_firmware_update_committed_in(None, None, paths, tpm)
    }

    pub fn stage_rollout_with_efivars(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        inputs: &StagedRolloutInputs<'_>,
    ) -> Result<()> {
        stage_rollout_in(efivars_dir, paths, tpm, inputs)
    }

    pub fn commit_migration_firmware_update_with_efivars_for_test(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        identity: Option<(Hash, Hash)>,
    ) -> Result<()> {
        transition_to_firmware_update_committed_in(Some(efivars_dir), identity, paths, tpm)
    }

    #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
    pub fn apply_migration_dbx_with_writer_for_test(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        identity: (Hash, Hash),
        on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
        submit_update: &mut dyn FnMut(&Path, &[u8]) -> Result<()>,
    ) -> Result<MigrationDbxApplyOutcome> {
        apply_migration_dbx_with_writer_in(
            efivars_dir,
            paths,
            tpm,
            identity,
            on_checkpoint,
            submit_update,
        )
    }

    #[cfg(any(
        test,
        all(feature = "disposable-issuer", not(feature = "production-issuer"))
    ))]
    pub fn write_authenticated_efivar_append_for_test(
        efivars_dir: &Path,
        name: &str,
        guid: &str,
        attributes: u32,
        authenticated_blob: &[u8],
        require_efivarfs: bool,
    ) -> Result<()> {
        write_authenticated_efivar_append_in(
            efivars_dir,
            name,
            guid,
            attributes,
            authenticated_blob,
            require_efivarfs,
        )
    }

    pub fn request_migration_cancel_with_efivars(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        publisher: &FilesystemCandidatePublisher,
    ) -> Result<()> {
        request_migration_cancel_with_checkpoint_in(efivars_dir, paths, tpm, publisher, &mut |_| {
            Ok(())
        })
    }

    pub fn request_migration_cancel_with_checkpoint(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        publisher: &FilesystemCandidatePublisher,
        on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        request_migration_cancel_with_checkpoint_in(
            efivars_dir,
            paths,
            tpm,
            publisher,
            on_checkpoint,
        )
    }

    pub fn execute_active_rollout_with_efivars(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        authority: &mut impl WriterGrantAuthority,
        publisher: &FilesystemCandidatePublisher,
        grant_ttl_secs: Option<i32>,
    ) -> Result<RolloutStepOutcome> {
        execute_active_rollout_with_checkpoint(
            efivars_dir,
            paths,
            tpm,
            authority,
            publisher,
            grant_ttl_secs,
            &mut |_| Ok(()),
        )
    }

    pub fn execute_active_rollout_with_checkpoint(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        authority: &mut impl WriterGrantAuthority,
        publisher: &FilesystemCandidatePublisher,
        grant_ttl_secs: Option<i32>,
        on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<RolloutStepOutcome> {
        match drive_active_rollout_in(
            efivars_dir,
            paths,
            tpm,
            publisher,
            grant_ttl_secs,
            None,
            on_checkpoint,
            |tpm, _, request, pre_submit| {
                tpm.extend_rollout_anchor_guarded(request, authority, pre_submit)?;
                Ok(std::ops::ControlFlow::Continue(()))
            },
        )? {
            std::ops::ControlFlow::Continue(outcome) => Ok(outcome),
            std::ops::ControlFlow::Break(_) => {
                unreachable!("legacy writer does not defer extensions")
            }
        }
    }

    pub fn clear_completed_rollout_with_efivars(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        publisher: &FilesystemCandidatePublisher,
    ) -> Result<()> {
        clear_completed_rollout_with_checkpoint_in(efivars_dir, paths, tpm, publisher, &mut |_| {
            Ok(())
        })
    }

    pub fn clear_completed_rollout_with_checkpoint(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        publisher: &FilesystemCandidatePublisher,
        on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        clear_completed_rollout_with_checkpoint_in(
            efivars_dir,
            paths,
            tpm,
            publisher,
            on_checkpoint,
        )
    }

    pub fn check_migration_cancel_baseline_with_efivars(
        efivars_dir: &Path,
        tpm: &mut NativeTpm,
        inputs: &StagedRolloutInputs<'_>,
    ) -> Result<()> {
        check_migration_cancel_baseline_in(efivars_dir, tpm, inputs)
    }

    #[cfg(any(
        all(feature = "disposable-issuer", debug_assertions),
        feature = "physical-fixture",
        feature = "production-issuer"
    ))]
    pub fn genesis_with_enrolled_writer_for_test(
        tpm: &mut NativeTpm,
        definition: &AnchorDefinition,
        policy: &AnchorPolicy,
        public: &Public,
        commitment: Hash,
        handle: u32,
    ) -> Result<Anchor> {
        tpm.genesis_with_enrolled_writer(definition, policy, public, commitment, handle)
    }

    #[cfg(any(
        all(feature = "disposable-issuer", not(feature = "production-issuer")),
        all(feature = "production-issuer", not(feature = "disposable-issuer"))
    ))]
    pub fn stage_recovery_with_efivars_for_test(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        issuer_snapshot: &IssuerLedgerSnapshot,
        tpm: &mut NativeTpm,
        inputs: &StagedRolloutInputs<'_>,
    ) -> Result<()> {
        stage_recovery_rollout_in(
            efivars_dir,
            paths,
            issuer_snapshot,
            tpm,
            inputs,
            &mut |_| Ok(()),
        )
    }

    #[cfg(any(
        all(feature = "disposable-issuer", not(feature = "production-issuer")),
        all(feature = "production-issuer", not(feature = "disposable-issuer"))
    ))]
    pub fn stage_recovery_with_checkpoint_for_test(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        issuer_snapshot: &IssuerLedgerSnapshot,
        tpm: &mut NativeTpm,
        inputs: &StagedRolloutInputs<'_>,
        on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        stage_recovery_rollout_in(
            efivars_dir,
            paths,
            issuer_snapshot,
            tpm,
            inputs,
            on_checkpoint,
        )
    }

    pub fn validate_bundle_with_issuer_in_for_test(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        issuer_snapshot: Option<&IssuerLedgerSnapshot>,
        tpm: &mut NativeTpm,
        inputs: &StagedRolloutInputs<'_>,
        live_check: bool,
    ) -> Result<()> {
        validate_staged_bundle_in(efivars_dir, paths, issuer_snapshot, tpm, inputs, live_check)
    }

    #[cfg(any(
        all(feature = "disposable-issuer", not(feature = "production-issuer")),
        all(feature = "production-issuer", not(feature = "disposable-issuer"))
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn drive_recovery_with_writer_handle_in_for_test(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        issuer_snapshot: Option<&IssuerLedgerSnapshot>,
        tpm: &mut NativeTpm,
        publisher: &FilesystemCandidatePublisher,
        writer_handle: u32,
        simulate_candidate_boot: bool,
        on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<RolloutStepOutcome> {
        ensure!(
            !paths.protected,
            "Test recovery driver refuses protected paths"
        );
        match drive_active_rollout_core_in(
            efivars_dir,
            paths,
            issuer_snapshot,
            tpm,
            publisher,
            None,
            None,
            simulate_candidate_boot,
            on_checkpoint,
            |tpm, _, request, pre_submit| {
                tpm.extend_with_enrolled_writer_guarded(request, writer_handle, pre_submit)?;
                Ok(std::ops::ControlFlow::Continue(()))
            },
        )? {
            std::ops::ControlFlow::Continue(outcome) => Ok(outcome),
            std::ops::ControlFlow::Break(_) => {
                unreachable!("enrolled writer does not defer extensions")
            }
        }
    }

    #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
    pub fn drive_migration_with_writer_handle_candidate_boot_for_test(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        publisher: &FilesystemCandidatePublisher,
        writer_handle: u32,
        on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<RolloutStepOutcome> {
        ensure!(
            !paths.protected,
            "Test candidate-boot driver refuses protected paths"
        );
        match drive_active_rollout_core_in(
            efivars_dir,
            paths,
            None,
            tpm,
            publisher,
            None,
            None,
            true,
            on_checkpoint,
            |tpm, _, request, pre_submit| {
                tpm.extend_with_enrolled_writer_guarded(request, writer_handle, pre_submit)?;
                Ok(std::ops::ControlFlow::Continue(()))
            },
        )? {
            std::ops::ControlFlow::Continue(outcome) => Ok(outcome),
            std::ops::ControlFlow::Break(_) => {
                unreachable!("enrolled writer does not defer extensions")
            }
        }
    }

    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    pub fn extend_with_enrolled_writer_for_test(
        tpm: &mut NativeTpm,
        request: AnchorExtendRequest<'_>,
        key_handle: u32,
    ) -> Result<crate::tpm::native::writer::ExtendOutcome> {
        tpm.extend_with_enrolled_writer(request, key_handle)
    }

    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    pub fn drive_migration_cancel_with_writer_handle_for_test(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        publisher: &FilesystemCandidatePublisher,
        writer_handle: u32,
    ) -> Result<RolloutStepOutcome> {
        drive_migration_cancel_with_writer_handle_with_checkpoint(
            efivars_dir,
            paths,
            tpm,
            publisher,
            writer_handle,
            &mut |_| Ok(()),
        )
    }

    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    pub fn drive_migration_cancel_with_writer_handle_with_checkpoint(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        publisher: &FilesystemCandidatePublisher,
        writer_handle: u32,
        on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<RolloutStepOutcome> {
        match drive_active_rollout_in(
            efivars_dir,
            paths,
            tpm,
            publisher,
            None,
            None,
            on_checkpoint,
            |tpm, _, request, pre_submit| {
                tpm.extend_with_enrolled_writer_guarded(request, writer_handle, pre_submit)?;
                Ok(std::ops::ControlFlow::Continue(()))
            },
        )? {
            std::ops::ControlFlow::Continue(outcome) => Ok(outcome),
            std::ops::ControlFlow::Break(_) => {
                unreachable!("enrolled writer does not defer extensions")
            }
        }
    }

    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    #[allow(clippy::too_many_arguments)]
    pub fn with_issuer_preparation_with_efivars<T>(
        efivars_dir: &Path,
        paths: &RolloutPaths,
        tpm: &mut NativeTpm,
        publisher: &FilesystemCandidatePublisher,
        plan: IssuerPlan,
        enrolled_definition: &AnchorDefinition,
        enrolled_authorities: &RolloutAuthorities,
        on_checkpoint: &mut dyn FnMut(&str) -> Result<()>,
        consume: impl FnOnce(
            &mut NativeTpm,
            VerifiedIssuerPreparation,
            AnchorExtendRequest<'_>,
            &mut dyn FnMut(&str) -> Result<()>,
        ) -> Result<T>,
    ) -> Result<T> {
        with_issuer_preparation_in(
            efivars_dir,
            paths,
            None,
            tpm,
            publisher,
            plan,
            enrolled_definition,
            enrolled_authorities,
            on_checkpoint,
            |tpm, preparation, request, recheck, _| consume(tpm, preparation, request, recheck),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::tuple_handoff::BootApprovalSource;
    use serde_json::json;
    use std::fs;

    fn hex32(s: &str) -> Hash {
        let mut out = [0u8; 32];
        for (i, b) in s.as_bytes().chunks(2).enumerate() {
            out[i] = u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap();
        }
        out
    }

    #[test]
    fn cmdline_admission_mode_matrix() {
        // Strict for every admission/authorization phase; historical
        // revocation tolerance only for CancelIntent and the terminal
        // Complete cleanup state. CancelIntent alone never reaches
        // here without the caller's anchor/phase/publication checks.
        for phase in [
            Phase::Prepared,
            Phase::TransitionIntent,
            Phase::AwaitingBoot,
            Phase::FinalizationIntent,
        ] {
            assert_eq!(
                cmdline_admission_for_phase(phase),
                CmdlineAdmission::Strict,
                "{phase:?}"
            );
        }
        for phase in [Phase::CancelIntent, Phase::Complete] {
            assert_eq!(
                cmdline_admission_for_phase(phase),
                CmdlineAdmission::HistoricalRevocation,
                "{phase:?}"
            );
        }
    }

    #[test]
    fn migration_cancel_requires_exact_live_predecessor_database_and_closed_tuple() {
        let old = b"entry-a";
        let target = b"entry-aentry-b";
        let framed = |data: &[u8]| [0x27u32.to_le_bytes().as_slice(), data].concat();
        let old_tuple = UkiTuple {
            values: [[4; 32], [7; 32], [11; 32], [12; 32]],
        };
        let closed = old_tuple.closed();
        for (bytes, predecessor, expected) in [
            (None, &[][..], DbxBaselinePosition::Predecessor),
            (
                Some(framed(old)),
                &old[..],
                DbxBaselinePosition::Predecessor,
            ),
            (Some(framed(target)), &old[..], DbxBaselinePosition::Target),
            (
                Some(framed(b"entry-bentry-a")),
                &old[..],
                DbxBaselinePosition::Unexpected,
            ),
            (
                Some(framed(b"entry-aentry-bentry-c")),
                &old[..],
                DbxBaselinePosition::Unexpected,
            ),
            (Some(framed(&[])), &[][..], DbxBaselinePosition::Unexpected),
            (None, &old[..], DbxBaselinePosition::Unexpected),
            (
                Some([&[7, 0, 0, 0][..], old].concat()),
                &old[..],
                DbxBaselinePosition::Unexpected,
            ),
        ] {
            let baseline = classify_dbx_baseline(bytes.as_deref(), predecessor, target);
            assert_eq!(baseline, expected);
            // Even before reboot, the old PCRs cannot override a new dbx.
            assert_eq!(
                require_dbx_cancel_predecessor(baseline, &closed, &old_tuple).is_ok(),
                expected == DbxBaselinePosition::Predecessor
            );
        }
        for pcr in 0..4 {
            let mut drifted = closed;
            drifted.values[pcr][0] ^= 1;
            assert!(
                require_dbx_cancel_predecessor(
                    DbxBaselinePosition::Predecessor,
                    &drifted,
                    &old_tuple
                )
                .is_err()
            );
        }
    }

    #[test]
    fn direct_cancel_request_cannot_promote_a_migration_phase_marker() {
        let work = tempfile::tempdir().unwrap();
        let paths = RolloutPaths {
            lock_dir: work.path().join("lock"),
            active_dir: work.path().join("active"),
            protected: false,
        };
        fs::create_dir(&paths.lock_dir).unwrap();
        fs::create_dir(&paths.active_dir).unwrap();
        let (storage, ordinary) = fixture(&paths.active_dir);
        let mut intent_obj: Intent = serde_json::from_slice(&ordinary).unwrap();
        intent_obj.schema_version = 2;
        let migration = serde_json::to_vec(&intent_obj).unwrap();
        let intent_sha256: Hash = Sha256::digest(&migration).into();
        let active =
            build_active_rollout(intent_obj.clone(), intent_sha256, Phase::AwaitingBoot, None)
                .unwrap();
        storage.publish(INTENT, &migration).unwrap();
        phase(&storage, Phase::AwaitingBoot, &migration);
        let journal = paths.active_dir.join(JOURNAL);
        let before = fs::read(&journal).unwrap();
        drop(storage);

        // Missing durable migration ownership fails closed without changing phase.
        assert!(
            request_cancel(&paths)
                .unwrap_err()
                .to_string()
                .contains("Missing durable migration ownership record")
        );
        assert_eq!(fs::read(&journal).unwrap(), before);

        // Even with valid PreUpdateCancelable ownership, direct journal-only request_cancel fails closed.
        let mut storage = Storage::acquire(&paths.active_dir).unwrap();
        publish_migration_ownership(
            &mut storage,
            &active,
            b"pred",
            b"target",
            b"update",
            MigrationOwnership::PreUpdateCancelable,
        )
        .unwrap();
        drop(storage);
        let error = request_cancel(&paths).unwrap_err();
        assert!(error.to_string().contains(
            "Migration cancellation cannot skip live platform, TPM, and ESP verification"
        ));
        assert_eq!(fs::read(&journal).unwrap(), before);
        assert_eq!(fs::read(paths.active_dir.join(INTENT)).unwrap(), migration);

        // Ordinary v1 rollout with leftover migration-ownership.json also fails closed.
        let storage = Storage::acquire(&paths.active_dir).unwrap();
        storage.publish(INTENT, &ordinary).unwrap();
        phase(&storage, Phase::AwaitingBoot, &ordinary);
        drop(storage);
        assert!(request_cancel(&paths).is_err());

        fs::remove_file(paths.active_dir.join(MIGRATION_OWNERSHIP)).unwrap();
        request_cancel(&paths).unwrap();
        let journal: Journal = serde_json::from_slice(&fs::read(journal).unwrap()).unwrap();
        assert_eq!(journal.phase, Phase::CancelIntent);
    }

    #[test]
    fn migration_ownership_phase_and_identity_binding_controls() {
        let work = tempfile::tempdir().unwrap();
        let active_dir = work.path().join("active");
        fs::create_dir(&active_dir).unwrap();
        let (storage, ordinary) = fixture(&active_dir);
        let mut intent_obj: Intent = serde_json::from_slice(&ordinary).unwrap();
        intent_obj.schema_version = 2;
        let migration = serde_json::to_vec(&intent_obj).unwrap();
        let intent_sha256: Hash = Sha256::digest(&migration).into();
        storage.publish(INTENT, &migration).unwrap();

        for (phase_val, ownership, expect_ok) in [
            (
                Phase::Prepared,
                MigrationOwnership::PreUpdateCancelable,
                true,
            ),
            (
                Phase::TransitionIntent,
                MigrationOwnership::PreUpdateCancelable,
                true,
            ),
            (
                Phase::AwaitingBoot,
                MigrationOwnership::PreUpdateCancelable,
                true,
            ),
            (
                Phase::CancelIntent,
                MigrationOwnership::PreUpdateCancelable,
                false,
            ),
            (
                Phase::FinalizationIntent,
                MigrationOwnership::PreUpdateCancelable,
                false,
            ),
            (
                Phase::Complete,
                MigrationOwnership::PreUpdateCancelable,
                false,
            ),
            (
                Phase::AwaitingBoot,
                MigrationOwnership::CancellationInProgress,
                true,
            ),
            (
                Phase::CancelIntent,
                MigrationOwnership::CancellationInProgress,
                true,
            ),
            (
                Phase::Complete,
                MigrationOwnership::CancellationInProgress,
                true,
            ),
            (
                Phase::Prepared,
                MigrationOwnership::CancellationInProgress,
                false,
            ),
            (
                Phase::FinalizationIntent,
                MigrationOwnership::CancellationInProgress,
                false,
            ),
            (
                Phase::AwaitingBoot,
                MigrationOwnership::FirmwareUpdateCommitted,
                true,
            ),
            (
                Phase::FinalizationIntent,
                MigrationOwnership::FirmwareUpdateCommitted,
                true,
            ),
            (
                Phase::Complete,
                MigrationOwnership::FirmwareUpdateCommitted,
                true,
            ),
            (
                Phase::Prepared,
                MigrationOwnership::FirmwareUpdateCommitted,
                false,
            ),
            (
                Phase::CancelIntent,
                MigrationOwnership::FirmwareUpdateCommitted,
                false,
            ),
        ] {
            phase(&storage, phase_val, &migration);
            let active =
                build_active_rollout(intent_obj.clone(), intent_sha256, phase_val, None).unwrap();
            let record = MigrationOwnershipRecord {
                schema_version: 1,
                intent_sha256: active.intent_sha256,
                manifest: active.intent.manifest,
                transition_anchor: active.rollout.transition_anchor().value,
                cancel_anchor: active.rollout.cancel_anchor().value,
                final_anchor: active.rollout.final_anchor().value,
                predecessor_dbx_sha256: Sha256::digest(b"pred").into(),
                target_dbx_sha256: Sha256::digest(b"target").into(),
                dbx_update_sha256: Sha256::digest(b"update").into(),
                ownership,
            };
            storage
                .publish(MIGRATION_OWNERSHIP, &serde_json::to_vec(&record).unwrap())
                .unwrap();
            assert_eq!(
                ActiveRollout::load(&storage).is_ok(),
                expect_ok,
                "phase={phase_val:?} ownership={ownership:?}"
            );
        }

        // Substituted anchor/manifest/intent hash in migration-ownership.json must fail load.
        phase(&storage, Phase::AwaitingBoot, &migration);
        let base_active =
            build_active_rollout(intent_obj, intent_sha256, Phase::AwaitingBoot, None).unwrap();
        let valid_record = MigrationOwnershipRecord {
            schema_version: 1,
            intent_sha256: base_active.intent_sha256,
            manifest: base_active.intent.manifest,
            transition_anchor: base_active.rollout.transition_anchor().value,
            cancel_anchor: base_active.rollout.cancel_anchor().value,
            final_anchor: base_active.rollout.final_anchor().value,
            predecessor_dbx_sha256: Sha256::digest(b"pred").into(),
            target_dbx_sha256: Sha256::digest(b"target").into(),
            dbx_update_sha256: Sha256::digest(b"update").into(),
            ownership: MigrationOwnership::FirmwareUpdateCommitted,
        };
        for tampered in [
            MigrationOwnershipRecord {
                intent_sha256: [0xaa; 32],
                ..valid_record.clone()
            },
            MigrationOwnershipRecord {
                manifest: [0xbb; 32],
                ..valid_record.clone()
            },
            MigrationOwnershipRecord {
                cancel_anchor: [0xcc; 32],
                ..valid_record.clone()
            },
            MigrationOwnershipRecord {
                transition_anchor: [0xdd; 32],
                ..valid_record.clone()
            },
            MigrationOwnershipRecord {
                schema_version: 2,
                ..valid_record
            },
        ] {
            storage
                .publish(MIGRATION_OWNERSHIP, &serde_json::to_vec(&tampered).unwrap())
                .unwrap();
            assert!(ActiveRollout::load(&storage).is_err());
        }
        // Check `active_is_migration_cancellation_only` rejects FirmwareUpdateCommitted & PreUpdateCancelable.
        drop(storage);
        let paths = RolloutPaths {
            lock_dir: work.path().join("lock"),
            active_dir: active_dir.clone(),
            protected: false,
        };
        fs::create_dir(&paths.lock_dir).unwrap();
        for own in [
            MigrationOwnership::PreUpdateCancelable,
            MigrationOwnership::FirmwareUpdateCommitted,
        ] {
            let rec = MigrationOwnershipRecord {
                schema_version: 1,
                intent_sha256: base_active.intent_sha256,
                manifest: base_active.intent.manifest,
                transition_anchor: base_active.rollout.transition_anchor().value,
                cancel_anchor: base_active.rollout.cancel_anchor().value,
                final_anchor: base_active.rollout.final_anchor().value,
                predecessor_dbx_sha256: Sha256::digest(b"pred").into(),
                target_dbx_sha256: Sha256::digest(b"target").into(),
                dbx_update_sha256: Sha256::digest(b"update").into(),
                ownership: own,
            };
            {
                let storage = Storage::acquire(&active_dir).unwrap();
                storage
                    .publish(MIGRATION_OWNERSHIP, &serde_json::to_vec(&rec).unwrap())
                    .unwrap();
            }
            assert!(
                !active_is_migration_cancellation_only(
                    &paths,
                    (base_active.intent_sha256, base_active.intent.manifest),
                )
                .unwrap()
            );
        }
    }

    #[test]
    fn boot_phase_authorization_matrix() {
        // Exact physical G3 genesis vectors (2026-12-14): signed
        // predecessor stub tuple -> sysinit -> ready == live PCR11.
        let previous = UkiTuple {
            values: [
                hex32("a951445432059a9e3f73d96103b88fd9b9445a1d75cf080e059fedac9e0af7a4"),
                hex32("6aaeea42181bedc1aec6edb12e59fdf39f188579710e36fc2a7f399a7797a031"),
                hex32("c3844136db6089314b8821db3a171109d36258c73516215c7147942015ca3df6"),
                hex32("2dd27ad8702a36fe6e01553f0d0cb5e2b0c419eae7792f966728104eb43fe64b"),
            ],
        };
        let live_genesis_runtime = UkiTuple {
            values: [
                previous.values[0],
                previous.values[1],
                hex32("1f51db79e0642580039be8a84907941db3897aa2fb1d6b01fcb9a0138c714f68"),
                previous.values[3],
            ],
        };
        // Genesis: genesis-runtime + closed accepted.
        assert!(predecessor_phase_form(&live_genesis_runtime, &previous, true).is_ok());
        assert!(predecessor_phase_form(&previous.closed(), &previous, true).is_ok());
        // Non-genesis: closed only; genesis-runtime MUST NOT authorize
        // (enrolled boots mask the phase services, preserving closed).
        assert!(predecessor_phase_form(&previous.closed(), &previous, false).is_ok());
        assert!(predecessor_phase_form(&live_genesis_runtime, &previous, false).is_err());
        // Stage admission: raw tuple also accepted (all kinds);
        // wrong-kind runtime form rejected.
        assert!(stage_predecessor_phase(&previous, &previous, true).is_ok());
        assert!(stage_predecessor_phase(&live_genesis_runtime, &previous, true).is_ok());
        assert!(stage_predecessor_phase(&live_genesis_runtime, &previous, false).is_err());
        // Candidate forms: closed only.
        assert!(candidate_phase_form(&previous.closed(), &previous).is_ok());
        assert!(candidate_phase_form(&live_genesis_runtime, &previous).is_err());
        assert!(candidate_phase_form(&previous, &previous).is_err());

        // Negative matrix: wrong PCR4 / PCR7 / PCR12, unknown PCR11,
        // sysinit-only, duplicate sysinit, reversed order, extra extend.
        let mut wrong4 = live_genesis_runtime;
        wrong4.values[0] = [1; 32];
        let mut wrong7 = live_genesis_runtime;
        wrong7.values[1] = [2; 32];
        let mut wrong12 = live_genesis_runtime;
        wrong12.values[3] = [3; 32];
        let sysinit_only = {
            let mut t = previous;
            t.values[2] = hex32("8dae12bf04cf474ae04f026fabceb40c30d5f144bad8da7fe46370414b58a609");
            t
        };
        let duplicate_sysinit = {
            let mut t = sysinit_only;
            t.values[2] = {
                use sha2::Digest as _;
                let cur = t.values[2];
                let d: Hash = Sha256::digest(b"sysinit").into();
                let mut h = Sha256::new();
                h.update(cur);
                h.update(d);
                h.finalize().into()
            };
            t
        };
        let reversed = {
            let mut t = previous;
            for phase in [&b"ready"[..], &b"sysinit"[..]] {
                use sha2::Digest as _;
                let cur = t.values[2];
                let d: Hash = Sha256::digest(phase).into();
                let mut h = Sha256::new();
                h.update(cur);
                h.update(d);
                t.values[2] = h.finalize().into();
            }
            t
        };
        let extra = {
            let mut t = live_genesis_runtime;
            use sha2::Digest as _;
            let cur = t.values[2];
            let d: Hash = Sha256::digest(b"bogus").into();
            let mut h = Sha256::new();
            h.update(cur);
            h.update(d);
            t.values[2] = h.finalize().into();
            t
        };
        for bad in [
            &wrong4,
            &wrong7,
            &wrong12,
            &sysinit_only,
            &duplicate_sysinit,
            &reversed,
            &extra,
        ] {
            assert!(
                predecessor_phase_form(bad, &previous, true).is_err(),
                "bad form accepted: {bad:?}"
            );
            assert!(
                candidate_phase_form(bad, &previous).is_err(),
                "bad candidate form accepted: {bad:?}"
            );
        }
        // Diagnostics name the PCRs and authorized forms.
        let err = predecessor_phase_form(&sysinit_only, &previous, true).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("PCR11") && msg.contains("genesis-runtime") && msg.contains("closed"),
            "{msg}"
        );
    }

    #[test]
    fn credentials_bundle_roundtrip_and_strict_rejection() {
        let files = vec![
            ("b-second.cred".to_owned(), b"second".to_vec()),
            ("a-first.cred".to_owned(), b"first!".to_vec()),
        ];
        let encoded = encode_insyde_credentials_bundle(&files).unwrap();
        assert_eq!(decode_insyde_credentials_bundle(&encoded).unwrap(), files);

        // Truncation and trailing bytes are rejected.
        assert!(decode_insyde_credentials_bundle(&encoded[..encoded.len() - 1]).is_err());
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(decode_insyde_credentials_bundle(&trailing).is_err());
        // Bad magic / empty input are rejected.
        assert!(decode_insyde_credentials_bundle(b"").is_err());
        assert!(decode_insyde_credentials_bundle(b"OMFCRD2\0\0\0\0\0").is_err());
        // Duplicate names and path-like names are rejected on encode.
        assert!(
            encode_insyde_credentials_bundle(&[
                ("dup.cred".to_owned(), b"x".to_vec()),
                ("dup.cred".to_owned(), b"y".to_vec()),
            ])
            .is_err()
        );
        assert!(
            encode_insyde_credentials_bundle(&[("../evil.cred".to_owned(), b"x".to_vec())])
                .is_err()
        );
        assert!(
            encode_insyde_credentials_bundle(&[("a/b.cred".to_owned(), b"x".to_vec())]).is_err()
        );
        // Oversized single file rejected.
        assert!(
            encode_insyde_credentials_bundle(&[(
                "big.cred".to_owned(),
                vec![0u8; crate::boot::prospective::MAX_CREDENTIAL_BYTES + 1]
            )])
            .is_err()
        );
        // Tampered count (claims more records than present) rejected.
        let mut bad_count = encoded.clone();
        bad_count[8] = 9;
        assert!(decode_insyde_credentials_bundle(&bad_count).is_err());
    }

    #[test]
    fn smaller_final_approval_leaves_transition_generation_intact() {
        let dir = tempfile::tempdir().unwrap();
        let publisher = FilesystemCandidatePublisher::new(dir.path(), dir.path()).unwrap();
        let transition = br#"{"old":[4,7,11,12],"candidate":[4,7,11,12]}"#;
        let final_approval = br#"{"old":null,"candidate":[4,7,11,12]}"#;
        let transition = SignedApprovalBundle::encode(transition, b"meta", b"policy").unwrap();
        let final_approval =
            SignedApprovalBundle::encode(final_approval, b"meta", b"policy").unwrap();
        publisher.prepare_approval([1; 32], &transition).unwrap();
        publisher
            .prepare_approval([2; 32], &final_approval)
            .unwrap();
        assert!(
            publisher
                .prepare_approval([1; 32], &final_approval)
                .is_err()
        );
        assert_eq!(publisher.read_approval([1; 32]).unwrap(), Some(transition));
        assert_eq!(
            publisher.read_approval([2; 32]).unwrap(),
            Some(final_approval)
        );
    }

    #[test]
    fn detected_esp_writeback_uncertainty_blocks_a_new_handle() {
        let dir = tempfile::tempdir().unwrap();
        let mut storage = Storage::acquire(dir.path()).unwrap();
        require_no_writeback_fault(&storage).unwrap();
        for error in [rustix::io::Errno::ROFS, rustix::io::Errno::NOSPC] {
            assert!(
                prepare_esp(&mut storage, || Err(temp_publication_error(error.into()))).is_err()
            );
            require_no_writeback_fault(&storage).unwrap();
        }
        assert!(
            prepare_esp(&mut storage, || Err(EspWritebackError(
                "test-esp-sync",
                rustix::io::Errno::IO
            )
            .into()))
            .is_err()
        );
        drop(storage);
        let reopened = Storage::acquire(dir.path()).unwrap();
        assert!(require_no_writeback_fault(&reopened).is_err());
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

    #[test]
    fn streaming_uki_verification_and_quota_bounds_work() {
        let dir = tempfile::tempdir().unwrap();
        let uki_dir = dir.path().join("EFI/Linux");
        let approval_dir = dir.path().join("approval");
        std::fs::create_dir_all(&uki_dir).unwrap();
        std::fs::create_dir_all(&approval_dir).unwrap();
        let publisher = FilesystemCandidatePublisher::new(&uki_dir, &approval_dir).unwrap();

        let large_uki = vec![0x5a; 4 * 1024 * 1024 + 13];
        let large_hash: Hash = Sha256::digest(&large_uki).into();
        publisher.prepare_uki(large_hash, &large_uki).unwrap();
        assert!(publisher.uki_present(large_hash).unwrap());
        // Idempotent re-prepare streams comparison cleanly; conflicting bytes fail.
        publisher.prepare_uki(large_hash, &large_uki).unwrap();
        let mut conflicting = large_uki.clone();
        conflicting[large_uki.len() - 1] ^= 1;
        assert!(
            FilesystemCandidatePublisher::publish_immutable(
                &publisher.uki_dir,
                &uki_dir.join(uki_generation_file(large_hash)),
                &conflicting,
                MAX_FILE_BYTES,
            )
            .is_err()
        );

        // Sparse file exceeding MAX_FILE_BYTES is rejected before allocating or reading.
        let oversized_hash = [0xab; 32];
        let oversized_path = uki_dir.join(uki_generation_file(oversized_hash));
        let oversized = File::create(&oversized_path).unwrap();
        oversized.set_len(MAX_FILE_BYTES as u64 + 1).unwrap();
        assert!(publisher.uki_present(oversized_hash).is_err());

        // Active inventory quota exhaustion fails closed.
        let active_dir = dir.path().join("active");
        std::fs::create_dir_all(&active_dir).unwrap();
        let (storage, intent) = fixture(&active_dir);
        phase(&storage, Phase::Prepared, &intent);
        for i in 0..MAX_ACTIVE_INVENTORY {
            std::fs::write(active_dir.join(format!("extra-{i}")), b"x").unwrap();
        }
        assert!(ActiveRollout::load(&storage).is_err());

        // Aggregate staged directory read budget rejects oversized cumulative reads (SR-04).
        let mut budget = StagedReadBudget::new(1024);
        assert!(budget.charge(600).is_ok());
        assert!(budget.charge(424).is_ok());
        assert!(budget.charge(1).is_err());
    }

    #[test]
    fn predecessor_handoff_acceptance_matrix() {
        let previous = UkiTuple {
            values: [[0x11; 32], [0x22; 32], [0x33; 32], [0; 32]],
        };
        let predecessor = Anchor {
            name: Sha256Name::from_digest([0x44; 32]),
            value: [0x55; 32],
        };
        let bound = [0x66; 32];
        let root = RootBinding {
            uuid: [0x12; 16],
            slot: 3,
            header_sha256: [0x34; 32],
        };
        let mk = |manifest: Hash, anchor: Anchor, tuple: UkiTuple| Handoff {
            schema_version: 1,
            boot_id: [0x77; 16],
            manifest_sha256: manifest,
            root,
            backing_device: "/dev/mapper/omafaze-root".to_owned(),
            unlock_anchor: anchor,
            unlock_tuple: tuple,
            approval_source: BootApprovalSource {
                device: 1,
                directory_inode: 2,
                signer: Sha256Name::from_digest([0x88; 32]),
                policy_ref: [0x99; 32],
            },
        };
        // Genesis fallback: no live handoff (caller enforces
        // missing-file + closed-phase + publication separately).
        assert!(predecessor_handoff_accepted(
            None,
            bound,
            &predecessor,
            &previous,
            true
        ));
        // Missing handoff outside genesis activation: rejected.
        assert!(!predecessor_handoff_accepted(
            None,
            bound,
            &predecessor,
            &previous,
            false
        ));
        // Exact live match.
        assert!(predecessor_handoff_accepted(
            Some(&mk(bound, predecessor, previous)),
            bound,
            &predecessor,
            &previous,
            false,
        ));
        // Wrong bound manifest.
        assert!(!predecessor_handoff_accepted(
            Some(&mk([0x67; 32], predecessor, previous)),
            bound,
            &predecessor,
            &previous,
            false,
        ));
        // Wrong unlock tuple (candidate tuple instead of previous).
        let candidate = UkiTuple {
            values: [[0x21; 32], [0x22; 32], [0x33; 32], [0; 32]],
        };
        assert!(!predecessor_handoff_accepted(
            Some(&mk(bound, predecessor, candidate)),
            bound,
            &predecessor,
            &previous,
            false,
        ));
        // Anchor mismatch AND tuple mismatch.
        let wrong_anchor = Anchor {
            name: predecessor.name,
            value: [0x56; 32],
        };
        assert!(!predecessor_handoff_accepted(
            Some(&mk(bound, wrong_anchor, candidate)),
            bound,
            &predecessor,
            &previous,
            false,
        ));
        // Anchor-name mismatch alone also fails the tuple leg when
        // the tuple is right but anchor value differs and tuple
        // leg is satisfied via tuple equality is required too:
        // (tuple match alone is not sufficient without manifest).
        assert!(!predecessor_handoff_accepted(
            Some(&mk([0x67; 32], predecessor, previous)),
            bound,
            &predecessor,
            &previous,
            false,
        ));
    }

    #[test]
    fn inspect_rollout_idle_partial_and_corrupt_states() {
        let work = tempfile::tempdir().unwrap();
        let lock_dir = work.path().join("lock");
        let active_dir = work.path().join("active");
        fs::create_dir_all(&lock_dir).unwrap();
        fs::create_dir_all(&active_dir).unwrap();
        let paths = RolloutPaths {
            lock_dir: lock_dir.clone(),
            active_dir: active_dir.clone(),
            protected: false,
        };
        // Empty active repository: legitimately idle, no TPM needed.
        let status = inspect_active_rollout_at(&paths, false).unwrap();
        assert_eq!(status.phase, Phase::Idle);
        assert_eq!(status.anchor_position, AnchorPosition::Idle);
        assert!(status.phase_consistent);
        // Handoff check on idle is an explicit error, not a silent pass.
        assert!(inspect_active_rollout_at(&paths, true).is_err());
        // Orphan temporary publication files do not corrupt idle.
        fs::write(active_dir.join(".omafaze-intent.json.tmp"), b"orphan").unwrap();
        let status = inspect_active_rollout_at(&paths, false).unwrap();
        assert_eq!(status.phase, Phase::Idle);
        fs::remove_file(active_dir.join(".omafaze-intent.json.tmp")).unwrap();
        // Partial state (intent without journal) is corruption: the
        // strict load must fail closed, never report idle.
        fs::write(active_dir.join("intent.json"), b"{}").unwrap();
        assert!(inspect_active_rollout_at(&paths, false).is_err());
        // Canonical file without intent/journal is also corruption.
        fs::remove_file(active_dir.join("intent.json")).unwrap();
        fs::write(active_dir.join("authorities.json"), b"{}").unwrap();
        assert!(inspect_active_rollout_at(&paths, false).is_err());
    }

    #[test]
    fn recovery_cancel_fallback_cmdline_and_phase_forms() {
        assert_eq!(
            extract_fallback_uki_entry(
                "root=/dev/mapper/omafaze-root omafaze.unlock=1 omafaze.fallback=omafaze-g4-recovery.efi"
            )
            .unwrap()
            .as_deref(),
            Some("omafaze-g4-recovery.efi")
        );
        assert_eq!(
            extract_fallback_uki_entry(
                "root=/dev/mapper/omafaze-root omafaze.fallback=omarchy-linux.conf"
            )
            .unwrap(),
            None
        );
        assert!(
            extract_fallback_uki_entry("omafaze.fallback=a.efi omafaze.fallback=b.efi").is_err()
        );
        assert!(extract_fallback_uki_entry("omafaze.fallback=../evil.efi").is_err());

        let base = UkiTuple {
            values: [[0x11; 32], [0x22; 32], [0x33; 32], [0; 32]],
        };
        assert!(matches_recovery_runtime_forms(&base.closed(), &base));
        assert!(matches_recovery_runtime_forms(
            &base.genesis_runtime(),
            &base
        ));
        assert!(matches_recovery_runtime_forms(
            &base.genesis_sysinit(),
            &base
        ));
        assert!(!matches_recovery_runtime_forms(&base, &base));
        let mut wrong_pcr4 = base.genesis_sysinit();
        wrong_pcr4.values[0][0] ^= 1;
        assert!(!matches_recovery_runtime_forms(&wrong_pcr4, &base));
    }

    #[test]
    fn migration_efivars_attr_and_symlink_classification_controls() {
        let dir = tempfile::tempdir().unwrap();
        let pk = b"pk-esl".to_vec();
        let kek = b"kek-esl".to_vec();
        let db = b"db-esl".to_vec();
        let pred_dbx = b"pred-dbx-esl".to_vec();
        let target_dbx = b"pred-dbx-eslnew-entry".to_vec();

        let write_efivar = |name: &str, guid: &str, attr: u32, payload: &[u8]| {
            let mut raw = attr.to_le_bytes().to_vec();
            raw.extend_from_slice(payload);
            fs::write(dir.path().join(format!("{name}-{guid}")), raw).unwrap();
        };
        let reset_baseline = |dbx_state: Option<(u32, &[u8])>| {
            for entry in fs::read_dir(dir.path()).unwrap() {
                fs::remove_file(entry.unwrap().path()).unwrap();
            }
            write_efivar("SecureBoot", EFI_GLOBAL_VARIABLE, 0x06, &[1]);
            write_efivar("SetupMode", EFI_GLOBAL_VARIABLE, 0x06, &[0]);
            write_efivar("PK", EFI_GLOBAL_VARIABLE, 0x27, &pk);
            write_efivar("KEK", EFI_GLOBAL_VARIABLE, 0x27, &kek);
            write_efivar("db", EFI_IMAGE_SECURITY_DATABASE, 0x27, &db);
            if let Some((attr, bytes)) = dbx_state {
                write_efivar("dbx", EFI_IMAGE_SECURITY_DATABASE, attr, bytes);
            }
        };

        // Populated predecessor dbx (0x06 SecureBoot/SetupMode, 0x27 PK/KEK/db/dbx) -> Predecessor.
        reset_baseline(Some((0x27, &pred_dbx)));
        assert_eq!(
            read_live_dbx_baseline_values_in(dir.path(), &pk, &kek, &db, &pred_dbx, &target_dbx)
                .unwrap(),
            DbxBaselinePosition::Predecessor
        );

        // Absent predecessor dbx when expected empty -> Predecessor; 0x07 SecureBoot also allowed.
        reset_baseline(None);
        write_efivar("SecureBoot", EFI_GLOBAL_VARIABLE, 0x07, &[1]);
        assert_eq!(
            read_live_dbx_baseline_values_in(dir.path(), &pk, &kek, &db, &[], &target_dbx).unwrap(),
            DbxBaselinePosition::Predecessor
        );

        // Existing zero-length dbx when absent expected -> Unexpected.
        reset_baseline(Some((0x27, &[])));
        assert_eq!(
            read_live_dbx_baseline_values_in(dir.path(), &pk, &kek, &db, &[], &target_dbx).unwrap(),
            DbxBaselinePosition::Unexpected
        );

        // Target active -> Target.
        reset_baseline(Some((0x27, &target_dbx)));
        assert_eq!(
            read_live_dbx_baseline_values_in(dir.path(), &pk, &kek, &db, &pred_dbx, &target_dbx)
                .unwrap(),
            DbxBaselinePosition::Target
        );

        // Appended extra bytes, wrong order, third value, or wrong attr (0x07) -> Unexpected.
        let mut extended = target_dbx.clone();
        extended.extend_from_slice(b"extra");
        for bad in [
            (0x27u32, extended.as_slice()),
            (0x27u32, b"new-entrypred-dbx-esl"),
            (0x27u32, b"third-db"),
            (0x07u32, pred_dbx.as_slice()),
        ] {
            reset_baseline(Some(bad));
            assert_eq!(
                read_live_dbx_baseline_values_in(
                    dir.path(),
                    &pk,
                    &kek,
                    &db,
                    &pred_dbx,
                    &target_dbx
                )
                .unwrap(),
                DbxBaselinePosition::Unexpected
            );
        }

        // Symlinked dbx fails closed (O_NOFOLLOW).
        reset_baseline(None);
        let target_file = dir.path().join("fake-dbx");
        fs::write(
            &target_file,
            [0x27u32.to_le_bytes().as_slice(), &pred_dbx].concat(),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            &target_file,
            dir.path()
                .join(format!("dbx-{EFI_IMAGE_SECURITY_DATABASE}")),
        )
        .unwrap();
        assert!(
            read_live_dbx_baseline_values_in(dir.path(), &pk, &kek, &db, &pred_dbx, &target_dbx)
                .is_err()
        );

        // Drifted KEK, forged PK attrs (0x07 instead of 0x27), SetupMode=1, SecureBoot=0 -> Err.
        reset_baseline(Some((0x27, &pred_dbx)));
        write_efivar("KEK", EFI_GLOBAL_VARIABLE, 0x27, b"other-kek");
        assert!(
            read_live_dbx_baseline_values_in(dir.path(), &pk, &kek, &db, &pred_dbx, &target_dbx)
                .is_err()
        );
        reset_baseline(Some((0x27, &pred_dbx)));
        write_efivar("PK", EFI_GLOBAL_VARIABLE, 0x07, &pk);
        assert!(
            read_live_dbx_baseline_values_in(dir.path(), &pk, &kek, &db, &pred_dbx, &target_dbx)
                .is_err()
        );
        reset_baseline(Some((0x27, &pred_dbx)));
        write_efivar("SetupMode", EFI_GLOBAL_VARIABLE, 0x06, &[1]);
        assert!(
            read_live_dbx_baseline_values_in(dir.path(), &pk, &kek, &db, &pred_dbx, &target_dbx)
                .is_err()
        );
        reset_baseline(Some((0x27, &pred_dbx)));
        write_efivar("SecureBoot", EFI_GLOBAL_VARIABLE, 0x27, &[1]);
        assert!(
            read_live_dbx_baseline_values_in(dir.path(), &pk, &kek, &db, &pred_dbx, &target_dbx)
                .is_err()
        );
    }

    #[test]
    fn write_authenticated_efivar_append_formats_attributes_and_enforces_efivarfs_gate() {
        let dir = tempfile::tempdir().unwrap();
        let update_blob = b"authenticated-update-payload-bytes";
        assert!(
            write_authenticated_efivar_append_in(
                dir.path(),
                "dbx",
                EFI_IMAGE_SECURITY_DATABASE,
                0x67,
                update_blob,
                true,
            )
            .is_err()
        );
        write_authenticated_efivar_append_in(
            dir.path(),
            "dbx",
            EFI_IMAGE_SECURITY_DATABASE,
            0x67,
            update_blob,
            false,
        )
        .unwrap();
        let written = fs::read(
            dir.path()
                .join(format!("dbx-{EFI_IMAGE_SECURITY_DATABASE}")),
        )
        .unwrap();
        assert_eq!(&written[..4], &0x67u32.to_le_bytes());
        assert_eq!(&written[4..], update_blob);

        // Symlinked target is refused without overwriting target file.
        let outside = dir.path().join("outside");
        fs::write(&outside, b"keep-me").unwrap();
        fs::remove_file(
            dir.path()
                .join(format!("dbx-{EFI_IMAGE_SECURITY_DATABASE}")),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            &outside,
            dir.path()
                .join(format!("dbx-{EFI_IMAGE_SECURITY_DATABASE}")),
        )
        .unwrap();
        assert!(
            write_authenticated_efivar_append_in(
                dir.path(),
                "dbx",
                EFI_IMAGE_SECURITY_DATABASE,
                0x67,
                update_blob,
                false,
            )
            .is_err()
        );
        assert_eq!(fs::read(&outside).unwrap(), b"keep-me");
    }

    #[test]
    fn recovery_auth_digest_and_intent_nonce_domain_separation() {
        let auth_json = br#"{"schema_version":1,"mode":"transition_unexpected_baseline"}"#;
        let auth_nonce = [0x42; 32];
        let digest = detached_recovery_auth_digest(auth_json);
        let nonce = recovery_intent_nonce(auth_json, auth_nonce);
        assert_ne!(digest, nonce);
        assert_ne!(
            digest,
            detached_recovery_auth_digest(
                br#"{"schema_version":1,"mode":"transition_firmware_rejected"}"#
            )
        );
        let mut flipped_nonce = auth_nonce;
        flipped_nonce[0] ^= 1;
        assert_ne!(nonce, recovery_intent_nonce(auth_json, flipped_nonce));
        let mut flipped_json = auth_json.to_vec();
        flipped_json[0] ^= 1;
        assert_ne!(nonce, recovery_intent_nonce(&flipped_json, auth_nonce));
    }

    #[test]
    fn recovery_baseline_hashes_reject_every_substituted_field() {
        let loader = b"loader-pe".to_vec();
        let pk = b"pk-esl".to_vec();
        let kek = b"kek-esl".to_vec();
        let db = b"db-esl".to_vec();
        let dbx = b"dbx-esl".to_vec();
        let auth = b"auth-esl".to_vec();
        let binding = TrustedBaselineBinding {
            profile: FirmwareProfile::OvmfSystemdStubV1,
            loader_sha256: sha256_hash(&loader),
            pk_esl_sha256: sha256_hash(&pk),
            kek_esl_sha256: sha256_hash(&kek),
            db_esl_sha256: sha256_hash(&db),
            dbx_esl_sha256: sha256_hash(&dbx),
            authority_esl_sha256: sha256_hash(&auth),
            credentials_bundle_sha256: None,
        };
        assert!(
            verify_recovery_baseline_hashes(
                &binding,
                FirmwareProfile::OvmfSystemdStubV1,
                &loader,
                &pk,
                &kek,
                &db,
                &dbx,
                &auth,
                None,
            )
            .is_ok()
        );
        assert!(
            verify_recovery_baseline_hashes(
                &binding,
                FirmwareProfile::InsydeSystemdStubV1,
                &loader,
                &pk,
                &kek,
                &db,
                &dbx,
                &auth,
                None,
            )
            .is_err()
        );
        assert!(
            verify_recovery_baseline_hashes(
                &binding,
                FirmwareProfile::OvmfSystemdStubV1,
                b"other-loader",
                &pk,
                &kek,
                &db,
                &dbx,
                &auth,
                None,
            )
            .is_err()
        );
        assert!(
            verify_recovery_baseline_hashes(
                &binding,
                FirmwareProfile::OvmfSystemdStubV1,
                &loader,
                b"other-pk",
                &kek,
                &db,
                &dbx,
                &auth,
                None,
            )
            .is_err()
        );
        assert!(
            verify_recovery_baseline_hashes(
                &binding,
                FirmwareProfile::OvmfSystemdStubV1,
                &loader,
                &pk,
                b"other-kek",
                &db,
                &dbx,
                &auth,
                None,
            )
            .is_err()
        );
        assert!(
            verify_recovery_baseline_hashes(
                &binding,
                FirmwareProfile::OvmfSystemdStubV1,
                &loader,
                &pk,
                &kek,
                b"other-db",
                &dbx,
                &auth,
                None,
            )
            .is_err()
        );
        assert!(
            verify_recovery_baseline_hashes(
                &binding,
                FirmwareProfile::OvmfSystemdStubV1,
                &loader,
                &pk,
                &kek,
                &db,
                b"other-dbx",
                &auth,
                None,
            )
            .is_err()
        );
        assert!(
            verify_recovery_baseline_hashes(
                &binding,
                FirmwareProfile::OvmfSystemdStubV1,
                &loader,
                &pk,
                &kek,
                &db,
                &dbx,
                b"other-auth",
                None,
            )
            .is_err()
        );
        let extra_creds = vec![("a.cred".to_owned(), b"cred".to_vec())];
        assert!(
            verify_recovery_baseline_hashes(
                &binding,
                FirmwareProfile::OvmfSystemdStubV1,
                &loader,
                &pk,
                &kek,
                &db,
                &dbx,
                &auth,
                Some(&extra_creds),
            )
            .is_err()
        );
    }

    #[test]
    fn recovery_live_efivars_and_issuer_snapshot_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let pk = b"pk-esl".to_vec();
        let kek = b"kek-esl".to_vec();
        let db = b"db-esl".to_vec();
        let dbx = b"dbx-esl".to_vec();
        let write_efivar = |name: &str, guid: &str, attr: u32, payload: &[u8]| {
            let mut raw = attr.to_le_bytes().to_vec();
            raw.extend_from_slice(payload);
            fs::write(dir.path().join(format!("{name}-{guid}")), raw).unwrap();
        };
        let reset = |dbx_val: Option<&[u8]>| {
            for e in fs::read_dir(dir.path()).unwrap() {
                fs::remove_file(e.unwrap().path()).unwrap();
            }
            write_efivar("SecureBoot", EFI_GLOBAL_VARIABLE, 0x06, &[1]);
            write_efivar("SetupMode", EFI_GLOBAL_VARIABLE, 0x06, &[0]);
            write_efivar("PK", EFI_GLOBAL_VARIABLE, 0x27, &pk);
            write_efivar("KEK", EFI_GLOBAL_VARIABLE, 0x27, &kek);
            write_efivar("db", EFI_IMAGE_SECURITY_DATABASE, 0x27, &db);
            if let Some(d) = dbx_val {
                write_efivar("dbx", EFI_IMAGE_SECURITY_DATABASE, 0x27, d);
            }
        };

        reset(None);
        assert!(verify_recovery_live_efivars_in(dir.path(), &pk, &kek, &db, b"").is_ok());
        assert!(verify_recovery_live_efivars_in(dir.path(), &pk, &kek, &db, &dbx).is_err());

        reset(Some(&dbx));
        assert!(verify_recovery_live_efivars_in(dir.path(), &pk, &kek, &db, &dbx).is_ok());
        assert!(verify_recovery_live_efivars_in(dir.path(), &pk, &kek, &db, b"other").is_err());
        assert!(verify_recovery_live_efivars_in(dir.path(), &pk, &kek, &db, b"").is_err());

        // Rollout + IssuerLedgerSnapshot checks
        let anchor_name = Sha256Name::from_digest([0x10; 32]);
        let witness_name = Sha256Name::from_digest([0x20; 32]);
        let pred_anchor = Anchor {
            name: anchor_name,
            value: [0x11; 32],
        };
        let pred_witness = Anchor {
            name: witness_name,
            value: [0x22; 32],
        };
        let tuple = UkiTuple {
            values: [[0x31; 32], [0x32; 32], [0x33; 32], [0x34; 32]],
        };
        let cand_tuple = UkiTuple {
            values: [[0x41; 32], [0x42; 32], [0x43; 32], [0x44; 32]],
        };
        let rollout = Rollout::new(
            pred_anchor,
            [0x55; 32],
            [0x66; 32],
            tuple,
            cand_tuple,
            [0x77; 16],
        )
        .unwrap();
        let intent_sha256 = [0x88; 32];
        let auth = RecoveryAuthorization {
            schema_version: RECOVERY_AUTH_SCHEMA_VERSION,
            mode: RecoveryMode::IdleUnexpectedBaseline,
            nv_index: 0x0150_0141,
            nv_auth_policy: [0x01; 32],
            anchor_name,
            witness_index: 0x0150_0142,
            witness_auth_policy: [0x02; 32],
            witness_name,
            approval_signer: Sha256Name::from_digest([0x03; 32]),
            writer_signer: Sha256Name::from_digest([0x04; 32]),
            unseal_policy_ref: disposable_unseal_policy_ref(),
            root: RootBinding {
                uuid: [0x05; 16],
                slot: 1,
                header_sha256: [0x06; 32],
            },
            header_bytes: 16 * 1024 * 1024,
            predecessor_generation: 4,
            predecessor_anchor: pred_anchor.value,
            predecessor_witness: pred_witness.value,
            ledger_enrollment: [0x07; 32],
            failed_transaction: None,
            recovery_uki_sha256: [0x08; 32],
            recovery_base_tuple: tuple,
            recovery_runtime_tuple: tuple.genesis_runtime(),
            baseline: TrustedBaselineBinding {
                profile: FirmwareProfile::OvmfSystemdStubV1,
                loader_sha256: [0x09; 32],
                pk_esl_sha256: [0x0a; 32],
                kek_esl_sha256: [0x0b; 32],
                db_esl_sha256: [0x0c; 32],
                dbx_esl_sha256: [0x0d; 32],
                authority_esl_sha256: [0x0e; 32],
                credentials_bundle_sha256: None,
            },
            candidate_manifest: [0x0f; 32],
            candidate_tuple: cand_tuple,
            publication_boot: [0x77; 16],
            nonce: [0x99; 32],
        };
        let mut snap = IssuerLedgerSnapshot {
            generation: 4,
            anchor: pred_anchor,
            witness: pred_witness,
            enrollment_fingerprint: [0x07; 32],
            witness_index: 0x0150_0142,
            witness_auth_policy: [0x02; 32],
            witness_name,
            nv_debits: 10,
            nv_budget_cap: DEFAULT_ISSUER_WRITE_BUDGET,
            retry_origin_witness: None,
        };
        assert!(
            verify_issuer_snapshot_for_recovery(
                &auth,
                intent_sha256,
                pred_anchor,
                &rollout,
                true,
                &snap,
            )
            .is_ok()
        );
        // Budget exhaustion (< 4 debits remaining for 2-step recovery) fails stage
        snap.nv_debits = 197;
        assert!(
            verify_issuer_snapshot_for_recovery(
                &auth,
                intent_sha256,
                pred_anchor,
                &rollout,
                true,
                &snap,
            )
            .is_err()
        );
        // Rotated budget cap admits recovery past 196 and still enforces the new ceiling
        snap.nv_budget_cap = 400;
        assert!(
            verify_issuer_snapshot_for_recovery(
                &auth,
                intent_sha256,
                pred_anchor,
                &rollout,
                true,
                &snap,
            )
            .is_ok()
        );
        snap.nv_debits = 397;
        assert!(
            verify_issuer_snapshot_for_recovery(
                &auth,
                intent_sha256,
                pred_anchor,
                &rollout,
                true,
                &snap,
            )
            .is_err()
        );
        snap.nv_budget_cap = DEFAULT_ISSUER_WRITE_BUDGET;
        // Retry origin accepted after ResetForRetry only when matching intent+origin
        snap.nv_debits = 12;
        snap.witness.value = [0xab; 32];
        assert!(
            verify_issuer_snapshot_for_recovery(
                &auth,
                intent_sha256,
                pred_anchor,
                &rollout,
                false,
                &snap,
            )
            .is_err()
        );
        snap.retry_origin_witness = Some((intent_sha256, pred_witness.value, snap.witness.value));
        assert!(
            verify_issuer_snapshot_for_recovery(
                &auth,
                intent_sha256,
                pred_anchor,
                &rollout,
                false,
                &snap,
            )
            .is_ok()
        );
        // Initial stage still refuses retry_origin drift
        assert!(
            verify_issuer_snapshot_for_recovery(
                &auth,
                intent_sha256,
                pred_anchor,
                &rollout,
                true,
                &snap,
            )
            .is_err()
        );
        // Wrong generation fails
        snap.retry_origin_witness = None;
        snap.witness = pred_witness;
        snap.generation = 5;
        assert!(
            verify_issuer_snapshot_for_recovery(
                &auth,
                intent_sha256,
                pred_anchor,
                &rollout,
                false,
                &snap,
            )
            .is_err()
        );
    }

    #[test]
    fn recovery_profile_domain_separation() {
        let authorities = |unseal_policy_ref| RolloutAuthorities {
            schema_version: 1,
            approval_signer: Sha256Name::from_digest([0x01; 32]),
            unseal_policy_ref,
            anchor_policy: AnchorPolicy {
                writer_signer: Sha256Name::from_digest([0x02; 32]),
                delete_signer: Sha256Name::from_digest([0x03; 32]),
                genesis_ref: [0x04; 32],
                write_policy_ref: [0x05; 32],
                grant_ref: [0x06; 32],
                delete_ref: [0x07; 32],
            },
            header_bytes: 16 * 1024 * 1024,
        };
        let baseline = |profile| TargetBaseline {
            schema_version: 1,
            profile,
        };
        assert_eq!(
            recovery_profile_for(
                &authorities(disposable_unseal_policy_ref()),
                &baseline(FirmwareProfile::OvmfSystemdStubV1),
            )
            .unwrap(),
            RecoveryProfile::DisposableOvmf
        );
        assert_eq!(
            recovery_profile_for(
                &authorities(canonical_unseal_policy_ref()),
                &baseline(FirmwareProfile::InsydeSystemdStubV1),
            )
            .unwrap(),
            RecoveryProfile::PhysicalInsyde
        );
        for (auth, base) in [
            (
                authorities(disposable_unseal_policy_ref()),
                baseline(FirmwareProfile::InsydeSystemdStubV1),
            ),
            (
                authorities(canonical_unseal_policy_ref()),
                baseline(FirmwareProfile::OvmfSystemdStubV1),
            ),
            (
                authorities([0u8; 32]),
                baseline(FirmwareProfile::OvmfSystemdStubV1),
            ),
        ] {
            assert!(recovery_profile_for(&auth, &base).is_err());
        }
    }

    #[test]
    fn physical_insyde_recovery_execution_enabled_for_canonical_profile() {
        const { assert!(PHYSICAL_INSYDE_RECOVERY_EXECUTION_ENABLED) }
        let authorities = RolloutAuthorities {
            schema_version: 1,
            approval_signer: Sha256Name::from_digest([0x01; 32]),
            unseal_policy_ref: canonical_unseal_policy_ref(),
            anchor_policy: AnchorPolicy {
                writer_signer: Sha256Name::from_digest([0x02; 32]),
                delete_signer: Sha256Name::from_digest([0x03; 32]),
                genesis_ref: [0x04; 32],
                write_policy_ref: [0x05; 32],
                grant_ref: [0x06; 32],
                delete_ref: [0x07; 32],
            },
            header_bytes: 16 * 1024 * 1024,
        };
        let baseline = TargetBaseline {
            schema_version: 1,
            profile: FirmwareProfile::InsydeSystemdStubV1,
        };
        // The flag now enables protected physical execution, but every
        // other gate still applies: outside a production-exclusive build
        // (or off the exact DMI identity) protected execution must
        // refuse; inside both, it is admitted. Unprotected fixture paths
        // remain exercisable in production builds. Domain pairing stays
        // exact: the disposable domain under an Insyde baseline (and
        // vice versa) never reaches execution.
        let protected_result = require_recovery_execution(true, &authorities, &baseline);
        if physical_insyde_recovery_compiled() && insyde_dmi_trusted() {
            assert!(protected_result.is_ok());
        } else {
            assert!(protected_result.is_err());
        }
        let disposable_authorities = RolloutAuthorities {
            unseal_policy_ref: disposable_unseal_policy_ref(),
            ..authorities.clone()
        };
        assert!(require_recovery_execution(true, &disposable_authorities, &baseline).is_err());
        assert!(require_recovery_execution(false, &disposable_authorities, &baseline).is_err());
    }

    #[test]
    fn recovery_live_efivars_spec_guid_and_disagreement() {
        let dir = tempfile::tempdir().unwrap();
        let bogus_aa4d = "8be4df61-93ca-11d2-aa4d-00a0c95c7b0d";
        let pk = b"pk-esl".to_vec();
        let kek = b"kek-esl".to_vec();
        let db = b"db-esl".to_vec();
        let write_efivar = |name: &str, guid: &str, attr: u32, payload: &[u8]| {
            let mut raw = attr.to_le_bytes().to_vec();
            raw.extend_from_slice(payload);
            fs::write(dir.path().join(format!("{name}-{guid}")), raw).unwrap();
        };
        // Bogus aa4d GUID alone must fail closed.
        write_efivar("SecureBoot", bogus_aa4d, 0x06, &[1]);
        write_efivar("SetupMode", bogus_aa4d, 0x06, &[0]);
        write_efivar("PK", bogus_aa4d, 0x27, &pk);
        write_efivar("KEK", bogus_aa4d, 0x27, &kek);
        write_efivar("db", EFI_IMAGE_SECURITY_DATABASE, 0x27, &db);
        assert!(verify_recovery_live_efivars_in(dir.path(), &pk, &kek, &db, b"").is_err());
        // Spec GUID succeeds even if bogus aa4d disagrees.
        write_efivar("SecureBoot", EFI_GLOBAL_VARIABLE, 0x06, &[1]);
        write_efivar("SetupMode", EFI_GLOBAL_VARIABLE, 0x06, &[0]);
        write_efivar("PK", EFI_GLOBAL_VARIABLE, 0x27, &pk);
        write_efivar("KEK", EFI_GLOBAL_VARIABLE, 0x27, &kek);
        write_efivar("PK", bogus_aa4d, 0x27, b"other-pk");
        assert!(verify_recovery_live_efivars_in(dir.path(), &pk, &kek, &db, b"").is_ok());
        // Disagreeing case-variant spec GUID copy must fail closed.
        let spec_upper = EFI_GLOBAL_VARIABLE.to_ascii_uppercase();
        write_efivar("PK", &spec_upper, 0x27, b"other-pk");
        assert!(verify_recovery_live_efivars_in(dir.path(), &pk, &kek, &db, b"").is_err());
        // Agreeing case-variant spec GUID copy is accepted.
        write_efivar("PK", &spec_upper, 0x27, &pk);
        assert!(verify_recovery_live_efivars_in(dir.path(), &pk, &kek, &db, b"").is_ok());
        // Case-variant security-DB GUID for db/dbx: uppercase alone accepted,
        // disagreeing duplicate fails closed, unknown GUID ignored.
        let db_dir = tempfile::tempdir().unwrap();
        let db_upper = EFI_IMAGE_SECURITY_DATABASE.to_ascii_uppercase();
        let write_to = |root: &Path, name: &str, guid: &str, attr: u32, payload: &[u8]| {
            let mut raw = attr.to_le_bytes().to_vec();
            raw.extend_from_slice(payload);
            fs::write(root.join(format!("{name}-{guid}")), raw).unwrap();
        };
        write_to(db_dir.path(), "SecureBoot", EFI_GLOBAL_VARIABLE, 0x06, &[1]);
        write_to(db_dir.path(), "SetupMode", EFI_GLOBAL_VARIABLE, 0x06, &[0]);
        write_to(db_dir.path(), "PK", EFI_GLOBAL_VARIABLE, 0x27, &pk);
        write_to(db_dir.path(), "KEK", EFI_GLOBAL_VARIABLE, 0x27, &kek);
        write_to(db_dir.path(), "db", &db_upper, 0x27, &db);
        write_to(
            db_dir.path(),
            "db",
            "11111111-2222-3333-4444-555555555555",
            0x27,
            b"junk",
        );
        write_to(db_dir.path(), "dbx", &db_upper, 0x27, b"dbx1");
        assert!(verify_recovery_live_efivars_in(db_dir.path(), &pk, &kek, &db, b"dbx1").is_ok());
        write_to(
            db_dir.path(),
            "dbx",
            EFI_IMAGE_SECURITY_DATABASE,
            0x27,
            b"dbx2",
        );
        assert!(verify_recovery_live_efivars_in(db_dir.path(), &pk, &kek, &db, b"dbx1").is_err());
        write_to(
            db_dir.path(),
            "dbx",
            EFI_IMAGE_SECURITY_DATABASE,
            0x27,
            b"dbx1",
        );
        write_to(
            db_dir.path(),
            "db",
            EFI_IMAGE_SECURITY_DATABASE,
            0x27,
            b"other-db",
        );
        assert!(verify_recovery_live_efivars_in(db_dir.path(), &pk, &kek, &db, b"dbx1").is_err());
    }

    #[test]
    fn recovery_build_domain_matches_feature_gate() {
        let compiled = disposable_migration_execution_compiled();
        assert_eq!(
            compiled,
            cfg!(all(
                feature = "disposable-issuer",
                not(feature = "production-issuer")
            ))
        );
    }
}
