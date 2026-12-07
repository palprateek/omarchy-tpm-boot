//! Protected rollout coordinator executable. Keep separate from the signed
//! UKI initramfs helper so staging, ESP publication, and NV writes stay out
//! of the early-unlock boundary.

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use omafaze_disk::{
    boot::approval::{MAX_APPROVAL_METADATA, MAX_TPM_BLOB},
    tpm::native::{NativeTpm, writer::StreamGrantAuthority},
    transaction::{
        storage::MAX_FILE_BYTES,
        tuple_repository::{
            FilesystemCandidatePublisher, Intent, RolloutAuthorities, RolloutPaths,
            RolloutStepOutcome, StagedRolloutInputs, clear_completed_rollout,
            execute_active_rollout, stage_rollout,
        },
    },
};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{fs::FileTypeExt, net::UnixStream},
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(
    version,
    about = "Protected tuple-rollout coordinator and close-gated TPM writer"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Stage a complete, signed rollout transaction inside the active repository.
    Stage {
        #[arg(long)]
        bundle_dir: PathBuf,
        #[arg(long)]
        lock_dir: Option<PathBuf>,
        #[arg(long)]
        active_dir: Option<PathBuf>,
        #[arg(long)]
        unprivileged: bool,
        #[arg(long, default_value = "device:/dev/tpmrm0")]
        tcti: String,
    },

    /// Reconcile and advance the active rollout under the global transaction lock.
    Reconcile {
        #[arg(long)]
        grant_device: PathBuf,
        #[arg(long)]
        esp_uki: PathBuf,
        #[arg(long)]
        esp_approval_dir: PathBuf,
        #[arg(long)]
        lock_dir: Option<PathBuf>,
        #[arg(long)]
        active_dir: Option<PathBuf>,
        #[arg(long)]
        unprivileged: bool,
        #[arg(long)]
        grant_ttl: Option<i32>,
        #[arg(long, default_value = "device:/dev/tpmrm0")]
        tcti: String,
    },

    /// Clear a verified Complete rollout from the active repository.
    ClearComplete {
        #[arg(long)]
        lock_dir: Option<PathBuf>,
        #[arg(long)]
        active_dir: Option<PathBuf>,
        #[arg(long)]
        unprivileged: bool,
        #[arg(long, default_value = "device:/dev/tpmrm0")]
        tcti: String,
    },
}

enum GrantTransport {
    Stream(UnixStream),
    Device(File),
}

impl Read for GrantTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Stream(stream) => stream.read(buf),
            Self::Device(file) => file.read(buf),
        }
    }
}

impl Write for GrantTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stream(stream) => stream.write(buf),
            Self::Device(file) => file.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Stream(stream) => stream.flush(),
            Self::Device(file) => file.flush(),
        }
    }
}

fn open_grant_transport(path: &Path) -> Result<GrantTransport> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("Inspecting writer grant transport {}", path.display()))?;
    if meta.file_type().is_socket() {
        Ok(GrantTransport::Stream(UnixStream::connect(path)?))
    } else if meta.file_type().is_char_device() || meta.file_type().is_fifo() {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        Ok(GrantTransport::Device(file))
    } else {
        anyhow::bail!("Unsupported writer grant transport: {}", path.display());
    }
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)
        .with_context(|| format!("Opening {}", path.display()))?
        .take(limit as u64 + 1)
        .read_to_end(&mut data)?;
    ensure!(
        data.len() <= limit,
        "{} exceeds {limit} bytes",
        path.display()
    );
    Ok(data)
}

fn resolve_paths(
    lock_dir: Option<PathBuf>,
    active_dir: Option<PathBuf>,
    unprivileged: bool,
) -> RolloutPaths {
    let defaults = RolloutPaths::default();
    RolloutPaths {
        lock_dir: lock_dir.unwrap_or(defaults.lock_dir),
        active_dir: active_dir.unwrap_or(defaults.active_dir),
        protected: !unprivileged,
    }
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Stage {
            bundle_dir,
            lock_dir,
            active_dir,
            unprivileged,
            tcti,
        } => {
            let paths = resolve_paths(lock_dir, active_dir, unprivileged);
            let mut tpm = NativeTpm::connect_tcti(&tcti)?;
            let intent: Intent = serde_json::from_slice(&read_bounded(
                &bundle_dir.join("intent.json"),
                MAX_APPROVAL_METADATA,
            )?)?;
            let authorities: RolloutAuthorities = serde_json::from_slice(&read_bounded(
                &bundle_dir.join("authorities.json"),
                MAX_APPROVAL_METADATA,
            )?)?;
            let approval_signer_pub =
                read_bounded(&bundle_dir.join("approval-signer.pub"), MAX_TPM_BLOB)?;
            let writer_signer_pub =
                read_bounded(&bundle_dir.join("writer-signer.pub"), MAX_TPM_BLOB)?;
            let candidate_uki = read_bounded(&bundle_dir.join("candidate.efi"), MAX_FILE_BYTES)?;
            let transition_approval_json = read_bounded(
                &bundle_dir.join("transition-approval.json"),
                MAX_APPROVAL_METADATA,
            )?;
            let transition_metadata_sig =
                read_bounded(&bundle_dir.join("transition-metadata.sig"), MAX_TPM_BLOB)?;
            let transition_policy_sig =
                read_bounded(&bundle_dir.join("transition-policy.sig"), MAX_TPM_BLOB)?;
            let transition_write_sig =
                read_bounded(&bundle_dir.join("transition-write.sig"), MAX_TPM_BLOB)?;
            let final_approval_json = read_bounded(
                &bundle_dir.join("final-approval.json"),
                MAX_APPROVAL_METADATA,
            )?;
            let final_metadata_sig =
                read_bounded(&bundle_dir.join("final-metadata.sig"), MAX_TPM_BLOB)?;
            let final_policy_sig =
                read_bounded(&bundle_dir.join("final-policy.sig"), MAX_TPM_BLOB)?;
            let final_write_sig = read_bounded(&bundle_dir.join("final-write.sig"), MAX_TPM_BLOB)?;

            stage_rollout(
                &paths,
                &mut tpm,
                &StagedRolloutInputs {
                    intent: &intent,
                    authorities: &authorities,
                    approval_signer_pub: &approval_signer_pub,
                    writer_signer_pub: &writer_signer_pub,
                    candidate_uki: &candidate_uki,
                    transition_approval_json: &transition_approval_json,
                    transition_metadata_sig: &transition_metadata_sig,
                    transition_policy_sig: &transition_policy_sig,
                    transition_write_sig: &transition_write_sig,
                    final_approval_json: &final_approval_json,
                    final_metadata_sig: &final_metadata_sig,
                    final_policy_sig: &final_policy_sig,
                    final_write_sig: &final_write_sig,
                },
            )?;
            println!("STAGED");
        }
        Command::Reconcile {
            grant_device,
            esp_uki,
            esp_approval_dir,
            lock_dir,
            active_dir,
            unprivileged,
            grant_ttl,
            tcti,
        } => {
            let paths = resolve_paths(lock_dir, active_dir, unprivileged);
            let mut tpm = NativeTpm::connect_tcti(&tcti)?;
            let mut authority = StreamGrantAuthority::new(open_grant_transport(&grant_device)?);
            let mut publisher = FilesystemCandidatePublisher::new(esp_uki, esp_approval_dir);
            let outcome = execute_active_rollout(
                &paths,
                &mut tpm,
                &mut authority,
                &mut publisher,
                grant_ttl,
            )?;
            match outcome {
                RolloutStepOutcome::AwaitingCandidateBoot => println!("AWAITING_CANDIDATE_BOOT"),
                RolloutStepOutcome::Complete => println!("COMPLETE"),
            }
        }
        Command::ClearComplete {
            lock_dir,
            active_dir,
            unprivileged,
            tcti,
        } => {
            let paths = resolve_paths(lock_dir, active_dir, unprivileged);
            let mut tpm = NativeTpm::connect_tcti(&tcti)?;
            clear_completed_rollout(&paths, &mut tpm)?;
            println!("CLEARED");
        }
    }
    Ok(())
}
