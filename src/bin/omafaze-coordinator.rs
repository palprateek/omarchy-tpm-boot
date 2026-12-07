//! Disposable-guest rollout coordinator. Keep staging, ESP publication,
//! and NV writes out of the normal signed UKI build.

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use omafaze_disk::{
    boot::approval::{MAX_APPROVAL_METADATA, MAX_TPM_BLOB},
    tpm::native::{
        NativeTpm,
        writer::{StreamGrantAuthority, WriterGrant, WriterGrantAuthority, WriterGrantRequest},
    },
    transaction::{
        storage::MAX_FILE_BYTES,
        tuple_repository::{
            FilesystemCandidatePublisher, Intent, RolloutAuthorities, RolloutPaths,
            RolloutStepOutcome, StagedRolloutInputs, clear_completed_rollout,
            execute_active_rollout, stage_rollout,
        },
    },
};
use rustix::fs::{Mode, OFlags, fcntl_setfl, open, openat};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    time::Duration,
};

const GRANT_STREAM_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Parser)]
#[command(
    version,
    about = "Disposable-guest tuple-rollout coordinator and TPM writer"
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
        #[cfg(debug_assertions)]
        #[arg(long)]
        lock_dir: Option<PathBuf>,
        #[cfg(debug_assertions)]
        #[arg(long)]
        active_dir: Option<PathBuf>,
        #[cfg(debug_assertions)]
        #[arg(long)]
        unprivileged: bool,
        #[cfg(debug_assertions)]
        #[arg(long, default_value = "device:/dev/tpmrm0")]
        tcti: String,
    },

    /// Reconcile and advance the active rollout under the global transaction lock.
    Reconcile {
        #[arg(long)]
        grant_device: PathBuf,
        #[arg(long)]
        esp_uki_dir: PathBuf,
        #[arg(long)]
        esp_approval_dir: PathBuf,
        #[cfg(debug_assertions)]
        #[arg(long)]
        lock_dir: Option<PathBuf>,
        #[cfg(debug_assertions)]
        #[arg(long)]
        active_dir: Option<PathBuf>,
        #[cfg(debug_assertions)]
        #[arg(long)]
        unprivileged: bool,
        #[arg(long)]
        grant_ttl: Option<i32>,
        #[cfg(debug_assertions)]
        #[arg(long, default_value = "device:/dev/tpmrm0")]
        tcti: String,
    },

    /// Clear a verified Complete rollout from the active repository.
    ClearComplete {
        #[arg(long)]
        esp_uki_dir: PathBuf,
        #[arg(long)]
        esp_approval_dir: PathBuf,
        #[cfg(debug_assertions)]
        #[arg(long)]
        lock_dir: Option<PathBuf>,
        #[cfg(debug_assertions)]
        #[arg(long)]
        active_dir: Option<PathBuf>,
        #[cfg(debug_assertions)]
        #[arg(long)]
        unprivileged: bool,
        #[cfg(debug_assertions)]
        #[arg(long, default_value = "device:/dev/tpmrm0")]
        tcti: String,
    },
}

enum GrantTransport {
    Stream(UnixStream),
    Device(File),
}

struct LazyGrantAuthority {
    path: PathBuf,
    protected: bool,
    stream: Option<StreamGrantAuthority<GrantTransport>>,
}

impl WriterGrantAuthority for LazyGrantAuthority {
    fn issue_grant(&mut self, request: &WriterGrantRequest) -> Result<WriterGrant> {
        if self.stream.is_none() {
            self.stream = Some(StreamGrantAuthority::new(open_grant_transport(
                &self.path,
                self.protected,
            )?));
        }
        self.stream
            .as_mut()
            .context("Missing grant transport")?
            .issue_grant(request)
    }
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

fn open_grant_transport(path: &Path, require_root_owner: bool) -> Result<GrantTransport> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("Missing parent directory for writer grant transport")?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("Invalid writer grant transport filename")?;
    let parent_dir = File::from(open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let parent_meta = parent_dir.metadata()?;
    if require_root_owner {
        ensure!(
            parent_meta.uid() == 0 && (parent_meta.mode() & 0o022) == 0,
            "Unsafe parent permissions on grant transport {}",
            path.display()
        );
    }

    let entry = File::from(openat(
        &parent_dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let meta = entry.metadata()?;
    ensure!(
        !meta.file_type().is_symlink(),
        "Grant transport cannot be a symlink: {}",
        path.display()
    );
    if require_root_owner {
        ensure!(
            meta.uid() == 0,
            "Grant transport must be owned by root: {}",
            path.display()
        );
    }

    if meta.file_type().is_socket() {
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(GRANT_STREAM_TIMEOUT))?;
        stream.set_write_timeout(Some(GRANT_STREAM_TIMEOUT))?;
        Ok(GrantTransport::Stream(stream))
    } else if meta.file_type().is_char_device() {
        let file = File::from(openat(
            &parent_dir,
            name,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let opened_meta = file.metadata()?;
        ensure!(
            opened_meta.file_type().is_char_device()
                && opened_meta.dev() == meta.dev()
                && opened_meta.ino() == meta.ino(),
            "Grant transport changed identity while opening: {}",
            path.display()
        );
        fcntl_setfl(&file, OFlags::RDWR)?;
        Ok(GrantTransport::Device(file))
    } else {
        anyhow::bail!(
            "Unsupported writer grant transport (must be char device or Unix socket): {}",
            path.display()
        );
    }
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let entry = File::from(open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
    .metadata()
    .and_then(|meta| {
        ensure_regular_metadata(&meta, path)?;
        let fd_ref = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let file = File::from(fd_ref);
        let opened = file.metadata()?;
        if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(io::Error::other("Input file changed while opening"));
        }
        Ok(file)
    })
    .with_context(|| format!("Opening {}", path.display()))?;
    let mut data = Vec::new();
    entry.take(limit as u64 + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() <= limit,
        "{} exceeds {limit} bytes",
        path.display()
    );
    Ok(data)
}

fn ensure_regular_metadata(meta: &std::fs::Metadata, path: &Path) -> io::Result<()> {
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Expected non-hardlinked regular file: {}", path.display()),
        ));
    }
    Ok(())
}

#[cfg(debug_assertions)]
fn resolve_paths(
    lock_dir: Option<PathBuf>,
    active_dir: Option<PathBuf>,
    unprivileged: bool,
) -> Result<RolloutPaths> {
    if unprivileged {
        ensure!(
            std::fs::metadata("/proc/self")
                .map(|m| m.uid() != 0)
                .unwrap_or(false),
            "Refusing --unprivileged mode when running as root"
        );
        Ok(RolloutPaths {
            lock_dir: lock_dir.context("Specify --lock-dir with --unprivileged")?,
            active_dir: active_dir.context("Specify --active-dir with --unprivileged")?,
            protected: false,
        })
    } else {
        ensure!(
            lock_dir.is_none() && active_dir.is_none(),
            "Custom --lock-dir/--active-dir require --unprivileged in debug builds"
        );
        Ok(RolloutPaths::default())
    }
}

#[cfg(debug_assertions)]
fn connect_coordinator_tpm(tcti: &str) -> Result<NativeTpm> {
    NativeTpm::connect_tcti(tcti)
}

#[cfg(not(debug_assertions))]
fn resolve_protected_paths() -> Result<RolloutPaths> {
    Ok(RolloutPaths::default())
}

#[cfg(not(debug_assertions))]
fn connect_coordinator_tpm() -> Result<NativeTpm> {
    NativeTpm::connect()
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Stage {
            bundle_dir,
            #[cfg(debug_assertions)]
            lock_dir,
            #[cfg(debug_assertions)]
            active_dir,
            #[cfg(debug_assertions)]
            unprivileged,
            #[cfg(debug_assertions)]
            tcti,
        } => {
            #[cfg(debug_assertions)]
            let (paths, mut tpm) = (
                resolve_paths(lock_dir, active_dir, unprivileged)?,
                connect_coordinator_tpm(&tcti)?,
            );
            #[cfg(not(debug_assertions))]
            let (paths, mut tpm) = (resolve_protected_paths()?, connect_coordinator_tpm()?);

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
            esp_uki_dir,
            esp_approval_dir,
            #[cfg(debug_assertions)]
            lock_dir,
            #[cfg(debug_assertions)]
            active_dir,
            #[cfg(debug_assertions)]
            unprivileged,
            grant_ttl,
            #[cfg(debug_assertions)]
            tcti,
        } => {
            if let Some(ttl) = grant_ttl {
                ensure!(
                    (1..=300).contains(&ttl),
                    "Writer grant TTL must be within 1..=300 seconds"
                );
            }
            #[cfg(debug_assertions)]
            let (paths, mut tpm) = (
                resolve_paths(lock_dir, active_dir, unprivileged)?,
                connect_coordinator_tpm(&tcti)?,
            );
            #[cfg(not(debug_assertions))]
            let (paths, mut tpm) = (resolve_protected_paths()?, connect_coordinator_tpm()?);

            let mut authority = LazyGrantAuthority {
                path: grant_device,
                protected: paths.protected,
                stream: None,
            };
            let publisher = FilesystemCandidatePublisher::new(esp_uki_dir, esp_approval_dir)?;
            let outcome =
                execute_active_rollout(&paths, &mut tpm, &mut authority, &publisher, grant_ttl)?;
            match outcome {
                RolloutStepOutcome::AwaitingCandidateBoot => println!("AWAITING_CANDIDATE_BOOT"),
                RolloutStepOutcome::Complete => println!("COMPLETE"),
            }
        }
        Command::ClearComplete {
            esp_uki_dir,
            esp_approval_dir,
            #[cfg(debug_assertions)]
            lock_dir,
            #[cfg(debug_assertions)]
            active_dir,
            #[cfg(debug_assertions)]
            unprivileged,
            #[cfg(debug_assertions)]
            tcti,
        } => {
            #[cfg(debug_assertions)]
            let (paths, mut tpm) = (
                resolve_paths(lock_dir, active_dir, unprivileged)?,
                connect_coordinator_tpm(&tcti)?,
            );
            #[cfg(not(debug_assertions))]
            let (paths, mut tpm) = (resolve_protected_paths()?, connect_coordinator_tpm()?);

            let publisher = FilesystemCandidatePublisher::new(esp_uki_dir, esp_approval_dir)?;
            clear_completed_rollout(&paths, &mut tpm, &publisher)?;
            println!("CLEARED");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn open_grant_transport_rejects_symlinks_regular_files_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("regular");
        std::fs::write(&regular, b"x").unwrap();
        assert!(open_grant_transport(&regular, false).is_err());

        let symlink = dir.path().join("sym");
        std::os::unix::fs::symlink(&regular, &symlink).unwrap();
        assert!(open_grant_transport(&symlink, false).is_err());

        let sock_path = dir.path().join("grant.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();
        assert!(open_grant_transport(&sock_path, false).is_ok());
        assert!(open_grant_transport(&sock_path, true).is_err());

        let fifo = dir.path().join("fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(c_fifo.to_str().unwrap())
                .status()
                .unwrap()
                .success()
        );
        assert!(open_grant_transport(&fifo, false).is_err());
    }

    #[cfg(debug_assertions)]
    #[test]
    fn resolve_paths_rejects_lock_override_in_protected_mode() {
        let dir = tempfile::tempdir().unwrap();
        assert!(resolve_paths(Some(dir.path().to_path_buf()), None, false).is_err());
        assert!(resolve_paths(None, None, true).is_err());
        let p = resolve_paths(
            Some(dir.path().to_path_buf()),
            Some(dir.path().to_path_buf()),
            true,
        )
        .unwrap();
        assert!(!p.protected);
    }
}
