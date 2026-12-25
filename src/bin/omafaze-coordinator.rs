//! Disposable-guest rollout coordinator. Keep staging, ESP publication,
//! and NV writes out of the normal signed UKI build.

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
#[cfg(any(
    all(feature = "disposable-issuer", not(feature = "production-issuer")),
    all(feature = "production-issuer", not(feature = "disposable-issuer"))
))]
use omafaze_disk::tpm::native::issuer::read_idle_issuer_snapshot;
#[cfg(any(
    all(feature = "disposable-issuer", not(feature = "production-issuer")),
    all(feature = "production-issuer", not(feature = "disposable-issuer"))
))]
use omafaze_disk::transaction::tuple_repository::stage_recovery_rollout;
#[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
use omafaze_disk::transaction::tuple_repository::{
    MigrationDbxApplyOutcome, apply_migration_dbx_update, commit_migration_firmware_update,
};
use omafaze_disk::{
    boot::approval::{MAX_APPROVAL_METADATA, MAX_TPM_BLOB},
    tpm::native::{
        NativeTpm,
        writer::{StreamGrantAuthority, WriterGrant, WriterGrantAuthority, WriterGrantRequest},
    },
    transaction::{
        storage::MAX_FILE_BYTES,
        tuple_repository::{
            FilesystemCandidatePublisher, Intent, MAX_CREDENTIALS_BUNDLE,
            RECOVERY_INTENT_SCHEMA_VERSION, RolloutAuthorities, RolloutPaths, RolloutStepOutcome,
            StagedRolloutInputs, TargetBaseline, check_migration_cancel_baseline,
            clear_completed_rollout, decode_insyde_credentials_bundle, execute_active_rollout,
            stage_rollout, validate_staged_bundle, validate_staged_bundle_with_issuer,
        },
    },
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{Mode, OFlags, fstatfs, major, minor, open, openat},
    net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with,
        sockopt::{socket_error, socket_peercred},
    },
};
use std::{
    cell::Cell,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::{Component, Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

const GRANT_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ESL_BYTES: usize = 4 * 1024 * 1024;
const MAX_DBX_UPDATE_BYTES: usize = MAX_ESL_BYTES + 64 * 1024;
const MAX_EVENT_LOG_BYTES: usize = 1024 * 1024;
const MAX_STAGED_BUNDLE_BYTES: usize = 512 * 1024 * 1024;
const PROC_SUPER_MAGIC: u64 = 0x9fa0;
const SYSFS_MAGIC: u64 = 0x6265_6572;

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
    /// Provision a disposable simulator before attaching it to guest firmware.
    #[cfg(all(feature = "disposable-issuer", debug_assertions))]
    ProvisionFixtureSimulator {
        #[arg(long)]
        simulator_dir: PathBuf,
        #[arg(long)]
        tools: PathBuf,
        #[arg(long)]
        issuer_dir: PathBuf,
        #[arg(long)]
        enrollment: Option<PathBuf>,
    },
    /// Create the fixed TPM writer in a fresh debug disposable guest.
    #[cfg(all(feature = "disposable-issuer", debug_assertions))]
    CreateDisposableWriter,
    /// Initialize explicitly provisioned, fresh debug QEMU issuer state.
    #[cfg(all(feature = "disposable-issuer", debug_assertions))]
    ProvisionDisposableIssuer {
        #[arg(long)]
        enrollment: PathBuf,
    },
    /// Create production issuer signer keys (explicitly gated).
    #[cfg(feature = "production-issuer")]
    CreateProductionSignerKeys {
        #[arg(long)]
        issuer_dir: PathBuf,
        #[arg(long)]
        writer_handle: u32,
        #[arg(long)]
        delete_handle: u32,
    },
    /// Provision the production issuer from an enrollment template (explicitly gated, resumable).
    #[cfg(feature = "production-issuer")]
    ProvisionProductionIssuer {
        #[arg(long)]
        issuer_dir: PathBuf,
        #[arg(long)]
        enrollment: PathBuf,
    },
    /// Rate-limited renewal of the cumulative issuer NV budget cap (never resets nv_debits).
    #[cfg(feature = "production-issuer")]
    RotateNvBudget {
        #[arg(long)]
        issuer_dir: PathBuf,
    },
    /// Monotonically promote firmware-policy.json to the booted Lenovo 83UR BIOS version.
    #[cfg(feature = "production-issuer")]
    PromoteFirmwarePolicy {
        #[arg(long, default_value = omafaze_disk::boot::firmware_policy::DEFAULT_POLICY_PATH)]
        policy_path: PathBuf,
        #[arg(long)]
        new_version: String,
        #[arg(long)]
        source: String,
        #[arg(long)]
        dbx_sha256: Option<String>,
        #[arg(long)]
        tpm_version: Option<String>,
    },
    /// Create production storage parent key for sealed enrollment objects (explicitly gated, adoptable).
    #[cfg(feature = "production-issuer")]
    CreateProductionStorageParent {
        #[arg(long)]
        issuer_dir: PathBuf,
        #[arg(long)]
        handle: u32,
    },
    /// Enroll production LUKS slot with a policy-sealed passphrase (explicitly gated, resumable).
    #[cfg(feature = "production-issuer")]
    EnrollProduction {
        #[arg(long)]
        issuer_dir: PathBuf,
        #[arg(long)]
        luks_device: PathBuf,
        #[arg(long, default_value_t = 3)]
        slot: u32,
        #[arg(long)]
        recovery_passphrase_file: PathBuf,
        #[arg(long)]
        approval_pub: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Sign one exact digest with the enrolled disposable TPM writer.
    #[cfg(feature = "fixture-signing")]
    SignWriterDigest {
        #[arg(long)]
        digest_file: PathBuf,
    },

    /// Create and recovery-verify the disposable fixture LUKS volume.
    #[cfg(feature = "physical-fixture")]
    PhysicalInitLuks {
        #[arg(long)]
        luks_file: PathBuf,
        #[arg(long)]
        fixture_dir: PathBuf,
    },
    /// Preflight disposable physical fixture resources (read-only).
    #[cfg(feature = "physical-fixture")]
    PhysicalPreflight {
        #[arg(long)]
        luks_file: PathBuf,
        #[arg(long)]
        fixture_dir: PathBuf,
    },
    /// Provision disposable physical fixture TPM resources.
    #[cfg(feature = "physical-fixture")]
    PhysicalProvision {
        #[arg(long)]
        luks_file: PathBuf,
        #[arg(long)]
        fixture_dir: PathBuf,
    },
    /// Execute one witnessed fixture extend (issuer-owned sessions).
    #[cfg(feature = "physical-fixture")]
    PhysicalExtend {
        #[arg(long)]
        luks_file: PathBuf,
        #[arg(long)]
        fixture_dir: PathBuf,
        #[arg(long)]
        phase: String,
    },
    /// Reconcile a pending fixture attempt from live TPM state.
    #[cfg(feature = "physical-fixture")]
    PhysicalReconcile {
        #[arg(long)]
        luks_file: PathBuf,
        #[arg(long)]
        fixture_dir: PathBuf,
    },
    /// Verify disposable fixture genesis state (read-only).
    #[cfg(feature = "physical-fixture")]
    PhysicalVerify {
        #[arg(long)]
        luks_file: PathBuf,
        #[arg(long)]
        fixture_dir: PathBuf,
    },
    /// Delete disposable fixture NV indices and evict fixture keys.
    #[cfg(feature = "physical-fixture")]
    PhysicalDelete {
        #[arg(long)]
        luks_file: PathBuf,
        #[arg(long)]
        fixture_dir: PathBuf,
    },

    /// Record a forward-cancel request for the active rollout.
    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    RequestCancel {
        #[arg(long)]
        esp_uki_dir: Option<PathBuf>,
        #[arg(long)]
        esp_approval_dir: Option<PathBuf>,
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
    /// Reconcile using the local protected issuer (guest or production build).
    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    ReconcileProtected {
        #[arg(long)]
        intent: PathBuf,
        #[arg(long)]
        esp_uki_dir: PathBuf,
        #[arg(long)]
        esp_approval_dir: PathBuf,
    },
    /// Durably commit FirmwareUpdateCommitted migration ownership before applying
    /// the bound authenticated firmware dbx update (disposable QEMU guest only).
    #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
    CommitMigrationFirmwareUpdate {
        #[arg(long)]
        intent: PathBuf,
    },
    /// Apply the staged authenticated firmware dbx update after durable
    /// FirmwareUpdateCommitted ownership is recorded (disposable QEMU guest only).
    #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
    ApplyMigrationDbx {
        #[arg(long)]
        intent: PathBuf,
    },
    /// Reconcile a pending issuer ledger attempt from live TPM state without
    /// initiating a new advancement (disposable QEMU guest only).
    #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
    RecoverIssuerPending {
        #[arg(long)]
        intent: PathBuf,
    },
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

    /// Validate a staged bundle with the actual Rust deserializers
    /// and TPM signature verification, without staging or any TPM write.
    /// With --live-check, also run the shared live stage-state
    /// validation (predecessor PCR phase model + live anchor),
    /// read-only, exactly as stage does before writing anything.
    ValidateBundle {
        #[arg(long)]
        bundle_dir: PathBuf,
        #[arg(long)]
        tcti: Option<String>,
        #[arg(long)]
        live_check: bool,
        /// Check the migration's old-baseline cancellation prerequisites, read-only.
        #[arg(long, conflicts_with = "live_check")]
        check_cancel_baseline: bool,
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

enum GrantTransportKind {
    Stream(UnixStream),
    Device(File),
}

struct GrantTransport {
    kind: GrantTransportKind,
    deadline: Rc<Cell<Instant>>,
}

struct LazyGrantAuthority {
    path: PathBuf,
    protected: bool,
    timeout: Duration,
    deadline: Rc<Cell<Instant>>,
    stream: Option<StreamGrantAuthority<GrantTransport>>,
}

impl LazyGrantAuthority {
    fn new(path: PathBuf, protected: bool, timeout: Duration) -> Self {
        Self {
            path,
            protected,
            timeout,
            deadline: Rc::new(Cell::new(Instant::now() + timeout)),
            stream: None,
        }
    }
}

impl WriterGrantAuthority for LazyGrantAuthority {
    fn issue_grant(&mut self, request: &WriterGrantRequest) -> Result<WriterGrant> {
        let deadline = Instant::now() + self.timeout;
        self.deadline.set(deadline);
        if self.stream.is_none() {
            let transport =
                open_grant_transport(&self.path, self.protected, Rc::clone(&self.deadline))?;
            self.stream = Some(StreamGrantAuthority::with_timeout(transport, self.timeout));
        }
        self.stream
            .as_mut()
            .context("Missing grant transport")?
            .issue_grant_with_deadline(request, deadline)
    }
}

fn wait_with_deadline(
    fd: BorrowedFd<'_>,
    events: PollFlags,
    deadline: Instant,
) -> io::Result<PollFlags> {
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Grant transport exchange timed out",
            ));
        };
        let ts = Timespec {
            tv_sec: remaining.as_secs().min(i64::MAX as u64) as i64,
            tv_nsec: i64::from(remaining.subsec_nanos()),
        };
        let mut pfd = [PollFd::new(&fd, events)];
        match poll(&mut pfd, Some(&ts)) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Grant transport exchange timed out",
                ));
            }
            Ok(_) => {
                let revents = pfd[0].revents();
                if revents.intersects(PollFlags::ERR | PollFlags::NVAL) {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "Grant transport socket/device reported poll error",
                    ));
                }
                if revents.intersects(events | PollFlags::HUP) {
                    return Ok(revents);
                }
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(err.into()),
        }
    }
}

impl GrantTransport {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match &self.kind {
            GrantTransportKind::Stream(stream) => stream.as_fd(),
            GrantTransportKind::Device(file) => file.as_fd(),
        }
    }
}

impl Read for GrantTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let revents = wait_with_deadline(self.as_fd(), PollFlags::IN, self.deadline.get())?;
            let res = match &mut self.kind {
                GrantTransportKind::Stream(stream) => stream.read(buf),
                GrantTransportKind::Device(file) => file.read(buf),
            };
            match res {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if revents.contains(PollFlags::HUP) {
                        return Ok(0);
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }
}

impl Write for GrantTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let revents = wait_with_deadline(self.as_fd(), PollFlags::OUT, self.deadline.get())?;
            let res = match &mut self.kind {
                GrantTransportKind::Stream(stream) => stream.write(buf),
                GrantTransportKind::Device(file) => file.write(buf),
            };
            match res {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if revents.contains(PollFlags::HUP) {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "Grant transport disconnected during write",
                        ));
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.kind {
            GrantTransportKind::Stream(stream) => stream.flush(),
            GrantTransportKind::Device(file) => file.flush(),
        }
    }
}

fn open_root_owned_dir_chain(path: &Path) -> Result<File> {
    ensure!(path.is_absolute(), "Protected grant path must be absolute");
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut current = File::from(open("/", dir_flags, Mode::empty())?);
    let check_dir = |dir: &File| -> Result<()> {
        let meta = dir.metadata()?;
        ensure!(
            meta.is_dir() && meta.uid() == 0 && (meta.mode() & 0o022) == 0,
            "Unsafe parent permissions on grant transport {}",
            path.display()
        );
        Ok(())
    };
    check_dir(&current)?;
    let mut components = path.components().peekable();
    ensure!(
        matches!(components.next(), Some(Component::RootDir)),
        "Expected absolute path"
    );
    for component in components {
        let Component::Normal(name) = component else {
            anyhow::bail!(
                "Unsafe path component in grant transport {}",
                path.display()
            );
        };
        let name_str = name.to_str().context("Non-UTF-8 path component")?;
        current = File::from(openat(&current, name_str, dir_flags, Mode::empty())?);
        check_dir(&current)?;
    }
    Ok(current)
}

fn verify_virtio_grant_endpoint(parent: &Path, name: &str, rdev: u64) -> Result<()> {
    ensure!(
        parent == Path::new("/dev") && name.starts_with("vport"),
        "Protected char grant transport must be a /dev/vport* device"
    );
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let sys_dir = File::from(open("/sys", dir_flags, Mode::empty())?);
    ensure!(
        fstatfs(&sys_dir)?.f_type as u64 == SYSFS_MAGIC,
        "/sys is not sysfs"
    );
    let class_dir = File::from(openat(&sys_dir, "class", dir_flags, Mode::empty())?);
    let ports_dir = File::from(openat(
        &class_dir,
        "virtio-ports",
        dir_flags,
        Mode::empty(),
    )?);
    let port_dir = File::from(openat(
        &ports_dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    ensure!(
        fstatfs(&port_dir)?.f_type as u64 == SYSFS_MAGIC,
        "Virtio port endpoint is not on sysfs"
    );
    let mut port_name = String::new();
    File::from(openat(
        &port_dir,
        "name",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
    .take(64)
    .read_to_string(&mut port_name)?;
    ensure!(
        port_name.trim_end_matches('\n') == "omafaze.grant",
        "Virtio-serial endpoint is not omafaze.grant"
    );
    let mut dev_str = String::new();
    File::from(openat(
        &port_dir,
        "dev",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
    .take(64)
    .read_to_string(&mut dev_str)?;
    let expected_dev = format!("{}:{}", major(rdev), minor(rdev));
    ensure!(
        dev_str.trim_end_matches('\n') == expected_dev,
        "Virtio-serial device major:minor mismatch"
    );
    Ok(())
}

fn connect_unix_nonblocking_with_deadline(path: &Path, deadline: Instant) -> Result<UnixStream> {
    let sock: OwnedFd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    let addr = SocketAddrUnix::new(path)?;
    match connect(&sock, &addr) {
        Ok(()) => {}
        Err(rustix::io::Errno::INPROGRESS | rustix::io::Errno::AGAIN) => {
            wait_with_deadline(sock.as_fd(), PollFlags::OUT, deadline)?;
            if let Err(err) = socket_error(&sock)? {
                return Err(io::Error::from(err).into());
            }
        }
        Err(err) => return Err(io::Error::from(err).into()),
    }
    Ok(UnixStream::from(sock))
}

fn drain_stale_nonblocking_device(file: &mut File) -> Result<()> {
    let mut scratch = [0u8; 4096];
    let mut total_drained = 0usize;
    loop {
        match file.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                total_drained += n;
                ensure!(
                    total_drained <= 1024 * 1024,
                    "Virtio-serial grant device exceeded stale byte drain limit"
                );
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn open_grant_transport(
    path: &Path,
    require_root_owner: bool,
    deadline: Rc<Cell<Instant>>,
) -> Result<GrantTransport> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("Missing parent directory for writer grant transport")?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("Invalid writer grant transport filename")?;
    let parent_dir = if require_root_owner {
        open_root_owned_dir_chain(parent)?
    } else {
        File::from(open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    };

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
        let proc_dir = File::from(open(
            "/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(
            fstatfs(&proc_dir)?.f_type as u64 == PROC_SUPER_MAGIC,
            "/proc is not procfs"
        );
        let fd_path = PathBuf::from(format!("/proc/self/fd/{}", entry.as_raw_fd()));
        let stream = connect_unix_nonblocking_with_deadline(&fd_path, deadline.get())?;
        let peer = socket_peercred(&stream)?;
        let expected_uid = if require_root_owner { 0 } else { meta.uid() };
        ensure!(
            peer.uid.as_raw() == expected_uid,
            "Grant socket peer UID mismatch"
        );
        Ok(GrantTransport {
            kind: GrantTransportKind::Stream(stream),
            deadline,
        })
    } else if meta.file_type().is_char_device() {
        let mut file = File::from(openat(
            &parent_dir,
            name,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let opened_meta = file.metadata()?;
        ensure!(
            opened_meta.file_type().is_char_device()
                && opened_meta.dev() == meta.dev()
                && opened_meta.ino() == meta.ino()
                && opened_meta.rdev() == meta.rdev(),
            "Grant transport changed identity while opening: {}",
            path.display()
        );
        if require_root_owner {
            verify_virtio_grant_endpoint(parent, name, opened_meta.rdev())?;
        }
        drain_stale_nonblocking_device(&mut file)?;
        Ok(GrantTransport {
            kind: GrantTransportKind::Device(file),
            deadline,
        })
    } else {
        anyhow::bail!(
            "Unsupported writer grant transport (must be char device or Unix socket): {}",
            path.display()
        );
    }
}

struct BundleReadBudget {
    used: usize,
    limit: usize,
}

impl BundleReadBudget {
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
            .context("Staged bundle aggregate size overflow")?;
        ensure!(
            next <= self.limit,
            "Staged bundle exceeds aggregate limit of {} bytes",
            self.limit
        );
        self.used = next;
        Ok(())
    }

    fn read_required(&mut self, path: &Path, limit: usize) -> Result<Vec<u8>> {
        let bytes = read_bounded(path, limit.min(self.remaining()))?;
        self.charge(bytes.len())?;
        Ok(bytes)
    }

    fn read_optional(&mut self, path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
        let bytes = read_optional_bounded(path, limit.min(self.remaining()))?;
        if let Some(ref data) = bytes {
            self.charge(data.len())?;
        }
        Ok(bytes)
    }
}

fn read_optional_bounded(path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
    match open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            drop(fd);
            Ok(Some(read_bounded(path, limit)?))
        }
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

struct BundleFiles {
    intent: Intent,
    authorities: RolloutAuthorities,
    approval_signer_pub: Vec<u8>,
    writer_signer_pub: Vec<u8>,
    candidate_uki: Vec<u8>,
    target_baseline: TargetBaseline,
    target_loader: Vec<u8>,
    target_pk_esl: Vec<u8>,
    target_kek_esl: Vec<u8>,
    target_db_esl: Vec<u8>,
    target_dbx_esl: Vec<u8>,
    target_dbx_predecessor_esl: Option<Vec<u8>>,
    target_dbx_update: Option<Vec<u8>>,
    target_dbx_recovery: Option<Vec<u8>>,
    target_authority_esl: Vec<u8>,
    target_event_log: Option<Vec<u8>>,
    target_current_uki: Option<Vec<u8>>,
    target_credentials: Option<Vec<u8>>,
    transition_approval_json: Vec<u8>,
    transition_metadata_sig: Vec<u8>,
    transition_policy_sig: Vec<u8>,
    transition_write_sig: Option<Vec<u8>>,
    final_approval_json: Vec<u8>,
    final_metadata_sig: Vec<u8>,
    final_policy_sig: Vec<u8>,
    final_write_sig: Option<Vec<u8>>,
    cancel_approval_json: Option<Vec<u8>>,
    cancel_metadata_sig: Option<Vec<u8>>,
    cancel_policy_sig: Option<Vec<u8>>,
    cancel_write_sig: Option<Vec<u8>>,
    recovery_auth_json: Option<Vec<u8>>,
    recovery_auth_sig: Option<Vec<u8>>,
}

impl BundleFiles {
    fn as_inputs<'a>(
        &'a self,
        insyde_credentials: Option<&'a [(String, Vec<u8>)]>,
    ) -> StagedRolloutInputs<'a> {
        StagedRolloutInputs {
            intent: &self.intent,
            authorities: &self.authorities,
            approval_signer_pub: &self.approval_signer_pub,
            writer_signer_pub: &self.writer_signer_pub,
            candidate_uki: &self.candidate_uki,
            target_baseline: &self.target_baseline,
            target_loader: &self.target_loader,
            target_pk_esl: &self.target_pk_esl,
            target_kek_esl: &self.target_kek_esl,
            target_db_esl: &self.target_db_esl,
            target_dbx_esl: &self.target_dbx_esl,
            target_dbx_predecessor_esl: self.target_dbx_predecessor_esl.as_deref(),
            target_dbx_update: self.target_dbx_update.as_deref(),
            target_dbx_recovery: self.target_dbx_recovery.as_deref(),
            target_authority_esl: &self.target_authority_esl,
            target_event_log: self.target_event_log.as_deref(),
            target_current_uki: self.target_current_uki.as_deref(),
            transition_approval_json: &self.transition_approval_json,
            transition_metadata_sig: &self.transition_metadata_sig,
            transition_policy_sig: &self.transition_policy_sig,
            transition_write_sig: self.transition_write_sig.as_deref(),
            final_approval_json: &self.final_approval_json,
            final_metadata_sig: &self.final_metadata_sig,
            final_policy_sig: &self.final_policy_sig,
            final_write_sig: self.final_write_sig.as_deref(),
            cancel_approval_json: self.cancel_approval_json.as_deref(),
            cancel_metadata_sig: self.cancel_metadata_sig.as_deref(),
            cancel_policy_sig: self.cancel_policy_sig.as_deref(),
            cancel_write_sig: self.cancel_write_sig.as_deref(),
            recovery_auth_json: self.recovery_auth_json.as_deref(),
            recovery_auth_sig: self.recovery_auth_sig.as_deref(),
            insyde_credentials,
        }
    }
}

fn read_staged_bundle(bundle_dir: &Path) -> Result<BundleFiles> {
    let mut bundle_budget = BundleReadBudget::new(MAX_STAGED_BUNDLE_BYTES);
    let intent: Intent = serde_json::from_slice(
        &bundle_budget.read_required(&bundle_dir.join("intent.json"), MAX_APPROVAL_METADATA)?,
    )?;
    let authorities: RolloutAuthorities = serde_json::from_slice(
        &bundle_budget
            .read_required(&bundle_dir.join("authorities.json"), MAX_APPROVAL_METADATA)?,
    )?;
    let approval_signer_pub =
        bundle_budget.read_required(&bundle_dir.join("approval-signer.pub"), MAX_TPM_BLOB)?;
    let writer_signer_pub =
        bundle_budget.read_required(&bundle_dir.join("writer-signer.pub"), MAX_TPM_BLOB)?;
    let candidate_uki =
        bundle_budget.read_required(&bundle_dir.join("candidate.efi"), MAX_FILE_BYTES)?;
    let target_baseline: TargetBaseline = serde_json::from_slice(&bundle_budget.read_required(
        &bundle_dir.join("target-baseline.json"),
        MAX_APPROVAL_METADATA,
    )?)?;
    let target_loader =
        bundle_budget.read_required(&bundle_dir.join("target-loader.efi"), MAX_FILE_BYTES)?;
    let target_pk_esl =
        bundle_budget.read_required(&bundle_dir.join("target-pk.esl"), MAX_ESL_BYTES)?;
    let target_kek_esl =
        bundle_budget.read_required(&bundle_dir.join("target-kek.esl"), MAX_ESL_BYTES)?;
    let target_db_esl =
        bundle_budget.read_required(&bundle_dir.join("target-db.esl"), MAX_ESL_BYTES)?;
    let target_dbx_esl = bundle_budget
        .read_optional(&bundle_dir.join("target-dbx.esl"), MAX_ESL_BYTES)?
        .unwrap_or_default();
    let target_dbx_predecessor_esl = bundle_budget.read_optional(
        &bundle_dir.join("target-dbx-predecessor.esl"),
        MAX_ESL_BYTES,
    )?;
    let target_dbx_update = bundle_budget.read_optional(
        &bundle_dir.join("target-dbx-update.bin"),
        MAX_DBX_UPDATE_BYTES,
    )?;
    let target_dbx_recovery =
        bundle_budget.read_optional(&bundle_dir.join("target-dbx-recovery.efi"), MAX_FILE_BYTES)?;
    let target_authority_esl =
        bundle_budget.read_required(&bundle_dir.join("target-authority.esl"), MAX_ESL_BYTES)?;
    let target_event_log = bundle_budget.read_optional(
        &bundle_dir.join("target-event-log.bin"),
        MAX_EVENT_LOG_BYTES,
    )?;
    let target_current_uki =
        bundle_budget.read_optional(&bundle_dir.join("target-current.efi"), MAX_FILE_BYTES)?;
    let target_credentials = bundle_budget.read_optional(
        &bundle_dir.join("target-credentials.bin"),
        MAX_CREDENTIALS_BUNDLE,
    )?;
    let transition_approval_json = bundle_budget.read_required(
        &bundle_dir.join("transition-approval.json"),
        MAX_APPROVAL_METADATA,
    )?;
    let transition_metadata_sig =
        bundle_budget.read_required(&bundle_dir.join("transition-metadata.sig"), MAX_TPM_BLOB)?;
    let transition_policy_sig =
        bundle_budget.read_required(&bundle_dir.join("transition-policy.sig"), MAX_TPM_BLOB)?;
    let transition_write_sig =
        bundle_budget.read_optional(&bundle_dir.join("transition-write.sig"), MAX_TPM_BLOB)?;
    let final_approval_json = bundle_budget.read_required(
        &bundle_dir.join("final-approval.json"),
        MAX_APPROVAL_METADATA,
    )?;
    let final_metadata_sig =
        bundle_budget.read_required(&bundle_dir.join("final-metadata.sig"), MAX_TPM_BLOB)?;
    let final_policy_sig =
        bundle_budget.read_required(&bundle_dir.join("final-policy.sig"), MAX_TPM_BLOB)?;
    let final_write_sig =
        bundle_budget.read_optional(&bundle_dir.join("final-write.sig"), MAX_TPM_BLOB)?;
    let (
        cancel_approval_json,
        cancel_metadata_sig,
        cancel_policy_sig,
        cancel_write_sig,
        recovery_auth_json,
        recovery_auth_sig,
    ) = if intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
        ensure!(
            bundle_budget
                .read_optional(
                    &bundle_dir.join("cancel-approval.json"),
                    MAX_APPROVAL_METADATA
                )?
                .is_none()
                && bundle_budget
                    .read_optional(&bundle_dir.join("cancel-metadata.sig"), MAX_TPM_BLOB)?
                    .is_none()
                && bundle_budget
                    .read_optional(&bundle_dir.join("cancel-policy.sig"), MAX_TPM_BLOB)?
                    .is_none()
                && bundle_budget
                    .read_optional(&bundle_dir.join("cancel-write.sig"), MAX_TPM_BLOB)?
                    .is_none(),
            "Recovery bundle cannot carry cancel approval files"
        );
        let rec_json = bundle_budget.read_required(
            &bundle_dir.join("recovery-auth.json"),
            MAX_APPROVAL_METADATA,
        )?;
        let rec_sig =
            bundle_budget.read_required(&bundle_dir.join("recovery-auth.sig"), MAX_TPM_BLOB)?;
        (None, None, None, None, Some(rec_json), Some(rec_sig))
    } else {
        (
            Some(bundle_budget.read_required(
                &bundle_dir.join("cancel-approval.json"),
                MAX_APPROVAL_METADATA,
            )?),
            Some(
                bundle_budget
                    .read_required(&bundle_dir.join("cancel-metadata.sig"), MAX_TPM_BLOB)?,
            ),
            Some(bundle_budget.read_required(&bundle_dir.join("cancel-policy.sig"), MAX_TPM_BLOB)?),
            bundle_budget.read_optional(&bundle_dir.join("cancel-write.sig"), MAX_TPM_BLOB)?,
            bundle_budget.read_optional(
                &bundle_dir.join("recovery-auth.json"),
                MAX_APPROVAL_METADATA,
            )?,
            bundle_budget.read_optional(&bundle_dir.join("recovery-auth.sig"), MAX_TPM_BLOB)?,
        )
    };
    Ok(BundleFiles {
        intent,
        authorities,
        approval_signer_pub,
        writer_signer_pub,
        candidate_uki,
        target_baseline,
        target_loader,
        target_pk_esl,
        target_kek_esl,
        target_db_esl,
        target_dbx_esl,
        target_dbx_predecessor_esl,
        target_dbx_update,
        target_dbx_recovery,
        target_authority_esl,
        target_event_log,
        target_current_uki,
        target_credentials,
        transition_approval_json,
        transition_metadata_sig,
        transition_policy_sig,
        transition_write_sig,
        final_approval_json,
        final_metadata_sig,
        final_policy_sig,
        final_write_sig,
        cancel_approval_json,
        cancel_metadata_sig,
        cancel_policy_sig,
        cancel_write_sig,
        recovery_auth_json,
        recovery_auth_sig,
    })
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
#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
fn parse_intent_identity(intent: &Path) -> Result<(Intent, [u8; 32], [u8; 32])> {
    use sha2::{Digest, Sha256};

    let mut bytes = Vec::new();
    File::open(intent)?
        .take(MAX_APPROVAL_METADATA as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_APPROVAL_METADATA,
        "Oversized requested intent"
    );
    let intent: Intent = serde_json::from_slice(&bytes)?;
    let identity = (
        Sha256::digest(serde_json::to_vec(&intent)?).into(),
        intent.manifest,
    );
    Ok((intent, identity.0, identity.1))
}

#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
fn connect_protected_issuer_tpm() -> Result<NativeTpm> {
    #[cfg(debug_assertions)]
    {
        match std::env::var("OMAFAZE_TEST_TCTI") {
            Ok(tcti) => NativeTpm::connect_tcti(&tcti),
            Err(_) => NativeTpm::connect(),
        }
    }
    #[cfg(not(debug_assertions))]
    {
        NativeTpm::connect()
    }
}
#[cfg(feature = "physical-fixture")]
fn connect_physical_tpm() -> Result<NativeTpm> {
    // Default is the physical resource manager. PHYSICAL_TCTI exists only
    // so the exact release binary can be exercised against a disposable
    // swtpm in offline tests; production runs leave it unset.
    let tcti = std::env::var("PHYSICAL_TCTI").unwrap_or_else(|_| "device:/dev/tpmrm0".to_owned());
    NativeTpm::connect_tcti(&tcti)
}

fn main() -> Result<()> {
    match Cli::parse().command {
        #[cfg(all(feature = "disposable-issuer", debug_assertions))]
        Command::ProvisionFixtureSimulator {
            simulator_dir,
            tools,
            issuer_dir,
            enrollment,
        } => {
            let template = enrollment
                .map(|path| -> Result<Vec<u8>> {
                    let mut bytes = Vec::new();
                    File::open(path)?
                        .take(MAX_APPROVAL_METADATA as u64 + 1)
                        .read_to_end(&mut bytes)?;
                    ensure!(
                        bytes.len() <= MAX_APPROVAL_METADATA,
                        "Oversized issuer enrollment"
                    );
                    Ok(bytes)
                })
                .transpose()?;
            let mut supervisor = omafaze_disk::tpm::native::supervisor::DisposableSupervisor::open(
                &simulator_dir,
                &tools,
            )?;
            supervisor.provision_before_firmware(&issuer_dir, template.as_deref())?;
            println!("SIMULATOR_PROVISIONED");
        }
        #[cfg(feature = "production-issuer")]
        Command::CreateProductionStorageParent { issuer_dir, handle } => {
            let name = omafaze_disk::tpm::native::issuer::create_production_storage_parent(
                &issuer_dir,
                handle,
            )?;
            println!(
                "PRODUCTION_STORAGE_PARENT handle=0x{handle:08x} name={}",
                hex::encode(&name.bytes()[2..])
            );
        }
        #[cfg(feature = "production-issuer")]
        Command::EnrollProduction {
            issuer_dir,
            luks_device,
            slot,
            recovery_passphrase_file,
            approval_pub,
            out_dir,
        } => {
            let summary = omafaze_disk::tpm::native::issuer::enroll_production(
                &issuer_dir,
                &omafaze_disk::tpm::native::issuer::EnrollParams {
                    luks_device,
                    slot,
                    recovery_passphrase_file,
                    approval_pub_file: approval_pub,
                    out_dir,
                },
            )?;
            println!("PRODUCTION_ENROLLED {summary}");
        }
        #[cfg(feature = "fixture-signing")]
        Command::SignWriterDigest { digest_file } => {
            let digest: [u8; 32] = std::fs::read(digest_file)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("Writer digest file must contain exactly 32 bytes"))?;
            let signature = omafaze_disk::tpm::native::issuer::sign_writer_digest(
                Path::new("/var/lib/omafaze-disk/issuer"),
                digest,
            )?;
            std::io::stdout().write_all(&signature)?;
        }
        #[cfg(all(feature = "disposable-issuer", debug_assertions))]
        Command::CreateDisposableWriter => {
            omafaze_disk::tpm::native::issuer::create_disposable_writer(Path::new(
                "/var/lib/omafaze-disk/issuer",
            ))?;
            println!("ISSUER_WRITER_CREATED");
        }
        #[cfg(all(feature = "disposable-issuer", debug_assertions))]
        Command::ProvisionDisposableIssuer { enrollment } => {
            let mut bytes = Vec::new();
            File::open(enrollment)?
                .take(MAX_APPROVAL_METADATA as u64 + 1)
                .read_to_end(&mut bytes)?;
            omafaze_disk::tpm::native::issuer::provision_disposable(
                Path::new("/var/lib/omafaze-disk/issuer"),
                &bytes,
            )?;
            println!("ISSUER_PROVISIONED");
        }
        #[cfg(feature = "production-issuer")]
        Command::CreateProductionSignerKeys {
            issuer_dir,
            writer_handle,
            delete_handle,
        } => {
            let (writer_name, delete_name) =
                omafaze_disk::tpm::native::issuer::create_production_signer_keys(
                    &issuer_dir,
                    writer_handle,
                    delete_handle,
                )?;
            println!(
                "PRODUCTION_WRITER_CREATED handle=0x{writer_handle:08x} name={}",
                hex::encode(&writer_name.bytes()[2..])
            );
            println!(
                "PRODUCTION_DELETE_CREATED handle=0x{delete_handle:08x} name={}",
                hex::encode(&delete_name.bytes()[2..])
            );
        }
        #[cfg(feature = "production-issuer")]
        Command::ProvisionProductionIssuer {
            issuer_dir,
            enrollment,
        } => {
            let mut bytes = Vec::new();
            File::open(enrollment)?
                .take(MAX_APPROVAL_METADATA as u64 + 1)
                .read_to_end(&mut bytes)?;
            let status =
                omafaze_disk::tpm::native::issuer::provision_production(&issuer_dir, &bytes)?;
            if status == "already-provisioned" {
                println!("PRODUCTION_ISSUER_ALREADY_PROVISIONED");
            } else {
                println!("PRODUCTION_ISSUER_PROVISIONED");
            }
        }
        #[cfg(feature = "production-issuer")]
        Command::RotateNvBudget { issuer_dir } => {
            println!(
                "{}",
                omafaze_disk::tpm::native::issuer::rotate_nv_budget(&issuer_dir)?
            );
        }
        #[cfg(feature = "production-issuer")]
        Command::PromoteFirmwarePolicy {
            policy_path,
            new_version,
            source,
            dbx_sha256,
            tpm_version,
        } => {
            println!(
                "{}",
                omafaze_disk::tpm::native::issuer::promote_firmware_policy(
                    &policy_path,
                    &new_version,
                    &source,
                    dbx_sha256,
                    tpm_version,
                )?
            );
        }
        #[cfg(feature = "physical-fixture")]
        #[cfg(feature = "physical-fixture")]
        Command::PhysicalInitLuks {
            luks_file,
            fixture_dir,
        } => {
            let uuid =
                omafaze_disk::tpm::native::physical_fixture::init_luks(&fixture_dir, &luks_file)?;
            println!("PHYSICAL_LUKS_INITIALIZED {uuid}");
        }
        #[cfg(feature = "physical-fixture")]
        Command::PhysicalPreflight {
            luks_file,
            fixture_dir,
        } => {
            let mut tpm = connect_physical_tpm()?;
            println!(
                "{}",
                omafaze_disk::tpm::native::physical_fixture::preflight(
                    &mut tpm,
                    &fixture_dir,
                    &luks_file
                )?
            );
        }
        #[cfg(feature = "physical-fixture")]
        Command::PhysicalProvision {
            luks_file,
            fixture_dir,
        } => {
            let mut tpm = connect_physical_tpm()?;
            omafaze_disk::tpm::native::physical_fixture::provision(
                &mut tpm,
                &fixture_dir,
                &luks_file,
            )?;
            println!("PHYSICAL_FIXTURE_PROVISIONED");
        }
        #[cfg(feature = "physical-fixture")]
        Command::PhysicalExtend {
            luks_file,
            fixture_dir,
            phase,
        } => {
            let mut tpm = connect_physical_tpm()?;
            let anchor = omafaze_disk::tpm::native::physical_fixture::extend(
                &mut tpm,
                &fixture_dir,
                &luks_file,
                &phase,
            )?;
            println!("PHYSICAL_FIXTURE_EXTENDED {}", hex::encode(anchor.value));
        }
        #[cfg(feature = "physical-fixture")]
        Command::PhysicalReconcile {
            luks_file,
            fixture_dir,
        } => {
            let mut tpm = connect_physical_tpm()?;
            let outcome = omafaze_disk::tpm::native::physical_fixture::reconcile(
                &mut tpm,
                &fixture_dir,
                &luks_file,
            )?;
            println!("PHYSICAL_FIXTURE_RECONCILED {outcome}");
        }
        #[cfg(feature = "physical-fixture")]
        Command::PhysicalVerify {
            luks_file,
            fixture_dir,
        } => {
            let mut tpm = connect_physical_tpm()?;
            println!(
                "{}",
                omafaze_disk::tpm::native::physical_fixture::verify(
                    &mut tpm,
                    &fixture_dir,
                    &luks_file
                )?
            );
        }
        #[cfg(feature = "physical-fixture")]
        Command::PhysicalDelete {
            luks_file,
            fixture_dir,
        } => {
            let mut tpm = connect_physical_tpm()?;
            omafaze_disk::tpm::native::physical_fixture::delete(
                &mut tpm,
                &fixture_dir,
                &luks_file,
            )?;
            println!("PHYSICAL_FIXTURE_DELETED");
        }
        #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
        Command::RequestCancel {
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
            use omafaze_disk::transaction::tuple_repository::{
                active_intent_schema_version, request_cancel, request_migration_cancel,
            };

            #[cfg(debug_assertions)]
            let paths = resolve_paths(lock_dir, active_dir, unprivileged)?;
            #[cfg(not(debug_assertions))]
            let paths = resolve_protected_paths()?;

            if active_intent_schema_version(&paths)? == 2 {
                let esp_uki_dir = esp_uki_dir.context(
                    "Migration cancellation requires --esp-uki-dir and --esp-approval-dir",
                )?;
                let esp_approval_dir = esp_approval_dir.context(
                    "Migration cancellation requires --esp-uki-dir and --esp-approval-dir",
                )?;
                #[cfg(debug_assertions)]
                let mut tpm = connect_coordinator_tpm(&tcti)?;
                #[cfg(not(debug_assertions))]
                let mut tpm = connect_coordinator_tpm()?;
                let publisher = FilesystemCandidatePublisher::new(esp_uki_dir, esp_approval_dir)?;
                request_migration_cancel(&paths, &mut tpm, &publisher)?;
            } else {
                request_cancel(&paths)?;
            }
            println!("CANCEL_REQUESTED");
        }
        #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
        Command::ReconcileProtected {
            intent,
            esp_uki_dir,
            esp_approval_dir,
        } => {
            use omafaze_disk::{
                tpm::native::issuer::{execute_prepared, recover_pending},
                transaction::tuple_repository::{
                    active_allows_migration_reconcile_protected,
                    active_allows_recovery_reconcile_protected, prepare_active_for_issuer,
                    prepare_active_for_issuer_for_issuer,
                },
            };
            use std::ops::ControlFlow;

            let (intent, intent_sha256, manifest) = parse_intent_identity(&intent)?;
            let paths = RolloutPaths::default();
            let identity = (intent_sha256, manifest);
            if intent.schema_version == 2 {
                ensure!(
                    active_allows_migration_reconcile_protected(&paths, identity)?,
                    "Protected reconciliation does not accept non-cancelled migration intents; migration deployment is disabled"
                );
            } else if intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                ensure!(
                    active_allows_recovery_reconcile_protected(&paths, identity)?,
                    "Protected reconciliation does not accept recovery recalibration outside qualified builds or exact physical identity"
                );
            } else {
                ensure!(
                    intent.schema_version == 1,
                    "Protected reconciliation does not accept unsupported intent schema versions"
                );
            }
            let issuer = Path::new("/var/lib/omafaze-disk/issuer");
            let publisher = FilesystemCandidatePublisher::new(esp_uki_dir, esp_approval_dir)?;
            recover_pending(issuer, identity)?;
            let mut tpm = connect_protected_issuer_tpm()?;
            for _ in 0..3 {
                let prepared = if intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                    #[cfg(any(
                        all(feature = "disposable-issuer", not(feature = "production-issuer")),
                        all(feature = "production-issuer", not(feature = "disposable-issuer"))
                    ))]
                    {
                        let snapshot = read_idle_issuer_snapshot(issuer, &mut tpm)?;
                        prepare_active_for_issuer_for_issuer(
                            &paths,
                            Some(&snapshot),
                            &mut tpm,
                            &publisher,
                            identity,
                        )?
                    }
                    #[cfg(not(any(
                        all(feature = "disposable-issuer", not(feature = "production-issuer")),
                        all(feature = "production-issuer", not(feature = "disposable-issuer"))
                    )))]
                    {
                        let _ = prepare_active_for_issuer_for_issuer;
                        anyhow::bail!(
                            "Forward-recovery recalibration is disabled outside qualified disposable or production builds"
                        );
                    }
                } else {
                    prepare_active_for_issuer(&paths, &mut tpm, &publisher, identity)?
                };
                match prepared {
                    ControlFlow::Break(plan) => {
                        execute_prepared(&paths, &publisher, issuer, plan)?;
                    }
                    ControlFlow::Continue(outcome) => {
                        match outcome {
                            RolloutStepOutcome::AwaitingCandidateBoot => {
                                println!("AWAITING_CANDIDATE_BOOT")
                            }
                            RolloutStepOutcome::Complete => println!("COMPLETE"),
                        }
                        return Ok(());
                    }
                }
            }
            anyhow::bail!("Protected rollout exceeded the preparation step bound");
        }
        #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
        Command::CommitMigrationFirmwareUpdate { intent } => {
            let (intent, intent_sha256, manifest) = parse_intent_identity(&intent)?;
            ensure!(
                intent.schema_version == 2,
                "Firmware update commitment requires a schema_version 2 migration intent"
            );
            let paths = RolloutPaths::default();
            let mut tpm = connect_protected_issuer_tpm()?;
            commit_migration_firmware_update(&paths, &mut tpm, (intent_sha256, manifest))?;
            println!("FIRMWARE_UPDATE_COMMITTED");
        }
        #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
        Command::ApplyMigrationDbx { intent } => {
            let (intent, intent_sha256, manifest) = parse_intent_identity(&intent)?;
            ensure!(
                intent.schema_version == 2,
                "Dbx application requires a schema_version 2 migration intent"
            );
            let paths = RolloutPaths::default();
            let mut tpm = connect_protected_issuer_tpm()?;
            match apply_migration_dbx_update(&paths, &mut tpm, (intent_sha256, manifest))? {
                MigrationDbxApplyOutcome::Applied => println!("DBX_APPLIED"),
                MigrationDbxApplyOutcome::AlreadyTarget => println!("DBX_ALREADY_TARGET"),
            }
        }
        #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
        Command::RecoverIssuerPending { intent } => {
            let (_, intent_sha256, manifest) = parse_intent_identity(&intent)?;
            omafaze_disk::tpm::native::issuer::recover_pending(
                Path::new("/var/lib/omafaze-disk/issuer"),
                (intent_sha256, manifest),
            )?;
            println!("ISSUER_PENDING_RECOVERED");
        }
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
            let files = read_staged_bundle(&bundle_dir)?;
            ensure!(
                files.intent.schema_version != RECOVERY_INTENT_SCHEMA_VERSION
                    || cfg!(any(
                        all(
                            feature = "disposable-issuer",
                            not(feature = "production-issuer")
                        ),
                        all(
                            feature = "production-issuer",
                            not(feature = "disposable-issuer")
                        )
                    )),
                "Forward-recovery recalibration is disabled outside qualified disposable or production builds"
            );
            #[cfg(debug_assertions)]
            let (paths, mut tpm) = (
                resolve_paths(lock_dir, active_dir, unprivileged)?,
                connect_coordinator_tpm(&tcti)?,
            );
            #[cfg(not(debug_assertions))]
            let (paths, mut tpm) = (resolve_protected_paths()?, connect_coordinator_tpm()?);

            let insyde_credentials = match &files.target_credentials {
                Some(bytes) => Some(decode_insyde_credentials_bundle(bytes)?),
                None => None,
            };
            let inputs = files.as_inputs(insyde_credentials.as_deref());
            if files.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION {
                #[cfg(any(
                    all(feature = "disposable-issuer", not(feature = "production-issuer")),
                    all(feature = "production-issuer", not(feature = "disposable-issuer"))
                ))]
                {
                    // Protected physical staging additionally requires
                    // PHYSICAL_INSYDE_RECOVERY_EXECUTION_ENABLED inside
                    // stage_recovery_rollout_in; read-only validation remains available.
                    stage_recovery_rollout(&paths, &mut tpm, &inputs)?;
                }
                #[cfg(not(any(
                    all(feature = "disposable-issuer", not(feature = "production-issuer")),
                    all(feature = "production-issuer", not(feature = "disposable-issuer"))
                )))]
                anyhow::bail!(
                    "Forward-recovery recalibration is disabled outside qualified disposable or production builds"
                );
            } else {
                stage_rollout(&paths, &mut tpm, &inputs)?;
            }
            println!("STAGED");
        }
        Command::ValidateBundle {
            bundle_dir,
            tcti,
            live_check,
            check_cancel_baseline,
        } => {
            let files = read_staged_bundle(&bundle_dir)?;
            let insyde_credentials = match &files.target_credentials {
                Some(bytes) => Some(decode_insyde_credentials_bundle(bytes)?),
                None => None,
            };
            let inputs = files.as_inputs(insyde_credentials.as_deref());
            #[cfg(debug_assertions)]
            let mut tpm = match &tcti {
                Some(name) => NativeTpm::connect_tcti(name)?,
                None => connect_coordinator_tpm("device:/dev/tpmrm0")?,
            };
            #[cfg(not(debug_assertions))]
            let mut tpm = match &tcti {
                Some(name) => NativeTpm::connect_tcti(name)?,
                None => connect_coordinator_tpm()?,
            };
            if check_cancel_baseline {
                check_migration_cancel_baseline(&mut tpm, &inputs)?;
                println!("MIGRATION_CANCEL_BASELINE_VERIFIED");
            } else if files.intent.schema_version == RECOVERY_INTENT_SCHEMA_VERSION && live_check {
                #[cfg(any(
                    all(feature = "disposable-issuer", not(feature = "production-issuer")),
                    all(feature = "production-issuer", not(feature = "disposable-issuer"))
                ))]
                {
                    let snapshot = read_idle_issuer_snapshot(
                        Path::new("/var/lib/omafaze-disk/issuer"),
                        &mut tpm,
                    )?;
                    validate_staged_bundle_with_issuer(
                        &mut tpm,
                        Some(&snapshot),
                        &inputs,
                        live_check,
                    )?;
                    println!("BUNDLE_VALIDATED");
                }
                #[cfg(not(any(
                    all(feature = "disposable-issuer", not(feature = "production-issuer")),
                    all(feature = "production-issuer", not(feature = "disposable-issuer"))
                )))]
                {
                    let _ = validate_staged_bundle_with_issuer;
                    anyhow::bail!(
                        "Forward-recovery live validation is disabled outside qualified disposable or production builds"
                    );
                }
            } else {
                let _ = validate_staged_bundle_with_issuer;
                validate_staged_bundle(&mut tpm, &inputs, live_check)?;
                println!("BUNDLE_VALIDATED");
            }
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
            ensure!(
                !cfg!(feature = "disposable-issuer"),
                "Protected issuer builds cannot use legacy exported grants"
            );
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

            let mut authority =
                LazyGrantAuthority::new(grant_device, paths.protected, GRANT_EXCHANGE_TIMEOUT);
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
    use omafaze_disk::policy::tuple::{Sha256Name, UkiTuple};
    use std::os::unix::net::UnixListener;

    #[test]
    fn open_grant_transport_rejects_symlinks_regular_files_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let deadline = Rc::new(Cell::new(Instant::now() + GRANT_EXCHANGE_TIMEOUT));
        let regular = dir.path().join("regular");
        std::fs::write(&regular, b"x").unwrap();
        assert!(open_grant_transport(&regular, false, Rc::clone(&deadline)).is_err());

        let symlink = dir.path().join("sym");
        std::os::unix::fs::symlink(&regular, &symlink).unwrap();
        assert!(open_grant_transport(&symlink, false, Rc::clone(&deadline)).is_err());

        let sock_path = dir.path().join("grant.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();
        assert!(open_grant_transport(&sock_path, false, Rc::clone(&deadline)).is_ok());
        assert!(open_grant_transport(&sock_path, true, Rc::clone(&deadline)).is_err());

        let fifo = dir.path().join("fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(c_fifo.to_str().unwrap())
                .status()
                .unwrap()
                .success()
        );
        assert!(open_grant_transport(&fifo, false, deadline).is_err());
    }

    #[test]
    fn trickle_and_incomplete_frames_fail_within_single_monotonic_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("grant.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf);
            // Trickle one byte every 60ms without finishing before the 180ms total deadline.
            for _ in 0..8 {
                if conn.write_all(b"{").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(60));
            }
        });

        let mut auth = LazyGrantAuthority::new(sock_path, false, Duration::from_millis(180));
        let start = Instant::now();
        let req = WriterGrantRequest {
            schema_version: 1,
            phase: "transition".into(),
            nv_index: 0x0150_2001,
            anchor_name: Sha256Name::from_digest([1; 32]),
            predecessor: [2; 32],
            commitment: [3; 32],
            closed_tuple: UkiTuple {
                values: [[4; 32]; 4],
            },
            nonce_tpm: vec![5; 32],
            cp_hash: Some([6; 32]),
            grant_ref: [7; 32],
            expiration_secs: 30,
        };
        assert!(auth.issue_grant(&req).is_err());
        assert!(start.elapsed() < Duration::from_millis(450));
        // Subsequent call remains poisoned.
        assert!(auth.issue_grant(&req).is_err());
        let _ = handle.join();

        // Incomplete frame followed by EOF also fails closed without hanging.
        let sock2 = dir.path().join("eof.sock");
        let listener2 = UnixListener::bind(&sock2).unwrap();
        let h2 = std::thread::spawn(move || {
            let (mut conn, _) = listener2.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(b"{\"schema_version\":1");
        });
        let mut auth2 = LazyGrantAuthority::new(sock2, false, Duration::from_secs(2));
        assert!(auth2.issue_grant(&req).is_err());
        let _ = h2.join();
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
