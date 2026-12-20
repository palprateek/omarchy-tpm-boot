use rustix::fs::{
    AtFlags, Dir, FlockOperation, Mode, OFlags, flock, fsync, open, openat, renameat, unlinkat,
};
use std::{
    cell::Cell,
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Filesystem error: {0}")]
    Filesystem(#[from] rustix::io::Errno),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Unsafe filename: {0}")]
    InvalidName(String),

    #[error("Unsafe file type or link count: {0}")]
    UnsafeFile(String),

    #[error("File exceeds storage size limit: {0}")]
    FileTooLarge(String),

    #[error("Publication durability uncertain for {name}; reconcile before proceeding: {source}")]
    DurabilityUncertain {
        name: String,
        #[source]
        source: rustix::io::Errno,
    },

    #[error("Storage has an unresolved publication failure; stop and reconcile external state")]
    RecoveryRequired,

    #[error("{primary}; temporary file cleanup failed: {cleanup}")]
    Cleanup {
        #[source]
        primary: Box<Self>,
        cleanup: rustix::io::Errno,
    },

    #[error("Directory exceeds the inventory limit of {0} entries")]
    InventoryLimit(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Publication {
    Unchanged,
    Replaced,
}

// The local Omarchy initramfs images exceed 64 MiB. Keep headroom
// while leaving the repository's overall memory bound independent.
pub const MAX_FILE_BYTES: usize = 192 * 1024 * 1024;
const LOCK_NAME: &str = ".omafaze-transaction.lock";
const FILE_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

pub(super) fn temporary_name(name: &str) -> String {
    format!(".omafaze-{name}.tmp")
}

#[derive(Debug, Clone, Copy)]
enum StorageMode {
    Compatible,
    Protected { uid: u32 },
}

pub struct Storage {
    directory: File,
    _lock: File,
    mode: StorageMode,
    recovery_required: Cell<bool>,
}

impl Drop for Storage {
    fn drop(&mut self) {
        // CLOEXEC does not release a forked child's copy until exec.
        let _ = flock(&self._lock, FlockOperation::Unlock);
    }
}

fn validate_name(name: &str) -> Result<(), StorageError> {
    if name.is_empty()
        || name.len() > 200
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(StorageError::InvalidName(name.into()));
    }

    Ok(())
}

fn validate_file(file: &File, name: &str) -> Result<(), StorageError> {
    let metadata = file.metadata()?;

    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(StorageError::UnsafeFile(name.into()));
    }

    Ok(())
}

#[cfg(all(feature = "fault-injection", debug_assertions))]
fn fault_point(point: &str) {
    if std::env::var("OMAFAZE_TEST_FAULT").as_deref() == Ok(point) {
        println!("FAULT_POINT:{point}");
        std::io::stdout().flush().expect("flush fault marker");

        loop {
            std::thread::park();
        }
    }
}

#[cfg(not(all(feature = "fault-injection", debug_assertions)))]
fn fault_point(_point: &str) {}

impl Storage {
    pub fn acquire(path: &Path) -> Result<Self, StorageError> {
        let directory = File::from(open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);

        Self::acquire_directory(directory, StorageMode::Compatible)
    }

    pub fn acquire_protected(path: &Path) -> anyhow::Result<Self> {
        // First-run safe: missing components are created securely
        // (see ensure_protected_directory); existing components are
        // verified with the same strict rules as before.
        let directory = crate::platform::protected::ensure_protected_directory(path)?;

        Ok(Self::acquire_directory(
            directory,
            StorageMode::Protected { uid: 0 },
        )?)
    }

    #[cfg(feature = "tss-esapi")]
    pub(crate) fn acquire_existing_protected(path: &Path) -> anyhow::Result<Self> {
        let directory = crate::platform::protected::open_protected_directory(path)?;
        Ok(Self::acquire_directory(
            directory,
            StorageMode::Protected { uid: 0 },
        )?)
    }

    /// Borrow the pinned directory descriptor for filesystem checks (for
    /// example, verifying `fstatfs` on runtime tmpfs storage).
    pub fn directory(&self) -> &File {
        &self.directory
    }

    #[cfg(feature = "tss-esapi")]
    pub(crate) fn is_protected(&self) -> bool {
        matches!(self.mode, StorageMode::Protected { .. })
    }

    fn acquire_directory(directory: File, mode: StorageMode) -> Result<Self, StorageError> {
        let lock = match openat(
            &directory,
            LOCK_NAME,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | FILE_FLAGS,
            Mode::from_bits_truncate(0o600),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::EXIST) => {
                Self::open_regular(&directory, LOCK_NAME, mode, OFlags::RDWR)?
                    .ok_or(rustix::io::Errno::NOENT)?
            }
            Err(error) => return Err(error.into()),
        };

        Self::validate_storage_file(&lock, "transaction lock", mode)?;

        flock(&lock, FlockOperation::NonBlockingLockExclusive)?;

        Ok(Self {
            directory,
            _lock: lock,
            mode,
            recovery_required: Cell::new(false),
        })
    }

    fn validate_storage_file(
        file: &File,
        name: &str,
        mode: StorageMode,
    ) -> Result<(), StorageError> {
        validate_file(file, name)?;

        if let StorageMode::Protected { uid } = mode {
            let metadata = file.metadata()?;

            if metadata.uid() != uid || metadata.mode() & 0o7777 != 0o600 {
                return Err(StorageError::UnsafeFile(name.into()));
            }
        }

        Ok(())
    }

    fn inspect(
        directory: &File,
        name: &str,
        mode: StorageMode,
    ) -> Result<Option<File>, StorageError> {
        // O_PATH inspects the directory entry without opening devices or FIFOs for I/O.
        let fd = match openat(directory, name, OFlags::PATH | FILE_FLAGS, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };

        let file = File::from(fd);

        Self::validate_storage_file(&file, name, mode)?;

        Ok(Some(file))
    }

    fn open_regular(
        directory: &File,
        name: &str,
        mode: StorageMode,
        access: OFlags,
    ) -> Result<Option<File>, StorageError> {
        let Some(inspected) = Self::inspect(directory, name, mode)? else {
            return Ok(None);
        };
        // The directory must be controlled by the caller, or protected against
        // non-cooperating writers in protected mode.
        let file = File::from(openat(directory, name, access | FILE_FLAGS, Mode::empty())?);
        Self::validate_storage_file(&file, name, mode)?;
        let before = inspected.metadata()?;
        let after = file.metadata()?;
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(StorageError::UnsafeFile(name.into()));
        }
        Ok(Some(file))
    }

    fn read_bounded(file: &mut File, name: &str, limit: usize) -> Result<Vec<u8>, StorageError> {
        let size = file.metadata()?.len();
        if size > limit as u64 {
            return Err(StorageError::FileTooLarge(name.into()));
        }

        let mut data = Vec::with_capacity(size as usize);

        file.take(limit as u64 + 1).read_to_end(&mut data)?;

        if data.len() > limit {
            return Err(StorageError::FileTooLarge(name.into()));
        }

        Ok(data)
    }

    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.read_with_limit(name, MAX_FILE_BYTES)
    }

    pub(crate) fn read_with_limit(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        validate_name(name)?;
        match Self::open_regular(&self.directory, name, self.mode, OFlags::RDONLY)? {
            Some(mut file) => Ok(Some(Self::read_bounded(&mut file, name, limit)?)),
            None => Ok(None),
        }
    }

    pub(super) fn inventory(&self, limit: usize) -> Result<Vec<Vec<u8>>, StorageError> {
        let mut entries = Vec::new();
        for entry in Dir::read_from(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") || name == LOCK_NAME.as_bytes() {
                continue;
            }
            if entries.len() == limit {
                return Err(StorageError::InventoryLimit(limit));
            }
            entries.push(name.to_vec());
        }
        Ok(entries)
    }

    pub(super) fn inspect_temporary(&self, name: &str, limit: usize) -> Result<bool, StorageError> {
        let Some(file) = Self::inspect(&self.directory, name, self.mode)? else {
            return Ok(false);
        };
        let metadata = file.metadata()?;
        if metadata.uid() != self._lock.metadata()?.uid() {
            return Err(StorageError::UnsafeFile(name.into()));
        }
        if metadata.len() > limit as u64 {
            return Err(StorageError::FileTooLarge(name.into()));
        }
        Ok(true)
    }

    pub(super) fn inspect_file(&self, name: &str, limit: usize) -> Result<bool, StorageError> {
        let Some(file) = Self::inspect(&self.directory, name, self.mode)? else {
            return Ok(false);
        };
        if file.metadata()?.len() > limit as u64 {
            return Err(StorageError::FileTooLarge(name.into()));
        }
        Ok(true)
    }

    pub fn recover_orphan(&mut self, name: &str) -> Result<bool, StorageError> {
        self.require_writable()?;
        validate_name(name)?;
        let temporary = temporary_name(name);
        let existed = self.inspect_temporary(&temporary, MAX_FILE_BYTES)?;
        if existed {
            unlinkat(&self.directory, temporary.as_str(), AtFlags::empty())
                .map_err(|source| self.entry_operation_error(name, source))?;
        }
        // Even an absent temporary file may follow an interrupted rename or unlink.
        self.confirm_durability(name, |directory| fsync(directory))?;
        Ok(existed)
    }

    #[cfg(feature = "tss-esapi")]
    pub(crate) fn has_pending_publication(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<bool, StorageError> {
        validate_name(name)?;
        self.inspect_temporary(&temporary_name(name), limit)
    }

    pub fn publish(&self, name: &str, data: &[u8]) -> Result<Publication, StorageError> {
        self.publish_with_sync(name, data, |directory| fsync(directory))
    }

    fn confirm_durability(
        &self,
        name: &str,
        sync: impl FnOnce(&File) -> rustix::io::Result<()>,
    ) -> Result<(), StorageError> {
        sync(&self.directory).map_err(|source| self.uncertain(name, source))
    }

    fn uncertain(&self, name: &str, source: rustix::io::Errno) -> StorageError {
        self.recovery_required.set(true);
        StorageError::DurabilityUncertain {
            name: name.into(),
            source,
        }
    }

    fn entry_operation_error(&self, name: &str, source: rustix::io::Errno) -> StorageError {
        if source == rustix::io::Errno::IO {
            self.uncertain(name, source)
        } else {
            source.into()
        }
    }

    fn require_writable(&self) -> Result<(), StorageError> {
        if self.recovery_required.get() {
            return Err(StorageError::RecoveryRequired);
        }
        Ok(())
    }

    fn publish_with_sync(
        &self,
        name: &str,
        data: &[u8],
        sync_directory: impl FnOnce(&File) -> rustix::io::Result<()>,
    ) -> Result<Publication, StorageError> {
        self.require_writable()?;
        validate_name(name)?;

        if data.len() > MAX_FILE_BYTES {
            return Err(StorageError::FileTooLarge(name.into()));
        }

        if let Some(mut existing) =
            Self::open_regular(&self.directory, name, self.mode, OFlags::RDONLY)?
            && Self::read_bounded(&mut existing, name, MAX_FILE_BYTES)? == data
        {
            fsync(&existing).map_err(|source| self.uncertain(name, source))?;
            self.confirm_durability(name, sync_directory)?;
            return Ok(Publication::Unchanged);
        }

        let temporary = temporary_name(name);

        let mut file = File::from(openat(
            &self.directory,
            temporary.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )?);

        let result = (|| -> Result<(), StorageError> {
            Self::validate_storage_file(&file, &temporary, self.mode)?;

            file.write_all(data)?;

            fsync(&file)?;
            fault_point("AFTER_FILE_SYNC");

            Ok(())
        })();

        if let Err(primary) = result {
            return Err(self.cleanup_publication(&temporary, primary));
        }

        if let Err(source) = renameat(&self.directory, temporary.as_str(), &self.directory, name) {
            if source == rustix::io::Errno::IO {
                return Err(self.uncertain(name, source));
            }
            return Err(self.cleanup_publication(&temporary, source.into()));
        }

        fault_point("AFTER_RENAME");
        // VFAT rename can dirty the file inode again at its new directory slot.
        fsync(&file).map_err(|source| self.uncertain(name, source))?;
        self.confirm_durability(name, sync_directory)?;
        fault_point("AFTER_DIRECTORY_SYNC");

        Ok(Publication::Replaced)
    }

    fn cleanup_publication(&self, temporary: &str, primary: StorageError) -> StorageError {
        let cleanup = unlinkat(&self.directory, temporary, AtFlags::empty())
            .and_then(|()| fsync(&self.directory));
        match cleanup {
            Ok(()) => primary,
            Err(cleanup) => {
                self.recovery_required.set(true);
                StorageError::Cleanup {
                    primary: Box::new(primary),
                    cleanup,
                }
            }
        }
    }
}

#[cfg(test)]
mod protected_tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn protected_storage(path: &Path) -> Storage {
        let directory = File::open(path).unwrap();
        let uid = directory.metadata().unwrap().uid();

        Storage::acquire_directory(directory, StorageMode::Protected { uid }).unwrap()
    }

    #[test]
    fn protected_publication_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let storage = protected_storage(dir.path());

        storage.publish("policy.json", b"data").unwrap();

        assert_eq!(storage.read("policy.json").unwrap().unwrap(), b"data");

        let metadata = fs::metadata(dir.path().join("policy.json")).unwrap();

        assert_eq!(metadata.mode() & 0o7777, 0o600);
    }

    #[test]
    fn insecure_protected_file_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let storage = protected_storage(dir.path());
        let path = dir.path().join("policy.json");

        fs::write(&path, b"original").unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(storage.read("policy.json").is_err());

        assert!(storage.publish("policy.json", b"replacement").is_err());

        assert_eq!(fs::read(path).unwrap(), b"original");
    }

    #[test]
    fn insecure_protected_lock_rejected() {
        let dir = tempfile::tempdir().unwrap();

        let path = dir.path().join(".omafaze-transaction.lock");

        fs::write(&path, b"").unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();

        let directory = File::open(dir.path()).unwrap();
        let uid = directory.metadata().unwrap().uid();

        assert!(Storage::acquire_directory(directory, StorageMode::Protected { uid },).is_err());
    }

    #[test]
    fn insecure_protected_orphan_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mut storage = protected_storage(dir.path());

        let path = dir.path().join(".omafaze-policy.json.tmp");

        fs::write(&path, b"preserve").unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(storage.recover_orphan("policy.json").is_err());

        assert!(path.exists());
    }

    #[test]
    fn incorrect_file_owner_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");

        fs::write(&path, b"data").unwrap();

        let file = File::open(path).unwrap();
        let uid = file.metadata().unwrap().uid();

        assert!(
            Storage::validate_storage_file(
                &file,
                "policy.json",
                StorageMode::Protected { uid: uid ^ 1 },
            )
            .is_err()
        );
    }

    #[test]
    fn oversized_file_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let storage = protected_storage(dir.path());

        let path = dir.path().join("large.bin");

        let file = File::create(&path).unwrap();

        file.set_len(MAX_FILE_BYTES as u64 + 1).unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        assert!(matches!(
            storage.read("large.bin"),
            Err(StorageError::FileTooLarge(_))
        ));
    }

    #[test]
    fn descriptor_survives_path_rename() {
        let dir = tempfile::tempdir().unwrap();

        let original = dir.path().join("original");
        let moved = dir.path().join("moved");

        fs::create_dir(&original).unwrap();

        let storage = protected_storage(&original);

        fs::rename(&original, &moved).unwrap();
        fs::create_dir(&original).unwrap();

        storage.publish("policy.json", b"data").unwrap();

        assert!(!original.join("policy.json").exists());

        assert_eq!(fs::read(moved.join("policy.json")).unwrap(), b"data");
    }

    #[test]
    fn post_rename_sync_failure_requires_reconciliation() {
        let dir = tempfile::tempdir().unwrap();
        let storage = protected_storage(dir.path());
        storage.publish("policy.json", b"old").unwrap();

        let error = storage
            .publish_with_sync("policy.json", b"new", |_| Err(rustix::io::Errno::IO))
            .unwrap_err();
        assert!(
            matches!(error, StorageError::DurabilityUncertain { name, .. } if name == "policy.json")
        );
        assert_eq!(storage.read("policy.json").unwrap().unwrap(), b"new");
        assert!(!dir.path().join(temporary_name("policy.json")).exists());
        assert!(matches!(
            storage.publish("policy.json", b"new"),
            Err(StorageError::RecoveryRequired)
        ));
    }

    #[test]
    fn unchanged_publication_does_not_hide_sync_failure() {
        let dir = tempfile::tempdir().unwrap();
        let storage = protected_storage(dir.path());
        storage.publish("policy.json", b"data").unwrap();

        assert!(matches!(
            storage.publish_with_sync("policy.json", b"data", |_| Err(rustix::io::Errno::IO)),
            Err(StorageError::DurabilityUncertain { .. })
        ));
    }

    #[test]
    fn prepublication_cleanup_preserves_primary_error() {
        let dir = tempfile::tempdir().unwrap();
        let storage = protected_storage(dir.path());
        let temporary = temporary_name("policy.json");
        fs::write(dir.path().join(&temporary), b"partial").unwrap();

        assert!(matches!(
            storage.cleanup_publication(&temporary, rustix::io::Errno::NOSPC.into()),
            StorageError::Filesystem(rustix::io::Errno::NOSPC)
        ));
        assert!(!dir.path().join(&temporary).exists());
    }

    #[test]
    fn cleanup_unlink_failure_preserves_both_errors() {
        let dir = tempfile::tempdir().unwrap();
        let storage = protected_storage(dir.path());
        let temporary = temporary_name("policy.json");
        fs::create_dir(dir.path().join(&temporary)).unwrap();

        match storage.cleanup_publication(&temporary, rustix::io::Errno::NOSPC.into()) {
            StorageError::Cleanup { primary, cleanup } => {
                assert!(matches!(
                    *primary,
                    StorageError::Filesystem(rustix::io::Errno::NOSPC)
                ));
                assert_eq!(cleanup, rustix::io::Errno::ISDIR);
            }
            error => panic!("expected both failures, got {error}"),
        }
        assert!(dir.path().join(&temporary).is_dir());
    }
}
