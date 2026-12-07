use rustix::fs::{
    AtFlags, FlockOperation, Mode, OFlags, flock, fsync, open, openat, renameat, unlinkat,
};
use std::{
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Publication {
    Unchanged,
    Replaced,
}

pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
enum StorageMode {
    Compatible,
    Protected { uid: u32 },
}

pub struct Storage {
    directory: File,
    _lock: File,
    mode: StorageMode,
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

#[cfg(feature = "fault-injection")]
fn fault_point(point: &str) {
    if std::env::var("OMAFAZE_TEST_FAULT").as_deref() == Ok(point) {
        println!("FAULT_POINT:{point}");
        std::io::stdout().flush().expect("flush fault marker");

        loop {
            std::thread::park();
        }
    }
}

#[cfg(not(feature = "fault-injection"))]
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
        let directory = crate::platform::protected::open_protected_directory(path)?;

        Ok(Self::acquire_directory(
            directory,
            StorageMode::Protected { uid: 0 },
        )?)
    }

    fn acquire_directory(directory: File, mode: StorageMode) -> Result<Self, StorageError> {
        let lock = File::from(openat(
            &directory,
            ".omafaze-transaction.lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )?);

        Self::validate_storage_file(&lock, "transaction lock", mode)?;

        flock(&lock, FlockOperation::NonBlockingLockExclusive)?;

        Ok(Self {
            directory,
            _lock: lock,
            mode,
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

    fn open_existing(&self, name: &str) -> Result<Option<File>, StorageError> {
        validate_name(name)?;

        let fd = match openat(
            &self.directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };

        let file = File::from(fd);

        Self::validate_storage_file(&file, name, self.mode)?;

        Ok(Some(file))
    }

    fn read_bounded(file: &mut File, name: &str) -> Result<Vec<u8>, StorageError> {
        if file.metadata()?.len() > MAX_FILE_BYTES as u64 {
            return Err(StorageError::FileTooLarge(name.into()));
        }

        let mut data = Vec::new();

        file.take(MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut data)?;

        if data.len() > MAX_FILE_BYTES {
            return Err(StorageError::FileTooLarge(name.into()));
        }

        Ok(data)
    }

    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>, StorageError> {
        match self.open_existing(name)? {
            Some(mut file) => Ok(Some(Self::read_bounded(&mut file, name)?)),
            None => Ok(None),
        }
    }

    pub fn recover_orphan(&mut self, name: &str) -> Result<bool, StorageError> {
        validate_name(name)?;

        let temporary = format!(".omafaze-{name}.tmp");

        let fd = match openat(
            &self.directory,
            temporary.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => {
                fsync(&self.directory)?;
                return Ok(false);
            }
            Err(error) => return Err(error.into()),
        };

        let file = File::from(fd);

        Self::validate_storage_file(&file, &temporary, self.mode)?;

        if file.metadata()?.uid() != self._lock.metadata()?.uid() {
            return Err(StorageError::UnsafeFile(temporary));
        }

        unlinkat(&self.directory, temporary.as_str(), AtFlags::empty())?;

        fsync(&self.directory)?;

        Ok(true)
    }

    pub fn publish(&self, name: &str, data: &[u8]) -> Result<Publication, StorageError> {
        validate_name(name)?;

        if data.len() > MAX_FILE_BYTES {
            return Err(StorageError::FileTooLarge(name.into()));
        }

        if let Some(mut existing) = self.open_existing(name)?
            && Self::read_bounded(&mut existing, name)? == data
        {
            fsync(&existing)?;
            fsync(&self.directory)?;
            return Ok(Publication::Unchanged);
        }

        let temporary = format!(".omafaze-{name}.tmp");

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

            renameat(&self.directory, temporary.as_str(), &self.directory, name)?;

            fault_point("AFTER_RENAME");

            fsync(&self.directory)?;
            fault_point("AFTER_DIRECTORY_SYNC");

            Ok(())
        })();

        if result.is_err() {
            let _ = unlinkat(&self.directory, temporary.as_str(), AtFlags::empty());
        }

        result?;

        Ok(Publication::Replaced)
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
}
