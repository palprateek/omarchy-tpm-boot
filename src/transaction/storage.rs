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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Publication {
    Unchanged,
    Replaced,
}

pub struct Storage {
    directory: File,
    _lock: File,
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

        let lock = File::from(openat(
            &directory,
            ".omafaze-transaction.lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )?);

        validate_file(&lock, "transaction lock")?;

        flock(&lock, FlockOperation::NonBlockingLockExclusive)?;

        Ok(Self {
            directory,
            _lock: lock,
        })
    }

    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>, StorageError> {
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

        let mut file = File::from(fd);

        validate_file(&file, name)?;

        let mut data = Vec::new();
        file.read_to_end(&mut data)?;

        Ok(Some(data))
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

        validate_file(&file, &temporary)?;

        if file.metadata()?.uid() != self._lock.metadata()?.uid() {
            return Err(StorageError::UnsafeFile(temporary));
        }

        unlinkat(&self.directory, temporary.as_str(), AtFlags::empty())?;

        fsync(&self.directory)?;

        Ok(true)
    }

    pub fn publish(&self, name: &str, data: &[u8]) -> Result<Publication, StorageError> {
        validate_name(name)?;

        if self.read(name)?.as_deref() == Some(data) {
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
