use super::protected::ensure_protected_directory;
use anyhow::{Result, ensure};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, openat};
use std::{fs::File, os::unix::fs::MetadataExt, path::Path};

pub struct GlobalTransactionLock {
    _file: File,
}

impl GlobalTransactionLock {
    pub fn acquire() -> Result<Self> {
        // The runtime lock directory is created by early-unlock in
        // enrolled boots, but status/staging commands must also work
        // from native Type #1 and recovery boots before any enrolled
        // rollout. Securely create missing components (existing
        // components are verified, never repaired), preserving all
        // ownership/mode/locking guarantees below.
        let directory = ensure_protected_directory(Path::new("/run/omafaze-disk"))?;

        Self::acquire_in(&directory, 0)
    }

    pub fn acquire_in_dir(directory: &File, expected_uid: u32) -> Result<Self> {
        Self::acquire_in(directory, expected_uid)
    }

    fn acquire_in(directory: &File, expected_uid: u32) -> Result<Self> {
        let file = File::from(openat(
            directory,
            "transaction.lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )?);

        let metadata = file.metadata()?;

        ensure!(metadata.is_file(), "Global lock is not a regular file");

        ensure!(metadata.nlink() == 1, "Unexpected global lock link count");

        ensure!(
            metadata.uid() == expected_uid,
            "Unexpected global lock owner"
        );

        ensure!(
            metadata.mode() & 0o7777 == 0o600,
            "Global lock must have mode 0600"
        );

        flock(&file, FlockOperation::NonBlockingLockExclusive)?;

        Ok(Self { _file: file })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    #[test]
    fn concurrent_global_lock_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let file = File::open(dir.path()).unwrap();
        let uid = file.metadata().unwrap().uid();

        let first = GlobalTransactionLock::acquire_in(&file, uid).unwrap();

        assert!(GlobalTransactionLock::acquire_in(&file, uid).is_err());

        drop(first);

        GlobalTransactionLock::acquire_in(&file, uid).unwrap();
    }

    #[test]
    fn symlink_lock_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");

        fs::write(&target, b"unchanged").unwrap();

        symlink(&target, dir.path().join("transaction.lock")).unwrap();

        let file = File::open(dir.path()).unwrap();
        let uid = file.metadata().unwrap().uid();

        assert!(GlobalTransactionLock::acquire_in(&file, uid).is_err());

        assert_eq!(fs::read(target).unwrap(), b"unchanged");
    }

    #[test]
    fn hardlinked_lock_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");

        fs::write(&target, b"").unwrap();

        fs::hard_link(&target, dir.path().join("transaction.lock")).unwrap();

        let file = File::open(dir.path()).unwrap();
        let uid = file.metadata().unwrap().uid();

        assert!(GlobalTransactionLock::acquire_in(&file, uid).is_err());
    }

    #[test]
    fn insecure_lock_permissions_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("transaction.lock");

        fs::write(&lock, b"").unwrap();

        fs::set_permissions(&lock, fs::Permissions::from_mode(0o666)).unwrap();

        let file = File::open(dir.path()).unwrap();
        let uid = file.metadata().unwrap().uid();

        assert!(GlobalTransactionLock::acquire_in(&file, uid).is_err());
    }

    #[test]
    fn incorrect_lock_owner_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let file = File::open(dir.path()).unwrap();
        let uid = file.metadata().unwrap().uid();

        assert!(GlobalTransactionLock::acquire_in(&file, uid ^ 1).is_err());
    }
}
