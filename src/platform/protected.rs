use anyhow::{Context, Result, ensure};
use rustix::fs::{Mode, OFlags, open, openat};
use std::{
    fs::File,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn verify_directory(directory: &File, expected_uid: u32, private: bool) -> Result<()> {
    let metadata = directory.metadata()?;

    ensure!(metadata.is_dir(), "Expected a directory");

    ensure!(metadata.uid() == expected_uid, "Unexpected directory owner");

    ensure!(
        metadata.mode() & 0o022 == 0,
        "Directory is group or world writable"
    );

    if private {
        ensure!(
            metadata.mode() & 0o7777 == 0o700,
            "Private directory must have mode 0700"
        );
    }

    Ok(())
}

pub fn open_protected_directory(path: &Path) -> Result<File> {
    ensure!(path.is_absolute(), "Protected path must be absolute");

    let mut directory = File::from(open("/", DIRECTORY_FLAGS, Mode::empty())?);

    verify_directory(&directory, 0, false)?;

    let mut components = path.components().peekable();

    ensure!(
        matches!(components.next(), Some(Component::RootDir)),
        "Expected filesystem root"
    );

    ensure!(
        components.peek().is_some(),
        "Cannot use filesystem root as private storage"
    );

    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            anyhow::bail!("Unsupported protected path component");
        };

        directory = File::from(
            openat(&directory, name, DIRECTORY_FLAGS, Mode::empty())
                .with_context(|| format!("Opening protected component {name:?}"))?,
        );

        verify_directory(&directory, 0, components.peek().is_none())?;
    }

    Ok(directory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn relative_path_rejected() {
        assert!(open_protected_directory(Path::new("relative/path")).is_err());
    }

    #[test]
    fn root_directory_rejected() {
        assert!(open_protected_directory(Path::new("/")).is_err());
    }

    #[test]
    fn parent_traversal_rejected() {
        assert!(open_protected_directory(Path::new("/var/../var/lib")).is_err());
    }

    #[test]
    fn nonprivate_directory_rejected() {
        let dir = tempfile::tempdir().unwrap();

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();

        let file = File::open(dir.path()).unwrap();
        let uid = file.metadata().unwrap().uid();

        assert!(verify_directory(&file, uid, true).is_err());
    }

    #[test]
    fn private_directory_accepted() {
        let dir = tempfile::tempdir().unwrap();

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let file = File::open(dir.path()).unwrap();
        let uid = file.metadata().unwrap().uid();

        verify_directory(&file, uid, true).unwrap();
    }

    #[test]
    fn writable_directory_rejected() {
        let dir = tempfile::tempdir().unwrap();

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();

        let file = File::open(dir.path()).unwrap();
        let uid = file.metadata().unwrap().uid();

        assert!(verify_directory(&file, uid, false).is_err());
    }

    #[test]
    fn incorrect_owner_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let file = File::open(dir.path()).unwrap();

        let uid = file.metadata().unwrap().uid();

        assert!(verify_directory(&file, uid ^ 1, false,).is_err());
    }
}
