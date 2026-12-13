use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{Mode, OFlags, mkdirat, open, openat},
    io::Errno,
};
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

    // Group/world-writable directories are rejected unless the
    // sticky bit is set (e.g. /tmp 1777): without stickiness an
    // attacker could rename/replace components; with it, planted
    // components still fail the NOFOLLOW/owner checks in the walk.
    ensure!(
        metadata.mode() & 0o022 == 0 || metadata.mode() & 0o1000 != 0,
        "Directory is group or world writable without sticky bit"
    );

    if private {
        ensure!(
            metadata.mode() & 0o7777 == 0o700,
            "Private directory must have mode 0700"
        );
    }

    Ok(())
}

fn walk_protected_directory(path: &Path, expected_uid: u32, create_missing: bool) -> Result<File> {
    ensure!(path.is_absolute(), "Protected path must be absolute");

    let mut directory = File::from(open("/", DIRECTORY_FLAGS, Mode::empty())?);

    // The filesystem root itself is always root-owned; expected_uid
    // applies to the storage components below it (0 in production).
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
        let is_final = components.peek().is_none();

        directory = match openat(&directory, name, DIRECTORY_FLAGS, Mode::empty()) {
            Ok(opened) => File::from(opened),
            Err(Errno::NOENT) if create_missing => {
                // First-run creation: exactly one mkdirat attempt per
                // missing component, then reopen with NOFOLLOW and
                // verify like any pre-existing directory. A racing
                // creator (or a planted symlink) surfaces as EEXIST
                // here and is then rejected by the NOFOLLOW open /
                // verification below, never silently trusted.
                let mode = if is_final { 0o700 } else { 0o755 };
                match mkdirat(&directory, name, Mode::from_bits_truncate(mode)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("Creating protected component {name:?}"));
                    }
                }
                File::from(
                    openat(&directory, name, DIRECTORY_FLAGS, Mode::empty()).with_context(
                        || format!("Opening protected component {name:?} after creation"),
                    )?,
                )
            }
            Err(error) => {
                return Err(error).with_context(|| format!("Opening protected component {name:?}"));
            }
        };

        if is_final {
            verify_directory(&directory, expected_uid, true)?;
        } else if directory.metadata()?.uid() == expected_uid {
            verify_directory(&directory, expected_uid, false)?;
        } else {
            // Root-owned system intermediates (e.g. /var, /var/lib,
            // /tmp) are acceptable; any other owner is not.
            verify_directory(&directory, 0, false)?;
        }
    }

    Ok(directory)
}

pub fn open_protected_directory(path: &Path) -> Result<File> {
    walk_protected_directory(path, 0, false)
}

/// Open a protected directory, securely creating any missing
/// components first (intermediates 0755, final component 0700,
/// owner = `expected_uid`). Existing components are verified with
/// exactly the same rules as `open_protected_directory` and are
/// never silently repaired: wrong owner, group/world-writable
/// modes, symlinks, and non-directories all fail closed.
/// Idempotent and interruption-safe: a crash between components
/// leaves a verified prefix that the next call resumes from.
pub fn ensure_protected_directory(path: &Path) -> Result<File> {
    walk_protected_directory(path, 0, true)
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
    fn ensure_creates_nested_missing_components() {
        let dir = tempfile::tempdir().unwrap();
        let uid = File::open(dir.path()).unwrap().metadata().unwrap().uid();
        let target = dir.path().join("a/b/c");
        let opened = walk_protected_directory(&target, uid, true).unwrap();
        let meta = opened.metadata().unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.mode() & 0o7777, 0o700);
        for mid in ["a", "a/b"] {
            let m = fs::metadata(dir.path().join(mid)).unwrap();
            assert!(m.is_dir());
            assert_eq!(
                m.mode() & 0o022,
                0,
                "{mid} must not be group/world writable"
            );
        }
        // Idempotent: second ensure reuses existing verified dirs.
        walk_protected_directory(&target, uid, true).unwrap();
    }

    #[test]
    fn ensure_completes_partial_initialization() {
        let dir = tempfile::tempdir().unwrap();
        let uid = File::open(dir.path()).unwrap().metadata().unwrap().uid();
        fs::create_dir(dir.path().join("a")).unwrap();
        fs::set_permissions(dir.path().join("a"), fs::Permissions::from_mode(0o755)).unwrap();
        let target = dir.path().join("a/b");
        walk_protected_directory(&target, uid, true).unwrap();
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o7777, 0o700);
    }

    #[test]
    fn ensure_rejects_symlink_component() {
        let dir = tempfile::tempdir().unwrap();
        let uid = File::open(dir.path()).unwrap().metadata().unwrap().uid();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join("link")).unwrap();
        assert!(walk_protected_directory(&dir.path().join("link/sub"), uid, true).is_err());
    }

    #[test]
    fn ensure_rejects_file_component_and_wrong_mode() {
        let dir = tempfile::tempdir().unwrap();
        let uid = File::open(dir.path()).unwrap().metadata().unwrap().uid();
        fs::write(dir.path().join("afile"), b"x").unwrap();
        assert!(walk_protected_directory(&dir.path().join("afile/sub"), uid, true).is_err());

        let bad = dir.path().join("badmode");
        fs::create_dir(&bad).unwrap();
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(walk_protected_directory(&bad, uid, true).is_err());
    }

    #[test]
    fn incorrect_owner_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let file = File::open(dir.path()).unwrap();

        let uid = file.metadata().unwrap().uid();

        assert!(verify_directory(&file, uid ^ 1, false,).is_err());
    }
}
