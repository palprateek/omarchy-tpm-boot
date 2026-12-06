use omafaze_disk::transaction::storage::{Publication, Storage};
use std::{
    fs,
    os::unix::fs::{MetadataExt, symlink},
};
use tempfile::tempdir;

#[test]
fn publish_new_file() {
    let dir = tempdir().unwrap();
    let storage = Storage::acquire(dir.path()).unwrap();

    assert_eq!(
        storage.publish("policy.json", b"candidate").unwrap(),
        Publication::Replaced
    );

    assert_eq!(storage.read("policy.json").unwrap().unwrap(), b"candidate");
}

#[test]
fn replace_existing_file() {
    let dir = tempdir().unwrap();
    let storage = Storage::acquire(dir.path()).unwrap();

    storage.publish("policy.json", b"previous").unwrap();
    storage.publish("policy.json", b"candidate").unwrap();

    assert_eq!(
        fs::read(dir.path().join("policy.json")).unwrap(),
        b"candidate"
    );
}

#[test]
fn unchanged_file_preserves_metadata() {
    let dir = tempdir().unwrap();
    let storage = Storage::acquire(dir.path()).unwrap();

    storage.publish("policy.json", b"candidate").unwrap();

    let path = dir.path().join("policy.json");
    let before = fs::metadata(&path).unwrap();

    for _ in 0..100 {
        assert_eq!(
            storage.publish("policy.json", b"candidate").unwrap(),
            Publication::Unchanged
        );
    }

    let after = fs::metadata(&path).unwrap();

    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
}

#[test]
fn concurrent_lock_rejected() {
    let dir = tempdir().unwrap();

    let first = Storage::acquire(dir.path()).unwrap();

    assert!(Storage::acquire(dir.path()).is_err());

    drop(first);

    assert!(Storage::acquire(dir.path()).is_ok());
}

#[test]
fn unsafe_names_rejected() {
    let dir = tempdir().unwrap();
    let storage = Storage::acquire(dir.path()).unwrap();

    for name in [
        "",
        "../escape",
        "/absolute",
        ".hidden",
        "nested/file",
        "file\\name",
        "file:stream",
    ] {
        assert!(storage.publish(name, b"data").is_err());
    }
}

#[test]
fn symlink_destination_rejected() {
    let dir = tempdir().unwrap();

    let target = dir.path().join("important");
    fs::write(&target, b"preserve").unwrap();

    symlink(&target, dir.path().join("policy.json")).unwrap();

    let storage = Storage::acquire(dir.path()).unwrap();

    assert!(storage.publish("policy.json", b"replace").is_err());
    assert_eq!(fs::read(target).unwrap(), b"preserve");
}

#[test]
fn hardlink_destination_rejected() {
    let dir = tempdir().unwrap();

    let target = dir.path().join("important");
    fs::write(&target, b"preserve").unwrap();

    fs::hard_link(&target, dir.path().join("policy.json")).unwrap();

    let storage = Storage::acquire(dir.path()).unwrap();

    assert!(storage.publish("policy.json", b"replace").is_err());
    assert_eq!(fs::read(target).unwrap(), b"preserve");
}

#[test]
fn directory_destination_rejected() {
    let dir = tempdir().unwrap();

    fs::create_dir(dir.path().join("policy.json")).unwrap();

    let storage = Storage::acquire(dir.path()).unwrap();

    assert!(storage.publish("policy.json", b"data").is_err());
}

#[test]
fn missing_file_returns_none() {
    let dir = tempdir().unwrap();
    let storage = Storage::acquire(dir.path()).unwrap();

    assert_eq!(storage.read("missing.json").unwrap(), None);
}

#[test]
fn temporary_file_collision_rejected() {
    let dir = tempdir().unwrap();

    let temporary = dir.path().join(".omafaze-policy.json.tmp");

    fs::write(&temporary, b"existing").unwrap();

    let storage = Storage::acquire(dir.path()).unwrap();

    assert!(storage.publish("policy.json", b"candidate").is_err());
    assert_eq!(fs::read(temporary).unwrap(), b"existing");
}

#[test]
fn symlink_lock_rejected() {
    let dir = tempdir().unwrap();

    let target = dir.path().join("important");
    fs::write(&target, b"preserve").unwrap();

    symlink(&target, dir.path().join(".omafaze-transaction.lock")).unwrap();

    assert!(Storage::acquire(dir.path()).is_err());
    assert_eq!(fs::read(target).unwrap(), b"preserve");
}

#[test]
fn successful_publication_leaves_no_temporary_file() {
    let dir = tempdir().unwrap();
    let storage = Storage::acquire(dir.path()).unwrap();

    storage.publish("policy.json", b"candidate").unwrap();

    assert!(!dir.path().join(".omafaze-policy.json.tmp").exists());
}

#[test]
fn orphan_recovery_allows_publication() {
    let dir = tempdir().unwrap();

    let temporary = dir.path().join(".omafaze-policy.json.tmp");

    fs::write(&temporary, b"interrupted").unwrap();

    let mut storage = Storage::acquire(dir.path()).unwrap();

    assert!(storage.recover_orphan("policy.json").unwrap());
    assert!(!temporary.exists());

    storage.publish("policy.json", b"candidate").unwrap();

    assert_eq!(storage.read("policy.json").unwrap().unwrap(), b"candidate");
}

#[test]
fn orphan_recovery_is_idempotent() {
    let dir = tempdir().unwrap();

    let mut storage = Storage::acquire(dir.path()).unwrap();

    for _ in 0..100 {
        assert!(!storage.recover_orphan("policy.json").unwrap());
    }
}

#[test]
fn orphan_recovery_preserves_destination() {
    let dir = tempdir().unwrap();

    let mut storage = Storage::acquire(dir.path()).unwrap();

    storage.publish("policy.json", b"previous").unwrap();

    fs::write(dir.path().join(".omafaze-policy.json.tmp"), b"interrupted").unwrap();

    assert!(storage.recover_orphan("policy.json").unwrap());

    assert_eq!(storage.read("policy.json").unwrap().unwrap(), b"previous");
}

#[test]
fn orphan_recovery_rejects_symlink() {
    let dir = tempdir().unwrap();

    let target = dir.path().join("important");

    fs::write(&target, b"preserve").unwrap();

    symlink(&target, dir.path().join(".omafaze-policy.json.tmp")).unwrap();

    let mut storage = Storage::acquire(dir.path()).unwrap();

    assert!(storage.recover_orphan("policy.json").is_err());

    assert_eq!(fs::read(target).unwrap(), b"preserve");
}

#[test]
fn orphan_recovery_rejects_hardlink() {
    let dir = tempdir().unwrap();

    let target = dir.path().join("important");

    fs::write(&target, b"preserve").unwrap();

    fs::hard_link(&target, dir.path().join(".omafaze-policy.json.tmp")).unwrap();

    let mut storage = Storage::acquire(dir.path()).unwrap();

    assert!(storage.recover_orphan("policy.json").is_err());

    assert_eq!(fs::read(target).unwrap(), b"preserve");
}

#[test]
fn orphan_recovery_rejects_directory() {
    let dir = tempdir().unwrap();

    fs::create_dir(dir.path().join(".omafaze-policy.json.tmp")).unwrap();

    let mut storage = Storage::acquire(dir.path()).unwrap();

    assert!(storage.recover_orphan("policy.json").is_err());
}

#[test]
fn orphan_recovery_preserves_unrelated_files() {
    let dir = tempdir().unwrap();

    let unrelated = dir.path().join(".omafaze-other.json.tmp");

    fs::write(&unrelated, b"preserve").unwrap();

    let mut storage = Storage::acquire(dir.path()).unwrap();

    assert!(!storage.recover_orphan("policy.json").unwrap());

    assert_eq!(fs::read(unrelated).unwrap(), b"preserve");
}

#[test]
fn orphan_recovery_rejects_unsafe_names() {
    let dir = tempdir().unwrap();

    let mut storage = Storage::acquire(dir.path()).unwrap();

    for name in ["", "../escape", "/absolute", ".hidden"] {
        assert!(storage.recover_orphan(name).is_err());
    }
}
