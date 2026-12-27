#!/usr/bin/env python3
"""Atomically restore canonical pending-candidate from a verified backup.

Root-only operator helper for the M6.1-D drill. Acquires the existing
locks in established order (omarchy-boot lock, then sync lock, then the
coordinator global transaction lock), verifies the backup hash manifest,
stages a verified replacement sibling on the same filesystem, and swaps
it with the canonical pending directory via renameat2(RENAME_EXCHANGE).
The drill-created directory is preserved under the state archive.
Fails closed (no change) if locks are contended, verification fails, or
atomic exchange is unsupported. Test overrides (M6_STATE_DIR,
M6_RUN_DIR, M6_BACKUP_DIR, M6_EXPECTED_UID, M6_TEST_MODE) exist only for
disposable-directory fixture tests; defaults are the physical paths.
"""
import ctypes
import errno
import fcntl
import hashlib
import os
import platform
import shutil
import sys
import time
from pathlib import Path

ALLOW_ENV_OVERRIDES = os.environ.get("OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES") == "1"


def _ov_env(name, default):
    return os.environ.get(name, default) if ALLOW_ENV_OVERRIDES else default


STATE = Path(_ov_env("M6_STATE_DIR", "/var/lib/omafaze-disk"))
RUN = Path(_ov_env("M6_RUN_DIR", "/run"))
BACKUP_ROOT = Path(_ov_env("M6_BACKUP_DIR", "/root/m6-drill-backup"))
EXPECTED_UID = int(_ov_env("M6_EXPECTED_UID", "0"))
TEST_MODE = _ov_env("M6_TEST_MODE", "") == "1"
PENDING = STATE / "pending-candidate"
ARCHIVE = STATE / "archive"
RENAME_EXCHANGE = 2
SYS_RENAMEAT2 = {"x86_64": 316, "aarch64": 276}.get(platform.machine())


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def hash_manifest(root: Path):
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            out[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def read_manifest(path: Path):
    out = {}
    if not path.exists():
        fail(f"backup manifest missing: {path}")
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        digest, rel = line.split(None, 1)
        out[rel[2:] if rel.startswith("./") else rel] = digest
    return out


class Lock:
    """One established lock file, with its native permission policy.

    Shell-created Omarchy/sync locks are root-owned 0644 (no group/other
    write); the Rust global transaction lock is exactly 0600. Existing
    files are never chmodded, unlinked, or replaced.
    """

    def __init__(self, path: Path, label: str, strict_0600: bool):
        self.label = label
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        create_mode = 0o600 if strict_0600 else 0o644
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, create_mode)
        st = os.fstat(fd)
        if not os.path.isfile(path) or st.st_nlink != 1:
            os.close(fd)
            fail(f"{label} lock file is not a regular single-link file: {path}")
        mode = st.st_mode & 0o777
        mode_ok = mode == 0o600 if strict_0600 else (mode & 0o022) == 0
        if st.st_uid != EXPECTED_UID or not mode_ok:
            os.close(fd)
            fail(f"{label} lock file owner/mode mismatch: {path} mode={oct(mode)}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            fail(f"{label} lock is contended: {path}")
        self.fd = fd
        self.identity = (st.st_dev, st.st_ino)
        self.verify_identity()

    def verify_identity(self):
        path_st = os.stat(self.path)
        fd_st = os.fstat(self.fd)
        if (path_st.st_dev, path_st.st_ino) != self.identity or (fd_st.st_dev, fd_st.st_ino) != self.identity:
            fail(f"{self.label} lock file identity changed: {self.path}")

    def close(self):
        os.close(self.fd)


def rename_exchange(parent_fd, name_a, name_b):
    if SYS_RENAMEAT2 is None:
        fail("renameat2 not available on this architecture")
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.syscall.argtypes = [
        ctypes.c_long,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    ret = libc.syscall(
        SYS_RENAMEAT2,
        parent_fd,
        os.fsencode(name_a),
        parent_fd,
        os.fsencode(name_b),
        RENAME_EXCHANGE,
    )
    if ret != 0:
        err = ctypes.get_errno()
        fail(f"renameat2(RENAME_EXCHANGE) failed: {os.strerror(err)} ({err})")


def set_ownership(root: Path):
    if TEST_MODE:
        return
    for path in [root, *root.rglob("*")]:
        os.chown(path, EXPECTED_UID, 0)
        if path.is_dir():
            os.chmod(path, 0o700)
        elif path.is_file():
            os.chmod(path, 0o600)


def main():
    if not TEST_MODE and os.geteuid() != 0:
        fail("must run as root: sudo python3 scripts/m6-restore-pending.py")
    backup = BACKUP_ROOT / "pending-before"
    manifest_path = BACKUP_ROOT / "pending-before.sha256"
    expected = read_manifest(manifest_path)
    backup_present = len(expected) > 0
    if backup_present and not backup.is_dir():
        fail(f"backup manifest present but backup directory missing: {backup}")
    if not backup_present and backup.exists():
        fail("empty (absent) backup manifest but backup directory exists")

    # Established lock order: sync outer locks first, then coordinator global.
    locks = [
        Lock(RUN / "omarchy-boot.lock", "omarchy-boot", strict_0600=False),
        Lock(RUN / "omafaze-omarchy-sync.lock", "omafaze-omarchy-sync", strict_0600=False),
    ]
    global_dir = RUN / "omafaze-disk"
    global_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    locks.append(Lock(global_dir / "transaction.lock", "global transaction", strict_0600=True))

    staged = None
    exchanged = False
    try:
        # Verify backup content before any mutation.
        if backup_present:
            actual_backup = hash_manifest(backup)
            if actual_backup != expected:
                fail("backup content does not match its verified manifest")
        # Stage replacement sibling on the same filesystem (same parent dir).
        staged_name = f".m6-restore-{os.getpid()}.tmp"
        staged = STATE / staged_name
        if staged.exists():
            fail(f"staging path already exists: {staged}")
        staged.mkdir(mode=0o700)
        if backup_present:
            shutil.copytree(backup, staged, dirs_exist_ok=True, symlinks=True)
            set_ownership(staged)
            if hash_manifest(staged) != expected:
                fail("staged replacement does not match verified manifest")
        # Atomic exchange (or atomic rename when no canonical pending exists).
        for lock in locks:
            lock.verify_identity()
        if PENDING.exists():
            parent_fd = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY)
            try:
                rename_exchange(parent_fd, staged_name, PENDING.name)
                exchanged = True
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        else:
            os.rename(staged, PENDING)
            exchanged = True
            staged = None
        # Verify the restored canonical directory.
        if backup_present:
            if hash_manifest(PENDING) != expected:
                fail("restored pending content mismatch after exchange")
        elif PENDING.exists() and any(PENDING.iterdir()):
            fail("pending-candidate not empty after absent-state restore")
        # Preserve drill-created directory as archive evidence.
        if staged is not None and staged.exists():
            ARCHIVE.mkdir(parents=True, exist_ok=True, mode=0o700)
            archived = ARCHIVE / f"pending-drill-{int(time.time())}-{os.getpid()}"
            os.rename(staged, archived)
            staged = None
            print(f"drill-created pending preserved at {archived}")
            if not backup_present:
                PENDING.rmdir()
        print("PENDING_RESTORED_VERIFIED" if backup_present else "PENDING_REMOVED_TO_ORIGINAL_ABSENT_STATE")
    except BaseException:
        # Fail closed: swap back if the exchange already happened.
        if exchanged and staged is not None and PENDING.exists():
            try:
                parent_fd = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY)
                rename_exchange(parent_fd, staged.name, PENDING.name)
                os.close(parent_fd)
            except BaseException:
                pass
        raise
    finally:
        if staged is not None and staged.exists():
            shutil.rmtree(staged, ignore_errors=True)
        for lock in locks:
            lock.close()


if __name__ == "__main__":
    main()
