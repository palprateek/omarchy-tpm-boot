//! Read-side checks for the authenticated initramfs handoff. The producing
//! trusted helper must publish only after activating the expected LUKS slot
//! and closing the one-shot TPM session and PCR phase. No authorization to
//! mutate the TPM is issued by this module.

use super::approval::RootBinding;
use crate::{
    platform::linux::current_boot_id,
    policy::{
        Hash,
        tuple::{Sha256Name, UkiTuple},
    },
    tpm::{
        anchor::{Anchor, AnchorDefinition},
        native::NativeTpm,
    },
    transaction::{storage::Storage, tuple_rollout::BootId},
};
use anyhow::{Context, Result, ensure};
use rustix::fs::{Mode, OFlags, fstatfs, major, minor, open, openat};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Read,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::Path,
};

pub(crate) const HANDOFF_DIRECTORY: &str = "/run/omafaze-disk/boot";
pub(crate) const MAPPER_NAME: &str = "omafaze-root";
const MAX_HANDOFF: usize = 8 * 1024;
const MAX_MOUNTINFO: u64 = 1024 * 1024;
const TMPFS_MAGIC: u64 = 0x0102_1994;
const PROC_SUPER_MAGIC: u64 = 0x9fa0;
const SYSFS_MAGIC: u64 = 0x6265_6572;

fn open_verified_fs_dir(path: &str, magic: u64, label: &str) -> Result<File> {
    let dir = File::from(open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    ensure!(
        fstatfs(&dir)?.f_type as u64 == magic,
        "{label} filesystem is missing or not authentic"
    );
    Ok(dir)
}

fn read_mountinfo() -> Result<String> {
    let proc_dir = open_verified_fs_dir("/proc", PROC_SUPER_MAGIC, "/proc")?;
    let mut mountinfo = String::new();
    File::from(openat(
        &proc_dir,
        "self/mountinfo",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
    .take(MAX_MOUNTINFO + 1)
    .read_to_string(&mut mountinfo)?;
    ensure!(
        mountinfo.len() as u64 <= MAX_MOUNTINFO,
        "Mountinfo exceeded maximum bound"
    );
    Ok(mountinfo)
}

fn verify_mountinfo_tmpfs(mountinfo: &str, target: &Path) -> Result<()> {
    let target_str = target.to_str().context("Non-UTF8 handoff path")?;
    let mut best: Option<(usize, &str)> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut lf = left.split_whitespace();
        let Some(mp) = lf.nth(4) else {
            continue;
        };
        let mut rf = right.split_whitespace();
        let Some(fstype) = rf.next() else {
            continue;
        };
        let matches = mp == "/"
            || target_str == mp
            || target_str
                .strip_prefix(mp)
                .is_some_and(|rest| rest.starts_with('/'));
        if matches {
            let score = mp.len();
            if best.is_none_or(|(prev, _)| score >= prev) {
                best = Some((score, fstype));
            }
        }
    }
    let Some((_, fstype)) = best else {
        anyhow::bail!("Could not resolve handoff mount entry");
    };
    ensure!(
        fstype == "tmpfs",
        "Handoff mount filesystem must be tmpfs, found {fstype}"
    );
    Ok(())
}

fn valid_btrfs_subvol_root(root: &str) -> bool {
    root == "/"
        || (root.starts_with('/')
            && !root.contains("//")
            && !root.contains('\0')
            && root[1..]
                .split('/')
                .all(|seg| !seg.is_empty() && seg != "." && seg != ".."))
}

fn verify_mountinfo_root<'a>(
    mountinfo: &'a str,
    dm_major: u32,
    dm_minor: u32,
    mapper_name: &str,
) -> Result<&'a str> {
    let expected_dev = format!("{dm_major}:{dm_minor}");
    let expected_mapper = format!("/dev/mapper/{mapper_name}");
    let expected_dm = format!("/dev/dm-{dm_minor}");
    let mut active_root: Option<(&str, &str, &str, &str, Option<&str>)> = None;

    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let lf: Vec<_> = left.split_whitespace().collect();
        if lf.len() < 5 || lf[4] != "/" {
            continue;
        }
        let mut rf = right.split_whitespace();
        let (Some(fstype), Some(source)) = (rf.next(), rf.next()) else {
            continue;
        };
        let super_opts = rf.next();
        active_root = Some((lf[2], lf[3], fstype, source, super_opts));
    }

    let (maj_min, fs_root, fstype, source, super_opts) =
        active_root.context("Active `/` mount missing in mountinfo")?;
    ensure!(
        !matches!(fstype, "tmpfs" | "ramfs" | "rootfs" | "overlay"),
        "Active `/` filesystem {fstype} is not the authenticated LUKS block root"
    );
    let source_matches = source == expected_mapper || source == expected_dm;
    if fstype == "btrfs" {
        ensure!(
            maj_min.starts_with("0:") && source_matches && valid_btrfs_subvol_root(fs_root),
            "Active btrfs `/` mount ({maj_min}, {fs_root}, {source}) is not a valid subpath of {expected_mapper}"
        );
        if let Some(subvol_opt) = super_opts.and_then(|opts| {
            opts.split(',')
                .find_map(|item| item.strip_prefix("subvol="))
        }) {
            let normalized = if subvol_opt.starts_with('/') {
                subvol_opt.to_owned()
            } else {
                format!("/{subvol_opt}")
            };
            ensure!(
                normalized == fs_root,
                "Active btrfs `/` superoption subvol={subvol_opt} disagrees with mount root {fs_root}"
            );
        }
    } else {
        ensure!(
            fs_root == "/" && maj_min == expected_dev && source_matches,
            "Active `/` mount ({maj_min}, {fs_root}, {fstype}, {source}) does not match full root mapping {expected_dev} ({expected_mapper})"
        );
    }
    Ok(fstype)
}

fn require_live_mapping(root: RootBinding) -> Result<()> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let sys_dir = open_verified_fs_dir("/sys", SYSFS_MAGIC, "/sys")?;
    let mountinfo = read_mountinfo()?;
    let mapping = fs::metadata(Path::new("/dev/mapper").join(MAPPER_NAME))
        .context("The handoff's root mapping is unavailable")?;
    ensure!(
        mapping.file_type().is_block_device(),
        "Root mapping is not a block device"
    );
    let dev = mapping.rdev();
    let (maj, min) = (major(dev), minor(dev));
    let sys_dev_dir = File::from(openat(&sys_dir, "dev", dir_flags, Mode::empty())?);
    let sys_blk_dir = File::from(openat(&sys_dev_dir, "block", dir_flags, Mode::empty())?);
    let dev_node = format!("{maj}:{min}");
    let dm_sys_dir = File::from(openat(
        &sys_blk_dir,
        dev_node.as_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    ensure!(
        fstatfs(&dm_sys_dir)?.f_type as u64 == SYSFS_MAGIC,
        "Root mapping sysfs entry is not on sysfs"
    );
    let dm_meta_dir = File::from(openat(&dm_sys_dir, "dm", dir_flags, Mode::empty())?);
    let mut dm_name = String::new();
    File::from(openat(
        &dm_meta_dir,
        "name",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
    .take(128)
    .read_to_string(&mut dm_name)?;
    ensure!(
        dm_name == format!("{MAPPER_NAME}\n"),
        "The active LUKS mapping has the wrong dm name"
    );
    let mut uuid = String::new();
    File::from(openat(
        &dm_meta_dir,
        "uuid",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
    .take(128)
    .read_to_string(&mut uuid)?;
    let expected = format!("CRYPT-LUKS2-{}-{MAPPER_NAME}\n", hex::encode(root.uuid));
    ensure!(
        uuid == expected,
        "The active LUKS mapping has the wrong identity"
    );
    let slaves_dir = File::from(openat(&dm_sys_dir, "slaves", dir_flags, Mode::empty())?);
    let slaves_fd_path = format!("/proc/self/fd/{}", slaves_dir.as_raw_fd());
    let slave_count = fs::read_dir(&slaves_fd_path)?.count();
    ensure!(
        slave_count == 1,
        "The active LUKS mapping must bind exactly one backing block slave, found {slave_count}"
    );
    let root_fstype = verify_mountinfo_root(&mountinfo, maj, min, MAPPER_NAME)?;
    let root_meta = fs::metadata("/")?;
    if root_fstype == "btrfs" {
        ensure!(
            major(root_meta.dev()) == 0,
            "Active btrfs `/` root device major is unexpectedly non-anonymous"
        );
    } else {
        ensure!(
            root_meta.dev() == dev,
            "Active `/` filesystem device does not match {MAPPER_NAME}"
        );
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Handoff {
    pub schema_version: u32,
    pub boot_id: BootId,
    pub manifest_sha256: Hash,
    pub root: RootBinding,
    pub unlock_anchor: Anchor,
    pub unlock_tuple: UkiTuple,
    pub approval_source: BootApprovalSource,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BootApprovalSource {
    pub device: u64,
    pub directory_inode: u64,
    pub signer: Sha256Name,
    pub policy_ref: Hash,
}

impl Handoff {
    pub(crate) fn read_current() -> Result<Self> {
        let _run = open_verified_fs_dir("/run", TMPFS_MAGIC, "/run")?;
        let boot = boot_id_bytes(&current_boot_id()?)?;
        let storage = Storage::acquire_protected(Path::new(HANDOFF_DIRECTORY))?;
        ensure!(
            fstatfs(storage.directory())?.f_type as u64 == TMPFS_MAGIC,
            "Handoff directory must reside on tmpfs"
        );
        verify_mountinfo_tmpfs(&read_mountinfo()?, Path::new(HANDOFF_DIRECTORY))?;
        let handoff: Self = serde_json::from_slice(
            &storage
                .read_with_limit("handoff.json", MAX_HANDOFF)?
                .context("No successful trusted boot handoff")?,
        )?;
        ensure!(
            handoff.schema_version == 2 && handoff.boot_id == boot,
            "Boot approval source is unavailable or stale"
        );
        require_live_mapping(handoff.root)?;
        Ok(handoff)
    }
}

pub(crate) fn boot_id_bytes(boot_id: &str) -> Result<BootId> {
    let boot_bytes: String = boot_id.chars().filter(|&c| c != '-').collect();
    let mut boot = [0; 16];
    hex::decode_to_slice(boot_bytes, &mut boot)?;
    Ok(boot)
}

pub(crate) struct ExpectedHandoff {
    pub publication_boot: BootId,
    pub manifest_sha256: Hash,
    pub root: RootBinding,
    pub anchor: Anchor,
    pub unlock_tuple: UkiTuple,
}

impl ExpectedHandoff {
    fn verify(
        &self,
        handoff: &Handoff,
        boot: BootId,
        live_tuple: UkiTuple,
        live_anchor: Anchor,
    ) -> Result<()> {
        ensure!(
            handoff.schema_version == 2,
            "Unsupported boot handoff format"
        );
        ensure!(
            boot != [0; 16] && handoff.boot_id == boot && self.publication_boot != boot,
            "Boot handoff is stale or belongs to the publication boot"
        );
        ensure!(
            handoff.manifest_sha256 == self.manifest_sha256,
            "Boot handoff belongs to a different manifest"
        );
        ensure!(
            handoff.root == self.root,
            "Unexpected unlocked root binding"
        );
        ensure!(
            handoff.unlock_anchor == self.anchor && live_anchor == self.anchor,
            "Boot handoff does not match the live transition anchor"
        );
        ensure!(
            handoff.unlock_tuple == self.unlock_tuple && live_tuple == self.unlock_tuple.closed(),
            "Boot handoff does not match the exact closed candidate phase"
        );
        Ok(())
    }

    pub(crate) fn verify_live(
        &self,
        tpm: &mut NativeTpm,
        anchor_definition: &AnchorDefinition,
    ) -> Result<()> {
        let before = current_boot_id()?;
        let boot = boot_id_bytes(&before)?;

        let handoff = Handoff::read_current()?;
        let (live_tuple, live_anchor) = tpm.read_uki_observation(anchor_definition)?;
        ensure!(
            current_boot_id()? == before,
            "Boot identity changed during handoff observation"
        );
        self.verify(&handoff, boot, live_tuple, live_anchor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_published_candidate_handoff_in_its_closed_phase_matches() {
        let expected = ExpectedHandoff {
            publication_boot: [1; 16],
            manifest_sha256: [2; 32],
            root: RootBinding {
                uuid: [3; 16],
                slot: 1,
                header_sha256: [4; 32],
            },
            anchor: Anchor {
                name: Sha256Name::from_digest([5; 32]),
                value: [6; 32],
            },
            unlock_tuple: UkiTuple {
                values: [[7; 32]; 4],
            },
        };
        let mut handoff = Handoff {
            schema_version: 2,
            boot_id: [9; 16],
            manifest_sha256: expected.manifest_sha256,
            root: expected.root,
            unlock_anchor: expected.anchor,
            unlock_tuple: expected.unlock_tuple,
            approval_source: BootApprovalSource {
                device: 1,
                directory_inode: 1,
                signer: Sha256Name::from_digest([1; 32]),
                policy_ref: [2; 32],
            },
        };
        let closed = expected.unlock_tuple.closed();
        assert!(
            expected
                .verify(&handoff, handoff.boot_id, closed, expected.anchor)
                .is_ok()
        );
        assert!(
            expected
                .verify(&handoff, [8; 16], closed, expected.anchor)
                .is_err()
        );
        assert!(
            expected
                .verify(
                    &handoff,
                    handoff.boot_id,
                    expected.unlock_tuple,
                    expected.anchor
                )
                .is_err()
        );
        assert!(
            expected
                .verify(
                    &handoff,
                    handoff.boot_id,
                    closed,
                    Anchor {
                        value: [0; 32],
                        ..expected.anchor
                    }
                )
                .is_err()
        );
        handoff.root.header_sha256 = [0; 32];
        assert!(
            expected
                .verify(&handoff, handoff.boot_id, closed, expected.anchor)
                .is_err()
        );
        handoff.root = expected.root;
        handoff.boot_id = expected.publication_boot;
        assert!(
            expected
                .verify(&handoff, handoff.boot_id, closed, expected.anchor)
                .is_err()
        );
    }

    #[test]
    fn sr11_handoff_and_root_mountinfo_guards_reject_disk_tmpfs_and_overlay_roots() {
        let handoff_path = Path::new(HANDOFF_DIRECTORY);
        let disk_run = "\
22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n\
25 22 259:2 /run /run rw,relatime shared:2 - ext4 /dev/nvme0n1p2 rw\n";
        assert!(verify_mountinfo_tmpfs(disk_run, handoff_path).is_err());

        let shadowed_boot = "\
22 1 253:0 / / rw,relatime shared:1 - ext4 /dev/mapper/omafaze-root rw\n\
25 22 0:24 / /run rw,nosuid,nodev shared:2 - tmpfs tmpfs rw\n\
26 25 259:3 /evil /run/omafaze-disk/boot rw,relatime - ext4 /dev/vdc1 rw\n";
        assert!(verify_mountinfo_tmpfs(shadowed_boot, handoff_path).is_err());

        let valid_tmpfs = "\
22 1 253:0 / / rw,relatime shared:1 - ext4 /dev/mapper/omafaze-root rw\n\
25 22 0:24 / /run rw,nosuid,nodev shared:2 - tmpfs tmpfs rw\n";
        assert!(verify_mountinfo_tmpfs(valid_tmpfs, handoff_path).is_ok());

        let alternate_root = "\
2 1 0:2 / / rw,relatime - rootfs rootfs rw\n\
30 2 259:9 / / rw,relatime - ext4 /dev/vdc1 rw\n";
        assert!(verify_mountinfo_root(alternate_root, 253, 0, MAPPER_NAME).is_err());

        let overlay_over_luks = "\
2 1 0:2 / / rw,relatime - rootfs rootfs rw\n\
30 2 253:0 / / rw,relatime - ext4 /dev/mapper/omafaze-root rw\n\
35 30 0:42 / / rw,relatime - overlay overlay rw\n";
        assert!(verify_mountinfo_root(overlay_over_luks, 253, 0, MAPPER_NAME).is_err());

        let valid_ext4 = "\
2 1 0:2 / / rw,relatime - rootfs rootfs rw\n\
30 2 253:0 / / rw,relatime - ext4 /dev/mapper/omafaze-root rw\n";
        assert_eq!(
            verify_mountinfo_root(valid_ext4, 253, 0, MAPPER_NAME).unwrap(),
            "ext4"
        );

        let valid_btrfs = "\
2 1 0:2 / / rw,relatime - rootfs rootfs rw\n\
30 2 0:31 /@ / rw,relatime - btrfs /dev/mapper/omafaze-root rw,subvol=/@\n";
        assert_eq!(
            verify_mountinfo_root(valid_btrfs, 253, 0, MAPPER_NAME).unwrap(),
            "btrfs"
        );

        let ext4_subdir_bind = "\
2 1 0:2 / / rw,relatime - rootfs rootfs rw\n\
30 2 253:0 /evil-subdir / rw,relatime - ext4 /dev/mapper/omafaze-root rw\n";
        assert!(verify_mountinfo_root(ext4_subdir_bind, 253, 0, MAPPER_NAME).is_err());

        let btrfs_subvol_mismatch = "\
2 1 0:2 / / rw,relatime - rootfs rootfs rw\n\
30 2 0:31 /@ / rw,relatime - btrfs /dev/mapper/omafaze-root rw,subvol=/evil\n";
        assert!(verify_mountinfo_root(btrfs_subvol_mismatch, 253, 0, MAPPER_NAME).is_err());
    }
}
