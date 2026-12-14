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
pub(crate) const HANDOFF_SCHEMA_VERSION: u32 = 3;
const MAX_HANDOFF: usize = 8 * 1024;
const MAX_MOUNTINFO: u64 = 1024 * 1024;
const TMPFS_MAGIC: u64 = 0x0102_1994;
const MSDOS_SUPER_MAGIC: u64 = 0x4d44;
const PROC_SUPER_MAGIC: u64 = 0x9fa0;
const SYSFS_MAGIC: u64 = 0x6265_6572;
const BTRFS_IOCTL_MAGIC: u8 = 0x94;
const BTRFS_IOC_FS_INFO_NR: u8 = 31;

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

struct ResolvedMount<'a> {
    mount_point: &'a str,
    mount_root: &'a str,
    dev: &'a str,
    fstype: &'a str,
}

fn resolve_mountinfo_entry<'a>(mountinfo: &'a str, target: &Path) -> Result<ResolvedMount<'a>> {
    let target_str = target
        .to_str()
        .context("Non-UTF8 path for mountinfo lookup")?;
    let mut best: Option<(usize, ResolvedMount<'a>)> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut lf = left.split_whitespace();
        let Some(dev) = lf.nth(2) else {
            continue;
        };
        let Some(mount_root) = lf.next() else {
            continue;
        };
        let Some(mp) = lf.next() else {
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
            let entry = ResolvedMount {
                mount_point: mp,
                mount_root,
                dev,
                fstype,
            };
            if best.as_ref().is_none_or(|(prev, _)| score >= *prev) {
                best = Some((score, entry));
            }
        }
    }
    best.map(|(_, entry)| entry)
        .context("Could not resolve mountinfo entry")
}

fn verify_mountinfo_tmpfs(mountinfo: &str, target: &Path) -> Result<()> {
    let entry = resolve_mountinfo_entry(mountinfo, target)?;
    ensure!(
        entry.fstype == "tmpfs",
        "Handoff mount filesystem must be tmpfs, found {}",
        entry.fstype
    );
    Ok(())
}

pub(crate) fn verify_esp_mount(
    target: &Path,
    expected_mount_point: &str,
    device: u64,
) -> Result<()> {
    let dir = File::from(open(
        target,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    ensure!(
        fstatfs(&dir)?.f_type as u64 == MSDOS_SUPER_MAGIC,
        "ESP directory {} does not reside on a FAT filesystem",
        target.display()
    );
    let mountinfo = read_mountinfo()?;
    let entry = resolve_mountinfo_entry(&mountinfo, target)?;
    ensure!(
        entry.mount_point == expected_mount_point,
        "ESP path {} resolves to unexpected mount point {}",
        target.display(),
        entry.mount_point
    );
    ensure!(
        entry.mount_root == "/",
        "ESP mount at {} must mount partition root, found {}",
        expected_mount_point,
        entry.mount_root
    );
    ensure!(
        entry.fstype == "vfat",
        "ESP filesystem at {} must be vfat, found {}",
        expected_mount_point,
        entry.fstype
    );
    let expected_dev = format!(
        "{}:{}",
        rustix::fs::major(device),
        rustix::fs::minor(device)
    );
    ensure!(
        entry.dev == expected_dev,
        "ESP mount device mismatch: expected {expected_dev}, found {}",
        entry.dev
    );
    Ok(())
}

fn valid_btrfs_subvol_root(root: &str) -> bool {
    // The native Omarchy normal-root invariant: only the `@` subvolume
    // mounted at `/@` may receive automatic unlock. Snapshots and every
    // other subvolume are recovery-only.
    root == "/@"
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
            maj_min.starts_with("0:")
                && source_matches
                && valid_btrfs_subvol_root(fs_root)
                && !fs_root.contains("/.snapshots"),
            "Active btrfs `/` mount ({maj_min}, {fs_root}, {source}) is not a valid non-snapshot subpath of {expected_mapper}"
        );
        if let Some(opts) = super_opts {
            for item in opts.split(',') {
                if let Some(subvol_opt) = item.strip_prefix("subvol=") {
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
            }
        }
    } else {
        ensure!(
            fs_root == "/" && maj_min == expected_dev && source_matches,
            "Active `/` mount ({maj_min}, {fs_root}, {fstype}, {source}) does not match full root mapping {expected_dev} ({expected_mapper})"
        );
    }
    Ok(fstype)
}

pub(crate) fn verify_dm_slave_devs(
    expected_maj_min: &str,
    slave_devs: impl IntoIterator<Item = String>,
) -> Result<String> {
    let (exp_maj, exp_min) = expected_maj_min
        .split_once(':')
        .context("Malformed expected DM slave major:minor")?;
    let _exp_maj: u32 = exp_maj.parse().context("Invalid expected DM slave major")?;
    let _exp_min: u32 = exp_min.parse().context("Invalid expected DM slave minor")?;
    let mut matched: Option<String> = None;
    let mut count = 0usize;
    for raw in slave_devs {
        let trimmed = raw.trim_end_matches('\n').to_owned();
        let (maj_s, min_s) = trimmed
            .split_once(':')
            .context("Malformed DM slave major:minor")?;
        let _maj: u32 = maj_s.parse().context("Invalid DM slave major")?;
        let _min: u32 = min_s.parse().context("Invalid DM slave minor")?;
        ensure!(
            trimmed == expected_maj_min,
            "Activated LUKS mapping slave {trimmed} does not match expected backing device {expected_maj_min}"
        );
        matched = Some(trimmed);
        count += 1;
    }
    ensure!(
        count == 1,
        "Activated LUKS mapping must bind exactly 1 backing block slave (found {count})"
    );
    matched.context("Missing DM slave identity")
}

fn format_fsid_uuid(fsid: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        fsid[0],
        fsid[1],
        fsid[2],
        fsid[3],
        fsid[4],
        fsid[5],
        fsid[6],
        fsid[7],
        fsid[8],
        fsid[9],
        fsid[10],
        fsid[11],
        fsid[12],
        fsid[13],
        fsid[14],
        fsid[15]
    )
}

fn read_root_btrfs_fs_info(root_fd: &File) -> Result<(u64, [u8; 16])> {
    let mut buf = [0u8; 1024];
    const OPCODE: rustix::ioctl::Opcode =
        rustix::ioctl::opcode::read::<[u8; 1024]>(BTRFS_IOCTL_MAGIC, BTRFS_IOC_FS_INFO_NR);
    // SAFETY: BTRFS_IOC_FS_INFO fills a zeroed 1024-byte `btrfs_ioctl_fs_info_args`.
    unsafe {
        rustix::ioctl::ioctl(
            root_fd,
            rustix::ioctl::Updater::<OPCODE, [u8; 1024]>::new(&mut buf),
        )
        .context("Failed querying BTRFS_IOC_FS_INFO on `/`")?;
    }
    let num_devices = u64::from_ne_bytes(buf[8..16].try_into()?);
    let fsid: [u8; 16] = buf[16..32].try_into()?;
    Ok((num_devices, fsid))
}

fn verify_btrfs_root_devices(
    expected_dm_dev: &str,
    num_devices: u64,
    devs: &[String],
    devinfo_count: usize,
) -> Result<()> {
    ensure!(
        num_devices == 1,
        "Active btrfs `/` reports {num_devices} devices; multi-device Btrfs pools are unsupported"
    );
    ensure!(
        devinfo_count == 1,
        "Active btrfs `/` sysfs devinfo has {devinfo_count} entries; degraded/multi-device pools are unsupported"
    );
    ensure!(
        devs.len() == 1 && devs[0] == expected_dm_dev,
        "Active btrfs `/` sysfs devices ({devs:?}) do not match single LUKS mapper device {expected_dm_dev}"
    );
    Ok(())
}

fn read_btrfs_sysfs_pool(sys_dir: &File, fsid_uuid: &str) -> Result<(Vec<String>, usize)> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fs_dir = File::from(openat(sys_dir, "fs", dir_flags, Mode::empty())?);
    let btrfs_dir = File::from(openat(&fs_dir, "btrfs", dir_flags, Mode::empty())?);
    ensure!(
        fstatfs(&btrfs_dir)?.f_type as u64 == SYSFS_MAGIC,
        "/sys/fs/btrfs is not on sysfs"
    );
    let uuid_dir = File::from(openat(&btrfs_dir, fsid_uuid, dir_flags, Mode::empty())?);
    ensure!(
        fstatfs(&uuid_dir)?.f_type as u64 == SYSFS_MAGIC,
        "/sys/fs/btrfs/{fsid_uuid} is not on sysfs"
    );
    let devices_dir = File::from(openat(&uuid_dir, "devices", dir_flags, Mode::empty())?);
    let mut devs = Vec::new();
    for dev_entry in fs::read_dir(format!("/proc/self/fd/{}", devices_dir.as_raw_fd()))? {
        let dev_entry = dev_entry?;
        let dev_name = dev_entry.file_name();
        let dev_name_str = dev_name.to_str().context("Non-UTF-8 btrfs device name")?;
        let dev_sys = File::from(openat(
            &devices_dir,
            dev_name_str,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(
            fstatfs(&dev_sys)?.f_type as u64 == SYSFS_MAGIC,
            "Btrfs backing device sysfs entry is not on sysfs"
        );
        let mut dev_id = String::new();
        File::from(openat(
            &dev_sys,
            "dev",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
        .take(64)
        .read_to_string(&mut dev_id)?;
        devs.push(dev_id.trim_end_matches('\n').to_owned());
    }
    let devinfo_dir = File::from(openat(&uuid_dir, "devinfo", dir_flags, Mode::empty())?);
    let mut devinfo_count = 0usize;
    for info_entry in fs::read_dir(format!("/proc/self/fd/{}", devinfo_dir.as_raw_fd()))? {
        let info_entry = info_entry?;
        if info_entry.file_type()?.is_dir() {
            devinfo_count += 1;
        }
    }
    Ok((devs, devinfo_count))
}

fn require_live_mapping(root: RootBinding, expected_backing_device: &str) -> Result<()> {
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
    let mut slave_devs = Vec::new();
    for entry in fs::read_dir(&slaves_fd_path)? {
        let entry = entry?;
        let slave_name = entry.file_name();
        let slave_name_str = slave_name.to_str().context("Non-UTF-8 dm slave name")?;
        let slave_entry_dir = File::from(openat(
            &slaves_dir,
            slave_name_str,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(
            fstatfs(&slave_entry_dir)?.f_type as u64 == SYSFS_MAGIC,
            "DM slave entry is not on sysfs"
        );
        let mut slave_dev = String::new();
        File::from(openat(
            &slave_entry_dir,
            "dev",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
        .take(64)
        .read_to_string(&mut slave_dev)?;
        slave_devs.push(slave_dev);
    }
    let _verified_slave = verify_dm_slave_devs(expected_backing_device, slave_devs)?;
    let root_fstype = verify_mountinfo_root(&mountinfo, maj, min, MAPPER_NAME)?;
    let root_meta = fs::metadata("/")?;
    if root_fstype == "btrfs" {
        ensure!(
            major(root_meta.dev()) == 0,
            "Active btrfs `/` root device major is unexpectedly non-anonymous"
        );
        let root_fd = File::from(open("/", dir_flags, Mode::empty())?);
        let (num_devices, fsid) = read_root_btrfs_fs_info(&root_fd)?;
        let fsid_uuid = format_fsid_uuid(&fsid);
        let (devs, devinfo_count) = read_btrfs_sysfs_pool(&sys_dir, &fsid_uuid)?;
        verify_btrfs_root_devices(&dev_node, num_devices, &devs, devinfo_count)?;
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
    pub backing_device: String,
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
            handoff.schema_version == HANDOFF_SCHEMA_VERSION && handoff.boot_id == boot,
            "Boot approval source is unavailable or stale"
        );
        require_live_mapping(handoff.root, &handoff.backing_device)?;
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
            handoff.schema_version == HANDOFF_SCHEMA_VERSION,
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
            schema_version: HANDOFF_SCHEMA_VERSION,
            boot_id: [9; 16],
            manifest_sha256: expected.manifest_sha256,
            root: expected.root,
            backing_device: "252:2".to_owned(),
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
        // Genesis-runtime form (no early-unlock closure) must not
        // satisfy handoff verification: only the exact closed form.
        assert!(
            expected
                .verify(
                    &handoff,
                    handoff.boot_id,
                    expected.unlock_tuple.genesis_runtime(),
                    expected.anchor
                )
                .is_err()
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

        let esp_mountinfo = "\
22 1 0:31 /@ / rw,relatime - btrfs /dev/mapper/omafaze-root rw,subvol=/@\n\
29 22 254:1 / /boot rw,relatime - vfat /dev/vda1 rw\n";
        let resolved = resolve_mountinfo_entry(esp_mountinfo, Path::new("/boot/approval")).unwrap();
        assert_eq!(resolved.mount_point, "/boot");
        assert_eq!(resolved.mount_root, "/");
        assert_eq!(resolved.fstype, "vfat");
        assert_eq!(resolved.dev, "254:1");

        let btrfs_snap = "\
2 1 0:2 / / rw,relatime - rootfs rootfs rw\n\
30 2 0:31 /@/.snapshots/1/snapshot / rw,relatime - btrfs /dev/mapper/omafaze-root rw,subvol=/@/.snapshots/1/snapshot\n";
        assert!(verify_mountinfo_root(btrfs_snap, 253, 0, MAPPER_NAME).is_err());

        let btrfs_other_subvol = "\
2 1 0:2 / / rw,relatime - rootfs rootfs rw\n\
30 2 0:31 /data / rw,relatime - btrfs /dev/mapper/omafaze-root rw,subvol=/data\n";
        assert!(verify_mountinfo_root(btrfs_other_subvol, 253, 0, MAPPER_NAME).is_err());

        // Early-to-late DM slave and Btrfs backing-device provenance guards.
        assert_eq!(
            verify_dm_slave_devs("252:2", ["252:2\n".to_owned()]).unwrap(),
            "252:2"
        );
        assert!(verify_dm_slave_devs("252:2", []).is_err());
        assert!(verify_dm_slave_devs("252:2", ["252:3\n".to_owned()]).is_err());
        assert!(verify_dm_slave_devs("252:2", ["252:2\n".to_owned(), "8:1\n".to_owned()]).is_err());

        assert!(verify_btrfs_root_devices("254:0", 1, &["254:0".to_owned()], 1).is_ok());
        assert!(verify_btrfs_root_devices("254:0", 2, &["254:0".to_owned()], 1).is_err());
        assert!(verify_btrfs_root_devices("254:0", 1, &["254:0".to_owned()], 2).is_err());
        assert!(
            verify_btrfs_root_devices("254:0", 1, &["254:0".to_owned(), "254:1".to_owned()], 1)
                .is_err()
        );
        assert!(verify_btrfs_root_devices("254:0", 1, &["254:9".to_owned()], 1).is_err());
    }
}
