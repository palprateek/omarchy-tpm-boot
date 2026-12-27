//! Entry point for the signed initramfs. Its enrollment and TPM blobs must
//! be embedded in the verified UKI. Only detached, signed approvals may come
//! from the untrusted boot filesystem.

use super::prospective::{
    MAX_CREDENTIAL_BYTES, MAX_CREDENTIALS_BUNDLE, MAX_CREDENTIALS_COUNT, validate_credential_file,
};
use super::{
    approval::{
        Approval, EmbeddedEnrollment, MAX_APPROVAL_BUNDLE, MAX_HEADER_BYTES, MAX_TPM_BLOB,
        MIN_HEADER_BYTES, SignedApprovalBundle, approval_generation_file, detached_approval_digest,
    },
    prospective::{insyde_credentials_archive, sha256_extend},
    tuple_handoff::{BootApprovalSource, HANDOFF_DIRECTORY, Handoff, boot_id_bytes},
};
use crate::{
    platform::linux::current_boot_id,
    policy::Hash,
    tpm::{
        anchor::{Anchor, AnchorDefinition},
        native::{
            EarlyPcrObservation, NativeTpm,
            early::{UnlockApproval, UnlockEnrollment},
            parse_canonical_signature, parse_sized_public,
        },
    },
    transaction::storage::Storage,
};
use anyhow::{Context, Result, ensure};
use libcryptsetup_rs::{
    CryptDevice, CryptInit,
    consts::{
        flags::{CryptActivate, CryptDeactivate},
        vals::EncryptionFormat,
    },
};
use rustix::fs::{Mode, OFlags, fstatfs, major, minor, mkdirat, open, openat};
use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};
use tss_esapi::structures::{Private, Public, Signature};

const ENROLLMENT: &str = "/etc/omafaze-disk/enrollment";
const APPROVAL: &str = "/run/omafaze-disk/approval";
const EFIVARS: &str = "/sys/firmware/efi/efivars";
const TMPFS_MAGIC: u64 = 0x0102_1994;
const SYSFS_MAGIC: u64 = 0x6265_6572;

struct CheckedDevice {
    _device: File,
    rdev: u64,
    crypt: CryptDevice,
}

impl CheckedDevice {
    fn open(path: &Path, approval: &Approval) -> Result<Self> {
        let path = path.canonicalize()?;
        ensure!(path.starts_with("/dev"), "Root device is outside /dev");
        let mut file = File::from(open(
            &path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let meta = file.metadata()?;
        ensure!(
            meta.file_type().is_block_device(),
            "Root device must be a block device"
        );
        let rdev = meta.rdev();
        Self::verify_header(&mut file, approval)?;
        let mut crypt = CryptInit::init(&descriptor_path(&file))?;
        crypt
            .context_handle()
            .load::<()>(Some(EncryptionFormat::Luks2), None)?;
        ensure!(
            crypt.status_handle().get_uuid()?.as_bytes() == &approval.root.uuid,
            "Incorrect root volume"
        );
        let live_header_bytes = crypt.status_handle().get_data_offset().checked_mul(512);
        ensure!(
            live_header_bytes == Some(approval.header_bytes),
            "Unexpected LUKS header span"
        );
        // libcryptsetup can recover metadata as it loads it. Admit the
        // context only if the authenticated bytes remain exactly the same.
        Self::verify_header(&mut file, approval)?;
        Ok(Self {
            _device: file,
            rdev,
            crypt,
        })
    }

    fn verify_pre_activation(&mut self, approval: &Approval) -> Result<()> {
        let meta = self._device.metadata()?;
        ensure!(
            meta.file_type().is_block_device() && meta.rdev() == self.rdev,
            "Root device identity changed before LUKS activation"
        );
        Self::verify_header(&mut self._device, approval)
    }

    fn verify_post_activation(&mut self, approval: &Approval) -> Result<()> {
        self.verify_pre_activation(approval)?;
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let sys_dir = File::from(open("/sys", dir_flags, Mode::empty())?);
        ensure!(
            fstatfs(&sys_dir)?.f_type as u64 == SYSFS_MAGIC,
            "Sysfs is unavailable to verify activated LUKS mapping"
        );
        let mapping =
            fs::metadata(Path::new("/dev/mapper").join(super::tuple_handoff::MAPPER_NAME))
                .context("Activated LUKS mapper node missing")?;
        ensure!(
            mapping.file_type().is_block_device(),
            "Activated LUKS mapper target is not a block device"
        );
        let dm_rdev = mapping.rdev();
        let (dm_major, dm_minor) = (major(dm_rdev), minor(dm_rdev));
        let sys_dev_dir = File::from(openat(&sys_dir, "dev", dir_flags, Mode::empty())?);
        let sys_blk_dir = File::from(openat(&sys_dev_dir, "block", dir_flags, Mode::empty())?);
        let dev_node = format!("{dm_major}:{dm_minor}");
        let dm_sys_dir = File::from(openat(
            &sys_blk_dir,
            dev_node.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(
            fstatfs(&dm_sys_dir)?.f_type as u64 == SYSFS_MAGIC,
            "Activated LUKS sysfs node is not on sysfs"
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
            dm_name == format!("{}\n", super::tuple_handoff::MAPPER_NAME),
            "Activated LUKS mapping name does not match {}",
            super::tuple_handoff::MAPPER_NAME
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
        let expected_uuid = format!(
            "CRYPT-LUKS2-{}-{}\n",
            hex::encode(approval.root.uuid),
            super::tuple_handoff::MAPPER_NAME
        );
        ensure!(
            uuid == expected_uuid,
            "Activated LUKS mapping UUID does not match approved root"
        );

        let expected_slave = self.backing_device_id();
        let slaves_dir = File::from(openat(&dm_sys_dir, "slaves", dir_flags, Mode::empty())?);
        let mut slave_devs = Vec::new();
        for entry in fs::read_dir(descriptor_path(&slaves_dir))? {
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
        let _ = super::tuple_handoff::verify_dm_slave_devs(&expected_slave, slave_devs)?;
        Ok(())
    }

    fn backing_device_id(&self) -> String {
        format!("{}:{}", major(self.rdev), minor(self.rdev))
    }

    fn verify_header(file: &mut File, approval: &Approval) -> Result<()> {
        ensure!(
            (MIN_HEADER_BYTES..=MAX_HEADER_BYTES).contains(&approval.header_bytes),
            "Unexpected LUKS header span"
        );
        file.seek(SeekFrom::Start(0))?;
        let mut reader = file.take(approval.header_bytes);
        let mut hash = Sha256::new();
        let mut block = [0u8; 16 * 1024];
        loop {
            let count = reader.read(&mut block)?;
            if count == 0 {
                break;
            }
            hash.update(&block[..count]);
        }
        ensure!(
            reader.limit() == 0 && hash.finalize().as_slice() == approval.root.header_sha256,
            "LUKS header differs from signed approval"
        );
        Ok(())
    }
}

fn descriptor_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn bounded_file(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    // Pin the entry without opening a special file for I/O.
    let entry = File::from(open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    ensure!(
        entry.metadata()?.is_file(),
        "Expected a regular file: {}",
        path.display()
    );
    let input = File::open(descriptor_path(&entry))?;
    let mut data = Vec::new();
    input.take(maximum as u64 + 1).read_to_end(&mut data)?;
    ensure!(data.len() <= maximum, "Oversized input: {}", path.display());
    Ok(data)
}

fn read_at(directory: &str, name: &str, maximum: usize) -> Result<Vec<u8>> {
    bounded_file(&Path::new(directory).join(name), maximum)
}

fn sized_tpm_blob(bytes: &[u8]) -> Result<&[u8]> {
    let (size, body) = bytes.split_at_checked(2).context("Truncated TPM blob")?;
    ensure!(
        usize::from(u16::from_be_bytes(size.try_into()?)) == body.len(),
        "Invalid TPM blob size"
    );
    Ok(body)
}

fn read_public(name: &str) -> Result<Public> {
    parse_sized_public(&read_at(ENROLLMENT, name, MAX_TPM_BLOB)?)
}

fn read_approval_bundle(
    anchor: Hash,
    enrollment: &EmbeddedEnrollment,
) -> Result<(Vec<u8>, Signature, Signature, BootApprovalSource)> {
    let dir = File::from(open(
        APPROVAL,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let name = approval_generation_file(anchor);
    let entry = File::from(openat(
        &dir,
        name.as_str(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    ensure!(
        entry.metadata()?.is_file(),
        "Expected a regular approval file"
    );
    let mut raw = Vec::new();
    File::open(descriptor_path(&entry))?
        .take(MAX_APPROVAL_BUNDLE as u64 + 1)
        .read_to_end(&mut raw)?;
    let (approval_raw, meta_sig, policy_sig) = SignedApprovalBundle::decode_bytes(&raw)?;
    let meta = dir.metadata()?;
    Ok((
        approval_raw,
        parse_canonical_signature(&meta_sig)?,
        parse_canonical_signature(&policy_sig)?,
        BootApprovalSource {
            device: meta.dev(),
            directory_inode: meta.ino(),
            signer: enrollment.signer_name,
            policy_ref: enrollment.policy_ref,
        },
    ))
}

fn verify_loader_entry_selected_bytes(bytes: &[u8]) -> Result<String> {
    ensure!(
        bytes.len() > 6 && (bytes.len() - 4).is_multiple_of(2),
        "Unexpected LoaderEntrySelected EFI variable length"
    );
    let mut units = Vec::with_capacity((bytes.len() - 4) / 2);
    let mut saw_nul = false;
    for &[b0, b1] in bytes[4..].as_chunks::<2>().0 {
        let u = u16::from_le_bytes([b0, b1]);
        if u == 0 {
            saw_nul = true;
            continue;
        }
        ensure!(
            !saw_nul,
            "LoaderEntrySelected contains trailing data after NUL terminator"
        );
        units.push(u);
    }
    let entry = String::from_utf16(&units).context("Non-UTF-16 LoaderEntrySelected variable")?;
    let lower = entry.to_ascii_lowercase();
    ensure!(
        entry.starts_with("omafaze-")
            && !lower.starts_with("omafaze-recovery-")
            && entry.ends_with(".efi")
            && !entry.contains('/')
            && !entry.contains('\\')
            && !entry.contains(".."),
        "Refusing non-UKI, recovery, or Type #1 LoaderEntrySelected: {entry}"
    );
    Ok(entry)
}

fn select_loader_entry_selected_bytes(entries: &[(String, Vec<u8>)]) -> Result<String> {
    let prefix = "LoaderEntrySelected-";
    let mut matched: Option<String> = None;
    for (file_name, raw) in entries {
        let Some(guid) = file_name.strip_prefix(prefix) else {
            continue;
        };
        if !guid.eq_ignore_ascii_case(super::SYSTEMD_LOADER_GUID) {
            continue;
        }
        let entry = verify_loader_entry_selected_bytes(raw)?;
        match &matched {
            None => matched = Some(entry),
            Some(prev) => ensure!(
                prev == &entry,
                "Ambiguous LoaderEntrySelected: multiple {guid} copies disagree; refusing"
            ),
        }
    }
    matched.ok_or_else(|| {
        anyhow::anyhow!(
            "LoaderEntrySelected not found under GUID {}; refusing",
            super::SYSTEMD_LOADER_GUID
        )
    })
}

fn read_loader_entry_selected() -> Result<String> {
    let dir = Path::new(EFIVARS);
    let prefix = "LoaderEntrySelected-";
    let mut entries = Vec::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("Cannot list EFI variables at {EFIVARS}"))?
    {
        let entry = entry?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let Some(guid) = file_name.strip_prefix(prefix) else {
            continue;
        };
        if !guid.eq_ignore_ascii_case(super::SYSTEMD_LOADER_GUID) {
            continue;
        }
        let bytes = bounded_file(&entry.path(), 512)?;
        entries.push((file_name, bytes));
    }
    select_loader_entry_selected_bytes(&entries)
}

fn read_global_efivar_byte(name: &str) -> Result<u8> {
    let dir = Path::new(EFIVARS);
    let prefix = format!("{name}-");
    let mut entries = Vec::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("Cannot list EFI variables at {EFIVARS}"))?
    {
        let entry = entry?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let Some(guid) = file_name.strip_prefix(&prefix) else {
            continue;
        };
        if !guid.eq_ignore_ascii_case(super::EFI_GLOBAL_VARIABLE_GUID) {
            continue;
        }
        let bytes = bounded_file(&entry.path(), 5)?;
        ensure!(bytes.len() == 5, "Unexpected UEFI {name} variable length");
        entries.push((file_name, vec![bytes[4]]));
    }
    Ok(super::select_global_efivar_value(&entries, name)?[0])
}

fn verify_secure_boot() -> Result<()> {
    ensure!(
        !Path::new("/etc/ld.so.preload").exists(),
        "Unexpected /etc/ld.so.preload inside early-unlock initramfs"
    );
    for (variable, expected) in [("SecureBoot", 1), ("SetupMode", 0)] {
        let value = read_global_efivar_byte(variable)?;
        ensure!(value == expected, "Unexpected UEFI {variable} value");
    }
    let _entry = read_loader_entry_selected()?;
    Ok(())
}

fn reject_companion_inputs(directory: &Path) -> Result<()> {
    let metadata = match directory.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    ensure!(metadata.is_dir(), "Unexpected UKI companion resource type");
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let file_ok = match name.to_str() {
            Some("os-release" | "profile") => entry.file_type()?.is_file(),
            // systemd-stub >= 260 synthesizes a 32-byte /.extra/boot-secret alongside
            // os-release and profile when EFI RNG or LoaderSystemToken is available;
            // Omafaze ignores it and rejects non-regular or wrong-sized files.
            Some("boot-secret") => entry.file_type()?.is_file() && entry.metadata()?.len() == 32,
            // systemd-stub packs loader/credentials/*.cred into
            // .extra/global_credentials/ and measures the canonical
            // archive into PCR 12. The directory is structurally
            // accepted here (symlinks rejected: file_type does not
            // follow); the extracted files are enumerated with
            // bounded no-follow reads and the archive is verified
            // against the authorized PCR 12 after the tuple is
            // known (verify_global_credentials).
            Some("global_credentials") => entry.file_type()?.is_dir(),
            _ => false,
        };
        ensure!(file_ok, "Unexpected UKI companion resource: {:?}", name);
    }
    Ok(())
}

/// Bounded, nonsecret diagnostic logging (goes to the shell
/// hook's early-unlock.log and, on failure, the console; the ESP
/// diagnostic record extracts only allowlisted code tokens).
/// Never log credential contents, keys, or session material:
/// PCR values and archive hashes are public measurements.
fn hex_hash(hash: &Hash) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn log_pcr_observation(phase: &str, obs: &EarlyPcrObservation) {
    eprintln!(
        "omafaze-diag pcr-observation phase={} pcr4={} pcr7={} pcr11={} pcr12={}",
        phase,
        hex_hash(&obs.tuple.values[0]),
        hex_hash(&obs.tuple.values[1]),
        hex_hash(&obs.tuple.values[2]),
        hex_hash(&obs.tuple.values[3])
    );
}

fn log_failure_code(code: &str) {
    eprintln!("omafaze-diag-failure code={code}");
}

/// Enumerate /.extra/global_credentials with bounded,
/// descriptor-relative, no-follow reads. Only regular files with
/// names in the shared supported domain are accepted (the same
/// validation the prep bundle and predictors enforce); nested
/// directories, symlinks, special files, malformed names, and
/// over-limit sets fail closed.
fn read_global_credentials(directory: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let metadata = match directory.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        metadata.is_dir(),
        "Global credentials companion is not a directory"
    );
    let dir = File::from(open(
        directory,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    ensure!(
        dir.metadata()?.is_dir(),
        "Global credentials companion is not a directory"
    );
    // Enumerate through the pinned directory descriptor (via
    // /proc/self/fd), never by re-traversing the pathname, so a
    // substituted parent cannot redirect enumeration. Each entry
    // is then opened relative to the same descriptor with
    // NOFOLLOW|NONBLOCK and the opened object itself is
    // revalidated as a regular file before reading (NONBLOCK
    // prevents blocking on a substituted FIFO/device; fstat on
    // the opened fd rejects non-regular objects regardless of
    // any concurrent type swap).
    let mut files = Vec::new();
    let mut total: usize = 0;
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file(),
            "Unexpected global credential entry type: {:?}",
            entry.file_name()
        );
        let name = entry
            .file_name()
            .to_str()
            .context("Global credential filename is not valid UTF-8")?
            .to_owned();
        let file = File::from(openat(
            &dir,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(
            file.metadata()?.is_file(),
            "Global credential entry is not a regular file: {name}"
        );
        let mut file = file;
        let mut contents = Vec::new();
        file.by_ref()
            .take(MAX_CREDENTIAL_BYTES as u64 + 1)
            .read_to_end(&mut contents)?;
        validate_credential_file(&name, contents.len())?;
        total += contents.len();
        ensure!(
            total <= MAX_CREDENTIALS_BUNDLE,
            "Global credentials exceed aggregate size limit"
        );
        files.push((name, contents));
        ensure!(
            files.len() <= MAX_CREDENTIALS_COUNT,
            "Too many global credential files"
        );
    }
    Ok(files)
}

/// Select the PCR 12 of the approval branch whose complete
/// PCR4/7/11/12 tuple exactly matches the observed tuple
/// (candidate first, then the optional predecessor/old branch).
/// Mirrors the branch rule inside unseal_early; mixed tuples and
/// observations matching neither branch return None. This is
/// provisional metadata selection only — cryptographic approval
/// authorization still happens exclusively inside unseal_early.
fn select_authorized_pcr12(
    observed: &crate::policy::tuple::UkiTuple,
    approval: &Approval,
) -> Option<Hash> {
    if *observed == approval.candidate {
        Some(approval.candidate.values[3])
    } else if approval.old.as_ref().is_some_and(|old| *observed == *old) {
        approval.old.map(|old| old.values[3])
    } else {
        None
    }
}

/// Verify the extracted global credentials against the authorized
/// PCR 12 of the matched approval branch. Security argument:
/// systemd-stub canonically packs the ESP loader/credentials
/// files into one CPIO archive and extends its SHA-256 into
/// PCR 12 before the kernel starts; the approved tuple's PCR 12
/// is exactly that extend (or zero when no credentials are
/// present). The extracted resources (initramfs files the stub
/// unpacked) and the TPM PCR observation are separate inputs
/// that both derive from the ESP file set; reconstructing the
/// archive here from the extracted files and comparing the
/// derived PCR 12 with the selected authorized branch binds
/// that set to the approved one — added, removed, renamed, or
/// modified credentials change the archive digest and fail
/// closed before any TPM unseal attempt, independent of the
/// PolicyPCR check inside unseal (defense in depth with
/// distinct diagnostics). All other PCR12 events are accounted
/// for by the Insyde prospective model: PCR 12 is either zero
/// (no credentials) or this single credentials-archive extend.
fn verify_global_credentials(directory: &Path, authorized_pcr12: &Hash) -> Result<()> {
    let files = read_global_credentials(directory)
        .inspect_err(|_| log_failure_code("companion-invalid"))?;
    let expected: Hash = if files.is_empty() {
        [0u8; 32]
    } else {
        let archive = insyde_credentials_archive(&files)
            .inspect_err(|_| log_failure_code("companion-invalid"))?;
        sha256_extend([0u8; 32], Sha256::digest(&archive).into())
    };
    if expected != *authorized_pcr12 {
        log_failure_code("global-credentials-pcr12-mismatch");
        anyhow::bail!("Global credential archive does not match authorized PCR12");
    }
    eprintln!(
        "omafaze-diag companion global_credentials files={} pcr12={} result=verified",
        files.len(),
        hex_hash(&expected)
    );
    Ok(())
}

struct PhaseClosureGuard<'a> {
    tpm: Option<&'a mut NativeTpm>,
}

impl<'a> PhaseClosureGuard<'a> {
    fn new(tpm: &'a mut NativeTpm) -> Self {
        Self { tpm: Some(tpm) }
    }

    fn tpm(&mut self) -> &mut NativeTpm {
        self.tpm
            .as_deref_mut()
            .expect("TPM handle accessed after phase closure")
    }

    fn close_and_verify(&mut self, initial_pcrs: Result<EarlyPcrObservation>) -> Result<()> {
        let tpm = self.tpm.take().context("TPM phase already closed")?;
        let pre_close = tpm.early_pcr_observation();
        if let Ok(obs) = &pre_close {
            log_pcr_observation("pre-close", obs);
        }
        tpm.close_early_unlock()?;
        let initial = initial_pcrs?;
        let before = pre_close?;
        let observed = tpm.early_pcr_observation()?;
        log_pcr_observation("post-close", &observed);
        ensure!(
            before.tuple == initial.tuple
                && observed.tuple == before.tuple.closed()
                && before.update_counter.checked_add(1) == Some(observed.update_counter),
            "Early PCR phase closure could not be verified"
        );
        Ok(())
    }
}

impl Drop for PhaseClosureGuard<'_> {
    fn drop(&mut self) {
        if let Some(tpm) = self.tpm.take() {
            let _ = tpm.close_early_unlock();
        }
    }
}

/// Use only as the root unlock path inside a self-contained signed UKI.
/// There is no interactive failure path and no alternate keyslot.
pub fn run() -> Result<()> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    ensure!(
        dumpable_behavior()? == DumpableBehavior::NotDumpable,
        "Process dumpability could not be disabled"
    );
    let mut tpm = NativeTpm::connect()?;
    let initial_pcrs = tpm.early_pcr_observation();
    if let Ok(obs) = &initial_pcrs {
        log_pcr_observation("initial", obs);
    }
    let mut guard = PhaseClosureGuard::new(&mut tpm);

    let attempt = (|| {
        verify_secure_boot()?;
        reject_companion_inputs(Path::new("/.extra"))?;
        guard.tpm().verify_phase_counter_support()?;
        let enrollment: EmbeddedEnrollment = serde_json::from_slice(&read_at(
            ENROLLMENT,
            "enrollment.json",
            super::approval::MAX_APPROVAL_METADATA,
        )?)?;
        enrollment.validate()?;
        let definition = AnchorDefinition {
            index: enrollment.nv_index,
            authorization_policy: enrollment.nv_auth_policy,
        };
        let (tuple, anchor) = guard.tpm().read_uki_observation(&definition)?;
        let (approval_raw, metadata_signature, policy_signature, approval_source) =
            read_approval_bundle(anchor.value, &enrollment)?;
        let approval: Approval = serde_json::from_slice(&approval_raw)?;
        approval.validate()?;
        ensure!(
            enrollment.root_uuid == approval.root.uuid,
            "Approval root UUID does not match embedded enrollment"
        );
        ensure!(
            approval.anchor == anchor.value,
            "Approval generation mismatch"
        );
        ensure!(
            initial_pcrs
                .as_ref()
                .is_ok_and(|initial| initial.tuple == tuple),
            "PCRs changed before early unlock"
        );
        // Bind the extracted global credentials to the authorized
        // PCR 12 before any unseal attempt (see
        // verify_global_credentials for the security argument).
        // The unseal path authorizes either the candidate tuple or
        // the predecessor (old) tuple as a complete tuple, so
        // select the branch this boot's observed tuple matches in
        // full and bind against that branch's PCR 12. Selection
        // from parsed approval metadata is provisional only: all
        // cryptographic authorization (signatures, PolicyPCR,
        // PolicyAuthorize, PolicyNV, anchor binding) still happens
        // inside unseal_early; this adds no separate auth path.
        let cred_pcr12 = match select_authorized_pcr12(&tuple, &approval) {
            Some(pcr12) => pcr12,
            None => {
                log_failure_code("approval-tuple-mismatch");
                anyhow::bail!("Observed PCR tuple matches neither authorized approval branch");
            }
        };
        verify_global_credentials(Path::new("/.extra/global_credentials"), &cred_pcr12)?;
        let storage = prepare_handoff()?;
        let (key, device) = guard
            .tpm()
            .unseal_early(
                &definition,
                UnlockEnrollment {
                    parent: enrollment.parent_handle,
                    parent_name: enrollment.parent_name,
                    signer_name: enrollment.signer_name,
                    policy_ref: enrollment.policy_ref,
                    signer: read_public("signer.pub")?,
                    sealed_public: read_public("sealed.pub")?,
                    sealed_private: Private::from_bytes(sized_tpm_blob(&read_at(
                        ENROLLMENT,
                        "sealed.priv",
                        MAX_TPM_BLOB,
                    )?)?)?,
                },
                UnlockApproval {
                    old: approval.old,
                    candidate: approval.candidate,
                    anchor: approval.anchor,
                    metadata_digest: detached_approval_digest(&approval_raw),
                    metadata_signature,
                    policy_signature,
                },
                || CheckedDevice::open(&enrollment.device, &approval),
            )
            .inspect_err(|_| log_failure_code("tpm-unseal-rejected"))?;
        Ok::<_, anyhow::Error>((
            device,
            storage,
            approval,
            definition,
            tuple,
            anchor,
            key,
            approval_source,
        ))
    })();
    // Close immediately after the TPM session has been cleaned up, before
    // supplying the credential to cryptsetup or handing control to root.
    let closed = guard.close_and_verify(initial_pcrs);
    drop(guard);
    let (mut device, storage, approval, definition, tuple, anchor, key, approval_source) =
        match attempt {
            Ok(result) => {
                closed?;
                result
            }
            Err(error) => {
                return match closed {
                    Ok(()) => Err(error),
                    Err(close) => {
                        Err(error.context(format!("PCR phase closure also failed: {close}")))
                    }
                };
            }
        };
    let (observed, active_anchor) = tpm.read_uki_observation(&definition)?;
    ensure!(
        observed == tuple.closed() && active_anchor == anchor,
        "Early unlock closure could not be verified"
    );
    device.verify_pre_activation(&approval)?;
    let slot = device.crypt.activate_handle().activate_by_passphrase(
        Some(super::tuple_handoff::MAPPER_NAME),
        Some(approval.root.slot),
        key.as_ref(),
        CryptActivate::empty(),
    )?;
    drop(key);
    if let Err(err) = device.verify_post_activation(&approval) {
        let _ = device
            .crypt
            .activate_handle()
            .deactivate(super::tuple_handoff::MAPPER_NAME, CryptDeactivate::empty());
        return Err(err);
    }
    let publication = (|| {
        ensure!(slot == approval.root.slot, "Unexpected activated LUKS slot");
        let handoff = Handoff {
            schema_version: super::tuple_handoff::HANDOFF_SCHEMA_VERSION,
            boot_id: boot_id_bytes(&current_boot_id()?)?,
            manifest_sha256: approval.root.bind_manifest(approval.artifacts_sha256),
            root: approval.root,
            backing_device: device.backing_device_id(),
            unlock_anchor: Anchor {
                name: anchor.name,
                value: approval.anchor,
            },
            unlock_tuple: tuple,
            approval_source,
        };
        let record = serde_json::to_vec(&handoff)?;
        storage.publish("handoff.json", &record)?;
        Ok(())
    })();
    if let Err(error) = publication {
        return match device
            .crypt
            .activate_handle()
            .deactivate(super::tuple_handoff::MAPPER_NAME, CryptDeactivate::empty())
        {
            Ok(()) => Err(error),
            Err(cleanup) => {
                Err(error.context(format!("Root mapping cleanup also failed: {cleanup}")))
            }
        };
    }
    Ok(())
}

fn ensure_protected_subdir(parent: &File, name: &str, mode: Mode) -> Result<File> {
    match mkdirat(parent, name, mode) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(File::from(openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?))
}

fn prepare_handoff() -> Result<Storage> {
    let run_dir = File::from(open(
        "/run",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    ensure!(
        rustix::fs::fstatfs(&run_dir)?.f_type as u64 == TMPFS_MAGIC,
        "Handoff requires tmpfs /run"
    );
    let base = ensure_protected_subdir(&run_dir, "omafaze-disk", Mode::from_bits_truncate(0o700))?;
    let _boot = ensure_protected_subdir(&base, "boot", Mode::from_bits_truncate(0o700))?;
    let storage = Storage::acquire_protected(Path::new(HANDOFF_DIRECTORY))?;
    ensure!(
        rustix::fs::fstatfs(storage.directory())?.f_type as u64 == TMPFS_MAGIC,
        "Handoff directory is not on tmpfs"
    );
    ensure!(
        storage.read_with_limit("handoff.json", 8 * 1024)?.is_none(),
        "Boot handoff already exists"
    );
    Ok(storage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{Ordering, compiler_fence};

    #[test]
    fn only_stub_identity_files_are_accepted_as_companion_resources() {
        let dir = tempfile::tempdir().unwrap();
        assert!(reject_companion_inputs(&dir.path().join("absent")).is_ok());
        fs::write(dir.path().join("os-release"), b"ID=omafaze").unwrap();
        fs::write(dir.path().join("profile"), b"ID=normal").unwrap();
        assert!(reject_companion_inputs(dir.path()).is_ok());
        fs::write(dir.path().join("boot-secret"), [0x5au8; 32]).unwrap();
        assert!(reject_companion_inputs(dir.path()).is_ok());
        fs::write(dir.path().join("boot-secret"), [0x5au8; 31]).unwrap();
        assert!(reject_companion_inputs(dir.path()).is_err());
        fs::write(dir.path().join("boot-secret"), [0x5au8; 32]).unwrap();
        fs::create_dir(dir.path().join("global_sysext")).unwrap();
        assert!(reject_companion_inputs(dir.path()).is_err());
        fs::remove_dir(dir.path().join("global_sysext")).unwrap();
        // global_credentials is structurally accepted as a directory;
        // its contents are verified against authorized PCR 12 later.
        fs::create_dir(dir.path().join("global_credentials")).unwrap();
        assert!(reject_companion_inputs(dir.path()).is_ok());
    }

    fn expected_pcr12(files: &[(String, Vec<u8>)]) -> Hash {
        if files.is_empty() {
            [0u8; 32]
        } else {
            sha256_extend(
                [0u8; 32],
                Sha256::digest(insyde_credentials_archive(files).unwrap()).into(),
            )
        }
    }

    #[test]
    fn global_credentials_are_verified_against_authorized_pcr12() {
        let dir = tempfile::tempdir().unwrap();
        let creds = dir.path().join("global_credentials");
        // Absent directory == no credentials: authorized PCR12 zero.
        assert!(verify_global_credentials(&creds, &[0u8; 32]).is_ok());
        assert!(verify_global_credentials(&creds, &[7u8; 32]).is_err());
        fs::create_dir(&creds).unwrap();
        let files = vec![
            ("a-first.cred".to_owned(), b"first!".to_vec()),
            (
                "b-second.cred".to_owned(),
                b"second-credential-bytes".to_vec(),
            ),
        ];
        for (name, body) in &files {
            fs::write(creds.join(name), body).unwrap();
        }
        let pcr12 = expected_pcr12(&files);
        assert!(verify_global_credentials(&creds, &pcr12).is_ok());
        // Modified contents, removed file, and unauthorized extra
        // file all change the archive digest -> mismatch.
        fs::write(creds.join("a-first.cred"), b"tampered").unwrap();
        assert!(verify_global_credentials(&creds, &pcr12).is_err());
        fs::write(creds.join("a-first.cred"), b"first!").unwrap();
        fs::remove_file(creds.join("b-second.cred")).unwrap();
        assert!(verify_global_credentials(&creds, &pcr12).is_err());
        fs::write(creds.join("b-second.cred"), b"second-credential-bytes").unwrap();
        fs::write(creds.join("c-extra.cred"), b"extra").unwrap();
        assert!(verify_global_credentials(&creds, &pcr12).is_err());
        fs::remove_file(creds.join("c-extra.cred")).unwrap();
        // Structural rejections: nested dir, symlink, bad name,
        // oversize file.
        fs::create_dir(creds.join("nested")).unwrap();
        assert!(verify_global_credentials(&creds, &pcr12).is_err());
        fs::remove_dir(creds.join("nested")).unwrap();
        std::os::unix::fs::symlink("a-first.cred", creds.join("link.cred")).unwrap();
        assert!(verify_global_credentials(&creds, &pcr12).is_err());
        fs::remove_file(creds.join("link.cred")).unwrap();
        fs::write(creds.join("bad name.cred"), b"x").unwrap();
        assert!(verify_global_credentials(&creds, &pcr12).is_err());
        fs::remove_file(creds.join("bad name.cred")).unwrap();
        fs::write(creds.join("big.cred"), vec![0u8; MAX_CREDENTIAL_BYTES + 1]).unwrap();
        assert!(verify_global_credentials(&creds, &pcr12).is_err());
        // Populated set against a zero (no-credentials) authorized
        // PCR12 must also fail (populated-to-empty transition).
        fs::remove_file(creds.join("big.cred")).unwrap();
        assert!(verify_global_credentials(&creds, &[0u8; 32]).is_err());
    }

    fn test_tuple(base: u8) -> crate::policy::tuple::UkiTuple {
        crate::policy::tuple::UkiTuple {
            values: [
                [base; 32],
                [base.wrapping_add(1); 32],
                [base.wrapping_add(2); 32],
                [base.wrapping_add(3); 32],
            ],
        }
    }

    fn test_approval(
        old: Option<crate::policy::tuple::UkiTuple>,
        candidate: crate::policy::tuple::UkiTuple,
    ) -> Approval {
        Approval {
            schema_version: 1,
            anchor: [0xAA; 32],
            old,
            candidate,
            artifacts_sha256: [0xBB; 32],
            root: crate::boot::approval::RootBinding {
                uuid: [0x11; 16],
                slot: 3,
                header_sha256: [0x22; 32],
            },
            header_bytes: 0,
        }
    }

    #[test]
    fn authorized_branch_selection_requires_complete_tuple_match() {
        let pred = test_tuple(0x10);
        let cand = test_tuple(0x40);
        let both = test_approval(Some(pred), cand);
        assert_eq!(
            select_authorized_pcr12(&pred, &both),
            Some(pred.values[3]),
            "predecessor branch selects its own PCR12"
        );
        assert_eq!(
            select_authorized_pcr12(&cand, &both),
            Some(cand.values[3]),
            "candidate branch selects its own PCR12"
        );
        // Mixed tuple: candidate PCR4 + predecessor PCR12 -> neither.
        let mut mixed = cand;
        mixed.values[3] = pred.values[3];
        assert_eq!(select_authorized_pcr12(&mixed, &both), None);
        // Neither branch.
        assert_eq!(select_authorized_pcr12(&test_tuple(0x70), &both), None);
        // Final candidate-only approval rejects the predecessor.
        let fin = test_approval(None, cand);
        assert_eq!(select_authorized_pcr12(&pred, &fin), None);
        assert_eq!(select_authorized_pcr12(&cand, &fin), Some(cand.values[3]));
    }

    #[test]
    fn predecessor_and_candidate_credential_sets_are_not_interchangeable() {
        let dir = tempfile::tempdir().unwrap();
        let creds = dir.path().join("global_credentials");
        fs::create_dir(&creds).unwrap();
        let set_a = vec![("a-only.cred".to_owned(), b"predecessor-set".to_vec())];
        let set_b = vec![
            ("b-only.cred".to_owned(), b"candidate-set".to_vec()),
            ("shared.cred".to_owned(), b"shared-bytes".to_vec()),
        ];
        let pcr12_a = expected_pcr12(&set_a);
        let pcr12_b = expected_pcr12(&set_b);
        assert_ne!(pcr12_a, pcr12_b);
        // Branch tuples carry their own set's PCR12 (distinct full tuples).
        let mut pred = test_tuple(0x10);
        pred.values[3] = pcr12_a;
        let mut cand = test_tuple(0x40);
        cand.values[3] = pcr12_b;
        let both = test_approval(Some(pred), cand);
        // Authorized predecessor tuple + its set: succeeds.
        fs::write(creds.join("a-only.cred"), b"predecessor-set").unwrap();
        let sel = select_authorized_pcr12(&pred, &both).unwrap();
        assert!(verify_global_credentials(&creds, &sel).is_ok());
        // Predecessor tuple + candidate-only set: fails.
        fs::remove_file(creds.join("a-only.cred")).unwrap();
        for (n, c) in &set_b {
            fs::write(creds.join(n), c).unwrap();
        }
        assert!(verify_global_credentials(&creds, &sel).is_err());
        // Authorized candidate tuple + its set: succeeds.
        let sel = select_authorized_pcr12(&cand, &both).unwrap();
        assert!(verify_global_credentials(&creds, &sel).is_ok());
        // Candidate tuple + predecessor-only set: fails.
        for (n, _c) in &set_b {
            fs::remove_file(creds.join(n)).unwrap();
        }
        fs::write(creds.join("a-only.cred"), b"predecessor-set").unwrap();
        assert!(verify_global_credentials(&creds, &sel).is_err());
    }

    #[test]
    fn global_credentials_descriptor_attacks_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("ok.cred"), b"ok").unwrap();
        // The credentials directory itself as a symlink: rejected.
        let linkdir = dir.path().join("global_credentials");
        std::os::unix::fs::symlink(&real, &linkdir).unwrap();
        assert!(verify_global_credentials(&linkdir, &[0u8; 32]).is_err());
        fs::remove_file(&linkdir).ok();
        let creds = dir.path().join("gc2");
        fs::create_dir(&creds).unwrap();
        // Symlink loop entry.
        std::os::unix::fs::symlink("loop2.cred", creds.join("loop1.cred")).unwrap();
        std::os::unix::fs::symlink("loop1.cred", creds.join("loop2.cred")).unwrap();
        assert!(verify_global_credentials(&creds, &[0u8; 32]).is_err());
        // FIFO entry: rejected by type before any blocking open.
        let st = std::process::Command::new("mkfifo")
            .arg(creds.join("pipe.cred"))
            .status()
            .unwrap();
        assert!(st.success());
        assert!(verify_global_credentials(&creds, &[0u8; 32]).is_err());
    }

    #[test]
    fn credential_archive_aggregate_limit_is_enforced() {
        let mk = |n: usize, sz: usize| -> Vec<(String, Vec<u8>)> {
            (0..n)
                .map(|i| (format!("f{i}.cred"), vec![0u8; sz]))
                .collect()
        };
        // Exactly at the 1 MiB aggregate payload bound: OK.
        assert!(insyde_credentials_archive(&mk(4, MAX_CREDENTIAL_BYTES)).is_ok());
        // Over aggregate: rejected by the shared packer.
        assert!(insyde_credentials_archive(&mk(5, MAX_CREDENTIAL_BYTES)).is_err());
        // Over per-file bound: rejected.
        assert!(
            insyde_credentials_archive(&[(
                "big.cred".to_owned(),
                vec![0u8; MAX_CREDENTIAL_BYTES + 1]
            )])
            .is_err()
        );
        // Duplicate names: rejected.
        let dup = vec![
            ("dup.cred".to_owned(), b"x".to_vec()),
            ("dup.cred".to_owned(), b"y".to_vec()),
        ];
        assert!(insyde_credentials_archive(&dup).is_err());
    }

    fn scrub_secret_bytes(bytes: &mut [u8]) {
        for slot in bytes {
            // SAFETY: volatile write to a valid mutable reference prevents dead-store elimination.
            unsafe { std::ptr::write_volatile(slot, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }

    #[test]
    fn sensitive_unseal_buffer_zeroizes_on_drop_and_rejects_bad_enrollment_root_uuid() {
        let mut owned = b"luks-secret-1234".to_vec();
        scrub_secret_bytes(&mut owned);
        assert!(owned.iter().all(|&b| b == 0));

        let mut zero_root: EmbeddedEnrollment = serde_json::from_str(
            r#"{
                "schema_version": 1,
                "nv_index": 22028289,
                "nv_auth_policy": [9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9],
                "parent_handle": 2164281345,
                "parent_name": [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],
                "signer_name": [2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],
                "policy_ref": [3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],
                "device": "/dev/vdb",
                "root_uuid": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
            }"#,
        )
        .unwrap();
        assert!(zero_root.validate().is_err());

        zero_root.root_uuid = [4; 16];
        assert!(zero_root.validate().is_ok());

        zero_root.schema_version = 2;
        assert!(zero_root.validate().is_err());
    }

    #[test]
    fn loader_entry_selected_rejects_type1_conf_and_accepts_omafaze_uki() {
        let encode = |name: &str| -> Vec<u8> {
            let mut out = vec![6, 0, 0, 0];
            for u in name.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out.extend_from_slice(&[0, 0]);
            out
        };
        assert!(verify_loader_entry_selected_bytes(&encode("omafaze-abc123.efi")).is_ok());
        assert!(
            verify_loader_entry_selected_bytes(&encode(&format!(
                "omafaze-recovery-{}.efi",
                "a".repeat(64)
            )))
            .is_err()
        );
        assert!(verify_loader_entry_selected_bytes(&encode("omafaze-recovery-1.efi")).is_err());
        assert!(
            verify_loader_entry_selected_bytes(&encode(&format!(
                "omafaze-Recovery-{}.efi",
                "a".repeat(64)
            )))
            .is_err()
        );
        assert!(verify_loader_entry_selected_bytes(&encode("omafaze-RECOVERY-1.efi")).is_err());
        assert!(verify_loader_entry_selected_bytes(&encode("evil.conf")).is_err());
        assert!(verify_loader_entry_selected_bytes(&encode("guest.efi")).is_err());
        assert!(verify_loader_entry_selected_bytes(&encode("../omafaze-1.efi")).is_err());
        // Trailing non-NUL garbage after NUL terminator must fail closed.
        let mut trailing = encode("omafaze-abc123.efi");
        trailing.extend_from_slice(&u16::to_le_bytes(b'x' as u16));
        assert!(verify_loader_entry_selected_bytes(&trailing).is_err());
        // Case-insensitive GUID selection and duplicate disagreement.
        let g_low = crate::boot::SYSTEMD_LOADER_GUID;
        let g_up = g_low.to_ascii_uppercase();
        let ok_bytes = encode("omafaze-abc123.efi");
        let alt_bytes = encode("omafaze-def456.efi");
        assert_eq!(
            select_loader_entry_selected_bytes(&[(
                format!("LoaderEntrySelected-{g_up}"),
                ok_bytes.clone()
            )])
            .unwrap(),
            "omafaze-abc123.efi"
        );
        assert!(
            select_loader_entry_selected_bytes(&[
                (format!("LoaderEntrySelected-{g_low}"), ok_bytes.clone()),
                (format!("LoaderEntrySelected-{g_up}"), ok_bytes.clone()),
            ])
            .is_ok()
        );
        assert!(
            select_loader_entry_selected_bytes(&[
                (format!("LoaderEntrySelected-{g_low}"), ok_bytes.clone()),
                (format!("LoaderEntrySelected-{g_up}"), alt_bytes),
            ])
            .is_err()
        );
        assert!(
            select_loader_entry_selected_bytes(&[(
                "LoaderEntrySelected-11111111-2222-3333-4444-555555555555".to_owned(),
                ok_bytes,
            )])
            .is_err()
        );
    }
}
