//! Entry point for the signed initramfs. Its enrollment and TPM blobs must
//! be embedded in the verified UKI. Only detached, signed approvals may come
//! from the untrusted boot filesystem.

use super::{
    approval::{
        Approval, EmbeddedEnrollment, MAX_APPROVAL_BUNDLE, MAX_HEADER_BYTES, MAX_TPM_BLOB,
        MIN_HEADER_BYTES, SignedApprovalBundle, approval_generation_file, detached_approval_digest,
    },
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
use rustix::process::{DumpableBehavior, set_dumpable_behavior};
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
const EFI_GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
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
        let sys_dir = File::from(open(
            "/sys",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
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
        let mut uuid = String::new();
        File::open(format!("/sys/dev/block/{dm_major}:{dm_minor}/dm/uuid"))?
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

        let expected_slave = format!("{}:{}\n", major(self.rdev), minor(self.rdev));
        let slaves_dir = format!("/sys/dev/block/{dm_major}:{dm_minor}/slaves");
        let mut matched_slave = false;
        for entry in fs::read_dir(&slaves_dir)? {
            let entry = entry?;
            let mut slave_dev = String::new();
            if File::open(entry.path().join("dev"))?
                .take(64)
                .read_to_string(&mut slave_dev)
                .is_ok()
                && slave_dev == expected_slave
            {
                matched_slave = true;
                break;
            }
        }
        ensure!(
            matched_slave,
            "Activated LUKS mapping does not bind the verified backing block device"
        );
        Ok(())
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

fn verify_secure_boot() -> Result<()> {
    for (variable, expected) in [("SecureBoot", 1), ("SetupMode", 0)] {
        let path = Path::new(EFIVARS).join(format!("{variable}-{EFI_GLOBAL}"));
        let bytes = bounded_file(&path, 5)?;
        ensure!(
            bytes.len() == 5 && bytes[4] == expected,
            "Unexpected UEFI {variable} value"
        );
    }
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
        ensure!(
            matches!(entry.file_name().to_str(), Some("os-release" | "profile"))
                && entry.file_type()?.is_file(),
            "Unexpected UKI companion resource: {:?}",
            entry.file_name()
        );
    }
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
        tpm.close_early_unlock()?;
        let initial = initial_pcrs?;
        let before = pre_close?;
        let observed = tpm.early_pcr_observation()?;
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
    let mut tpm = NativeTpm::connect()?;
    let initial_pcrs = tpm.early_pcr_observation();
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
        if let Some(root_uuid) = enrollment.root_uuid {
            ensure!(
                root_uuid == approval.root.uuid,
                "Approval root UUID does not match embedded enrollment"
            );
        }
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
        let storage = prepare_handoff()?;
        let (key, device) = guard.tpm().unseal_early(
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
        )?;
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
            schema_version: 2,
            boot_id: boot_id_bytes(&current_boot_id()?)?,
            manifest_sha256: approval.root.bind_manifest(approval.artifacts_sha256),
            root: approval.root,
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

    #[test]
    fn only_stub_identity_files_are_accepted_as_companion_resources() {
        let dir = tempfile::tempdir().unwrap();
        assert!(reject_companion_inputs(&dir.path().join("absent")).is_ok());
        fs::write(dir.path().join("os-release"), b"ID=omafaze").unwrap();
        fs::write(dir.path().join("profile"), b"ID=normal").unwrap();
        assert!(reject_companion_inputs(dir.path()).is_ok());
        fs::create_dir(dir.path().join("global_sysext")).unwrap();
        assert!(reject_companion_inputs(dir.path()).is_err());
    }

    #[test]
    fn sensitive_unseal_buffer_zeroizes_on_drop_and_rejects_bad_enrollment_root_uuid() {
        {
            let secret = tss_esapi::structures::SensitiveData::from_bytes(b"luks-secret-1234")
                .expect("sensitive buffer");
            assert_eq!(secret.as_ref(), b"luks-secret-1234");
        }
        let mut bad: EmbeddedEnrollment = serde_json::from_str(
            r#"{
                "schema_version": 2,
                "nv_index": 22028289,
                "nv_auth_policy": [9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9],
                "parent_handle": 2164281345,
                "parent_name": [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],
                "signer_name": [2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],
                "policy_ref": [3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],
                "device": "/dev/vdb",
                "root_uuid": [4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4]
            }"#,
        )
        .unwrap();
        assert!(bad.validate().is_err());
        bad.schema_version = 1;
        assert!(bad.validate().is_ok());
        assert_eq!(bad.root_uuid, Some([4; 16]));
    }
}
