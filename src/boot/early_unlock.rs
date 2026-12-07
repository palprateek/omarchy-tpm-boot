//! Entry point for the signed initramfs. Its enrollment and TPM blobs must
//! be embedded in the verified UKI. Only detached, signed approvals may come
//! from the untrusted boot filesystem.

use super::tuple_handoff::{HANDOFF_DIRECTORY, Handoff, RootBinding, boot_id_bytes};
use crate::{
    platform::linux::current_boot_id,
    policy::{
        Hash,
        tuple::{Sha256Name, UkiTuple},
    },
    tpm::{
        anchor::{Anchor, AnchorDefinition},
        native::{
            NativeTpm,
            early::{UnlockApproval, UnlockEnrollment},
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
use rustix::fs::{Mode, OFlags, open};
use rustix::process::{DumpableBehavior, set_dumpable_behavior};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, File},
    io::{Read, Seek, SeekFrom},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, FileTypeExt},
    },
    path::{Path, PathBuf},
};
use tss_esapi::{
    structures::{Private, Public, PublicBuffer, Signature},
    traits::{Marshall, UnMarshall},
};

const ENROLLMENT: &str = "/etc/omafaze-disk/enrollment";
const APPROVAL: &str = "/run/omafaze-disk/approval";
const EFIVARS: &str = "/sys/firmware/efi/efivars";
const EFI_GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const MAX_METADATA: usize = 16 * 1024;
const MAX_TPM_BLOB: usize = 4096;
const MAX_HEADER: u64 = 64 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    schema_version: u32,
    nv_index: u32,
    nv_auth_policy: Hash,
    parent_handle: u32,
    parent_name: Sha256Name,
    signer_name: Sha256Name,
    policy_ref: Hash,
    device: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    schema_version: u32,
    anchor: Hash,
    old: Option<UkiTuple>,
    candidate: UkiTuple,
    artifacts_sha256: Hash,
    root: RootBinding,
    header_bytes: u64,
}

struct CheckedDevice {
    _device: File,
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
        ensure!(
            file.metadata()?.file_type().is_block_device(),
            "Root device must be a block device"
        );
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
            crypt,
        })
    }

    fn verify_header(file: &mut File, approval: &Approval) -> Result<()> {
        ensure!(
            (4096..=MAX_HEADER).contains(&approval.header_bytes),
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
    let file = read_at(ENROLLMENT, name, MAX_TPM_BLOB)?;
    let bytes = sized_tpm_blob(&file)?;
    let public = Public::try_from(PublicBuffer::try_from(bytes)?)?;
    ensure!(
        public.marshall()? == bytes,
        "Noncanonical TPM public object"
    );
    Ok(public)
}

fn read_signature(name: &str) -> Result<Signature> {
    let bytes = read_at(APPROVAL, name, MAX_TPM_BLOB)?;
    let signature = Signature::unmarshall(&bytes)?;
    ensure!(signature.marshall()? == bytes, "Noncanonical TPM signature");
    Ok(signature)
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

/// Use only as the root unlock path inside a self-contained signed UKI.
/// There is no interactive failure path and no alternate keyslot.
pub fn run() -> Result<()> {
    verify_secure_boot()?;
    let mut tpm = NativeTpm::connect()?;
    let initial_pcrs = tpm.early_pcr_observation();
    let attempt = (|| {
        set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
        reject_companion_inputs(Path::new("/.extra"))?;
        tpm.verify_phase_counter_support()?;
        let enrollment: Enrollment =
            serde_json::from_slice(&read_at(ENROLLMENT, "enrollment.json", MAX_METADATA)?)?;
        let approval_raw = read_at(APPROVAL, "approval.json", MAX_METADATA)?;
        let approval: Approval = serde_json::from_slice(&approval_raw)?;
        ensure!(
            enrollment.schema_version == 1 && approval.schema_version == 1,
            "Unsupported early unlock metadata version"
        );
        ensure!(approval.root.slot < 32, "Invalid LUKS keyslot");
        let definition = AnchorDefinition {
            index: enrollment.nv_index,
            authorization_policy: enrollment.nv_auth_policy,
        };
        let (tuple, anchor) = tpm.read_uki_observation(&definition)?;
        ensure!(
            initial_pcrs
                .as_ref()
                .is_ok_and(|initial| initial.tuple == tuple),
            "PCRs changed before early unlock"
        );
        let storage = prepare_handoff()?;
        let mut metadata = Sha256::new();
        metadata.update(b"omafaze-disk/detached-approval/v1\0");
        metadata.update(&approval_raw);
        let (key, device) = tpm.unseal_early(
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
                metadata_digest: metadata.finalize().into(),
                metadata_signature: read_signature("metadata.sig")?,
                policy_signature: read_signature("policy.sig")?,
            },
            || CheckedDevice::open(&enrollment.device, &approval),
        )?;
        Ok::<_, anyhow::Error>((device, storage, approval, definition, tuple, anchor, key))
    })();
    // Close immediately after the TPM session has been cleaned up, before
    // supplying the credential to cryptsetup or handing control to root.
    let pre_close = tpm.early_pcr_observation();
    let closed = tpm.close_early_unlock().and_then(|()| {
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
    });
    let (mut device, storage, approval, definition, tuple, anchor, key) = match attempt {
        Ok(result) => {
            closed?;
            result
        }
        Err(error) => {
            return match closed {
                Ok(()) => Err(error),
                Err(close) => Err(error.context(format!("PCR phase closure also failed: {close}"))),
            };
        }
    };
    let (observed, active_anchor) = tpm.read_uki_observation(&definition)?;
    ensure!(
        observed == tuple.closed() && active_anchor == anchor,
        "Early unlock closure could not be verified"
    );
    let slot = device.crypt.activate_handle().activate_by_passphrase(
        Some(super::tuple_handoff::MAPPER_NAME),
        Some(approval.root.slot),
        key.as_ref(),
        CryptActivate::empty(),
    )?;
    drop(key);
    let publication = (|| {
        ensure!(slot == approval.root.slot, "Unexpected activated LUKS slot");
        let handoff = Handoff {
            schema_version: 1,
            boot_id: boot_id_bytes(&current_boot_id()?)?,
            manifest_sha256: approval.root.bind_manifest(approval.artifacts_sha256),
            root: approval.root,
            unlock_anchor: Anchor {
                name: anchor.name,
                value: approval.anchor,
            },
            unlock_tuple: tuple,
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

fn prepare_handoff() -> Result<Storage> {
    const TMPFS_MAGIC: u64 = 0x01021994;
    ensure!(
        rustix::fs::statfs("/run")?.f_type as u64 == TMPFS_MAGIC,
        "Handoff requires tmpfs /run"
    );
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(HANDOFF_DIRECTORY)?;
    let storage = Storage::acquire_protected(Path::new(HANDOFF_DIRECTORY))?;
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
}
