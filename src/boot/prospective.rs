//! Prospective unlock-time PCR calculation from final signed PE/UKI bytes
//! and firmware/event-log baselines. Never consumes an attempted production
//! boot observation as an approval input.

use super::authenticode::{
    EfiSignatureDatabase, VerifiedPeAuthenticode, cert_der_revoked_in_dbx,
    verify_authenticated_variable_update, verify_pe_against_secure_boot,
    verify_pe_authenticode_self_signed_structure,
};
use crate::policy::{Hash, tuple::UkiTuple};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, str::FromStr};

const DOS_MAGIC: &[u8; 2] = b"MZ";
const PE_MAGIC: &[u8; 4] = b"PE\0\0";
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;
const PE32_PLUS_MAGIC: u16 = 0x020b;
const MAX_PE_SECTIONS: usize = 64;
const MAX_EVENT_LOG_BYTES: usize = 1024 * 1024;
const MAX_EVENT_LOG_EVENTS: usize = 4096;
#[cfg(test)]
const TPM_ALG_SHA1: u16 = 0x0004;
const TPM_ALG_SHA256: u16 = 0x000b;
const EV_NO_ACTION: u32 = 0x0000_0003;
const EV_SEPARATOR: u32 = 0x0000_0004;
const EV_IPL: u32 = 0x0000_000d;
const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;
const EV_EFI_ACTION: u32 = 0x8000_0007;
const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00e0;
const OVMF_BOOT_OPTION_ACTION: &[u8] = b"Calling EFI Application from Boot Option";
const CPIO_NEWC_MAGIC: &[u8; 6] = b"070701";
const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const MAX_CPIO_ENTRIES: usize = 65_536;
const MAX_DECOMPRESSED_INITRD_BYTES: usize = 512 * 1024 * 1024;
const ENROLLMENT_CPIO_PREFIX: &str = "etc/omafaze-disk/enrollment";

const EFI_GLOBAL_GUID_LE: [u8; 16] = [
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
];
const EFI_IMAGE_SECURITY_GUID_LE: [u8; 16] = [
    0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
];

/// Canonical `systemd-stub` / `systemd-measure` unified section measurement order.
const UNIFIED_SECTIONS: [&[u8]; 14] = [
    b".linux",
    b".osrel",
    b".cmdline",
    b".initrd",
    b".ucode",
    b".splash",
    b".dtb",
    b".uname",
    b".sbat",
    b".pcrpkey",
    b".profile",
    b".dtbauto",
    b".hwids",
    b".efifw",
];

#[derive(Clone, Copy)]
struct PeSection<'a> {
    name: &'a [u8],
    virtual_size: usize,
    raw_offset: usize,
    raw_size: usize,
}

struct PeImage<'a> {
    bytes: &'a [u8],
    checksum_offset: usize,
    cert_dir_offset: usize,
    size_of_headers: usize,
    cert_va: usize,
    cert_size: usize,
    sections: Vec<PeSection<'a>>,
}

fn slice_at(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    let end = offset.checked_add(len).context("PE offset overflow")?;
    bytes.get(offset..end).context("Truncated PE/event data")
}

fn le_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(slice_at(bytes, offset, 2)?.try_into()?))
}

fn le_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(slice_at(bytes, offset, 4)?.try_into()?))
}

impl<'a> PeImage<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        ensure!(slice_at(bytes, 0, 2)? == DOS_MAGIC, "Missing DOS MZ header");
        let pe_offset = usize::try_from(le_u32(bytes, 0x3c)?)?;
        ensure!(pe_offset >= 0x40, "Invalid PE header offset");
        ensure!(
            slice_at(bytes, pe_offset, 4)? == PE_MAGIC,
            "Missing PE signature"
        );

        let coff_offset = pe_offset + 4;
        let machine = le_u16(bytes, coff_offset)?;
        ensure!(
            matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64),
            "Unsupported PE machine type: {machine:#x}"
        );
        let section_count = usize::from(le_u16(bytes, coff_offset + 2)?);
        ensure!(
            (1..=MAX_PE_SECTIONS).contains(&section_count),
            "Unsupported PE section count: {section_count}"
        );
        let optional_size = usize::from(le_u16(bytes, coff_offset + 16)?);
        ensure!(optional_size >= 112, "Truncated PE32+ optional header");

        let opt_offset = coff_offset + 20;
        ensure!(
            le_u16(bytes, opt_offset)? == PE32_PLUS_MAGIC,
            "Image is not PE32+"
        );
        let size_of_headers = usize::try_from(le_u32(bytes, opt_offset + 60)?)?;
        let num_rva_and_sizes = usize::try_from(le_u32(bytes, opt_offset + 108)?)?;
        ensure!(num_rva_and_sizes >= 5, "PE missing security directory");
        let min_opt_size = num_rva_and_sizes
            .checked_mul(8)
            .and_then(|dirs| 112usize.checked_add(dirs))
            .context("Optional header overflow")?;
        ensure!(
            optional_size >= min_opt_size,
            "Optional header smaller than directory table"
        );

        let checksum_offset = opt_offset + 64;
        let cert_dir_offset = opt_offset + 112 + 4 * 8;
        let cert_va = usize::try_from(le_u32(bytes, cert_dir_offset)?)?;
        let cert_size = usize::try_from(le_u32(bytes, cert_dir_offset + 4)?)?;

        let section_table_offset = opt_offset + optional_size;
        let section_table_end = section_count
            .checked_mul(40)
            .and_then(|bytes_len| section_table_offset.checked_add(bytes_len))
            .context("PE section table overflow")?;
        ensure!(
            size_of_headers >= section_table_end && size_of_headers <= bytes.len(),
            "Invalid PE SizeOfHeaders"
        );

        if cert_va == 0 {
            ensure!(cert_size == 0, "Non-zero certificate size at zero offset");
        } else {
            ensure!(cert_size > 0, "Zero certificate size at non-zero offset");
            let cert_end = cert_va
                .checked_add(cert_size)
                .context("Certificate table overflow")?;
            ensure!(
                cert_va >= size_of_headers && cert_end == bytes.len(),
                "Certificate table must terminate cleanly at EOF with no trailing overlay"
            );
        }

        let cert_start = if cert_va == 0 { bytes.len() } else { cert_va };
        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let entry = slice_at(bytes, section_table_offset + index * 40, 40)?;
            let raw_name = &entry[..8];
            let name_len = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            ensure!(
                raw_name[name_len..].iter().all(|&b| b == 0),
                "Non-NUL trailing padding in PE section name"
            );
            let virtual_size = usize::try_from(le_u32(entry, 8)?)?;
            let raw_size = usize::try_from(le_u32(entry, 16)?)?;
            let raw_offset = usize::try_from(le_u32(entry, 20)?)?;
            if raw_size > 0 {
                let raw_end = raw_offset
                    .checked_add(raw_size)
                    .context("Section offset overflow")?;
                ensure!(
                    raw_offset >= size_of_headers && raw_end <= cert_start,
                    "PE section extends outside signed image span"
                );
            }
            sections.push(PeSection {
                name: &raw_name[..name_len],
                virtual_size,
                raw_offset,
                raw_size,
            });
        }

        Ok(Self {
            bytes,
            checksum_offset,
            cert_dir_offset,
            size_of_headers,
            cert_va,
            cert_size,
            sections,
        })
    }

    fn authenticode_sha256(&self) -> Result<Hash> {
        let mut hash = Sha256::new();
        hash.update(&self.bytes[..self.checksum_offset]);
        hash.update(&self.bytes[self.checksum_offset + 4..self.cert_dir_offset]);
        hash.update(&self.bytes[self.cert_dir_offset + 8..self.size_of_headers]);

        let mut sorted: Vec<PeSection<'_>> = self
            .sections
            .iter()
            .copied()
            .filter(|section| section.raw_size > 0)
            .collect();
        sorted.sort_by_key(|section| section.raw_offset);

        let mut cursor = self.size_of_headers;
        for section in sorted {
            ensure!(
                section.raw_offset == cursor,
                "Non-contiguous or overlapping PE section raw ranges"
            );
            hash.update(slice_at(self.bytes, section.raw_offset, section.raw_size)?);
            cursor = section
                .raw_offset
                .checked_add(section.raw_size)
                .context("PE section cursor overflow")?;
        }

        let end = if self.cert_va == 0 {
            self.bytes.len()
        } else {
            self.cert_va
        };
        ensure!(cursor <= end, "PE section overlaps certificate table");
        if end > cursor {
            hash.update(&self.bytes[cursor..end]);
        }
        Ok(hash.finalize().into())
    }

    fn cert_table(&self) -> Result<&[u8]> {
        ensure!(
            self.cert_va != 0 && self.cert_size > 0,
            "PE image is unsigned (missing Authenticode certificate table)"
        );
        slice_at(self.bytes, self.cert_va, self.cert_size)
    }

    fn uki_pcr11_sequence(&self) -> Result<(Vec<Hash>, Hash)> {
        let mut seen = BTreeSet::new();
        let mut saw_linux = false;
        for section in &self.sections {
            ensure!(
                section.name != b".pcrsig",
                "Signed UKI must not embed .pcrsig"
            );
            if section.name == b".linux" && section.virtual_size > 0 {
                saw_linux = true;
            }
            if UNIFIED_SECTIONS.contains(&section.name) {
                ensure!(
                    seen.insert(section.name),
                    "Duplicate or multi-profile unified section is unsupported"
                );
            }
        }
        ensure!(saw_linux, "UKI image is missing a non-empty .linux section");

        let mut digests = Vec::new();
        let mut pcr11 = [0u8; 32];
        for &target_name in &UNIFIED_SECTIONS {
            let Some(section) = self
                .sections
                .iter()
                .find(|section| section.name == target_name)
            else {
                continue;
            };
            if section.virtual_size == 0 {
                continue;
            }
            ensure!(
                section.virtual_size <= section.raw_size,
                "Unified section virtual size exceeds raw data"
            );
            let payload = slice_at(self.bytes, section.raw_offset, section.virtual_size)?;
            let mut named = Vec::with_capacity(target_name.len() + 1);
            named.extend_from_slice(target_name);
            named.push(0);
            let name_digest: Hash = Sha256::digest(&named).into();
            let payload_digest: Hash = Sha256::digest(payload).into();
            pcr11 = sha256_extend(pcr11, name_digest);
            pcr11 = sha256_extend(pcr11, payload_digest);
            digests.push(name_digest);
            digests.push(payload_digest);
        }
        Ok((digests, pcr11))
    }

    fn uki_pcr11(&self) -> Result<Hash> {
        Ok(self.uki_pcr11_sequence()?.1)
    }
}

pub fn sha256_extend(pcr: Hash, digest: Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(pcr);
    hasher.update(digest);
    hasher.finalize().into()
}

pub fn pe_authenticode_sha256(pe_bytes: &[u8]) -> Result<Hash> {
    PeImage::parse(pe_bytes)?.authenticode_sha256()
}

pub fn verify_signed_uki(uki_bytes: &[u8]) -> Result<Hash> {
    let pe = PeImage::parse(uki_bytes)?;
    let _ = pe.uki_pcr11()?;
    let pe_hash = pe.authenticode_sha256()?;
    verify_pe_authenticode_self_signed_structure(pe_hash, pe.cert_table()?)?;
    Ok(pe_hash)
}

pub fn verify_signed_pe_with_db(
    pe_bytes: &[u8],
    db_esl: &[u8],
    dbx_esl: &[u8],
) -> Result<VerifiedPeAuthenticode> {
    let pe = PeImage::parse(pe_bytes)?;
    let pe_hash = pe.authenticode_sha256()?;
    verify_pe_against_secure_boot(pe_hash, pe.cert_table()?, db_esl, dbx_esl)
}

pub fn uki_pcr11_sha256(uki_bytes: &[u8]) -> Result<Hash> {
    PeImage::parse(uki_bytes)?.uki_pcr11()
}

/// Pre-UKI SHA-256 PCR 4 for OVMF booting `systemd-boot` with Secure Boot.
pub fn ovmf_pre_uki_pcr4(loader_pe_bytes: &[u8]) -> Result<Hash> {
    let call = Sha256::digest(b"Calling EFI Application from Boot Option").into();
    let separator = Sha256::digest([0u8; 4]).into();
    let pe = PeImage::parse(loader_pe_bytes)?;
    let loader = pe.authenticode_sha256()?;
    verify_pe_authenticode_self_signed_structure(loader, pe.cert_table()?)?;
    let pcr4 = sha256_extend([0u8; 32], call);
    let pcr4 = sha256_extend(pcr4, separator);
    Ok(sha256_extend(pcr4, loader))
}

pub fn prospective_pcr4(pre_uki_pcr4: Hash, uki_bytes: &[u8]) -> Result<Hash> {
    Ok(sha256_extend(
        pre_uki_pcr4,
        pe_authenticode_sha256(uki_bytes)?,
    ))
}

fn efi_variable_event_bytes(guid_le: &[u8; 16], name: &str, value: &[u8]) -> Vec<u8> {
    let utf16_len = name.encode_utf16().count() as u64;
    let mut data = Vec::with_capacity(16 + 16 + utf16_len as usize * 2 + value.len());
    data.extend_from_slice(guid_le);
    data.extend_from_slice(&utf16_len.to_le_bytes());
    data.extend_from_slice(&(value.len() as u64).to_le_bytes());
    for unit in name.encode_utf16() {
        data.extend_from_slice(&unit.to_le_bytes());
    }
    data.extend_from_slice(value);
    data
}

fn efi_variable_event_digest(guid_le: &[u8; 16], name: &str, value: &[u8]) -> Hash {
    Sha256::digest(efi_variable_event_bytes(guid_le, name, value)).into()
}

/// Compute OVMF SHA-256 PCR 7 from enrolled EFI signature lists and the ordered,
/// distinct `EFI_SIGNATURE_DATA` records authorizing the loader and UKI.
pub fn ovmf_pcr7(
    pk_esl: &[u8],
    kek_esl: &[u8],
    db_esl: &[u8],
    dbx_esl: &[u8],
    verified_authorities: &[&[u8]],
) -> Result<Hash> {
    ensure!(
        !verified_authorities.is_empty(),
        "At least one verified db authority record is required for PCR 7"
    );
    let _ = EfiSignatureDatabase::parse(pk_esl, false)?;
    let _ = EfiSignatureDatabase::parse(kek_esl, false)?;
    let db = EfiSignatureDatabase::parse(db_esl, false)?;
    let _ = EfiSignatureDatabase::parse_revocations(dbx_esl)?;

    let separator = Sha256::digest([0u8; 4]).into();
    let mut pcr7 = [0u8; 32];
    for (guid, name, value) in [
        (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8][..]),
        (&EFI_GLOBAL_GUID_LE, "PK", pk_esl),
        (&EFI_GLOBAL_GUID_LE, "KEK", kek_esl),
        (&EFI_IMAGE_SECURITY_GUID_LE, "db", db_esl),
        (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", dbx_esl),
    ] {
        pcr7 = sha256_extend(pcr7, efi_variable_event_digest(guid, name, value));
    }
    pcr7 = sha256_extend(pcr7, separator);
    let mut measured = BTreeSet::new();
    for &authority_data in verified_authorities {
        ensure!(
            db.contains_x509_entry(authority_data),
            "PCR 7 authority record is not present in db"
        );
        if measured.insert(authority_data) {
            pcr7 = sha256_extend(
                pcr7,
                efi_variable_event_digest(&EFI_IMAGE_SECURITY_GUID_LE, "db", authority_data),
            );
        }
    }
    Ok(pcr7)
}

/// Supported target firmware/loader/stub measurement profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FirmwareProfile {
    OvmfSystemdStubV1,
    /// Insyde firmware + systemd-boot + systemd-stub 262, calibrated
    /// against physical Stage 1 evidence (see predictor script).
    InsydeSystemdStubV1,
}

impl FirmwareProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OvmfSystemdStubV1 => "ovmf-systemd-stub-v1",
            Self::InsydeSystemdStubV1 => "insyde-systemd-stub-v1",
        }
    }
}

impl FromStr for FirmwareProfile {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "ovmf-systemd-stub-v1" => Ok(Self::OvmfSystemdStubV1),
            "insyde-systemd-stub-v1" => Ok(Self::InsydeSystemdStubV1),
            _ => anyhow::bail!("Unsupported firmware measurement profile: {value}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvmfVerifiedBaseline {
    pub pre_uki_pcr4: Hash,
    pub pcr7: Hash,
    pub loader_authenticode: Hash,
    pub uki_authenticode: Hash,
    pub loader_authority: Vec<u8>,
    pub uki_authority: Vec<u8>,
}

/// Verify both loader and UKI Authenticode signatures against Secure Boot `db`/`dbx`
/// and mandatory `authority_esl` restriction, returning the verified baseline.
pub fn ovmf_verified_baseline(
    pk_esl: &[u8],
    kek_esl: &[u8],
    db_esl: &[u8],
    dbx_esl: &[u8],
    authority_esl: &[u8],
    loader_pe: &[u8],
    uki_pe: &[u8],
) -> Result<OvmfVerifiedBaseline> {
    let expected_auth = EfiSignatureDatabase::parse(authority_esl, true)?;
    ensure!(
        expected_auth.is_x509_only()
            && expected_auth.has_x509_certs()
            && expected_auth.x509_cert_count() <= 2,
        "Authority ESL must contain 1 or 2 X.509 certificates and no hash entries"
    );
    let loader_verified = verify_signed_pe_with_db(loader_pe, db_esl, dbx_esl)
        .context("Loader failed Secure Boot db/dbx verification")?;
    let _uki_pcr11 = uki_pcr11_sha256(uki_pe)?;
    let uki_verified = verify_signed_pe_with_db(uki_pe, db_esl, dbx_esl)
        .context("UKI failed Secure Boot db/dbx verification")?;
    ensure!(
        expected_auth.contains_x509_entry(&loader_verified.matched_db_authority)
            && expected_auth.contains_x509_entry(&uki_verified.matched_db_authority),
        "Verified Secure Boot db authority is outside expected authority ESL"
    );
    let expected_distinct =
        if loader_verified.matched_db_authority == uki_verified.matched_db_authority {
            1
        } else {
            2
        };
    ensure!(
        expected_auth.x509_cert_count() == expected_distinct,
        "Authority ESL must match exactly the verified loader/UKI authority certificate(s)"
    );
    let pre_uki_pcr4 = ovmf_pre_uki_pcr4(loader_pe)?;
    let pcr7 = ovmf_pcr7(
        pk_esl,
        kek_esl,
        db_esl,
        dbx_esl,
        &[
            loader_verified.matched_db_authority.as_slice(),
            uki_verified.matched_db_authority.as_slice(),
        ],
    )?;
    Ok(OvmfVerifiedBaseline {
        pre_uki_pcr4,
        pcr7,
        loader_authenticode: loader_verified.authenticode_sha256,
        uki_authenticode: uki_verified.authenticode_sha256,
        loader_authority: loader_verified.matched_db_authority,
        uki_authority: uki_verified.matched_db_authority,
    })
}

/// Attributes for authenticated append-style Secure Boot variable updates:
/// `NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS |
/// TIME_BASED_AUTHENTICATED_WRITE_ACCESS | APPEND_WRITE` (`0x67`), the
/// form carried by current fwupd/Microsoft dbx payloads and required for
/// OVMF prospective dbx migration mode.
pub const DBX_APPEND_UPDATE_ATTRIBUTES: u32 = 0x67;

/// Verified OVMF prospective dbx migration binding: the observed
/// predecessor `dbx`, the authenticated update blob, and the effective
/// successor `dbx` are cryptographically bound together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvmfDbxMigrationVerification {
    /// Effective successor dbx bytes (append semantics: predecessor bytes
    /// followed by update data; update data alone when predecessor absent).
    pub effective_dbx_esl: Vec<u8>,
    pub predecessor_dbx_sha256: Hash,
    pub update_blob_sha256: Hash,
    pub update_data_sha256: Hash,
    pub effective_dbx_sha256: Hash,
    pub signer_cert_sha256: Hash,
    pub timestamp: [u8; 16],
}

/// Verify an authenticated OVMF dbx migration update against the observed
/// predecessor baseline. The update must be a time-based authenticated
/// `dbx` variable blob pinned to append attributes (`0x67`), signed under
/// a chain terminating at a certificate enrolled in the predecessor
/// `KEK`, not revoked in the predecessor dbx, and the effective successor
/// database must not revoke the signer. PK/KEK/db are not parameters here
/// by construction: migration mode permits only the dbx difference, and
/// callers derive predecessor and target baselines from identical
/// PK/KEK/db inputs so any other baseline difference fails tuple binding.
pub fn verify_ovmf_dbx_migration(
    kek_esl: &[u8],
    predecessor_dbx_esl: &[u8],
    authenticated_update: &[u8],
) -> Result<OvmfDbxMigrationVerification> {
    let verified = verify_authenticated_variable_update(
        authenticated_update,
        "dbx",
        &EFI_IMAGE_SECURITY_GUID_LE,
        DBX_APPEND_UPDATE_ATTRIBUTES,
        kek_esl,
        predecessor_dbx_esl,
    )
    .context("Authenticated dbx migration update verification failed")?;
    EfiSignatureDatabase::verify_dbx_append(&verified.variable_data, predecessor_dbx_esl)
        .context("Authenticated dbx update data is not a valid revocation database")?;
    ensure!(
        predecessor_dbx_esl.len() + verified.variable_data.len() <= 4 * 1024 * 1024,
        "Effective dbx exceeds the staged database size limit"
    );
    let effective_dbx_esl: Vec<u8> = if predecessor_dbx_esl.is_empty() {
        verified.variable_data.clone()
    } else {
        let mut effective =
            Vec::with_capacity(predecessor_dbx_esl.len() + verified.variable_data.len());
        effective.extend_from_slice(predecessor_dbx_esl);
        effective.extend_from_slice(&verified.variable_data);
        effective
    };
    let _ = EfiSignatureDatabase::parse_revocations(&effective_dbx_esl)
        .context("Effective successor dbx database is invalid")?;
    ensure!(
        effective_dbx_esl.as_slice() != predecessor_dbx_esl,
        "Authenticated dbx update does not change the predecessor database"
    );
    ensure!(
        !cert_der_revoked_in_dbx(&verified.signer_cert_der, &effective_dbx_esl)?,
        "Authenticated dbx update signer is revoked in the effective successor dbx"
    );
    Ok(OvmfDbxMigrationVerification {
        effective_dbx_sha256: Sha256::digest(&effective_dbx_esl).into(),
        predecessor_dbx_sha256: Sha256::digest(predecessor_dbx_esl).into(),
        update_blob_sha256: Sha256::digest(authenticated_update).into(),
        update_data_sha256: Sha256::digest(&verified.variable_data).into(),
        effective_dbx_esl,
        signer_cert_sha256: verified.signer_cert_sha256,
        timestamp: verified.timestamp,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvmfDbxMigrationPreflight {
    /// Observed predecessor preflight (event log verified against the
    /// predecessor dbx baseline; ordinary strict checks).
    pub observed: FirmwarePreflightResult,
    pub predecessor_pre_uki_pcr4: Hash,
    pub predecessor_pcr7: Hash,
    pub migration: OvmfDbxMigrationVerification,
}

/// Verify the observed predecessor baseline from a live event log and bind
/// it to an authenticated prospective successor dbx (OVMF profile only).
/// The predecessor preflight runs through the ordinary strict path
/// (`verify_firmware_preflight` with the predecessor dbx); the successor
/// baseline is derived by callers via `ovmf_verified_baseline` over
/// `migration.effective_dbx_esl` with otherwise identical PK/KEK/db.
#[allow(clippy::too_many_arguments)]
pub fn verify_ovmf_dbx_migration_preflight(
    event_log: &[u8],
    pk_esl: &[u8],
    kek_esl: &[u8],
    db_esl: &[u8],
    authority_esl: &[u8],
    loader_pe: &[u8],
    current_uki_pe: &[u8],
    observed_pcrs: Option<UkiTuple>,
    insyde_credentials: Option<&[(String, Vec<u8>)]>,
    predecessor_dbx_esl: &[u8],
    authenticated_update: &[u8],
) -> Result<OvmfDbxMigrationPreflight> {
    let migration = verify_ovmf_dbx_migration(kek_esl, predecessor_dbx_esl, authenticated_update)?;
    let predecessor = ovmf_verified_baseline(
        pk_esl,
        kek_esl,
        db_esl,
        predecessor_dbx_esl,
        authority_esl,
        loader_pe,
        current_uki_pe,
    )
    .context("Predecessor OVMF baseline derivation failed")?;
    let observed = verify_firmware_preflight(&FirmwarePreflightRequest {
        profile: FirmwareProfile::OvmfSystemdStubV1,
        event_log,
        pk_esl,
        kek_esl,
        db_esl,
        dbx_esl: predecessor_dbx_esl,
        authority_esl: Some(authority_esl),
        loader_pe,
        current_uki_pe,
        observed_pcrs,
        insyde_credentials,
    })
    .context("Predecessor firmware preflight failed")?;
    ensure!(
        observed.pre_uki_pcr4 == predecessor.pre_uki_pcr4
            && observed.observed_pcr7 == predecessor.pcr7,
        "Predecessor event-log baseline diverges from predecessor Secure Boot ESLs"
    );
    // The successor must actually move PCR 7; otherwise this is not a
    // migration and ordinary mode applies.
    let successor = ovmf_pcr7(
        pk_esl,
        kek_esl,
        db_esl,
        &migration.effective_dbx_esl,
        &[
            predecessor.loader_authority.as_slice(),
            predecessor.uki_authority.as_slice(),
        ],
    )?;
    ensure!(
        successor != predecessor.pcr7,
        "Effective successor dbx does not change the OVMF PCR 7 baseline"
    );
    Ok(OvmfDbxMigrationPreflight {
        observed,
        predecessor_pre_uki_pcr4: predecessor.pre_uki_pcr4,
        predecessor_pcr7: predecessor.pcr7,
        migration,
    })
}

/// `db` variable GUID (EFI_IMAGE_SECURITY_DATABASE_GUID) in mixed-endian
/// EFI byte order, as serialized in EV_EFI_VARIABLE_AUTHORITY events.
const EFI_IMAGE_SECURITY_DATABASE_GUID_LE: [u8; 16] = [
    0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsydeVerifiedBaseline {
    /// PCR 4 replay value before the final BSA (loaded-image) event.
    pub pcr4_prefix: Hash,
    /// PCR 4 digests after the final BSA event in the baseline log.
    pub pcr4_trailing: Vec<Hash>,
    /// PCR 7 value for a boot of the baseline UKI (replay + authority).
    pub pcr7: Hash,
    pub uki_authenticode: Hash,
    pub uki_authority: Vec<u8>,
    /// SHA-256 of the packed credentials cpio archive, if any loader
    /// credentials are present (PCR 12 extend digest for UKI boots).
    pub credentials_archive_sha256: Option<Hash>,
}

fn cpio_word(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(format!("{v:08x}").as_bytes());
}

fn cpio_pad4(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn pack_cpio_dir(out: &mut Vec<u8>, path: &str, mode: u32, inode: u32) {
    let name = {
        let mut n = path.as_bytes().to_vec();
        n.push(0);
        n
    };
    out.extend_from_slice(b"070701");
    for v in [
        inode,
        mode | 0o040000,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        name.len() as u32,
        0,
    ] {
        cpio_word(out, v);
    }
    out.extend_from_slice(&name);
    cpio_pad4(out);
}

fn pack_cpio_file(
    out: &mut Vec<u8>,
    fullname: &str,
    contents: &[u8],
    access_mode: u32,
    inode: u32,
) -> Result<()> {
    let name = {
        let mut n = fullname.as_bytes().to_vec();
        n.push(0);
        n
    };
    ensure!(contents.len() <= u32::MAX as usize, "cpio file too large");
    out.extend_from_slice(b"070701");
    for v in [
        inode,
        access_mode | 0o100000,
        0,
        0,
        1,
        0,
        contents.len() as u32,
        0,
        0,
        0,
        0,
        name.len() as u32,
        0,
    ] {
        cpio_word(out, v);
    }
    out.extend_from_slice(&name);
    cpio_pad4(out);
    out.extend_from_slice(contents);
    cpio_pad4(out);
    Ok(())
}

fn cpio_trailer() -> Vec<u8> {
    // Exact 124-byte trailer as emitted by systemd-stub pack_cpio:
    // note the uppercase hex digit in the filename-size word.
    let trailer: &[u8] = b"07070100000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000B00000000TRAILER!!!\0\0\0\0";
    debug_assert_eq!(trailer.len(), 124);
    trailer.to_vec()
}

/// Shared loader-credential limits, enforced identically by prep
/// bundle packing, both predictors, and the initramfs runtime
/// verifier (see validate_credential_file).
pub const MAX_CREDENTIALS_BUNDLE: usize = 1024 * 1024;
pub(crate) const MAX_CREDENTIALS_COUNT: usize = 64;
pub(crate) const MAX_CREDENTIAL_NAME: usize = 255;
pub(crate) const MAX_CREDENTIAL_BYTES: usize = 256 * 1024;

/// Supported credential filename domain: a plain ASCII-graphic
/// filename (0x21..=0x7E, no '/' or '\\'), not "." or "..", ending
/// in ".cred", at most 255 bytes. Restricting to ASCII makes
/// UTF-16 code-unit ordering identical across the Rust and Python
/// predictors and matches what systemd-stub packs from
/// loader/credentials (`*.cred` entries only).
pub(crate) fn validate_credential_file(name: &str, data_len: usize) -> anyhow::Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= MAX_CREDENTIAL_NAME,
        "Invalid credential filename length"
    );
    ensure!(
        name.is_ascii()
            && name
                .bytes()
                .all(|b| (0x21..=0x7e).contains(&b) && b != b'/' && b != b'\\')
            && name != "."
            && name != ".."
            && name.ends_with(".cred"),
        "Invalid credential filename: {name}"
    );
    ensure!(
        data_len <= MAX_CREDENTIAL_BYTES,
        "Credential file exceeds maximum size"
    );
    Ok(())
}

/// Pack loader credentials exactly as systemd-stub `pack_cpio`
/// (cpio_target_global_credentials): prefix dirs `.extra` (0555) and
/// `.extra/global_credentials` (0500), files sorted by UTF-16 code
/// units at mode 0400, mtime 0, inode counter from 1, 124-byte
/// trailer. Returns the archive bytes (measured into PCR 12).
pub fn insyde_credentials_archive(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    // Enforce the shared supported filename domain and uniqueness
    // (see validate_credential_file): the runtime verifier applies
    // the same rules to the resources systemd-stub extracted, so
    // prep-time packing and boot-time reconstruction must agree.
    ensure!(
        files.len() <= MAX_CREDENTIALS_COUNT,
        "Too many credential files"
    );
    // Aggregate raw-payload limit, consistent with the runtime
    // verifier and prep bundle caps: the serialized staged bundle
    // additionally caps framed bytes (headers/name overhead) at
    // the same 1 MiB bound, which is stricter by that overhead.
    ensure!(
        files.iter().map(|(_, c)| c.len()).sum::<usize>() <= MAX_CREDENTIALS_BUNDLE,
        "Credential archive exceeds aggregate size limit"
    );
    let mut seen = BTreeSet::new();
    for (name, contents) in files {
        validate_credential_file(name, contents.len())?;
        ensure!(
            seen.insert(name.as_str()),
            "Duplicate credential filename: {name}"
        );
    }
    let mut sorted: Vec<&(String, Vec<u8>)> = files.iter().collect();
    sorted.sort_by(|a, b| {
        a.0.encode_utf16()
            .collect::<Vec<u16>>()
            .cmp(&b.0.encode_utf16().collect::<Vec<u16>>())
    });
    let mut out = Vec::new();
    let mut inode: u32 = 1;
    for (path, mode) in [(".extra", 0o555), (".extra/global_credentials", 0o500)] {
        pack_cpio_dir(&mut out, path, mode, inode);
        inode += 1;
    }
    for (name, contents) in sorted {
        pack_cpio_file(
            &mut out,
            &format!(".extra/global_credentials/{name}"),
            contents,
            0o400,
            inode,
        )?;
        inode += 1;
    }
    out.extend_from_slice(&cpio_trailer());
    Ok(out)
}

/// EV_EFI_VARIABLE_AUTHORITY event digest for the `db` variable with
/// the matched signer entry (`owner_guid || cert_der` raw entry):
/// sha256(GUID_le || u64(2) || u64(vlen) || "db" UTF-16LE || vdata).
/// Byte layout verified against the physical Stage 1 event log.
fn insyde_authority_digest(matched_entry: &[u8]) -> Hash {
    let mut event = Vec::with_capacity(36 + matched_entry.len());
    event.extend_from_slice(&EFI_IMAGE_SECURITY_DATABASE_GUID_LE);
    event.extend_from_slice(&2u64.to_le_bytes());
    event.extend_from_slice(&(matched_entry.len() as u64).to_le_bytes());
    for u in "db".encode_utf16() {
        event.extend_from_slice(&u.to_le_bytes());
    }
    event.extend_from_slice(matched_entry);
    Sha256::digest(&event).into()
}

/// PCR 7 fold over the log excluding the authority event associated
/// with the final UKI image. The loader's own authority event
/// precedes the first BSA event and is always retained (verified
/// against physical Stage 1 evidence). The final image's authority
/// event is the last PCR 7 authority event at/after the first BSA
/// and before the final BSA (direct-boot and systemd-boot chains,
/// where the stub's BSA precedes the kernel BSA), or the first
/// authority event after the final BSA when none exists before it
/// (stub self-measurement after start). Authority events on both
/// sides of the final BSA, or multiple after it, are ambiguous
/// and fail closed. A Type #1 pre-boot log has no such event for
/// its final kernel image. Mirrors predict-physical-uki-pcr.py.
fn insyde_pcr7_replay_excl_final_image(events: &[Tcg2Event<'_>]) -> Result<Hash> {
    let bsa_positions: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| e.pcr_index == 4 && e.event_type == EV_EFI_BOOT_SERVICES_APPLICATION)
        .map(|(i, _)| i)
        .collect();
    let associated = match bsa_positions.last() {
        Some(&final_bsa) => {
            let auth_positions: Vec<usize> = events
                .iter()
                .enumerate()
                .filter(|(_, e)| e.pcr_index == 7 && e.event_type == EV_EFI_VARIABLE_AUTHORITY)
                .map(|(i, _)| i)
                .collect();
            let before: Vec<usize> = auth_positions
                .iter()
                .copied()
                .filter(|&i| bsa_positions[0] <= i && i < final_bsa)
                .collect();
            let after: Vec<usize> = auth_positions
                .iter()
                .copied()
                .filter(|&i| i > final_bsa)
                .collect();
            ensure!(
                before.is_empty() || after.is_empty(),
                "Ambiguous PCR7 authority events on both sides of final BSA"
            );
            ensure!(
                after.len() <= 1,
                "Ambiguous multiple PCR7 authority events after final BSA"
            );
            if let Some(&last) = before.last() {
                Some(last)
            } else {
                after.first().copied()
            }
        }
        None => None,
    };
    let mut value: Hash = [0u8; 32];
    for (i, event) in events.iter().enumerate() {
        if event.event_type == EV_NO_ACTION || Some(i) == associated {
            continue;
        }
        if event.pcr_index == 7 {
            let digest = event
                .sha256_digest
                .context("Missing SHA-256 digest in TCG2 event")?;
            value = sha256_extend(value, digest);
        }
    }
    Ok(value)
}

/// Verified baseline for prospective PCR prediction on Insyde firmware
/// from a captured pre-boot (Type #1) TCG2 event log. The log's PCR 4
/// sequence is split at its final BSA event (the loaded-image slot
/// replaced by the candidate UKI Authenticode); PCR 7 is replayed
/// (retaining logged authority events such as the loader's own) and
/// extended with the authority event for the candidate's matched
/// signing certificate.
pub fn insyde_verified_baseline(
    event_log: &[u8],
    uki_pe: &[u8],
    db_esl: &[u8],
    dbx_esl: &[u8],
    authority_esl: &[u8],
    credentials: &[(String, Vec<u8>)],
) -> Result<InsydeVerifiedBaseline> {
    let expected_auth = EfiSignatureDatabase::parse(authority_esl, true)?;
    ensure!(
        expected_auth.is_x509_only() && expected_auth.has_x509_certs(),
        "Authority ESL must contain X.509 certificates and no hash entries"
    );
    let uki_verified = verify_signed_pe_with_db(uki_pe, db_esl, dbx_esl)
        .context("UKI failed Secure Boot db/dbx verification")?;
    ensure!(
        expected_auth.contains_x509_entry(&uki_verified.matched_db_authority),
        "Verified UKI Secure Boot db authority is outside expected authority ESL"
    );
    let events = parse_tcg2_events(event_log)?;
    let mut pcr4_prefix: Option<Hash> = None;
    let mut pcr4_trailing: Vec<Hash> = Vec::new();
    let mut pcr4_bsa_seen = false;
    let mut pcr4_value: Hash = [0u8; 32];
    for event in &events {
        if event.event_type == EV_NO_ACTION {
            continue;
        }
        let digest = event
            .sha256_digest
            .context("Missing SHA-256 digest in TCG2 event")?;
        if event.pcr_index == 4 {
            if event.event_type == EV_EFI_BOOT_SERVICES_APPLICATION {
                // Each BSA event after the first supersedes the
                // previous image slot: everything before the LAST
                // BSA is the stable firmware/bootloader prefix.
                pcr4_prefix = Some(pcr4_value);
                pcr4_trailing.clear();
                pcr4_bsa_seen = true;
            } else if pcr4_bsa_seen {
                pcr4_trailing.push(digest);
            }
            pcr4_value = sha256_extend(pcr4_value, digest);
        }
    }
    let pcr4_prefix = pcr4_prefix.context("TCG2 event log has no PCR 4 BSA event to replace")?;
    let authority_digest = insyde_authority_digest(&uki_verified.matched_db_authority);
    let pcr7_replay = insyde_pcr7_replay_excl_final_image(&events)?;
    let pcr7 = sha256_extend(pcr7_replay, authority_digest);
    let credentials_archive_sha256 = if credentials.is_empty() {
        None
    } else {
        Some(Sha256::digest(insyde_credentials_archive(credentials)?).into())
    };
    Ok(InsydeVerifiedBaseline {
        pcr4_prefix,
        pcr4_trailing,
        pcr7,
        uki_authenticode: uki_verified.authenticode_sha256,
        uki_authority: uki_verified.matched_db_authority,
        credentials_archive_sha256,
    })
}

/// Prospective unlock tuple for a UKI on Insyde firmware from a
/// verified baseline: PCR 4 = prefix + candidate Authenticode +
/// trailing log digests, PCR 7 = replay + authority, PCR 11 = stub
/// section sequence, PCR 12 = credentials archive extend (or zero).
pub fn insyde_prospective_uki_tuple(
    baseline: &InsydeVerifiedBaseline,
    uki_pe: &[u8],
) -> Result<UkiTuple> {
    let authenticode = pe_authenticode_sha256(uki_pe)?;
    ensure!(
        authenticode == baseline.uki_authenticode,
        "UKI Authenticode does not match Insyde baseline"
    );
    let mut pcr4 = sha256_extend(baseline.pcr4_prefix, authenticode);
    for d in &baseline.pcr4_trailing {
        pcr4 = sha256_extend(pcr4, *d);
    }
    let pcr11 = uki_pcr11_sha256(uki_pe)?;
    let pcr12 = match baseline.credentials_archive_sha256 {
        Some(d) => sha256_extend([0u8; 32], d),
        None => [0u8; 32],
    };
    Ok(UkiTuple {
        values: [pcr4, baseline.pcr7, pcr11, pcr12],
    })
}

fn verify_insyde_preflight(req: &FirmwarePreflightRequest<'_>) -> Result<FirmwarePreflightResult> {
    let auth = req
        .authority_esl
        .context("Measured-boot firmware preflight requires explicit authority_esl")?;
    let credentials: &[(String, Vec<u8>)] = req.insyde_credentials.unwrap_or(&[]);
    let baseline = insyde_verified_baseline(
        req.event_log,
        req.current_uki_pe,
        req.db_esl,
        req.dbx_esl,
        auth,
        credentials,
    )?;
    let events = parse_tcg2_events(req.event_log)?;
    let (expected_pcr11_events, current_pcr11) = PeImage::parse(req.current_uki_pe)
        .and_then(|pe| pe.uki_pcr11_sequence())
        .unwrap_or_default();

    let mut replay4: Hash = [0u8; 32];
    let mut replay7: Hash = [0u8; 32];
    let mut replay12: Hash = [0u8; 32];
    let mut pcr11_digests: Vec<Hash> = Vec::new();
    let mut pcr12_digests: Vec<Hash> = Vec::new();
    let mut saw_bsa = false;
    for event in &events {
        if event.event_type == EV_NO_ACTION {
            continue;
        }
        let digest = event
            .sha256_digest
            .context("Missing SHA-256 digest in TCG2 event")?;
        match event.pcr_index {
            4 => {
                if event.event_type == EV_EFI_BOOT_SERVICES_APPLICATION {
                    saw_bsa = true;
                }
                replay4 = sha256_extend(replay4, digest);
            }
            7 => {
                replay7 = sha256_extend(replay7, digest);
            }
            11 => pcr11_digests.push(digest),
            12 => {
                pcr12_digests.push(digest);
                replay12 = sha256_extend(replay12, digest);
            }
            _ => {}
        }
    }
    ensure!(saw_bsa, "TCG2 event log has no PCR 4 BSA event");
    // Prospective PCR 7 for the current UKI (replay excluding the
    // final image's associated authority event, plus the computed
    // candidate authority digest) must equal the baseline PCR 7.
    // The reported observed_pcr7 below is the actual logged-boot
    // replay (all events), which is what predecessor tuples record.
    let authority_digest = insyde_authority_digest(&baseline.uki_authority);
    let prospective7 = sha256_extend(
        insyde_pcr7_replay_excl_final_image(&events)?,
        authority_digest,
    );
    ensure!(
        prospective7 == baseline.pcr7,
        "Event log PCR 7 replay diverges from verified baseline"
    );
    // PCR 11 log digests, when present, must be a prefix of the stub
    // sequence for the current UKI (full sequence from a UKI boot).
    ensure!(
        pcr11_digests.len() <= expected_pcr11_events.len()
            && pcr11_digests
                .iter()
                .zip(expected_pcr11_events.iter())
                .all(|(a, b)| a == b),
        "PCR 11 event digests diverge from current UKI stub sequence"
    );
    let replay11 = if pcr11_digests.len() == expected_pcr11_events.len() {
        current_pcr11
    } else {
        [0u8; 32]
    };
    if let Some(live) = req.observed_pcrs {
        let closed_replay11 = UkiTuple {
            values: [replay4, replay7, replay11, replay12],
        }
        .closed()
        .values[2];
        ensure!(
            live.values[0] == replay4
                && live.values[1] == replay7
                && (live.values[2] == replay11 || live.values[2] == closed_replay11)
                && live.values[3] == replay12,
            "Live TPM PCR tuple diverges from Insyde preflight event log baseline"
        );
    }
    Ok(FirmwarePreflightResult {
        profile: req.profile,
        pre_uki_pcr4: baseline.pcr4_prefix,
        observed_pcr4: replay4,
        observed_pcr7: replay7,
        current_pcr11,
        observed_pcr12: replay12,
    })
}

/// Verify both loader and UKI Authenticode signatures against Secure Boot `db`/`dbx`
/// and mandatory `authority_esl`, returning `(pre_uki_pcr4, pcr7)`.
pub fn ovmf_verified_pre_uki_and_pcr7(
    pk_esl: &[u8],
    kek_esl: &[u8],
    db_esl: &[u8],
    dbx_esl: &[u8],
    authority_esl: &[u8],
    loader_pe: &[u8],
    uki_pe: &[u8],
) -> Result<(Hash, Hash)> {
    let baseline = ovmf_verified_baseline(
        pk_esl,
        kek_esl,
        db_esl,
        dbx_esl,
        authority_esl,
        loader_pe,
        uki_pe,
    )?;
    Ok((baseline.pre_uki_pcr4, baseline.pcr7))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedCandidateEnrollment {
    pub enrollment_json: Vec<u8>,
    pub signer_pub: Vec<u8>,
    pub sealed_pub: Vec<u8>,
    pub sealed_priv: Vec<u8>,
}

fn parse_cpio_hex(field: &[u8]) -> Result<usize> {
    let text = std::str::from_utf8(field).context("Non-UTF-8 cpio header field")?;
    usize::from_str_radix(text, 16).context("Invalid hex in cpio header field")
}

fn normalize_cpio_path(raw: &str) -> Result<String> {
    let mut trimmed = raw.trim_start_matches('/');
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    let normalized = trimmed.trim_end_matches('/');
    ensure!(
        !normalized.is_empty()
            && !normalized
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == ".."),
        "Unsafe path inside candidate initrd cpio"
    );
    Ok(normalized.to_owned())
}

#[derive(Default)]
struct EnrollmentAccumulator {
    enrollment_json: Option<Vec<u8>>,
    signer_pub: Option<Vec<u8>>,
    sealed_pub: Option<Vec<u8>>,
    sealed_priv: Option<Vec<u8>>,
    entries: usize,
}

fn parse_newc_segment(
    initrd: &[u8],
    start: usize,
    acc: &mut EnrollmentAccumulator,
) -> Result<usize> {
    use super::approval::{MAX_APPROVAL_METADATA, MAX_TPM_BLOB};
    let mut cursor = start;
    while cursor < initrd.len() {
        acc.entries += 1;
        ensure!(
            acc.entries <= MAX_CPIO_ENTRIES,
            "Candidate initrd exceeds cpio entry limit"
        );
        let hdr = slice_at(initrd, cursor, 110)?;
        ensure!(
            &hdr[0..6] == CPIO_NEWC_MAGIC,
            "Candidate initrd segment must use newc cpio format for enrollment verification"
        );
        let mode = parse_cpio_hex(&hdr[14..22])?;
        let nlink = parse_cpio_hex(&hdr[38..46])?;
        let filesize = parse_cpio_hex(&hdr[54..62])?;
        let namesize = parse_cpio_hex(&hdr[94..102])?;
        ensure!(
            (1..=4096).contains(&namesize),
            "Invalid cpio entry name length"
        );
        let name_bytes = slice_at(initrd, cursor + 110, namesize)?;
        ensure!(name_bytes.last() == Some(&0), "Unterminated cpio filename");
        let raw_name =
            std::str::from_utf8(&name_bytes[..namesize - 1]).context("Non-UTF-8 cpio filename")?;
        ensure!(
            !raw_name.contains('\0'),
            "Embedded NUL byte inside candidate cpio filename"
        );
        let after_name = 110usize
            .checked_add(namesize)
            .context("cpio entry name size overflow")?;
        let name_pad = (4 - (after_name % 4)) % 4;
        let data_start = cursor
            .checked_add(after_name + name_pad)
            .context("cpio data offset overflow")?;
        let data = slice_at(initrd, data_start, filesize)?;
        let data_pad = (4 - (filesize % 4)) % 4;
        let next = data_start
            .checked_add(filesize)
            .and_then(|v| v.checked_add(data_pad))
            .context("cpio next offset overflow")?;
        ensure!(next <= initrd.len(), "Truncated cpio entry padding");
        cursor = next;

        if raw_name == "TRAILER!!!" {
            ensure!(filesize == 0, "Non-empty cpio TRAILER!!!");
            return Ok(cursor);
        }
        if raw_name == "." {
            continue;
        }
        let path = normalize_cpio_path(raw_name)?;
        let file_type = mode & 0o170000;
        if matches!(
            path.as_str(),
            "etc" | "etc/omafaze-disk" | ENROLLMENT_CPIO_PREFIX
        ) {
            ensure!(
                file_type == 0o040000,
                "Unsafe non-directory enrollment path component: {path}"
            );
            continue;
        }
        if let Some(rel) = path.strip_prefix("etc/omafaze-disk/enrollment/") {
            // GNU cpio / gen_init_cpio sets nlink=1, while libarchive/bsdtar --format=newc
            // (used by mkinitcpio) sets nlink=0 for non-hardlinked regular files and nlink>=2
            // only when hardlinks exist.
            ensure!(
                file_type == 0o100000 && nlink <= 1,
                "Candidate enrollment entry must be a non-hardlinked regular file: {path}"
            );
            match rel {
                "enrollment.json" => {
                    ensure!(
                        acc.enrollment_json.is_none(),
                        "Duplicate enrollment.json in UKI"
                    );
                    ensure!(
                        data.len() <= MAX_APPROVAL_METADATA,
                        "Candidate enrollment.json exceeds limit"
                    );
                    acc.enrollment_json = Some(data.to_vec());
                }
                "signer.pub" => {
                    ensure!(acc.signer_pub.is_none(), "Duplicate signer.pub in UKI");
                    ensure!(
                        data.len() <= MAX_TPM_BLOB,
                        "Candidate signer.pub exceeds limit"
                    );
                    acc.signer_pub = Some(data.to_vec());
                }
                "sealed.pub" => {
                    ensure!(acc.sealed_pub.is_none(), "Duplicate sealed.pub in UKI");
                    ensure!(
                        data.len() <= MAX_TPM_BLOB,
                        "Candidate sealed.pub exceeds limit"
                    );
                    acc.sealed_pub = Some(data.to_vec());
                }
                "sealed.priv" => {
                    ensure!(acc.sealed_priv.is_none(), "Duplicate sealed.priv in UKI");
                    ensure!(
                        data.len() <= MAX_TPM_BLOB,
                        "Candidate sealed.priv exceeds limit"
                    );
                    acc.sealed_priv = Some(data.to_vec());
                }
                other => {
                    anyhow::bail!("Unexpected file in candidate enrollment directory: {other}")
                }
            }
        }
    }
    anyhow::bail!("Candidate initrd cpio segment is missing TRAILER!!!")
}

fn parse_initrd_segments(
    initrd: &[u8],
    acc: &mut EnrollmentAccumulator,
    allow_compressed: bool,
    decompressed_budget: &mut usize,
) -> Result<()> {
    use std::io::Read;

    let mut cursor = 0usize;
    let mut after_trailer = false;
    while cursor < initrd.len() {
        if after_trailer {
            while cursor < initrd.len() && initrd[cursor] == 0 {
                cursor += 1;
            }
            if cursor == initrd.len() {
                break;
            }
        }
        let rest = &initrd[cursor..];
        if rest.len() >= 6 && &rest[..6] == CPIO_NEWC_MAGIC {
            cursor = parse_newc_segment(initrd, cursor, acc)?;
            after_trailer = true;
            continue;
        }
        if allow_compressed && rest.len() >= 4 && rest[..4] == ZSTD_FRAME_MAGIC {
            let mut decoder = zstd::stream::read::Decoder::with_buffer(std::io::Cursor::new(rest))
                .context("Malformed zstd stream in candidate initrd")?
                .single_frame();
            let remaining_budget =
                MAX_DECOMPRESSED_INITRD_BYTES.saturating_sub(*decompressed_budget);
            let mut decompressed = Vec::new();
            (&mut decoder)
                .take(remaining_budget as u64 + 1)
                .read_to_end(&mut decompressed)
                .context("Failed to decompress candidate zstd initrd")?;
            let consumed = decoder.get_ref().position() as usize;
            ensure!(consumed > 0, "Zero-length zstd frame in candidate initrd");
            *decompressed_budget = decompressed_budget
                .checked_add(decompressed.len())
                .filter(|&total| total <= MAX_DECOMPRESSED_INITRD_BYTES)
                .context("Decompressed candidate initrd exceeds size budget")?;
            parse_initrd_segments(&decompressed, acc, false, decompressed_budget)?;
            cursor = cursor
                .checked_add(consumed)
                .context("Zstd initrd offset overflow")?;
            after_trailer = true;
            continue;
        }
        anyhow::bail!("Unsupported or malformed candidate initrd archive segment");
    }
    Ok(())
}

/// Extract the non-empty UTF-8 kernel command line embedded inside a signed UKI's
/// `.cmdline` PE section.
pub fn extract_uki_cmdline(uki_bytes: &[u8]) -> Result<String> {
    let pe = PeImage::parse(uki_bytes)?;
    let cmdline_sections: Vec<_> = pe
        .sections
        .iter()
        .filter(|s| s.name == b".cmdline")
        .collect();
    ensure!(
        cmdline_sections.len() == 1,
        "Candidate UKI must contain exactly one .cmdline section"
    );
    let sec = cmdline_sections[0];
    ensure!(
        sec.virtual_size > 0 && sec.virtual_size <= sec.raw_size,
        "Candidate UKI .cmdline section is missing or empty"
    );
    let raw = slice_at(uki_bytes, sec.raw_offset, sec.virtual_size)?;
    let trimmed = raw
        .iter()
        .rposition(|&b| b != 0)
        .map_or(&raw[..0], |end| &raw[..=end]);
    let cmdline = std::str::from_utf8(trimmed)
        .context("Candidate UKI .cmdline must be valid UTF-8")?
        .trim();
    ensure!(
        !cmdline.is_empty(),
        "Candidate UKI .cmdline cannot be empty"
    );
    Ok(cmdline.to_owned())
}

/// The single native-Omarchy normal-root invariant shared by candidate
/// admission, the protected issuer, and (mirrored) the initramfs hook:
///
/// - exactly one `omafaze.unlock=1` token;
/// - exactly one `omafaze.esp=PARTUUID=<uuid>` token (the initramfs
///   hook mounts the ESP by this selector before early-unlock;
///   missing/duplicate/malformed selectors fail closed);
/// - exactly one `rootflags=` token carrying exactly one subvolume
///   selector valued `@` or `/@`, and no standalone `subvol=` token
///   (existing cmdlines using only a standalone selector must migrate
///   to `rootflags=subvol=@`);
/// - no `omarchy.restore=`, `subvolid=`, or snapshot path anywhere.
///
/// Alternate parameter forms (duplicate selectors, `subvolid`, restore
/// mode) must not smuggle a snapshot or foreign root past admission.
pub fn validate_normal_root_cmdline(cmdline: &str) -> Result<()> {
    validate_normal_root_cmdline_inner(cmdline, true)
}

/// Historical-artifact variant for revocation/cleanup contexts only
/// (forward cancellation and terminal clear of an already-committed
/// rollout): identical checks, except a *missing* omafaze.esp is
/// tolerated for a candidate admitted before the ESP contract
/// existed. A present selector must still be exactly one
/// well-formed PARTUUID form. This never authorizes admission,
/// transition, or finalization of a new candidate.
pub fn validate_historical_root_cmdline(cmdline: &str) -> Result<()> {
    validate_normal_root_cmdline_inner(cmdline, false)
}

fn validate_normal_root_cmdline_inner(cmdline: &str, esp_required: bool) -> Result<()> {
    ensure!(
        !cmdline.contains('\0') && !cmdline.contains('"'),
        "Candidate cmdline contains an interior NUL or quote"
    );
    // Substring bans catch composite forms inside other tokens.
    ensure!(
        !cmdline.contains("omarchy.restore=")
            && !cmdline.contains("subvolid=")
            && !cmdline.contains("/.snapshots"),
        "Candidate cmdline selects a snapshot or restore configuration"
    );
    let mut unlock_count = 0usize;
    let mut esp_count = 0usize;
    let mut esp_value: Option<&str> = None;
    let mut rootflags_count = 0usize;
    let mut subvol_selectors: Vec<&str> = Vec::new();
    for token in cmdline.split_whitespace() {
        if token == "omafaze.unlock=1" {
            unlock_count += 1;
        } else if token.starts_with("omafaze.unlock=") {
            anyhow::bail!("Candidate cmdline must set omafaze.unlock=1 exactly once");
        }
        if let Some(value) = token.strip_prefix("omafaze.esp=") {
            esp_count += 1;
            esp_value = Some(value);
        }
        if let Some(list) = token.strip_prefix("rootflags=") {
            rootflags_count += 1;
            for item in list.split(',') {
                if let Some(value) = item.strip_prefix("subvol=") {
                    subvol_selectors.push(value);
                }
            }
        } else if token.starts_with("subvol=") {
            anyhow::bail!("Candidate cmdline must select the subvolume via rootflags only");
        }
    }
    ensure!(
        unlock_count == 1,
        "Candidate cmdline must set omafaze.unlock=1 exactly once"
    );
    ensure!(
        esp_count == 1 || (esp_count == 0 && !esp_required),
        "Candidate cmdline must set omafaze.esp exactly once (initramfs hook requires it to locate the ESP)"
    );
    let esp_uuid = esp_value
        .and_then(|v| v.strip_prefix("PARTUUID="))
        .filter(|uuid| {
            uuid.len() == 36
                && uuid.bytes().enumerate().all(|(i, b)| {
                    matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F')
                        || matches!(i, 8 | 13 | 18 | 23) && b == b'-'
                })
                && matches!(uuid.as_bytes()[8], b'-')
                && matches!(uuid.as_bytes()[13], b'-')
                && matches!(uuid.as_bytes()[18], b'-')
                && matches!(uuid.as_bytes()[23], b'-')
        });
    ensure!(
        esp_count == 0 || esp_uuid.is_some(),
        "Candidate cmdline omafaze.esp must be omafaze.esp=PARTUUID=<uuid>"
    );
    ensure!(
        rootflags_count == 1
            && subvol_selectors.len() == 1
            && matches!(subvol_selectors[0], "@" | "/@"),
        "Candidate cmdline must select exactly one normal-root subvolume (@) via one rootflags token"
    );
    Ok(())
}

/// Extract embedded `/etc/omafaze-disk/enrollment/*` blobs from a candidate UKI's
/// `.ucode` and `.initrd` sections using strict `newc` cpio and bounded zstd inspection.
pub fn extract_candidate_enrollment(uki_bytes: &[u8]) -> Result<ExtractedCandidateEnrollment> {
    let pe = PeImage::parse(uki_bytes)?;
    let initrd_sections: Vec<_> = pe
        .sections
        .iter()
        .filter(|s| s.name == b".initrd")
        .collect();
    ensure!(
        initrd_sections.len() == 1,
        "Candidate UKI must contain exactly one .initrd section"
    );
    let mut acc = EnrollmentAccumulator::default();
    let mut decompressed_budget = 0usize;
    for sec in pe.sections.iter().filter(|s| s.name == b".ucode") {
        if sec.virtual_size == 0 {
            continue;
        }
        ensure!(
            sec.virtual_size <= sec.raw_size,
            "Invalid candidate .ucode section size"
        );
        let ucode = slice_at(uki_bytes, sec.raw_offset, sec.virtual_size)?;
        parse_initrd_segments(ucode, &mut acc, false, &mut decompressed_budget)?;
    }
    let initrd_sec = initrd_sections[0];
    ensure!(
        initrd_sec.virtual_size > 0 && initrd_sec.virtual_size <= initrd_sec.raw_size,
        "Invalid candidate .initrd section size"
    );
    let initrd = slice_at(uki_bytes, initrd_sec.raw_offset, initrd_sec.virtual_size)?;
    parse_initrd_segments(initrd, &mut acc, true, &mut decompressed_budget)?;

    Ok(ExtractedCandidateEnrollment {
        enrollment_json: acc
            .enrollment_json
            .context("Candidate UKI missing embedded enrollment.json")?,
        signer_pub: acc
            .signer_pub
            .context("Candidate UKI missing embedded signer.pub")?,
        sealed_pub: acc
            .sealed_pub
            .context("Candidate UKI missing embedded sealed.pub")?,
        sealed_priv: acc
            .sealed_priv
            .context("Candidate UKI missing embedded sealed.priv")?,
    })
}

pub fn prospective_uki_tuple(
    pre_uki_pcr4: Hash,
    pcr7: Hash,
    pcr12: Hash,
    uki_bytes: &[u8],
) -> Result<UkiTuple> {
    let _ = verify_signed_uki(uki_bytes)?;
    let pcr4 = prospective_pcr4(pre_uki_pcr4, uki_bytes)?;
    let pcr11 = uki_pcr11_sha256(uki_bytes)?;
    Ok(UkiTuple {
        values: [pcr4, pcr7, pcr11, pcr12],
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventLogBaseline {
    pub pre_uki_pcr4: Hash,
    pub observed_pcr4: Hash,
    pub observed_pcr7: Hash,
}

struct Tcg2Event<'a> {
    pcr_index: u32,
    event_type: u32,
    sha256_digest: Option<Hash>,
    event_data: &'a [u8],
}

fn parse_tcg2_events(log: &[u8]) -> Result<Vec<Tcg2Event<'_>>> {
    ensure!(
        log.len() <= MAX_EVENT_LOG_BYTES,
        "TCG2 event log exceeds maximum size"
    );
    ensure!(
        le_u32(log, 0)? == 0 && le_u32(log, 4)? == EV_NO_ACTION,
        "Missing TCG2 spec ID header"
    );
    let spec_size = usize::try_from(le_u32(log, 28)?)?;
    let mut cursor = 32usize;
    let spec = slice_at(log, cursor, spec_size)?;
    ensure!(
        spec.len() >= 28 && &spec[..16] == b"Spec ID Event03\0",
        "Unsupported TCG2 event log specification"
    );
    let alg_count = usize::try_from(le_u32(spec, 24)?)?;
    ensure!(
        (1..=8).contains(&alg_count),
        "Unexpected TCG2 algorithm count"
    );
    let mut alg_sizes = Vec::with_capacity(alg_count);
    let mut seen_algs = BTreeSet::new();
    let mut alg_off = 28usize;
    for _ in 0..alg_count {
        let alg_id = le_u16(spec, alg_off)?;
        ensure!(
            seen_algs.insert(alg_id),
            "Duplicate algorithm in TCG2 Spec ID"
        );
        let digest_size = usize::from(le_u16(spec, alg_off + 2)?);
        ensure!(
            digest_size > 0 && digest_size <= 64,
            "Invalid TCG2 digest size"
        );
        alg_sizes.push((alg_id, digest_size));
        alg_off += 4;
    }
    ensure!(
        alg_sizes
            .iter()
            .any(|&(id, size)| id == TPM_ALG_SHA256 && size == 32),
        "TCG2 event log lacks SHA-256 bank"
    );
    let vendor_size = usize::from(*slice_at(spec, alg_off, 1)?.first().unwrap());
    ensure!(
        alg_off + 1 + vendor_size == spec.len(),
        "Malformed TCG2 spec event"
    );
    cursor += spec_size;

    let mut events = Vec::new();
    for _ in 0..MAX_EVENT_LOG_EVENTS {
        if cursor == log.len() {
            break;
        }
        let pcr_index = le_u32(log, cursor)?;
        let event_type = le_u32(log, cursor + 4)?;
        let digest_count = usize::try_from(le_u32(log, cursor + 8)?)?;
        ensure!(
            digest_count <= alg_sizes.len(),
            "Excessive event digest count"
        );
        cursor += 12;

        let mut sha256_digest = None;
        let mut event_algs = BTreeSet::new();
        for _ in 0..digest_count {
            let alg_id = le_u16(log, cursor)?;
            ensure!(
                event_algs.insert(alg_id),
                "Duplicate algorithm digest inside TCG2 event"
            );
            let digest_len = alg_sizes
                .iter()
                .find(|&&(id, _)| id == alg_id)
                .map(|&(_, size)| size)
                .context("Unknown algorithm in TCG2 event")?;
            cursor += 2;
            let digest_bytes = slice_at(log, cursor, digest_len)?;
            if alg_id == TPM_ALG_SHA256 {
                sha256_digest = Some(Hash::try_from(digest_bytes)?);
            }
            cursor += digest_len;
        }
        let event_size = usize::try_from(le_u32(log, cursor)?)?;
        cursor += 4;
        let event_data = slice_at(log, cursor, event_size)?;
        cursor += event_size;
        events.push(Tcg2Event {
            pcr_index,
            event_type,
            sha256_digest,
            event_data,
        });
    }
    ensure!(
        cursor == log.len(),
        "TCG2 event log exceeds maximum event count"
    );
    Ok(events)
}

impl EventLogBaseline {
    /// Diagnostic-only TCG2 parser extracting pre-UKI PCR 4 and PCR 7 without
    /// firmware-profile or Secure Boot ESL validation. Never use for issuance.
    pub fn diagnostic_from_bytes(log: &[u8], current_uki_auth: Hash) -> Result<Self> {
        let events = parse_tcg2_events(log)?;
        let mut pcr4 = [0u8; 32];
        let mut pcr7 = [0u8; 32];
        let mut pre_uki_pcr4: Option<Hash> = None;
        let mut pcr4_saw_separator = false;
        let mut pcr7_saw_separator = false;
        let mut pcr7_saw_authority = false;
        let separator_digest: Hash = Sha256::digest([0u8; 4]).into();

        for event in events {
            if event.event_type == EV_NO_ACTION {
                continue;
            }
            let digest = event
                .sha256_digest
                .context("Missing SHA-256 digest in TCG2 event")?;
            match event.pcr_index {
                4 => {
                    ensure!(
                        pre_uki_pcr4.is_none(),
                        "Unexpected PCR 4 event after current UKI measurement"
                    );
                    if event.event_type == EV_SEPARATOR
                        && digest == separator_digest
                        && event.event_data == [0u8; 4]
                    {
                        pcr4_saw_separator = true;
                    }
                    if event.event_type == EV_EFI_BOOT_SERVICES_APPLICATION
                        && digest == current_uki_auth
                    {
                        ensure!(
                            pcr4_saw_separator,
                            "TCG2 event log missing PCR 4 EV_SEPARATOR before UKI"
                        );
                        pre_uki_pcr4 = Some(pcr4);
                    }
                    pcr4 = sha256_extend(pcr4, digest);
                }
                7 => {
                    if event.event_type == EV_SEPARATOR
                        && digest == separator_digest
                        && event.event_data == [0u8; 4]
                    {
                        pcr7_saw_separator = true;
                    } else if pcr7_saw_separator && event.event_type == EV_EFI_VARIABLE_AUTHORITY {
                        pcr7_saw_authority = true;
                    }
                    pcr7 = sha256_extend(pcr7, digest);
                }
                _ => {}
            }
        }
        ensure!(
            pcr7_saw_separator && pcr7_saw_authority,
            "TCG2 event log missing PCR 7 separator or Secure Boot authority event"
        );
        let pre_uki_pcr4 = pre_uki_pcr4.context("Current UKI measurement not found in TCG2 log")?;
        Ok(Self {
            pre_uki_pcr4,
            observed_pcr4: pcr4,
            observed_pcr7: pcr7,
        })
    }
}

pub struct FirmwarePreflightRequest<'a> {
    pub profile: FirmwareProfile,
    pub event_log: &'a [u8],
    pub pk_esl: &'a [u8],
    pub kek_esl: &'a [u8],
    pub db_esl: &'a [u8],
    pub dbx_esl: &'a [u8],
    pub authority_esl: Option<&'a [u8]>,
    pub loader_pe: &'a [u8],
    pub current_uki_pe: &'a [u8],
    pub observed_pcrs: Option<UkiTuple>,
    /// Loader credential files (name, contents) in arbitrary order
    /// whose packed archive is measured into PCR 12; None/empty
    /// means no loader credentials (PCR 12 must stay zero in the log).
    /// Shared by the Insyde and OVMF profile preflights.
    pub insyde_credentials: Option<&'a [(String, Vec<u8>)]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwarePreflightResult {
    pub profile: FirmwareProfile,
    pub pre_uki_pcr4: Hash,
    pub observed_pcr4: Hash,
    pub observed_pcr7: Hash,
    pub current_pcr11: Hash,
    pub observed_pcr12: Hash,
}

/// Strictly verify a real TCG2 `binary_bios_measurements` log against an
/// explicit firmware/loader/stub profile, Secure Boot `PK`/`KEK`/`db`/`dbx`,
/// exact authority events, and optional live TPM PCRs 4/7/11/12.
pub fn verify_firmware_preflight(
    req: &FirmwarePreflightRequest<'_>,
) -> Result<FirmwarePreflightResult> {
    match req.profile {
        FirmwareProfile::OvmfSystemdStubV1 => {}
        FirmwareProfile::InsydeSystemdStubV1 => return verify_insyde_preflight(req),
    }

    let baseline = match req.authority_esl {
        Some(auth) => ovmf_verified_baseline(
            req.pk_esl,
            req.kek_esl,
            req.db_esl,
            req.dbx_esl,
            auth,
            req.loader_pe,
            req.current_uki_pe,
        )?,
        None => anyhow::bail!("Measured-boot firmware preflight requires explicit authority_esl"),
    };
    let (expected_pcr11_events, current_pcr11) =
        PeImage::parse(req.current_uki_pe)?.uki_pcr11_sequence()?;
    let events = parse_tcg2_events(req.event_log)?;

    let separator_data = [0u8; 4];
    let separator_digest: Hash = Sha256::digest(separator_data).into();
    let boot_option_digest: Hash = Sha256::digest(OVMF_BOOT_OPTION_ACTION).into();

    let mut expected_authorities: Vec<&[u8]> = vec![baseline.loader_authority.as_slice()];
    if baseline.uki_authority != baseline.loader_authority {
        expected_authorities.push(baseline.uki_authority.as_slice());
    }
    let expected_pcr7_config: [(&[u8; 16], &str, &[u8]); 5] = [
        (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8]),
        (&EFI_GLOBAL_GUID_LE, "PK", req.pk_esl),
        (&EFI_GLOBAL_GUID_LE, "KEK", req.kek_esl),
        (&EFI_IMAGE_SECURITY_GUID_LE, "db", req.db_esl),
        (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", req.dbx_esl),
    ];

    // Loader global credentials (shared semantics with the Insyde
    // profile): systemd-stub packs ESP loader/credentials/*.cred
    // into one canonical CPIO archive and extends its SHA-256 into
    // PCR 12 with a single EV_IPL "Global credentials initrd"
    // event. Authorized iff the caller supplies the credential set
    // and exactly that event/digest is present; no credentials
    // supplied means any PCR 12 extension is unexpected.
    let cred_files: &[(String, Vec<u8>)] = req.insyde_credentials.unwrap_or(&[]);
    let expected_cred_digest: Option<Hash> = if cred_files.is_empty() {
        None
    } else {
        Some(Sha256::digest(insyde_credentials_archive(cred_files)?).into())
    };
    let expected_pcr12: Hash = match expected_cred_digest {
        Some(d) => sha256_extend([0u8; 32], d),
        None => [0u8; 32],
    };
    let cred_event_data: Vec<u8> = "Global credentials initrd"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .chain([0u8, 0u8])
        .collect();
    let mut pcr12 = [0u8; 32];
    let mut pcr12_seen = false;

    let mut pcr4 = [0u8; 32];
    let mut pcr7 = [0u8; 32];
    let mut pcr11 = [0u8; 32];
    let mut pcr4_stage = 0usize; // 0: start, 1: boot action, 2: separator, 3: loader, 4: current_uki
    let mut pre_uki_pcr4: Option<Hash> = None;
    let mut pcr7_config_idx = 0usize;
    let mut pcr7_saw_separator = false;
    let mut pcr7_auth_idx = 0usize;
    let mut pcr11_idx = 0usize;

    for event in events {
        if event.event_type == EV_NO_ACTION {
            continue;
        }
        let digest = event
            .sha256_digest
            .context("Missing SHA-256 digest in TCG2 event")?;
        match event.pcr_index {
            4 => {
                match pcr4_stage {
                    0 => {
                        ensure!(
                            event.event_type == EV_EFI_ACTION
                                && event.event_data == OVMF_BOOT_OPTION_ACTION
                                && digest == boot_option_digest,
                            "Unexpected pre-separator PCR 4 event for firmware profile"
                        );
                        pcr4_stage = 1;
                    }
                    1 => {
                        ensure!(
                            event.event_type == EV_SEPARATOR
                                && event.event_data == separator_data
                                && digest == separator_digest,
                            "Expected PCR 4 EV_SEPARATOR after boot option action"
                        );
                        pcr4_stage = 2;
                    }
                    2 => {
                        ensure!(
                            event.event_type == EV_EFI_BOOT_SERVICES_APPLICATION
                                && digest == baseline.loader_authenticode,
                            "PCR 4 first post-separator application does not match verified loader"
                        );
                        pcr4_stage = 3;
                    }
                    3 => {
                        ensure!(
                            event.event_type == EV_EFI_BOOT_SERVICES_APPLICATION
                                && digest == baseline.uki_authenticode,
                            "PCR 4 UKI measurement does not match verified current UKI"
                        );
                        pre_uki_pcr4 = Some(pcr4);
                        pcr4_stage = 4;
                    }
                    _ => anyhow::bail!("Unexpected trailing PCR 4 event after current UKI"),
                }
                pcr4 = sha256_extend(pcr4, digest);
            }
            7 => {
                if pcr7_config_idx < expected_pcr7_config.len() {
                    let (guid, name, value) = expected_pcr7_config[pcr7_config_idx];
                    let expected_data = efi_variable_event_bytes(guid, name, value);
                    let expected_digest: Hash = Sha256::digest(&expected_data).into();
                    ensure!(
                        event.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG
                            && event.event_data == expected_data.as_slice()
                            && digest == expected_digest,
                        "PCR 7 Secure Boot variable {name} event differs from target ESL baseline"
                    );
                    pcr7_config_idx += 1;
                } else if !pcr7_saw_separator {
                    ensure!(
                        event.event_type == EV_SEPARATOR
                            && event.event_data == separator_data
                            && digest == separator_digest,
                        "Expected PCR 7 EV_SEPARATOR after Secure Boot variables"
                    );
                    pcr7_saw_separator = true;
                } else {
                    let expected_auth = expected_authorities
                        .get(pcr7_auth_idx)
                        .context("Unexpected extra PCR 7 authority event")?;
                    let expected_data =
                        efi_variable_event_bytes(&EFI_IMAGE_SECURITY_GUID_LE, "db", expected_auth);
                    let expected_digest: Hash = Sha256::digest(&expected_data).into();
                    ensure!(
                        event.event_type == EV_EFI_VARIABLE_AUTHORITY
                            && event.event_data == expected_data.as_slice()
                            && digest == expected_digest,
                        "PCR 7 authority event does not match verified Secure Boot signer"
                    );
                    pcr7_auth_idx += 1;
                }
                pcr7 = sha256_extend(pcr7, digest);
            }
            11 => {
                let expected = expected_pcr11_events
                    .get(pcr11_idx)
                    .context("Unexpected extra PCR 11 event in firmware log")?;
                ensure!(
                    event.event_type == EV_IPL && digest == *expected,
                    "Unexpected or mismatched systemd-stub PCR 11 event in firmware log"
                );
                pcr11 = sha256_extend(pcr11, digest);
                pcr11_idx += 1;
            }
            12 => {
                let expected = expected_cred_digest.context(
                    "Unexpected PCR 12 extension in self-contained UKI profile (no loader credentials authorized)",
                )?;
                ensure!(!pcr12_seen, "Duplicate PCR 12 credentials event");
                ensure!(
                    event.event_type == EV_IPL
                        && digest == expected
                        && event.event_data == cred_event_data.as_slice(),
                    "PCR 12 credentials event does not match authorized credential archive"
                );
                pcr12 = sha256_extend(pcr12, digest);
                pcr12_seen = true;
            }
            _ => {}
        }
    }

    ensure!(
        pcr4_stage == 4,
        "Incomplete PCR 4 event sequence for firmware profile"
    );
    ensure!(
        pcr11_idx == 0 || (pcr11_idx == expected_pcr11_events.len() && pcr11 == current_pcr11),
        "Incomplete systemd-stub PCR 11 event sequence in firmware log"
    );
    ensure!(
        pcr7_config_idx == expected_pcr7_config.len()
            && pcr7_saw_separator
            && pcr7_auth_idx == expected_authorities.len(),
        "Incomplete PCR 7 event sequence for firmware profile"
    );
    ensure!(
        pcr12 == expected_pcr12,
        "PCR 12 credentials measurement diverges from authorized credential archive"
    );
    let pre_uki_pcr4 = pre_uki_pcr4.context("Missing pre-UKI PCR 4 state")?;
    ensure!(
        pre_uki_pcr4 == baseline.pre_uki_pcr4 && pcr7 == baseline.pcr7,
        "Event log PCR state diverges from verified ESL baseline"
    );
    if let Some(live) = req.observed_pcrs {
        let closed11 = UkiTuple {
            values: [pcr4, pcr7, current_pcr11, [0; 32]],
        }
        .closed()
        .values[2];
        ensure!(
            live.values[0] == pcr4
                && live.values[1] == pcr7
                && (live.values[2] == current_pcr11 || live.values[2] == closed11)
                && live.values[3] == expected_pcr12,
            "Live TPM PCR tuple diverges from preflight event log baseline"
        );
    }

    Ok(FirmwarePreflightResult {
        profile: req.profile,
        pre_uki_pcr4,
        observed_pcr4: pcr4,
        observed_pcr7: pcr7,
        current_pcr11,
        observed_pcr12: pcr12,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_uki(sections: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut pe = vec![0u8; 0x200];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        pe[coff..coff + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        pe[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        let opt = coff + 20;
        pe[opt..opt + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        let sec_table = opt + 240;
        let headers_end = sec_table + sections.len() * 40;
        let size_of_headers = headers_end.div_ceil(0x200) * 0x200;
        if pe.len() < size_of_headers {
            pe.resize(size_of_headers, 0);
        }
        pe[opt + 60..opt + 64].copy_from_slice(&(size_of_headers as u32).to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

        for (index, &(name, payload)) in sections.iter().enumerate() {
            let raw_offset = pe.len();
            let raw_size = payload.len().div_ceil(0x200).max(1) * 0x200;
            pe.resize(raw_offset + raw_size, 0);
            pe[raw_offset..raw_offset + payload.len()].copy_from_slice(payload);

            let entry = sec_table + index * 40;
            let copy_len = name.len().min(8);
            pe[entry..entry + copy_len].copy_from_slice(&name[..copy_len]);
            pe[entry + 8..entry + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            pe[entry + 16..entry + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
            pe[entry + 20..entry + 24].copy_from_slice(&(raw_offset as u32).to_le_bytes());
        }
        pe
    }

    #[test]
    fn uki_pcr11_measures_canonical_section_order_and_rejects_pcrsig() {
        let uki = synthetic_uki(&[
            (b".text", b"stub"),
            (b".sbat", b"sbat"),
            (b".cmdline", b"console=ttyS0"),
            (b".osrel", b"ID=omafaze"),
            (b".linux", b"kernel"),
            (b".initrd", b"initrd"),
        ]);
        let actual = uki_pcr11_sha256(&uki).unwrap();
        let mut expected = [0u8; 32];
        for (name, payload) in [
            (&b".linux\0"[..], &b"kernel"[..]),
            (&b".osrel\0"[..], &b"ID=omafaze"[..]),
            (&b".cmdline\0"[..], &b"console=ttyS0"[..]),
            (&b".initrd\0"[..], &b"initrd"[..]),
            (&b".sbat\0"[..], &b"sbat"[..]),
        ] {
            expected = sha256_extend(expected, Sha256::digest(name).into());
            expected = sha256_extend(expected, Sha256::digest(payload).into());
        }
        assert_eq!(actual, expected);

        let with_pcrsig = synthetic_uki(&[(b".linux", b"k"), (b".pcrsig", b"sig")]);
        assert!(uki_pcr11_sha256(&with_pcrsig).is_err());
    }

    #[test]
    fn authenticode_ignores_checksum_and_certificate_directory() {
        let mut uki = synthetic_uki(&[(b".linux", b"kernel"), (b".initrd", b"initrd")]);
        let base = pe_authenticode_sha256(&uki).unwrap();

        let cert_offset = uki.len();
        uki.extend_from_slice(b"FAKEPKCS7SIG0000");
        let parsed = PeImage::parse(&uki).unwrap();
        let checksum_off = parsed.checksum_offset;
        let cert_dir_off = parsed.cert_dir_offset;
        uki[checksum_off..checksum_off + 4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        uki[cert_dir_off..cert_dir_off + 4].copy_from_slice(&(cert_offset as u32).to_le_bytes());
        uki[cert_dir_off + 4..cert_dir_off + 8].copy_from_slice(&16u32.to_le_bytes());
        assert_eq!(pe_authenticode_sha256(&uki).unwrap(), base);
    }

    #[test]
    fn tcg2_event_log_recovers_pre_uki_pcr4_and_pcr7() {
        let loader = synthetic_uki(&[(b".text", b"systemd-boot")]);
        let uki = synthetic_uki(&[(b".linux", b"kernel"), (b".initrd", b"initrd")]);
        let loader_auth = pe_authenticode_sha256(&loader).unwrap();
        let uki_auth = pe_authenticode_sha256(&uki).unwrap();
        let sep_digest: Hash = Sha256::digest([0u8; 4]).into();
        let pcr7_config = Sha256::digest(b"secure-boot-config").into();
        let pcr7_auth = Sha256::digest(b"secure-boot-authority").into();

        let build_log = |include_pcr4_sep: bool, include_pcr7_auth: bool, duplicate_alg: bool| {
            let mut log = Vec::new();
            log.extend_from_slice(&0u32.to_le_bytes());
            log.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
            log.extend_from_slice(&[0u8; 20]);
            let mut spec = Vec::new();
            spec.extend_from_slice(b"Spec ID Event03\0");
            spec.extend_from_slice(&0u32.to_le_bytes());
            spec.extend_from_slice(&[2, 0, 2, 1]);
            spec.extend_from_slice(&1u32.to_le_bytes());
            spec.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
            spec.extend_from_slice(&32u16.to_le_bytes());
            spec.push(0);
            log.extend_from_slice(&(spec.len() as u32).to_le_bytes());
            log.extend_from_slice(&spec);

            let push_event =
                |buf: &mut Vec<u8>, pcr: u32, kind: u32, digest: Hash, ev_data: &[u8]| {
                    buf.extend_from_slice(&pcr.to_le_bytes());
                    buf.extend_from_slice(&kind.to_le_bytes());
                    buf.extend_from_slice(&(if duplicate_alg { 2u32 } else { 1u32 }).to_le_bytes());
                    buf.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
                    buf.extend_from_slice(&digest);
                    if duplicate_alg {
                        buf.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
                        buf.extend_from_slice(&[0u8; 32]);
                    }
                    buf.extend_from_slice(&(ev_data.len() as u32).to_le_bytes());
                    buf.extend_from_slice(ev_data);
                };
            push_event(&mut log, 7, EV_EFI_VARIABLE_DRIVER_CONFIG, pcr7_config, &[]);
            push_event(&mut log, 7, EV_SEPARATOR, sep_digest, &[0u8; 4]);
            if include_pcr7_auth {
                push_event(&mut log, 7, EV_EFI_VARIABLE_AUTHORITY, pcr7_auth, &[]);
            }
            if include_pcr4_sep {
                push_event(&mut log, 4, EV_SEPARATOR, sep_digest, &[0u8; 4]);
            }
            push_event(
                &mut log,
                4,
                EV_EFI_BOOT_SERVICES_APPLICATION,
                loader_auth,
                &[],
            );
            push_event(&mut log, 4, EV_EFI_BOOT_SERVICES_APPLICATION, uki_auth, &[]);
            log
        };

        let log = build_log(true, true, false);
        let baseline = EventLogBaseline::diagnostic_from_bytes(&log, uki_auth).unwrap();
        let expected_pre = sha256_extend(sha256_extend([0u8; 32], sep_digest), loader_auth);
        assert_eq!(baseline.pre_uki_pcr4, expected_pre);
        let expected_pcr7 = sha256_extend(
            sha256_extend(sha256_extend([0u8; 32], pcr7_config), sep_digest),
            pcr7_auth,
        );
        assert_eq!(baseline.observed_pcr7, expected_pcr7);
        assert_eq!(
            prospective_pcr4(baseline.pre_uki_pcr4, &uki).unwrap(),
            baseline.observed_pcr4
        );

        assert!(
            EventLogBaseline::diagnostic_from_bytes(&build_log(false, true, false), uki_auth)
                .is_err()
        );
        assert!(
            EventLogBaseline::diagnostic_from_bytes(&build_log(true, false, false), uki_auth)
                .is_err()
        );
        assert!(
            EventLogBaseline::diagnostic_from_bytes(&build_log(true, true, true), uki_auth)
                .is_err()
        );
    }

    fn build_newc_cpio_nlinks(entries: &[(&str, u32, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut push_entry = |name: &str, mode: u32, nlink: u32, data: &[u8]| {
            let mut name_bytes = name.as_bytes().to_vec();
            name_bytes.push(0);
            let hdr = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                1,
                mode,
                0,
                0,
                nlink,
                0,
                data.len(),
                0,
                0,
                0,
                0,
                name_bytes.len(),
                0
            );
            out.extend_from_slice(hdr.as_bytes());
            out.extend_from_slice(&name_bytes);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(data);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        };
        for &(name, mode, nlink, data) in entries {
            push_entry(name, mode, nlink, data);
        }
        push_entry("TRAILER!!!", 0, 1, &[]);
        while out.len() % 512 != 0 {
            out.push(0);
        }
        out
    }

    fn build_newc_cpio(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let with_nlink: Vec<_> = entries
            .iter()
            .map(|&(name, mode, data)| {
                let nlink = if mode & 0o170000 == 0o040000 { 2 } else { 1 };
                (name, mode, nlink, data)
            })
            .collect();
        build_newc_cpio_nlinks(&with_nlink)
    }

    #[test]
    fn candidate_enrollment_extraction_enforces_cpio_structure_and_rejects_duplicates() {
        let valid_cpio = build_newc_cpio(&[
            ("etc", 0o040755, &[]),
            ("etc/omafaze-disk", 0o040755, &[]),
            ("etc/omafaze-disk/enrollment", 0o040700, &[]),
            (
                "etc/omafaze-disk/enrollment/enrollment.json",
                0o100600,
                b"{}",
            ),
            ("etc/omafaze-disk/enrollment/signer.pub", 0o100600, b"pub"),
            ("etc/omafaze-disk/enrollment/sealed.pub", 0o100600, b"spub"),
            (
                "etc/omafaze-disk/enrollment/sealed.priv",
                0o100600,
                b"spriv",
            ),
        ]);
        let uki = synthetic_uki(&[(b".linux", b"kernel"), (b".initrd", &valid_cpio)]);
        let extracted = extract_candidate_enrollment(&uki).unwrap();
        assert_eq!(extracted.enrollment_json, b"{}");
        assert_eq!(extracted.signer_pub, b"pub");
        assert_eq!(extracted.sealed_pub, b"spub");
        assert_eq!(extracted.sealed_priv, b"spriv");

        let dup_cpio = build_newc_cpio(&[
            (
                "etc/omafaze-disk/enrollment/enrollment.json",
                0o100600,
                b"{}",
            ),
            (
                "etc/omafaze-disk/enrollment/enrollment.json",
                0o100600,
                b"{}",
            ),
            ("etc/omafaze-disk/enrollment/signer.pub", 0o100600, b"pub"),
            ("etc/omafaze-disk/enrollment/sealed.pub", 0o100600, b"spub"),
            (
                "etc/omafaze-disk/enrollment/sealed.priv",
                0o100600,
                b"spriv",
            ),
        ]);
        let dup_uki = synthetic_uki(&[(b".linux", b"kernel"), (b".initrd", &dup_cpio)]);
        assert!(extract_candidate_enrollment(&dup_uki).is_err());

        let symlink_cpio = build_newc_cpio(&[
            ("etc/omafaze-disk/enrollment", 0o120777, b"/tmp/evil"),
            (
                "etc/omafaze-disk/enrollment/enrollment.json",
                0o100600,
                b"{}",
            ),
            ("etc/omafaze-disk/enrollment/signer.pub", 0o100600, b"pub"),
            ("etc/omafaze-disk/enrollment/sealed.pub", 0o100600, b"spub"),
            (
                "etc/omafaze-disk/enrollment/sealed.priv",
                0o100600,
                b"spriv",
            ),
        ]);
        let sym_uki = synthetic_uki(&[(b".linux", b"kernel"), (b".initrd", &symlink_cpio)]);
        assert!(extract_candidate_enrollment(&sym_uki).is_err());

        // Reject interior double-slash (`//`) and interior `/./` or embedded NUL bypasses.
        for bad_name in [
            "etc//omafaze-disk/enrollment/enrollment.json",
            "etc/./omafaze-disk/enrollment/enrollment.json",
            "etc/omafaze-disk/enrollment/.\0evil",
        ] {
            let trick_cpio = build_newc_cpio(&[
                (bad_name, 0o100600, b"{}"),
                (
                    "etc/omafaze-disk/enrollment/enrollment.json",
                    0o100600,
                    b"{}",
                ),
                ("etc/omafaze-disk/enrollment/signer.pub", 0o100600, b"pub"),
                ("etc/omafaze-disk/enrollment/sealed.pub", 0o100600, b"spub"),
                (
                    "etc/omafaze-disk/enrollment/sealed.priv",
                    0o100600,
                    b"spriv",
                ),
            ]);
            let trick_uki = synthetic_uki(&[(b".linux", b"kernel"), (b".initrd", &trick_cpio)]);
            assert!(extract_candidate_enrollment(&trick_uki).is_err());
        }

        let mut trailing_garbage = valid_cpio;
        trailing_garbage.extend_from_slice(b"\x28\xb5\x2f\xfdzstd");
        let trailing_uki =
            synthetic_uki(&[(b".linux", b"kernel"), (b".initrd", &trailing_garbage)]);
        assert!(extract_candidate_enrollment(&trailing_uki).is_err());
    }

    #[test]
    fn firmware_preflight_validates_exact_profile_esls_and_rejects_drift_and_unexpected_events() {
        use super::super::authenticode::test_support::{
            build_signed_pe, generate_self_signed_rsa, make_esl_list,
        };
        const X509_GUID_LE: [u8; 16] = [
            0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b,
            0xf0, 0x72,
        ];
        const SHA256_GUID_LE: [u8; 16] = [
            0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93,
            0x43, 0x28,
        ];

        let (key, cert) = generate_self_signed_rsa("Omafaze-Preflight", 2048, false);
        let (alt_key, alt_cert) = generate_self_signed_rsa("Omafaze-Alternate", 2048, false);
        let raw_loader = synthetic_uki(&[(b".text", b"systemd-boot")]);
        let raw_uki = synthetic_uki(&[(b".linux", b"kernel"), (b".initrd", b"initrd")]);
        let raw_other = synthetic_uki(&[(b".linux", b"other"), (b".initrd", b"initrd")]);
        let loader = build_signed_pe(&raw_loader, &key, &cert, &[]);
        let uki = build_signed_pe(&raw_uki, &key, &cert, &[]);
        let other_uki = build_signed_pe(&raw_other, &key, &cert, &[]);
        let alt_uki = build_signed_pe(&raw_uki, &alt_key, &alt_cert, &[]);

        let pk = make_esl_list(&X509_GUID_LE, &[&cert]);
        let auth_esl = make_esl_list(&X509_GUID_LE, &[&cert]);
        let db = make_esl_list(&X509_GUID_LE, &[&cert, &alt_cert]);
        let dbx_empty: Vec<u8> = Vec::new();
        let loader_auth = pe_authenticode_sha256(&loader).unwrap();
        let uki_auth = pe_authenticode_sha256(&uki).unwrap();
        let sep_digest: Hash = Sha256::digest([0u8; 4]).into();
        let matched_entry =
            ovmf_verified_baseline(&pk, &pk, &db, &dbx_empty, &auth_esl, &loader, &uki)
                .unwrap()
                .loader_authority;

        let build_ovmf_log = |extra: Option<(u32, u32, Hash, &[u8])>,
                              db_override: Option<&[u8]>| {
            let mut log = Vec::new();
            log.extend_from_slice(&0u32.to_le_bytes());
            log.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
            log.extend_from_slice(&[0u8; 20]);
            let mut spec = Vec::new();
            spec.extend_from_slice(b"Spec ID Event03\0");
            spec.extend_from_slice(&0u32.to_le_bytes());
            spec.extend_from_slice(&[2, 0, 2, 1]);
            spec.extend_from_slice(&1u32.to_le_bytes());
            spec.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
            spec.extend_from_slice(&32u16.to_le_bytes());
            spec.push(0);
            log.extend_from_slice(&(spec.len() as u32).to_le_bytes());
            log.extend_from_slice(&spec);

            let push = |buf: &mut Vec<u8>, pcr: u32, kind: u32, digest: Hash, ev_data: &[u8]| {
                buf.extend_from_slice(&pcr.to_le_bytes());
                buf.extend_from_slice(&kind.to_le_bytes());
                buf.extend_from_slice(&1u32.to_le_bytes());
                buf.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
                buf.extend_from_slice(&digest);
                buf.extend_from_slice(&(ev_data.len() as u32).to_le_bytes());
                buf.extend_from_slice(ev_data);
            };
            let db_bytes = db_override.unwrap_or(&db);
            for (guid, name, val) in [
                (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8][..]),
                (&EFI_GLOBAL_GUID_LE, "PK", &pk[..]),
                (&EFI_GLOBAL_GUID_LE, "KEK", &pk[..]),
                (&EFI_IMAGE_SECURITY_GUID_LE, "db", db_bytes),
                (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", &dbx_empty[..]),
            ] {
                let d = efi_variable_event_bytes(guid, name, val);
                push(
                    &mut log,
                    7,
                    EV_EFI_VARIABLE_DRIVER_CONFIG,
                    Sha256::digest(&d).into(),
                    &d,
                );
            }
            push(&mut log, 7, EV_SEPARATOR, sep_digest, &[0u8; 4]);
            let auth_data =
                efi_variable_event_bytes(&EFI_IMAGE_SECURITY_GUID_LE, "db", &matched_entry);
            push(
                &mut log,
                7,
                EV_EFI_VARIABLE_AUTHORITY,
                Sha256::digest(&auth_data).into(),
                &auth_data,
            );
            push(
                &mut log,
                4,
                EV_EFI_ACTION,
                Sha256::digest(OVMF_BOOT_OPTION_ACTION).into(),
                OVMF_BOOT_OPTION_ACTION,
            );
            push(&mut log, 4, EV_SEPARATOR, sep_digest, &[0u8; 4]);
            push(
                &mut log,
                4,
                EV_EFI_BOOT_SERVICES_APPLICATION,
                loader_auth,
                &[],
            );
            push(&mut log, 4, EV_EFI_BOOT_SERVICES_APPLICATION, uki_auth, &[]);
            if let Some((pcr, kind, dig, data)) = extra {
                push(&mut log, pcr, kind, dig, data);
            }
            log
        };

        let valid_log = build_ovmf_log(None, None);
        let preflight = verify_firmware_preflight(&FirmwarePreflightRequest {
            profile: FirmwareProfile::OvmfSystemdStubV1,
            event_log: &valid_log,
            pk_esl: &pk,
            kek_esl: &pk,
            db_esl: &db,
            dbx_esl: &dbx_empty,
            authority_esl: Some(&auth_esl),
            loader_pe: &loader,
            current_uki_pe: &uki,
            observed_pcrs: None,
            insyde_credentials: None,
        })
        .unwrap();
        let expected_tuple = prospective_uki_tuple(
            preflight.pre_uki_pcr4,
            preflight.observed_pcr7,
            [0; 32],
            &uki,
        )
        .unwrap();
        assert_eq!(expected_tuple.values[0], preflight.observed_pcr4);

        // Matching live TPM tuple succeeds, mismatched PCR 4/7/12 fails.
        verify_firmware_preflight(&FirmwarePreflightRequest {
            profile: FirmwareProfile::OvmfSystemdStubV1,
            event_log: &valid_log,
            pk_esl: &pk,
            kek_esl: &pk,
            db_esl: &db,
            dbx_esl: &dbx_empty,
            authority_esl: Some(&auth_esl),
            loader_pe: &loader,
            current_uki_pe: &uki,
            observed_pcrs: Some(expected_tuple),
            insyde_credentials: None,
        })
        .unwrap();

        let mut bad_live = expected_tuple;
        bad_live.values[3][0] = 1;
        assert!(
            verify_firmware_preflight(&FirmwarePreflightRequest {
                profile: FirmwareProfile::OvmfSystemdStubV1,
                event_log: &valid_log,
                pk_esl: &pk,
                kek_esl: &pk,
                db_esl: &db,
                dbx_esl: &dbx_empty,
                authority_esl: Some(&auth_esl),
                loader_pe: &loader,
                current_uki_pe: &uki,
                observed_pcrs: Some(bad_live),
                insyde_credentials: None,
            })
            .is_err()
        );

        // Stale event log (current_uki differs from event log) fails.
        assert!(
            verify_firmware_preflight(&FirmwarePreflightRequest {
                profile: FirmwareProfile::OvmfSystemdStubV1,
                event_log: &valid_log,
                pk_esl: &pk,
                kek_esl: &pk,
                db_esl: &db,
                dbx_esl: &dbx_empty,
                authority_esl: Some(&auth_esl),
                loader_pe: &loader,
                current_uki_pe: &other_uki,
                observed_pcrs: None,
                insyde_credentials: None,
            })
            .is_err()
        );

        // Revoked image in dbx fails.
        let rev_dbx = make_esl_list(&SHA256_GUID_LE, &[&uki_auth]);
        assert!(
            verify_firmware_preflight(&FirmwarePreflightRequest {
                profile: FirmwareProfile::OvmfSystemdStubV1,
                event_log: &valid_log,
                pk_esl: &pk,
                kek_esl: &pk,
                db_esl: &db,
                dbx_esl: &rev_dbx,
                authority_esl: Some(&auth_esl),
                loader_pe: &loader,
                current_uki_pe: &uki,
                observed_pcrs: None,
                insyde_credentials: None,
            })
            .is_err()
        );

        // Alternate authority in db outside authority_esl fails.
        assert!(
            ovmf_verified_baseline(&pk, &pk, &db, &dbx_empty, &auth_esl, &loader, &alt_uki)
                .is_err()
        );

        // Passing overbroad multi-cert `db` as `authority_esl` fails (must pin exact authority cert(s)).
        assert!(ovmf_verified_baseline(&pk, &pk, &db, &dbx_empty, &db, &loader, &uki).is_err());

        // Real systemd-stub EV_IPL PCR 11 log events matching `uki` are accepted cleanly.
        let mut with_pcr11 = valid_log.clone();
        let (pcr11_seq, _) = PeImage::parse(&uki).unwrap().uki_pcr11_sequence().unwrap();
        for dig in pcr11_seq {
            with_pcr11.extend_from_slice(&11u32.to_le_bytes());
            with_pcr11.extend_from_slice(&EV_IPL.to_le_bytes());
            with_pcr11.extend_from_slice(&1u32.to_le_bytes());
            with_pcr11.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
            with_pcr11.extend_from_slice(&dig);
            with_pcr11.extend_from_slice(&4u32.to_le_bytes());
            with_pcr11.extend_from_slice(b"sect");
        }
        assert!(
            verify_firmware_preflight(&FirmwarePreflightRequest {
                profile: FirmwareProfile::OvmfSystemdStubV1,
                event_log: &with_pcr11,
                pk_esl: &pk,
                kek_esl: &pk,
                db_esl: &db,
                dbx_esl: &dbx_empty,
                authority_esl: Some(&auth_esl),
                loader_pe: &loader,
                current_uki_pe: &uki,
                observed_pcrs: Some(expected_tuple),
                insyde_credentials: None,
            })
            .is_ok()
        );

        // Firmware db drift between log and target ESL fails.
        let drifted_log = build_ovmf_log(None, Some(&auth_esl));
        assert!(
            verify_firmware_preflight(&FirmwarePreflightRequest {
                profile: FirmwareProfile::OvmfSystemdStubV1,
                event_log: &drifted_log,
                pk_esl: &pk,
                kek_esl: &pk,
                db_esl: &db,
                dbx_esl: &dbx_empty,
                authority_esl: Some(&auth_esl),
                loader_pe: &loader,
                current_uki_pe: &uki,
                observed_pcrs: None,
                insyde_credentials: None,
            })
            .is_err()
        );

        // Unexpected PCR 4, 7, 11, or 12 event fails.
        for extra in [
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, [9; 32], &[][..]),
            (7, EV_EFI_VARIABLE_AUTHORITY, [9; 32], &[][..]),
            (11, 0x0000_0001, [9; 32], b"unexpected"),
            (12, 0x0000_0001, [9; 32], b"cmdline-override"),
        ] {
            let bad_log = build_ovmf_log(Some(extra), None);
            assert!(
                verify_firmware_preflight(&FirmwarePreflightRequest {
                    profile: FirmwareProfile::OvmfSystemdStubV1,
                    event_log: &bad_log,
                    pk_esl: &pk,
                    kek_esl: &pk,
                    db_esl: &db,
                    dbx_esl: &dbx_empty,
                    authority_esl: Some(&auth_esl),
                    loader_pe: &loader,
                    current_uki_pe: &uki,
                    observed_pcrs: None,
                    insyde_credentials: None,
                })
                .is_err()
            );
        }
    }

    #[test]
    fn ovmf_dbx_migration_mode_binds_predecessor_and_derives_successor() {
        use super::super::authenticode::test_support::{
            build_signed_pe, generate_self_signed_rsa, make_esl_list,
        };
        use std::process::Command;
        const X509_GUID_LE: [u8; 16] = [
            0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b,
            0xf0, 0x72,
        ];
        const SHA256_GUID_LE: [u8; 16] = [
            0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93,
            0x43, 0x28,
        ];
        const CERT_TYPE_PKCS7_LE: [u8; 16] = [
            0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56,
            0x65, 0xa7,
        ];

        fn enc_len(n: usize) -> Vec<u8> {
            if n < 128 {
                vec![n as u8]
            } else {
                let bytes = n.to_be_bytes();
                let first = bytes.iter().position(|&b| b != 0).unwrap();
                let mut out = vec![0x80 | (8 - first) as u8];
                out.extend_from_slice(&bytes[first..]);
                out
            }
        }
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            out.extend(enc_len(content.len()));
            out.extend_from_slice(content);
            out
        }
        fn parse_tlv(b: &[u8], i: usize) -> (u8, usize, usize, usize, usize) {
            let tag = b[i];
            let mut j = i + 1;
            let lb = b[j];
            j += 1;
            let ln = if lb & 0x80 != 0 {
                let n = (lb & 0x7f) as usize;
                let mut v = 0usize;
                for &byte in &b[j..j + n] {
                    v = (v << 8) | usize::from(byte);
                }
                j += n;
                v
            } else {
                lb as usize
            };
            (tag, i, j, ln, j + ln)
        }
        fn build_dbx_blob(key_pem: &[u8], cert_der: &[u8], data: &[u8]) -> Vec<u8> {
            // Issuer/serial full TLVs from the signer certificate.
            let (_, _, c, _, _) = parse_tlv(cert_der, 0);
            let (_, _, c, _, _) = parse_tlv(cert_der, c);
            let (_, _, _, _, vn) = parse_tlv(cert_der, c);
            let (_, ss, _, _, sn) = parse_tlv(cert_der, vn);
            let serial = &cert_der[ss..sn];
            let (_, _, _, _, an) = parse_tlv(cert_der, sn);
            let (_, ist, _, _, inx) = parse_tlv(cert_der, an);
            let issuer = &cert_der[ist..inx];
            // EFI_TIME 2026-12-17 12:00:00 UTC.
            let mut ts = [0u8; 16];
            ts[0..2].copy_from_slice(&2026u16.to_le_bytes());
            ts[2] = 12;
            ts[3] = 17;
            ts[4] = 12;
            let mut content = Vec::new();
            for unit in "dbx".encode_utf16() {
                content.extend_from_slice(&unit.to_le_bytes());
            }
            content.extend_from_slice(&EFI_IMAGE_SECURITY_GUID_LE);
            content.extend_from_slice(&DBX_APPEND_UPDATE_ATTRIBUTES.to_le_bytes());
            content.extend_from_slice(&ts);
            content.extend_from_slice(data);
            let dir = tempfile::tempdir().unwrap();
            let key_path = dir.path().join("key.pem");
            let content_path = dir.path().join("content.bin");
            let sig_path = dir.path().join("sig.bin");
            std::fs::write(&key_path, key_pem).unwrap();
            std::fs::write(&content_path, &content).unwrap();
            assert!(
                Command::new("openssl")
                    .args(["dgst", "-sha256", "-sign"])
                    .arg(&key_path)
                    .arg("-out")
                    .arg(&sig_path)
                    .arg(&content_path)
                    .status()
                    .unwrap()
                    .success()
            );
            let sig = std::fs::read(&sig_path).unwrap();
            let sha256_oid = tlv(
                0x06,
                &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            );
            let rsa_oid = tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
            );
            let null = [0x05, 0x00];
            let mut signer_info_c = tlv(0x02, &[1]);
            let mut ias = issuer.to_vec();
            ias.extend_from_slice(serial);
            signer_info_c.extend(tlv(0x30, &ias));
            let mut alg = sha256_oid.clone();
            alg.extend(null);
            signer_info_c.extend(tlv(0x30, &alg));
            let mut alg = rsa_oid;
            alg.extend(null);
            signer_info_c.extend(tlv(0x30, &alg));
            signer_info_c.extend(tlv(0x04, &sig));
            let signer_info = tlv(0x30, &signer_info_c);
            let mut sd_c = tlv(0x02, &[1]);
            let mut da = sha256_oid;
            da.extend(null);
            sd_c.extend(tlv(0x31, &tlv(0x30, &da)));
            sd_c.extend(tlv(
                0x30,
                &tlv(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
                ),
            ));
            sd_c.extend(tlv(0xa0, cert_der));
            sd_c.extend(tlv(0x31, &signer_info));
            let signed_data = tlv(0x30, &sd_c);
            let mut blob = Vec::new();
            blob.extend_from_slice(&ts);
            blob.extend_from_slice(&((8 + 16 + signed_data.len()) as u32).to_le_bytes());
            blob.extend_from_slice(&0x0200u16.to_le_bytes());
            blob.extend_from_slice(&0x0ef1u16.to_le_bytes());
            blob.extend_from_slice(&CERT_TYPE_PKCS7_LE);
            blob.extend_from_slice(&signed_data);
            blob.extend_from_slice(data);
            blob
        }

        let (key, cert) = generate_self_signed_rsa("Omafaze-KEK", 2048, false);
        let (alt_key, alt_cert) = generate_self_signed_rsa("Omafaze-AltKEK", 2048, false);
        let raw_loader = synthetic_uki(&[(b".text", b"systemd-boot")]);
        let raw_uki = synthetic_uki(&[(b".linux", b"kernel"), (b".initrd", b"initrd")]);
        let loader = build_signed_pe(&raw_loader, &key, &cert, &[]);
        let uki = build_signed_pe(&raw_uki, &key, &cert, &[]);
        let pk = make_esl_list(&X509_GUID_LE, &[&cert]);
        let kek = make_esl_list(&X509_GUID_LE, &[&cert]);
        let auth_esl = make_esl_list(&X509_GUID_LE, &[&cert]);
        let db = make_esl_list(&X509_GUID_LE, &[&cert]);
        let loader_auth = pe_authenticode_sha256(&loader).unwrap();
        let uki_auth = pe_authenticode_sha256(&uki).unwrap();
        let matched_entry = ovmf_verified_baseline(&pk, &kek, &db, &[], &auth_esl, &loader, &uki)
            .unwrap()
            .loader_authority;

        let build_log = |dbx_bytes: &[u8]| {
            let mut log = Vec::new();
            log.extend_from_slice(&0u32.to_le_bytes());
            log.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
            log.extend_from_slice(&[0u8; 20]);
            let mut spec = Vec::new();
            spec.extend_from_slice(b"Spec ID Event03\0");
            spec.extend_from_slice(&0u32.to_le_bytes());
            spec.extend_from_slice(&[2, 0, 2, 1]);
            spec.extend_from_slice(&1u32.to_le_bytes());
            spec.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
            spec.extend_from_slice(&32u16.to_le_bytes());
            spec.push(0);
            log.extend_from_slice(&(spec.len() as u32).to_le_bytes());
            log.extend_from_slice(&spec);
            let push = |buf: &mut Vec<u8>, pcr: u32, kind: u32, digest: Hash, ev_data: &[u8]| {
                buf.extend_from_slice(&pcr.to_le_bytes());
                buf.extend_from_slice(&kind.to_le_bytes());
                buf.extend_from_slice(&1u32.to_le_bytes());
                buf.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
                buf.extend_from_slice(&digest);
                buf.extend_from_slice(&(ev_data.len() as u32).to_le_bytes());
                buf.extend_from_slice(ev_data);
            };
            let sep_digest: Hash = Sha256::digest([0u8; 4]).into();
            for (guid, name, val) in [
                (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8][..]),
                (&EFI_GLOBAL_GUID_LE, "PK", &pk[..]),
                (&EFI_GLOBAL_GUID_LE, "KEK", &kek[..]),
                (&EFI_IMAGE_SECURITY_GUID_LE, "db", &db[..]),
                (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", dbx_bytes),
            ] {
                let d = efi_variable_event_bytes(guid, name, val);
                push(
                    &mut log,
                    7,
                    EV_EFI_VARIABLE_DRIVER_CONFIG,
                    Sha256::digest(&d).into(),
                    &d,
                );
            }
            push(&mut log, 7, EV_SEPARATOR, sep_digest, &[0u8; 4]);
            let auth_data =
                efi_variable_event_bytes(&EFI_IMAGE_SECURITY_GUID_LE, "db", &matched_entry);
            push(
                &mut log,
                7,
                EV_EFI_VARIABLE_AUTHORITY,
                Sha256::digest(&auth_data).into(),
                &auth_data,
            );
            push(
                &mut log,
                4,
                EV_EFI_ACTION,
                Sha256::digest(OVMF_BOOT_OPTION_ACTION).into(),
                OVMF_BOOT_OPTION_ACTION,
            );
            push(&mut log, 4, EV_SEPARATOR, sep_digest, &[0u8; 4]);
            push(
                &mut log,
                4,
                EV_EFI_BOOT_SERVICES_APPLICATION,
                loader_auth,
                &[],
            );
            push(&mut log, 4, EV_EFI_BOOT_SERVICES_APPLICATION, uki_auth, &[]);
            log
        };

        // Absent predecessor dbx: authenticated append creates the
        // successor database; the predecessor log verifies ordinarily.
        let payload = make_esl_list(&SHA256_GUID_LE, &[&[7u8; 32]]);
        let blob = build_dbx_blob(&key, &cert, &payload);
        let empty_log = build_log(&[]);
        let pre = verify_ovmf_dbx_migration_preflight(
            &empty_log,
            &pk,
            &kek,
            &db,
            &auth_esl,
            &loader,
            &uki,
            None,
            None,
            &[],
            &blob,
        )
        .unwrap();
        assert_eq!(pre.migration.effective_dbx_esl, payload);
        let target = ovmf_verified_baseline(
            &pk,
            &kek,
            &db,
            &pre.migration.effective_dbx_esl,
            &auth_esl,
            &loader,
            &uki,
        )
        .unwrap();
        assert_ne!(target.pcr7, pre.predecessor_pcr7);
        assert_eq!(target.pre_uki_pcr4, pre.predecessor_pre_uki_pcr4);

        // Ordinary mode still rejects the future dbx against the
        // predecessor log (strict 1793 check preserved).
        assert!(
            verify_firmware_preflight(&FirmwarePreflightRequest {
                profile: FirmwareProfile::OvmfSystemdStubV1,
                event_log: &empty_log,
                pk_esl: &pk,
                kek_esl: &kek,
                db_esl: &db,
                dbx_esl: &payload,
                authority_esl: Some(&auth_esl),
                loader_pe: &loader,
                current_uki_pe: &uki,
                observed_pcrs: None,
                insyde_credentials: None,
            })
            .is_err()
        );

        // Tampered update data, wrong KEK signer, and raw (unauthenticated)
        // ESL overrides are all refused in migration mode.
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(verify_ovmf_dbx_migration(&kek, &[], &tampered).is_err());
        let wrong_signer = build_dbx_blob(&alt_key, &alt_cert, &payload);
        assert!(verify_ovmf_dbx_migration(&kek, &[], &wrong_signer).is_err());
        assert!(verify_ovmf_dbx_migration(&kek, &[], &payload).is_err());

        // Populated predecessor: effective database is predecessor bytes
        // followed by authenticated update data (append semantics).
        let predecessor_dbx = make_esl_list(&SHA256_GUID_LE, &[&[3u8; 32]]);
        let populated_log = build_log(&predecessor_dbx);
        let pre2 = verify_ovmf_dbx_migration_preflight(
            &populated_log,
            &pk,
            &kek,
            &db,
            &auth_esl,
            &loader,
            &uki,
            None,
            None,
            &predecessor_dbx,
            &blob,
        )
        .unwrap();
        let mut expected_effective = predecessor_dbx.clone();
        expected_effective.extend_from_slice(&payload);
        assert_eq!(pre2.migration.effective_dbx_esl, expected_effective);
        assert!(verify_ovmf_dbx_migration(&kek, &payload, &blob).is_err());

        // Revoked candidate or loader in the successor refuses target
        // baseline derivation; a signer revoked in the predecessor dbx
        // refuses update verification.
        let revoking_uki = make_esl_list(&SHA256_GUID_LE, &[&uki_auth]);
        let blob_revoke_uki = build_dbx_blob(&key, &cert, &revoking_uki);
        let mig_revoke = verify_ovmf_dbx_migration(&kek, &[], &blob_revoke_uki).unwrap();
        assert!(
            ovmf_verified_baseline(
                &pk,
                &kek,
                &db,
                &mig_revoke.effective_dbx_esl,
                &auth_esl,
                &loader,
                &uki,
            )
            .is_err()
        );
        let revoking_loader = make_esl_list(&SHA256_GUID_LE, &[&loader_auth]);
        let blob_revoke_loader = build_dbx_blob(&key, &cert, &revoking_loader);
        let mig_revoke_loader = verify_ovmf_dbx_migration(&kek, &[], &blob_revoke_loader).unwrap();
        assert!(
            ovmf_verified_baseline(
                &pk,
                &kek,
                &db,
                &mig_revoke_loader.effective_dbx_esl,
                &auth_esl,
                &loader,
                &uki,
            )
            .is_err()
        );
        let signer_revoking_dbx = make_esl_list(&X509_GUID_LE, &[&cert]);
        assert!(verify_ovmf_dbx_migration(&kek, &signer_revoking_dbx, &blob).is_err());
    }

    #[test]
    fn ovmf_pcr7_and_prospective_tuple_are_deterministic_and_fail_closed() {
        use super::super::authenticode::test_support::{
            build_signed_pe, generate_self_signed_rsa, make_esl_list,
        };
        const X509_GUID_LE: [u8; 16] = [
            0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b,
            0xf0, 0x72,
        ];

        let (loader_key, loader_cert) = generate_self_signed_rsa("Loader-Auth", 2048, false);
        let (uki_key, uki_cert) = generate_self_signed_rsa("UKI-Auth", 2048, false);
        let raw_loader = synthetic_uki(&[(b".text", b"systemd-boot")]);
        let raw_uki = synthetic_uki(&[
            (b".linux", b"kernel"),
            (b".osrel", b"ID=omafaze"),
            (b".cmdline", b"quiet"),
            (b".initrd", b"initrd"),
        ]);
        let loader = build_signed_pe(&raw_loader, &loader_key, &loader_cert, &[]);
        let uki = build_signed_pe(&raw_uki, &uki_key, &uki_cert, &[]);

        // Unsigned UKIs must fail prospective tuple calculation.
        assert!(prospective_uki_tuple([0u8; 32], [0u8; 32], [0u8; 32], &raw_uki).is_err());
        assert!(ovmf_pre_uki_pcr4(&raw_loader).is_err());

        // Missing .linux must fail uki_pcr11_sha256.
        assert!(uki_pcr11_sha256(&raw_loader).is_err());

        // Dual distinct db authorities (loader cert A, UKI cert B) both verified and measured.
        let pk = make_esl_list(&X509_GUID_LE, &[&loader_cert]);
        let db = make_esl_list(&X509_GUID_LE, &[&loader_cert, &uki_cert]);
        let (pre4, pcr7) =
            ovmf_verified_pre_uki_and_pcr7(&pk, &pk, &db, &[], &db, &loader, &uki).unwrap();
        let tuple = prospective_uki_tuple(pre4, pcr7, [0; 32], &uki).unwrap();
        assert_eq!(tuple.values[0], prospective_pcr4(pre4, &uki).unwrap());
        assert_eq!(tuple.values[1], pcr7);
        assert_eq!(tuple.values[2], uki_pcr11_sha256(&uki).unwrap());
        assert_eq!(tuple.values[3], [0; 32]);

        // PCR 7 measures the owner GUID along with the certificate. An
        // authority list cannot substitute a different owner for the same DER.
        let mut wrong_owner = db.clone();
        wrong_owner[28] ^= 1;
        assert!(ovmf_verified_baseline(&pk, &pk, &db, &[], &wrong_owner, &loader, &uki).is_err());
        let mut unknown_authority = db.clone();
        unknown_authority.extend_from_slice(&make_esl_list(&[0; 16], &[&loader_cert]));
        assert!(
            ovmf_verified_baseline(&pk, &pk, &db, &[], &unknown_authority, &loader, &uki).is_err()
        );

        // Modifying a signed UKI byte breaks embedded Authenticode verification.
        let mut modified = uki.clone();
        modified[0x250] ^= 1;
        assert!(prospective_uki_tuple(pre4, pcr7, [0; 32], &modified).is_err());

        // Trailing overlay after WIN_CERTIFICATE is rejected.
        let mut with_overlay = uki.clone();
        with_overlay.extend_from_slice(b"OVERLAY!");
        assert!(pe_authenticode_sha256(&with_overlay).is_err());

        // Non-contiguous section gaps are rejected.
        let mut gapped = raw_uki.clone();
        let sec0_raw_off = 0x84 + 20 + 240 + 20;
        let orig_off =
            u32::from_le_bytes(gapped[sec0_raw_off..sec0_raw_off + 4].try_into().unwrap());
        gapped[sec0_raw_off..sec0_raw_off + 4].copy_from_slice(&(orig_off + 0x200).to_le_bytes());
        assert!(pe_authenticode_sha256(&gapped).is_err());

        // Dirty trailing non-NUL bytes in PE section name are rejected.
        let mut dirty_name = raw_uki;
        dirty_name[0x84 + 20 + 240 + 7] = b'X';
        assert!(PeImage::parse(&dirty_name).is_err());
    }

    #[test]
    fn zstd_initrd_and_missing_trailer_parity_enforced() {
        let microcode = build_newc_cpio(&[
            ("kernel", 0o040755, &[]),
            ("kernel/x86", 0o040755, &[]),
            ("kernel/x86/microcode", 0o040755, &[]),
            ("kernel/x86/microcode/GenuineIntel.bin", 0o100644, b"ucode"),
        ]);
        let enrollment = build_newc_cpio(&[
            ("etc", 0o040755, &[]),
            ("etc/omafaze-disk", 0o040700, &[]),
            ("etc/omafaze-disk/enrollment", 0o040700, &[]),
            (
                "etc/omafaze-disk/enrollment/enrollment.json",
                0o100600,
                b"{}",
            ),
            ("etc/omafaze-disk/enrollment/signer.pub", 0o100600, b"pub"),
            ("etc/omafaze-disk/enrollment/sealed.pub", 0o100600, b"spub"),
            (
                "etc/omafaze-disk/enrollment/sealed.priv",
                0o100600,
                b"spriv",
            ),
        ]);
        let compressed = zstd::stream::encode_all(&enrollment[..], 3).unwrap();
        let mut combined = microcode.clone();
        combined.extend_from_slice(&compressed);

        let uki = synthetic_uki(&[(b".linux", b"kernel"), (b".initrd", &combined)]);
        let extracted = extract_candidate_enrollment(&uki).unwrap();
        assert_eq!(extracted.enrollment_json, b"{}");
        assert_eq!(extracted.sealed_priv, b"spriv");

        // Identical enrollment duplicated across compressed main initrd
        // (install-hook copy) + appended uncompressed segment (sync
        // append) fails closed, even though the copies are byte-identical:
        // canonical-path ambiguity must never be resolved by first/last.
        let mut appended_duplicate = microcode.clone();
        appended_duplicate.extend_from_slice(&compressed);
        appended_duplicate.extend_from_slice(&enrollment);
        assert!(
            extract_candidate_enrollment(&synthetic_uki(&[
                (b".linux", b"kernel"),
                (b".initrd", &appended_duplicate)
            ]))
            .is_err(),
            "appended duplicate enrollment segment must be rejected"
        );

        // Duplicate enrollment entry hidden across uncompressed microcode + compressed main initrd fails.
        let spoof_early = build_newc_cpio(&[
            ("etc", 0o040755, &[]),
            ("etc/omafaze-disk", 0o040700, &[]),
            ("etc/omafaze-disk/enrollment", 0o040700, &[]),
            (
                "etc/omafaze-disk/enrollment/enrollment.json",
                0o100600,
                b"{\"spoof\":1}",
            ),
        ]);
        let mut duplicate = spoof_early.clone();
        duplicate.extend_from_slice(&compressed);
        assert!(
            extract_candidate_enrollment(&synthetic_uki(&[
                (b".linux", b"kernel"),
                (b".initrd", &duplicate)
            ]))
            .is_err()
        );

        // Symlink shadowing etc/omafaze-disk inside zstd initramfs fails.
        let symlink_cpio = build_newc_cpio(&[
            ("etc", 0o040755, &[]),
            ("etc/omafaze-disk", 0o120777, b"/tmp/evil"),
        ]);
        let mut sym_initrd = microcode.clone();
        sym_initrd.extend_from_slice(&zstd::stream::encode_all(&symlink_cpio[..], 3).unwrap());
        assert!(
            extract_candidate_enrollment(&synthetic_uki(&[
                (b".linux", b"kernel"),
                (b".initrd", &sym_initrd)
            ]))
            .is_err()
        );

        // bsdtar/mkinitcpio writes nlink=0 for non-hardlinked files; hardlinks have nlink>=2.
        let bsdtar_cpio = build_newc_cpio_nlinks(&[
            ("etc", 0o040755, 0, &[]),
            ("etc/omafaze-disk", 0o040700, 0, &[]),
            ("etc/omafaze-disk/enrollment", 0o040700, 0, &[]),
            (
                "etc/omafaze-disk/enrollment/enrollment.json",
                0o100600,
                0,
                b"{}",
            ),
            (
                "etc/omafaze-disk/enrollment/signer.pub",
                0o100600,
                0,
                b"pub",
            ),
            (
                "etc/omafaze-disk/enrollment/sealed.pub",
                0o100600,
                0,
                b"spub",
            ),
            (
                "etc/omafaze-disk/enrollment/sealed.priv",
                0o100600,
                0,
                b"spriv",
            ),
        ]);
        let mut bsdtar_initrd = microcode.clone();
        bsdtar_initrd.extend_from_slice(&zstd::stream::encode_all(&bsdtar_cpio[..], 3).unwrap());
        let extracted_bsdtar = extract_candidate_enrollment(&synthetic_uki(&[
            (b".linux", b"kernel"),
            (b".initrd", &bsdtar_initrd),
        ]))
        .unwrap();
        assert_eq!(extracted_bsdtar.enrollment_json, b"{}");

        let hardlink_cpio = build_newc_cpio_nlinks(&[
            ("etc", 0o040755, 0, &[]),
            ("etc/omafaze-disk", 0o040700, 0, &[]),
            ("etc/omafaze-disk/enrollment", 0o040700, 0, &[]),
            (
                "etc/omafaze-disk/enrollment/enrollment.json",
                0o100600,
                2,
                b"{}",
            ),
            (
                "etc/omafaze-disk/enrollment/signer.pub",
                0o100600,
                1,
                b"pub",
            ),
            (
                "etc/omafaze-disk/enrollment/sealed.pub",
                0o100600,
                1,
                b"spub",
            ),
            (
                "etc/omafaze-disk/enrollment/sealed.priv",
                0o100600,
                1,
                b"spriv",
            ),
        ]);
        let mut hardlink_initrd = microcode.clone();
        hardlink_initrd
            .extend_from_slice(&zstd::stream::encode_all(&hardlink_cpio[..], 3).unwrap());
        assert!(
            extract_candidate_enrollment(&synthetic_uki(&[
                (b".linux", b"kernel"),
                (b".initrd", &hardlink_initrd),
            ]))
            .is_err()
        );

        // Missing TRAILER!!! inside cpio segment fails closed (Linux unpack_to_rootfs parity).
        let no_trailer = &enrollment[..enrollment
            .windows(10)
            .position(|w| w == b"TRAILER!!!")
            .unwrap()
            - 110];
        let no_trailer_zstd = zstd::stream::encode_all(no_trailer, 3).unwrap();
        let mut missing_trailer = microcode.clone();
        missing_trailer.extend_from_slice(&no_trailer_zstd);
        assert!(
            extract_candidate_enrollment(&synthetic_uki(&[
                (b".linux", b"kernel"),
                (b".initrd", &missing_trailer)
            ]))
            .is_err()
        );

        // Multi-segment trailing cpio after zstd frame (with NUL padding) and .ucode spoofing checks.
        let mut padded_two_frame = microcode.clone();
        padded_two_frame.extend_from_slice(&compressed);
        padded_two_frame.extend_from_slice(&[0u8; 3]);
        padded_two_frame.extend_from_slice(&zstd::stream::encode_all(&spoof_early[..], 3).unwrap());
        assert!(
            extract_candidate_enrollment(&synthetic_uki(&[
                (b".linux", b"kernel"),
                (b".initrd", &padded_two_frame)
            ]))
            .is_err()
        );

        let ucode_spoof = spoof_early;
        assert!(
            extract_candidate_enrollment(&synthetic_uki(&[
                (b".linux", b"kernel"),
                (b".ucode", &ucode_spoof),
                (b".initrd", &compressed),
            ]))
            .is_err()
        );

        let with_cmd = synthetic_uki(&[
            (b".linux", b"kernel"),
            (b".cmdline", b"omafaze.unlock=1 rw\0"),
            (b".initrd", &combined),
        ]);
        assert_eq!(
            extract_uki_cmdline(&with_cmd).unwrap(),
            "omafaze.unlock=1 rw"
        );
        assert!(extract_uki_cmdline(&uki).is_err());
    }

    #[test]
    fn ovmf_preflight_parses_dual_bank_captured_event_layout_and_systemd_stub_pcr11() {
        use super::super::authenticode::test_support::{
            build_signed_pe, generate_self_signed_rsa, make_esl_list,
        };
        const X509_GUID_LE: [u8; 16] = [
            0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b,
            0xf0, 0x72,
        ];
        let (key, cert) = generate_self_signed_rsa("Omafaze-OVMF-DualBank", 2048, false);
        let loader = build_signed_pe(&synthetic_uki(&[(b".text", b"sdboot")]), &key, &cert, &[]);
        let uki = build_signed_pe(
            &synthetic_uki(&[(b".linux", b"k73"), (b".initrd", b"initrd73")]),
            &key,
            &cert,
            &[],
        );
        let pk = make_esl_list(&X509_GUID_LE, &[&cert]);
        let db = make_esl_list(&X509_GUID_LE, &[&cert]);
        let matched = ovmf_verified_baseline(&pk, &pk, &db, &[], &db, &loader, &uki)
            .unwrap()
            .loader_authority;
        let loader_auth = pe_authenticode_sha256(&loader).unwrap();
        let uki_auth = pe_authenticode_sha256(&uki).unwrap();
        let sep_digest: Hash = Sha256::digest([0u8; 4]).into();

        // Construct a dual-bank (SHA-1 + SHA-256) OVMF TCG_PCR_EVENT2 stream matching real QEMU OVMF.
        let mut log = Vec::new();
        log.extend_from_slice(&0u32.to_le_bytes());
        log.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
        log.extend_from_slice(&[0u8; 20]);
        let mut spec = Vec::new();
        spec.extend_from_slice(b"Spec ID Event03\0");
        spec.extend_from_slice(&0u32.to_le_bytes());
        spec.extend_from_slice(&[2, 0, 2, 1]);
        spec.extend_from_slice(&2u32.to_le_bytes());
        spec.extend_from_slice(&0x0004u16.to_le_bytes()); // SHA-1
        spec.extend_from_slice(&20u16.to_le_bytes());
        spec.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes()); // SHA-256
        spec.extend_from_slice(&32u16.to_le_bytes());
        spec.push(0);
        log.extend_from_slice(&(spec.len() as u32).to_le_bytes());
        log.extend_from_slice(&spec);

        let push_dual = |buf: &mut Vec<u8>, pcr: u32, kind: u32, digest: Hash, ev_data: &[u8]| {
            buf.extend_from_slice(&pcr.to_le_bytes());
            buf.extend_from_slice(&kind.to_le_bytes());
            buf.extend_from_slice(&2u32.to_le_bytes());
            buf.extend_from_slice(&0x0004u16.to_le_bytes());
            buf.extend_from_slice(&[0x11u8; 20]);
            buf.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
            buf.extend_from_slice(&digest);
            buf.extend_from_slice(&(ev_data.len() as u32).to_le_bytes());
            buf.extend_from_slice(ev_data);
        };

        push_dual(
            &mut log,
            0,
            0x0000_0008,
            Sha256::digest(b"OVMF").into(),
            b"OVMF",
        );
        for (guid, name, val) in [
            (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8][..]),
            (&EFI_GLOBAL_GUID_LE, "PK", &pk[..]),
            (&EFI_GLOBAL_GUID_LE, "KEK", &pk[..]),
            (&EFI_IMAGE_SECURITY_GUID_LE, "db", &db[..]),
            (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", &[][..]),
        ] {
            let d = efi_variable_event_bytes(guid, name, val);
            push_dual(
                &mut log,
                7,
                EV_EFI_VARIABLE_DRIVER_CONFIG,
                Sha256::digest(&d).into(),
                &d,
            );
        }
        push_dual(&mut log, 7, EV_SEPARATOR, sep_digest, &[0u8; 4]);
        push_dual(
            &mut log,
            4,
            EV_EFI_ACTION,
            Sha256::digest(OVMF_BOOT_OPTION_ACTION).into(),
            OVMF_BOOT_OPTION_ACTION,
        );
        push_dual(&mut log, 4, EV_SEPARATOR, sep_digest, &[0u8; 4]);
        let auth_ev = efi_variable_event_bytes(&EFI_IMAGE_SECURITY_GUID_LE, "db", &matched);
        push_dual(
            &mut log,
            7,
            EV_EFI_VARIABLE_AUTHORITY,
            Sha256::digest(&auth_ev).into(),
            &auth_ev,
        );
        push_dual(
            &mut log,
            4,
            EV_EFI_BOOT_SERVICES_APPLICATION,
            loader_auth,
            b"loader",
        );
        push_dual(
            &mut log,
            4,
            EV_EFI_BOOT_SERVICES_APPLICATION,
            uki_auth,
            b"uki",
        );
        // Interleaved systemd-stub PCR 11 section measurement sequence (EV_IPL = 0x0000_000d)
        let (pcr11_events, expected_pcr11) =
            PeImage::parse(&uki).unwrap().uki_pcr11_sequence().unwrap();
        for ev_digest in pcr11_events {
            push_dual(
                &mut log,
                11,
                0x0000_000d,
                ev_digest,
                b".\0l\0i\0n\0u\0x\0\0\0",
            );
        }

        let preflight = verify_firmware_preflight(&FirmwarePreflightRequest {
            profile: FirmwareProfile::OvmfSystemdStubV1,
            event_log: &log,
            pk_esl: &pk,
            kek_esl: &pk,
            db_esl: &db,
            dbx_esl: &[],
            authority_esl: Some(&db),
            loader_pe: &loader,
            current_uki_pe: &uki,
            observed_pcrs: None,
            insyde_credentials: None,
        })
        .unwrap();
        assert_eq!(preflight.current_pcr11, expected_pcr11);
        assert_eq!(
            preflight.observed_pcr4,
            prospective_pcr4(preflight.pre_uki_pcr4, &uki).unwrap()
        );
    }

    #[test]
    fn normal_root_cmdline_policy_is_exact() {
        let ok = "root=/dev/mapper/omafaze-root rootflags=subvol=@ rw omafaze.unlock=1 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555";
        assert!(validate_normal_root_cmdline(ok).is_ok());
        let ok2 = "root=x rootflags=rw,subvol=/@ omafaze.unlock=1 omafaze.esp=PARTUUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        assert!(validate_normal_root_cmdline(ok2).is_ok());
        for bad in [
            "root=x rootflags=subvol=@ omafaze.unlock=0",
            // Missing / duplicate / malformed omafaze.esp selectors.
            "root=x rootflags=subvol=@ omafaze.unlock=1",
            "root=x rootflags=subvol=@ omafaze.unlock=1 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555",
            "root=x rootflags=subvol=@ omafaze.unlock=1 omafaze.esp=/dev/vda1",
            "root=x rootflags=subvol=@ omafaze.unlock=1 omafaze.esp=PARTUUID=not-a-uuid",
            "root=x rootflags=subvol=@ omafaze.unlock=1 omafaze.esp=UUID=11111111-2222-3333-4444-555555555555",
            "root=x rootflags=subvol=@",
            "root=x rootflags=subvol=@ omafaze.unlock=1 omafaze.unlock=1",
            "root=x rootflags=subvol=@,subvol=/data omafaze.unlock=1",
            "root=x rootflags=subvol=/data omafaze.unlock=1",
            "root=x rootflags=subvol=@ subvol=@ omafaze.unlock=1",
            "root=x subvol=@ omafaze.unlock=1",
            "root=x rootflags=subvol=@ rootflags=rw omafaze.unlock=1",
            "root=x rootflags=subvol=@,omarchy.restore=1 omafaze.unlock=1",
            "root=x rootflags=\"subvol=/data\" rootflags=subvol=@ omafaze.unlock=1",
            "root=x rootflags=subvol=@ subvolid=5 omafaze.unlock=1",
            "root=x rootflags=subvol=@,subvolid=5 omafaze.unlock=1",
            "root=x rootflags=subvol=@/.snapshots/1/snapshot omafaze.unlock=1",
            "root=x rootflags=subvol=@ omarchy.restore=1 omafaze.unlock=1",
            "root=x rootflags=comment=/.snapshots/1 omafaze.unlock=1",
        ] {
            assert!(
                validate_normal_root_cmdline(bad).is_err(),
                "accepted: {bad}"
            );
        }

        // Historical-revocation variant: missing esp tolerated
        // (pre-contract committed candidate) but every other
        // check -- including esp format when present -- still applies.
        let historical_ok = "root=/dev/mapper/omafaze-root rootflags=subvol=@ rw omafaze.unlock=1";
        assert!(validate_normal_root_cmdline(historical_ok).is_err());
        assert!(validate_historical_root_cmdline(historical_ok).is_ok());
        assert!(validate_historical_root_cmdline(ok).is_ok());
        for bad in [
            "root=x rootflags=subvol=@ omafaze.unlock=1 omafaze.esp=/dev/vda1",
            "root=x rootflags=subvol=@ omafaze.unlock=1 omafaze.esp=PARTUUID=not-a-uuid",
            "root=x rootflags=subvol=@ omafaze.unlock=1 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555",
            "root=x rootflags=subvol=@/.snapshots/1/snapshot omafaze.unlock=1",
            "root=x rootflags=subvol=@ omafaze.unlock=0",
            "root=x rootflags=subvol=@ subvolid=5 omafaze.unlock=1",
        ] {
            assert!(
                validate_historical_root_cmdline(bad).is_err(),
                "historical accepted: {bad}"
            );
        }
    }

    fn insyde_test_log(events: &[(u32, u32, Hash, &[u8])]) -> Vec<u8> {
        let mut log = Vec::new();
        log.extend_from_slice(&0u32.to_le_bytes());
        log.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
        log.extend_from_slice(&[0u8; 20]);
        let mut spec = Vec::new();
        spec.extend_from_slice(b"Spec ID Event03\0");
        spec.extend_from_slice(&0u32.to_le_bytes());
        spec.extend_from_slice(&[2, 0, 2, 1]);
        spec.extend_from_slice(&1u32.to_le_bytes());
        spec.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
        spec.extend_from_slice(&32u16.to_le_bytes());
        spec.push(0);
        log.extend_from_slice(&(spec.len() as u32).to_le_bytes());
        log.extend_from_slice(&spec);
        for &(pcr, kind, digest, data) in events {
            log.extend_from_slice(&pcr.to_le_bytes());
            log.extend_from_slice(&kind.to_le_bytes());
            log.extend_from_slice(&1u32.to_le_bytes());
            log.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
            log.extend_from_slice(&digest);
            log.extend_from_slice(&(data.len() as u32).to_le_bytes());
            log.extend_from_slice(data);
        }
        log
    }

    #[test]
    fn insyde_prospective_tuple_and_preflight_match_calibrated_model() {
        use super::super::authenticode::test_support::{
            build_signed_pe, generate_self_signed_rsa, make_esl_list,
        };
        const X509_GUID_LE: [u8; 16] = [
            0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b,
            0xf0, 0x72,
        ];
        let (key, cert) = generate_self_signed_rsa("Insyde-Calibration", 2048, false);
        let raw_uki = synthetic_uki(&[
            (b".osrel", b"ID=testos\n"),
            (b".cmdline", b"root=/dev/mapper/root rw"),
            (b".linux", b"kernel-bytes"),
            (b".initrd", b"initrd-bytes"),
        ]);
        let uki = build_signed_pe(&raw_uki, &key, &cert, &[]);
        let db = make_esl_list(&X509_GUID_LE, &[&cert]);
        let auth_esl = make_esl_list(&X509_GUID_LE, &[&cert]);
        let dbx_empty: Vec<u8> = Vec::new();
        let uki_auth = pe_authenticode_sha256(&uki).unwrap();
        let loader_auth: Hash = Sha256::digest(b"loader-image").into();
        let old_auth: Hash = Sha256::digest(b"old-image").into();
        let p7a: Hash = Sha256::digest(b"p7a").into();
        let p7b: Hash = Sha256::digest(b"p7b").into();
        // Loader's own authority event, logged before the first BSA
        // on the calibration host; retained by the calibrated model.
        let p7_loader_auth: Hash = Sha256::digest(b"loader-authority").into();

        // Type #1 pre-boot log (firmware order): PCR7 loader
        // authority event, PCR4 loader BSA, PCR7 configuration
        // events, PCR4 old-image BSA, one PCR12 cmdline event.
        let pre_log = insyde_test_log(&[
            (7, EV_EFI_VARIABLE_AUTHORITY, p7_loader_auth, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, loader_auth, &[]),
            (7, EV_EFI_VARIABLE_DRIVER_CONFIG, p7a, &[]),
            (7, EV_EFI_VARIABLE_DRIVER_CONFIG, p7b, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, old_auth, &[]),
            (12, EV_IPL, Sha256::digest(b"old-cmdline").into(), &[]),
        ]);
        let credentials: Vec<(String, Vec<u8>)> = vec![
            (
                "b-second.cred".to_owned(),
                b"second-credential-bytes".to_vec(),
            ),
            ("a-first.cred".to_owned(), b"first!".to_vec()),
        ];
        let baseline =
            insyde_verified_baseline(&pre_log, &uki, &db, &dbx_empty, &auth_esl, &credentials)
                .unwrap();
        let tuple = insyde_prospective_uki_tuple(&baseline, &uki).unwrap();

        // PCR 4: prefix (loader BSA) extended with candidate Authenticode.
        let want4 = sha256_extend(sha256_extend([0u8; 32], loader_auth), uki_auth);
        assert_eq!(tuple.values[0], want4);
        // PCR 7: replay + authority event for the matched cert entry.
        let mut event = Vec::new();
        event.extend_from_slice(&EFI_IMAGE_SECURITY_DATABASE_GUID_LE);
        event.extend_from_slice(&2u64.to_le_bytes());
        event.extend_from_slice(&(baseline.uki_authority.len() as u64).to_le_bytes());
        event.extend_from_slice(
            &"db"
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes())
                .collect::<Vec<u8>>(),
        );
        event.extend_from_slice(&baseline.uki_authority);
        let want7 = sha256_extend(
            sha256_extend(
                sha256_extend(sha256_extend([0u8; 32], p7_loader_auth), p7a),
                p7b,
            ),
            Sha256::digest(&event).into(),
        );
        assert_eq!(tuple.values[1], want7);
        assert_eq!(baseline.pcr7, want7);
        // PCR 11: stub section sequence.
        assert_eq!(tuple.values[2], uki_pcr11_sha256(&uki).unwrap());
        // PCR 12: golden credentials archive digest (cross-validated
        // against the Python pack_cpio construction in
        // scripts/test-stage1-predictor.py / probe3).
        let golden_archive_sha = [
            0x3b, 0x6d, 0xa5, 0xd0, 0x09, 0xac, 0x55, 0xa3, 0x89, 0x52, 0xa2, 0x2c, 0x62, 0x1c,
            0xca, 0x5c, 0xc2, 0x73, 0x22, 0x20, 0x63, 0x0d, 0x42, 0x71, 0xda, 0xe8, 0x67, 0x7b,
            0x6b, 0x4b, 0x68, 0x87,
        ];
        assert_eq!(
            baseline.credentials_archive_sha256,
            Some(golden_archive_sha)
        );
        assert_eq!(
            tuple.values[3],
            sha256_extend([0u8; 32], golden_archive_sha)
        );

        // Preflight over a UKI-boot log in firmware order: loader
        // authority, loader BSA, PCR7 config, candidate authority
        // event, UKI BSA, PCR11 stub events, PCR12 archive.
        let (seq11, _final11) = PeImage::parse(&uki).unwrap().uki_pcr11_sequence().unwrap();
        let authority_digest: Hash = Sha256::digest(&event).into();
        let mut uki_events: Vec<(u32, u32, Hash, &[u8])> = vec![
            (7, EV_EFI_VARIABLE_AUTHORITY, p7_loader_auth, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, loader_auth, &[]),
            (7, EV_EFI_VARIABLE_DRIVER_CONFIG, p7a, &[]),
            (7, EV_EFI_VARIABLE_DRIVER_CONFIG, p7b, &[]),
            (7, EV_EFI_VARIABLE_AUTHORITY, authority_digest, &event),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, uki_auth, &[]),
            (12, EV_IPL, golden_archive_sha, &[]),
        ];
        for d in &seq11 {
            uki_events.push((11, EV_IPL, *d, &[]));
        }
        let uki_log = insyde_test_log(&uki_events);
        let preflight = verify_firmware_preflight(&FirmwarePreflightRequest {
            profile: FirmwareProfile::InsydeSystemdStubV1,
            event_log: &uki_log,
            pk_esl: &db,
            kek_esl: &db,
            db_esl: &db,
            dbx_esl: &dbx_empty,
            authority_esl: Some(&auth_esl),
            loader_pe: &uki,
            current_uki_pe: &uki,
            observed_pcrs: None,
            insyde_credentials: Some(&credentials),
        })
        .unwrap();
        assert_eq!(preflight.observed_pcr4, want4);
        // Observed PCR 7 of the UKI boot equals the prospective value
        // when the candidate authority event is the last PCR 7 event
        // (firmware order on the calibration host).
        assert_eq!(preflight.observed_pcr7, want7);
        assert_eq!(preflight.current_pcr11, tuple.values[2]);

        // Baseline derivation from the UKI-boot log itself replaces
        // the final image's associated authority event and yields
        // the identical prospective tuple (update-time log model,
        // mirroring the Python predictor on the post-boot log).
        let baseline_from_uki_log =
            insyde_verified_baseline(&uki_log, &uki, &db, &dbx_empty, &auth_esl, &credentials)
                .unwrap();
        assert_eq!(baseline_from_uki_log.pcr7, want7);
        assert_eq!(
            insyde_prospective_uki_tuple(&baseline_from_uki_log, &uki).unwrap(),
            tuple
        );

        // Tampered PCR11 event digest is rejected against the current
        // UKI stub sequence. (The candidate authority digest is
        // always computed from the matched cert entry, never trusted
        // from logged event data; PCR 4/7 replay-vs-baseline checks
        // anchor against the caller's intent tuple in the
        // repository flow.)
        let mut bad_events = uki_events.clone();
        bad_events[7].2 = Sha256::digest(b"tampered-pcr11").into();
        let bad_log = insyde_test_log(&bad_events);
        assert!(
            verify_firmware_preflight(&FirmwarePreflightRequest {
                profile: FirmwareProfile::InsydeSystemdStubV1,
                event_log: &bad_log,
                pk_esl: &db,
                kek_esl: &db,
                db_esl: &db,
                dbx_esl: &dbx_empty,
                authority_esl: Some(&auth_esl),
                loader_pe: &uki,
                current_uki_pe: &uki,
                observed_pcrs: None,
                insyde_credentials: Some(&credentials),
            })
            .is_err()
        );
    }

    #[test]
    fn insyde_pcr7_authority_positioning() {
        use super::super::authenticode::test_support::{
            build_signed_pe, generate_self_signed_rsa, make_esl_list,
        };
        const X509_GUID_LE: [u8; 16] = [
            0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b,
            0xf0, 0x72,
        ];
        let (key, cert) = generate_self_signed_rsa("Insyde-Authority-Positioning", 2048, false);
        let raw_uki = synthetic_uki(&[
            (b".osrel", b"ID=testos\n"),
            (b".cmdline", b"root=/dev/mapper/root rw"),
            (b".linux", b"kernel-bytes"),
            (b".initrd", b"initrd-bytes"),
        ]);
        let uki = build_signed_pe(&raw_uki, &key, &cert, &[]);
        let db = make_esl_list(&X509_GUID_LE, &[&cert]);
        let auth_esl = make_esl_list(&X509_GUID_LE, &[&cert]);
        let dbx_empty: Vec<u8> = Vec::new();
        let loader_auth: Hash = Sha256::digest(b"loader-image").into();
        let stub_auth: Hash = Sha256::digest(b"stub-image").into();
        let kernel_auth: Hash = Sha256::digest(b"old-image").into();
        let p7a: Hash = Sha256::digest(b"p7a").into();
        let p7b: Hash = Sha256::digest(b"p7b").into();
        let p7_loader_auth: Hash = Sha256::digest(b"loader-authority").into();
        let p7_other_auth: Hash = Sha256::digest(b"other-signer-authority").into();

        let pre_log = insyde_test_log(&[
            (7, EV_EFI_VARIABLE_AUTHORITY, p7_loader_auth, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, loader_auth, &[]),
            (7, EV_EFI_VARIABLE_DRIVER_CONFIG, p7a, &[]),
            (7, EV_EFI_VARIABLE_DRIVER_CONFIG, p7b, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, kernel_auth, &[]),
        ]);
        let baseline =
            insyde_verified_baseline(&pre_log, &uki, &db, &dbx_empty, &auth_esl, &[]).unwrap();
        let authority_digest = insyde_authority_digest(&baseline.uki_authority);
        let want7 = sha256_extend(
            sha256_extend(
                sha256_extend(sha256_extend([0u8; 32], p7_loader_auth), p7a),
                p7b,
            ),
            authority_digest,
        );
        assert_eq!(baseline.pcr7, want7);

        // systemd-boot chain: loader auth, BSA(loader), other-signer
        // auth, BSA(stub), configs, BSA(kernel). The stub authority
        // (different signer) is excluded by position.
        let chain_log = insyde_test_log(&[
            (7, EV_EFI_VARIABLE_AUTHORITY, p7_loader_auth, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, loader_auth, &[]),
            (7, EV_EFI_VARIABLE_AUTHORITY, p7_other_auth, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, stub_auth, &[]),
            (7, EV_EFI_VARIABLE_DRIVER_CONFIG, p7a, &[]),
            (7, EV_EFI_VARIABLE_DRIVER_CONFIG, p7b, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, kernel_auth, &[]),
        ]);
        let chain_baseline =
            insyde_verified_baseline(&chain_log, &uki, &db, &dbx_empty, &auth_esl, &[]).unwrap();
        assert_eq!(chain_baseline.pcr7, want7);

        // Same-signer authority AFTER the final BSA (stub
        // self-measurement): excluded by position, candidate
        // authority appended, identical prospective PCR 7.
        let after_log = insyde_test_log(&[
            (7, EV_EFI_VARIABLE_AUTHORITY, p7_loader_auth, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, loader_auth, &[]),
            (7, EV_EFI_VARIABLE_DRIVER_CONFIG, p7a, &[]),
            (7, EV_EFI_VARIABLE_DRIVER_CONFIG, p7b, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, stub_auth, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, kernel_auth, &[]),
            (7, EV_EFI_VARIABLE_AUTHORITY, authority_digest, &[]),
        ]);
        let after_baseline =
            insyde_verified_baseline(&after_log, &uki, &db, &dbx_empty, &auth_esl, &[]).unwrap();
        assert_eq!(after_baseline.pcr7, want7);

        // Authority events on both sides of the final BSA are
        // ambiguous and must fail closed.
        let ambiguous_log = insyde_test_log(&[
            (7, EV_EFI_VARIABLE_AUTHORITY, p7_loader_auth, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, loader_auth, &[]),
            (7, EV_EFI_VARIABLE_AUTHORITY, p7_other_auth, &[]),
            (4, EV_EFI_BOOT_SERVICES_APPLICATION, kernel_auth, &[]),
            (7, EV_EFI_VARIABLE_AUTHORITY, authority_digest, &[]),
        ]);
        assert!(
            insyde_verified_baseline(&ambiguous_log, &uki, &db, &dbx_empty, &auth_esl, &[])
                .is_err()
        );
    }

    #[test]
    fn insyde_missing_sha256_authority_digest_fails_closed() {
        use super::super::authenticode::test_support::{
            build_signed_pe, generate_self_signed_rsa, make_esl_list,
        };
        const X509_GUID_LE: [u8; 16] = [
            0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b,
            0xf0, 0x72,
        ];
        let (key, cert) = generate_self_signed_rsa("Insyde-Missing-Sha256", 2048, false);
        let raw_uki = synthetic_uki(&[
            (b".osrel", b"ID=testos\n"),
            (b".cmdline", b"root=/dev/mapper/root rw"),
            (b".linux", b"kernel-bytes"),
            (b".initrd", b"initrd-bytes"),
        ]);
        let uki = build_signed_pe(&raw_uki, &key, &cert, &[]);
        let db = make_esl_list(&X509_GUID_LE, &[&cert]);
        let auth_esl = make_esl_list(&X509_GUID_LE, &[&cert]);
        let dbx_empty: Vec<u8> = Vec::new();
        let loader_auth: Hash = Sha256::digest(b"loader-image").into();

        // Log whose only authority event carries just a SHA-1
        // digest: PCR7 association would be ambiguous, so baseline
        // derivation must fail closed rather than skip the event.
        let mut log = Vec::new();
        log.extend_from_slice(&0u32.to_le_bytes());
        log.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
        log.extend_from_slice(&[0u8; 20]);
        let mut spec = Vec::new();
        spec.extend_from_slice(b"Spec ID Event03\0");
        spec.extend_from_slice(&0u32.to_le_bytes());
        spec.extend_from_slice(&[2, 0, 2, 1]);
        spec.extend_from_slice(&2u32.to_le_bytes());
        spec.extend_from_slice(&TPM_ALG_SHA1.to_le_bytes());
        spec.extend_from_slice(&20u16.to_le_bytes());
        spec.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
        spec.extend_from_slice(&32u16.to_le_bytes());
        spec.push(0);
        log.extend_from_slice(&(spec.len() as u32).to_le_bytes());
        log.extend_from_slice(&spec);
        let push = |buf: &mut Vec<u8>, pcr: u32, kind: u32, alg: u16, dig: &[u8]| {
            buf.extend_from_slice(&pcr.to_le_bytes());
            buf.extend_from_slice(&kind.to_le_bytes());
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.extend_from_slice(&alg.to_le_bytes());
            buf.extend_from_slice(dig);
            buf.extend_from_slice(&0u32.to_le_bytes());
        };
        push(
            &mut log,
            4,
            EV_EFI_BOOT_SERVICES_APPLICATION,
            TPM_ALG_SHA256,
            &loader_auth,
        );
        push(
            &mut log,
            7,
            EV_EFI_VARIABLE_AUTHORITY,
            TPM_ALG_SHA1,
            &[0xABu8; 20],
        );
        assert!(
            insyde_verified_baseline(&log, &uki, &db, &dbx_empty, &auth_esl, &[]).is_err(),
            "SHA1-only authority event must fail closed"
        );
    }
}
