//! Prospective unlock-time PCR calculation from final signed PE/UKI bytes
//! and firmware/event-log baselines. Never consumes an attempted production
//! boot observation as an approval input.

use super::authenticode::{
    EfiSignatureDatabase, VerifiedPeAuthenticode, verify_pe_against_secure_boot,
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
}

impl FirmwareProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OvmfSystemdStubV1 => "ovmf-systemd-stub-v1",
        }
    }
}

impl FromStr for FirmwareProfile {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "ovmf-systemd-stub-v1" => Ok(Self::OvmfSystemdStubV1),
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
/// - exactly one `rootflags=` token carrying exactly one subvolume
///   selector valued `@` or `/@`, and no standalone `subvol=` token
///   (existing cmdlines using only a standalone selector must migrate
///   to `rootflags=subvol=@`);
/// - no `omarchy.restore=`, `subvolid=`, or snapshot path anywhere.
///
/// Alternate parameter forms (duplicate selectors, `subvolid`, restore
/// mode) must not smuggle a snapshot or foreign root past admission.
pub fn validate_normal_root_cmdline(cmdline: &str) -> Result<()> {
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
    let mut rootflags_count = 0usize;
    let mut subvol_selectors: Vec<&str> = Vec::new();
    for token in cmdline.split_whitespace() {
        if token == "omafaze.unlock=1" {
            unlock_count += 1;
        } else if token.starts_with("omafaze.unlock=") {
            anyhow::bail!("Candidate cmdline must set omafaze.unlock=1 exactly once");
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwarePreflightResult {
    pub profile: FirmwareProfile,
    pub pre_uki_pcr4: Hash,
    pub observed_pcr4: Hash,
    pub observed_pcr7: Hash,
    pub current_pcr11: Hash,
}

/// Strictly verify a real TCG2 `binary_bios_measurements` log against an
/// explicit firmware/loader/stub profile, Secure Boot `PK`/`KEK`/`db`/`dbx`,
/// exact authority events, and optional live TPM PCRs 4/7/11/12.
pub fn verify_firmware_preflight(
    req: &FirmwarePreflightRequest<'_>,
) -> Result<FirmwarePreflightResult> {
    match req.profile {
        FirmwareProfile::OvmfSystemdStubV1 => {}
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
            12 => anyhow::bail!("Unexpected PCR 12 extension in self-contained UKI profile"),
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
                && live.values[3] == [0; 32],
            "Live TPM PCR tuple diverges from preflight event log baseline"
        );
    }

    Ok(FirmwarePreflightResult {
        profile: req.profile,
        pre_uki_pcr4,
        observed_pcr4: pcr4,
        observed_pcr7: pcr7,
        current_pcr11,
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
                })
                .is_err()
            );
        }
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
        let ok = "root=/dev/mapper/omafaze-root rootflags=subvol=@ rw omafaze.unlock=1 omafaze.esp=/dev/vda1";
        assert!(validate_normal_root_cmdline(ok).is_ok());
        let ok2 = "root=x rootflags=rw,subvol=/@ omafaze.unlock=1";
        assert!(validate_normal_root_cmdline(ok2).is_ok());
        for bad in [
            "root=x rootflags=subvol=@ omafaze.unlock=0",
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
    }
}
