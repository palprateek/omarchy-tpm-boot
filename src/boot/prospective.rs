//! Prospective unlock-time PCR calculation from final signed PE/UKI bytes
//! and firmware/event-log baselines. Never consumes an attempted production
//! boot observation as an approval input.

use crate::policy::{Hash, tuple::UkiTuple};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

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
const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;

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
        let min_opt_size = 112usize
            .checked_add(num_rva_and_sizes * 8)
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
        let section_table_end = section_table_offset + section_count * 40;
        ensure!(
            size_of_headers >= section_table_end && size_of_headers <= bytes.len(),
            "Invalid PE SizeOfHeaders"
        );

        if cert_va == 0 {
            ensure!(cert_size == 0, "Non-zero certificate size at zero offset");
        } else {
            let cert_end = cert_va
                .checked_add(cert_size)
                .context("Certificate table overflow")?;
            ensure!(
                cert_va >= size_of_headers && cert_end <= bytes.len(),
                "Certificate table out of bounds"
            );
        }

        let cert_start = if cert_va == 0 { bytes.len() } else { cert_va };
        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let entry = slice_at(bytes, section_table_offset + index * 40, 40)?;
            let raw_name = &entry[..8];
            let name_len = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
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
                section.raw_offset >= cursor,
                "Overlapping PE section raw ranges"
            );
            hash.update(slice_at(self.bytes, section.raw_offset, section.raw_size)?);
            cursor = section.raw_offset + section.raw_size;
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
        let _ = self.cert_size;
        Ok(hash.finalize().into())
    }

    fn uki_pcr11(&self) -> Result<Hash> {
        let mut seen = BTreeSet::new();
        for section in &self.sections {
            ensure!(
                section.name != b".pcrsig",
                "Signed UKI must not embed .pcrsig"
            );
            if UNIFIED_SECTIONS.contains(&section.name) {
                ensure!(
                    seen.insert(section.name),
                    "Duplicate or multi-profile unified section is unsupported"
                );
            }
        }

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
            pcr11 = sha256_extend(pcr11, Sha256::digest(&named).into());
            pcr11 = sha256_extend(pcr11, Sha256::digest(payload).into());
        }
        Ok(pcr11)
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

pub fn uki_pcr11_sha256(uki_bytes: &[u8]) -> Result<Hash> {
    PeImage::parse(uki_bytes)?.uki_pcr11()
}

/// Pre-UKI SHA-256 PCR 4 for OVMF booting `systemd-boot` with Secure Boot.
pub fn ovmf_pre_uki_pcr4(loader_pe_bytes: &[u8]) -> Result<Hash> {
    let call = Sha256::digest(b"Calling EFI Application from Boot Option").into();
    let separator = Sha256::digest([0u8; 4]).into();
    let loader = pe_authenticode_sha256(loader_pe_bytes)?;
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

fn efi_variable_event_digest(guid_le: &[u8; 16], name: &str, value: &[u8]) -> Hash {
    let utf16_len = name.encode_utf16().count() as u64;
    let mut data = Vec::with_capacity(16 + 16 + utf16_len as usize * 2 + value.len());
    data.extend_from_slice(guid_le);
    data.extend_from_slice(&utf16_len.to_le_bytes());
    data.extend_from_slice(&(value.len() as u64).to_le_bytes());
    for unit in name.encode_utf16() {
        data.extend_from_slice(&unit.to_le_bytes());
    }
    data.extend_from_slice(value);
    Sha256::digest(&data).into()
}

fn single_esl_signature_data(esl: &[u8]) -> Result<&[u8]> {
    ensure!(esl.len() > 28, "Truncated EFI signature list");
    let list_size = usize::try_from(le_u32(esl, 16)?)?;
    let header_size = usize::try_from(le_u32(esl, 20)?)?;
    let sig_size = usize::try_from(le_u32(esl, 24)?)?;
    ensure!(
        list_size == esl.len() && sig_size > 16 && 28 + header_size + sig_size == list_size,
        "Expected single-entry EFI signature list"
    );
    Ok(&esl[28 + header_size..])
}

/// Compute OVMF SHA-256 PCR 7 from enrolled EFI signature lists and the
/// single `db` certificate ESL verifying the loader and UKI.
pub fn ovmf_pcr7(
    pk_esl: &[u8],
    kek_esl: &[u8],
    db_esl: &[u8],
    dbx_esl: &[u8],
    authority_esl: &[u8],
) -> Result<Hash> {
    let authority_data = single_esl_signature_data(authority_esl)?;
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
    pcr7 = sha256_extend(
        pcr7,
        efi_variable_event_digest(&EFI_IMAGE_SECURITY_GUID_LE, "db", authority_data),
    );
    Ok(pcr7)
}

pub fn prospective_uki_tuple(
    pre_uki_pcr4: Hash,
    pcr7: Hash,
    pcr12: Hash,
    uki_bytes: &[u8],
) -> Result<UkiTuple> {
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

impl EventLogBaseline {
    /// Parse a TCG2 Crypto Agile event log (`binary_bios_measurements`) and
    /// locate `current_uki_auth` in PCR 4 to obtain the pre-UKI PCR 4 state.
    pub fn from_bytes(log: &[u8], current_uki_auth: Hash) -> Result<Self> {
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
        let mut alg_off = 28usize;
        for _ in 0..alg_count {
            let alg_id = le_u16(spec, alg_off)?;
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

        let mut pcr4 = [0u8; 32];
        let mut pcr7 = [0u8; 32];
        let mut pre_uki_pcr4: Option<Hash> = None;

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
            for _ in 0..digest_count {
                let alg_id = le_u16(log, cursor)?;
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
            let _event_data = slice_at(log, cursor, event_size)?;
            cursor += event_size;

            if event_type == EV_NO_ACTION {
                continue;
            }
            let digest = sha256_digest.context("Missing SHA-256 digest in TCG2 event")?;
            match pcr_index {
                4 => {
                    ensure!(
                        pre_uki_pcr4.is_none(),
                        "Unexpected PCR 4 event after current UKI measurement"
                    );
                    if event_type == EV_EFI_BOOT_SERVICES_APPLICATION && digest == current_uki_auth
                    {
                        pre_uki_pcr4 = Some(pcr4);
                    }
                    pcr4 = sha256_extend(pcr4, digest);
                }
                7 => pcr7 = sha256_extend(pcr7, digest),
                _ => {}
            }
        }
        ensure!(
            cursor == log.len(),
            "TCG2 event log exceeds maximum event count"
        );
        let pre_uki_pcr4 = pre_uki_pcr4.context("Current UKI measurement not found in TCG2 log")?;
        Ok(Self {
            pre_uki_pcr4,
            observed_pcr4: pcr4,
            observed_pcr7: pcr7,
        })
    }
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
        let pcr7_ev = Sha256::digest(b"secure-boot-db").into();

        let mut log = Vec::new();
        // Legacy header: pcr=0, type=EV_NO_ACTION(3), sha1=20B, spec
        log.extend_from_slice(&0u32.to_le_bytes());
        log.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
        log.extend_from_slice(&[0u8; 20]);
        let mut spec = Vec::new();
        spec.extend_from_slice(b"Spec ID Event03\0");
        spec.extend_from_slice(&0u32.to_le_bytes()); // platformClass
        spec.extend_from_slice(&[2, 0, 2, 1]); // specVersion, uintnSize
        spec.extend_from_slice(&1u32.to_le_bytes()); // alg count
        spec.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
        spec.extend_from_slice(&32u16.to_le_bytes());
        spec.push(0); // vendorInfoSize
        log.extend_from_slice(&(spec.len() as u32).to_le_bytes());
        log.extend_from_slice(&spec);

        let push_event = |buf: &mut Vec<u8>, pcr: u32, kind: u32, digest: Hash| {
            buf.extend_from_slice(&pcr.to_le_bytes());
            buf.extend_from_slice(&kind.to_le_bytes());
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
            buf.extend_from_slice(&digest);
            buf.extend_from_slice(&0u32.to_le_bytes());
        };
        push_event(&mut log, 7, 0x8000_00e0, pcr7_ev);
        push_event(&mut log, 4, EV_EFI_BOOT_SERVICES_APPLICATION, loader_auth);
        push_event(&mut log, 4, EV_EFI_BOOT_SERVICES_APPLICATION, uki_auth);

        let baseline = EventLogBaseline::from_bytes(&log, uki_auth).unwrap();
        assert_eq!(baseline.pre_uki_pcr4, sha256_extend([0u8; 32], loader_auth));
        assert_eq!(baseline.observed_pcr7, sha256_extend([0u8; 32], pcr7_ev));
        assert_eq!(
            prospective_pcr4(baseline.pre_uki_pcr4, &uki).unwrap(),
            baseline.observed_pcr4
        );
    }

    #[test]
    fn ovmf_pcr7_and_prospective_tuple_are_deterministic() {
        let loader = synthetic_uki(&[(b".text", b"systemd-boot")]);
        let uki = synthetic_uki(&[
            (b".linux", b"kernel"),
            (b".osrel", b"ID=omafaze"),
            (b".cmdline", b"quiet"),
            (b".initrd", b"initrd"),
        ]);
        let make_esl = |cert: &[u8]| {
            let sig_size = (16 + cert.len()) as u32;
            let list_size = 28 + sig_size;
            let mut esl = vec![0u8; 16];
            esl.extend_from_slice(&list_size.to_le_bytes());
            esl.extend_from_slice(&0u32.to_le_bytes());
            esl.extend_from_slice(&sig_size.to_le_bytes());
            esl.extend_from_slice(&[0xaa; 16]);
            esl.extend_from_slice(cert);
            esl
        };
        let pk = make_esl(b"test-cert-der");
        let pcr7 = ovmf_pcr7(&pk, &pk, &pk, &[], &pk).unwrap();
        let pre4 = ovmf_pre_uki_pcr4(&loader).unwrap();
        let tuple = prospective_uki_tuple(pre4, pcr7, [0; 32], &uki).unwrap();
        assert_eq!(tuple.values[0], prospective_pcr4(pre4, &uki).unwrap());
        assert_eq!(tuple.values[1], pcr7);
        assert_eq!(tuple.values[2], uki_pcr11_sha256(&uki).unwrap());
        assert_eq!(tuple.values[3], [0; 32]);

        let mut modified = uki.clone();
        let last = modified.len() - 1;
        modified[last] ^= 1;
        assert_ne!(
            prospective_uki_tuple(pre4, pcr7, [0; 32], &modified)
                .unwrap()
                .values[0],
            tuple.values[0]
        );
    }
}
