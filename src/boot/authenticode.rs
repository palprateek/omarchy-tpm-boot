//! Pure-Rust PE/COFF Authenticode PKCS#7 verification and UEFI Secure Boot
//! `EFI_SIGNATURE_LIST` (`db` / `dbx`) validation.

use crate::policy::Hash;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256, Sha384, Sha512};

use std::collections::BTreeSet;

const MAX_RSA_EXP_BYTES: usize = 4; // Up to 32-bit odd public exponent (e.g. 65537)
const MAX_CHAIN_DEPTH: usize = 8;
const MAX_CERT_TABLE_BYTES: usize = 1024 * 1024;
const MAX_WIN_CERTIFICATES: usize = 8;
const MAX_EMBEDDED_CERTS: usize = 32;
const MAX_PKCS7_ATTRS: usize = 64;
const MAX_ESL_X509_CERTS: usize = 256;
const MAX_ESL_ENTRIES: usize = 16_384;
const MAX_CRYPTO_MODPOW_OPS: usize = 64;

const WIN_CERT_REVISION_2_0: u16 = 0x0200;
const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
const WIN_CERT_TYPE_EFI_PKCS7: u16 = 0x0ef1;

// UEFI SignatureType GUIDs in little-endian byte representation.
const EFI_CERT_SHA256_GUID_LE: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];
const EFI_CERT_SHA1_GUID_LE: [u8; 16] = [
    0x12, 0xa5, 0x6c, 0x82, 0x10, 0xcf, 0xc9, 0x4a, 0xb1, 0x87, 0xbe, 0x01, 0x49, 0x66, 0x31, 0xbd,
];
const EFI_CERT_SHA384_GUID_LE: [u8; 16] = [
    0x07, 0x53, 0x3e, 0xff, 0xd0, 0x9f, 0xc9, 0x48, 0x85, 0xf1, 0x8a, 0xd5, 0x6c, 0x70, 0x1e, 0x01,
];
const EFI_CERT_SHA512_GUID_LE: [u8; 16] = [
    0xae, 0x0f, 0x3e, 0x09, 0xc4, 0xa6, 0x50, 0x4f, 0x9f, 0x1b, 0xd4, 0x1e, 0x2b, 0x89, 0xc1, 0x9a,
];
const EFI_CERT_RSA2048_GUID_LE: [u8; 16] = [
    0xe8, 0x66, 0x57, 0x3c, 0x9c, 0x26, 0x34, 0x4e, 0xaa, 0x14, 0xed, 0x77, 0x6e, 0x85, 0xb3, 0xb6,
];
const EFI_CERT_X509_GUID_LE: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];
const EFI_CERT_X509_SHA256_GUID_LE: [u8; 16] = [
    0x92, 0xa4, 0xd2, 0x3b, 0xc0, 0x96, 0x79, 0x40, 0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed,
];
const EFI_CERT_X509_SHA384_GUID_LE: [u8; 16] = [
    0x6e, 0x87, 0x76, 0x70, 0xc2, 0x80, 0xe6, 0x4e, 0xaa, 0xd2, 0x28, 0xb3, 0x49, 0xa6, 0x86, 0x5b,
];
const EFI_CERT_X509_SHA512_GUID_LE: [u8; 16] = [
    0x63, 0xbf, 0x6d, 0x44, 0x02, 0x25, 0xda, 0x4c, 0xbc, 0xfa, 0x24, 0x65, 0xd2, 0xb0, 0xfe, 0x9d,
];

// DER-encoded Object Identifiers (value octets without 0x06 + length).
const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_SPC_INDIRECT_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_EXT_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_EXT_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_EKU_CODE_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
const OID_EKU_ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00];

#[derive(Debug)]
struct BudgetExhausted;

impl std::fmt::Display for BudgetExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Authenticode cryptographic verification budget exceeded")
    }
}

impl std::error::Error for BudgetExhausted {}

#[derive(Clone, Copy)]
struct DerElement<'a> {
    tag: u8,
    full_tlv: &'a [u8],
    value: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Result<(DerElement<'_>, &[u8])> {
    let &tag = input.first().context("Unexpected end of DER data")?;
    ensure!(tag & 0x1f != 0x1f, "Unsupported high-tag DER element");
    let &len_byte = input.get(1).context("Truncated DER length")?;
    ensure!(len_byte != 0x80, "Indefinite DER length is forbidden");

    let (header_len, value_len) = if len_byte < 0x80 {
        (2usize, usize::from(len_byte))
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        ensure!(
            (1..=4).contains(&num_octets),
            "Unsupported DER length octet count"
        );
        let len_octets = input
            .get(2..2 + num_octets)
            .context("Truncated DER long length")?;
        ensure!(
            len_octets[0] != 0,
            "Non-canonical leading zero in DER length"
        );
        ensure!(
            num_octets > 1 || len_octets[0] >= 0x80,
            "Non-canonical long-form DER length"
        );
        let mut len = 0usize;
        for &b in len_octets {
            len = (len << 8) | usize::from(b);
        }
        (2 + num_octets, len)
    };

    let end = header_len
        .checked_add(value_len)
        .context("DER element length overflow")?;
    let full_tlv = input.get(..end).context("Truncated DER element value")?;
    let value = &full_tlv[header_len..];
    Ok((
        DerElement {
            tag,
            full_tlv,
            value,
        },
        &input[end..],
    ))
}

fn read_exact_der(input: &[u8], expected_tag: u8) -> Result<DerElement<'_>> {
    let (el, rest) = read_der_tlv(input)?;
    ensure!(rest.is_empty(), "Trailing DER bytes after expected element");
    ensure!(el.tag == expected_tag, "Unexpected DER tag");
    Ok(el)
}

fn take_tag<'a>(input: &mut &'a [u8], expected_tag: u8) -> Result<DerElement<'a>> {
    let (el, rest) = read_der_tlv(input)?;
    ensure!(el.tag == expected_tag, "Unexpected DER tag");
    *input = rest;
    Ok(el)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DigestAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlg {
    fn from_oid(oid: &[u8]) -> Result<Self> {
        match oid {
            OID_SHA256 => Ok(Self::Sha256),
            OID_SHA384 => Ok(Self::Sha384),
            OID_SHA512 => Ok(Self::Sha512),
            _ => anyhow::bail!("Unsupported Authenticode/X.509 digest OID"),
        }
    }

    fn hash_bytes(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    fn pkcs1_prefixes(self) -> (&'static [u8], &'static [u8]) {
        // With NULL params and without NULL params (RFC 8017 Appendix A.2.4 / Note 1).
        match self {
            Self::Sha256 => (
                &[
                    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
                ],
                &[
                    0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x01, 0x04, 0x20,
                ],
            ),
            Self::Sha384 => (
                &[
                    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
                ],
                &[
                    0x30, 0x3f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x02, 0x04, 0x30,
                ],
            ),
            Self::Sha512 => (
                &[
                    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
                ],
                &[
                    0x30, 0x4f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x03, 0x04, 0x40,
                ],
            ),
        }
    }
}

fn parse_alg_identifier(input: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut seq = read_exact_der(input, 0x30)?.value;
    let oid = take_tag(&mut seq, 0x06)?.value;
    if !seq.is_empty() {
        let (_params, rest) = read_der_tlv(seq)?;
        ensure!(rest.is_empty(), "Trailing AlgorithmIdentifier fields");
    }
    Ok((oid, input))
}

#[derive(Clone)]
struct RsaPublicKey {
    modulus: Vec<u8>,  // big-endian without leading zero, 256..=512 bytes
    exponent: Vec<u8>, // big-endian without leading zero, >= 3 and odd
}

fn trim_der_positive_integer(bytes: &[u8]) -> Result<&[u8]> {
    ensure!(!bytes.is_empty(), "Empty DER integer");
    ensure!(bytes[0] & 0x80 == 0, "Negative DER integer is disallowed");
    let trimmed = if bytes[0] == 0 {
        ensure!(
            bytes.len() > 1 && bytes[1] & 0x80 != 0,
            "Non-minimal DER integer"
        );
        &bytes[1..]
    } else {
        bytes
    };
    Ok(trimmed)
}

struct CryptoBudget {
    remaining: usize,
}

impl CryptoBudget {
    fn new() -> Self {
        Self {
            remaining: MAX_CRYPTO_MODPOW_OPS,
        }
    }

    fn consume(&mut self) -> Result<()> {
        if self.remaining == 0 {
            return Err(anyhow::Error::new(BudgetExhausted));
        }
        self.remaining -= 1;
        Ok(())
    }
}

/// Montgomery CIOS modular multiplication and squaring over `u64` limbs.
/// Avoids any big-integer division implementation.
fn rsa_modpow_be(
    base: &[u8],
    exp: &[u8],
    modulus: &[u8],
    budget: &mut CryptoBudget,
) -> Result<Vec<u8>> {
    budget.consume()?;
    ensure!(
        matches!(modulus.len(), 256 | 384 | 512)
            && modulus[0] & 0x80 != 0
            && (modulus.last().is_some_and(|&b| b & 1 == 1)),
        "Unsupported RSA modulus length (require 2048, 3072, or 4096 bits, odd)"
    );
    ensure!(base.len() == modulus.len(), "RSA signature length mismatch");
    ensure!(base < modulus, "RSA signature >= modulus");
    ensure!(
        !exp.is_empty()
            && exp.len() <= MAX_RSA_EXP_BYTES
            && (exp.last().unwrap() & 1 == 1)
            && (exp.len() > 1 || exp[0] >= 3),
        "Unsupported RSA public exponent"
    );

    let limb_count = modulus.len().div_ceil(8);
    let to_limbs = |be: &[u8]| -> Vec<u64> {
        let mut limbs = vec![0u64; limb_count];
        for (idx, &byte) in be.iter().rev().enumerate() {
            limbs[idx / 8] |= u64::from(byte) << ((idx % 8) * 8);
        }
        limbs
    };

    let n = to_limbs(modulus);
    let a = to_limbs(base);

    // Modular inverse of -n[0] mod 2^64 using Hensel lifting.
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inv)));
    }
    let n0_inv = inv.wrapping_neg();

    let ge_n = |x: &[u64]| -> bool {
        for i in (0..limb_count).rev() {
            if x[i] != n[i] {
                return x[i] > n[i];
            }
        }
        true
    };
    let sub_n = |x: &mut [u64]| {
        let mut borrow = 0u128;
        for i in 0..limb_count {
            let diff = u128::from(x[i]).wrapping_sub(u128::from(n[i]) + borrow);
            x[i] = diff as u64;
            borrow = (diff >> 127) & 1;
        }
    };

    // Montgomery CIOS: computes a * b * R^{-1} mod n where R = 2^(64 * limb_count).
    let mont_mul = |lhs: &[u64], rhs: &[u64]| -> Vec<u64> {
        let mut t = vec![0u64; limb_count + 2];
        for &rhs_i in rhs.iter().take(limb_count) {
            let mut carry = 0u128;
            for j in 0..limb_count {
                let prod = u128::from(lhs[j]) * u128::from(rhs_i) + u128::from(t[j]) + carry;
                t[j] = prod as u64;
                carry = prod >> 64;
            }
            let sum = u128::from(t[limb_count]) + carry;
            t[limb_count] = sum as u64;
            t[limb_count + 1] = (sum >> 64) as u64;

            let m = t[0].wrapping_mul(n0_inv);
            let mut carry = 0u128;
            for j in 0..limb_count {
                let prod = u128::from(n[j]) * u128::from(m) + u128::from(t[j]) + carry;
                if j > 0 {
                    t[j - 1] = prod as u64;
                }
                carry = prod >> 64;
            }
            let sum = u128::from(t[limb_count]) + carry;
            t[limb_count - 1] = sum as u64;
            let sum2 = u128::from(t[limb_count + 1]) + (sum >> 64);
            t[limb_count] = sum2 as u64;
            t[limb_count + 1] = (sum2 >> 64) as u64;
        }
        let mut out = t[..limb_count].to_vec();
        if t[limb_count] != 0 || ge_n(&out) {
            sub_n(&mut out);
        }
        out
    };

    // Compute R^2 mod n by doubling 1 mod n for (2 * 64 * limb_count) steps.
    let mut r2 = vec![0u64; limb_count];
    r2[0] = 1;
    for _ in 0..(limb_count * 128) {
        let mut carry = 0u64;
        for limb in &mut r2 {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 || ge_n(&r2) {
            sub_n(&mut r2);
        }
    }

    let mut one = vec![0u64; limb_count];
    one[0] = 1;
    let a_mont = mont_mul(&a, &r2);
    let mut acc = mont_mul(&one, &r2);

    let total_bits = exp.len() * 8;
    for bit_idx in 0..total_bits {
        acc = mont_mul(&acc, &acc);
        let byte = exp[bit_idx / 8];
        let bit = (byte >> (7 - (bit_idx % 8))) & 1;
        if bit == 1 {
            acc = mont_mul(&acc, &a_mont);
        }
    }

    let res = mont_mul(&acc, &one);
    let mut out = vec![0u8; modulus.len()];
    for (idx, dst) in out.iter_mut().rev().enumerate() {
        *dst = ((res[idx / 8] >> ((idx % 8) * 8)) & 0xff) as u8;
    }
    Ok(out)
}

fn verify_rsa_pkcs1(
    key: &RsaPublicKey,
    digest_alg: DigestAlg,
    digest: &[u8],
    sig: &[u8],
    budget: &mut CryptoBudget,
) -> Result<()> {
    let em = rsa_modpow_be(sig, &key.exponent, &key.modulus, budget)?;
    let (with_null, without_null) = digest_alg.pkcs1_prefixes();
    let expected_suffix = |prefix: &[u8]| -> Option<Vec<u8>> {
        let total = prefix.len() + digest.len();
        if em.len() < total + 11 {
            return None;
        }
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(prefix);
        buf.extend_from_slice(digest);
        Some(buf)
    };

    ensure!(
        em[0] == 0x00 && em[1] == 0x01,
        "Invalid PKCS#1 v1.5 block header"
    );
    let body = &em[2..];
    let sep = body
        .iter()
        .position(|&b| b != 0xff)
        .context("Missing PKCS#1 v1.5 padding separator")?;
    ensure!(
        sep >= 8 && body[sep] == 0x00,
        "Invalid PKCS#1 v1.5 PS padding"
    );
    let der_info = &body[sep + 1..];

    let matches = expected_suffix(with_null).is_some_and(|s| s.as_slice() == der_info)
        || expected_suffix(without_null).is_some_and(|s| s.as_slice() == der_info);
    ensure!(matches, "RSA PKCS#1 v1.5 DigestInfo mismatch");
    Ok(())
}

#[derive(Clone)]
struct X509Cert<'a> {
    raw_der: &'a [u8],
    tbs_der: &'a [u8],
    raw_der_sha256: Hash,
    tbs_sha256: Hash,
    tbs_sha384: [u8; 48],
    tbs_sha512: [u8; 64],
    serial: &'a [u8],
    issuer_der: &'a [u8],
    subject_der: &'a [u8],
    rsa_key: RsaPublicKey,
    sig_alg: &'a [u8],
    sig_bytes: &'a [u8],
    is_ca: bool,
    path_len_constraint: Option<usize>,
    key_usage_cert_sign: Option<bool>,
    key_usage_digital_sig: Option<bool>,
    eku_permits_code_signing: Option<bool>,
    subject_key_id: Option<&'a [u8]>,
}

impl<'a> X509Cert<'a> {
    fn parse(raw_der: &'a [u8]) -> Result<Self> {
        let mut cert_seq = read_exact_der(raw_der, 0x30)?.value;
        let tbs_el = take_tag(&mut cert_seq, 0x30)?;
        let alg_el = take_tag(&mut cert_seq, 0x30)?;
        let sig_bits = take_tag(&mut cert_seq, 0x03)?;
        ensure!(cert_seq.is_empty(), "Trailing bytes in X.509 Certificate");
        ensure!(
            sig_bits.value.first() == Some(&0),
            "Non-zero unused bits in X.509 signature BIT STRING"
        );
        let sig_bytes = &sig_bits.value[1..];
        let (sig_alg, _) = parse_alg_identifier(alg_el.full_tlv)?;

        let mut tbs = tbs_el.value;
        if tbs.first().is_some_and(|&t| t == 0xa0) {
            let _version = take_tag(&mut tbs, 0xa0)?;
        }
        let serial_el = take_tag(&mut tbs, 0x02)?;
        let tbs_sig_alg_el = take_tag(&mut tbs, 0x30)?;
        let (tbs_sig_alg, _) = parse_alg_identifier(tbs_sig_alg_el.full_tlv)?;
        ensure!(
            tbs_sig_alg == sig_alg,
            "X.509 TBSCertificate signature algorithm mismatches outer signatureAlgorithm"
        );
        let issuer_el = take_tag(&mut tbs, 0x30)?;
        let mut validity = take_tag(&mut tbs, 0x30)?.value;
        let _not_before = read_der_tlv(validity).and_then(|(el, rest)| {
            ensure!(matches!(el.tag, 0x17 | 0x18), "Invalid X.509 notBefore tag");
            validity = rest;
            Ok(el)
        })?;
        let _not_after = read_der_tlv(validity).and_then(|(el, rest)| {
            ensure!(
                matches!(el.tag, 0x17 | 0x18) && rest.is_empty(),
                "Invalid X.509 notAfter"
            );
            Ok(el)
        })?;
        let subject_el = take_tag(&mut tbs, 0x30)?;
        let spki_el = take_tag(&mut tbs, 0x30)?;

        let mut spki = spki_el.value;
        let spki_alg = take_tag(&mut spki, 0x30)?;
        let (spki_oid, _) = parse_alg_identifier(spki_alg.full_tlv)?;
        ensure!(
            spki_oid == OID_RSA_ENCRYPTION,
            "Unsupported X.509 SubjectPublicKeyInfo algorithm (require RSA)"
        );
        let spki_bits = take_tag(&mut spki, 0x03)?;
        ensure!(spki.is_empty(), "Trailing SubjectPublicKeyInfo fields");
        ensure!(
            spki_bits.value.first() == Some(&0),
            "Non-zero unused bits in RSA SubjectPublicKey"
        );
        let mut rsa_seq = read_exact_der(&spki_bits.value[1..], 0x30)?.value;
        let n_el = take_tag(&mut rsa_seq, 0x02)?;
        let e_el = take_tag(&mut rsa_seq, 0x02)?;
        ensure!(rsa_seq.is_empty(), "Trailing RSAPublicKey fields");
        let rsa_key = RsaPublicKey {
            modulus: trim_der_positive_integer(n_el.value)?.to_vec(),
            exponent: trim_der_positive_integer(e_el.value)?.to_vec(),
        };
        ensure!(
            matches!(rsa_key.modulus.len(), 256 | 384 | 512)
                && rsa_key.modulus[0] & 0x80 != 0
                && rsa_key.modulus.last().is_some_and(|&b| b & 1 == 1)
                && !rsa_key.exponent.is_empty()
                && rsa_key.exponent.len() <= MAX_RSA_EXP_BYTES
                && (rsa_key.exponent.last().unwrap() & 1 == 1)
                && (rsa_key.exponent.len() > 1 || rsa_key.exponent[0] >= 3),
            "Unsupported X.509 RSA public key shape"
        );

        let mut is_ca = false;
        let mut path_len_constraint: Option<usize> = None;
        let mut key_usage_cert_sign: Option<bool> = None;
        let mut key_usage_digital_sig: Option<bool> = None;
        let mut eku_permits_code_signing: Option<bool> = None;
        let mut subject_key_id = None;
        let mut seen_bc = false;
        let mut seen_ski = false;
        let mut seen_ku = false;
        let mut seen_eku = false;
        let mut saw_extensions = false;
        let mut last_tag = 0u8;
        while !tbs.is_empty() {
            let (ext_el, rest) = read_der_tlv(tbs)?;
            tbs = rest;
            ensure!(
                matches!(ext_el.tag, 0xa1..=0xa3) && ext_el.tag > last_tag,
                "Unexpected or out-of-order X.509 TBSCertificate optional tag"
            );
            last_tag = ext_el.tag;
            if ext_el.tag == 0xa3 {
                ensure!(!saw_extensions, "Duplicate X.509 extensions wrapper");
                saw_extensions = true;
                let mut exts = read_exact_der(ext_el.value, 0x30)?.value;
                while !exts.is_empty() {
                    let mut ext = take_tag(&mut exts, 0x30)?.value;
                    let oid = take_tag(&mut ext, 0x06)?.value;
                    let critical = if ext.first().is_some_and(|&t| t == 0x01) {
                        let c = take_tag(&mut ext, 0x01)?;
                        match c.value {
                            [0xff] => true,
                            [0x00] => false,
                            _ => anyhow::bail!("Invalid X.509 critical BOOLEAN encoding"),
                        }
                    } else {
                        false
                    };
                    let val = take_tag(&mut ext, 0x04)?.value;
                    ensure!(ext.is_empty(), "Trailing X.509 extension bytes");
                    if oid == OID_EXT_BASIC_CONSTRAINTS {
                        ensure!(!seen_bc, "Duplicate X.509 BasicConstraints extension");
                        seen_bc = true;
                        let mut bc = read_exact_der(val, 0x30)?.value;
                        if let Some(&0x01) = bc.first() {
                            let b = take_tag(&mut bc, 0x01)?;
                            match b.value {
                                [0xff] => is_ca = true,
                                [0x00] => is_ca = false,
                                _ => anyhow::bail!("Invalid X.509 BasicConstraints cA value"),
                            }
                        }
                        if let Some(&0x02) = bc.first() {
                            ensure!(
                                is_ca,
                                "BasicConstraints pathLenConstraint set with cA=FALSE"
                            );
                            let pl = take_tag(&mut bc, 0x02)?;
                            let digits = if pl.value == [0] {
                                pl.value
                            } else {
                                trim_der_positive_integer(pl.value).context(
                                    "Negative or non-canonical BasicConstraints pathLenConstraint",
                                )?
                            };
                            path_len_constraint =
                                Some(digits.iter().fold(0usize, |depth, byte| {
                                    depth.saturating_mul(256).saturating_add(usize::from(*byte))
                                }));
                        }
                        ensure!(bc.is_empty(), "Trailing BasicConstraints fields");
                    } else if oid == OID_EXT_SUBJECT_KEY_ID {
                        ensure!(!seen_ski, "Duplicate X.509 SubjectKeyIdentifier extension");
                        seen_ski = true;
                        subject_key_id = Some(read_exact_der(val, 0x04)?.value);
                    } else if oid == OID_EXT_KEY_USAGE {
                        ensure!(!seen_ku, "Duplicate X.509 KeyUsage extension");
                        seen_ku = true;
                        let ku_bits = read_exact_der(val, 0x03)?.value;
                        ensure!(
                            ku_bits.len() >= 2 && ku_bits[0] <= 7,
                            "Invalid X.509 KeyUsage BIT STRING"
                        );
                        key_usage_digital_sig = Some(ku_bits[1] & 0x80 != 0);
                        key_usage_cert_sign = Some(ku_bits[1] & 0x04 != 0);
                    } else if oid == OID_EXT_EXT_KEY_USAGE {
                        ensure!(!seen_eku, "Duplicate X.509 ExtKeyUsage extension");
                        seen_eku = true;
                        let mut eku_seq = read_exact_der(val, 0x30)?.value;
                        let mut permits = false;
                        while !eku_seq.is_empty() {
                            let eku_oid = take_tag(&mut eku_seq, 0x06)?.value;
                            if eku_oid == OID_EKU_CODE_SIGNING || eku_oid == OID_EKU_ANY {
                                permits = true;
                            }
                        }
                        eku_permits_code_signing = Some(permits);
                    } else if critical {
                        anyhow::bail!("Unsupported critical X.509 certificate extension");
                    }
                }
            }
        }

        Ok(Self {
            raw_der,
            raw_der_sha256: Sha256::digest(raw_der).into(),
            tbs_der: tbs_el.full_tlv,
            tbs_sha256: Sha256::digest(tbs_el.full_tlv).into(),
            tbs_sha384: Sha384::digest(tbs_el.full_tlv).into(),
            tbs_sha512: Sha512::digest(tbs_el.full_tlv).into(),
            serial: serial_el.value,
            issuer_der: issuer_el.full_tlv,
            subject_der: subject_el.full_tlv,
            rsa_key,
            sig_alg,
            sig_bytes,
            is_ca,
            path_len_constraint,
            key_usage_cert_sign,
            key_usage_digital_sig,
            eku_permits_code_signing,
            subject_key_id,
        })
    }

    fn permits_ca_depth(&self, intermediate_depth: usize) -> bool {
        self.is_ca
            && self.key_usage_cert_sign.unwrap_or(true)
            && self.eku_permits_code_signing.unwrap_or(true)
            && self
                .path_len_constraint
                .is_none_or(|limit| intermediate_depth <= limit)
    }

    fn permits_code_signing(&self) -> bool {
        self.key_usage_digital_sig.unwrap_or(true) && self.eku_permits_code_signing.unwrap_or(true)
    }

    fn verify_signed_child(&self, child: &X509Cert<'_>, budget: &mut CryptoBudget) -> Result<()> {
        let alg = match child.sig_alg {
            OID_SHA256_WITH_RSA => DigestAlg::Sha256,
            OID_SHA384_WITH_RSA => DigestAlg::Sha384,
            OID_SHA512_WITH_RSA => DigestAlg::Sha512,
            _ => anyhow::bail!("Unsupported X.509 certificate signature algorithm"),
        };
        let digest = alg.hash_bytes(child.tbs_der);
        verify_rsa_pkcs1(&self.rsa_key, alg, &digest, child.sig_bytes, budget)
    }
}

#[derive(Default)]
pub struct EfiSignatureDatabase<'a> {
    x509_certs: Vec<(&'a [u8], X509Cert<'a>)>,
    revoked_certs: Vec<&'a [u8]>,
    pub pe_sha256_hashes: Vec<Hash>,
    pub tbs_sha256: Vec<Hash>,
    pub tbs_sha384: Vec<[u8; 48]>,
    pub tbs_sha512: Vec<[u8; 64]>,
}

fn le_u32_slice(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .context("Truncated EFI signature list header")?;
    Ok(u32::from_le_bytes(slice.try_into()?))
}

impl<'a> EfiSignatureDatabase<'a> {
    pub fn parse(esl_bytes: &'a [u8], reject_unknown: bool) -> Result<Self> {
        Self::parse_entries(esl_bytes, reject_unknown, false)
    }

    pub(super) fn parse_revocations(esl_bytes: &'a [u8]) -> Result<Self> {
        Self::parse_entries(esl_bytes, true, true)
    }

    pub(super) fn verify_dbx_append(esl_bytes: &'a [u8], predecessor: &'a [u8]) -> Result<()> {
        let update = Self::parse_revocations(esl_bytes)?;
        let existing = Self::parse_revocations(predecessor)?;
        ensure!(
            esl_bytes.starts_with(&EFI_CERT_SHA256_GUID_LE)
                && le_u32_slice(esl_bytes, 16)? as usize == esl_bytes.len()
                && le_u32_slice(esl_bytes, 20)? == 0,
            "Dbx append qualification requires one headerless SHA-256 ESL"
        );
        let mut digests: BTreeSet<_> = existing.pe_sha256_hashes.into_iter().collect();
        for hash in &update.pe_sha256_hashes {
            ensure!(
                digests.insert(*hash),
                "Duplicate dbx digest requires firmware-specific append filtering"
            );
        }
        Ok(())
    }

    fn parse_entries(esl_bytes: &'a [u8], reject_unknown: bool, revocations: bool) -> Result<Self> {
        let mut db = Self::default();
        let mut cursor = 0usize;
        let mut total_entries = 0usize;
        while cursor < esl_bytes.len() {
            let list_slice = &esl_bytes[cursor..];
            ensure!(
                list_slice.len() >= 28,
                "Truncated EFI_SIGNATURE_LIST header"
            );
            let sig_type: [u8; 16] = list_slice[..16].try_into()?;
            let list_size = usize::try_from(le_u32_slice(list_slice, 16)?)?;
            let header_size = usize::try_from(le_u32_slice(list_slice, 20)?)?;
            let sig_size = usize::try_from(le_u32_slice(list_slice, 24)?)?;
            ensure!(
                list_size >= 28 && list_size <= list_slice.len(),
                "Invalid EFI_SIGNATURE_LIST size"
            );
            ensure!(sig_size > 16, "Invalid EFI_SIGNATURE_DATA size");
            let data_offset = 28usize
                .checked_add(header_size)
                .context("ESL header overflow")?;
            ensure!(data_offset < list_size, "Empty or malformed ESL entries");
            let entries_len = list_size - data_offset;
            ensure!(
                entries_len % sig_size == 0,
                "Misaligned EFI_SIGNATURE_DATA entry span"
            );

            let mut entry_off = data_offset;
            while entry_off < list_size {
                total_entries += 1;
                ensure!(
                    total_entries <= MAX_ESL_ENTRIES,
                    "EFI signature database exceeds entry limit"
                );
                let raw_entry = &list_slice[entry_off..entry_off + sig_size];
                let payload = &raw_entry[16..];
                match sig_type {
                    t if revocations && t == EFI_CERT_X509_GUID_LE => {
                        ensure!(
                            db.revoked_certs.len() < MAX_ESL_X509_CERTS,
                            "EFI revocation database exceeds X.509 certificate limit"
                        );
                        db.revoked_certs.push(payload);
                    }
                    t if t == EFI_CERT_X509_GUID_LE => {
                        ensure!(
                            db.x509_certs.len() < MAX_ESL_X509_CERTS,
                            "EFI signature database exceeds X.509 certificate limit"
                        );
                        match X509Cert::parse(payload) {
                            Ok(cert) => db.x509_certs.push((raw_entry, cert)),
                            Err(_) if !reject_unknown => {}
                            Err(err) => {
                                return Err(err)
                                    .context("Invalid X.509 certificate in EFI_SIGNATURE_LIST");
                            }
                        }
                    }
                    t if t == EFI_CERT_SHA1_GUID_LE => {
                        ensure!(!revocations, "Unsupported SHA-1 image revocation");
                        ensure!(payload.len() == 20, "EFI_CERT_SHA1 entry must be 20 bytes");
                    }
                    t if t == EFI_CERT_SHA384_GUID_LE => {
                        ensure!(!revocations, "Unsupported SHA-384 image revocation");
                        ensure!(
                            payload.len() == 48,
                            "EFI_CERT_SHA384 entry must be 48 bytes"
                        );
                    }
                    t if t == EFI_CERT_SHA512_GUID_LE => {
                        ensure!(!revocations, "Unsupported SHA-512 image revocation");
                        ensure!(
                            payload.len() == 64,
                            "EFI_CERT_SHA512 entry must be 64 bytes"
                        );
                    }
                    t if t == EFI_CERT_RSA2048_GUID_LE => {
                        ensure!(!revocations, "Unsupported RSA-2048 key revocation");
                        ensure!(
                            payload.len() == 256,
                            "EFI_CERT_RSA2048 entry must be 256 bytes"
                        );
                    }
                    t if t == EFI_CERT_SHA256_GUID_LE => {
                        let hash = Hash::try_from(payload)
                            .context("EFI_CERT_SHA256 entry must be 32 bytes")?;
                        db.pe_sha256_hashes.push(hash);
                    }
                    t if t == EFI_CERT_X509_SHA256_GUID_LE => {
                        ensure!(
                            payload.len() == 48,
                            "EFI_CERT_X509_SHA256 entry must be 48 bytes"
                        );
                        db.tbs_sha256.push(Hash::try_from(&payload[..32])?);
                    }
                    t if t == EFI_CERT_X509_SHA384_GUID_LE => {
                        ensure!(
                            payload.len() == 64,
                            "EFI_CERT_X509_SHA384 entry must be 64 bytes"
                        );
                        db.tbs_sha384.push(<[u8; 48]>::try_from(&payload[..48])?);
                    }
                    t if t == EFI_CERT_X509_SHA512_GUID_LE => {
                        ensure!(
                            payload.len() == 80,
                            "EFI_CERT_X509_SHA512 entry must be 80 bytes"
                        );
                        db.tbs_sha512.push(<[u8; 64]>::try_from(&payload[..64])?);
                    }
                    _ => {
                        if reject_unknown {
                            anyhow::bail!("Unsupported EFI signature list type");
                        }
                    }
                }
                entry_off += sig_size;
            }
            cursor += list_size;
        }
        Ok(db)
    }

    pub fn has_x509_certs(&self) -> bool {
        !self.x509_certs.is_empty()
    }

    pub fn x509_cert_count(&self) -> usize {
        self.x509_certs.len()
    }

    pub fn is_x509_only(&self) -> bool {
        self.pe_sha256_hashes.is_empty()
            && self.tbs_sha256.is_empty()
            && self.tbs_sha384.is_empty()
            && self.tbs_sha512.is_empty()
    }

    pub fn contains_x509_entry(&self, raw_entry: &[u8]) -> bool {
        self.x509_certs.iter().any(|(entry, _)| *entry == raw_entry)
    }

    fn is_cert_revoked(&self, cert: &X509Cert<'_>) -> bool {
        self.revoked_certs.contains(&cert.raw_der)
            || self.tbs_sha256.contains(&cert.tbs_sha256)
            || self.tbs_sha384.contains(&cert.tbs_sha384)
            || self.tbs_sha512.contains(&cert.tbs_sha512)
    }
}

fn extract_win_certificates(cert_table: &[u8]) -> Result<Vec<&[u8]>> {
    ensure!(
        !cert_table.is_empty() && cert_table.len() <= MAX_CERT_TABLE_BYTES,
        "PE image has empty or oversized certificate table"
    );
    let mut certs = Vec::new();
    let mut offset = 0usize;
    while offset < cert_table.len() {
        ensure!(
            certs.len() < MAX_WIN_CERTIFICATES,
            "PE certificate table exceeds WIN_CERTIFICATE entry limit"
        );
        let hdr = cert_table
            .get(offset..offset + 8)
            .context("Truncated WIN_CERTIFICATE header")?;
        let dw_len = usize::try_from(u32::from_le_bytes(hdr[0..4].try_into()?))?;
        let w_rev = u16::from_le_bytes(hdr[4..6].try_into()?);
        let w_type = u16::from_le_bytes(hdr[6..8].try_into()?);
        ensure!(
            dw_len > 8 && offset + dw_len <= cert_table.len(),
            "Invalid WIN_CERTIFICATE dwLength"
        );
        ensure!(
            w_rev == WIN_CERT_REVISION_2_0 && w_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA,
            "Unsupported WIN_CERTIFICATE revision or type"
        );
        certs.push(&cert_table[offset + 8..offset + dw_len]);
        let padded = dw_len
            .checked_add(7)
            .context("WIN_CERTIFICATE alignment overflow")?
            & !7;
        ensure!(
            padded <= cert_table.len() - offset
                && cert_table[offset + dw_len..offset + padded]
                    .iter()
                    .all(|&b| b == 0),
            "Non-zero or out-of-bounds WIN_CERTIFICATE padding"
        );
        offset = offset.saturating_add(padded);
    }
    ensure!(
        !certs.is_empty(),
        "PE certificate table contained no PKCS#7 signatures"
    );
    Ok(certs)
}

enum SignerId<'a> {
    IssuerAndSerial { issuer: &'a [u8], serial: &'a [u8] },
    SubjectKeyId(&'a [u8]),
}

struct ParsedPkcs7<'a> {
    embedded_certs: Vec<X509Cert<'a>>,
    signer_id: SignerId<'a>,
    digest_alg: DigestAlg,
    signed_attrs_for_hash: Vec<u8>,
    signature: &'a [u8],
}

fn parse_authenticode_pkcs7<'a>(
    der: &'a [u8],
    expected_pe_sha256: Hash,
) -> Result<ParsedPkcs7<'a>> {
    let mut content_info = read_exact_der(der, 0x30)?.value;
    let oid = take_tag(&mut content_info, 0x06)?.value;
    ensure!(
        oid == OID_PKCS7_SIGNED_DATA,
        "Authenticode blob is not pkcs7-signedData"
    );
    let wrapper = take_tag(&mut content_info, 0xa0)?;
    ensure!(content_info.is_empty(), "Trailing PKCS#7 ContentInfo bytes");

    let mut sd = read_exact_der(wrapper.value, 0x30)?.value;
    let _version = take_tag(&mut sd, 0x02)?;
    let _digest_algs = take_tag(&mut sd, 0x31)?;

    // encapContentInfo: SpcIndirectDataContent
    let mut encap = take_tag(&mut sd, 0x30)?.value;
    let content_oid = take_tag(&mut encap, 0x06)?.value;
    ensure!(
        content_oid == OID_SPC_INDIRECT_DATA,
        "Authenticode encapContentInfo is not SpcIndirectDataContent"
    );
    let encap_explicit = take_tag(&mut encap, 0xa0)?;
    ensure!(encap.is_empty(), "Trailing encapContentInfo fields");
    let spc_el = if encap_explicit.value.first() == Some(&0x04) {
        let octet = read_exact_der(encap_explicit.value, 0x04)?;
        read_exact_der(octet.value, 0x30)?
    } else {
        read_exact_der(encap_explicit.value, 0x30)?
    };
    let encap_content_bytes = spc_el.value;
    let mut spc = spc_el.value;
    let _spc_data = take_tag(&mut spc, 0x30)?;
    let mut digest_info = take_tag(&mut spc, 0x30)?.value;
    ensure!(spc.is_empty(), "Trailing SpcIndirectDataContent fields");
    let digest_alg_el = take_tag(&mut digest_info, 0x30)?;
    let (digest_oid, _) = parse_alg_identifier(digest_alg_el.full_tlv)?;
    ensure!(
        DigestAlg::from_oid(digest_oid)? == DigestAlg::Sha256,
        "Authenticode SpcIndirectDataContent digest must be SHA-256"
    );
    let pe_digest_el = take_tag(&mut digest_info, 0x04)?;
    ensure!(digest_info.is_empty(), "Trailing DigestInfo bytes");
    ensure!(
        pe_digest_el.value == expected_pe_sha256,
        "PE Authenticode digest does not match signed SpcIndirectDataContent"
    );

    let mut embedded_certs = Vec::new();
    if sd.first().is_some_and(|&t| t == 0xa0) {
        let certs_el = take_tag(&mut sd, 0xa0)?;
        let mut cursor = certs_el.value;
        while !cursor.is_empty() {
            ensure!(
                embedded_certs.len() < MAX_EMBEDDED_CERTS,
                "Authenticode SignedData exceeds embedded certificate limit"
            );
            let (cert_el, rest) = read_der_tlv(cursor)?;
            cursor = rest;
            ensure!(cert_el.tag == 0x30, "Unexpected certificate entry tag");
            embedded_certs.push(X509Cert::parse(cert_el.full_tlv)?);
        }
    }
    if sd.first().is_some_and(|&t| t == 0xa1) {
        let _crls = take_tag(&mut sd, 0xa1)?;
    }

    let mut signer_infos = take_tag(&mut sd, 0x31)?.value;
    ensure!(sd.is_empty(), "Trailing PKCS#7 SignedData fields");
    let si_el = take_tag(&mut signer_infos, 0x30)?;
    ensure!(
        signer_infos.is_empty(),
        "Multiple SignerInfo entries are unsupported"
    );
    let mut si = si_el.value;
    let _si_version = take_tag(&mut si, 0x02)?;
    let (sid_el, rest) = read_der_tlv(si)?;
    si = rest;
    let signer_id = match sid_el.tag {
        0x30 => {
            let mut is = sid_el.value;
            let issuer = take_tag(&mut is, 0x30)?.full_tlv;
            let serial = take_tag(&mut is, 0x02)?.value;
            ensure!(is.is_empty(), "Trailing IssuerAndSerialNumber fields");
            SignerId::IssuerAndSerial { issuer, serial }
        }
        0x80 => SignerId::SubjectKeyId(sid_el.value),
        _ => anyhow::bail!("Unsupported SignerIdentifier tag"),
    };

    let si_digest_alg_el = take_tag(&mut si, 0x30)?;
    let (si_digest_oid, _) = parse_alg_identifier(si_digest_alg_el.full_tlv)?;
    let digest_alg = DigestAlg::from_oid(si_digest_oid)?;

    let attrs_el = take_tag(&mut si, 0xa0)?;
    let mut attrs_cursor = attrs_el.value;
    let mut attr_count = 0usize;
    let mut saw_content_type = false;
    let mut message_digest = None;
    while !attrs_cursor.is_empty() {
        attr_count += 1;
        ensure!(
            attr_count <= MAX_PKCS7_ATTRS,
            "Authenticode SignerInfo exceeds authenticated attribute limit"
        );
        let mut attr = take_tag(&mut attrs_cursor, 0x30)?.value;
        let attr_oid = take_tag(&mut attr, 0x06)?.value;
        let mut vals = take_tag(&mut attr, 0x31)?.value;
        ensure!(attr.is_empty(), "Trailing CMS attribute fields");
        if attr_oid == OID_CONTENT_TYPE {
            ensure!(
                !saw_content_type,
                "Duplicate contentType attribute in SignerInfo"
            );
            let ct = take_tag(&mut vals, 0x06)?.value;
            ensure!(
                vals.is_empty() && ct == OID_SPC_INDIRECT_DATA,
                "SignerInfo contentType does not match SpcIndirectDataContent"
            );
            saw_content_type = true;
        } else if attr_oid == OID_MESSAGE_DIGEST {
            ensure!(
                message_digest.is_none(),
                "Duplicate messageDigest attribute in SignerInfo"
            );
            let md = take_tag(&mut vals, 0x04)?.value;
            ensure!(vals.is_empty(), "Multiple messageDigest attribute values");
            message_digest = Some(md);
        }
    }
    ensure!(
        saw_content_type,
        "SignerInfo missing contentType authenticated attribute"
    );
    let expected_md = digest_alg.hash_bytes(encap_content_bytes);
    ensure!(
        message_digest == Some(expected_md.as_slice()),
        "SignerInfo messageDigest does not match SpcIndirectDataContent"
    );

    let mut signed_attrs_for_hash = Vec::with_capacity(attrs_el.full_tlv.len());
    signed_attrs_for_hash.push(0x31); // IMPLICIT [0] -> SET OF for signing hash
    signed_attrs_for_hash.extend_from_slice(&attrs_el.full_tlv[1..]);

    let sig_alg_el = take_tag(&mut si, 0x30)?;
    let (sig_oid, _) = parse_alg_identifier(sig_alg_el.full_tlv)?;
    match sig_oid {
        o if o == OID_RSA_ENCRYPTION => {}
        o if o == OID_SHA256_WITH_RSA && digest_alg == DigestAlg::Sha256 => {}
        o if o == OID_SHA384_WITH_RSA && digest_alg == DigestAlg::Sha384 => {}
        o if o == OID_SHA512_WITH_RSA && digest_alg == DigestAlg::Sha512 => {}
        _ => anyhow::bail!("Unsupported SignerInfo RSA signatureAlgorithm"),
    }
    let signature = take_tag(&mut si, 0x04)?.value;
    if si.first() == Some(&0xa1) {
        let _unauth = take_tag(&mut si, 0xa1)?;
    }
    ensure!(si.is_empty(), "Unexpected trailing SignerInfo fields");

    Ok(ParsedPkcs7 {
        embedded_certs,
        signer_id,
        digest_alg,
        signed_attrs_for_hash,
        signature,
    })
}

fn match_signer_id(cert: &X509Cert<'_>, id: &SignerId<'_>) -> bool {
    match id {
        SignerId::IssuerAndSerial { issuer, serial } => {
            cert.issuer_der == *issuer && cert.serial == *serial
        }
        SignerId::SubjectKeyId(ski) => cert.subject_key_id == Some(*ski),
    }
}

enum ChainTrust<'a> {
    Trusted(Vec<&'a [u8]>),
    Revoked,
    Untrusted,
}

fn verify_child_propagating_budget(
    parent: &X509Cert<'_>,
    child: &X509Cert<'_>,
    budget: &mut CryptoBudget,
) -> Result<bool> {
    match parent.verify_signed_child(child, budget) {
        Ok(()) => Ok(true),
        Err(err) if err.is::<BudgetExhausted>() => Err(err),
        Err(_) => Ok(false),
    }
}

fn find_trusted_db_authorities<'a>(
    cert: &X509Cert<'_>,
    embedded: &[X509Cert<'_>],
    db: &EfiSignatureDatabase<'a>,
    dbx: &EfiSignatureDatabase<'_>,
    depth: usize,
    visited: &mut BTreeSet<Hash>,
    budget: &mut CryptoBudget,
) -> Result<ChainTrust<'a>> {
    if depth > MAX_CHAIN_DEPTH || !visited.insert(cert.raw_der_sha256) {
        return Ok(ChainTrust::Untrusted);
    }
    if dbx.is_cert_revoked(cert) {
        return Ok(ChainTrust::Revoked);
    }
    let mut authorities: Vec<&'a [u8]> = Vec::new();
    for (raw_entry, db_cert) in &db.x509_certs {
        if db_cert.raw_der == cert.raw_der {
            authorities.push(raw_entry);
        } else if db_cert.permits_ca_depth(depth)
            && db_cert.subject_der == cert.issuer_der
            && verify_child_propagating_budget(db_cert, cert, budget)?
        {
            if dbx.is_cert_revoked(db_cert) {
                return Ok(ChainTrust::Revoked);
            }
            authorities.push(raw_entry);
        }
    }

    for parent in embedded {
        if parent.raw_der != cert.raw_der
            && parent.permits_ca_depth(depth)
            && parent.subject_der == cert.issuer_der
            && verify_child_propagating_budget(parent, cert, budget)?
        {
            match find_trusted_db_authorities(
                parent,
                embedded,
                db,
                dbx,
                depth + 1,
                visited,
                budget,
            )? {
                ChainTrust::Revoked => return Ok(ChainTrust::Revoked),
                ChainTrust::Trusted(mut found) => authorities.append(&mut found),
                ChainTrust::Untrusted => {}
            }
        }
    }
    visited.remove(&cert.raw_der_sha256);

    if authorities.is_empty() {
        Ok(ChainTrust::Untrusted)
    } else {
        Ok(ChainTrust::Trusted(authorities))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeAuthenticode {
    pub authenticode_sha256: Hash,
    pub matched_db_authority: Vec<u8>,
}

/// Verify that a PE image has a cryptographically valid embedded Authenticode
/// PKCS#7 signature covering `pe_authenticode_sha256` without requiring `db`.
pub fn verify_pe_authenticode_self_signed_structure(
    pe_authenticode: Hash,
    cert_table: &[u8],
) -> Result<()> {
    let mut budget = CryptoBudget::new();
    let pkcs7_blobs = extract_win_certificates(cert_table)?;
    for blob in pkcs7_blobs {
        let parsed = parse_authenticode_pkcs7(blob, pe_authenticode)?;
        let sig_hash = parsed.digest_alg.hash_bytes(&parsed.signed_attrs_for_hash);
        for signer in parsed
            .embedded_certs
            .iter()
            .filter(|c| match_signer_id(c, &parsed.signer_id) && c.permits_code_signing())
        {
            match verify_rsa_pkcs1(
                &signer.rsa_key,
                parsed.digest_alg,
                &sig_hash,
                parsed.signature,
                &mut budget,
            ) {
                Ok(()) => return Ok(()),
                Err(err) if err.is::<BudgetExhausted>() => return Err(err),
                Err(_) => continue,
            }
        }
    }
    anyhow::bail!("No valid Authenticode PKCS#7 SignerInfo verified against embedded certificate")
}

/// Cryptographically verify a PE/UKI Authenticode signature against Secure Boot
/// `db` and `dbx` EFI signature databases, returning the unique matched
/// `EFI_SIGNATURE_DATA` record (measured into PCR 7 `EV_EFI_VARIABLE_AUTHORITY`).
pub fn verify_pe_against_secure_boot(
    pe_authenticode: Hash,
    cert_table: &[u8],
    db_esl: &[u8],
    dbx_esl: &[u8],
) -> Result<VerifiedPeAuthenticode> {
    verify_pe_with_budget(
        pe_authenticode,
        cert_table,
        db_esl,
        dbx_esl,
        CryptoBudget::new(),
    )
}

/// `WIN_CERTIFICATE_UEFI_GUID.CertType` for PKCS#7
/// (`EFI_CERT_TYPE_PKCS7_GUID`), little-endian byte order as stored in
/// `EFI_VARIABLE_AUTHENTICATION_2` blobs.
const EFI_CERT_TYPE_PKCS7_GUID_LE: [u8; 16] = [
    0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7,
];
const OID_PKCS7_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];

/// Result of cryptographically verifying an EFI time-based authenticated
/// variable update blob (`EFI_VARIABLE_AUTHENTICATION_2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVariableUpdate {
    /// Variable data carried by the blob (after the authentication header).
    pub variable_data: Vec<u8>,
    /// Attributes the signature was verified for (caller-pinned).
    pub attributes: u32,
    /// 16-byte `EFI_TIME` timestamp carried by the blob.
    pub timestamp: [u8; 16],
    /// DER of the embedded signer certificate that verified.
    pub signer_cert_der: Vec<u8>,
    /// SHA-256 of the signer certificate.
    pub signer_cert_sha256: Hash,
}

fn kek_chain_reaches_enrolled(
    cert: &X509Cert<'_>,
    embedded: &[X509Cert<'_>],
    kek: &EfiSignatureDatabase<'_>,
    dbx: &EfiSignatureDatabase<'_>,
    depth: usize,
    visited: &mut BTreeSet<Hash>,
    budget: &mut CryptoBudget,
) -> Result<bool> {
    if depth > MAX_CHAIN_DEPTH || !visited.insert(cert.raw_der_sha256) {
        return Ok(false);
    }
    ensure!(
        !dbx.is_cert_revoked(cert),
        "Authenticated variable update signer certificate is revoked in predecessor dbx"
    );
    // Direct enrollment in KEK authenticates the signer.
    if kek
        .x509_certs
        .iter()
        .any(|(_, enrolled)| enrolled.raw_der == cert.raw_der)
    {
        visited.remove(&cert.raw_der_sha256);
        return Ok(true);
    }
    // Otherwise walk issuing parents among embedded certs and KEK entries.
    // KEK-chain semantics follow firmware variable authentication, not
    // `db` code-signing policy: signatures and CA basic constraints are
    // checked, EKU code-signing policy is not applied to KEK issuers.
    let parents: Vec<&X509Cert<'_>> = embedded
        .iter()
        .chain(kek.x509_certs.iter().map(|(_, c)| c))
        .collect();
    for parent in parents {
        if parent.raw_der == cert.raw_der
            || parent.subject_der != cert.issuer_der
            || !parent.is_ca
            || !parent.key_usage_cert_sign.unwrap_or(true)
            || parent
                .path_len_constraint
                .is_some_and(|limit| depth > limit)
        {
            continue;
        }
        if !verify_child_propagating_budget(parent, cert, budget)? {
            continue;
        }
        if kek_chain_reaches_enrolled(parent, embedded, kek, dbx, depth + 1, visited, budget)? {
            visited.remove(&cert.raw_der_sha256);
            return Ok(true);
        }
    }
    visited.remove(&cert.raw_der_sha256);
    Ok(false)
}

/// Cryptographically verify an EFI time-based authenticated variable update
/// blob for `variable_name` in namespace `guid_le`, pinned to
/// `expected_attributes`, with a signer chain terminating at a certificate
/// enrolled in `kek_esl` and not revoked in `predecessor_dbx_esl`.
///
/// The signed content is the UEFI memory representation
/// `Name (UTF-16LE, no NUL) || Guid || Attributes (u32le) || TimeStamp ||
/// Data`, hashed with SHA-256. The supported SignerInfo form signs the
/// content directly, as in the Microsoft payload. Firmware remains
/// the verifier of record at application time; this check is the
/// preparation-side authorization gate.
pub fn verify_authenticated_variable_update(
    blob: &[u8],
    variable_name: &str,
    guid_le: &[u8; 16],
    expected_attributes: u32,
    kek_esl: &[u8],
    predecessor_dbx_esl: &[u8],
) -> Result<VerifiedVariableUpdate> {
    ensure!(
        blob.len() >= 40,
        "Authenticated variable update blob is truncated"
    );
    let timestamp: [u8; 16] = blob[..16].try_into()?;
    let year = u16::from_le_bytes(timestamp[0..2].try_into()?);
    ensure!(
        (2000..=2099).contains(&year)
            && (1..=12).contains(&timestamp[2])
            && (1..=31).contains(&timestamp[3])
            && timestamp[4] <= 23
            && timestamp[5] <= 59
            && timestamp[6] <= 59
            && timestamp[7..] == [0; 9],
        "Authenticated variable update timestamp is not a valid EFI_TIME"
    );
    let dw_length = u32::from_le_bytes(blob[16..20].try_into()?) as usize;
    let revision = u16::from_le_bytes(blob[20..22].try_into()?);
    let cert_type = u16::from_le_bytes(blob[22..24].try_into()?);
    ensure!(
        dw_length >= 24
            && revision == WIN_CERT_REVISION_2_0
            && cert_type == WIN_CERT_TYPE_EFI_PKCS7,
        "Authenticated variable update WIN_CERTIFICATE header is unsupported"
    );
    let cert_end = 16usize
        .checked_add(dw_length)
        .context("Authenticated variable update length overflow")?;
    ensure!(
        cert_end <= blob.len(),
        "Authenticated variable update WIN_CERTIFICATE overruns blob"
    );
    ensure!(
        blob[24..40] == EFI_CERT_TYPE_PKCS7_GUID_LE,
        "Authenticated variable update CertType is not EFI_CERT_TYPE_PKCS7_GUID"
    );
    let pkcs7_der = &blob[40..cert_end];
    let variable_data = &blob[cert_end..];
    ensure!(
        !variable_data.is_empty(),
        "Authenticated variable update carries no variable data"
    );

    // Signed content (UEFI authenticated-variable data construction).
    let mut signed_content = Vec::with_capacity(
        variable_name.encode_utf16().count() * 2 + 16 + 4 + 16 + variable_data.len(),
    );
    for unit in variable_name.encode_utf16() {
        signed_content.extend_from_slice(&unit.to_le_bytes());
    }
    signed_content.extend_from_slice(guid_le);
    signed_content.extend_from_slice(&expected_attributes.to_le_bytes());
    signed_content.extend_from_slice(&timestamp);
    signed_content.extend_from_slice(variable_data);
    let signed_hash: Hash = Sha256::digest(&signed_content).into();

    let kek = EfiSignatureDatabase::parse(kek_esl, false)
        .context("Predecessor KEK database is invalid")?;
    ensure!(
        kek.has_x509_certs(),
        "Predecessor KEK enrolls no X.509 certificates"
    );
    let predecessor_dbx = EfiSignatureDatabase::parse_revocations(predecessor_dbx_esl)
        .context("Predecessor dbx database is invalid")?;
    let mut budget = CryptoBudget::new();

    // EFI authenticated-variable blobs carry the bare SignedData DER
    // (fwupd/Microsoft form, verified in guest qualification); the
    // ContentInfo-wrapped form is also accepted.
    let outer = read_exact_der(pkcs7_der, 0x30)?;
    let mut sd = if outer.value.first() == Some(&0x06) {
        let mut content_info = outer.value;
        let oid = take_tag(&mut content_info, 0x06)?.value;
        ensure!(
            oid == OID_PKCS7_SIGNED_DATA,
            "Variable update blob is not pkcs7-signedData"
        );
        let wrapper = take_tag(&mut content_info, 0xa0)?;
        ensure!(content_info.is_empty(), "Trailing PKCS#7 ContentInfo bytes");
        read_exact_der(wrapper.value, 0x30)?.value
    } else {
        outer.value
    };
    let _version = take_tag(&mut sd, 0x02)?;
    let mut digest_algs = take_tag(&mut sd, 0x31)?.value;
    let digest_alg_el = take_tag(&mut digest_algs, 0x30)?;
    ensure!(
        digest_algs.is_empty(),
        "Multiple digest algorithms are unsupported"
    );
    let (digest_oid, _) = parse_alg_identifier(digest_alg_el.full_tlv)?;
    ensure!(
        DigestAlg::from_oid(digest_oid)? == DigestAlg::Sha256,
        "Variable update digest algorithm must be SHA-256"
    );
    let mut encap = take_tag(&mut sd, 0x30)?.value;
    let content_oid = take_tag(&mut encap, 0x06)?.value;
    ensure!(
        content_oid == OID_PKCS7_DATA,
        "Variable update encapContentInfo is not pkcs7-data"
    );
    ensure!(
        encap.is_empty(),
        "Variable update encapContentInfo must carry no eContent (external signed content)"
    );

    let mut embedded_certs = Vec::new();
    if sd.first().is_some_and(|&t| t == 0xa0) {
        let certs_el = take_tag(&mut sd, 0xa0)?;
        let mut cursor = certs_el.value;
        while !cursor.is_empty() {
            ensure!(
                embedded_certs.len() < MAX_EMBEDDED_CERTS,
                "Variable update SignedData exceeds embedded certificate limit"
            );
            let (cert_el, rest) = read_der_tlv(cursor)?;
            cursor = rest;
            ensure!(cert_el.tag == 0x30, "Unexpected certificate entry tag");
            embedded_certs.push(X509Cert::parse(cert_el.full_tlv)?);
        }
    }
    if sd.first().is_some_and(|&t| t == 0xa1) {
        let _crls = take_tag(&mut sd, 0xa1)?;
    }
    ensure!(
        !embedded_certs.is_empty(),
        "Variable update SignedData carries no signer certificates"
    );

    let mut signer_infos = take_tag(&mut sd, 0x31)?.value;
    ensure!(sd.is_empty(), "Trailing PKCS#7 SignedData fields");
    let si_el = take_tag(&mut signer_infos, 0x30)?;
    ensure!(
        signer_infos.is_empty(),
        "Multiple SignerInfo entries are unsupported"
    );
    let mut si = si_el.value;
    let _si_version = take_tag(&mut si, 0x02)?;
    let (sid_el, rest) = read_der_tlv(si)?;
    si = rest;
    let signer_id = match sid_el.tag {
        0x30 => {
            let mut is = sid_el.value;
            let issuer = take_tag(&mut is, 0x30)?.full_tlv;
            let serial = take_tag(&mut is, 0x02)?.value;
            ensure!(is.is_empty(), "Trailing IssuerAndSerialNumber fields");
            SignerId::IssuerAndSerial { issuer, serial }
        }
        0x80 => SignerId::SubjectKeyId(sid_el.value),
        _ => anyhow::bail!("Unsupported SignerIdentifier tag"),
    };
    let si_digest_alg_el = take_tag(&mut si, 0x30)?;
    let (si_digest_oid, _) = parse_alg_identifier(si_digest_alg_el.full_tlv)?;
    ensure!(
        DigestAlg::from_oid(si_digest_oid)? == DigestAlg::Sha256,
        "Variable update SignerInfo digest algorithm must be SHA-256"
    );

    let sig_alg_el = take_tag(&mut si, 0x30)?;
    let (sig_oid, _) = parse_alg_identifier(sig_alg_el.full_tlv)?;
    match sig_oid {
        o if o == OID_RSA_ENCRYPTION => {}
        o if o == OID_SHA256_WITH_RSA => {}
        _ => anyhow::bail!("Unsupported SignerInfo RSA signatureAlgorithm"),
    }
    let signature = take_tag(&mut si, 0x04)?.value;
    ensure!(si.is_empty(), "Unexpected trailing SignerInfo fields");

    let mut verified: Option<&X509Cert<'_>> = None;
    for signer in embedded_certs
        .iter()
        .filter(|c| match_signer_id(c, &signer_id) && c.key_usage_digital_sig.unwrap_or(true))
    {
        match verify_rsa_pkcs1(
            &signer.rsa_key,
            DigestAlg::Sha256,
            &signed_hash,
            signature,
            &mut budget,
        ) {
            Ok(()) => {}
            Err(err) if err.is::<BudgetExhausted>() => return Err(err),
            Err(_) => continue,
        }
        let mut visited = BTreeSet::new();
        if kek_chain_reaches_enrolled(
            signer,
            &embedded_certs,
            &kek,
            &predecessor_dbx,
            0,
            &mut visited,
            &mut budget,
        )? {
            verified = Some(signer);
            break;
        }
    }
    let signer = verified
        .context("Variable update signature does not verify under a KEK-enrolled signer chain")?;
    Ok(VerifiedVariableUpdate {
        variable_data: variable_data.to_vec(),
        attributes: expected_attributes,
        timestamp,
        signer_cert_der: signer.raw_der.to_vec(),
        signer_cert_sha256: signer.raw_der_sha256,
    })
}

/// Whether `cert_der` (a single DER certificate) is revoked by `dbx_esl`
/// (by exact DER entry or TBS hash entry).
pub fn cert_der_revoked_in_dbx(cert_der: &[u8], dbx_esl: &[u8]) -> Result<bool> {
    let cert = X509Cert::parse(cert_der)?;
    let dbx = EfiSignatureDatabase::parse_revocations(dbx_esl)?;
    Ok(dbx.is_cert_revoked(&cert))
}

fn verify_pe_with_budget(
    pe_authenticode: Hash,
    cert_table: &[u8],
    db_esl: &[u8],
    dbx_esl: &[u8],
    mut budget: CryptoBudget,
) -> Result<VerifiedPeAuthenticode> {
    let db = EfiSignatureDatabase::parse(db_esl, false)?;
    let dbx = EfiSignatureDatabase::parse_revocations(dbx_esl)?;
    ensure!(
        !dbx.pe_sha256_hashes.contains(&pe_authenticode),
        "PE Authenticode digest is revoked in dbx"
    );

    let pkcs7_blobs = extract_win_certificates(cert_table)?;
    let mut matched_authorities: Vec<&[u8]> = Vec::new();
    for blob in pkcs7_blobs {
        let parsed = parse_authenticode_pkcs7(blob, pe_authenticode)
            .context("Failed to verify WIN_CERTIFICATE Authenticode PKCS#7 payload")?;
        let sig_hash = parsed.digest_alg.hash_bytes(&parsed.signed_attrs_for_hash);
        let candidates: Vec<&X509Cert<'_>> = parsed
            .embedded_certs
            .iter()
            .chain(db.x509_certs.iter().map(|(_, c)| c))
            .filter(|c| match_signer_id(c, &parsed.signer_id) && c.permits_code_signing())
            .collect();
        for signer in candidates {
            match verify_rsa_pkcs1(
                &signer.rsa_key,
                parsed.digest_alg,
                &sig_hash,
                parsed.signature,
                &mut budget,
            ) {
                Ok(()) => {}
                Err(err) if err.is::<BudgetExhausted>() => return Err(err),
                Err(_) => continue,
            }
            let mut visited = BTreeSet::new();
            match find_trusted_db_authorities(
                signer,
                &parsed.embedded_certs,
                &db,
                &dbx,
                0,
                &mut visited,
                &mut budget,
            )? {
                ChainTrust::Revoked => {
                    anyhow::bail!("Signing certificate or chain anchor is revoked in dbx")
                }
                ChainTrust::Trusted(authorities) => {
                    for authority in authorities {
                        if !matched_authorities.contains(&authority) {
                            matched_authorities.push(authority);
                        }
                    }
                }
                ChainTrust::Untrusted => {}
            }
        }
    }

    ensure!(
        !matched_authorities.is_empty(),
        "PE image failed Secure Boot db/dbx Authenticode verification"
    );
    ensure!(
        matched_authorities.len() == 1,
        "Ambiguous Secure Boot db authority match across signature certificates"
    );
    Ok(VerifiedPeAuthenticode {
        authenticode_sha256: pe_authenticode,
        matched_db_authority: matched_authorities[0].to_vec(),
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::{
        fs,
        io::Write,
        process::{Command, Stdio},
    };

    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xff {
            vec![0x81, len as u8]
        } else if len <= 0xffff {
            vec![0x82, (len >> 8) as u8, len as u8]
        } else {
            vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
        }
    }

    pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + value.len());
        out.push(tag);
        out.extend_from_slice(&der_len(value.len()));
        out.extend_from_slice(value);
        out
    }

    pub fn oid_tlv(oid: &[u8]) -> Vec<u8> {
        tlv(0x06, oid)
    }

    pub fn alg_id_tlv(oid: &[u8]) -> Vec<u8> {
        let mut v = oid_tlv(oid);
        v.extend_from_slice(&[0x05, 0x00]); // NULL
        tlv(0x30, &v)
    }

    pub fn make_esl_list(guid_le: &[u8; 16], entries: &[&[u8]]) -> Vec<u8> {
        assert!(!entries.is_empty());
        let payload_len = entries[0].len();
        if entries.iter().all(|e| e.len() == payload_len) {
            let sig_size = 16 + payload_len;
            let list_size = 28 + entries.len() * sig_size;
            let mut out = Vec::with_capacity(list_size);
            out.extend_from_slice(guid_le);
            out.extend_from_slice(&(list_size as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(sig_size as u32).to_le_bytes());
            for (idx, payload) in entries.iter().enumerate() {
                let mut owner = [0xaa; 16];
                owner[0] = idx as u8;
                out.extend_from_slice(&owner);
                out.extend_from_slice(payload);
            }
            return out;
        }
        let mut out = Vec::new();
        for (idx, payload) in entries.iter().enumerate() {
            let sig_size = 16 + payload.len();
            let list_size = 28 + sig_size;
            out.extend_from_slice(guid_le);
            out.extend_from_slice(&(list_size as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(sig_size as u32).to_le_bytes());
            let mut owner = [0xaa; 16];
            owner[0] = idx as u8;
            out.extend_from_slice(&owner);
            out.extend_from_slice(payload);
        }
        out
    }

    pub fn generate_self_signed_rsa(cn: &str, bits: u32, is_ca: bool) -> (Vec<u8>, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let key_pem = dir.path().join("key.pem");
        let cert_der = dir.path().join("cert.der");
        let cnf = dir.path().join("openssl.cnf");
        let bc = if is_ca { "CA:TRUE" } else { "CA:FALSE" };
        fs::write(
            &cnf,
            format!(
                "[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\nbasicConstraints=critical,{bc}\nsubjectKeyIdentifier=hash\n"
            ),
        )
        .unwrap();
        assert!(
            Command::new("openssl")
                .args([
                    "req",
                    "-config",
                    cnf.to_str().unwrap(),
                    "-new",
                    "-x509",
                    "-newkey",
                    &format!("rsa:{bits}"),
                    "-nodes",
                    "-subj",
                    &format!("/CN={cn}"),
                    "-keyout",
                    key_pem.to_str().unwrap(),
                    "-outform",
                    "DER",
                    "-out",
                    cert_der.to_str().unwrap(),
                    "-days",
                    "1",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
        (fs::read(&key_pem).unwrap(), fs::read(&cert_der).unwrap())
    }

    pub fn generate_ca_with_pathlen(
        cn: &str,
        path_len: Option<usize>,
        parent: Option<(&[u8], &[u8])>,
    ) -> (Vec<u8>, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let key_pem = dir.path().join("key.pem");
        let csr = dir.path().join("ca.csr");
        let cert_der = dir.path().join("ca.der");
        let cnf = dir.path().join("openssl.cnf");
        let bc = match path_len {
            Some(n) => format!("CA:TRUE,pathlen:{n}"),
            None => "CA:TRUE".to_owned(),
        };
        fs::write(
            &cnf,
            format!(
                "[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\nbasicConstraints=critical,{bc}\nkeyUsage=critical,keyCertSign,digitalSignature\nsubjectKeyIdentifier=hash\n"
            ),
        )
        .unwrap();
        if let Some((parent_key_pem, parent_cert_der)) = parent {
            let pk = dir.path().join("parent.pem");
            let pc_der = dir.path().join("parent.der");
            let pc_pem = dir.path().join("parent.crt");
            fs::write(&pk, parent_key_pem).unwrap();
            fs::write(&pc_der, parent_cert_der).unwrap();
            assert!(
                Command::new("openssl")
                    .args(["x509", "-inform", "DER", "-in"])
                    .arg(&pc_der)
                    .arg("-out")
                    .arg(&pc_pem)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                Command::new("openssl")
                    .args(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj"])
                    .arg(format!("/CN={cn}"))
                    .arg("-keyout")
                    .arg(&key_pem)
                    .arg("-out")
                    .arg(&csr)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                Command::new("openssl")
                    .args(["x509", "-req", "-in"])
                    .arg(&csr)
                    .arg("-CA")
                    .arg(&pc_pem)
                    .arg("-CAkey")
                    .arg(&pk)
                    .args(["-CAcreateserial", "-extensions", "ext", "-extfile"])
                    .arg(&cnf)
                    .args(["-days", "1", "-outform", "DER", "-out"])
                    .arg(&cert_der)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap()
                    .success()
            );
        } else {
            assert!(
                Command::new("openssl")
                    .args(["req", "-config"])
                    .arg(&cnf)
                    .args(["-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj"])
                    .arg(format!("/CN={cn}"))
                    .arg("-keyout")
                    .arg(&key_pem)
                    .args(["-outform", "DER", "-out"])
                    .arg(&cert_der)
                    .args(["-days", "1"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap()
                    .success()
            );
        }
        (fs::read(&key_pem).unwrap(), fs::read(&cert_der).unwrap())
    }

    pub fn generate_ca_signed_leaf(
        cn: &str,
        ca_key_pem: &[u8],
        ca_cert_der: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let ca_key = dir.path().join("ca.pem");
        let ca_cert = dir.path().join("ca.der");
        let ca_cert_pem = dir.path().join("ca.crt");
        let leaf_key = dir.path().join("leaf.pem");
        let leaf_csr = dir.path().join("leaf.csr");
        let leaf_der = dir.path().join("leaf.der");
        fs::write(&ca_key, ca_key_pem).unwrap();
        fs::write(&ca_cert, ca_cert_der).unwrap();
        assert!(
            Command::new("openssl")
                .args(["x509", "-inform", "DER", "-in"])
                .arg(&ca_cert)
                .args(["-out"])
                .arg(&ca_cert_pem)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("openssl")
                .args(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj"])
                .arg(format!("/CN={cn}"))
                .arg("-keyout")
                .arg(&leaf_key)
                .arg("-out")
                .arg(&leaf_csr)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("openssl")
                .args(["x509", "-req", "-in"])
                .arg(&leaf_csr)
                .arg("-CA")
                .arg(&ca_cert_pem)
                .arg("-CAkey")
                .arg(&ca_key)
                .args(["-CAcreateserial", "-days", "1", "-outform", "DER", "-out"])
                .arg(&leaf_der)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
        (fs::read(&leaf_key).unwrap(), fs::read(&leaf_der).unwrap())
    }

    fn sign_sha256_openssl(key_pem: &[u8], data: &[u8]) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("k.pem");
        fs::write(&key_path, key_pem).unwrap();
        let mut child = Command::new("openssl")
            .args(["dgst", "-sha256", "-sign"])
            .arg(&key_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        out.stdout
    }

    pub fn build_signed_pe(
        unsigned_pe: &[u8],
        signer_key_pem: &[u8],
        signer_cert_der: &[u8],
        extra_certs_der: &[&[u8]],
    ) -> Vec<u8> {
        use super::super::prospective::pe_authenticode_sha256;
        let mut pe = unsigned_pe.to_vec();
        while !pe.len().is_multiple_of(8) {
            pe.push(0);
        }
        let pe_hash = pe_authenticode_sha256(&pe).unwrap();
        let parsed_signer = X509Cert::parse(signer_cert_der).unwrap();

        let spc_attr = tlv(
            0x30,
            &[
                oid_tlv(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f]),
                tlv(0x30, &[0x03, 0x01, 0x00]),
            ]
            .concat(),
        );
        let digest_info = tlv(
            0x30,
            &[alg_id_tlv(OID_SHA256), tlv(0x04, &pe_hash)].concat(),
        );
        let spc_seq = tlv(0x30, &[spc_attr, digest_info].concat());
        let spc_value_for_digest = read_exact_der(&spc_seq, 0x30).unwrap().value;
        let content_md: Hash = Sha256::digest(spc_value_for_digest).into();
        let encap = tlv(
            0x30,
            &[oid_tlv(OID_SPC_INDIRECT_DATA), tlv(0xa0, &spc_seq)].concat(),
        );

        let attr_ct = tlv(
            0x30,
            &[
                oid_tlv(OID_CONTENT_TYPE),
                tlv(0x31, &oid_tlv(OID_SPC_INDIRECT_DATA)),
            ]
            .concat(),
        );
        let attr_md = tlv(
            0x30,
            &[
                oid_tlv(OID_MESSAGE_DIGEST),
                tlv(0x31, &tlv(0x04, &content_md)),
            ]
            .concat(),
        );
        let attrs_body = [attr_ct, attr_md].concat();
        let attrs_for_sig = tlv(0x31, &attrs_body);
        let attrs_implicit = tlv(0xa0, &attrs_body);
        let sig_bytes = sign_sha256_openssl(signer_key_pem, &attrs_for_sig);

        let mut cert_set_body = signer_cert_der.to_vec();
        for &c in extra_certs_der {
            cert_set_body.extend_from_slice(c);
        }
        let cert_bag = tlv(0xa0, &cert_set_body);

        let sid = tlv(
            0x30,
            &[parsed_signer.issuer_der, &tlv(0x02, parsed_signer.serial)].concat(),
        );
        let signer_info = tlv(
            0x30,
            &[
                tlv(0x02, &[1]),
                sid,
                alg_id_tlv(OID_SHA256),
                attrs_implicit,
                alg_id_tlv(OID_RSA_ENCRYPTION),
                tlv(0x04, &sig_bytes),
            ]
            .concat(),
        );
        let signed_data = tlv(
            0x30,
            &[
                tlv(0x02, &[1]),
                tlv(0x31, &alg_id_tlv(OID_SHA256)),
                encap,
                cert_bag,
                tlv(0x31, &signer_info),
            ]
            .concat(),
        );
        let pkcs7 = tlv(
            0x30,
            &[oid_tlv(OID_PKCS7_SIGNED_DATA), tlv(0xa0, &signed_data)].concat(),
        );

        let cert_va = pe.len();
        let dw_len = 8 + pkcs7.len();
        pe.extend_from_slice(&(dw_len as u32).to_le_bytes());
        pe.extend_from_slice(&WIN_CERT_REVISION_2_0.to_le_bytes());
        pe.extend_from_slice(&WIN_CERT_TYPE_PKCS_SIGNED_DATA.to_le_bytes());
        pe.extend_from_slice(&pkcs7);
        while !(pe.len() - cert_va).is_multiple_of(8) {
            pe.push(0);
        }
        let cert_size = pe.len() - cert_va;

        let pe_off = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
        let cert_dir_off = pe_off + 4 + 20 + 112 + 4 * 8;
        pe[cert_dir_off..cert_dir_off + 4].copy_from_slice(&(cert_va as u32).to_le_bytes());
        pe[cert_dir_off + 4..cert_dir_off + 8].copy_from_slice(&(cert_size as u32).to_le_bytes());
        pe
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::boot::prospective::pe_authenticode_sha256;
    use std::{
        fs,
        path::PathBuf,
        process::{Command, Stdio},
    };

    #[test]
    fn revocation_database_rejects_unsupported_image_hashes() {
        let dbx = make_esl_list(&EFI_CERT_SHA384_GUID_LE, &[&[0; 48]]);
        assert!(EfiSignatureDatabase::parse_revocations(&dbx).is_err());
    }

    fn test_pe(payload: &[u8]) -> Vec<u8> {
        let mut pe = vec![0u8; 0x200];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        let opt = coff + 20;
        pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let sec = opt + 240;
        pe[sec..sec + 6].copy_from_slice(b".linux");
        pe[sec + 8..sec + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        let raw_size = payload.len().div_ceil(0x200).max(1) * 0x200;
        pe[sec + 16..sec + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe.resize(0x200 + raw_size, 0);
        pe[0x200..0x200 + payload.len()].copy_from_slice(payload);
        pe
    }

    #[test]
    fn rsa_pkcs7_db_dbx_chaining_and_large_dbx_work() {
        let (ca_key, ca_cert) = generate_self_signed_rsa("Omafaze-Test-CA", 2048, true);
        let (leaf_key, leaf_cert) = generate_ca_signed_leaf("Omafaze-Leaf", &ca_key, &ca_cert);
        let (_other_key, other_cert) = generate_self_signed_rsa("Omafaze-Untrusted", 2048, false);
        let (_key4k, cert4k) = generate_self_signed_rsa("Omafaze-4096", 4096, true);

        let pe = build_signed_pe(&test_pe(b"kernel"), &leaf_key, &leaf_cert, &[&ca_cert]);
        let pe_hash = pe_authenticode_sha256(&pe).unwrap();
        let pe_off = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
        let cert_dir = pe_off + 4 + 20 + 112 + 4 * 8;
        let cert_va = u32::from_le_bytes(pe[cert_dir..cert_dir + 4].try_into().unwrap()) as usize;
        let cert_table = &pe[cert_va..];

        // Leaf chains through embedded intermediate CA to CA in db.
        let db = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&ca_cert, &cert4k]);
        let verified = verify_pe_against_secure_boot(pe_hash, cert_table, &db, &[]).unwrap();
        assert_eq!(&verified.matched_db_authority[16..], ca_cert.as_slice());

        // Large >32 KiB dbx (1000 SHA-256 entries = 48 KiB) parses cleanly and leaves unrevoked PE valid.
        let dummy_revocations: Vec<Hash> = (1u32..=1000)
            .map(|i| Sha256::digest(i.to_be_bytes()).into())
            .collect();
        let entry_refs: Vec<&[u8]> = dummy_revocations.iter().map(|h| h.as_slice()).collect();
        let large_dbx = make_esl_list(&EFI_CERT_SHA256_GUID_LE, &entry_refs);
        assert!(large_dbx.len() > 32 * 1024);
        verify_pe_against_secure_boot(pe_hash, cert_table, &db, &large_dbx).unwrap();

        // Revocation by PE Authenticode SHA-256 fails closed.
        let rev_pe = make_esl_list(&EFI_CERT_SHA256_GUID_LE, &[&pe_hash]);
        assert!(verify_pe_against_secure_boot(pe_hash, cert_table, &db, &rev_pe).is_err());

        // Revocation by leaf cert DER fails closed.
        let rev_cert = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&leaf_cert]);
        assert!(verify_pe_against_secure_boot(pe_hash, cert_table, &db, &rev_cert).is_err());

        // Revocation by CA TBS SHA-256 fails closed.
        let ca_tbs = X509Cert::parse(&ca_cert).unwrap().tbs_sha256;
        let mut tbs_entry = [0u8; 48];
        tbs_entry[..32].copy_from_slice(&ca_tbs);
        let rev_tbs = make_esl_list(&EFI_CERT_X509_SHA256_GUID_LE, &[&tbs_entry]);
        assert!(verify_pe_against_secure_boot(pe_hash, cert_table, &db, &rev_tbs).is_err());

        // Signer not in db is rejected.
        let untrusted_db = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&other_cert]);
        assert!(verify_pe_against_secure_boot(pe_hash, cert_table, &untrusted_db, &[]).is_err());

        // Tampered PE payload fails digest comparison.
        let mut tampered = pe.clone();
        tampered[0x200] ^= 1;
        let tampered_hash = pe_authenticode_sha256(&tampered).unwrap();
        assert!(verify_pe_against_secure_boot(tampered_hash, cert_table, &db, &[]).is_err());

        // Ambiguous db authority (both leaf and CA enrolled in db) fails closed.
        let ambiguous_db = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&leaf_cert, &ca_cert]);
        assert!(verify_pe_against_secure_boot(pe_hash, cert_table, &ambiguous_db, &[]).is_err());

        // Dual WIN_CERTIFICATE where one signature is revoked in dbx fails closed.
        let (other_key, other_cert_ca) =
            generate_self_signed_rsa("Omafaze-Revoked-Signer", 2048, false);
        let pe2 = build_signed_pe(&test_pe(b"kernel"), &other_key, &other_cert_ca, &[]);
        let pe2_off = u32::from_le_bytes(pe2[0x3c..0x40].try_into().unwrap()) as usize;
        let cert2_dir = pe2_off + 4 + 20 + 112 + 4 * 8;
        let cert2_va =
            u32::from_le_bytes(pe2[cert2_dir..cert2_dir + 4].try_into().unwrap()) as usize;
        let mut dual_cert_table = cert_table.to_vec();
        dual_cert_table.extend_from_slice(&pe2[cert2_va..]);
        let dual_db = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&ca_cert, &other_cert_ca]);
        let rev_second = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&other_cert_ca]);
        assert!(
            verify_pe_against_secure_boot(pe_hash, &dual_cert_table, &dual_db, &rev_second)
                .is_err()
        );
        // Even unrevoked, two distinct db authorities matching two signatures are rejected.
        assert!(verify_pe_against_secure_boot(pe_hash, &dual_cert_table, &dual_db, &[]).is_err());
    }

    #[test]
    fn rsa_key_shape_and_certificate_count_bounds_are_enforced() {
        let mut budget = CryptoBudget::new();
        let huge_exp = [0x01, 0x00, 0x00, 0x00, 0x01]; // 5 bytes (>32 bits)
        let mod2k = vec![0x81; 256];
        let base = vec![0x02; 256];
        assert!(rsa_modpow_be(&base, &huge_exp, &mod2k, &mut budget).is_err());

        let odd_len_mod = vec![0x81; 257];
        let odd_len_base = vec![0x02; 257];
        assert!(
            rsa_modpow_be(
                &odd_len_base,
                &[0x01, 0x00, 0x01],
                &odd_len_mod,
                &mut budget
            )
            .is_err()
        );

        // Excess embedded certificates (>32) are rejected before expensive verification.
        let (key, cert) = generate_self_signed_rsa("Omafaze-Flood", 2048, false);
        let extras: Vec<&[u8]> = vec![cert.as_slice(); MAX_EMBEDDED_CERTS];
        let flooded = build_signed_pe(&test_pe(b"kernel"), &key, &cert, &extras);
        let flooded_hash = pe_authenticode_sha256(&flooded).unwrap();
        let pe_off = u32::from_le_bytes(flooded[0x3c..0x40].try_into().unwrap()) as usize;
        let cert_dir = pe_off + 4 + 20 + 112 + 4 * 8;
        let cert_va =
            u32::from_le_bytes(flooded[cert_dir..cert_dir + 4].try_into().unwrap()) as usize;
        assert!(
            verify_pe_authenticode_self_signed_structure(flooded_hash, &flooded[cert_va..])
                .is_err()
        );

        // Even RSA modulus must be rejected before Montgomery inversion.
        let mut even_mod = vec![0x81; 256];
        even_mod[255] = 0xfe;
        assert!(rsa_modpow_be(&base, &[0x01, 0x00, 0x01], &even_mod, &mut budget).is_err());

        // A valid first signature must not hide other certificate records.
        let (good_k, good_c) = generate_self_signed_rsa("Omafaze-Good-Sig", 2048, false);
        let (rev_k, rev_c) = generate_self_signed_rsa("Omafaze-Revoked-Sig", 2048, false);
        let db = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&good_c, &rev_c]);
        let rev_dbx = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&rev_c]);
        let unsigned = test_pe(b"dual-budget");
        let sig1 = build_signed_pe(&unsigned, &good_k, &good_c, &[]);
        let sig2 = build_signed_pe(&unsigned, &rev_k, &rev_c, &[]);
        let off1 =
            u32::from_le_bytes(sig1[0x3c..0x40].try_into().unwrap()) as usize + 4 + 20 + 112 + 32;
        let va1 = u32::from_le_bytes(sig1[off1..off1 + 4].try_into().unwrap()) as usize;
        let off2 =
            u32::from_le_bytes(sig2[0x3c..0x40].try_into().unwrap()) as usize + 4 + 20 + 112 + 32;
        let va2 = u32::from_le_bytes(sig2[off2..off2 + 4].try_into().unwrap()) as usize;
        let mut dual_cert_table = sig1[va1..].to_vec();
        dual_cert_table.extend_from_slice(&sig2[va2..]);
        let image_hash = pe_authenticode_sha256(&unsigned).unwrap();
        let first_only_db = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&good_c]);
        assert!(
            verify_pe_with_budget(
                image_hash,
                &sig1[va1..],
                &first_only_db,
                &[],
                CryptoBudget { remaining: 2 },
            )
            .is_ok()
        );
        assert!(
            verify_pe_with_budget(
                image_hash,
                &dual_cert_table,
                &first_only_db,
                &[],
                CryptoBudget { remaining: 2 },
            )
            .unwrap_err()
            .is::<BudgetExhausted>()
        );
        assert!(
            verify_pe_against_secure_boot(image_hash, &dual_cert_table, &first_only_db, &rev_dbx)
                .unwrap_err()
                .to_string()
                .contains("revoked in dbx")
        );
        // A malformed second PKCS#7 record also fails closed.
        let mut malformed_table = sig1[va1..].to_vec();
        let bad_pkcs7 = b"not-valid-pkcs7";
        let bad_dw_len = 8 + bad_pkcs7.len();
        malformed_table.extend_from_slice(&(bad_dw_len as u32).to_le_bytes());
        malformed_table.extend_from_slice(&WIN_CERT_REVISION_2_0.to_le_bytes());
        malformed_table.extend_from_slice(&WIN_CERT_TYPE_PKCS_SIGNED_DATA.to_le_bytes());
        malformed_table.extend_from_slice(bad_pkcs7);
        while !malformed_table.len().is_multiple_of(8) {
            malformed_table.push(0);
        }
        assert!(
            verify_pe_against_secure_boot(
                pe_authenticode_sha256(&unsigned).unwrap(),
                &malformed_table,
                &db,
                &[],
            )
            .is_err()
        );
    }

    #[test]
    fn path_len_constraint_zero_allows_direct_leaf_and_rejects_intermediate_chain() {
        let extract_cert_table = |pe: &[u8]| -> Vec<u8> {
            let pe_off = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
            let cert_dir = pe_off + 4 + 20 + 112 + 32;
            let va = u32::from_le_bytes(pe[cert_dir..cert_dir + 4].try_into().unwrap()) as usize;
            pe[va..].to_vec()
        };

        let (root0_key, root0_cert) = generate_ca_with_pathlen("Omafaze-Root-PL0", Some(0), None);
        let root0_parsed = X509Cert::parse(&root0_cert).unwrap();
        assert_eq!(root0_parsed.path_len_constraint, Some(0));

        // Direct leaf signed by pathlen:0 CA has intermediate_depth=0 -> allowed.
        let (direct_leaf_key, direct_leaf_cert) =
            generate_ca_signed_leaf("Omafaze-Direct-Leaf", &root0_key, &root0_cert);
        let unsigned = test_pe(b"pathlen-kernel");
        let direct_pe = build_signed_pe(
            &unsigned,
            &direct_leaf_key,
            &direct_leaf_cert,
            &[&root0_cert],
        );
        let direct_hash = pe_authenticode_sha256(&direct_pe).unwrap();
        let db0 = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&root0_cert]);
        assert!(
            verify_pe_against_secure_boot(direct_hash, &extract_cert_table(&direct_pe), &db0, &[])
                .is_ok()
        );

        // Chaining through an intermediate CA signed by pathlen:0 CA exceeds depth (1 > 0) -> rejected.
        let (sub_ca_key, sub_ca_cert) = generate_ca_with_pathlen(
            "Omafaze-SubCA-Under-PL0",
            Some(0),
            Some((&root0_key, &root0_cert)),
        );
        let (sub_leaf_key, sub_leaf_cert) =
            generate_ca_signed_leaf("Omafaze-Grandchild-Leaf", &sub_ca_key, &sub_ca_cert);
        let blocked_pe = build_signed_pe(
            &unsigned,
            &sub_leaf_key,
            &sub_leaf_cert,
            &[&sub_ca_cert, &root0_cert],
        );
        let blocked_hash = pe_authenticode_sha256(&blocked_pe).unwrap();
        assert!(
            verify_pe_against_secure_boot(
                blocked_hash,
                &extract_cert_table(&blocked_pe),
                &db0,
                &[]
            )
            .is_err()
        );

        // Root with pathlen:1 -> intermediate with pathlen:0 -> leaf succeeds (depth=1 <= 1).
        let (root1_key, root1_cert) = generate_ca_with_pathlen("Omafaze-Root-PL1", Some(1), None);
        let (inter_key, inter_cert) = generate_ca_with_pathlen(
            "Omafaze-Inter-PL0",
            Some(0),
            Some((&root1_key, &root1_cert)),
        );
        let (leaf_key, leaf_cert) =
            generate_ca_signed_leaf("Omafaze-Allowed-Grandchild", &inter_key, &inter_cert);
        let allowed_pe = build_signed_pe(
            &unsigned,
            &leaf_key,
            &leaf_cert,
            &[&inter_cert, &root1_cert],
        );
        let allowed_hash = pe_authenticode_sha256(&allowed_pe).unwrap();
        let db1 = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&root1_cert]);
        assert!(
            verify_pe_against_secure_boot(
                allowed_hash,
                &extract_cert_table(&allowed_pe),
                &db1,
                &[]
            )
            .is_ok()
        );
    }

    #[test]
    fn differential_authenticode_matches_sbsign_and_sbverify() {
        let dir = tempfile::tempdir().unwrap();
        let (k1, c1_der) = generate_self_signed_rsa("Omafaze-Diff-1", 2048, false);
        let (k2, c2_der) = generate_self_signed_rsa("Omafaze-Diff-2", 2048, false);
        let c1_crt = dir.path().join("c1.crt");
        let k1_pem = dir.path().join("k1.pem");
        let c2_crt = dir.path().join("c2.crt");
        let k2_pem = dir.path().join("k2.pem");
        fs::write(&k1_pem, &k1).unwrap();
        fs::write(&k2_pem, &k2).unwrap();
        let to_pem = |der: &[u8], out: &PathBuf| {
            let dp = out.with_extension("der");
            fs::write(&dp, der).unwrap();
            assert!(
                Command::new("openssl")
                    .args(["x509", "-inform", "DER", "-in"])
                    .arg(&dp)
                    .arg("-out")
                    .arg(out)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        to_pem(&c1_der, &c1_crt);
        to_pem(&c2_der, &c2_crt);

        let pe_raw = test_pe(b"differential-uki-payload");
        let pe_in = dir.path().join("in.efi");
        let pe_s1 = dir.path().join("s1.efi");
        let pe_s12 = dir.path().join("s12.efi");
        fs::write(&pe_in, &pe_raw).unwrap();
        assert!(
            Command::new("sbsign")
                .arg("--key")
                .arg(&k1_pem)
                .arg("--cert")
                .arg(&c1_crt)
                .arg("--output")
                .arg(&pe_s1)
                .arg(&pe_in)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("sbsign")
                .arg("--key")
                .arg(&k2_pem)
                .arg("--cert")
                .arg(&c2_crt)
                .arg("--output")
                .arg(&pe_s12)
                .arg(&pe_s1)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        );

        let sbv = |cert: &PathBuf, pe: &PathBuf| -> bool {
            Command::new("sbverify")
                .arg("--cert")
                .arg(cert)
                .arg(pe)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        let s1_bytes = fs::read(&pe_s1).unwrap();
        let s1_hash = pe_authenticode_sha256(&s1_bytes).unwrap();
        let db1 = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&c1_der]);
        let db2 = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&c2_der]);
        assert!(sbv(&c1_crt, &pe_s1));
        assert!(!sbv(&c2_crt, &pe_s1));
        assert!(crate::boot::prospective::verify_signed_pe_with_db(&s1_bytes, &db1, &[]).is_ok());
        assert!(crate::boot::prospective::verify_signed_pe_with_db(&s1_bytes, &db2, &[]).is_err());

        // Differential dbx precedence + db SHA-256 non-interference.
        let other_hash: Hash = Sha256::digest(b"unrelated").into();
        let mut mixed_db = make_esl_list(&EFI_CERT_SHA256_GUID_LE, &[&other_hash]);
        mixed_db.extend_from_slice(&db1);
        assert!(
            crate::boot::prospective::verify_signed_pe_with_db(&s1_bytes, &mixed_db, &[]).is_ok()
        );
        let rev_hash_dbx = make_esl_list(&EFI_CERT_SHA256_GUID_LE, &[&s1_hash]);
        assert!(
            crate::boot::prospective::verify_signed_pe_with_db(&s1_bytes, &mixed_db, &rev_hash_dbx)
                .is_err()
        );

        // Dual-signed PE matches sbverify for each signer individually, fails closed when dbx revokes second signer or both sit in db.
        let s12_bytes = fs::read(&pe_s12).unwrap();
        assert!(sbv(&c1_crt, &pe_s12));
        assert!(sbv(&c2_crt, &pe_s12));
        assert!(crate::boot::prospective::verify_signed_pe_with_db(&s12_bytes, &db1, &[]).is_ok());
        assert!(
            crate::boot::prospective::verify_signed_pe_with_db(&s12_bytes, &db1, &db2).is_err()
        );
        let both_db = make_esl_list(&EFI_CERT_X509_GUID_LE, &[&c1_der, &c2_der]);
        assert!(
            crate::boot::prospective::verify_signed_pe_with_db(&s12_bytes, &both_db, &[]).is_err()
        );
    }
}
