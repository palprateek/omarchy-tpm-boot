#![cfg(feature = "tss-esapi")]

use anyhow::{Result, ensure};
use omafaze_disk::{
    boot::{
        approval::{
            Approval, EmbeddedEnrollment, RootBinding, SignedApprovalBundle,
            detached_approval_digest,
        },
        prospective::{
            FirmwareProfile, ovmf_verified_baseline, pe_authenticode_sha256, prospective_uki_tuple,
        },
    },
    platform::linux::current_boot_id,
    policy::{
        Hash,
        tuple::{
            AnchorPolicy, EARLY_UNLOCK_CLOSED_EVENT, Sha256Name, UkiTuple, approval_message,
            approved_policy, disposable_unseal_policy_ref, extended_anchor, nv_extend_cphash,
            nv_undefine_space_special_cphash, unseal_policy, write_approved_policy,
            writer_grant_tbs,
        },
    },
    tpm::{
        anchor::{Anchor, AnchorDefinition},
        native::{
            NativeTpm, UKI_PCR_SLOTS,
            writer::{
                AnchorExtendRequest, ExtendOutcome, ReconciledLedgerOutcome,
                SerializedGrantAuthority, SerializedGrantLedger, StreamGrantAuthority, WriterGrant,
                WriterGrantAuthority, WriterGrantRequest,
            },
        },
    },
    transaction::{
        tuple_repository::{
            FilesystemCandidatePublisher, Intent, RolloutAuthorities, RolloutPaths,
            RolloutStepOutcome, StagedRolloutInputs, TargetBaseline, clear_completed_rollout,
            execute_active_rollout, request_cancel, stage_rollout,
        },
        tuple_rollout::Rollout,
    },
};
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use tss_esapi::{
    Context, TctiNameConf,
    attributes::ObjectAttributesBuilder,
    constants::{CommandCode, SessionType},
    handles::{
        KeyHandle, NvIndexTpmHandle, ObjectHandle, PcrHandle, PersistentTpmHandle, SessionHandle,
        TpmHandle,
    },
    interface_types::{
        ArithmeticComparison,
        algorithm::{HashingAlgorithm, PublicAlgorithm},
        data_handles::Persistent,
        key_bits::RsaKeyBits,
        reserved_handles::{Hierarchy, NvAuth, Provision},
        session_handles::{AuthSession, PolicySession},
    },
    structures::{
        Digest, DigestList, DigestValues, KeyedHashScheme, MaxNvBuffer, Nonce,
        PcrSelectionListBuilder, Public, PublicBuilder, PublicKeyRsa, PublicKeyedHashParameters,
        PublicRsaParametersBuilder, RsaExponent, RsaScheme, RsaSignature, SensitiveData, Signature,
        SymmetricDefinition, SymmetricDefinitionObject,
    },
    traits::Marshall,
    utils::create_restricted_decryption_rsa_public,
};

const INDEX: u32 = 0x0150_2101;
const OTHER_INDEX: u32 = 0x0150_2102;

fn locate_swtpm_bundle() -> Option<PathBuf> {
    if let Ok(bundle) = std::env::var("OMAFAZE_SWTPM_BUNDLE") {
        let path = PathBuf::from(bundle);
        if path.join("usr/bin/swtpm").is_file() {
            return Some(path);
        }
    }
    let fallback = PathBuf::from("/tmp/opencode/omafaze-tools.cunLsOjE/root");
    if fallback.join("usr/bin/swtpm").is_file() {
        return Some(fallback);
    }
    None
}

fn swtpm_command(args: &[&str]) -> Option<Command> {
    if let Some(bundle) = locate_swtpm_bundle() {
        let mut cmd = Command::new(bundle.join("usr/bin/swtpm"));
        let lib = format!(
            "{}:{}:{}",
            bundle.join("usr/lib").display(),
            bundle.join("usr/lib/swtpm").display(),
            std::env::var("LD_LIBRARY_PATH").unwrap_or_default()
        );
        cmd.env("LD_LIBRARY_PATH", lib);
        cmd.args(args);
        return Some(cmd);
    }
    if Command::new("swtpm").arg("--version").output().is_ok() {
        let mut cmd = Command::new("swtpm");
        cmd.args(args);
        return Some(cmd);
    }
    None
}

struct SwtpmHarness {
    dir: Option<TempDir>,
    sock: PathBuf,
    child: Child,
}

impl SwtpmHarness {
    fn start() -> Option<Self> {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("state")).unwrap();
        Self::start_with_state(dir)
    }

    fn start_with_state(dir: TempDir) -> Option<Self> {
        let state = dir.path().join("state");
        let sock = dir.path().join("tpm.sock");
        let ctrl = dir.path().join("tpm.sock.ctrl");
        let state_arg = format!("dir={}", state.display());
        let server_arg = format!("type=unixio,path={},mode=0600", sock.display());
        let ctrl_arg = format!("type=unixio,path={},mode=0600", ctrl.display());
        let mut cmd = swtpm_command(&[
            "socket",
            "--tpm2",
            "--tpmstate",
            &state_arg,
            "--server",
            &server_arg,
            "--ctrl",
            &ctrl_arg,
            "--flags",
            "not-need-init,startup-clear",
        ])?;
        let child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let harness = Self {
            dir: Some(dir),
            sock,
            child,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if harness.sock.exists() && ctrl.exists() {
                return Some(harness);
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("swtpm sockets did not appear in time");
    }

    fn tcti(&self) -> String {
        format!("swtpm:path={}", self.sock.display())
    }

    fn tpm(&self) -> NativeTpm {
        NativeTpm::connect_tcti(&self.tcti()).unwrap()
    }

    fn raw_context(&self) -> Context {
        let conf: TctiNameConf = self.tcti().parse().unwrap();
        Context::new(conf).unwrap()
    }
}

#[test]
#[ignore = "requires a disposable swtpm bundle"]
fn disposable_tpm_restart_invalidates_saved_policy_session() {
    check_disposable_tpm_restart(true);
    check_disposable_tpm_restart(false);
}

fn check_disposable_tpm_restart(orderly_shutdown: bool) {
    let mut harness = SwtpmHarness::start().expect("requires a disposable swtpm");
    let (_writer, _delete, _approval, _policy, definition, anchor) =
        setup_provisioned_tpm(&harness);
    let mut ctx = harness.raw_context();
    let reset_count = ctx.read_clock().unwrap().clock_info().reset_count();
    let session = ctx
        .start_auth_session(
            None,
            None,
            None,
            SessionType::Policy,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .unwrap()
        .unwrap();
    let saved = ctx
        .context_save(SessionHandle::from(session).into())
        .unwrap();
    drop(ctx);

    // A new client is not a new TPM epoch. Preserve a second saved context
    // to check that the same operation is rejected after the TPM stops.
    let mut ctx = harness.raw_context();
    let restored = ctx.context_load(saved).unwrap();
    let saved = ctx.context_save(restored).unwrap();
    if orderly_shutdown {
        ctx.shutdown(tss_esapi::constants::StartupType::Clear)
            .unwrap();
    }
    drop(ctx);

    // Stop and reap the old fixture before starting another endpoint.
    let dir = harness.dir.take().unwrap();
    drop(harness);
    for socket in ["tpm.sock", "tpm.sock.ctrl"] {
        match fs::remove_file(dir.path().join(socket)) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => panic!("cannot remove stopped fixture socket: {err}"),
        }
    }
    let restarted = SwtpmHarness::start_with_state(dir).unwrap();
    let mut ctx = restarted.raw_context();
    assert!(ctx.read_clock().unwrap().clock_info().reset_count() > reset_count);
    let rejected = ctx.context_load(saved).unwrap_err();
    let tss_esapi::Error::TssError(code) = rejected else {
        panic!("expected TPM ContextLoad rejection, got {rejected}");
    };
    // TPM_RC_INTEGRITY with parameter 1. A transport or ESAPI failure does
    // not demonstrate that the TPM rejected the saved authorization.
    assert_eq!(u32::from(code), 0x1df);
    assert_eq!(
        restarted.tpm().read_rollout_anchor(&definition).unwrap(),
        anchor
    );
}

impl Drop for SwtpmHarness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Clone)]
struct RsaAuthority {
    _dir: std::sync::Arc<TempDir>,
    pem: PathBuf,
    public: Public,
    name: Sha256Name,
}

impl RsaAuthority {
    fn generate(tpm: &mut Context) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pem = dir.path().join("key.pem");
        let der = dir.path().join("key.pub.der");
        assert!(
            Command::new("openssl")
                .args([
                    "genpkey",
                    "-algorithm",
                    "RSA",
                    "-pkeyopt",
                    "rsa_keygen_bits:2048",
                    "-out",
                ])
                .arg(&pem)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("openssl")
                .args(["rsa", "-in"])
                .arg(&pem)
                .args(["-pubout", "-outform", "DER", "-out"])
                .arg(&der)
                .status()
                .unwrap()
                .success()
        );
        let der_bytes = fs::read(&der).unwrap();
        // Extract SubjectPublicKeyInfo RSA modulus (256 bytes at end before 02 03 01 00 01).
        let modulus_offset = der_bytes.len() - 256 - 5;
        let modulus = &der_bytes[modulus_offset..modulus_offset + 256];
        assert_eq!(
            &der_bytes[modulus_offset + 256..],
            &[0x02, 0x03, 0x01, 0x00, 0x01]
        );

        let params = PublicRsaParametersBuilder::new()
            .with_scheme(RsaScheme::RsaSsa(tss_esapi::structures::HashScheme::new(
                HashingAlgorithm::Sha256,
            )))
            .with_key_bits(RsaKeyBits::Rsa2048)
            .with_exponent(RsaExponent::default())
            .with_is_signing_key(true)
            .with_restricted(false)
            .build()
            .unwrap();
        let attrs = tss_esapi::attributes::ObjectAttributesBuilder::new()
            .with_sign_encrypt(true)
            .with_user_with_auth(true)
            .build()
            .unwrap();
        let public = PublicBuilder::new()
            .with_public_algorithm(tss_esapi::interface_types::algorithm::PublicAlgorithm::Rsa)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attrs)
            .with_rsa_parameters(params)
            .with_rsa_unique_identifier(PublicKeyRsa::from_bytes(modulus).unwrap())
            .build()
            .unwrap();

        let loaded = tpm
            .execute_without_session(|ctx| {
                ctx.load_external(None, public.clone(), Hierarchy::Owner)
            })
            .unwrap();
        let raw_name = tpm.tr_get_name(loaded.into()).unwrap();
        tpm.flush_context(ObjectHandle::from(loaded)).unwrap();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&raw_name.value()[2..]);
        Self {
            _dir: std::sync::Arc::new(dir),
            pem,
            public,
            name: Sha256Name::from_digest(digest),
        }
    }

    fn sign_rsassa(&self, message: &[u8]) -> Signature {
        let mut cmd = Command::new("openssl");
        cmd.args(["dgst", "-sha256", "-sign"]).arg(&self.pem);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(message).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        Signature::RsaSsa(
            RsaSignature::create(
                HashingAlgorithm::Sha256,
                PublicKeyRsa::from_bytes(&output.stdout).unwrap(),
            )
            .unwrap(),
        )
    }

    fn sign_write_approval(
        &self,
        closed_tuple: UkiTuple,
        anchor_name: Sha256Name,
        predecessor: Hash,
        commitment: Hash,
        write_policy_ref: Hash,
    ) -> Signature {
        let approved = write_approved_policy(closed_tuple, anchor_name, predecessor, commitment);
        let mut raw = Vec::with_capacity(64);
        raw.extend_from_slice(&approved);
        raw.extend_from_slice(&write_policy_ref);
        self.sign_rsassa(&raw)
    }
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + val.len());
    out.push(tag);
    out.extend_from_slice(&der_len(val.len()));
    out.extend_from_slice(val);
    out
}

fn der_alg(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x30, &[der_tlv(0x06, oid), vec![0x05, 0x00]].concat())
}

fn read_tlv(bytes: &[u8]) -> (u8, &[u8], &[u8], &[u8]) {
    let tag = bytes[0];
    let (hl, vl) = if bytes[1] < 0x80 {
        (2usize, usize::from(bytes[1]))
    } else {
        let nb = usize::from(bytes[1] & 0x7f);
        let mut vl = 0usize;
        for &b in &bytes[2..2 + nb] {
            vl = (vl << 8) | usize::from(b);
        }
        (2 + nb, vl)
    };
    (&bytes[..hl + vl], &bytes[hl..hl + vl], &bytes[hl + vl..]).pipe_tag(tag)
}

trait PipeTag<'a> {
    fn pipe_tag(self, tag: u8) -> (u8, &'a [u8], &'a [u8], &'a [u8]);
}
impl<'a> PipeTag<'a> for (&'a [u8], &'a [u8], &'a [u8]) {
    fn pipe_tag(self, tag: u8) -> (u8, &'a [u8], &'a [u8], &'a [u8]) {
        (tag, self.0, self.1, self.2)
    }
}

const X509_GUID_LE: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];
const SHA256_GUID_LE: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];
const EFI_GLOBAL_GUID_LE: [u8; 16] = [
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
];
const EFI_IMAGE_SECURITY_GUID_LE: [u8; 16] = [
    0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
];
const TPM_ALG_SHA256: u16 = 0x000b;
const EV_NO_ACTION: u32 = 0x0000_0003;
const EV_SEPARATOR: u32 = 0x0000_0004;
const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;
const EV_EFI_ACTION: u32 = 0x8000_0007;
const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00e0;
const OVMF_BOOT_OPTION_ACTION: &[u8] = b"Calling EFI Application from Boot Option";

struct SigningIdentity {
    _dir: TempDir,
    key_pem: PathBuf,
    cert_der: Vec<u8>,
}

impl SigningIdentity {
    fn generate(cn: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key_pem = dir.path().join("signer.pem");
        let cert_der = dir.path().join("signer.der");
        let cnf = dir.path().join("cnf");
        fs::write(&cnf, "[req]\ndistinguished_name=dn\n[dn]\n").unwrap();
        let subj = format!("/CN={cn}");
        assert!(
            Command::new("openssl")
                .args([
                    "req",
                    "-config",
                    cnf.to_str().unwrap(),
                    "-new",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-subj",
                    &subj,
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
        let cert = fs::read(&cert_der).unwrap();
        Self {
            _dir: dir,
            key_pem,
            cert_der: cert,
        }
    }
}

fn build_pe(sections: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut pe = vec![0u8; 0x200];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    let opt = coff + 20;
    pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    let sec_table = opt + 240;
    let size_of_headers = (sec_table + sections.len() * 40).div_ceil(0x200) * 0x200;
    pe.resize(size_of_headers, 0);
    pe[opt + 60..opt + 64].copy_from_slice(&(size_of_headers as u32).to_le_bytes());
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    for (idx, &(name, payload)) in sections.iter().enumerate() {
        let off = pe.len();
        let padded = payload.len().div_ceil(0x200).max(1) * 0x200;
        pe.resize(off + padded, 0);
        pe[off..off + payload.len()].copy_from_slice(payload);
        let e = sec_table + idx * 40;
        pe[e..e + name.len()].copy_from_slice(name);
        pe[e + 8..e + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        pe[e + 16..e + 20].copy_from_slice(&(padded as u32).to_le_bytes());
        pe[e + 20..e + 24].copy_from_slice(&(off as u32).to_le_bytes());
    }
    pe
}

fn sign_pe(unsigned_pe: &[u8], signer: &SigningIdentity) -> Vec<u8> {
    let (_, _, cert_seq, _) = read_tlv(&signer.cert_der);
    let (_, _, mut tbs, _) = read_tlv(cert_seq);
    if tbs[0] == 0xa0 {
        let (_, _, _, rest) = read_tlv(tbs);
        tbs = rest;
    }
    let (_, _, serial, rest) = read_tlv(tbs);
    let (_, _, _, rest) = read_tlv(rest);
    let (_, issuer_tlv, _, _) = read_tlv(rest);

    let mut pe = unsigned_pe.to_vec();
    let pe_hash = pe_authenticode_sha256(&pe).unwrap();
    let oid_pkcs7 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    let oid_spc = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
    let oid_ct = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
    let oid_md = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
    let oid_sha256 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    let oid_rsa = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

    let spc_attr = der_tlv(
        0x30,
        &[
            der_tlv(
                0x06,
                &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f],
            ),
            der_tlv(0x30, &[0x03, 0x01, 0x00]),
        ]
        .concat(),
    );
    let di = der_tlv(
        0x30,
        &[der_alg(&oid_sha256), der_tlv(0x04, &pe_hash)].concat(),
    );
    let spc_seq = der_tlv(0x30, &[spc_attr, di].concat());
    let (_, _, spc_val, _) = read_tlv(&spc_seq);
    let content_md: Hash = Sha256::digest(spc_val).into();
    let encap = der_tlv(
        0x30,
        &[der_tlv(0x06, &oid_spc), der_tlv(0xa0, &spc_seq)].concat(),
    );
    let attrs_body = [
        der_tlv(
            0x30,
            &[
                der_tlv(0x06, &oid_ct),
                der_tlv(0x31, &der_tlv(0x06, &oid_spc)),
            ]
            .concat(),
        ),
        der_tlv(
            0x30,
            &[
                der_tlv(0x06, &oid_md),
                der_tlv(0x31, &der_tlv(0x04, &content_md)),
            ]
            .concat(),
        ),
    ]
    .concat();
    let mut cmd = Command::new("openssl");
    cmd.args(["dgst", "-sha256", "-sign"]).arg(&signer.key_pem);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&der_tlv(0x31, &attrs_body))
        .unwrap();
    let sig_bytes = child.wait_with_output().unwrap().stdout;
    let si = der_tlv(
        0x30,
        &[
            der_tlv(0x02, &[1]),
            der_tlv(0x30, &[issuer_tlv.to_vec(), der_tlv(0x02, serial)].concat()),
            der_alg(&oid_sha256),
            der_tlv(0xa0, &attrs_body),
            der_alg(&oid_rsa),
            der_tlv(0x04, &sig_bytes),
        ]
        .concat(),
    );
    let sd = der_tlv(
        0x30,
        &[
            der_tlv(0x02, &[1]),
            der_tlv(0x31, &der_alg(&oid_sha256)),
            encap,
            der_tlv(0xa0, &signer.cert_der),
            der_tlv(0x31, &si),
        ]
        .concat(),
    );
    let pkcs7 = der_tlv(
        0x30,
        &[der_tlv(0x06, &oid_pkcs7), der_tlv(0xa0, &sd)].concat(),
    );
    let cert_va = pe.len();
    pe.extend_from_slice(&((8 + pkcs7.len()) as u32).to_le_bytes());
    pe.extend_from_slice(&0x0200u16.to_le_bytes());
    pe.extend_from_slice(&0x0002u16.to_le_bytes());
    pe.extend_from_slice(&pkcs7);
    while !(pe.len() - cert_va).is_multiple_of(8) {
        pe.push(0);
    }
    let cert_size = pe.len() - cert_va;
    let opt = 0x84 + 20;
    let cert_dir = opt + 112 + 4 * 8;
    pe[cert_dir..cert_dir + 4].copy_from_slice(&(cert_va as u32).to_le_bytes());
    pe[cert_dir + 4..cert_dir + 8].copy_from_slice(&(cert_size as u32).to_le_bytes());
    pe
}

fn make_esl_entries(guid_le: &[u8; 16], entries: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let sig_size = 16usize + entry.len();
        let list_size = 28usize + sig_size;
        out.extend_from_slice(guid_le);
        out.extend_from_slice(&(list_size as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(sig_size as u32).to_le_bytes());
        out.extend_from_slice(&[0xaa; 16]);
        out.extend_from_slice(entry);
    }
    out
}

fn build_newc_cpio(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut push_entry = |name: &str, mode: u32, data: &[u8]| {
        let mut name_bytes = name.as_bytes().to_vec();
        name_bytes.push(0);
        let hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            1,
            mode,
            0,
            0,
            if mode & 0o170000 == 0o040000 { 2 } else { 1 },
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
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    };
    for &(name, mode, data) in entries {
        push_entry(name, mode, data);
    }
    push_entry("TRAILER!!!", 0, &[]);
    while !out.len().is_multiple_of(512) {
        out.push(0);
    }
    out
}

fn sealed_public(auth_policy: Hash) -> Public {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(false)
        .build()
        .unwrap();
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_auth_policy(Digest::from_bytes(&auth_policy).unwrap())
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::from_bytes(&[0u8; 32]).unwrap())
        .build()
        .unwrap()
}

fn sized_sealed_pub(auth_policy: Hash) -> Vec<u8> {
    let public = sealed_public(auth_policy);
    let marshalled = public.marshall().unwrap();
    let mut sized = (marshalled.len() as u16).to_be_bytes().to_vec();
    sized.extend_from_slice(&marshalled);
    sized
}

fn provision_test_srk_and_sealed(
    ctx: &mut Context,
    auth_policy: Hash,
) -> (u32, Sha256Name, Vec<u8>, Vec<u8>) {
    const TEST_SRK_HANDLE: u32 = 0x8100_0001;
    let p_handle = PersistentTpmHandle::new(TEST_SRK_HANDLE).unwrap();
    let mut parent_obj = match ctx
        .execute_without_session(|c| c.tr_from_tpm_public(TpmHandle::Persistent(p_handle)))
    {
        Ok(existing) => existing,
        Err(_) => {
            let srk_pub = create_restricted_decryption_rsa_public(
                SymmetricDefinitionObject::AES_128_CFB,
                RsaKeyBits::Rsa2048,
                RsaExponent::default(),
            )
            .unwrap();
            let primary = ctx
                .execute_with_nullauth_session(|c| {
                    c.create_primary(Hierarchy::Owner, srk_pub, None, None, None, None)
                })
                .unwrap();
            let persisted = ctx
                .execute_with_nullauth_session(|c| {
                    c.evict_control(
                        Provision::Owner,
                        primary.key_handle.into(),
                        Persistent::Persistent(p_handle),
                    )
                })
                .unwrap();
            let _ = ctx.flush_context(primary.key_handle.into());
            persisted
        }
    };
    let tpm_name = ctx.tr_get_name(parent_obj).unwrap();
    let mut parent_digest = [0u8; 32];
    parent_digest.copy_from_slice(&tpm_name.value()[2..]);
    let parent_name = Sha256Name::from_digest(parent_digest);

    let created = ctx
        .execute_with_nullauth_session(|c| {
            c.create(
                KeyHandle::from(parent_obj),
                sealed_public(auth_policy),
                None,
                Some(SensitiveData::from_bytes(b"luks-test-secret").unwrap()),
                None,
                None,
            )
        })
        .unwrap();
    let _ = ctx.tr_close(&mut parent_obj);

    let pub_marshalled = created.out_public.marshall().unwrap();
    let mut sized_pub = (pub_marshalled.len() as u16).to_be_bytes().to_vec();
    sized_pub.extend_from_slice(&pub_marshalled);
    let priv_body = created.out_private.as_ref();
    let mut sized_priv = (priv_body.len() as u16).to_be_bytes().to_vec();
    sized_priv.extend_from_slice(priv_body);
    (TEST_SRK_HANDLE, parent_name, sized_pub, sized_priv)
}

fn build_enrollment_initrd(
    enrollment: &EmbeddedEnrollment,
    signer_pub: &[u8],
    sealed_pub: &[u8],
    sealed_priv: &[u8],
) -> Vec<u8> {
    let enrollment_json = serde_json::to_vec(enrollment).unwrap();
    build_newc_cpio(&[
        ("etc", 0o040755, &[]),
        ("etc/omafaze-disk", 0o040755, &[]),
        ("etc/omafaze-disk/enrollment", 0o040700, &[]),
        (
            "etc/omafaze-disk/enrollment/enrollment.json",
            0o100600,
            &enrollment_json,
        ),
        (
            "etc/omafaze-disk/enrollment/signer.pub",
            0o100600,
            signer_pub,
        ),
        (
            "etc/omafaze-disk/enrollment/sealed.pub",
            0o100600,
            sealed_pub,
        ),
        (
            "etc/omafaze-disk/enrollment/sealed.priv",
            0o100600,
            sealed_priv,
        ),
    ])
}

fn dummy_sealed_priv() -> Vec<u8> {
    let mut out = (32u16).to_be_bytes().to_vec();
    out.extend_from_slice(&[0xab; 32]);
    out
}

fn efi_variable_event_bytes(guid_le: &[u8; 16], name: &str, data: &[u8]) -> Vec<u8> {
    let name_units: Vec<u16> = name.encode_utf16().collect();
    let mut out = Vec::with_capacity(32 + name_units.len() * 2 + data.len());
    out.extend_from_slice(guid_le);
    out.extend_from_slice(&(name_units.len() as u64).to_le_bytes());
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());
    for unit in name_units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(data);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_ovmf_event_log(
    pk_esl: &[u8],
    kek_esl: &[u8],
    db_esl: &[u8],
    dbx_esl: &[u8],
    matched_authority_entry: &[u8],
    loader_auth: Hash,
    uki_auth: Hash,
    extra: Option<(u32, u32, Hash, &[u8])>,
) -> Vec<u8> {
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
        (&EFI_GLOBAL_GUID_LE, "PK", pk_esl),
        (&EFI_GLOBAL_GUID_LE, "KEK", kek_esl),
        (&EFI_IMAGE_SECURITY_GUID_LE, "db", db_esl),
        (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", dbx_esl),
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
        efi_variable_event_bytes(&EFI_IMAGE_SECURITY_GUID_LE, "db", matched_authority_entry);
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
}

struct TestTargetBundle {
    primary: SigningIdentity,
    alternate: SigningIdentity,
    baseline: TargetBaseline,
    loader: Vec<u8>,
    pk_esl: Vec<u8>,
    kek_esl: Vec<u8>,
    db_esl: Vec<u8>,
    dbx_esl: Vec<u8>,
    authority_esl: Vec<u8>,
    parent_handle: u32,
    parent_name: Sha256Name,
    sealed_pub: Vec<u8>,
    sealed_priv: Vec<u8>,
    candidate_initrd: Vec<u8>,
    candidate_uki: Vec<u8>,
    candidate_tuple: UkiTuple,
    current_uki: Vec<u8>,
    current_tuple: UkiTuple,
    matched_authority_entry: Vec<u8>,
}

impl TestTargetBundle {
    fn new(
        ctx: &mut Context,
        approval_signer: Sha256Name,
        sized_approval_pub: &[u8],
        policy: &AnchorPolicy,
        unseal_ref: Hash,
        root_uuid: [u8; 16],
        include_pcrsig: bool,
    ) -> Self {
        let primary = SigningIdentity::generate("TpmWriterPrimarySB");
        let alternate = SigningIdentity::generate("TpmWriterAlternateSB");
        let raw_loader = build_pe(&[(b".text", b"systemd-boot-fixture")]);
        let loader = sign_pe(&raw_loader, &primary);
        let pk_esl = make_esl_entries(&X509_GUID_LE, &[&primary.cert_der]);
        let kek_esl = pk_esl.clone();
        let db_esl = make_esl_entries(&X509_GUID_LE, &[&primary.cert_der, &alternate.cert_der]);
        let dbx_esl = Vec::new();
        let authority_esl = pk_esl.clone();
        let (parent_handle, parent_name, sealed_pub, sealed_priv) =
            provision_test_srk_and_sealed(ctx, unseal_policy(approval_signer, unseal_ref));
        let enrollment = EmbeddedEnrollment {
            schema_version: 1,
            nv_index: INDEX,
            nv_auth_policy: policy.authorization_policy(),
            parent_handle,
            parent_name,
            signer_name: approval_signer,
            policy_ref: unseal_ref,
            device: PathBuf::from("/dev/vdb"),
            root_uuid,
        };
        let candidate_initrd =
            build_enrollment_initrd(&enrollment, sized_approval_pub, &sealed_pub, &sealed_priv);
        let candidate_uki =
            Self::build_uki_with_initrd(&primary, &candidate_initrd, include_pcrsig);
        let current_initrd = b"previous-initrd";
        let current_uki = Self::build_uki_with_initrd(&primary, current_initrd, false);
        let verified = ovmf_verified_baseline(
            &pk_esl,
            &kek_esl,
            &db_esl,
            &dbx_esl,
            &authority_esl,
            &loader,
            &candidate_uki,
        )
        .unwrap();
        let candidate_tuple = prospective_uki_tuple(
            verified.pre_uki_pcr4,
            verified.pcr7,
            [0u8; 32],
            &candidate_uki,
        )
        .unwrap();
        let current_verified = ovmf_verified_baseline(
            &pk_esl,
            &kek_esl,
            &db_esl,
            &dbx_esl,
            &authority_esl,
            &loader,
            &current_uki,
        )
        .unwrap();
        let current_tuple = prospective_uki_tuple(
            current_verified.pre_uki_pcr4,
            current_verified.pcr7,
            [0u8; 32],
            &current_uki,
        )
        .unwrap();
        Self {
            primary,
            alternate,
            baseline: TargetBaseline {
                schema_version: 1,
                profile: FirmwareProfile::OvmfSystemdStubV1,
            },
            loader,
            pk_esl,
            kek_esl,
            db_esl,
            dbx_esl,
            authority_esl,
            parent_handle,
            parent_name,
            sealed_pub,
            sealed_priv,
            candidate_initrd,
            candidate_uki,
            candidate_tuple,
            current_uki,
            current_tuple,
            matched_authority_entry: verified.loader_authority,
        }
    }

    fn build_uki_with_initrd(
        signer: &SigningIdentity,
        initrd: &[u8],
        include_pcrsig: bool,
    ) -> Vec<u8> {
        let sections: Vec<(&[u8], &[u8])> = if include_pcrsig {
            vec![
                (b".linux", b"kernel"),
                (b".cmdline", b"omafaze.unlock=1 rw\0"),
                (b".initrd", initrd),
                (b".pcrsig", b"sig"),
            ]
        } else {
            vec![
                (b".linux", b"kernel"),
                (b".cmdline", b"omafaze.unlock=1 rw\0"),
                (b".initrd", initrd),
            ]
        };
        sign_pe(&build_pe(&sections), signer)
    }

    fn extend_live_candidate_pcrs(&self, ctx: &mut Context) {
        for (guid, name, val) in [
            (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8][..]),
            (&EFI_GLOBAL_GUID_LE, "PK", &self.pk_esl),
            (&EFI_GLOBAL_GUID_LE, "KEK", &self.kek_esl),
            (&EFI_IMAGE_SECURITY_GUID_LE, "db", &self.db_esl),
            (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", &self.dbx_esl),
        ] {
            extend_pcr(
                ctx,
                PcrHandle::Pcr7,
                &efi_variable_event_bytes(guid, name, val),
            );
        }
        extend_pcr(ctx, PcrHandle::Pcr7, &[0u8; 4]);
        extend_pcr(
            ctx,
            PcrHandle::Pcr7,
            &efi_variable_event_bytes(
                &EFI_IMAGE_SECURITY_GUID_LE,
                "db",
                &self.matched_authority_entry,
            ),
        );

        extend_pcr(ctx, PcrHandle::Pcr4, OVMF_BOOT_OPTION_ACTION);
        extend_pcr(ctx, PcrHandle::Pcr4, &[0u8; 4]);
        extend_pcr_digest(
            ctx,
            PcrHandle::Pcr4,
            pe_authenticode_sha256(&self.loader).unwrap(),
        );
        extend_pcr_digest(
            ctx,
            PcrHandle::Pcr4,
            pe_authenticode_sha256(&self.candidate_uki).unwrap(),
        );

        for event in [
            &b".linux\0"[..],
            &b"kernel"[..],
            &b".cmdline\0"[..],
            &b"omafaze.unlock=1 rw\0"[..],
            &b".initrd\0"[..],
            &self.candidate_initrd[..],
        ] {
            extend_pcr(ctx, PcrHandle::Pcr11, event);
        }
    }

    fn event_log_for_current(&self, extra: Option<(u32, u32, Hash, &[u8])>) -> Vec<u8> {
        build_ovmf_event_log(
            &self.pk_esl,
            &self.kek_esl,
            &self.db_esl,
            &self.dbx_esl,
            &self.matched_authority_entry,
            pe_authenticode_sha256(&self.loader).unwrap(),
            pe_authenticode_sha256(&self.current_uki).unwrap(),
            extra,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_inputs<'a>(
        &'a self,
        intent: &'a Intent,
        authorities: &'a RolloutAuthorities,
        approval_signer_pub: &'a [u8],
        writer_signer_pub: &'a [u8],
        tr: (&'a [u8], &'a [u8], &'a [u8], &'a [u8]),
        fn_sigs: (&'a [u8], &'a [u8], &'a [u8], &'a [u8]),
    ) -> StagedRolloutInputs<'a> {
        StagedRolloutInputs {
            intent,
            authorities,
            approval_signer_pub,
            writer_signer_pub,
            candidate_uki: &self.candidate_uki,
            target_baseline: &self.baseline,
            target_loader: &self.loader,
            target_pk_esl: &self.pk_esl,
            target_kek_esl: &self.kek_esl,
            target_db_esl: &self.db_esl,
            target_dbx_esl: &self.dbx_esl,
            target_dbx_predecessor_esl: None,
            target_dbx_update: None,
            target_dbx_recovery: None,
            target_authority_esl: &self.authority_esl,
            target_event_log: None,
            target_current_uki: None,
            transition_approval_json: tr.0,
            transition_metadata_sig: tr.1,
            transition_policy_sig: tr.2,
            transition_write_sig: Some(tr.3),
            final_approval_json: fn_sigs.0,
            final_metadata_sig: fn_sigs.1,
            final_policy_sig: fn_sigs.2,
            final_write_sig: Some(fn_sigs.3),
            cancel_approval_json: None,
            cancel_metadata_sig: None,
            cancel_policy_sig: None,
            cancel_write_sig: None,
            recovery_auth_json: None,
            recovery_auth_sig: None,
            insyde_credentials: None,
        }
    }
}

struct RolloutSignedMaterials {
    intent: Intent,
    authorities: RolloutAuthorities,
    sized_approval_pub: Vec<u8>,
    sized_writer_pub: Vec<u8>,
    tr_json: Vec<u8>,
    tr_meta: Vec<u8>,
    tr_pol: Vec<u8>,
    tr_write: Vec<u8>,
    fn_json: Vec<u8>,
    fn_meta: Vec<u8>,
    fn_pol: Vec<u8>,
    fn_write: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn build_rollout_signed_materials(
    writer: &RsaAuthority,
    approval: &RsaAuthority,
    policy: &AnchorPolicy,
    anchor0: Anchor,
    unseal_ref: Hash,
    nonce: Hash,
    pub_boot: [u8; 16],
    root: RootBinding,
    old_tuple: UkiTuple,
    candidate_tuple: UkiTuple,
    candidate_uki: &[u8],
) -> RolloutSignedMaterials {
    let manifest: Hash = Sha256::digest(candidate_uki).into();
    let rollout = Rollout::new(
        anchor0,
        nonce,
        root.bind_manifest(manifest),
        old_tuple,
        candidate_tuple,
        pub_boot,
    )
    .unwrap();
    let transition_anchor = rollout.transition_anchor().value;
    let final_anchor = rollout.final_anchor().value;

    let approval_bytes = approval.public.marshall().unwrap();
    let mut sized_approval_pub = (approval_bytes.len() as u16).to_be_bytes().to_vec();
    sized_approval_pub.extend_from_slice(&approval_bytes);
    let writer_bytes = writer.public.marshall().unwrap();
    let mut sized_writer_pub = (writer_bytes.len() as u16).to_be_bytes().to_vec();
    sized_writer_pub.extend_from_slice(&writer_bytes);

    let intent = Intent {
        schema_version: 1,
        nv_index: INDEX,
        nv_auth_policy: policy.authorization_policy(),
        predecessor: anchor0.value,
        nonce,
        manifest,
        previous_boot_tuple: old_tuple,
        candidate_tuple,
        publication_boot: pub_boot,
        root,
    };
    let authorities = RolloutAuthorities {
        schema_version: 1,
        approval_signer: approval.name,
        unseal_policy_ref: unseal_ref,
        anchor_policy: *policy,
        header_bytes: 16 * 1024 * 1024,
    };

    let build_epoch = |anchor_val: Hash, old_opt: Option<UkiTuple>| {
        let app = Approval {
            schema_version: 1,
            anchor: anchor_val,
            old: old_opt,
            candidate: candidate_tuple,
            artifacts_sha256: manifest,
            root,
            header_bytes: authorities.header_bytes,
        };
        let raw = serde_json::to_vec(&app).unwrap();
        let meta = approval
            .sign_rsassa(&[&b"omafaze-disk/detached-approval/v1\0"[..], &raw[..]].concat())
            .marshall()
            .unwrap();
        let approved = approved_policy(old_opt, candidate_tuple, anchor0.name, anchor_val);
        let pol = approval
            .sign_rsassa(&[&approved[..], &unseal_ref[..]].concat())
            .marshall()
            .unwrap();
        (raw, meta, pol)
    };
    let (tr_json, tr_meta, tr_pol) = build_epoch(transition_anchor, Some(old_tuple));
    let (fn_json, fn_meta, fn_pol) = build_epoch(final_anchor, None);

    let tr_commit = match rollout.reconcile(
        omafaze_disk::transaction::tuple_rollout::Phase::TransitionIntent,
        &omafaze_disk::transaction::tuple_rollout::Observations {
            anchor: Some(anchor0),
            storage_reconciled: true,
            candidate_staged: true,
            candidate_published: false,
            final_policy_staged: false,
            current_boot: Some(pub_boot),
            boot: None,
            unlock_phase_closed: true,
        },
    ) {
        omafaze_disk::transaction::tuple_rollout::Action::ExtendTransition { commitment } => {
            commitment
        }
        _ => panic!("expected transition commitment"),
    };
    let fn_commit = match rollout.reconcile(
        omafaze_disk::transaction::tuple_rollout::Phase::FinalizationIntent,
        &omafaze_disk::transaction::tuple_rollout::Observations {
            anchor: Some(rollout.transition_anchor()),
            storage_reconciled: true,
            candidate_staged: true,
            candidate_published: true,
            final_policy_staged: true,
            current_boot: Some([0xbb; 16]),
            boot: Some(omafaze_disk::transaction::tuple_rollout::ObservedBoot {
                id: [0xbb; 16],
                tuple: candidate_tuple,
                method: omafaze_disk::transaction::tuple_rollout::UnlockMethod::IntendedTpmToken,
                unlock_anchor: rollout.transition_anchor(),
            }),
            unlock_phase_closed: true,
        },
    ) {
        omafaze_disk::transaction::tuple_rollout::Action::ExtendFinalization { commitment } => {
            commitment
        }
        _ => panic!("expected finalization commitment"),
    };

    let tr_write = writer
        .sign_write_approval(
            old_tuple.closed(),
            anchor0.name,
            anchor0.value,
            tr_commit,
            policy.write_policy_ref,
        )
        .marshall()
        .unwrap();
    let fn_write = writer
        .sign_write_approval(
            candidate_tuple.closed(),
            anchor0.name,
            transition_anchor,
            fn_commit,
            policy.write_policy_ref,
        )
        .marshall()
        .unwrap();

    RolloutSignedMaterials {
        intent,
        authorities,
        sized_approval_pub,
        sized_writer_pub,
        tr_json,
        tr_meta,
        tr_pol,
        tr_write,
        fn_json,
        fn_meta,
        fn_pol,
        fn_write,
    }
}

fn extend_pcr_digest(ctx: &mut Context, slot: PcrHandle, digest: [u8; 32]) {
    let mut digests = DigestValues::new();
    digests.set(
        HashingAlgorithm::Sha256,
        Digest::from_bytes(&digest).unwrap(),
    );
    ctx.execute_with_nullauth_session(|ctx| ctx.pcr_extend(slot, digests))
        .unwrap();
}

struct TestGrantSigner<'a> {
    authority: &'a RsaAuthority,
    expected_phase: Option<&'a str>,
    forced_expiration: Option<i32>,
    captured_grants: Vec<(WriterGrantRequest, WriterGrant)>,
}

impl<'a> TestGrantSigner<'a> {
    fn new(authority: &'a RsaAuthority) -> Self {
        Self {
            authority,
            expected_phase: None,
            forced_expiration: None,
            captured_grants: Vec::new(),
        }
    }
}

impl WriterGrantAuthority for TestGrantSigner<'_> {
    fn issue_grant(&mut self, request: &WriterGrantRequest) -> Result<WriterGrant> {
        if let Some(expected) = self.expected_phase {
            ensure!(request.phase == expected, "Unexpected rollout phase");
        }
        let expiration_secs = self.forced_expiration.unwrap_or(request.expiration_secs);
        let tbs = writer_grant_tbs(
            &request.nonce_tpm,
            expiration_secs,
            request.cp_hash,
            request.grant_ref,
        );
        let signature = self.authority.sign_rsassa(&tbs);
        let grant = WriterGrant {
            expiration_secs,
            signature,
        };
        self.captured_grants.push((request.clone(), grant.clone()));
        Ok(grant)
    }
}

struct ReplayAuthority(WriterGrant);

impl WriterGrantAuthority for ReplayAuthority {
    fn issue_grant(&mut self, _: &WriterGrantRequest) -> Result<WriterGrant> {
        Ok(self.0.clone())
    }
}

fn extend_pcr(ctx: &mut Context, slot: PcrHandle, event: &[u8]) {
    let digest = Sha256::digest(event);
    let mut digests = DigestValues::new();
    digests.set(
        HashingAlgorithm::Sha256,
        Digest::from_bytes(&digest).unwrap(),
    );
    ctx.execute_with_nullauth_session(|ctx| ctx.pcr_extend(slot, digests))
        .unwrap();
}

fn current_tuple(tpm: &mut NativeTpm) -> UkiTuple {
    tpm.early_pcr_observation().unwrap().tuple
}

fn setup_provisioned_tpm(
    harness: &SwtpmHarness,
) -> (
    RsaAuthority,
    RsaAuthority,
    RsaAuthority,
    AnchorPolicy,
    AnchorDefinition,
    Anchor,
) {
    let mut ctx = harness.raw_context();
    let writer = RsaAuthority::generate(&mut ctx);
    let delete = RsaAuthority::generate(&mut ctx);
    let approval = RsaAuthority::generate(&mut ctx);
    let policy = AnchorPolicy {
        writer_signer: writer.name,
        delete_signer: delete.name,
        genesis_ref: [0x11; 32],
        write_policy_ref: [0x22; 32],
        grant_ref: [0x33; 32],
        delete_ref: [0x44; 32],
    };
    let mut tpm = harness.tpm();
    let definition = tpm.define_rollout_anchor(INDEX, &policy).unwrap();
    let mut signer = TestGrantSigner::new(&writer);
    let anchor = tpm
        .genesis_rollout_anchor(
            &definition,
            &policy,
            &writer.public,
            [0xaa; 32],
            &mut signer,
        )
        .unwrap();
    (writer, delete, approval, policy, definition, anchor)
}

#[test]
fn close_gated_writer_lifecycle_stream_grant_idempotency_and_delete() {
    let Some(harness) = SwtpmHarness::start() else {
        return;
    };
    let (writer, delete, _approval, policy, definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut ctx = harness.raw_context();
    let mut tpm = harness.tpm();

    // Boot 1 open phase -> close early unlock.
    extend_pcr(&mut ctx, PcrHandle::Pcr4, b"uki-1");
    extend_pcr(&mut ctx, PcrHandle::Pcr11, b"uki-1-sections");
    let open1 = current_tuple(&mut tpm);
    let closed1 = open1.closed();

    // Before PCR 11 closure, transition extend must fail closed.
    let commit1 = [0x10; 32];
    let sig1 = writer.sign_write_approval(
        closed1,
        anchor0.name,
        anchor0.value,
        commit1,
        policy.write_policy_ref,
    );
    let mut grant_signer = TestGrantSigner::new(&writer);
    assert!(
        tpm.extend_rollout_anchor(
            AnchorExtendRequest {
                definition,
                anchor_policy: policy,
                writer_signer: &writer.public,
                closed_tuple: closed1,
                predecessor: anchor0.value,
                commitment: commit1,
                write_policy_signature: Some(sig1.clone()),
                phase: "transition",
                grant_ttl_secs: Some(30),
            },
            &mut grant_signer,
        )
        .is_err()
    );
    assert_eq!(tpm.read_rollout_anchor(&definition).unwrap(), anchor0);

    // Close early unlock phase, then transition extend succeeds via StreamGrantAuthority.
    extend_pcr(&mut ctx, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    assert_eq!(current_tuple(&mut tpm), closed1);

    let (client, server) = UnixStream::pair().unwrap();
    let server_pem = writer.pem.clone();
    let server_handle = thread::spawn(move || {
        let mut reader = BufReader::new(server.try_clone().unwrap());
        let mut writer_stream = server;
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let req: WriterGrantRequest = serde_json::from_str(&line).unwrap();
        let tbs = writer_grant_tbs(
            &req.nonce_tpm,
            req.expiration_secs,
            req.cp_hash,
            req.grant_ref,
        );
        let mut child = Command::new("openssl")
            .args(["dgst", "-sha256", "-sign"])
            .arg(&server_pem)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&tbs).unwrap();
        let sig_raw = child.wait_with_output().unwrap().stdout;
        let tpm_sig = Signature::RsaSsa(
            RsaSignature::create(
                HashingAlgorithm::Sha256,
                PublicKeyRsa::from_bytes(&sig_raw).unwrap(),
            )
            .unwrap(),
        );
        let wire = serde_json::json!({
            "schema_version": 1,
            "expiration_secs": req.expiration_secs,
            "nonce_tpm": req.nonce_tpm,
            "signature_bytes": tpm_sig.marshall().unwrap(),
        });
        writeln!(writer_stream, "{}", wire).unwrap();
        writer_stream.flush().unwrap();
    });

    let mut stream_authority = StreamGrantAuthority::new(client);
    let outcome = tpm
        .extend_rollout_anchor(
            AnchorExtendRequest {
                definition,
                anchor_policy: policy,
                writer_signer: &writer.public,
                closed_tuple: closed1,
                predecessor: anchor0.value,
                commitment: commit1,
                write_policy_signature: Some(sig1.clone()),
                phase: "transition",
                grant_ttl_secs: Some(30),
            },
            &mut stream_authority,
        )
        .unwrap();
    server_handle.join().unwrap();

    let anchor1 = match outcome {
        ExtendOutcome::Extended(a) => a,
        other => panic!("expected Extended, got {other:?}"),
    };
    assert_eq!(anchor1.value, extended_anchor(anchor0.value, commit1));

    // Re-running the same transition request must reconcile idempotently without extending again.
    let mut unused_signer = TestGrantSigner::new(&writer);
    let idem = tpm
        .extend_rollout_anchor(
            AnchorExtendRequest {
                definition,
                anchor_policy: policy,
                writer_signer: &writer.public,
                closed_tuple: closed1,
                predecessor: anchor0.value,
                commitment: commit1,
                write_policy_signature: Some(sig1),
                phase: "transition",
                grant_ttl_secs: Some(30),
            },
            &mut unused_signer,
        )
        .unwrap();
    assert_eq!(idem, ExtendOutcome::AlreadyCommitted(anchor1));
    assert!(unused_signer.captured_grants.is_empty());

    // Finalization extend after candidate close.
    let commit2 = [0x20; 32];
    let sig2 = writer.sign_write_approval(
        closed1,
        anchor1.name,
        anchor1.value,
        commit2,
        policy.write_policy_ref,
    );
    let out2 = tpm
        .extend_rollout_anchor(
            AnchorExtendRequest {
                definition,
                anchor_policy: policy,
                writer_signer: &writer.public,
                closed_tuple: closed1,
                predecessor: anchor1.value,
                commitment: commit2,
                write_policy_signature: Some(sig2),
                phase: "finalization",
                grant_ttl_secs: Some(30),
            },
            &mut grant_signer,
        )
        .unwrap();
    assert_eq!(
        out2,
        ExtendOutcome::Extended(Anchor {
            name: anchor1.name,
            value: extended_anchor(anchor1.value, commit2),
        })
    );

    // Separate delete signer deletes under Platform auth; writer signer cannot delete.
    let mut wrong_delete = TestGrantSigner::new(&writer);
    assert!(
        tpm.delete_rollout_anchor(&definition, &policy, &writer.public, &mut wrong_delete)
            .is_err()
    );
    // Deletion grant cpHash for OTHER_INDEX cannot delete INDEX.
    struct BadCpHashAuthority<'a>(&'a RsaAuthority, u32);
    impl WriterGrantAuthority for BadCpHashAuthority<'_> {
        fn issue_grant(&mut self, request: &WriterGrantRequest) -> Result<WriterGrant> {
            let fake_name = Sha256Name::from_digest([0x55; 32]);
            let fake_cp = nv_undefine_space_special_cphash(fake_name);
            assert!(request.cp_hash.is_some());
            assert_eq!(self.1, request.nv_index);
            let tbs = writer_grant_tbs(&request.nonce_tpm, 30, Some(fake_cp), request.grant_ref);
            Ok(WriterGrant {
                expiration_secs: 30,
                signature: self.0.sign_rsassa(&tbs),
            })
        }
    }
    assert!(
        tpm.delete_rollout_anchor(
            &definition,
            &policy,
            &delete.public,
            &mut BadCpHashAuthority(&delete, INDEX),
        )
        .is_err()
    );
    // Wrong NV definition rejected before contacting delete authority.
    let mut wrong_def_auth = TestGrantSigner::new(&delete);
    let wrong_def = AnchorDefinition {
        index: INDEX,
        authorization_policy: [0x99; 32],
    };
    let wrong_pol = AnchorPolicy {
        writer_signer: Sha256Name::from_digest([0x01; 32]),
        delete_signer: delete.name,
        genesis_ref: [0x11; 32],
        write_policy_ref: [0x22; 32],
        grant_ref: [0x33; 32],
        delete_ref: [0x44; 32],
    };
    assert!(
        tpm.delete_rollout_anchor(&wrong_def, &wrong_pol, &delete.public, &mut wrong_def_auth)
            .is_err()
    );
    assert!(wrong_def_auth.captured_grants.is_empty());

    let mut del_signer = TestGrantSigner::new(&delete);
    tpm.delete_rollout_anchor(&definition, &policy, &delete.public, &mut del_signer)
        .unwrap();
    assert!(tpm.read_rollout_anchor(&definition).is_err());
}

#[test]
fn adversarial_sessions_clock_expiry_replay_genesis_and_altered_commands_rejected() {
    let Some(harness) = SwtpmHarness::start() else {
        return;
    };
    let (writer, _delete, approval_key, policy, definition, anchor0) =
        setup_provisioned_tpm(&harness);
    let mut ctx = harness.raw_context();
    let mut tpm = harness.tpm();

    // 1. Genesis branch cannot be replayed once WRITTEN=1.
    let mut genesis_replay = TestGrantSigner::new(&writer);
    assert!(
        tpm.genesis_rollout_anchor(
            &definition,
            &policy,
            &writer.public,
            [0xbb; 32],
            &mut genesis_replay,
        )
        .is_err()
    );
    assert_eq!(tpm.read_rollout_anchor(&definition).unwrap(), anchor0);

    // 1b. Open-phase session saved before PCR 11 close cannot satisfy write PolicyAuthorize after close.
    let open_tuple = current_tuple(&mut tpm);
    let closed_preview = open_tuple.closed();
    let open_commit = [0x66; 32];
    let open_approved =
        write_approved_policy(closed_preview, anchor0.name, anchor0.value, open_commit);
    let open_write_sig = writer.sign_write_approval(
        closed_preview,
        anchor0.name,
        anchor0.value,
        open_commit,
        policy.write_policy_ref,
    );
    let open_sess = ctx
        .execute_without_session(|c| {
            c.start_auth_session(
                None,
                None,
                None,
                SessionType::Policy,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
        })
        .unwrap()
        .unwrap();
    let open_ps = PolicySession::try_from(open_sess).unwrap();
    let open_sel = PcrSelectionListBuilder::new()
        .with_selection(HashingAlgorithm::Sha256, &UKI_PCR_SLOTS)
        .build()
        .unwrap();
    let mut open_h = Sha256::new();
    for v in open_tuple.values {
        open_h.update(v);
    }
    let open_pcr_dig = Digest::from_bytes(&open_h.finalize()).unwrap();
    ctx.execute_without_session(|c| c.policy_pcr(open_ps, open_pcr_dig, open_sel))
        .unwrap();
    let open_saved = ctx
        .context_save(SessionHandle::from(open_sess).into())
        .unwrap();

    // Close early unlock phase cleanly.
    extend_pcr(&mut ctx, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    let closed = current_tuple(&mut tpm);
    assert_eq!(closed, closed_preview);

    // Restoring the open-phase session after close cannot satisfy PolicyAuthorize for closed_tuple.
    let restored_open = ctx.context_load(open_saved).unwrap();
    let restored_open_ps = PolicySession::try_from(
        AuthSession::create(
            SessionType::Policy,
            SessionHandle::from(restored_open),
            HashingAlgorithm::Sha256,
        )
        .unwrap(),
    )
    .unwrap();
    let pre_nv = ctx
        .execute_without_session(|c| {
            c.tr_from_tpm_public(TpmHandle::NvIndex(NvIndexTpmHandle::new(INDEX).unwrap()))
        })
        .unwrap();
    let pre_wh = ctx
        .execute_without_session(|c| c.load_external(None, writer.public.clone(), Hierarchy::Owner))
        .unwrap();
    let pre_wn = ctx.tr_get_name(pre_wh.into()).unwrap();
    ctx.execute_with_nullauth_session(|c| {
        c.policy_nv(
            restored_open_ps,
            NvAuth::NvIndex(pre_nv.into()),
            pre_nv.into(),
            Digest::from_bytes(&anchor0.value).unwrap(),
            0,
            ArithmeticComparison::Eq,
        )
    })
    .unwrap();
    let open_cp = nv_extend_cphash(anchor0.name, open_commit);
    ctx.execute_without_session(|c| {
        c.policy_cp_hash(restored_open_ps, Digest::from_bytes(&open_cp).unwrap())
    })
    .unwrap();
    let open_tkt = ctx
        .execute_without_session(|c| {
            c.verify_signature(
                pre_wh,
                Digest::from_bytes(&approval_message(open_approved, policy.write_policy_ref))
                    .unwrap(),
                open_write_sig,
            )
        })
        .unwrap();
    assert!(
        ctx.execute_without_session(|c| {
            c.policy_authorize(
                restored_open_ps,
                Digest::from_bytes(&open_approved).unwrap(),
                Nonce::from_bytes(&policy.write_policy_ref).unwrap(),
                &pre_wn,
                open_tkt,
            )
        })
        .is_err()
    );
    ctx.flush_context(restored_open).unwrap();
    ctx.flush_context(pre_wh.into()).unwrap();
    let mut pre_nv_obj = pre_nv;
    ctx.tr_close(&mut pre_nv_obj).unwrap();

    // 2. Wrong authority (`approval_key` instead of `writer`) cannot authorize or grant writes.
    let commit = [0x55; 32];
    let bad_write_sig = approval_key.sign_write_approval(
        closed,
        anchor0.name,
        anchor0.value,
        commit,
        policy.write_policy_ref,
    );
    let mut bad_grant_signer = TestGrantSigner::new(&approval_key);
    assert!(
        tpm.extend_rollout_anchor(
            AnchorExtendRequest {
                definition,
                anchor_policy: policy,
                writer_signer: &approval_key.public,
                closed_tuple: closed,
                predecessor: anchor0.value,
                commitment: commit,
                write_policy_signature: Some(bad_write_sig),
                phase: "transition",
                grant_ttl_secs: Some(30),
            },
            &mut bad_grant_signer,
        )
        .is_err()
    );

    // 3. Stale predecessor (`PolicyNV`) rejected.
    let stale_pred = [0x01; 32];
    let stale_sig = writer.sign_write_approval(
        closed,
        anchor0.name,
        stale_pred,
        commit,
        policy.write_policy_ref,
    );
    let mut signer = TestGrantSigner::new(&writer);
    assert!(
        tpm.extend_rollout_anchor(
            AnchorExtendRequest {
                definition,
                anchor_policy: policy,
                writer_signer: &writer.public,
                closed_tuple: closed,
                predecessor: stale_pred,
                commitment: commit,
                write_policy_signature: Some(stale_sig),
                phase: "transition",
                grant_ttl_secs: Some(30),
            },
            &mut signer,
        )
        .is_err()
    );

    // 4. Expired PolicySigned grant rejected (`TPM_RC_EXPIRED`).
    let valid_sig = writer.sign_write_approval(
        closed,
        anchor0.name,
        anchor0.value,
        commit,
        policy.write_policy_ref,
    );
    struct DelayedGrantAuthority<'a> {
        inner: TestGrantSigner<'a>,
    }
    impl WriterGrantAuthority for DelayedGrantAuthority<'_> {
        fn issue_grant(&mut self, request: &WriterGrantRequest) -> Result<WriterGrant> {
            let mut req = request.clone();
            req.expiration_secs = 1;
            let grant = self.inner.issue_grant(&req)?;
            thread::sleep(Duration::from_millis(1600));
            Ok(grant)
        }
    }
    let mut delayed = DelayedGrantAuthority {
        inner: TestGrantSigner::new(&writer),
    };
    assert!(
        tpm.extend_rollout_anchor(
            AnchorExtendRequest {
                definition,
                anchor_policy: policy,
                writer_signer: &writer.public,
                closed_tuple: closed,
                predecessor: anchor0.value,
                commitment: commit,
                write_policy_signature: Some(valid_sig.clone()),
                phase: "transition",
                grant_ttl_secs: Some(1),
            },
            &mut delayed,
        )
        .is_err()
    );
    assert_eq!(tpm.read_rollout_anchor(&definition).unwrap(), anchor0);
    let captured_grant = delayed.inner.captured_grants.pop().unwrap().1;

    // 5. Replaying that captured WriterGrant in a new session (different nonceTPM) fails.
    let mut replay = ReplayAuthority(WriterGrant {
        expiration_secs: 1,
        signature: captured_grant.signature,
    });
    assert!(
        tpm.extend_rollout_anchor(
            AnchorExtendRequest {
                definition,
                anchor_policy: policy,
                writer_signer: &writer.public,
                closed_tuple: closed,
                predecessor: anchor0.value,
                commitment: commit,
                write_policy_signature: Some(valid_sig.clone()),
                phase: "transition",
                grant_ttl_secs: Some(30),
            },
            &mut replay,
        )
        .is_err()
    );
    assert_eq!(tpm.read_rollout_anchor(&definition).unwrap(), anchor0);

    // 6. Altered command / altered commitment / wrong NV index / skipped PolicyPCR / saved pre-change session.
    // Define OTHER_INDEX with the exact same policy and genesis commitment to isolate Name/cpHash binding.
    let other_def = tpm.define_rollout_anchor(OTHER_INDEX, &policy).unwrap();
    let mut other_genesis = TestGrantSigner::new(&writer);
    tpm.genesis_rollout_anchor(
        &other_def,
        &policy,
        &writer.public,
        [0xaa; 32],
        &mut other_genesis,
    )
    .unwrap();

    let nv_handle = ctx
        .execute_without_session(|c| {
            c.tr_from_tpm_public(TpmHandle::NvIndex(NvIndexTpmHandle::new(INDEX).unwrap()))
        })
        .unwrap();
    let other_handle = ctx
        .execute_without_session(|c| {
            c.tr_from_tpm_public(TpmHandle::NvIndex(
                NvIndexTpmHandle::new(OTHER_INDEX).unwrap(),
            ))
        })
        .unwrap();
    let writer_handle = ctx
        .execute_without_session(|c| c.load_external(None, writer.public.clone(), Hierarchy::Owner))
        .unwrap();
    let writer_name = ctx.tr_get_name(writer_handle.into()).unwrap();

    // 6a. Skipping PolicyPCR causes PolicyAuthorize to fail.
    let session = ctx
        .execute_without_session(|c| {
            c.start_auth_session(
                None,
                None,
                None,
                SessionType::Policy,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
        })
        .unwrap()
        .unwrap();
    let p_sess = PolicySession::try_from(session).unwrap();
    let approved = write_approved_policy(closed, anchor0.name, anchor0.value, commit);
    let msg = approval_message(approved, policy.write_policy_ref);
    let ticket = ctx
        .execute_without_session(|c| {
            c.verify_signature(
                writer_handle,
                Digest::from_bytes(&msg).unwrap(),
                valid_sig.clone(),
            )
        })
        .unwrap();
    assert!(
        ctx.execute_without_session(|c| {
            c.policy_authorize(
                p_sess,
                Digest::from_bytes(&approved).unwrap(),
                Nonce::from_bytes(&policy.write_policy_ref).unwrap(),
                &writer_name,
                ticket,
            )
        })
        .is_err()
    );
    ctx.flush_context(SessionHandle::from(session).into())
        .unwrap();

    // 6b. Fresh fully-authorized session for `commit` at `INDEX` rejects altered commitment & wrong NV index.
    let mut build_authorized_session = |target_commit: Hash| -> (
        tss_esapi::interface_types::session_handles::AuthSession,
        Digest,
    ) {
        let sess = ctx
            .execute_without_session(|c| {
                c.start_auth_session(
                    None,
                    None,
                    None,
                    SessionType::Policy,
                    SymmetricDefinition::AES_128_CFB,
                    HashingAlgorithm::Sha256,
                )
            })
            .unwrap()
            .unwrap();
        let ps = PolicySession::try_from(sess).unwrap();
        let sel = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &UKI_PCR_SLOTS)
            .build()
            .unwrap();
        let mut h = Sha256::new();
        for v in closed.values {
            h.update(v);
        }
        let pcr_dig = Digest::from_bytes(&h.finalize()).unwrap();
        ctx.execute_without_session(|c| c.policy_pcr(ps, pcr_dig, sel))
            .unwrap();
        ctx.execute_with_nullauth_session(|c| {
            c.policy_nv(
                ps,
                NvAuth::NvIndex(nv_handle.into()),
                nv_handle.into(),
                Digest::from_bytes(&anchor0.value).unwrap(),
                0,
                ArithmeticComparison::Eq,
            )
        })
        .unwrap();
        let cp = nv_extend_cphash(anchor0.name, target_commit);
        let appr = write_approved_policy(closed, anchor0.name, anchor0.value, target_commit);
        let sig = writer.sign_write_approval(
            closed,
            anchor0.name,
            anchor0.value,
            target_commit,
            policy.write_policy_ref,
        );
        let tkt = ctx
            .execute_without_session(|c| {
                c.verify_signature(
                    writer_handle,
                    Digest::from_bytes(&approval_message(appr, policy.write_policy_ref)).unwrap(),
                    sig,
                )
            })
            .unwrap();
        ctx.execute_without_session(|c| c.policy_cp_hash(ps, Digest::from_bytes(&cp).unwrap()))
            .unwrap();
        ctx.execute_without_session(|c| {
            c.policy_authorize(
                ps,
                Digest::from_bytes(&appr).unwrap(),
                Nonce::from_bytes(&policy.write_policy_ref).unwrap(),
                &writer_name,
                tkt,
            )
        })
        .unwrap();
        let nonce = ctx.tr_sess_get_nonce_tpm(sess).unwrap();
        let tbs = writer_grant_tbs(nonce.as_ref(), 30, Some(cp), policy.grant_ref);
        let gs = writer.sign_rsassa(&tbs);
        ctx.execute_without_session(|c| {
            c.policy_signed(
                ps,
                writer_handle.into(),
                nonce,
                Digest::from_bytes(&cp).unwrap(),
                Nonce::from_bytes(&policy.grant_ref).unwrap(),
                Some(Duration::from_secs(30)),
                gs,
            )
        })
        .unwrap();
        ctx.execute_without_session(|c| c.policy_command_code(ps, CommandCode::NvExtend))
            .unwrap();
        let mut list = DigestList::new();
        for b in policy.branches() {
            list.add(Digest::from_bytes(&b).unwrap()).unwrap();
        }
        ctx.execute_without_session(|c| c.policy_or(ps, list))
            .unwrap();
        (sess, Digest::from_bytes(&cp).unwrap())
    };

    let (sess, _) = build_authorized_session(commit);
    let wrong_buf = MaxNvBuffer::try_from(vec![0x99; 32]).unwrap();
    assert!(
        ctx.execute_with_session(Some(sess), |c| {
            c.nv_extend(
                NvAuth::NvIndex(nv_handle.into()),
                nv_handle.into(),
                wrong_buf,
            )
        })
        .is_err()
    );
    let good_buf = MaxNvBuffer::try_from(commit.to_vec()).unwrap();
    assert!(
        ctx.execute_with_session(Some(sess), |c| {
            c.nv_extend(
                NvAuth::NvIndex(other_handle.into()),
                other_handle.into(),
                good_buf,
            )
        })
        .is_err()
    );
    // Altered command (`NV_UndefineSpaceSpecial`) in the extend-authorized session is rejected.
    assert!(
        ctx.execute_with_sessions((Some(sess), Some(AuthSession::Password), None,), |c| c
            .nv_undefine_space_special(
                tss_esapi::interface_types::reserved_handles::Provision::Platform,
                nv_handle.into(),
            ),)
            .is_err()
    );

    // 6c. Saved policy session invalidated by a subsequent PCR 11 extension (`TPM_RC_PCR_CHANGED`).
    let saved_ctx = ctx.context_save(SessionHandle::from(sess).into()).unwrap();
    extend_pcr(&mut ctx, PcrHandle::Pcr11, b"later-phase-event");
    let restored = ctx.context_load(saved_ctx).unwrap();
    let restored_auth = AuthSession::create(
        SessionType::Policy,
        SessionHandle::from(restored),
        HashingAlgorithm::Sha256,
    )
    .unwrap();
    let commit_buf = MaxNvBuffer::try_from(commit.to_vec()).unwrap();
    assert!(
        ctx.execute_with_session(Some(restored_auth), |c| {
            c.nv_extend(
                NvAuth::NvIndex(nv_handle.into()),
                nv_handle.into(),
                commit_buf,
            )
        })
        .is_err()
    );
    assert_eq!(tpm.read_rollout_anchor(&definition).unwrap(), anchor0);
    let _ = ctx.flush_context(restored);
    let _ = ctx.flush_context(writer_handle.into());
    let mut nv_obj = nv_handle;
    let mut other_obj = other_handle;
    let _ = ctx.tr_close(&mut nv_obj);
    let _ = ctx.tr_close(&mut other_obj);
}

#[test]
fn transactional_staged_rollout_verifies_approvals_reconciles_and_blocks_same_boot_finalization() {
    let Some(harness) = SwtpmHarness::start() else {
        return;
    };
    let (writer, _delete, approval, policy, definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut ctx = harness.raw_context();
    let mut tpm = harness.tpm();

    extend_pcr(&mut ctx, PcrHandle::Pcr4, b"old-boot");
    extend_pcr(&mut ctx, PcrHandle::Pcr11, b"old-sections");
    let old_tuple = current_tuple(&mut tpm);
    let approval_bytes = approval.public.marshall().unwrap();
    let mut sized_approval_pub = (approval_bytes.len() as u16).to_be_bytes().to_vec();
    sized_approval_pub.extend_from_slice(&approval_bytes);
    let unseal_ref = [0x99; 32];
    let root = RootBinding {
        uuid: [0x12; 16],
        slot: 1,
        header_sha256: [0x34; 32],
    };
    let target = TestTargetBundle::new(
        &mut ctx,
        approval.name,
        &sized_approval_pub,
        &policy,
        unseal_ref,
        root.uuid,
        false,
    );
    let candidate_uki = target.candidate_uki.clone();
    let candidate_tuple = target.candidate_tuple;
    let manifest: Hash = Sha256::digest(&candidate_uki).into();
    let nonce = [0x77; 32];
    let boot_hex: String = current_boot_id()
        .unwrap()
        .chars()
        .filter(|&c| c != '-')
        .collect();
    let mut pub_boot = [0u8; 16];
    hex::decode_to_slice(&boot_hex, &mut pub_boot).unwrap();
    let bound_manifest = root.bind_manifest(manifest);
    let rollout = Rollout::new(
        anchor0,
        nonce,
        bound_manifest,
        old_tuple,
        candidate_tuple,
        pub_boot,
    )
    .unwrap();
    let transition_anchor = rollout.transition_anchor().value;
    let final_anchor = rollout.final_anchor().value;

    let writer_bytes = writer.public.marshall().unwrap();
    let mut sized_writer_pub = (writer_bytes.len() as u16).to_be_bytes().to_vec();
    sized_writer_pub.extend_from_slice(&writer_bytes);

    let intent = Intent {
        schema_version: 1,
        nv_index: INDEX,
        nv_auth_policy: policy.authorization_policy(),
        predecessor: anchor0.value,
        nonce,
        manifest,
        previous_boot_tuple: old_tuple,
        candidate_tuple,
        publication_boot: pub_boot,
        root,
    };
    let authorities = RolloutAuthorities {
        schema_version: 1,
        approval_signer: approval.name,
        unseal_policy_ref: unseal_ref,
        anchor_policy: policy,
        header_bytes: 16 * 1024 * 1024,
    };

    let build_epoch = |anchor_val: Hash, old_opt: Option<UkiTuple>, tuple, artifact| {
        let json = serde_json::to_vec(&Approval {
            schema_version: 1,
            anchor: anchor_val,
            old: old_opt,
            candidate: tuple,
            artifacts_sha256: artifact,
            root,
            header_bytes: 16 * 1024 * 1024,
        })
        .unwrap();
        let meta_sig = approval
            .sign_rsassa(&[&b"omafaze-disk/detached-approval/v1\0"[..], &json[..]].concat())
            .marshall()
            .unwrap();
        let approved = approved_policy(old_opt, tuple, anchor0.name, anchor_val);
        let pol_sig = approval
            .sign_rsassa(&[&approved[..], &unseal_ref[..]].concat())
            .marshall()
            .unwrap();
        (json, meta_sig, pol_sig)
    };
    let (tr_json, tr_meta, tr_pol) = build_epoch(
        transition_anchor,
        Some(old_tuple),
        candidate_tuple,
        manifest,
    );
    let (fn_json, fn_meta, fn_pol) = build_epoch(final_anchor, None, candidate_tuple, manifest);

    let tr_commit = match rollout.reconcile(
        omafaze_disk::transaction::tuple_rollout::Phase::TransitionIntent,
        &omafaze_disk::transaction::tuple_rollout::Observations {
            anchor: Some(anchor0),
            storage_reconciled: true,
            candidate_staged: true,
            candidate_published: false,
            final_policy_staged: false,
            current_boot: Some(pub_boot),
            boot: None,
            unlock_phase_closed: true,
        },
    ) {
        omafaze_disk::transaction::tuple_rollout::Action::ExtendTransition { commitment } => {
            commitment
        }
        _ => panic!("expected transition commitment"),
    };
    let fn_commit = match rollout.reconcile(
        omafaze_disk::transaction::tuple_rollout::Phase::FinalizationIntent,
        &omafaze_disk::transaction::tuple_rollout::Observations {
            anchor: Some(rollout.transition_anchor()),
            storage_reconciled: true,
            candidate_staged: true,
            candidate_published: true,
            final_policy_staged: true,
            current_boot: Some([0xee; 16]),
            boot: Some(omafaze_disk::transaction::tuple_rollout::ObservedBoot {
                id: [0xee; 16],
                tuple: candidate_tuple,
                method: omafaze_disk::transaction::tuple_rollout::UnlockMethod::IntendedTpmToken,
                unlock_anchor: rollout.transition_anchor(),
            }),
            unlock_phase_closed: true,
        },
    ) {
        omafaze_disk::transaction::tuple_rollout::Action::ExtendFinalization { commitment } => {
            commitment
        }
        _ => panic!("expected finalization commitment"),
    };
    let tr_write = writer
        .sign_write_approval(
            old_tuple.closed(),
            anchor0.name,
            anchor0.value,
            tr_commit,
            policy.write_policy_ref,
        )
        .marshall()
        .unwrap();
    let fn_write = writer
        .sign_write_approval(
            candidate_tuple.closed(),
            anchor0.name,
            transition_anchor,
            fn_commit,
            policy.write_policy_ref,
        )
        .marshall()
        .unwrap();

    let work = tempfile::tempdir().unwrap();
    let lock_dir = work.path().join("lock");
    let active_dir = work.path().join("active");
    let esp_dir = work.path().join("esp");
    fs::create_dir_all(&lock_dir).unwrap();
    fs::create_dir_all(&active_dir).unwrap();
    fs::create_dir_all(&esp_dir).unwrap();
    let paths = RolloutPaths {
        lock_dir,
        active_dir: active_dir.clone(),
        protected: false,
    };

    // Tampered write signature is rejected cleanly BEFORE leaving files in active_dir.
    let mut bad_tr_write = tr_write.clone();
    let last = bad_tr_write.len() - 1;
    bad_tr_write[last] ^= 1;
    assert!(
        stage_rollout(
            &paths,
            &mut tpm,
            &target.stage_inputs(
                &intent,
                &authorities,
                &sized_approval_pub,
                &sized_writer_pub,
                (&tr_json, &tr_meta, &tr_pol, &bad_tr_write),
                (&fn_json, &fn_meta, &fn_pol, &fn_write),
            ),
        )
        .is_err()
    );
    let entries: Vec<_> = fs::read_dir(&active_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec![".omafaze-transaction.lock".to_owned()]);

    // Interrupted uncommitted staging debris (no phase.json) is swept cleanly, while
    // mismatched predecessor, collapsed authorities, or unsigned/.pcrsig UKI fail cleanly.
    fs::write(active_dir.join("intent.json"), b"partial-interrupted").unwrap();
    fs::write(active_dir.join(".omafaze-candidate.efi.tmp"), b"orphan").unwrap();

    let mut wrong_pred_intent = intent.clone();
    wrong_pred_intent.predecessor[0] ^= 1;
    assert!(
        stage_rollout(
            &paths,
            &mut tpm,
            &target.stage_inputs(
                &wrong_pred_intent,
                &authorities,
                &sized_approval_pub,
                &sized_writer_pub,
                (&tr_json, &tr_meta, &tr_pol, &tr_write),
                (&fn_json, &fn_meta, &fn_pol, &fn_write),
            ),
        )
        .is_err()
    );

    let mut collapsed_auth = authorities.clone();
    collapsed_auth.approval_signer = policy.writer_signer;
    assert!(
        stage_rollout(
            &paths,
            &mut tpm,
            &target.stage_inputs(
                &intent,
                &collapsed_auth,
                &sized_writer_pub,
                &sized_writer_pub,
                (&tr_json, &tr_meta, &tr_pol, &tr_write),
                (&fn_json, &fn_meta, &fn_pol, &fn_write),
            ),
        )
        .is_err()
    );

    let pcrsig_uki =
        TestTargetBundle::build_uki_with_initrd(&target.primary, &target.candidate_initrd, true);
    let mut pcrsig_intent = intent.clone();
    pcrsig_intent.manifest = Sha256::digest(&pcrsig_uki).into();
    let mut pcrsig_inputs = target.stage_inputs(
        &pcrsig_intent,
        &authorities,
        &sized_approval_pub,
        &sized_writer_pub,
        (&tr_json, &tr_meta, &tr_pol, &tr_write),
        (&fn_json, &fn_meta, &fn_pol, &fn_write),
    );
    pcrsig_inputs.candidate_uki = &pcrsig_uki;
    assert!(stage_rollout(&paths, &mut tpm, &pcrsig_inputs).is_err());

    // Valid staging recovers the leftover unjournaled debris and succeeds cleanly.
    stage_rollout(
        &paths,
        &mut tpm,
        &target.stage_inputs(
            &intent,
            &authorities,
            &sized_approval_pub,
            &sized_writer_pub,
            (&tr_json, &tr_meta, &tr_pol, &tr_write),
            (&fn_json, &fn_meta, &fn_pol, &fn_write),
        ),
    )
    .unwrap();

    // Open unlock phase blocks transition execution without extending TPM.
    let mut grant_signer = TestGrantSigner::new(&writer);
    use omafaze_disk::boot::approval::{approval_generation_file, uki_generation_file};
    let uki_dir = esp_dir.join("EFI/Linux");
    let esp_uki = uki_dir.join(uki_generation_file(manifest));
    let esp_approval = esp_dir.join("approval");
    let previous_uki = b"previous boot fixture";
    let previous_hash = Sha256::digest(previous_uki).into();
    let previous_path = uki_dir.join(uki_generation_file(previous_hash));
    let previous_approval = esp_approval.join(approval_generation_file(anchor0.value));
    let transition_path = esp_approval.join(approval_generation_file(transition_anchor));
    fs::create_dir_all(&uki_dir).unwrap();
    fs::create_dir_all(&esp_approval).unwrap();
    let (old_json, old_meta, old_pol) = build_epoch(anchor0.value, None, old_tuple, previous_hash);
    let old_envelope = SignedApprovalBundle::encode(&old_json, &old_meta, &old_pol).unwrap();
    fs::write(&previous_path, previous_uki).unwrap();
    fs::write(&previous_approval, &old_envelope).unwrap();
    let publisher = FilesystemCandidatePublisher::new(&uki_dir, &esp_approval).unwrap();
    assert!(
        execute_active_rollout(&paths, &mut tpm, &mut grant_signer, &publisher, Some(30)).is_err()
    );
    assert_eq!(tpm.read_rollout_anchor(&definition).unwrap(), anchor0);
    assert!(!esp_uki.exists());

    // Close unlock phase -> bounded TTL validation rejects 0 and >300 before extending.
    extend_pcr(&mut ctx, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    assert!(
        execute_active_rollout(&paths, &mut tpm, &mut grant_signer, &publisher, Some(0),).is_err()
    );
    assert!(
        execute_active_rollout(&paths, &mut tpm, &mut grant_signer, &publisher, Some(301),)
            .is_err()
    );

    // StreamGrantAuthority rejects missing/zero/inflated expiration and poisons stream.
    let (client_sock, server_sock) = UnixStream::pair().unwrap();
    thread::spawn(move || {
        let mut reader = BufReader::new(server_sock.try_clone().unwrap());
        let mut writer_sock = server_sock;
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let req: WriterGrantRequest = serde_json::from_str(&line).unwrap();
        let resp = serde_json::json!({
            "schema_version": 1,
            "expiration_secs": req.expiration_secs + 1,
            "nonce_tpm": req.nonce_tpm,
            "signature_bytes": [1, 2, 3],
        });
        writeln!(writer_sock, "{resp}").unwrap();
    });
    let mut stream_auth = StreamGrantAuthority::new(client_sock);
    assert!(
        execute_active_rollout(&paths, &mut tpm, &mut stream_auth, &publisher, Some(30),).is_err()
    );
    // Stream is poisoned so subsequent requests immediately fail closed.
    assert!(
        stream_auth
            .issue_grant(&WriterGrantRequest {
                schema_version: 1,
                phase: "transition".into(),
                nv_index: INDEX,
                anchor_name: anchor0.name,
                predecessor: anchor0.value,
                commitment: tr_commit,
                closed_tuple: old_tuple.closed(),
                nonce_tpm: vec![0x11; 32],
                cp_hash: Some(nv_extend_cphash(anchor0.name, tr_commit)),
                grant_ref: policy.grant_ref,
                expiration_secs: 30,
            })
            .is_err()
    );

    // A failed grant did not move the anchor, but both generations were staged.
    let expected_tr_bundle = SignedApprovalBundle::encode(&tr_json, &tr_meta, &tr_pol).unwrap();
    assert_eq!(tpm.read_rollout_anchor(&definition).unwrap(), anchor0);
    assert_eq!(fs::read(&transition_path).unwrap(), expected_tr_bundle);
    assert_eq!(fs::read(&previous_approval).unwrap(), old_envelope);
    assert_eq!(fs::read(&previous_path).unwrap(), previous_uki);
    assert_eq!(
        execute_active_rollout(&paths, &mut tpm, &mut grant_signer, &publisher, Some(30)).unwrap(),
        RolloutStepOutcome::AwaitingCandidateBoot
    );
    assert_eq!(
        tpm.read_rollout_anchor(&definition).unwrap().value,
        transition_anchor
    );
    assert_eq!(fs::read(&esp_uki).unwrap(), candidate_uki);
    assert_eq!(fs::read(&transition_path).unwrap(), expected_tr_bundle);
    // Re-running on same publication_boot stays at AwaitingCandidateBoot and never finalizes.
    assert_eq!(
        execute_active_rollout(&paths, &mut tpm, &mut grant_signer, &publisher, Some(30)).unwrap(),
        RolloutStepOutcome::AwaitingCandidateBoot
    );
    // Incomplete rollout cannot be cleared.
    assert!(clear_completed_rollout(&paths, &mut tpm, &publisher).is_err());

    // Lose the acknowledgement/journal update. The live approval must already
    // be independently readable and the irreversible write must not repeat.
    let intent_raw = fs::read(active_dir.join("intent.json")).unwrap();
    let intent_hash: Hash = Sha256::digest(&intent_raw).into();
    fs::write(
        active_dir.join("phase.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "intent_sha256": intent_hash,
            "phase": "transition_intent",
        }))
        .unwrap(),
    )
    .unwrap();
    let count_before = grant_signer.captured_grants.len();
    assert_eq!(
        execute_active_rollout(&paths, &mut tpm, &mut grant_signer, &publisher, Some(30)).unwrap(),
        RolloutStepOutcome::AwaitingCandidateBoot
    );
    assert_eq!(grant_signer.captured_grants.len(), count_before);
    assert_eq!(fs::read(&esp_uki).unwrap(), candidate_uki);
    assert_eq!(fs::read(&transition_path).unwrap(), expected_tr_bundle);

    // Corrupting phase/cleanup is covered end-to-end below in
    // `unacknowledged_finalization_checks_prepared_approval`.
    let _ = detached_approval_digest(&tr_json);
}

#[test]
fn stage_rollout_without_bundle_write_sigs_succeeds() {
    // Production bundles carry no precomputed *-write.sig files:
    // execution recomputes writer signatures inside the issuer
    // session from the verified staged intent. Staging without
    // them must succeed and publish no sig files, while the
    // offline approval-signer approvals remain mandatory.
    let Some(harness) = SwtpmHarness::start() else {
        return;
    };
    let (writer, _delete, approval, policy, definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut tpm = harness.tpm();

    let approval_bytes = approval.public.marshall().unwrap();
    let mut sized_approval_pub = (approval_bytes.len() as u16).to_be_bytes().to_vec();
    sized_approval_pub.extend_from_slice(&approval_bytes);
    let writer_bytes = writer.public.marshall().unwrap();
    let mut sized_writer_pub = (writer_bytes.len() as u16).to_be_bytes().to_vec();
    sized_writer_pub.extend_from_slice(&writer_bytes);
    let unseal_ref = [0x99; 32];
    let root = RootBinding {
        uuid: [0x12; 16],
        slot: 1,
        header_sha256: [0x34; 32],
    };
    let old_tuple = UkiTuple {
        values: [[0x11; 32], [0x22; 32], [0x33; 32], [0; 32]],
    };
    let target = TestTargetBundle::new(
        &mut harness.raw_context(),
        approval.name,
        &sized_approval_pub,
        &policy,
        unseal_ref,
        root.uuid,
        false,
    );
    let candidate_uki = target.candidate_uki.clone();
    let candidate_tuple = target.candidate_tuple;
    let manifest: Hash = Sha256::digest(&candidate_uki).into();
    let nonce = [0x55; 32];
    let pub_boot = [0x66; 16];
    let bound_manifest = root.bind_manifest(manifest);
    let rollout = Rollout::new(
        anchor0,
        nonce,
        bound_manifest,
        old_tuple,
        candidate_tuple,
        pub_boot,
    )
    .unwrap();
    let transition_anchor = rollout.transition_anchor().value;
    let final_anchor = rollout.final_anchor().value;
    let intent = Intent {
        schema_version: 1,
        nv_index: INDEX,
        nv_auth_policy: policy.authorization_policy(),
        predecessor: anchor0.value,
        nonce,
        manifest,
        previous_boot_tuple: old_tuple,
        candidate_tuple,
        publication_boot: pub_boot,
        root,
    };
    let authorities = RolloutAuthorities {
        schema_version: 1,
        approval_signer: approval.name,
        unseal_policy_ref: unseal_ref,
        anchor_policy: policy,
        header_bytes: 16 * 1024 * 1024,
    };
    let build_epoch = |anchor_val: Hash, old_opt: Option<UkiTuple>| {
        let json = serde_json::to_vec(&Approval {
            schema_version: 1,
            anchor: anchor_val,
            old: old_opt,
            candidate: candidate_tuple,
            artifacts_sha256: manifest,
            root,
            header_bytes: 16 * 1024 * 1024,
        })
        .unwrap();
        let meta_sig = approval
            .sign_rsassa(&[&b"omafaze-disk/detached-approval/v1\0"[..], &json[..]].concat())
            .marshall()
            .unwrap();
        let approved = approved_policy(old_opt, candidate_tuple, anchor0.name, anchor_val);
        let pol_sig = approval
            .sign_rsassa(&[&approved[..], &unseal_ref[..]].concat())
            .marshall()
            .unwrap();
        (json, meta_sig, pol_sig)
    };
    let (tr_json, tr_meta, tr_pol) = build_epoch(transition_anchor, Some(old_tuple));
    let (fn_json, fn_meta, fn_pol) = build_epoch(final_anchor, None);

    let work = tempfile::tempdir().unwrap();
    let lock_dir = work.path().join("lock");
    let active_dir = work.path().join("active");
    fs::create_dir_all(&lock_dir).unwrap();
    fs::create_dir_all(&active_dir).unwrap();
    let paths = RolloutPaths {
        lock_dir,
        active_dir: active_dir.clone(),
        protected: false,
    };
    let mut inputs = target.stage_inputs(
        &intent,
        &authorities,
        &sized_approval_pub,
        &sized_writer_pub,
        (&tr_json, &tr_meta, &tr_pol, b""),
        (&fn_json, &fn_meta, &fn_pol, b""),
    );
    inputs.transition_write_sig = None;
    inputs.final_write_sig = None;
    inputs.cancel_write_sig = None;
    stage_rollout(&paths, &mut tpm, &inputs).unwrap();
    assert!(active_dir.join("intent.json").exists());
    assert!(!active_dir.join("transition-write.sig").exists());
    assert!(!active_dir.join("final-write.sig").exists());
    assert!(!active_dir.join("cancel-write.sig").exists());
    let _ = definition;
}

#[test]
fn unacknowledged_finalization_checks_prepared_approval() {
    let Some(harness) = SwtpmHarness::start() else {
        return;
    };
    let (writer, _delete, approval, policy, definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut ctx = harness.raw_context();
    let mut tpm = harness.tpm();

    let approval_bytes = approval.public.marshall().unwrap();
    let mut sized_approval_pub = (approval_bytes.len() as u16).to_be_bytes().to_vec();
    sized_approval_pub.extend_from_slice(&approval_bytes);
    let writer_bytes = writer.public.marshall().unwrap();
    let mut sized_writer_pub = (writer_bytes.len() as u16).to_be_bytes().to_vec();
    sized_writer_pub.extend_from_slice(&writer_bytes);
    let unseal_ref = [0x99; 32];
    let root = RootBinding {
        uuid: [0x12; 16],
        slot: 1,
        header_sha256: [0x34; 32],
    };

    let old_tuple = UkiTuple {
        values: [[0x11; 32], [0x22; 32], [0x33; 32], [0; 32]],
    };
    let target = TestTargetBundle::new(
        &mut ctx,
        approval.name,
        &sized_approval_pub,
        &policy,
        unseal_ref,
        root.uuid,
        false,
    );
    let candidate_uki = target.candidate_uki.clone();
    // Drive real swtpm PCR 4, 7, and 11 to match `target.candidate_tuple`.
    target.extend_live_candidate_pcrs(&mut ctx);
    let candidate_tuple = current_tuple(&mut tpm);
    assert_eq!(candidate_tuple, target.candidate_tuple);

    let manifest: Hash = Sha256::digest(&candidate_uki).into();
    let nonce = [0x88; 32];
    let pub_boot = [0x44; 16];
    let bound_manifest = root.bind_manifest(manifest);
    let rollout = Rollout::new(
        anchor0,
        nonce,
        bound_manifest,
        old_tuple,
        candidate_tuple,
        pub_boot,
    )
    .unwrap();
    let transition_anchor = rollout.transition_anchor().value;
    let final_anchor = rollout.final_anchor().value;

    let intent = Intent {
        schema_version: 1,
        nv_index: INDEX,
        nv_auth_policy: policy.authorization_policy(),
        predecessor: anchor0.value,
        nonce,
        manifest,
        previous_boot_tuple: old_tuple,
        candidate_tuple,
        publication_boot: pub_boot,
        root,
    };
    let authorities = RolloutAuthorities {
        schema_version: 1,
        approval_signer: approval.name,
        unseal_policy_ref: unseal_ref,
        anchor_policy: policy,
        header_bytes: 16 * 1024 * 1024,
    };

    let build_epoch = |anchor_val: Hash, old_opt: Option<UkiTuple>| {
        let json = serde_json::to_vec(&Approval {
            schema_version: 1,
            anchor: anchor_val,
            old: old_opt,
            candidate: candidate_tuple,
            artifacts_sha256: manifest,
            root,
            header_bytes: 16 * 1024 * 1024,
        })
        .unwrap();
        let meta_sig = approval
            .sign_rsassa(&[&b"omafaze-disk/detached-approval/v1\0"[..], &json[..]].concat())
            .marshall()
            .unwrap();
        let approved = approved_policy(old_opt, candidate_tuple, anchor0.name, anchor_val);
        let pol_sig = approval
            .sign_rsassa(&[&approved[..], &unseal_ref[..]].concat())
            .marshall()
            .unwrap();
        (json, meta_sig, pol_sig)
    };
    let (tr_json, tr_meta, tr_pol) = build_epoch(transition_anchor, Some(old_tuple));
    let (fn_json, fn_meta, fn_pol) = build_epoch(final_anchor, None);

    let tr_commit = match rollout.reconcile(
        omafaze_disk::transaction::tuple_rollout::Phase::TransitionIntent,
        &omafaze_disk::transaction::tuple_rollout::Observations {
            anchor: Some(anchor0),
            storage_reconciled: true,
            candidate_staged: true,
            candidate_published: false,
            final_policy_staged: false,
            current_boot: Some(pub_boot),
            boot: None,
            unlock_phase_closed: true,
        },
    ) {
        omafaze_disk::transaction::tuple_rollout::Action::ExtendTransition { commitment } => {
            commitment
        }
        _ => panic!("expected transition commitment"),
    };
    let fn_commit = match rollout.reconcile(
        omafaze_disk::transaction::tuple_rollout::Phase::FinalizationIntent,
        &omafaze_disk::transaction::tuple_rollout::Observations {
            anchor: Some(rollout.transition_anchor()),
            storage_reconciled: true,
            candidate_staged: true,
            candidate_published: true,
            final_policy_staged: true,
            current_boot: Some([0xee; 16]),
            boot: Some(omafaze_disk::transaction::tuple_rollout::ObservedBoot {
                id: [0xee; 16],
                tuple: candidate_tuple,
                method: omafaze_disk::transaction::tuple_rollout::UnlockMethod::IntendedTpmToken,
                unlock_anchor: rollout.transition_anchor(),
            }),
            unlock_phase_closed: true,
        },
    ) {
        omafaze_disk::transaction::tuple_rollout::Action::ExtendFinalization { commitment } => {
            commitment
        }
        _ => panic!("expected finalization commitment"),
    };
    let tr_write = writer
        .sign_write_approval(
            old_tuple.closed(),
            anchor0.name,
            anchor0.value,
            tr_commit,
            policy.write_policy_ref,
        )
        .marshall()
        .unwrap();
    let fn_write = writer
        .sign_write_approval(
            candidate_tuple.closed(),
            anchor0.name,
            transition_anchor,
            fn_commit,
            policy.write_policy_ref,
        )
        .marshall()
        .unwrap();

    let work = tempfile::tempdir().unwrap();
    let lock_dir = work.path().join("lock");
    let active_dir = work.path().join("active");
    let esp_dir = work.path().join("esp");
    fs::create_dir_all(&lock_dir).unwrap();
    fs::create_dir_all(&active_dir).unwrap();
    fs::create_dir_all(esp_dir.join("EFI/Linux")).unwrap();
    fs::create_dir_all(esp_dir.join("approval")).unwrap();
    let paths = RolloutPaths {
        lock_dir,
        active_dir: active_dir.clone(),
        protected: false,
    };
    stage_rollout(
        &paths,
        &mut tpm,
        &target.stage_inputs(
            &intent,
            &authorities,
            &sized_approval_pub,
            &sized_writer_pub,
            (&tr_json, &tr_meta, &tr_pol, &tr_write),
            (&fn_json, &fn_meta, &fn_pol, &fn_write),
        ),
    )
    .unwrap();

    // Advance TPM anchor to transition then final (under raw closed session for test setup).
    let mut grant_signer = TestGrantSigner::new(&writer);
    let tr_ctx_raw = harness.raw_context();
    let _ = tr_ctx_raw;
    extend_pcr(&mut ctx, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    // Perform transition extend using raw session bound to old_tuple.closed() if old matched, OR
    // directly invoke TPM transition/finalization via raw policy for setup: wait — old_tuple was
    // distinct, so extend_rollout_anchor for transition needs old_tuple.closed(); instead drive the
    // Transition -> Final extend directly against TPM or observe: candidate_tuple matches PCR 11,
    // so extend using a small 2-step PolicyAuthorize session!
    // Even simpler: compute transition_anchor manually in TPM via extend_rollout_anchor by having
    // old_tuple == initial PCRs ([0; 32] for PCR 4/7/12, wait we extended PCR 11 before setup!).
    // Reset not possible, so test FinalizationIntent repair directly after NV reaches final_anchor:
    // Notice `writer` has NO write_approved restriction on WHICH closed_tuple if PCR matches `candidate_tuple.closed()`.
    // Let's extend TPM from anchor0 -> transition_anchor via raw PolicyAuthorize(candidate_tuple.closed()), then -> final_anchor!
    let perform_raw_extend = |pred: Hash, com: Hash| {
        let mut rctx = harness.raw_context();
        let closed = candidate_tuple.closed();
        let approved = write_approved_policy(closed, anchor0.name, pred, com);
        let msg = approval_message(approved, policy.write_policy_ref);
        let w_sig =
            writer.sign_write_approval(closed, anchor0.name, pred, com, policy.write_policy_ref);
        let nv_h = rctx
            .tr_from_tpm_public(TpmHandle::NvIndex(NvIndexTpmHandle::new(INDEX).unwrap()))
            .unwrap();
        let wh = rctx
            .execute_without_session(|c| {
                c.load_external(None, writer.public.clone(), Hierarchy::Owner)
            })
            .unwrap();
        let wn = rctx.tr_get_name(wh.into()).unwrap();
        let tkt = rctx
            .execute_without_session(|c| {
                c.verify_signature(wh, Digest::from_bytes(&msg).unwrap(), w_sig)
            })
            .unwrap();
        let s = rctx
            .execute_without_session(|c| {
                c.start_auth_session(
                    None,
                    None,
                    None,
                    SessionType::Policy,
                    SymmetricDefinition::AES_128_CFB,
                    HashingAlgorithm::Sha256,
                )
            })
            .unwrap()
            .unwrap();
        let ps = PolicySession::try_from(s).unwrap();
        let sel = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &UKI_PCR_SLOTS)
            .build()
            .unwrap();
        let pcr_d = Digest::from_bytes(&Sha256::digest(closed.values.concat())).unwrap();
        rctx.execute_without_session(|c| c.policy_pcr(ps, pcr_d, sel))
            .unwrap();
        rctx.execute_with_nullauth_session(|c| {
            c.policy_nv(
                ps,
                NvAuth::NvIndex(nv_h.into()),
                nv_h.into(),
                Digest::from_bytes(&pred).unwrap(),
                0,
                ArithmeticComparison::Eq,
            )
        })
        .unwrap();
        let cp = nv_extend_cphash(anchor0.name, com);
        rctx.execute_without_session(|c| c.policy_cp_hash(ps, Digest::from_bytes(&cp).unwrap()))
            .unwrap();
        rctx.execute_without_session(|c| {
            c.policy_authorize(
                ps,
                Digest::from_bytes(&approved).unwrap(),
                Nonce::from_bytes(&policy.write_policy_ref).unwrap(),
                &wn,
                tkt,
            )
        })
        .unwrap();
        let nonce_t = rctx.tr_sess_get_nonce_tpm(s).unwrap();
        let tbs = writer_grant_tbs(nonce_t.as_ref(), 30, Some(cp), policy.grant_ref);
        let gs = writer.sign_rsassa(&tbs);
        rctx.execute_without_session(|c| {
            c.policy_signed(
                ps,
                wh.into(),
                nonce_t,
                Digest::from_bytes(&cp).unwrap(),
                Nonce::from_bytes(&policy.grant_ref).unwrap(),
                Some(Duration::from_secs(30)),
                gs,
            )
        })
        .unwrap();
        rctx.execute_without_session(|c| c.policy_command_code(ps, CommandCode::NvExtend))
            .unwrap();
        let mut bl = DigestList::new();
        for b in policy.branches() {
            bl.add(Digest::from_bytes(&b).unwrap()).unwrap();
        }
        rctx.execute_without_session(|c| c.policy_or(ps, bl))
            .unwrap();
        let buf = MaxNvBuffer::try_from(com.to_vec()).unwrap();
        rctx.execute_with_session(Some(s), |c| {
            c.nv_extend(NvAuth::NvIndex(nv_h.into()), nv_h.into(), buf)
        })
        .unwrap();
        let _ = rctx.flush_context(SessionHandle::from(s).into());
        let _ = rctx.flush_context(wh.into());
        let mut no = nv_h;
        let _ = rctx.tr_close(&mut no);
    };
    use omafaze_disk::boot::approval::{approval_generation_file, uki_generation_file};
    let uki_dir = esp_dir.join("EFI/Linux");
    let esp_approval = esp_dir.join("approval");
    fs::write(uki_dir.join(uki_generation_file(manifest)), &candidate_uki).unwrap();
    let transition_path = esp_approval.join(approval_generation_file(transition_anchor));
    let transition_bundle = SignedApprovalBundle::encode(&tr_json, &tr_meta, &tr_pol).unwrap();
    fs::write(&transition_path, &transition_bundle).unwrap();
    perform_raw_extend(anchor0.value, tr_commit);
    let final_path = esp_approval.join(approval_generation_file(final_anchor));
    let final_bundle = SignedApprovalBundle::encode(&fn_json, &fn_meta, &fn_pol).unwrap();
    fs::write(&final_path, &final_bundle).unwrap();
    perform_raw_extend(transition_anchor, fn_commit);
    assert_eq!(
        tpm.read_rollout_anchor(&definition).unwrap().value,
        final_anchor
    );

    // The final advance is visible but its journal acknowledgement was lost.
    let phase_path = active_dir.join("phase.json");
    let prepared = fs::read(&phase_path).unwrap();
    let intent_hash: Hash =
        Sha256::digest(fs::read(active_dir.join("intent.json")).unwrap()).into();
    let finalization_intent = serde_json::to_vec(&serde_json::json!({
        "schema_version": 1,
        "intent_sha256": intent_hash,
        "phase": "finalization_intent",
    }))
    .unwrap();
    let publisher = FilesystemCandidatePublisher::new(&uki_dir, &esp_approval).unwrap();
    let count_before = grant_signer.captured_grants.len();
    for bad_journal in [prepared.as_slice(), b"{\"phase\":"] {
        fs::write(&phase_path, bad_journal).unwrap();
        assert!(
            execute_active_rollout(&paths, &mut tpm, &mut grant_signer, &publisher, Some(30))
                .is_err()
        );
    }
    fs::write(&phase_path, &finalization_intent).unwrap();
    fs::remove_file(&final_path).unwrap();
    assert!(
        execute_active_rollout(&paths, &mut tpm, &mut grant_signer, &publisher, Some(30)).is_err()
    );
    fs::write(&final_path, b"corrupted-torn-bundle").unwrap();
    assert!(
        execute_active_rollout(&paths, &mut tpm, &mut grant_signer, &publisher, Some(30)).is_err()
    );
    assert!(clear_completed_rollout(&paths, &mut tpm, &publisher).is_err());
    assert_eq!(fs::read(&final_path).unwrap(), b"corrupted-torn-bundle");
    fs::write(&final_path, &final_bundle).unwrap();
    assert_eq!(
        execute_active_rollout(&paths, &mut tpm, &mut grant_signer, &publisher, Some(30)).unwrap(),
        RolloutStepOutcome::Complete
    );
    assert_eq!(grant_signer.captured_grants.len(), count_before);

    clear_completed_rollout(&paths, &mut tpm, &publisher).unwrap();
    assert_eq!(fs::read(&final_path).unwrap(), final_bundle);
    assert_eq!(fs::read(&transition_path).unwrap(), transition_bundle);
    let entries: Vec<_> = fs::read_dir(&active_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec![".omafaze-transaction.lock".to_owned()]);
}

#[test]
fn forward_cancel_extends_to_old_only_anchor_and_clears() {
    let Some(harness) = SwtpmHarness::start() else {
        return;
    };
    let (writer, _delete, approval, policy, definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut ctx = harness.raw_context();
    let mut tpm = harness.tpm();

    let approval_bytes = approval.public.marshall().unwrap();
    let mut sized_approval_pub = (approval_bytes.len() as u16).to_be_bytes().to_vec();
    sized_approval_pub.extend_from_slice(&approval_bytes);
    let writer_bytes = writer.public.marshall().unwrap();
    let mut sized_writer_pub = (writer_bytes.len() as u16).to_be_bytes().to_vec();
    sized_writer_pub.extend_from_slice(&writer_bytes);
    let unseal_ref = [0x99; 32];
    let root = RootBinding {
        uuid: [0x12; 16],
        slot: 1,
        header_sha256: [0x34; 32],
    };

    let old_tuple = UkiTuple {
        values: [[0x11; 32], [0x22; 32], [0x33; 32], [0; 32]],
    };
    let target = TestTargetBundle::new(
        &mut ctx,
        approval.name,
        &sized_approval_pub,
        &policy,
        unseal_ref,
        root.uuid,
        false,
    );
    let candidate_uki = target.candidate_uki.clone();
    // Drive real swtpm PCR 4, 7, and 11 to match `target.candidate_tuple`.
    target.extend_live_candidate_pcrs(&mut ctx);
    let candidate_tuple = current_tuple(&mut tpm);
    assert_eq!(candidate_tuple, target.candidate_tuple);

    let manifest: Hash = Sha256::digest(&candidate_uki).into();
    let nonce = [0x88; 32];
    let pub_boot = [0x44; 16];
    let bound_manifest = root.bind_manifest(manifest);
    let rollout = Rollout::new(
        anchor0,
        nonce,
        bound_manifest,
        old_tuple,
        candidate_tuple,
        pub_boot,
    )
    .unwrap();
    let transition_anchor = rollout.transition_anchor().value;
    let final_anchor = rollout.final_anchor().value;

    let intent = Intent {
        schema_version: 1,
        nv_index: INDEX,
        nv_auth_policy: policy.authorization_policy(),
        predecessor: anchor0.value,
        nonce,
        manifest,
        previous_boot_tuple: old_tuple,
        candidate_tuple,
        publication_boot: pub_boot,
        root,
    };
    let authorities = RolloutAuthorities {
        schema_version: 1,
        approval_signer: approval.name,
        unseal_policy_ref: unseal_ref,
        anchor_policy: policy,
        header_bytes: 16 * 1024 * 1024,
    };

    let build_epoch = |anchor_val: Hash, old_opt: Option<UkiTuple>| {
        let json = serde_json::to_vec(&Approval {
            schema_version: 1,
            anchor: anchor_val,
            old: old_opt,
            candidate: candidate_tuple,
            artifacts_sha256: manifest,
            root,
            header_bytes: 16 * 1024 * 1024,
        })
        .unwrap();
        let meta_sig = approval
            .sign_rsassa(&[&b"omafaze-disk/detached-approval/v1\0"[..], &json[..]].concat())
            .marshall()
            .unwrap();
        let approved = approved_policy(old_opt, candidate_tuple, anchor0.name, anchor_val);
        let pol_sig = approval
            .sign_rsassa(&[&approved[..], &unseal_ref[..]].concat())
            .marshall()
            .unwrap();
        (json, meta_sig, pol_sig)
    };
    let (tr_json, tr_meta, tr_pol) = build_epoch(transition_anchor, Some(old_tuple));
    let (fn_json, fn_meta, fn_pol) = build_epoch(final_anchor, None);

    let tr_commit = match rollout.reconcile(
        omafaze_disk::transaction::tuple_rollout::Phase::TransitionIntent,
        &omafaze_disk::transaction::tuple_rollout::Observations {
            anchor: Some(anchor0),
            storage_reconciled: true,
            candidate_staged: true,
            candidate_published: false,
            final_policy_staged: false,
            current_boot: Some(pub_boot),
            boot: None,
            unlock_phase_closed: true,
        },
    ) {
        omafaze_disk::transaction::tuple_rollout::Action::ExtendTransition { commitment } => {
            commitment
        }
        _ => panic!("expected transition commitment"),
    };
    let fn_commit = match rollout.reconcile(
        omafaze_disk::transaction::tuple_rollout::Phase::FinalizationIntent,
        &omafaze_disk::transaction::tuple_rollout::Observations {
            anchor: Some(rollout.transition_anchor()),
            storage_reconciled: true,
            candidate_staged: true,
            candidate_published: true,
            final_policy_staged: true,
            current_boot: Some([0xee; 16]),
            boot: Some(omafaze_disk::transaction::tuple_rollout::ObservedBoot {
                id: [0xee; 16],
                tuple: candidate_tuple,
                method: omafaze_disk::transaction::tuple_rollout::UnlockMethod::IntendedTpmToken,
                unlock_anchor: rollout.transition_anchor(),
            }),
            unlock_phase_closed: true,
        },
    ) {
        omafaze_disk::transaction::tuple_rollout::Action::ExtendFinalization { commitment } => {
            commitment
        }
        _ => panic!("expected finalization commitment"),
    };
    let tr_write = writer
        .sign_write_approval(
            old_tuple.closed(),
            anchor0.name,
            anchor0.value,
            tr_commit,
            policy.write_policy_ref,
        )
        .marshall()
        .unwrap();
    let fn_write = writer
        .sign_write_approval(
            candidate_tuple.closed(),
            anchor0.name,
            transition_anchor,
            fn_commit,
            policy.write_policy_ref,
        )
        .marshall()
        .unwrap();
    // Forward-cancel materials: old-only approval at the deterministic
    // cancel anchor naming the previous UKI, plus the cancel write approval.
    let cancel_anchor = rollout.cancel_anchor().value;
    let previous_uki_bytes: &[u8] = b"previous boot fixture";
    let previous_hash: Hash = Sha256::digest(previous_uki_bytes).into();
    let (ca_json, ca_meta, ca_pol) = {
        let json = serde_json::to_vec(&Approval {
            schema_version: 1,
            anchor: cancel_anchor,
            old: None,
            candidate: old_tuple,
            artifacts_sha256: previous_hash,
            root,
            header_bytes: 16 * 1024 * 1024,
        })
        .unwrap();
        let meta_sig = approval
            .sign_rsassa(&[&b"omafaze-disk/detached-approval/v1\0"[..], &json[..]].concat())
            .marshall()
            .unwrap();
        let approved = approved_policy(None, old_tuple, anchor0.name, cancel_anchor);
        let pol_sig = approval
            .sign_rsassa(&[&approved[..], &unseal_ref[..]].concat())
            .marshall()
            .unwrap();
        (json, meta_sig, pol_sig)
    };
    let ca_commit = rollout.cancel_commitment();
    let ca_write = writer
        .sign_write_approval(
            candidate_tuple.closed(),
            anchor0.name,
            transition_anchor,
            ca_commit,
            policy.write_policy_ref,
        )
        .marshall()
        .unwrap();

    let work = tempfile::tempdir().unwrap();
    let lock_dir = work.path().join("lock");
    let active_dir = work.path().join("active");
    let esp_dir = work.path().join("esp");
    fs::create_dir_all(&lock_dir).unwrap();
    fs::create_dir_all(&active_dir).unwrap();
    fs::create_dir_all(esp_dir.join("EFI/Linux")).unwrap();
    fs::create_dir_all(esp_dir.join("approval")).unwrap();
    let paths = RolloutPaths {
        lock_dir,
        active_dir: active_dir.clone(),
        protected: false,
    };
    let mut cancel_inputs = target.stage_inputs(
        &intent,
        &authorities,
        &sized_approval_pub,
        &sized_writer_pub,
        (&tr_json, &tr_meta, &tr_pol, &tr_write),
        (&fn_json, &fn_meta, &fn_pol, &fn_write),
    );
    cancel_inputs.cancel_approval_json = Some(&ca_json);
    cancel_inputs.cancel_metadata_sig = Some(&ca_meta);
    cancel_inputs.cancel_policy_sig = Some(&ca_pol);
    cancel_inputs.cancel_write_sig = Some(&ca_write);
    stage_rollout(&paths, &mut tpm, &cancel_inputs).unwrap();

    // Advance TPM anchor to transition then final (under raw closed session for test setup).
    let mut grant_signer = TestGrantSigner::new(&writer);
    let tr_ctx_raw = harness.raw_context();
    let _ = tr_ctx_raw;
    extend_pcr(&mut ctx, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    // Perform transition extend using raw session bound to old_tuple.closed() if old matched, OR
    // directly invoke TPM transition/finalization via raw policy for setup: wait — old_tuple was
    // distinct, so extend_rollout_anchor for transition needs old_tuple.closed(); instead drive the
    // Transition -> Final extend directly against TPM or observe: candidate_tuple matches PCR 11,
    // so extend using a small 2-step PolicyAuthorize session!
    // Even simpler: compute transition_anchor manually in TPM via extend_rollout_anchor by having
    // old_tuple == initial PCRs ([0; 32] for PCR 4/7/12, wait we extended PCR 11 before setup!).
    // Reset not possible, so test FinalizationIntent repair directly after NV reaches final_anchor:
    // Notice `writer` has NO write_approved restriction on WHICH closed_tuple if PCR matches `candidate_tuple.closed()`.
    // Let's extend TPM from anchor0 -> transition_anchor via raw PolicyAuthorize(candidate_tuple.closed()), then -> final_anchor!
    let perform_raw_extend = |pred: Hash, com: Hash| {
        let mut rctx = harness.raw_context();
        let closed = candidate_tuple.closed();
        let approved = write_approved_policy(closed, anchor0.name, pred, com);
        let msg = approval_message(approved, policy.write_policy_ref);
        let w_sig =
            writer.sign_write_approval(closed, anchor0.name, pred, com, policy.write_policy_ref);
        let nv_h = rctx
            .tr_from_tpm_public(TpmHandle::NvIndex(NvIndexTpmHandle::new(INDEX).unwrap()))
            .unwrap();
        let wh = rctx
            .execute_without_session(|c| {
                c.load_external(None, writer.public.clone(), Hierarchy::Owner)
            })
            .unwrap();
        let wn = rctx.tr_get_name(wh.into()).unwrap();
        let tkt = rctx
            .execute_without_session(|c| {
                c.verify_signature(wh, Digest::from_bytes(&msg).unwrap(), w_sig)
            })
            .unwrap();
        let s = rctx
            .execute_without_session(|c| {
                c.start_auth_session(
                    None,
                    None,
                    None,
                    SessionType::Policy,
                    SymmetricDefinition::AES_128_CFB,
                    HashingAlgorithm::Sha256,
                )
            })
            .unwrap()
            .unwrap();
        let ps = PolicySession::try_from(s).unwrap();
        let sel = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &UKI_PCR_SLOTS)
            .build()
            .unwrap();
        let pcr_d = Digest::from_bytes(&Sha256::digest(closed.values.concat())).unwrap();
        rctx.execute_without_session(|c| c.policy_pcr(ps, pcr_d, sel))
            .unwrap();
        rctx.execute_with_nullauth_session(|c| {
            c.policy_nv(
                ps,
                NvAuth::NvIndex(nv_h.into()),
                nv_h.into(),
                Digest::from_bytes(&pred).unwrap(),
                0,
                ArithmeticComparison::Eq,
            )
        })
        .unwrap();
        let cp = nv_extend_cphash(anchor0.name, com);
        rctx.execute_without_session(|c| c.policy_cp_hash(ps, Digest::from_bytes(&cp).unwrap()))
            .unwrap();
        rctx.execute_without_session(|c| {
            c.policy_authorize(
                ps,
                Digest::from_bytes(&approved).unwrap(),
                Nonce::from_bytes(&policy.write_policy_ref).unwrap(),
                &wn,
                tkt,
            )
        })
        .unwrap();
        let nonce_t = rctx.tr_sess_get_nonce_tpm(s).unwrap();
        let tbs = writer_grant_tbs(nonce_t.as_ref(), 30, Some(cp), policy.grant_ref);
        let gs = writer.sign_rsassa(&tbs);
        rctx.execute_without_session(|c| {
            c.policy_signed(
                ps,
                wh.into(),
                nonce_t,
                Digest::from_bytes(&cp).unwrap(),
                Nonce::from_bytes(&policy.grant_ref).unwrap(),
                Some(Duration::from_secs(30)),
                gs,
            )
        })
        .unwrap();
        rctx.execute_without_session(|c| c.policy_command_code(ps, CommandCode::NvExtend))
            .unwrap();
        let mut bl = DigestList::new();
        for b in policy.branches() {
            bl.add(Digest::from_bytes(&b).unwrap()).unwrap();
        }
        rctx.execute_without_session(|c| c.policy_or(ps, bl))
            .unwrap();
        let buf = MaxNvBuffer::try_from(com.to_vec()).unwrap();
        rctx.execute_with_session(Some(s), |c| {
            c.nv_extend(NvAuth::NvIndex(nv_h.into()), nv_h.into(), buf)
        })
        .unwrap();
        let _ = rctx.flush_context(SessionHandle::from(s).into());
        let _ = rctx.flush_context(wh.into());
        let mut no = nv_h;
        let _ = rctx.tr_close(&mut no);
    };
    use omafaze_disk::boot::approval::{approval_generation_file, uki_generation_file};
    let uki_dir = esp_dir.join("EFI/Linux");
    let esp_approval = esp_dir.join("approval");
    fs::write(uki_dir.join(uki_generation_file(manifest)), &candidate_uki).unwrap();
    fs::write(
        uki_dir.join(uki_generation_file(previous_hash)),
        previous_uki_bytes,
    )
    .unwrap();
    let transition_path = esp_approval.join(approval_generation_file(transition_anchor));
    let transition_bundle = SignedApprovalBundle::encode(&tr_json, &tr_meta, &tr_pol).unwrap();
    fs::write(&transition_path, &transition_bundle).unwrap();
    perform_raw_extend(anchor0.value, tr_commit);

    assert_eq!(
        tpm.read_rollout_anchor(&definition).unwrap().value,
        transition_anchor
    );
    // Acknowledge the transition (awaiting candidate boot), then request
    // forward-cancel and execute it through the legacy grant path. The
    // TPM anchor must advance to the old-only cancel anchor.
    let intent_hash: Hash =
        Sha256::digest(fs::read(active_dir.join("intent.json")).unwrap()).into();
    fs::write(
        active_dir.join("phase.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "intent_sha256": intent_hash,
            "phase": "awaiting_boot",
        }))
        .unwrap(),
    )
    .unwrap();
    let publisher = FilesystemCandidatePublisher::new(&uki_dir, &esp_approval).unwrap();
    // Withhold the transition approval from the ESP (simulating the
    // missing-approval failure mode) and verify forward-cancel still
    // succeeds, extends the anchor, and publishes the cancel approval.
    fs::remove_file(&transition_path).unwrap();
    request_cancel(&paths).unwrap();
    assert_eq!(
        execute_active_rollout(&paths, &mut tpm, &mut grant_signer, &publisher, Some(30)).unwrap(),
        RolloutStepOutcome::Complete
    );
    assert_eq!(
        tpm.read_rollout_anchor(&definition).unwrap().value,
        cancel_anchor
    );
    let cancel_path = esp_approval.join(approval_generation_file(cancel_anchor));
    let cancel_bundle = SignedApprovalBundle::encode(&ca_json, &ca_meta, &ca_pol).unwrap();
    assert_eq!(fs::read(&cancel_path).unwrap(), cancel_bundle);
    // The final (candidate-only) approval was never published for this rollout.
    assert!(
        !esp_approval
            .join(approval_generation_file(final_anchor))
            .exists()
    );
    let terminal_intent = fs::read(active_dir.join("intent.json")).unwrap();
    let terminal_phase = fs::read(active_dir.join("phase.json")).unwrap();
    let archive = work.path().join(format!(
        "cancelled-{}",
        hex::encode(Sha256::digest(&terminal_intent))
    ));
    clear_completed_rollout(&paths, &mut tpm, &publisher).unwrap();
    assert_eq!(fs::read(&cancel_path).unwrap(), cancel_bundle);
    assert!(fs::read_dir(&active_dir).unwrap().next().is_none());
    assert_eq!(
        fs::read(archive.join("intent.json")).unwrap(),
        terminal_intent
    );
    assert_eq!(
        fs::read(archive.join("phase.json")).unwrap(),
        terminal_phase
    );
}

#[test]
fn stage_rollout_rejects_missing_or_mismatched_candidate_enrollment_before_mutation() {
    let Some(harness) = SwtpmHarness::start() else {
        return;
    };
    let (writer, _delete, approval, policy, _definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut ctx = harness.raw_context();
    let mut tpm = harness.tpm();
    let approval_bytes = approval.public.marshall().unwrap();
    let mut sized_approval_pub = (approval_bytes.len() as u16).to_be_bytes().to_vec();
    sized_approval_pub.extend_from_slice(&approval_bytes);
    let unseal_ref = [0x99; 32];
    let root = RootBinding {
        uuid: [0x12; 16],
        slot: 1,
        header_sha256: [0x34; 32],
    };
    let target = TestTargetBundle::new(
        &mut ctx,
        approval.name,
        &sized_approval_pub,
        &policy,
        unseal_ref,
        root.uuid,
        false,
    );
    let work = tempfile::tempdir().unwrap();
    let lock_dir = work.path().join("lock");
    let active_dir = work.path().join("active");
    fs::create_dir_all(&lock_dir).unwrap();
    fs::create_dir_all(&active_dir).unwrap();
    let paths = RolloutPaths {
        lock_dir,
        active_dir: active_dir.clone(),
        protected: false,
    };

    let stage_custom_uki = |tpm: &mut NativeTpm, uki_bytes: &[u8], expected_tuple: UkiTuple| {
        let m = build_rollout_signed_materials(
            &writer,
            &approval,
            &policy,
            anchor0,
            unseal_ref,
            [0x61; 32],
            [0x55; 16],
            root,
            target.current_tuple,
            expected_tuple,
            uki_bytes,
        );
        let mut inputs = target.stage_inputs(
            &m.intent,
            &m.authorities,
            &m.sized_approval_pub,
            &m.sized_writer_pub,
            (&m.tr_json, &m.tr_meta, &m.tr_pol, &m.tr_write),
            (&m.fn_json, &m.fn_meta, &m.fn_pol, &m.fn_write),
        );
        inputs.candidate_uki = uki_bytes;
        stage_rollout(&paths, tpm, &inputs)
    };

    // Case 1: Signed UKI missing embedded `/etc/omafaze-disk/enrollment` fails.
    let no_enroll_uki =
        TestTargetBundle::build_uki_with_initrd(&target.primary, b"plain-initrd", false);
    let baseline = ovmf_verified_baseline(
        &target.pk_esl,
        &target.kek_esl,
        &target.db_esl,
        &target.dbx_esl,
        &target.authority_esl,
        &target.loader,
        &no_enroll_uki,
    )
    .unwrap();
    let no_enroll_tuple = prospective_uki_tuple(
        baseline.pre_uki_pcr4,
        baseline.pcr7,
        [0u8; 32],
        &no_enroll_uki,
    )
    .unwrap();
    assert!(stage_custom_uki(&mut tpm, &no_enroll_uki, no_enroll_tuple).is_err());

    // Case 2: Embedded sealed.pub with wrong authPolicy fails.
    let good_enrollment = EmbeddedEnrollment {
        schema_version: 1,
        nv_index: INDEX,
        nv_auth_policy: policy.authorization_policy(),
        parent_handle: target.parent_handle,
        parent_name: target.parent_name,
        signer_name: approval.name,
        policy_ref: unseal_ref,
        device: PathBuf::from("/dev/vdb"),
        root_uuid: root.uuid,
    };
    let bad_sealed_initrd = build_enrollment_initrd(
        &good_enrollment,
        &sized_approval_pub,
        &sized_sealed_pub([0xde; 32]),
        &dummy_sealed_priv(),
    );
    let bad_sealed_uki =
        TestTargetBundle::build_uki_with_initrd(&target.primary, &bad_sealed_initrd, false);
    let bad_sealed_tuple = prospective_uki_tuple(
        baseline.pre_uki_pcr4,
        baseline.pcr7,
        [0u8; 32],
        &bad_sealed_uki,
    )
    .unwrap();
    assert!(stage_custom_uki(&mut tpm, &bad_sealed_uki, bad_sealed_tuple).is_err());

    // Case 3: Embedded enrollment.json pointing at another root UUID fails.
    let mut wrong_root_enrollment = good_enrollment;
    wrong_root_enrollment.root_uuid = [0xef; 16];
    let wrong_root_initrd = build_enrollment_initrd(
        &wrong_root_enrollment,
        &sized_approval_pub,
        &target.sealed_pub,
        &target.sealed_priv,
    );
    let wrong_root_uki =
        TestTargetBundle::build_uki_with_initrd(&target.primary, &wrong_root_initrd, false);
    let wrong_root_tuple = prospective_uki_tuple(
        baseline.pre_uki_pcr4,
        baseline.pcr7,
        [0u8; 32],
        &wrong_root_uki,
    )
    .unwrap();
    assert!(stage_custom_uki(&mut tpm, &wrong_root_uki, wrong_root_tuple).is_err());

    // Case 4: Signed UKI missing .cmdline or carrying snapshot subvolid= fails closed.
    let no_cmd_uki = sign_pe(
        &build_pe(&[
            (b".linux", b"kernel"),
            (b".initrd", &target.candidate_initrd),
        ]),
        &target.primary,
    );
    let no_cmd_tuple =
        prospective_uki_tuple(baseline.pre_uki_pcr4, baseline.pcr7, [0u8; 32], &no_cmd_uki)
            .unwrap();
    assert!(stage_custom_uki(&mut tpm, &no_cmd_uki, no_cmd_tuple).is_err());

    let snap_cmd_uki = sign_pe(
        &build_pe(&[
            (b".linux", b"kernel"),
            (b".cmdline", b"omafaze.unlock=1 rootflags=subvolid=266\0"),
            (b".initrd", &target.candidate_initrd),
        ]),
        &target.primary,
    );
    let snap_cmd_tuple = prospective_uki_tuple(
        baseline.pre_uki_pcr4,
        baseline.pcr7,
        [0u8; 32],
        &snap_cmd_uki,
    )
    .unwrap();
    assert!(stage_custom_uki(&mut tpm, &snap_cmd_uki, snap_cmd_tuple).is_err());

    let entries: Vec<_> = fs::read_dir(&active_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec![".omafaze-transaction.lock".to_owned()]);
}

#[test]
fn stage_rollout_rejects_dbx_revocation_alternate_authority_drift_and_preflight_failures() {
    let Some(harness) = SwtpmHarness::start() else {
        return;
    };
    let (writer, _delete, approval, policy, _definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut ctx = harness.raw_context();
    let mut tpm = harness.tpm();
    let approval_bytes = approval.public.marshall().unwrap();
    let mut sized_approval_pub = (approval_bytes.len() as u16).to_be_bytes().to_vec();
    sized_approval_pub.extend_from_slice(&approval_bytes);
    let unseal_ref = [0x99; 32];
    let root = RootBinding {
        uuid: [0x12; 16],
        slot: 1,
        header_sha256: [0x34; 32],
    };
    let target = TestTargetBundle::new(
        &mut ctx,
        approval.name,
        &sized_approval_pub,
        &policy,
        unseal_ref,
        root.uuid,
        false,
    );
    let m = build_rollout_signed_materials(
        &writer,
        &approval,
        &policy,
        anchor0,
        unseal_ref,
        [0x62; 32],
        [0x56; 16],
        root,
        target.current_tuple,
        target.candidate_tuple,
        &target.candidate_uki,
    );
    let work = tempfile::tempdir().unwrap();
    let lock_dir = work.path().join("lock");
    let active_dir = work.path().join("active");
    fs::create_dir_all(&lock_dir).unwrap();
    fs::create_dir_all(&active_dir).unwrap();
    let paths = RolloutPaths {
        lock_dir,
        active_dir: active_dir.clone(),
        protected: false,
    };

    // Case 1: Revoked candidate UKI Authenticode hash in `dbx` fails.
    let revoked_dbx = make_esl_entries(
        &SHA256_GUID_LE,
        &[&pe_authenticode_sha256(&target.candidate_uki).unwrap()],
    );
    let mut revoked_inputs = target.stage_inputs(
        &m.intent,
        &m.authorities,
        &m.sized_approval_pub,
        &m.sized_writer_pub,
        (&m.tr_json, &m.tr_meta, &m.tr_pol, &m.tr_write),
        (&m.fn_json, &m.fn_meta, &m.fn_pol, &m.fn_write),
    );
    revoked_inputs.target_dbx_esl = &revoked_dbx;
    assert!(stage_rollout(&paths, &mut tpm, &revoked_inputs).is_err());

    // Case 2: Alternate db authority (present in `db` but outside `authority_esl`) fails.
    let alt_uki =
        TestTargetBundle::build_uki_with_initrd(&target.alternate, &target.candidate_initrd, false);
    let alt_baseline = ovmf_verified_baseline(
        &target.pk_esl,
        &target.kek_esl,
        &target.db_esl,
        &target.dbx_esl,
        &target.db_esl,
        &target.loader,
        &alt_uki,
    )
    .unwrap();
    let alt_tuple = prospective_uki_tuple(
        alt_baseline.pre_uki_pcr4,
        alt_baseline.pcr7,
        [0u8; 32],
        &alt_uki,
    )
    .unwrap();
    let alt_m = build_rollout_signed_materials(
        &writer,
        &approval,
        &policy,
        anchor0,
        unseal_ref,
        [0x63; 32],
        [0x56; 16],
        root,
        target.current_tuple,
        alt_tuple,
        &alt_uki,
    );
    let mut alt_inputs = target.stage_inputs(
        &alt_m.intent,
        &alt_m.authorities,
        &alt_m.sized_approval_pub,
        &alt_m.sized_writer_pub,
        (
            &alt_m.tr_json,
            &alt_m.tr_meta,
            &alt_m.tr_pol,
            &alt_m.tr_write,
        ),
        (
            &alt_m.fn_json,
            &alt_m.fn_meta,
            &alt_m.fn_pol,
            &alt_m.fn_write,
        ),
    );
    alt_inputs.candidate_uki = &alt_uki;
    assert!(stage_rollout(&paths, &mut tpm, &alt_inputs).is_err());

    // Case 3: Unsupported target baseline schema version fails.
    let unsupported_baseline = TargetBaseline {
        schema_version: 2,
        profile: FirmwareProfile::OvmfSystemdStubV1,
    };
    let mut unsupported_inputs = target.stage_inputs(
        &m.intent,
        &m.authorities,
        &m.sized_approval_pub,
        &m.sized_writer_pub,
        (&m.tr_json, &m.tr_meta, &m.tr_pol, &m.tr_write),
        (&m.fn_json, &m.fn_meta, &m.fn_pol, &m.fn_write),
    );
    unsupported_inputs.target_baseline = &unsupported_baseline;
    assert!(stage_rollout(&paths, &mut tpm, &unsupported_inputs).is_err());

    // Case 4: Preflight event log with unexpected extra PCR 4 event fails.
    let unexpected_event_log = target.event_log_for_current(Some((
        4,
        EV_EFI_ACTION,
        Sha256::digest(b"unexpected-loader").into(),
        b"unexpected-loader",
    )));
    let mut bad_log_inputs = target.stage_inputs(
        &m.intent,
        &m.authorities,
        &m.sized_approval_pub,
        &m.sized_writer_pub,
        (&m.tr_json, &m.tr_meta, &m.tr_pol, &m.tr_write),
        (&m.fn_json, &m.fn_meta, &m.fn_pol, &m.fn_write),
    );
    bad_log_inputs.target_event_log = Some(&unexpected_event_log);
    bad_log_inputs.target_current_uki = Some(&target.current_uki);
    assert!(stage_rollout(&paths, &mut tpm, &bad_log_inputs).is_err());

    // Case 5: Matching target baseline, authority ESL, and valid event log succeeds cleanly.
    let valid_event_log = target.event_log_for_current(None);
    let mut valid_inputs = target.stage_inputs(
        &m.intent,
        &m.authorities,
        &m.sized_approval_pub,
        &m.sized_writer_pub,
        (&m.tr_json, &m.tr_meta, &m.tr_pol, &m.tr_write),
        (&m.fn_json, &m.fn_meta, &m.fn_pol, &m.fn_write),
    );
    valid_inputs.target_event_log = Some(&valid_event_log);
    valid_inputs.target_current_uki = Some(&target.current_uki);
    stage_rollout(&paths, &mut tpm, &valid_inputs).unwrap();
}

#[test]
fn serialized_grant_authority_serializes_concurrent_writers_and_gates_unreconciled_retry() {
    let Some(harness) = SwtpmHarness::start() else {
        return;
    };
    let (writer, _delete, _approval, policy, definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut ctx = harness.raw_context();
    let mut tpm = harness.tpm();

    extend_pcr(&mut ctx, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    let closed_tuple = current_tuple(&mut tpm);
    let anchor_name = definition.active_name().unwrap();
    let commit1 = [0x31; 32];
    let anchor1_val = extended_anchor(anchor0.value, commit1);
    let commit2 = [0x32; 32];

    let req1 = WriterGrantRequest {
        schema_version: 1,
        nv_index: INDEX,
        anchor_name,
        predecessor: anchor0.value,
        commitment: commit1,
        closed_tuple,
        phase: "transition".to_owned(),
        nonce_tpm: vec![0x10; 32],
        cp_hash: Some(nv_extend_cphash(anchor_name, commit1)),
        grant_ref: policy.grant_ref,
        expiration_secs: 30,
    };

    let ledger = {
        let mut l = SerializedGrantLedger::default();
        l.register_anchor(INDEX, anchor_name, anchor0.value)
            .unwrap();
        l
    };
    let authority = SerializedGrantAuthority::new(ledger, TestGrantSigner::new(&writer));

    let short_nonce_req = WriterGrantRequest {
        nonce_tpm: vec![0x10; 16],
        ..req1.clone()
    };
    assert!(authority.issue_grant_shared(&short_nonce_req).is_err());

    // Concurrent contending threads requesting the same predecessor grant allow at most one winner.
    let (res1, res2) = thread::scope(|s| {
        let t1 = s.spawn(|| authority.issue_grant_shared(&req1));
        let t2 = s.spawn(|| authority.issue_grant_shared(&req1));
        (t1.join().unwrap(), t2.join().unwrap())
    });
    assert_eq!(
        [res1.is_ok(), res2.is_ok()]
            .into_iter()
            .filter(|&x| x)
            .count(),
        1
    );

    // Lost-ack / un-reconciled state rejects any further grant until TPM NV is reconciled.
    let req2 = WriterGrantRequest {
        schema_version: 1,
        nv_index: INDEX,
        anchor_name,
        predecessor: anchor0.value,
        commitment: commit2,
        closed_tuple,
        phase: "transition".to_owned(),
        nonce_tpm: vec![0x20; 32],
        cp_hash: Some(nv_extend_cphash(anchor_name, commit2)),
        grant_ref: policy.grant_ref,
        expiration_secs: 30,
    };
    assert!(authority.issue_grant_shared(&req2).is_err());

    // Storage round-trip must preserve an outstanding reservation.
    let mut persisted = SerializedGrantLedger::default();
    persisted
        .register_anchor(INDEX, anchor_name, anchor0.value)
        .unwrap();
    persisted.begin_grant(&req1).unwrap();
    let ledger_dir = tempfile::tempdir().unwrap();
    let storage = omafaze_disk::transaction::storage::Storage::acquire(ledger_dir.path()).unwrap();
    persisted.persist_to_storage(&storage).unwrap();
    let mut reloaded = SerializedGrantLedger::load_from_storage(&storage).unwrap();
    assert_eq!(persisted, reloaded);
    assert!(reloaded.begin_grant(&req2).is_err());
    fs::write(
        ledger_dir.path().join(".omafaze-grant-ledger.json.tmp"),
        b"incomplete publication",
    )
    .unwrap();
    assert!(
        SerializedGrantLedger::load_from_storage(&storage)
            .unwrap_err()
            .to_string()
            .contains("publication was interrupted")
    );

    // The simulator fixture does not submit either of the test grants.
    assert_eq!(
        authority.reconcile_from_tpm(&definition, &mut tpm).unwrap(),
        ReconciledLedgerOutcome::Uncommitted
    );
    assert!(authority.issue_grant_shared(&req2).is_err());

    // Use a separate fixture ledger for the actual TPM session. The race-test
    // requests above used dummy nonces that were never issued by this TPM.
    let mut fresh = SerializedGrantLedger::default();
    fresh
        .register_anchor(INDEX, anchor_name, anchor0.value)
        .unwrap();
    let authority = SerializedGrantAuthority::new(fresh, TestGrantSigner::new(&writer));
    struct SharedAuthorityRef<'a, A: WriterGrantAuthority>(&'a SerializedGrantAuthority<A>);
    impl<A: WriterGrantAuthority> WriterGrantAuthority for SharedAuthorityRef<'_, A> {
        fn issue_grant(&mut self, request: &WriterGrantRequest) -> Result<WriterGrant> {
            self.0.issue_grant_shared(request)
        }
    }
    let write_sig1 = writer.sign_write_approval(
        closed_tuple,
        anchor_name,
        anchor0.value,
        commit1,
        policy.write_policy_ref,
    );
    let mut adapter = SharedAuthorityRef(&authority);
    let outcome = tpm
        .extend_rollout_anchor(
            AnchorExtendRequest {
                definition,
                anchor_policy: policy,
                writer_signer: &writer.public,
                phase: "transition",
                closed_tuple,
                predecessor: anchor0.value,
                commitment: commit1,
                write_policy_signature: Some(write_sig1),
                grant_ttl_secs: Some(30),
            },
            &mut adapter,
        )
        .unwrap();
    assert!(matches!(outcome, ExtendOutcome::Extended(_)));
    let live1 = tpm.read_rollout_anchor(&definition).unwrap().value;
    assert_eq!(live1, anchor1_val);

    // Stale retry against anchor0 is rejected before issuance; reconciling live NV promotes anchor1.
    let stale_req = WriterGrantRequest {
        nonce_tpm: vec![0x30; 32],
        ..req1.clone()
    };
    assert!(authority.issue_grant_shared(&stale_req).is_err());
    assert_eq!(
        authority.reconcile_from_tpm(&definition, &mut tpm).unwrap(),
        ReconciledLedgerOutcome::Committed
    );
    let next_req = WriterGrantRequest {
        schema_version: 1,
        nv_index: INDEX,
        anchor_name,
        predecessor: anchor1_val,
        commitment: commit2,
        closed_tuple,
        phase: "finalization".to_owned(),
        nonce_tpm: vec![0x40; 32],
        cp_hash: Some(nv_extend_cphash(anchor_name, commit2)),
        grant_ref: policy.grant_ref,
        expiration_secs: 30,
    };
    assert!(authority.issue_grant_shared(&next_req).is_ok());
}

#[test]
#[ignore = "run in an isolated user namespace with uid 0 mapped to the unprivileged caller"]
fn protected_grant_issuer_reconciles_after_restart() {
    use omafaze_disk::transaction::storage::Storage;
    use std::os::unix::fs::PermissionsExt;

    let harness = SwtpmHarness::start().expect("this integration test requires disposable swtpm");
    let (writer, _, _, policy, definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut tpm = harness.tpm();
    let mut raw = harness.raw_context();
    extend_pcr(&mut raw, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    let closed_tuple = current_tuple(&mut tpm);
    let anchor_name = definition.active_name().unwrap();
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut ledger = SerializedGrantLedger::default();
    ledger
        .register_anchor(INDEX, anchor_name, anchor0.value)
        .unwrap();
    {
        let storage = Storage::acquire_protected(dir.path()).unwrap();
        ledger.persist_to_storage(&storage).unwrap();
    }

    let mut authority =
        SerializedGrantAuthority::open_protected(dir.path(), TestGrantSigner::new(&writer))
            .unwrap();
    assert!(
        SerializedGrantAuthority::open_protected(dir.path(), TestGrantSigner::new(&writer))
            .is_err()
    );
    let commitment = [0x71; 32];
    let request = || AnchorExtendRequest {
        definition,
        anchor_policy: policy,
        writer_signer: &writer.public,
        phase: "transition",
        closed_tuple,
        predecessor: anchor0.value,
        commitment,
        write_policy_signature: Some(writer.sign_write_approval(
            closed_tuple,
            anchor_name,
            anchor0.value,
            commitment,
            policy.write_policy_ref,
        )),
        grant_ttl_secs: Some(30),
    };
    assert!(matches!(
        tpm.extend_rollout_anchor(request(), &mut authority)
            .unwrap(),
        ExtendOutcome::Extended(_)
    ));
    // Restart before recording completion in the issuer; the already-live
    // successor can be recovered without releasing a second grant.
    drop(authority);
    let mut authority =
        SerializedGrantAuthority::open_protected(dir.path(), TestGrantSigner::new(&writer))
            .unwrap();
    assert!(matches!(
        tpm.extend_rollout_anchor(request(), &mut authority)
            .unwrap(),
        ExtendOutcome::AlreadyCommitted(_)
    ));
    assert_eq!(
        authority.reconcile_from_tpm(&definition, &mut tpm).unwrap(),
        ReconciledLedgerOutcome::Committed
    );
    drop(authority);
    let storage = Storage::acquire_protected(dir.path()).unwrap();
    assert_eq!(
        SerializedGrantLedger::load_from_storage(&storage)
            .unwrap()
            .live_anchor(INDEX, anchor_name),
        Some(extended_anchor(anchor0.value, commitment))
    );
    // Replace the protected ledger with a valid older copy. The hardware
    // anchor cannot be reconciled to the restored predecessor.
    ledger.persist_to_storage(&storage).unwrap();
    drop(storage);
    let authority =
        SerializedGrantAuthority::open_protected(dir.path(), TestGrantSigner::new(&writer))
            .unwrap();
    assert!(authority.reconcile_from_tpm(&definition, &mut tpm).is_err());
    drop(authority);

    // A corrupted ledger is not treated as a new installation.
    let storage = Storage::acquire_protected(dir.path()).unwrap();
    storage.publish("grant-ledger.json", b"corrupted").unwrap();
    drop(storage);
    assert!(
        SerializedGrantAuthority::open_protected(dir.path(), TestGrantSigner::new(&writer))
            .is_err()
    );
}

#[test]
#[ignore = "run in an isolated user namespace with uid 0 mapped to the unprivileged caller"]
fn protected_grant_issuer_preserves_failed_signing_reservation() {
    use omafaze_disk::transaction::storage::Storage;
    use std::os::unix::fs::PermissionsExt;

    struct UnavailableSigner;
    impl WriterGrantAuthority for UnavailableSigner {
        fn issue_grant(&mut self, _: &WriterGrantRequest) -> Result<WriterGrant> {
            anyhow::bail!("simulated key provider failure before signing")
        }
    }

    let harness = SwtpmHarness::start().expect("this integration test requires disposable swtpm");
    let (writer, _, _, policy, definition, anchor) = setup_provisioned_tpm(&harness);
    let mut tpm = harness.tpm();
    let mut raw = harness.raw_context();
    extend_pcr(&mut raw, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    let closed_tuple = current_tuple(&mut tpm);
    let commitment = [0x72; 32];
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut ledger = SerializedGrantLedger::default();
    ledger
        .register_anchor(INDEX, anchor.name, anchor.value)
        .unwrap();
    {
        let storage = Storage::acquire_protected(dir.path()).unwrap();
        ledger.persist_to_storage(&storage).unwrap();
    }
    let request = || AnchorExtendRequest {
        definition,
        anchor_policy: policy,
        writer_signer: &writer.public,
        phase: "transition",
        closed_tuple,
        predecessor: anchor.value,
        commitment,
        write_policy_signature: Some(writer.sign_write_approval(
            closed_tuple,
            anchor.name,
            anchor.value,
            commitment,
            policy.write_policy_ref,
        )),
        grant_ttl_secs: Some(30),
    };
    let mut failing = SerializedGrantAuthority::open_protected(dir.path(), UnavailableSigner)
        .expect("enrolled protected issuer");
    let err = tpm
        .extend_rollout_anchor(request(), &mut failing)
        .unwrap_err();
    assert!(format!("{err:#}").contains("simulated key provider failure before signing"));
    drop(failing);
    let mut reopened =
        SerializedGrantAuthority::open_protected(dir.path(), TestGrantSigner::new(&writer))
            .unwrap();
    assert_eq!(
        reopened.reconcile_from_tpm(&definition, &mut tpm).unwrap(),
        ReconciledLedgerOutcome::Uncommitted
    );
    let err = tpm
        .extend_rollout_anchor(request(), &mut reopened)
        .unwrap_err();
    assert!(format!("{err:#}").contains("unreconciled writer grant"));
    assert_eq!(
        tpm.read_rollout_anchor(&definition).unwrap().value,
        anchor.value
    );
}

#[test]
fn predecessor_retry_requires_both_tpm_witness_freshness_and_worker_retirement() {
    use omafaze_disk::tpm::native::writer::{ReconciledWitnessOutcome, WorkerRetirementTracker};
    const WITNESS_INDEX: u32 = 0x0150_2003;
    let Some(harness) = SwtpmHarness::start() else {
        return;
    };
    let (writer, _, _, policy, definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut tpm = harness.tpm();
    let mut raw = harness.raw_context();
    extend_pcr(&mut raw, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    let closed_tuple = current_tuple(&mut tpm);
    let anchor_name = definition.active_name().unwrap();

    // Provision a second extend-only witness NV index on the same TPM.
    let witness_def = tpm.define_rollout_anchor(WITNESS_INDEX, &policy).unwrap();
    let mut witness_signer = TestGrantSigner::new(&writer);
    let witness0 = tpm
        .genesis_rollout_anchor(
            &witness_def,
            &policy,
            &writer.public,
            [0xbb; 32],
            &mut witness_signer,
        )
        .unwrap();
    let witness_name = witness_def.active_name().unwrap();

    let mut grant_ledger = SerializedGrantLedger::default();
    grant_ledger
        .register_anchor(INDEX, anchor_name, anchor0.value)
        .unwrap();
    // Same-index witness aliasing must fail closed.
    assert!(
        grant_ledger
            .register_bound_witness(&definition, &definition, anchor0)
            .is_err()
    );
    grant_ledger
        .register_bound_witness(&definition, &witness_def, witness0)
        .unwrap();
    let authority = SerializedGrantAuthority::new(grant_ledger, TestGrantSigner::new(&writer));

    let commit1 = [0x81; 32];
    let other_commit = [0x82; 32];
    let dummy_req = WriterGrantRequest {
        schema_version: 1,
        phase: "transition".to_owned(),
        nv_index: INDEX,
        anchor_name,
        predecessor: anchor0.value,
        commitment: commit1,
        closed_tuple,
        nonce_tpm: vec![0x51; 32],
        cp_hash: Some(nv_extend_cphash(anchor_name, commit1)),
        grant_ref: policy.grant_ref,
        expiration_secs: 30,
    };

    // Unbound direct issue_grant_shared is blocked once a witness is bound.
    assert!(authority.issue_grant_shared(&dummy_req).is_err());

    // 1. Persist witness reservation BEFORE extending witness NV (seq=1), check PreExtend, then extend witness.
    let res1 = authority
        .prepare_bound_witness_reservation(&definition, &witness_def, &dummy_req)
        .unwrap();
    assert!(
        authority
            .pending_bound_witness_reservation(&witness_def)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        authority
            .reconcile_bound_witness_from_tpm(&definition, &witness_def, &mut tpm)
            .unwrap(),
        ReconciledWitnessOutcome::PreExtend
    );
    let extend_witness = |tpm: &mut NativeTpm, pred: Hash, w_commit: Hash| {
        let w_write_sig = writer.sign_write_approval(
            closed_tuple,
            witness_name,
            pred,
            w_commit,
            policy.write_policy_ref,
        );
        let mut w_signer = TestGrantSigner::new(&writer);
        tpm.extend_rollout_anchor(
            AnchorExtendRequest {
                definition: witness_def,
                anchor_policy: policy,
                writer_signer: &writer.public,
                phase: "transition",
                closed_tuple,
                predecessor: pred,
                commitment: w_commit,
                write_policy_signature: Some(w_write_sig),
                grant_ttl_secs: Some(30),
            },
            &mut w_signer,
        )
        .unwrap();
    };
    extend_witness(&mut tpm, witness0.value, res1.witness_commitment);
    let witness1 = tpm.read_rollout_anchor(&witness_def).unwrap();
    assert_eq!(witness1.value, res1.expected_witness);
    assert_eq!(
        authority
            .reconcile_bound_witness_from_tpm(&definition, &witness_def, &mut tpm)
            .unwrap(),
        ReconciledWitnessOutcome::Committed
    );
    assert!(
        authority
            .pending_bound_witness_reservation(&witness_def)
            .unwrap()
            .is_none()
    );

    // 2. Acquire worker session lease and emit initial in-flight grant (consumes witness seq=1).
    let retirement = WorkerRetirementTracker::default();
    let (_initial_grant, stalled_lease) = authority
        .issue_grant_with_bound_witness(
            &dummy_req,
            &definition,
            &witness_def,
            &mut tpm,
            &retirement,
        )
        .unwrap();

    let retry_req = |commitment: Hash| WriterGrantRequest {
        schema_version: 1,
        phase: "transition".to_owned(),
        nv_index: INDEX,
        anchor_name,
        predecessor: anchor0.value,
        commitment,
        closed_tuple,
        nonce_tpm: vec![0x61; 32],
        cp_hash: Some(nv_extend_cphash(anchor_name, commitment)),
        grant_ref: policy.grant_ref,
        expiration_secs: 30,
    };

    // Negative check A: active worker still holds live session -> retry refused.
    assert!(
        authority
            .retry_uncommitted_with_proofs(
                &retry_req(commit1),
                &definition,
                &witness_def,
                None,
                &retirement,
                &mut tpm,
            )
            .is_err()
    );

    // Negative check B: worker died without confirming TPM session retirement -> retry refused.
    drop(stalled_lease);
    assert!(
        authority
            .retry_uncommitted_with_proofs(
                &retry_req(commit1),
                &definition,
                &witness_def,
                None,
                &retirement,
                &mut tpm,
            )
            .is_err()
    );

    // Record confirmed retirement on ledger + tracker.
    authority
        .record_confirmed_external_retirement(&definition, anchor0.value, &retirement)
        .unwrap();

    // Negative check C: retrying WITHOUT advancing TPM witness beyond consumed seq=1 must fail closed!
    assert!(
        authority
            .retry_uncommitted_with_proofs(
                &retry_req(commit1),
                &definition,
                &witness_def,
                None,
                &retirement,
                &mut tpm,
            )
            .is_err()
    );

    // Advance witness cleanly to seq=2 before retry.
    let res2 = authority
        .prepare_bound_witness_reservation(&definition, &witness_def, &retry_req(commit1))
        .unwrap();
    extend_witness(&mut tpm, witness1.value, res2.witness_commitment);
    let witness2 = tpm.read_rollout_anchor(&witness_def).unwrap();
    assert_eq!(witness2.value, res2.expected_witness);
    assert_eq!(
        authority
            .reconcile_bound_witness_from_tpm(&definition, &witness_def, &mut tpm)
            .unwrap(),
        ReconciledWitnessOutcome::Committed
    );

    // Negative check D: attempting to retry a DIFFERENT commitment under seq=2 -> refused.
    assert!(
        authority
            .retry_uncommitted_with_proofs(
                &retry_req(other_commit),
                &definition,
                &witness_def,
                None,
                &retirement,
                &mut tpm,
            )
            .is_err()
    );

    // Negative check E: rogue witness definition -> refused.
    let rogue_witness_def = AnchorDefinition {
        index: 0x0150_2099,
        ..witness_def
    };
    assert!(
        authority
            .retry_uncommitted_with_proofs(
                &retry_req(commit1),
                &definition,
                &rogue_witness_def,
                None,
                &retirement,
                &mut tpm,
            )
            .is_err()
    );

    // Positive recovery: BOTH fresh witness seq=2 AND worker retirement proven -> retry succeeds on real swtpm!
    struct ProofBackedRetryAuthority<'a, A: WriterGrantAuthority> {
        authority: &'a SerializedGrantAuthority<A>,
        definition: AnchorDefinition,
        witness_def: AnchorDefinition,
        retirement: &'a WorkerRetirementTracker,
        tpm_reader: &'a mut NativeTpm,
    }
    impl<A: WriterGrantAuthority> WriterGrantAuthority for ProofBackedRetryAuthority<'_, A> {
        fn issue_grant(&mut self, request: &WriterGrantRequest) -> Result<WriterGrant> {
            let (grant, lease) = self.authority.retry_uncommitted_with_proofs(
                request,
                &self.definition,
                &self.witness_def,
                None,
                self.retirement,
                self.tpm_reader,
            )?;
            // Confirm worker used/flushed its session inside worker scope cleanly.
            self.authority.confirm_worker_session_retired(
                &self.definition,
                request.predecessor,
                lease,
            )?;
            Ok(grant)
        }
    }

    let mut tpm_check = harness.tpm();
    let mut retry_adapter = ProofBackedRetryAuthority {
        authority: &authority,
        definition,
        witness_def,
        retirement: &retirement,
        tpm_reader: &mut tpm_check,
    };
    let retry_write_sig = writer.sign_write_approval(
        closed_tuple,
        anchor_name,
        anchor0.value,
        commit1,
        policy.write_policy_ref,
    );
    let outcome = tpm
        .extend_rollout_anchor(
            AnchorExtendRequest {
                definition,
                anchor_policy: policy,
                writer_signer: &writer.public,
                phase: "transition",
                closed_tuple,
                predecessor: anchor0.value,
                commitment: commit1,
                write_policy_signature: Some(retry_write_sig),
                grant_ttl_secs: Some(30),
            },
            &mut retry_adapter,
        )
        .unwrap();
    assert!(matches!(outcome, ExtendOutcome::Extended(_)));
    assert_eq!(
        authority.reconcile_from_tpm(&definition, &mut tpm).unwrap(),
        ReconciledLedgerOutcome::Committed
    );
    assert_eq!(
        tpm.read_rollout_anchor(&definition).unwrap().value,
        extended_anchor(anchor0.value, commit1)
    );
}

#[test]
#[ignore = "run in an isolated user namespace with uid 0 mapped to the unprivileged caller"]
fn protected_grant_issuer_witness_persists_rollback_and_retirement_across_restart() {
    use omafaze_disk::tpm::native::writer::{ReconciledWitnessOutcome, WorkerRetirementTracker};
    use omafaze_disk::transaction::storage::Storage;
    use std::os::unix::fs::PermissionsExt;

    const WITNESS_INDEX: u32 = 0x0150_2004;
    let harness = SwtpmHarness::start().expect("this integration test requires disposable swtpm");
    let (writer, _, _, policy, definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut tpm = harness.tpm();
    let mut raw = harness.raw_context();
    extend_pcr(&mut raw, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    let closed_tuple = current_tuple(&mut tpm);
    let anchor_name = definition.active_name().unwrap();

    let witness_def = tpm.define_rollout_anchor(WITNESS_INDEX, &policy).unwrap();
    let mut witness_signer = TestGrantSigner::new(&writer);
    let witness0 = tpm
        .genesis_rollout_anchor(
            &witness_def,
            &policy,
            &writer.public,
            [0xcc; 32],
            &mut witness_signer,
        )
        .unwrap();
    let witness_name = witness_def.active_name().unwrap();

    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut ledger = SerializedGrantLedger::default();
    ledger
        .register_anchor(INDEX, anchor_name, anchor0.value)
        .unwrap();
    ledger
        .register_bound_witness(&definition, &witness_def, witness0)
        .unwrap();
    let initial_snapshot_ledger = ledger.clone();
    {
        let storage = Storage::acquire_protected(dir.path()).unwrap();
        ledger.persist_to_storage(&storage).unwrap();
    }

    let commit1 = [0x91; 32];
    let dummy_req = WriterGrantRequest {
        schema_version: 1,
        phase: "transition".to_owned(),
        nv_index: INDEX,
        anchor_name,
        predecessor: anchor0.value,
        commitment: commit1,
        closed_tuple,
        nonce_tpm: vec![0x71; 32],
        cp_hash: Some(nv_extend_cphash(anchor_name, commit1)),
        grant_ref: policy.grant_ref,
        expiration_secs: 30,
    };

    // 1. Prepare witness reservation durably, then simulate restart BEFORE witness TPM extend.
    let authority =
        SerializedGrantAuthority::open_protected(dir.path(), TestGrantSigner::new(&writer))
            .unwrap();
    let res1 = authority
        .prepare_bound_witness_reservation(&definition, &witness_def, &dummy_req)
        .unwrap();
    drop(authority);

    // Reload after restart -> pending witness reservation is preserved and reconciles PreExtend cleanly.
    let authority =
        SerializedGrantAuthority::open_protected(dir.path(), TestGrantSigner::new(&writer))
            .unwrap();
    let pending = authority
        .pending_bound_witness_reservation(&witness_def)
        .unwrap()
        .expect("Persisted witness reservation must survive restart");
    assert_eq!(pending.witness_commitment, res1.witness_commitment);
    assert_eq!(
        authority
            .reconcile_bound_witness_from_tpm(&definition, &witness_def, &mut tpm)
            .unwrap(),
        ReconciledWitnessOutcome::PreExtend
    );

    let extend_witness = |tpm: &mut NativeTpm, pred: Hash, w_commit: Hash| {
        let w_write_sig = writer.sign_write_approval(
            closed_tuple,
            witness_name,
            pred,
            w_commit,
            policy.write_policy_ref,
        );
        let mut w_signer = TestGrantSigner::new(&writer);
        tpm.extend_rollout_anchor(
            AnchorExtendRequest {
                definition: witness_def,
                anchor_policy: policy,
                writer_signer: &writer.public,
                phase: "transition",
                closed_tuple,
                predecessor: pred,
                commitment: w_commit,
                write_policy_signature: Some(w_write_sig),
                grant_ttl_secs: Some(30),
            },
            &mut w_signer,
        )
        .unwrap();
    };
    extend_witness(&mut tpm, witness0.value, res1.witness_commitment);
    let witness1 = tpm.read_rollout_anchor(&witness_def).unwrap();
    assert_eq!(
        authority
            .reconcile_bound_witness_from_tpm(&definition, &witness_def, &mut tpm)
            .unwrap(),
        ReconciledWitnessOutcome::Committed
    );

    // 2. Issue initial grant cleanly, drop lease unretired, and restart authority -> persisted worker_retired=false MUST persist across restart!
    let retirement1 = WorkerRetirementTracker::default();
    let (_g1, lease1) = authority
        .issue_grant_with_bound_witness(
            &dummy_req,
            &definition,
            &witness_def,
            &mut tpm,
            &retirement1,
        )
        .unwrap();
    drop(lease1);
    drop(authority);

    let authority_restarted =
        SerializedGrantAuthority::open_protected(dir.path(), TestGrantSigner::new(&writer))
            .unwrap();
    let fresh_tracker = WorkerRetirementTracker::default();
    // Fresh tracker after restart fails closed because persisted ledger shows worker_retired=false AND tracker has no retirement record!
    assert!(
        authority_restarted
            .retry_uncommitted_with_proofs(
                &dummy_req,
                &definition,
                &witness_def,
                None,
                &fresh_tracker,
                &mut tpm,
            )
            .is_err()
    );

    // Mark retirement + advance witness to seq=2 after restart -> retry now works and extends TPM anchor!
    authority_restarted
        .record_confirmed_external_retirement(&definition, anchor0.value, &fresh_tracker)
        .unwrap();
    let res2 = authority_restarted
        .prepare_bound_witness_reservation(&definition, &witness_def, &dummy_req)
        .unwrap();
    extend_witness(&mut tpm, witness1.value, res2.witness_commitment);
    assert_eq!(
        authority_restarted
            .reconcile_bound_witness_from_tpm(&definition, &witness_def, &mut tpm)
            .unwrap(),
        ReconciledWitnessOutcome::Committed
    );
    let (_g2, lease2) = authority_restarted
        .retry_uncommitted_with_proofs(
            &dummy_req,
            &definition,
            &witness_def,
            None,
            &fresh_tracker,
            &mut tpm,
        )
        .unwrap();
    authority_restarted
        .confirm_worker_session_retired(&definition, anchor0.value, lease2)
        .unwrap();
    drop(authority_restarted);

    // 3. Simulate filesystem rollback restoring grant-ledger.json back to initial snapshot (w0) while TPM witness is at w2!
    {
        let storage = Storage::acquire_protected(dir.path()).unwrap();
        initial_snapshot_ledger
            .persist_to_storage(&storage)
            .unwrap();
    }
    let rolled_back_auth =
        SerializedGrantAuthority::open_protected(dir.path(), TestGrantSigner::new(&writer))
            .unwrap();
    assert!(
        rolled_back_auth
            .reconcile_bound_witness_from_tpm(&definition, &witness_def, &mut tpm)
            .unwrap_err()
            .to_string()
            .contains("rollback")
    );
}

#[test]
#[ignore = "run in an isolated user namespace with uid 0 mapped to the unprivileged caller"]
fn protected_grant_issuer_drives_rollout_over_unix_stream_end_to_end() {
    use omafaze_disk::tpm::native::writer::{ReconciledWitnessOutcome, WorkerRetirementTracker};
    use omafaze_disk::transaction::storage::Storage;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    const WITNESS_INDEX: u32 = 0x0150_2005;
    let harness = SwtpmHarness::start().expect("this integration test requires disposable swtpm");
    let (writer, _, _, policy, definition, anchor0) = setup_provisioned_tpm(&harness);
    let mut tpm = harness.tpm();
    let mut raw = harness.raw_context();
    extend_pcr(&mut raw, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    let closed_tuple = current_tuple(&mut tpm);
    let anchor_name = definition.active_name().unwrap();

    let witness_def = tpm.define_rollout_anchor(WITNESS_INDEX, &policy).unwrap();
    let mut witness_signer = TestGrantSigner::new(&writer);
    let witness0 = tpm
        .genesis_rollout_anchor(
            &witness_def,
            &policy,
            &writer.public,
            [0xdd; 32],
            &mut witness_signer,
        )
        .unwrap();
    let witness_name = witness_def.active_name().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let ledger_dir = dir.path().join("issuer");
    fs::create_dir(&ledger_dir).unwrap();
    fs::set_permissions(&ledger_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let mut ledger = SerializedGrantLedger::default();
    ledger
        .register_anchor(INDEX, anchor_name, anchor0.value)
        .unwrap();
    ledger
        .register_bound_witness(&definition, &witness_def, witness0)
        .unwrap();
    {
        let storage = Storage::acquire_protected(&ledger_dir).unwrap();
        ledger.persist_to_storage(&storage).unwrap();
    }

    let authority =
        SerializedGrantAuthority::open_protected(&ledger_dir, TestGrantSigner::new(&writer))
            .unwrap();
    let commit1 = [0x92; 32];
    let dummy_req = WriterGrantRequest {
        schema_version: 1,
        phase: "transition".to_owned(),
        nv_index: INDEX,
        anchor_name,
        predecessor: anchor0.value,
        commitment: commit1,
        closed_tuple,
        nonce_tpm: vec![0x77; 32],
        cp_hash: Some(nv_extend_cphash(anchor_name, commit1)),
        grant_ref: policy.grant_ref,
        expiration_secs: 30,
    };

    // Prepare & commit bound witness on disk and on live swtpm before opening grant server socket.
    let res1 = authority
        .prepare_bound_witness_reservation(&definition, &witness_def, &dummy_req)
        .unwrap();
    let w_write_sig = writer.sign_write_approval(
        closed_tuple,
        witness_name,
        witness0.value,
        res1.witness_commitment,
        policy.write_policy_ref,
    );
    let mut w_signer = TestGrantSigner::new(&writer);
    tpm.extend_rollout_anchor(
        AnchorExtendRequest {
            definition: witness_def,
            anchor_policy: policy,
            writer_signer: &writer.public,
            phase: "transition",
            closed_tuple,
            predecessor: witness0.value,
            commitment: res1.witness_commitment,
            write_policy_signature: Some(w_write_sig),
            grant_ttl_secs: Some(30),
        },
        &mut w_signer,
    )
    .unwrap();
    assert_eq!(
        authority
            .reconcile_bound_witness_from_tpm(&definition, &witness_def, &mut tpm)
            .unwrap(),
        ReconciledWitnessOutcome::Committed
    );

    let sock_path = dir.path().join("protected-issuer.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let tcti_server = harness.tcti();
    let write_sig1 = writer.sign_write_approval(
        closed_tuple,
        anchor_name,
        anchor0.value,
        commit1,
        policy.write_policy_ref,
    );
    thread::scope(|scope| {
        let server_handle = scope.spawn(|| {
            let mut srv_tpm = NativeTpm::connect_tcti(&tcti_server).unwrap();
            let retirement = WorkerRetirementTracker::default();
            for stream in listener.incoming().take(2) {
                let mut conn = stream.unwrap();
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: WriterGrantRequest = serde_json::from_str(&line).unwrap();
                let wire = match authority.issue_grant_with_bound_witness(
                    &req,
                    &definition,
                    &witness_def,
                    &mut srv_tpm,
                    &retirement,
                ) {
                    Ok((grant, lease)) => {
                        authority
                            .confirm_worker_session_retired(&definition, req.predecessor, lease)
                            .unwrap();
                        serde_json::json!({
                            "schema_version": 1,
                            "expiration_secs": grant.expiration_secs,
                            "nonce_tpm": req.nonce_tpm,
                            "signature_bytes": grant.signature.marshall().unwrap(),
                        })
                    }
                    Err(err) => serde_json::json!({
                        "schema_version": 1,
                        "error": format!("{err:#}"),
                    }),
                };
                writeln!(conn, "{wire}").unwrap();
                conn.flush().unwrap();
            }
            assert_eq!(
                authority
                    .reconcile_from_tpm(&definition, &mut srv_tpm)
                    .unwrap(),
                ReconciledLedgerOutcome::Committed
            );
        });

        // Client drives live swtpm NV extend through StreamGrantAuthority -> protected Unix issuer.
        let client_stream = UnixStream::connect(&sock_path).unwrap();
        let mut stream_authority = StreamGrantAuthority::new(client_stream);
        let outcome = tpm
            .extend_rollout_anchor(
                AnchorExtendRequest {
                    definition,
                    anchor_policy: policy,
                    writer_signer: &writer.public,
                    phase: "transition",
                    closed_tuple,
                    predecessor: anchor0.value,
                    commitment: commit1,
                    write_policy_signature: Some(write_sig1),
                    grant_ttl_secs: Some(30),
                },
                &mut stream_authority,
            )
            .unwrap();
        assert!(matches!(outcome, ExtendOutcome::Extended(_)));

        // Second conflicting/stale client request over UnixStream is rejected by protected issuer.
        let stale_stream = UnixStream::connect(&sock_path).unwrap();
        let mut stale_authority = StreamGrantAuthority::new(stale_stream);
        assert!(stale_authority.issue_grant(&dummy_req).is_err());

        server_handle.join().unwrap();
    });
    assert_eq!(
        tpm.read_rollout_anchor(&definition).unwrap().value,
        extended_anchor(anchor0.value, commit1)
    );
}

#[derive(Clone)]
struct ActiveSnapshot {
    anchor: Hash,
    intent: Vec<u8>,
    phase: Vec<u8>,
    ownership: Vec<u8>,
    esp_approvals: std::collections::BTreeMap<String, Vec<u8>>,
    esp_ukis: std::collections::BTreeMap<String, Vec<u8>>,
}

struct MigrationCancelHarness {
    _harness: SwtpmHarness,
    writer: RsaAuthority,
    policy: AnchorPolicy,
    definition: AnchorDefinition,
    anchor0: Anchor,
    work: TempDir,
    paths: RolloutPaths,
    efivars_dir: PathBuf,
    publisher: FilesystemCandidatePublisher,
    pk_esl: Vec<u8>,
    kek_esl: Vec<u8>,
    db_esl: Vec<u8>,
    #[cfg_attr(
        not(all(feature = "disposable-issuer", not(feature = "production-issuer"))),
        allow(dead_code)
    )]
    db_signer: SigningIdentity,
    predecessor_dbx_esl: Vec<u8>,
    target_dbx_esl: Vec<u8>,
    update_blob: Vec<u8>,
    recovery_uki: Vec<u8>,
    authority_esl: Vec<u8>,
    matched_authority_entry: Vec<u8>,
    loader: Vec<u8>,
    event_log: Vec<u8>,
    current_uki: Vec<u8>,
    candidate_uki: Vec<u8>,
    candidate_initrd: Vec<u8>,
    previous_boot_tuple: UkiTuple,
    candidate_tuple: UkiTuple,
    authorities: RolloutAuthorities,
    sized_approval_pub: Vec<u8>,
    sized_writer_pub: Vec<u8>,
    intent: Intent,
    tr_json: Vec<u8>,
    tr_meta: Vec<u8>,
    tr_pol: Vec<u8>,
    tr_write: Vec<u8>,
    fn_json: Vec<u8>,
    fn_meta: Vec<u8>,
    fn_pol: Vec<u8>,
    fn_write: Vec<u8>,
    ca_json: Vec<u8>,
    ca_meta: Vec<u8>,
    ca_pol: Vec<u8>,
    transition_anchor: Hash,
    cancel_anchor: Hash,
    tr_commit: Hash,
    ca_commit: Hash,
    predecessor_manifest: Hash,
    #[cfg_attr(
        not(any(feature = "disposable-issuer", feature = "production-issuer")),
        allow(dead_code)
    )]
    tpm_writer_handle: Option<u32>,
}

fn build_migration_auth_update(signer: &SigningIdentity, append_esl: &[u8]) -> Vec<u8> {
    const CERT_TYPE_PKCS7_LE: [u8; 16] = [
        0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65,
        0xa7,
    ];
    let oid_pkcs7 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    let oid_data = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    let oid_sha256 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    let oid_rsa = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

    let (_, _, cert_seq, _) = read_tlv(&signer.cert_der);
    let (_, _, mut tbs, _) = read_tlv(cert_seq);
    if tbs[0] == 0xa0 {
        let (_, _, _, rest) = read_tlv(tbs);
        tbs = rest;
    }
    let (_, _, serial, rest) = read_tlv(tbs);
    let (_, _, _, rest) = read_tlv(rest);
    let (_, issuer_tlv, _, _) = read_tlv(rest);

    let mut ts = [0u8; 16];
    ts[0..2].copy_from_slice(&2026u16.to_le_bytes());
    ts[2] = 12;
    ts[3] = 17;
    ts[4] = 12;

    let mut signed_content = Vec::new();
    for unit in "dbx".encode_utf16() {
        signed_content.extend_from_slice(&unit.to_le_bytes());
    }
    signed_content.extend_from_slice(&EFI_IMAGE_SECURITY_GUID_LE);
    signed_content.extend_from_slice(&0x67u32.to_le_bytes());
    signed_content.extend_from_slice(&ts);
    signed_content.extend_from_slice(append_esl);

    let mut cmd = Command::new("openssl");
    cmd.args(["dgst", "-sha256", "-sign"]).arg(&signer.key_pem);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&signed_content)
        .unwrap();
    let sig_bytes = child.wait_with_output().unwrap().stdout;

    let si = der_tlv(
        0x30,
        &[
            der_tlv(0x02, &[1]),
            der_tlv(0x30, &[issuer_tlv.to_vec(), der_tlv(0x02, serial)].concat()),
            der_alg(&oid_sha256),
            der_alg(&oid_rsa),
            der_tlv(0x04, &sig_bytes),
        ]
        .concat(),
    );
    let sd = der_tlv(
        0x30,
        &[
            der_tlv(0x02, &[1]),
            der_tlv(0x31, &der_alg(&oid_sha256)),
            der_tlv(0x30, &der_tlv(0x06, &oid_data)),
            der_tlv(0xa0, &signer.cert_der),
            der_tlv(0x31, &si),
        ]
        .concat(),
    );
    let _ = oid_pkcs7;

    let mut blob = Vec::new();
    blob.extend_from_slice(&ts);
    blob.extend_from_slice(&((8 + 16 + sd.len()) as u32).to_le_bytes());
    blob.extend_from_slice(&0x0200u16.to_le_bytes());
    blob.extend_from_slice(&0x0ef1u16.to_le_bytes());
    blob.extend_from_slice(&CERT_TYPE_PKCS7_LE);
    blob.extend_from_slice(&sd);
    blob.extend_from_slice(append_esl);
    blob
}

impl MigrationCancelHarness {
    fn new(populated_predecessor_dbx: bool) -> Option<Self> {
        let harness = SwtpmHarness::start()?;
        let (software_writer, _delete, approval, policy, definition, anchor0) =
            setup_provisioned_tpm(&harness);
        let wb = software_writer.public.marshall().unwrap();
        let mut sized_writer_pub = (wb.len() as u16).to_be_bytes().to_vec();
        sized_writer_pub.extend_from_slice(&wb);
        Self::finish_setup(
            harness,
            software_writer,
            approval,
            policy,
            definition,
            anchor0,
            None,
            sized_writer_pub,
            populated_predecessor_dbx,
            disposable_unseal_policy_ref(),
        )
    }

    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    fn new_with_tpm_writer(populated_predecessor_dbx: bool) -> Option<Self> {
        use tss_esapi::interface_types::key_bits::RsaKeyBits;
        use tss_esapi::interface_types::reserved_handles::Hierarchy;
        use tss_esapi::structures::{HashScheme, RsaExponent, RsaScheme};
        use tss_esapi::utils::create_unrestricted_signing_rsa_public;

        let harness = SwtpmHarness::start()?;
        let (software_writer, _delete, approval, policy_base, _, _) =
            setup_provisioned_tpm(&harness);
        let mut ctx = harness.raw_context();
        let template = create_unrestricted_signing_rsa_public(
            RsaScheme::RsaSsa(HashScheme::new(HashingAlgorithm::Sha256)),
            RsaKeyBits::Rsa2048,
            RsaExponent::default(),
        )
        .unwrap();
        let handle_num = 0x8100_0138u32;
        let persistent = PersistentTpmHandle::new(handle_num).unwrap();
        let mut writer_obj = ctx
            .execute_with_nullauth_session(|c| {
                let primary =
                    c.create_primary(Hierarchy::Owner, template, None, None, None, None)?;
                let ev = c.evict_control(
                    Provision::Owner,
                    primary.key_handle.into(),
                    Persistent::Persistent(persistent),
                )?;
                let _ = c.flush_context(primary.key_handle.into());
                Ok::<_, tss_esapi::Error>(ev)
            })
            .unwrap();
        let (pub_obj, raw_name, _) = ctx
            .execute_without_session(|c| c.read_public(KeyHandle::from(writer_obj)))
            .unwrap();
        let _ = ctx.tr_close(&mut writer_obj);
        drop(ctx);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&raw_name.value()[2..]);
        let writer_name = Sha256Name::from_digest(digest);
        let pub_bytes = pub_obj.marshall().unwrap();
        let mut sized = (pub_bytes.len() as u16).to_be_bytes().to_vec();
        sized.extend_from_slice(&pub_bytes);

        let policy = AnchorPolicy {
            writer_signer: writer_name,
            delete_signer: policy_base.delete_signer,
            genesis_ref: policy_base.genesis_ref,
            write_policy_ref: policy_base.write_policy_ref,
            grant_ref: policy_base.grant_ref,
            delete_ref: policy_base.delete_ref,
        };
        let mut tpm = harness.tpm();
        let index2 = INDEX + 2;
        let definition = tpm.define_rollout_anchor(index2, &policy).unwrap();
        let anchor0 = omafaze_disk::transaction::tuple_repository::test_support::genesis_with_enrolled_writer_for_test(
            &mut tpm,
            &definition,
            &policy,
            &pub_obj,
            [0xaa; 32],
            handle_num,
        )
        .unwrap();
        drop(tpm);
        Self::finish_setup(
            harness,
            software_writer,
            approval,
            policy,
            definition,
            anchor0,
            Some(handle_num),
            sized,
            populated_predecessor_dbx,
            disposable_unseal_policy_ref(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_setup(
        harness: SwtpmHarness,
        software_writer: RsaAuthority,
        approval: RsaAuthority,
        policy: AnchorPolicy,
        definition: AnchorDefinition,
        anchor0: Anchor,
        tpm_writer_handle: Option<u32>,
        sized_writer_pub: Vec<u8>,
        populated_predecessor_dbx: bool,
        unseal_ref: Hash,
    ) -> Option<Self> {
        use omafaze_disk::boot::prospective::verify_ovmf_dbx_migration;
        let nv_index = definition.index;

        let mut ctx = harness.raw_context();
        let approval_bytes = approval.public.marshall().unwrap();
        let mut sized_approval_pub = (approval_bytes.len() as u16).to_be_bytes().to_vec();
        sized_approval_pub.extend_from_slice(&approval_bytes);

        let unseal_ref: Hash = unseal_ref;
        let root = RootBinding {
            uuid: [0x12; 16],
            slot: 1,
            header_sha256: [0x34; 32],
        };

        let kek = SigningIdentity::generate("OmafazeTestKEK2023");
        let db_signer = SigningIdentity::generate("OmafazeTestDB");
        let loader = sign_pe(&build_pe(&[(b".text", b"systemd-boot-m3b")]), &db_signer);
        let pk_esl = make_esl_entries(&X509_GUID_LE, &[&kek.cert_der]);
        let kek_esl = make_esl_entries(&X509_GUID_LE, &[&kek.cert_der]);
        let db_esl = make_esl_entries(&X509_GUID_LE, &[&db_signer.cert_der]);
        let authority_esl = make_esl_entries(&X509_GUID_LE, &[&db_signer.cert_der]);

        let predecessor_dbx_esl = if populated_predecessor_dbx {
            make_esl_entries(&SHA256_GUID_LE, &[&[0x55; 32]])
        } else {
            Vec::new()
        };
        let append_esl = make_esl_entries(&SHA256_GUID_LE, &[&[0x77; 32]]);
        let update_blob = build_migration_auth_update(&kek, &append_esl);
        let verified_mig =
            verify_ovmf_dbx_migration(&kek_esl, &predecessor_dbx_esl, &update_blob).unwrap();
        let target_dbx_esl = verified_mig.effective_dbx_esl.clone();

        let recovery_raw = build_pe(&[
            (b".linux", b"recovery-kernel"),
            (b".cmdline", b"root=/dev/mapper/omafaze-root rw\0"),
            (b".initrd", b"recovery-initrd"),
        ]);
        let recovery_uki = sign_pe(&recovery_raw, &db_signer);
        let recovery_name = format!(
            "omafaze-recovery-{}.efi",
            hex::encode(Sha256::digest(&recovery_uki))
        );

        let (parent_handle, parent_name, sealed_pub, sealed_priv) =
            provision_test_srk_and_sealed(&mut ctx, unseal_policy(approval.name, unseal_ref));
        let enrollment = EmbeddedEnrollment {
            schema_version: 1,
            nv_index,
            nv_auth_policy: policy.authorization_policy(),
            parent_handle,
            parent_name,
            signer_name: approval.name,
            policy_ref: unseal_ref,
            device: PathBuf::from("/dev/vdb"),
            root_uuid: root.uuid,
        };
        let candidate_initrd =
            build_enrollment_initrd(&enrollment, &sized_approval_pub, &sealed_pub, &sealed_priv);
        let candidate_cmdline = format!(
            "root=/dev/mapper/omafaze-root rootflags=subvol=/@ rw omafaze.unlock=1 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555 omafaze.fallback={recovery_name}\0"
        );
        let candidate_uki = sign_pe(
            &build_pe(&[
                (b".linux", b"candidate-kernel"),
                (b".cmdline", candidate_cmdline.as_bytes()),
                (b".initrd", &candidate_initrd),
            ]),
            &db_signer,
        );
        let current_initrd = b"predecessor-initrd";
        let current_cmdline =
            b"root=/dev/mapper/omafaze-root rootflags=subvol=/@ rw omafaze.unlock=1 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555\0";
        let current_uki = sign_pe(
            &build_pe(&[
                (b".linux", b"predecessor-kernel"),
                (b".cmdline", current_cmdline),
                (b".initrd", current_initrd),
            ]),
            &db_signer,
        );

        let pred_ovmf = ovmf_verified_baseline(
            &pk_esl,
            &kek_esl,
            &db_esl,
            &predecessor_dbx_esl,
            &authority_esl,
            &loader,
            &current_uki,
        )
        .unwrap();
        let previous_boot_tuple = prospective_uki_tuple(
            pred_ovmf.pre_uki_pcr4,
            pred_ovmf.pcr7,
            [0u8; 32],
            &current_uki,
        )
        .unwrap();

        let targ_ovmf = ovmf_verified_baseline(
            &pk_esl,
            &kek_esl,
            &db_esl,
            &target_dbx_esl,
            &authority_esl,
            &loader,
            &candidate_uki,
        )
        .unwrap();
        let candidate_tuple = prospective_uki_tuple(
            targ_ovmf.pre_uki_pcr4,
            targ_ovmf.pcr7,
            [0u8; 32],
            &candidate_uki,
        )
        .unwrap();

        let event_log = build_ovmf_event_log(
            &pk_esl,
            &kek_esl,
            &db_esl,
            &predecessor_dbx_esl,
            &pred_ovmf.loader_authority,
            pe_authenticode_sha256(&loader).unwrap(),
            pe_authenticode_sha256(&current_uki).unwrap(),
            None,
        );

        let manifest: Hash = Sha256::digest(&candidate_uki).into();
        let pub_boot = [0x44; 16];
        let mut nonce_h = Sha256::new();
        nonce_h.update(b"omafaze-disk/ovmf-dbx-migration/v1\0");
        nonce_h.update(anchor0.value);
        nonce_h.update(pub_boot);
        nonce_h.update(verified_mig.predecessor_dbx_sha256);
        nonce_h.update(verified_mig.update_blob_sha256);
        nonce_h.update(verified_mig.effective_dbx_sha256);
        let nonce: Hash = nonce_h.finalize().into();

        let bound_manifest = root.bind_manifest(manifest);
        let rollout = Rollout::new(
            anchor0,
            nonce,
            bound_manifest,
            previous_boot_tuple,
            candidate_tuple,
            pub_boot,
        )
        .unwrap();
        let transition_anchor = rollout.transition_anchor().value;
        let final_anchor = rollout.final_anchor().value;
        let cancel_anchor = rollout.cancel_anchor().value;

        let intent = Intent {
            schema_version: 2,
            nv_index,
            nv_auth_policy: policy.authorization_policy(),
            predecessor: anchor0.value,
            nonce,
            manifest,
            previous_boot_tuple,
            candidate_tuple,
            publication_boot: pub_boot,
            root,
        };
        let authorities = RolloutAuthorities {
            schema_version: 1,
            approval_signer: approval.name,
            unseal_policy_ref: unseal_ref,
            anchor_policy: policy,
            header_bytes: 16 * 1024 * 1024,
        };

        let sign_approval =
            |anchor_val: Hash, old_opt: Option<UkiTuple>, cand: UkiTuple, art: Hash| {
                let json = serde_json::to_vec(&Approval {
                    schema_version: 1,
                    anchor: anchor_val,
                    old: old_opt,
                    candidate: cand,
                    artifacts_sha256: art,
                    root,
                    header_bytes: 16 * 1024 * 1024,
                })
                .unwrap();
                let meta = approval
                    .sign_rsassa(&[&b"omafaze-disk/detached-approval/v1\0"[..], &json[..]].concat())
                    .marshall()
                    .unwrap();
                let approved = approved_policy(old_opt, cand, anchor0.name, anchor_val);
                let pol = approval
                    .sign_rsassa(&[&approved[..], &unseal_ref[..]].concat())
                    .marshall()
                    .unwrap();
                (json, meta, pol)
            };
        let predecessor_manifest: Hash = Sha256::digest(&current_uki).into();
        let (tr_json, tr_meta, tr_pol) = sign_approval(
            transition_anchor,
            Some(previous_boot_tuple),
            candidate_tuple,
            manifest,
        );
        let (fn_json, fn_meta, fn_pol) =
            sign_approval(final_anchor, None, candidate_tuple, manifest);
        let (ca_json, ca_meta, ca_pol) = sign_approval(
            cancel_anchor,
            None,
            previous_boot_tuple,
            predecessor_manifest,
        );

        let tr_commit = rollout.transition_anchor().value;
        let _ = tr_commit;
        let tr_commit = match rollout.reconcile(
            omafaze_disk::transaction::tuple_rollout::Phase::TransitionIntent,
            &omafaze_disk::transaction::tuple_rollout::Observations {
                anchor: Some(anchor0),
                storage_reconciled: true,
                candidate_staged: true,
                candidate_published: false,
                final_policy_staged: false,
                current_boot: Some(pub_boot),
                boot: None,
                unlock_phase_closed: true,
            },
        ) {
            omafaze_disk::transaction::tuple_rollout::Action::ExtendTransition { commitment } => {
                commitment
            }
            _ => panic!("expected transition commitment"),
        };
        let fn_commit = match rollout.reconcile(
            omafaze_disk::transaction::tuple_rollout::Phase::FinalizationIntent,
            &omafaze_disk::transaction::tuple_rollout::Observations {
                anchor: Some(rollout.transition_anchor()),
                storage_reconciled: true,
                candidate_staged: true,
                candidate_published: true,
                final_policy_staged: true,
                current_boot: Some([0xee; 16]),
                boot: Some(omafaze_disk::transaction::tuple_rollout::ObservedBoot {
                    id: [0xee; 16],
                    tuple: candidate_tuple,
                    method:
                        omafaze_disk::transaction::tuple_rollout::UnlockMethod::IntendedTpmToken,
                    unlock_anchor: rollout.transition_anchor(),
                }),
                unlock_phase_closed: true,
            },
        ) {
            omafaze_disk::transaction::tuple_rollout::Action::ExtendFinalization { commitment } => {
                commitment
            }
            _ => panic!("expected finalization commitment"),
        };
        let ca_commit = rollout.cancel_commitment();

        let tr_write = software_writer
            .sign_write_approval(
                previous_boot_tuple.closed(),
                anchor0.name,
                anchor0.value,
                tr_commit,
                policy.write_policy_ref,
            )
            .marshall()
            .unwrap();
        let fn_write = software_writer
            .sign_write_approval(
                candidate_tuple.closed(),
                anchor0.name,
                transition_anchor,
                fn_commit,
                policy.write_policy_ref,
            )
            .marshall()
            .unwrap();

        let work = tempfile::tempdir().unwrap();
        let lock_dir = work.path().join("lock");
        let active_dir = work.path().join("active");
        let efivars_dir = work.path().join("efivars");
        let esp_dir = work.path().join("esp");
        fs::create_dir_all(&lock_dir).unwrap();
        fs::create_dir_all(&active_dir).unwrap();
        fs::create_dir_all(&efivars_dir).unwrap();
        fs::create_dir_all(esp_dir.join("EFI/Linux")).unwrap();
        fs::create_dir_all(esp_dir.join("approval")).unwrap();
        let paths = RolloutPaths {
            lock_dir,
            active_dir,
            protected: false,
        };
        let publisher =
            FilesystemCandidatePublisher::new(esp_dir.join("EFI/Linux"), esp_dir.join("approval"))
                .unwrap();

        use omafaze_disk::boot::approval::{approval_generation_file, uki_generation_file};
        fs::write(
            esp_dir
                .join("EFI/Linux")
                .join(uki_generation_file(manifest)),
            &candidate_uki,
        )
        .unwrap();
        fs::write(
            esp_dir
                .join("EFI/Linux")
                .join(uki_generation_file(predecessor_manifest)),
            &current_uki,
        )
        .unwrap();
        fs::write(
            esp_dir.join("EFI/Linux").join(&recovery_name),
            &recovery_uki,
        )
        .unwrap();
        let pred_bundle = SignedApprovalBundle::encode(&tr_json, &tr_meta, &tr_pol).unwrap();
        fs::write(
            esp_dir
                .join("approval")
                .join(approval_generation_file(transition_anchor)),
            &pred_bundle,
        )
        .unwrap();
        let (pr_json, pr_meta, pr_pol) = sign_approval(
            anchor0.value,
            None,
            previous_boot_tuple,
            predecessor_manifest,
        );
        let init_pred_bundle = SignedApprovalBundle::encode(&pr_json, &pr_meta, &pr_pol).unwrap();
        fs::write(
            esp_dir
                .join("approval")
                .join(approval_generation_file(anchor0.value)),
            &init_pred_bundle,
        )
        .unwrap();

        let h = Self {
            _harness: harness,
            writer: software_writer,
            policy,
            definition,
            anchor0,
            work,
            paths,
            efivars_dir,
            publisher,
            pk_esl,
            kek_esl,
            db_esl,
            db_signer,
            predecessor_dbx_esl,
            target_dbx_esl,
            update_blob,
            recovery_uki,
            authority_esl,
            matched_authority_entry: pred_ovmf.loader_authority,
            loader,
            event_log,
            current_uki,
            candidate_uki,
            candidate_initrd,
            previous_boot_tuple,
            candidate_tuple,
            authorities,
            sized_approval_pub,
            sized_writer_pub,
            intent,
            tr_json,
            tr_meta,
            tr_pol,
            tr_write,
            fn_json,
            fn_meta,
            fn_pol,
            fn_write,
            ca_json,
            ca_meta,
            ca_pol,
            transition_anchor,
            cancel_anchor,
            tr_commit,
            ca_commit,
            predecessor_manifest,
            tpm_writer_handle,
        };
        h.write_predecessor_efivars();
        Some(h)
    }

    fn tpm(&self) -> NativeTpm {
        self._harness.tpm()
    }

    fn inputs(&self) -> StagedRolloutInputs<'_> {
        StagedRolloutInputs {
            intent: &self.intent,
            authorities: &self.authorities,
            approval_signer_pub: &self.sized_approval_pub,
            writer_signer_pub: &self.sized_writer_pub,
            candidate_uki: &self.candidate_uki,
            target_baseline: &TargetBaseline {
                schema_version: 1,
                profile: FirmwareProfile::OvmfSystemdStubV1,
            },
            target_loader: &self.loader,
            target_pk_esl: &self.pk_esl,
            target_kek_esl: &self.kek_esl,
            target_db_esl: &self.db_esl,
            target_dbx_esl: &self.target_dbx_esl,
            target_dbx_predecessor_esl: Some(&self.predecessor_dbx_esl),
            target_dbx_update: Some(&self.update_blob),
            target_dbx_recovery: Some(&self.recovery_uki),
            target_authority_esl: &self.authority_esl,
            target_event_log: Some(&self.event_log),
            target_current_uki: Some(&self.current_uki),
            transition_approval_json: &self.tr_json,
            transition_metadata_sig: &self.tr_meta,
            transition_policy_sig: &self.tr_pol,
            transition_write_sig: self.tpm_writer_handle.is_none().then_some(&self.tr_write),
            final_approval_json: &self.fn_json,
            final_metadata_sig: &self.fn_meta,
            final_policy_sig: &self.fn_pol,
            final_write_sig: self.tpm_writer_handle.is_none().then_some(&self.fn_write),
            cancel_approval_json: Some(&self.ca_json),
            cancel_metadata_sig: Some(&self.ca_meta),
            cancel_policy_sig: Some(&self.ca_pol),
            cancel_write_sig: None,
            recovery_auth_json: None,
            recovery_auth_sig: None,
            insyde_credentials: None,
        }
    }

    #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
    fn reset_esp_for_fresh_stage(&self) {
        use omafaze_disk::boot::approval::{approval_generation_file, uki_generation_file};
        let esp_dir = self.work.path().join("esp");
        let _ = fs::remove_file(
            esp_dir
                .join("EFI/Linux")
                .join(uki_generation_file(self.intent.manifest)),
        );
        let _ = fs::remove_file(
            esp_dir
                .join("approval")
                .join(approval_generation_file(self.transition_anchor)),
        );
    }

    #[cfg(any(
        all(feature = "disposable-issuer", not(feature = "production-issuer")),
        all(feature = "production-issuer", not(feature = "disposable-issuer"))
    ))]
    fn restart_cold_boot(&mut self) {
        let mut ctx = self._harness.raw_context();
        ctx.shutdown(tss_esapi::constants::StartupType::Clear)
            .unwrap();
        drop(ctx);
        let dir = self._harness.dir.take().unwrap();
        // Temporarily replace with a dummy? No, replace via swap on SwtpmHarness.
        let _ = &self._harness;
        drop(std::mem::replace(
            &mut self._harness,
            SwtpmHarness::start().unwrap(),
        ));
        for socket in ["tpm.sock", "tpm.sock.ctrl"] {
            let _ = fs::remove_file(dir.path().join(socket));
        }
        self._harness = SwtpmHarness::start_with_state(dir).unwrap();
    }

    fn write_efivars(&self, dbx_esl: Option<&[u8]>, dbx_attr: u32) {
        const G_GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
        const G_SECDB: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";
        for e in fs::read_dir(&self.efivars_dir).unwrap() {
            fs::remove_file(e.unwrap().path()).unwrap();
        }
        let put = |name: &str, guid: &str, attr: u32, payload: &[u8]| {
            let mut raw = attr.to_le_bytes().to_vec();
            raw.extend_from_slice(payload);
            fs::write(self.efivars_dir.join(format!("{name}-{guid}")), raw).unwrap();
        };
        put("SecureBoot", G_GLOBAL, 0x06, &[1]);
        put("SetupMode", G_GLOBAL, 0x06, &[0]);
        put("PK", G_GLOBAL, 0x27, &self.pk_esl);
        put("KEK", G_GLOBAL, 0x27, &self.kek_esl);
        put("db", G_SECDB, 0x27, &self.db_esl);
        if let Some(esl) = dbx_esl {
            put("dbx", G_SECDB, dbx_attr, esl);
        }
    }

    fn write_predecessor_efivars(&self) {
        if self.predecessor_dbx_esl.is_empty() {
            self.write_efivars(None, 0x27);
        } else {
            self.write_efivars(Some(&self.predecessor_dbx_esl), 0x27);
        }
    }

    fn extend_predecessor_closed_pcrs(&self) {
        let mut ctx = self._harness.raw_context();
        for (guid, name, val) in [
            (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8][..]),
            (&EFI_GLOBAL_GUID_LE, "PK", &self.pk_esl),
            (&EFI_GLOBAL_GUID_LE, "KEK", &self.kek_esl),
            (&EFI_IMAGE_SECURITY_GUID_LE, "db", &self.db_esl),
            (
                &EFI_IMAGE_SECURITY_GUID_LE,
                "dbx",
                &self.predecessor_dbx_esl,
            ),
        ] {
            extend_pcr(
                &mut ctx,
                PcrHandle::Pcr7,
                &efi_variable_event_bytes(guid, name, val),
            );
        }
        extend_pcr(&mut ctx, PcrHandle::Pcr7, &[0u8; 4]);
        extend_pcr(
            &mut ctx,
            PcrHandle::Pcr7,
            &efi_variable_event_bytes(
                &EFI_IMAGE_SECURITY_GUID_LE,
                "db",
                &self.matched_authority_entry,
            ),
        );
        extend_pcr(&mut ctx, PcrHandle::Pcr4, OVMF_BOOT_OPTION_ACTION);
        extend_pcr(&mut ctx, PcrHandle::Pcr4, &[0u8; 4]);
        extend_pcr_digest(
            &mut ctx,
            PcrHandle::Pcr4,
            pe_authenticode_sha256(&self.loader).unwrap(),
        );
        extend_pcr_digest(
            &mut ctx,
            PcrHandle::Pcr4,
            pe_authenticode_sha256(&self.current_uki).unwrap(),
        );
        for event in [
            &b".linux\0"[..],
            &b"predecessor-kernel"[..],
            &b".cmdline\0"[..],
            &b"root=/dev/mapper/omafaze-root rootflags=subvol=/@ rw omafaze.unlock=1 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555\0"[..],
            &b".initrd\0"[..],
            &b"predecessor-initrd"[..],
        ] {
            extend_pcr(&mut ctx, PcrHandle::Pcr11, event);
        }
        extend_pcr(&mut ctx, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
        assert_eq!(
            current_tuple(&mut self.tpm()),
            self.previous_boot_tuple.closed()
        );
    }

    fn extend_candidate_closed_pcrs(&self) {
        let mut ctx = self._harness.raw_context();
        let target_auth = ovmf_verified_baseline(
            &self.pk_esl,
            &self.kek_esl,
            &self.db_esl,
            &self.target_dbx_esl,
            &self.authority_esl,
            &self.loader,
            &self.candidate_uki,
        )
        .unwrap()
        .loader_authority;
        for (guid, name, val) in [
            (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8][..]),
            (&EFI_GLOBAL_GUID_LE, "PK", &self.pk_esl),
            (&EFI_GLOBAL_GUID_LE, "KEK", &self.kek_esl),
            (&EFI_IMAGE_SECURITY_GUID_LE, "db", &self.db_esl),
            (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", &self.target_dbx_esl),
        ] {
            extend_pcr(
                &mut ctx,
                PcrHandle::Pcr7,
                &efi_variable_event_bytes(guid, name, val),
            );
        }
        extend_pcr(&mut ctx, PcrHandle::Pcr7, &[0u8; 4]);
        extend_pcr(
            &mut ctx,
            PcrHandle::Pcr7,
            &efi_variable_event_bytes(&EFI_IMAGE_SECURITY_GUID_LE, "db", &target_auth),
        );
        extend_pcr(&mut ctx, PcrHandle::Pcr4, OVMF_BOOT_OPTION_ACTION);
        extend_pcr(&mut ctx, PcrHandle::Pcr4, &[0u8; 4]);
        extend_pcr_digest(
            &mut ctx,
            PcrHandle::Pcr4,
            pe_authenticode_sha256(&self.loader).unwrap(),
        );
        extend_pcr_digest(
            &mut ctx,
            PcrHandle::Pcr4,
            pe_authenticode_sha256(&self.candidate_uki).unwrap(),
        );
        let cmd = format!(
            "root=/dev/mapper/omafaze-root rootflags=subvol=/@ rw omafaze.unlock=1 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555 omafaze.fallback=omafaze-recovery-{}.efi\0",
            hex::encode(Sha256::digest(&self.recovery_uki))
        );
        for event in [
            &b".linux\0"[..],
            &b"candidate-kernel"[..],
            &b".cmdline\0"[..],
            cmd.as_bytes(),
            &b".initrd\0"[..],
            &self.candidate_initrd[..],
        ] {
            extend_pcr(&mut ctx, PcrHandle::Pcr11, event);
        }
        extend_pcr(&mut ctx, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
        assert_eq!(
            current_tuple(&mut self.tpm()),
            self.candidate_tuple.closed()
        );
    }

    fn extend_nv_with_software(&self, closed: UkiTuple, pred: Hash, com: Hash) {
        let mut rctx = self._harness.raw_context();
        let approved = write_approved_policy(closed, self.anchor0.name, pred, com);
        let msg = approval_message(approved, self.policy.write_policy_ref);
        let w_sig = self.writer.sign_write_approval(
            closed,
            self.anchor0.name,
            pred,
            com,
            self.policy.write_policy_ref,
        );
        let nv_h = rctx
            .tr_from_tpm_public(TpmHandle::NvIndex(
                NvIndexTpmHandle::new(self.definition.index).unwrap(),
            ))
            .unwrap();
        let wh = rctx
            .execute_without_session(|c| {
                c.load_external(None, self.writer.public.clone(), Hierarchy::Owner)
            })
            .unwrap();
        let wn = rctx.tr_get_name(wh.into()).unwrap();
        let ticket = rctx
            .execute_without_session(|c| {
                c.verify_signature(wh, Digest::from_bytes(&msg).unwrap(), w_sig)
            })
            .unwrap();
        let s = rctx
            .execute_without_session(|c| {
                c.start_auth_session(
                    None,
                    None,
                    None,
                    SessionType::Policy,
                    tss_esapi::structures::SymmetricDefinition::AES_128_CFB,
                    HashingAlgorithm::Sha256,
                )
            })
            .unwrap()
            .unwrap();
        let ps = PolicySession::try_from(s).unwrap();
        let sel = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &UKI_PCR_SLOTS)
            .build()
            .unwrap();
        let pcr_d = Digest::from_bytes(&Sha256::digest(closed.values.concat())).unwrap();
        rctx.execute_without_session(|c| c.policy_pcr(ps, pcr_d, sel))
            .unwrap();
        rctx.execute_with_nullauth_session(|c| {
            c.policy_nv(
                ps,
                NvAuth::NvIndex(nv_h.into()),
                nv_h.into(),
                Digest::from_bytes(&pred).unwrap(),
                0,
                ArithmeticComparison::Eq,
            )
        })
        .unwrap();
        let cph = nv_extend_cphash(self.anchor0.name, com);
        rctx.execute_without_session(|c| c.policy_cp_hash(ps, Digest::from_bytes(&cph).unwrap()))
            .unwrap();
        rctx.execute_without_session(|c| {
            c.policy_authorize(
                ps,
                Digest::from_bytes(&approved).unwrap(),
                Nonce::from_bytes(&self.policy.write_policy_ref).unwrap(),
                &wn,
                ticket,
            )
        })
        .unwrap();
        let nonce_t = rctx.tr_sess_get_nonce_tpm(s).unwrap();
        let tbs = writer_grant_tbs(nonce_t.as_ref(), 30, Some(cph), self.policy.grant_ref);
        let gs = self.writer.sign_rsassa(&tbs);
        rctx.execute_without_session(|c| {
            c.policy_signed(
                ps,
                wh.into(),
                nonce_t,
                Digest::from_bytes(&cph).unwrap(),
                Nonce::from_bytes(&self.policy.grant_ref).unwrap(),
                Some(Duration::from_secs(30)),
                gs,
            )
        })
        .unwrap();
        rctx.execute_without_session(|c| c.policy_command_code(ps, CommandCode::NvExtend))
            .unwrap();
        let mut bl = tss_esapi::structures::DigestList::new();
        for b in self.policy.branches() {
            bl.add(Digest::from_bytes(&b).unwrap()).unwrap();
        }
        rctx.execute_without_session(|c| c.policy_or(ps, bl))
            .unwrap();
        let buf = tss_esapi::structures::MaxNvBuffer::try_from(com.to_vec()).unwrap();
        rctx.execute_with_session(Some(s), |c| {
            c.nv_extend(NvAuth::NvIndex(nv_h.into()), nv_h.into(), buf)
        })
        .unwrap();
        let _ = rctx.flush_context(SessionHandle::from(s).into());
        let _ = rctx.flush_context(wh.into());
        let mut no = nv_h;
        let _ = rctx.tr_close(&mut no);
    }

    fn write_unexpected_dbx(&self) {
        let third = make_esl_entries(&SHA256_GUID_LE, &[&[0x99; 32]]);
        let unexpected = [self.target_dbx_esl.as_slice(), third.as_slice()].concat();
        self.write_efivars(Some(&unexpected), 0x27);
    }

    fn snapshot(&self) -> ActiveSnapshot {
        let mut approvals = std::collections::BTreeMap::new();
        for e in fs::read_dir(self.work.path().join("esp/approval")).unwrap() {
            let p = e.unwrap().path();
            approvals.insert(
                p.file_name().unwrap().to_string_lossy().into(),
                fs::read(p).unwrap(),
            );
        }
        let mut ukis = std::collections::BTreeMap::new();
        for e in fs::read_dir(self.work.path().join("esp/EFI/Linux")).unwrap() {
            let p = e.unwrap().path();
            ukis.insert(
                p.file_name().unwrap().to_string_lossy().into(),
                fs::read(p).unwrap(),
            );
        }
        ActiveSnapshot {
            anchor: self
                .tpm()
                .read_rollout_anchor(&self.definition)
                .unwrap()
                .value,
            intent: fs::read(self.paths.active_dir.join("intent.json")).unwrap_or_default(),
            phase: fs::read(self.paths.active_dir.join("phase.json")).unwrap_or_default(),
            ownership: fs::read(self.paths.active_dir.join("migration-ownership.json"))
                .unwrap_or_default(),
            esp_approvals: approvals,
            esp_ukis: ukis,
        }
    }

    fn assert_unchanged(&self, before: &ActiveSnapshot) {
        let after = self.snapshot();
        assert_eq!(
            after.anchor, before.anchor,
            "TPM NV anchor mutated on refused operation"
        );
        assert_eq!(after.intent, before.intent, "active/intent.json mutated");
        assert_eq!(after.phase, before.phase, "active/phase.json mutated");
        assert_eq!(
            after.ownership, before.ownership,
            "active/migration-ownership.json mutated"
        );
        assert_eq!(
            after.esp_approvals, before.esp_approvals,
            "ESP approvals mutated"
        );
        assert_eq!(after.esp_ukis, before.esp_ukis, "ESP UKIs mutated");
    }
}

#[test]
fn migration_stage_non_cancel_deployment_and_bad_predictions_fail_closed() {
    use omafaze_disk::transaction::tuple_repository::{test_support, validate_staged_bundle};
    use omafaze_disk::transaction::tuple_rollout::Phase;

    let Some(h) = MigrationCancelHarness::new(false) else {
        return;
    };
    let mut tpm = h.tpm();
    let mut inputs = h.inputs();

    // Exact migration bundle validates read-only.
    validate_staged_bundle(&mut tpm, &inputs, false).unwrap();

    // Incorrect candidate predictions (wrong candidate_tuple, wrong target_dbx ordering/append,
    // missing recovery UKI) fail closed.
    let mut wrong_intent = h.intent.clone();
    wrong_intent.candidate_tuple.values[1][0] ^= 1;
    inputs.intent = &wrong_intent;
    assert!(validate_staged_bundle(&mut tpm, &inputs, false).is_err());
    inputs.intent = &h.intent;

    let extra_dbx = [h.target_dbx_esl.as_slice(), &h.target_dbx_esl[..76]].concat();
    inputs.target_dbx_esl = &extra_dbx;
    assert!(validate_staged_bundle(&mut tpm, &inputs, false).is_err());
    inputs.target_dbx_esl = &h.target_dbx_esl;

    // Production / all-features / non-disposable builds keep migration staging disabled.
    #[cfg(any(not(feature = "disposable-issuer"), feature = "production-issuer"))]
    {
        let err = stage_rollout(&h.paths, &mut tpm, &inputs).unwrap_err();
        assert!(
            err.to_string()
                .contains("validation-only; staging is disabled")
        );
        assert!(fs::read_dir(&h.paths.active_dir).unwrap().next().is_none());

        // Even if active state exists in any non-cancel phase (including forged phases),
        // execute_active_rollout refuses deployment/advancement without mutating NV or ESP.
        let mut grant_signer = TestGrantSigner::new(&h.writer);
        for phase in [
            Phase::Prepared,
            Phase::TransitionIntent,
            Phase::AwaitingBoot,
            Phase::FinalizationIntent,
            Phase::CancelIntent, // Anchor is still Predecessor, not Transition!
            Phase::Complete,     // Anchor is Predecessor, not Cancel!
        ] {
            test_support::stage_migration_active_for_test(&h.paths, &mut tpm, &inputs, phase)
                .unwrap();
            let before = h.snapshot();
            assert!(
                test_support::execute_active_rollout_with_efivars(
                    &h.efivars_dir,
                    &h.paths,
                    &mut tpm,
                    &mut grant_signer,
                    &h.publisher,
                    Some(30),
                )
                .is_err(),
                "phase {phase:?} at Predecessor anchor unexpectedly accepted"
            );
            h.assert_unchanged(&before);
        }
    }
    #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
    {
        use omafaze_disk::transaction::tuple_repository::MigrationOwnership;
        h.extend_predecessor_closed_pcrs();
        test_support::stage_rollout_with_efivars(&h.efivars_dir, &h.paths, &mut tpm, &inputs)
            .unwrap();
        let status =
            fs::read_to_string(h.paths.active_dir.join("migration-ownership.json")).unwrap();
        assert!(status.contains("pre_update_cancelable"));
        // Non-transition phases at Predecessor anchor still refuse.
        let mut grant_signer = TestGrantSigner::new(&h.writer);
        for phase in [
            Phase::AwaitingBoot,
            Phase::FinalizationIntent,
            Phase::CancelIntent,
            Phase::Complete,
        ] {
            test_support::stage_migration_active_for_test(&h.paths, &mut tpm, &inputs, phase)
                .unwrap();
            let before = h.snapshot();
            assert!(
                test_support::execute_active_rollout_with_efivars(
                    &h.efivars_dir,
                    &h.paths,
                    &mut tpm,
                    &mut grant_signer,
                    &h.publisher,
                    Some(30),
                )
                .is_err(),
                "phase {phase:?} at Predecessor anchor unexpectedly accepted"
            );
            h.assert_unchanged(&before);
        }
        let _ = MigrationOwnership::PreUpdateCancelable;
    }
}

#[test]
fn migration_cancel_refuses_target_unexpected_and_forged_evidence_with_zero_mutation() {
    use omafaze_disk::transaction::tuple_repository::test_support;
    use omafaze_disk::transaction::tuple_rollout::Phase;

    for populated_predecessor in [false, true] {
        let Some(h) = MigrationCancelHarness::new(populated_predecessor) else {
            return;
        };
        h.extend_predecessor_closed_pcrs();
        h.extend_nv_with_software(h.previous_boot_tuple.closed(), h.anchor0.value, h.tr_commit);

        let mut tpm = h.tpm();
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.transition_anchor
        );

        let inputs = h.inputs();
        test_support::stage_migration_active_for_test(
            &h.paths,
            &mut tpm,
            &inputs,
            Phase::AwaitingBoot,
        )
        .unwrap();
        let mut grant_signer = TestGrantSigner::new(&h.writer);

        // Pre-dbx old baseline passes read-only cancel gate.
        test_support::check_migration_cancel_baseline_with_efivars(
            &h.efivars_dir,
            &mut tpm,
            &inputs,
        )
        .unwrap();

        // Direct journal-only `request_cancel` cannot promote phase.json on schema_version 2.
        let before = h.snapshot();
        assert!(request_cancel(&h.paths).is_err());
        h.assert_unchanged(&before);

        // Target dbx active PRE-REBOOT (PCRs still match predecessor!): ALL cancel entry points refuse!
        h.write_efivars(Some(&h.target_dbx_esl), 0x27);
        assert!(
            test_support::check_migration_cancel_baseline_with_efivars(
                &h.efivars_dir,
                &mut tpm,
                &inputs
            )
            .unwrap_err()
            .to_string()
            .contains("authorized target dbx is already active")
        );
        assert!(
            test_support::request_migration_cancel_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
            )
            .unwrap_err()
            .to_string()
            .contains("authorized target dbx is already active")
        );
        h.assert_unchanged(&before);

        // Even with forged CancelIntent in phase.json, execute_active_rollout refuses Target dbx.
        test_support::stage_migration_active_for_test(
            &h.paths,
            &mut tpm,
            &inputs,
            Phase::CancelIntent,
        )
        .unwrap();
        let forged_snap = h.snapshot();
        assert!(
            test_support::execute_active_rollout_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &mut grant_signer,
                &h.publisher,
                Some(30),
            )
            .unwrap_err()
            .to_string()
            .contains("authorized target dbx is already active")
        );
        h.assert_unchanged(&forged_snap);

        // Unexpected third dbx, appended entry, wrong attr (0x07), zero-byte, and reordered ESL all refuse.
        let unexpected_entry = make_esl_entries(&SHA256_GUID_LE, &[&[0x99; 32]]);
        let appended_target = [h.target_dbx_esl.as_slice(), unexpected_entry.as_slice()].concat();
        let reordered_target = make_esl_entries(&SHA256_GUID_LE, &[&[0x77; 32], &[0x55; 32]]);
        for (bad_dbx, attr) in [
            (Some(unexpected_entry.as_slice()), 0x27u32),
            (Some(appended_target.as_slice()), 0x27u32),
            (Some(reordered_target.as_slice()), 0x27u32),
            (Some(h.target_dbx_esl.as_slice()), 0x07u32),
            (Some(&[][..]), 0x27u32),
        ] {
            h.write_efivars(bad_dbx, attr);
            assert!(
                test_support::check_migration_cancel_baseline_with_efivars(
                    &h.efivars_dir,
                    &mut tpm,
                    &inputs
                )
                .is_err()
            );
            assert!(
                test_support::execute_active_rollout_with_efivars(
                    &h.efivars_dir,
                    &h.paths,
                    &mut tpm,
                    &mut grant_signer,
                    &h.publisher,
                    Some(30),
                )
                .is_err()
            );
            h.assert_unchanged(&forged_snap);
        }

        // Restoring Predecessor dbx + valid evidence succeeds on request_migration_cancel,
        // while tampered predecessor UKI on ESP is caught.
        h.write_predecessor_efivars();
        let pred_uki_path = h.work.path().join("esp/EFI/Linux").join(
            omafaze_disk::boot::approval::uki_generation_file(h.predecessor_manifest),
        );
        let orig_pred = fs::read(&pred_uki_path).unwrap();
        fs::write(&pred_uki_path, b"tampered-predecessor-uki").unwrap();
        test_support::stage_migration_active_for_test(
            &h.paths,
            &mut tpm,
            &inputs,
            Phase::AwaitingBoot,
        )
        .unwrap();
        let tamper_snap = h.snapshot();
        assert!(
            test_support::request_migration_cancel_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
            )
            .is_err()
        );
        h.assert_unchanged(&tamper_snap);
        fs::write(&pred_uki_path, orig_pred).unwrap();

        // Direct lower-level SerializedGrantLedger still rejects "cancel".
        let mut ledger = SerializedGrantLedger::default();
        ledger
            .register_anchor(h.definition.index, h.anchor0.name, h.transition_anchor)
            .unwrap();
        assert!(
            ledger
                .begin_grant(&WriterGrantRequest {
                    schema_version: 1,
                    phase: "cancel".to_owned(),
                    nv_index: h.definition.index,
                    anchor_name: h.anchor0.name,
                    predecessor: h.transition_anchor,
                    commitment: h.ca_commit,
                    closed_tuple: h.previous_boot_tuple.closed(),
                    nonce_tpm: vec![0x12; 32],
                    cp_hash: Some(nv_extend_cphash(h.anchor0.name, h.ca_commit)),
                    grant_ref: h.policy.grant_ref,
                    expiration_secs: 30,
                })
                .is_err()
        );

        // Post-commit interruption: if TPM NV already reached Cancel anchor, dbx drift to
        // Target refuses Complete and refuses clear_completed_rollout, preserving active/.
        h.extend_nv_with_software(
            h.previous_boot_tuple.closed(),
            h.transition_anchor,
            h.ca_commit,
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.cancel_anchor
        );
        test_support::stage_migration_active_for_test(
            &h.paths,
            &mut tpm,
            &inputs,
            Phase::CancelIntent,
        )
        .unwrap();
        h.write_efivars(Some(&h.target_dbx_esl), 0x27);
        let post_commit_snap = h.snapshot();
        assert!(
            test_support::execute_active_rollout_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &mut grant_signer,
                &h.publisher,
                Some(30),
            )
            .is_err()
        );
        h.assert_unchanged(&post_commit_snap);
        test_support::stage_migration_active_for_test(&h.paths, &mut tpm, &inputs, Phase::Complete)
            .unwrap();
        let complete_snap = h.snapshot();
        assert!(
            test_support::clear_completed_rollout_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
            )
            .is_err()
        );
        h.assert_unchanged(&complete_snap);
    }
}

#[test]
fn migration_cancel_post_reboot_candidate_pcrs_and_target_dbx_refused() {
    use omafaze_disk::transaction::tuple_repository::test_support;
    use omafaze_disk::transaction::tuple_rollout::Phase;

    let Some(h) = MigrationCancelHarness::new(false) else {
        return;
    };
    // Simulate post-update candidate boot: candidate_tuple.closed() PCRs + target_dbx active.
    h.extend_candidate_closed_pcrs();
    h.extend_nv_with_software(h.candidate_tuple.closed(), h.anchor0.value, h.tr_commit);
    let mut tpm = h.tpm();
    let inputs = h.inputs();
    test_support::stage_migration_active_for_test(&h.paths, &mut tpm, &inputs, Phase::AwaitingBoot)
        .unwrap();
    h.write_efivars(Some(&h.target_dbx_esl), 0x27);
    let snap = h.snapshot();

    assert!(
        test_support::request_migration_cancel_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
        )
        .unwrap_err()
        .to_string()
        .contains("authorized target dbx is already active")
    );
    h.assert_unchanged(&snap);
}

#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
#[test]
fn migration_cancel_executes_real_tpm_extend_under_verified_old_baseline_and_clears() {
    use omafaze_disk::boot::approval::approval_generation_file;
    use omafaze_disk::transaction::tuple_repository::test_support;
    use omafaze_disk::transaction::tuple_rollout::Phase;

    for populated_predecessor in [false, true] {
        let Some(h) = MigrationCancelHarness::new_with_tpm_writer(populated_predecessor) else {
            return;
        };
        h.extend_predecessor_closed_pcrs();
        // Advance NV anchor to transition using TPM-resident writer handle.
        let writer_handle = h.tpm_writer_handle.unwrap();
        let mut tpm = h.tpm();
        omafaze_disk::transaction::tuple_repository::test_support::extend_with_enrolled_writer_for_test(
            &mut tpm,
            AnchorExtendRequest {
                definition: h.definition,
                anchor_policy: h.policy,
                writer_signer: &omafaze_disk::tpm::native::parse_sized_public(&h.sized_writer_pub)
                    .unwrap(),
                phase: "transition",
                closed_tuple: h.previous_boot_tuple.closed(),
                predecessor: h.anchor0.value,
                commitment: h.tr_commit,
                write_policy_signature: None,
                grant_ttl_secs: None,
            },
            writer_handle,
        )
        .unwrap();
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.transition_anchor
        );

        let inputs = h.inputs();
        test_support::stage_migration_active_for_test(
            &h.paths,
            &mut tpm,
            &inputs,
            Phase::AwaitingBoot,
        )
        .unwrap();

        // Request cancel under verified Predecessor dbx, then drive real TPM NV_Extend -> Cancel -> Complete.
        test_support::request_migration_cancel_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
        )
        .unwrap();
        assert_eq!(
            test_support::drive_migration_cancel_with_writer_handle_for_test(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                writer_handle,
            )
            .unwrap(),
            RolloutStepOutcome::Complete
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.cancel_anchor
        );
        let cancel_bundle =
            SignedApprovalBundle::encode(&h.ca_json, &h.ca_meta, &h.ca_pol).unwrap();
        assert_eq!(
            fs::read(
                h.work
                    .path()
                    .join("esp/approval")
                    .join(approval_generation_file(h.cancel_anchor))
            )
            .unwrap(),
            cancel_bundle
        );

        let intent_bytes = fs::read(h.paths.active_dir.join("intent.json")).unwrap();
        let archive = h.work.path().join(format!(
            "cancelled-{}",
            hex::encode(Sha256::digest(&intent_bytes))
        ));
        test_support::clear_completed_rollout_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
        )
        .unwrap();
        assert!(fs::read_dir(&h.paths.active_dir).unwrap().next().is_none());
        assert_eq!(fs::read(archive.join("intent.json")).unwrap(), intent_bytes);
    }
}

#[test]
fn migration_cancel_fault_injection_dbx_drift_at_every_toctou_boundary() {
    use omafaze_disk::boot::approval::approval_generation_file;
    use omafaze_disk::transaction::tuple_repository::{MigrationOwnership, test_support};
    use omafaze_disk::transaction::tuple_rollout::Phase;
    use std::cell::Cell;

    #[derive(Clone, Copy)]
    enum DriftKind {
        Target,
        Unexpected,
    }

    let apply_drift = |h: &MigrationCancelHarness, kind: DriftKind| match kind {
        DriftKind::Target => h.write_efivars(Some(&h.target_dbx_esl), 0x27),
        DriftKind::Unexpected => h.write_unexpected_dbx(),
    };

    for drift_kind in [DriftKind::Target, DriftKind::Unexpected] {
        // 1. Drift immediately after baseline validation inside request_migration_cancel -> no ownership/phase mutation.
        let Some(h) = MigrationCancelHarness::new(true) else {
            return;
        };
        h.extend_predecessor_closed_pcrs();
        h.extend_nv_with_software(h.previous_boot_tuple.closed(), h.anchor0.value, h.tr_commit);
        let mut tpm = h.tpm();
        let inputs = h.inputs();
        test_support::stage_migration_active_for_test(
            &h.paths,
            &mut tpm,
            &inputs,
            Phase::AwaitingBoot,
        )
        .unwrap();
        let before_req = h.snapshot();
        test_support::request_migration_cancel_with_checkpoint(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
            &mut |cp| {
                if cp == "after-baseline-validation" {
                    apply_drift(&h, drift_kind);
                }
                Ok(())
            },
        )
        .unwrap_err();
        h.assert_unchanged(&before_req);

        // 2. Crash window after claiming CancellationInProgress (before CancelIntent) + drift before resume.
        h.write_predecessor_efivars();
        test_support::request_migration_cancel_with_checkpoint(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
            &mut |cp| {
                if cp == "after-ownership-claim" {
                    apply_drift(&h, drift_kind);
                }
                Ok(())
            },
        )
        .unwrap_err();
        // Ownership claimed (blocks firmware commit & execute_active_rollout), while CancelIntent was NOT written.
        let partial_phase: serde_json::Value =
            serde_json::from_slice(&fs::read(h.paths.active_dir.join("phase.json")).unwrap())
                .unwrap();
        assert_eq!(partial_phase["phase"], "awaiting_boot");
        let partial_own: serde_json::Value = serde_json::from_slice(
            &fs::read(h.paths.active_dir.join("migration-ownership.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(partial_own["ownership"], "cancellation_in_progress");
        assert!(
            test_support::commit_migration_firmware_update_for_test(&h.paths, &mut tpm).is_err()
        );
        let mut grant_signer = TestGrantSigner::new(&h.writer);
        assert!(
            test_support::execute_active_rollout_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &mut grant_signer,
                &h.publisher,
                Some(30),
            )
            .is_err()
        );
        // Interrupted resume while drifted stays blocked; restoring Predecessor allows completing request.
        assert!(
            test_support::request_migration_cancel_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
            )
            .is_err()
        );
        h.write_predecessor_efivars();
        test_support::request_migration_cancel_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
        )
        .unwrap();

        // 3. Drift BEFORE approval publication ("before-approval-publication") blocks ESP write & NV advance.
        h.write_predecessor_efivars();
        let snap = h.snapshot();
        let fired = Cell::new(false);
        let err = test_support::execute_active_rollout_with_checkpoint(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &mut grant_signer,
            &h.publisher,
            Some(30),
            &mut |cp| {
                if cp == "before-approval-publication" {
                    fired.set(true);
                    apply_drift(&h, drift_kind);
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert!(
            fired.get(),
            "checkpoint before-approval-publication did not fire"
        );
        assert!(err.to_string().contains("Migration cancellation refused"));
        h.assert_unchanged(&snap);

        // 4. Advance TPM NV to Cancel via software helper, then test post-advance drift before RecordComplete
        //    and before clear-complete (preserving active/ and recovery).
        h.write_predecessor_efivars();
        h.extend_nv_with_software(
            h.previous_boot_tuple.closed(),
            h.transition_anchor,
            h.ca_commit,
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.cancel_anchor
        );
        let post_nv_snap = h.snapshot();
        let post_nv_phase: serde_json::Value = serde_json::from_slice(&post_nv_snap.phase).unwrap();
        assert_eq!(post_nv_phase["phase"], "cancel_intent");

        // Publish cancel approval on ESP, then verify drift before RecordComplete blocks completion.
        let cancel_bundle =
            SignedApprovalBundle::encode(&h.ca_json, &h.ca_meta, &h.ca_pol).unwrap();
        fs::write(
            h.work
                .path()
                .join("esp/approval")
                .join(approval_generation_file(h.cancel_anchor)),
            &cancel_bundle,
        )
        .unwrap();
        let post_nv_esp_snap = h.snapshot();
        let mut fired_rc = false;
        assert!(
            test_support::execute_active_rollout_with_checkpoint(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &mut grant_signer,
                &h.publisher,
                Some(30),
                &mut |cp| {
                    if cp == "before-record-complete" {
                        fired_rc = true;
                        apply_drift(&h, drift_kind);
                    }
                    Ok(())
                },
            )
            .is_err()
        );
        assert!(fired_rc);
        h.assert_unchanged(&post_nv_esp_snap);

        // Under Predecessor dbx, reconciliation completes RecordComplete; then drift at before-clear-complete blocks cleanup.
        h.write_predecessor_efivars();
        assert_eq!(
            test_support::execute_active_rollout_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &mut grant_signer,
                &h.publisher,
                Some(30),
            )
            .unwrap(),
            RolloutStepOutcome::Complete
        );
        let complete_snap = h.snapshot();
        let mut fired_cc = false;
        assert!(
            test_support::clear_completed_rollout_with_checkpoint(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                &mut |cp| {
                    if cp == "before-clear-complete" {
                        fired_cc = true;
                        apply_drift(&h, drift_kind);
                    }
                    Ok(())
                },
            )
            .is_err()
        );
        assert!(fired_cc);
        h.assert_unchanged(&complete_snap);

        // Restoring Predecessor completes clear-complete cleanly and archives to cancelled-<hash>.
        h.write_predecessor_efivars();
        test_support::clear_completed_rollout_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
        )
        .unwrap();
        assert!(fs::read_dir(&h.paths.active_dir).unwrap().next().is_none());
        let _ = MigrationOwnership::PreUpdateCancelable;
    }

    // Exercise the full real-TPM session & enrolled writer handle across ALL checkpoints
    // (`before-approval-publication`, `before-session`, `before-nv-submit`, `after-nv-response`,
    // `before-record-complete`, `before-clear-complete`) for BOTH Target and Unexpected baselines!
    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    for drift_kind in [DriftKind::Target, DriftKind::Unexpected] {
        let Some(h) = MigrationCancelHarness::new_with_tpm_writer(false) else {
            return;
        };
        h.extend_predecessor_closed_pcrs();
        let writer_handle = h.tpm_writer_handle.unwrap();
        let mut tpm = h.tpm();
        test_support::extend_with_enrolled_writer_for_test(
            &mut tpm,
            AnchorExtendRequest {
                definition: h.definition,
                anchor_policy: h.policy,
                writer_signer: &omafaze_disk::tpm::native::parse_sized_public(&h.sized_writer_pub)
                    .unwrap(),
                phase: "transition",
                closed_tuple: h.previous_boot_tuple.closed(),
                predecessor: h.anchor0.value,
                commitment: h.tr_commit,
                write_policy_signature: None,
                grant_ttl_secs: None,
            },
            writer_handle,
        )
        .unwrap();
        let inputs = h.inputs();
        test_support::stage_migration_active_for_test(
            &h.paths,
            &mut tpm,
            &inputs,
            Phase::AwaitingBoot,
        )
        .unwrap();
        test_support::request_migration_cancel_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
        )
        .unwrap();

        for point in [
            "before-approval-publication",
            "before-session",
            "before-nv-submit",
        ] {
            h.write_predecessor_efivars();
            let fired = Cell::new(false);
            let err = test_support::drive_migration_cancel_with_writer_handle_with_checkpoint(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                writer_handle,
                &mut |cp| {
                    if cp == point {
                        fired.set(true);
                        apply_drift(&h, drift_kind);
                    }
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(fired.get(), "writer checkpoint {point} did not fire");
            assert!(err.to_string().contains("Migration cancellation refused"));
            assert_eq!(
                tpm.read_rollout_anchor(&h.definition).unwrap().value,
                h.transition_anchor,
                "TPM NV unexpectedly advanced at writer checkpoint {point}"
            );
        }

        // Inject drift immediately AFTER TPM NV_Extend (`after-nv-response`):
        // NV reached Cancel, but RecordComplete fails closed preserving active/ and recovery.
        h.write_predecessor_efivars();
        let fired_after = Cell::new(false);
        assert!(
            test_support::drive_migration_cancel_with_writer_handle_with_checkpoint(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                writer_handle,
                &mut |cp| {
                    if cp == "after-nv-response" {
                        fired_after.set(true);
                        apply_drift(&h, drift_kind);
                    }
                    Ok(())
                },
            )
            .is_err()
        );
        assert!(fired_after.get());
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.cancel_anchor
        );
        let phase_val: serde_json::Value =
            serde_json::from_slice(&fs::read(h.paths.active_dir.join("phase.json")).unwrap())
                .unwrap();
        assert_eq!(phase_val["phase"], "cancel_intent");
    }
}

#[test]
fn migration_ownership_irreversible_commit_and_concurrency_controls() {
    use omafaze_disk::transaction::tuple_repository::{
        MigrationOwnership, active_is_migration_cancellation_only, test_support,
    };
    use omafaze_disk::transaction::tuple_rollout::Phase;

    let Some(h) = MigrationCancelHarness::new(false) else {
        return;
    };
    h.extend_predecessor_closed_pcrs();
    h.extend_nv_with_software(h.previous_boot_tuple.closed(), h.anchor0.value, h.tr_commit);
    let mut tpm = h.tpm();
    let inputs = h.inputs();
    let mut grant_signer = TestGrantSigner::new(&h.writer);

    // 1. Forged standalone (phase, ownership) pairs and missing ownership fail closed across all callers.
    for (phase, ownership) in [
        (Phase::CancelIntent, None),
        (
            Phase::CancelIntent,
            Some(MigrationOwnership::PreUpdateCancelable),
        ),
        (
            Phase::CancelIntent,
            Some(MigrationOwnership::FirmwareUpdateCommitted),
        ),
        (
            Phase::Complete,
            Some(MigrationOwnership::PreUpdateCancelable),
        ),
        (
            Phase::Complete,
            Some(MigrationOwnership::FirmwareUpdateCommitted),
        ),
    ] {
        test_support::stage_migration_active_with_ownership_for_test(
            &h.paths, &mut tpm, &inputs, phase, ownership,
        )
        .unwrap();
        let snap = h.snapshot();
        assert!(request_cancel(&h.paths).is_err());
        assert!(
            test_support::request_migration_cancel_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
            )
            .is_err()
        );
        assert!(
            test_support::execute_active_rollout_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &mut grant_signer,
                &h.publisher,
                Some(30),
            )
            .is_err()
        );
        assert!(
            test_support::clear_completed_rollout_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
            )
            .is_err()
        );
        assert!(
            test_support::commit_migration_firmware_update_for_test(&h.paths, &mut tpm).is_err()
        );
        h.assert_unchanged(&snap);
    }

    // 2. Irreversible FirmwareUpdateCommitted from (AwaitingBoot, Transition, PreUpdateCancelable):
    //    EVEN WITH live Predecessor dbx (capsule queued / interrupted update), ALL cancel paths refuse.
    test_support::stage_migration_active_for_test(&h.paths, &mut tpm, &inputs, Phase::AwaitingBoot)
        .unwrap();
    test_support::commit_migration_firmware_update_for_test(&h.paths, &mut tpm).unwrap();
    h.write_predecessor_efivars();
    let committed_snap = h.snapshot();

    let intent_raw = fs::read(h.paths.active_dir.join("intent.json")).unwrap();
    let identity: (Hash, Hash) = (Sha256::digest(&intent_raw).into(), h.intent.manifest);
    assert!(!active_is_migration_cancellation_only(&h.paths, identity).unwrap());
    assert!(request_cancel(&h.paths).is_err());
    let err = test_support::request_migration_cancel_with_efivars(
        &h.efivars_dir,
        &h.paths,
        &mut tpm,
        &h.publisher,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("firmware update commitment is irreversible")
    );
    #[cfg(not(all(feature = "disposable-issuer", not(feature = "production-issuer"))))]
    assert!(
        test_support::execute_active_rollout_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &mut grant_signer,
            &h.publisher,
            Some(30),
        )
        .is_err()
    );
    #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
    assert_eq!(
        test_support::execute_active_rollout_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &mut grant_signer,
            &h.publisher,
            Some(30),
        )
        .unwrap(),
        RolloutStepOutcome::AwaitingCandidateBoot
    );
    h.assert_unchanged(&committed_snap);

    // 3. Exclusive CancellationInProgress rejects subsequent commit_migration_firmware_update.
    test_support::stage_migration_active_for_test(&h.paths, &mut tpm, &inputs, Phase::AwaitingBoot)
        .unwrap();
    test_support::request_migration_cancel_with_efivars(
        &h.efivars_dir,
        &h.paths,
        &mut tpm,
        &h.publisher,
    )
    .unwrap();
    let cancel_snap = h.snapshot();
    assert!(test_support::commit_migration_firmware_update_for_test(&h.paths, &mut tpm).is_err());
    h.assert_unchanged(&cancel_snap);
}

#[test]
fn migration_cancel_interrupted_reconciliation_and_issuer_checks() {
    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    {
        use omafaze_disk::boot::approval::approval_generation_file;
        use omafaze_disk::policy::tuple::extended_anchor;
        use omafaze_disk::transaction::tuple_repository::test_support;
        use omafaze_disk::transaction::tuple_rollout::Phase;

        let Some(h) = MigrationCancelHarness::new_with_tpm_writer(true) else {
            return;
        };
        h.extend_predecessor_closed_pcrs();
        let writer_handle = h.tpm_writer_handle.unwrap();
        let mut tpm = h.tpm();
        let writer_pub =
            omafaze_disk::tpm::native::parse_sized_public(&h.sized_writer_pub).unwrap();

        // Provision a secondary witness index alongside the rollback anchor.
        let witness_def = tpm.define_rollout_anchor(OTHER_INDEX, &h.policy).unwrap();
        let witness0 = test_support::genesis_with_enrolled_writer_for_test(
            &mut tpm,
            &witness_def,
            &h.policy,
            &writer_pub,
            [0xa1; 32],
            writer_handle,
        )
        .unwrap();
        let _anchor_tr = test_support::extend_with_enrolled_writer_for_test(
            &mut tpm,
            AnchorExtendRequest {
                definition: h.definition,
                anchor_policy: h.policy,
                writer_signer: &writer_pub,
                phase: "transition",
                closed_tuple: h.previous_boot_tuple.closed(),
                predecessor: h.anchor0.value,
                commitment: h.tr_commit,
                write_policy_signature: None,
                grant_ttl_secs: None,
            },
            writer_handle,
        )
        .unwrap();

        let inputs = h.inputs();
        test_support::stage_migration_active_for_test(
            &h.paths,
            &mut tpm,
            &inputs,
            Phase::AwaitingBoot,
        )
        .unwrap();
        test_support::request_migration_cancel_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
        )
        .unwrap();

        // (a) Simulate interruption right after publishing cancel approval (`before-session`):
        // cancel approval sits on ESP, NV anchor is still Transition.
        assert!(
            test_support::drive_migration_cancel_with_writer_handle_with_checkpoint(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                writer_handle,
                &mut |cp| {
                    if cp == "before-session" {
                        anyhow::bail!("simulated crash before TPM session");
                    }
                    Ok(())
                },
            )
            .is_err()
        );
        assert!(
            h.work
                .path()
                .join("esp/approval")
                .join(approval_generation_file(h.cancel_anchor))
                .exists()
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.transition_anchor
        );

        // (b) Witness advances, then drift to Target blocks before-nv-submit on anchor:
        // witness moved, anchor stays at Transition!
        let witness_commit = [0xb2; 32];
        test_support::extend_with_enrolled_writer_for_test(
            &mut tpm,
            AnchorExtendRequest {
                definition: witness_def,
                anchor_policy: h.policy,
                writer_signer: &writer_pub,
                phase: "cancel",
                closed_tuple: h.previous_boot_tuple.closed(),
                predecessor: witness0.value,
                commitment: witness_commit,
                write_policy_signature: None,
                grant_ttl_secs: None,
            },
            writer_handle,
        )
        .unwrap();
        assert_eq!(
            tpm.read_rollout_anchor(&witness_def).unwrap().value,
            extended_anchor(witness0.value, witness_commit)
        );
        assert!(
            test_support::drive_migration_cancel_with_writer_handle_with_checkpoint(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                writer_handle,
                &mut |cp| {
                    if cp == "before-nv-submit" {
                        h.write_efivars(Some(&h.target_dbx_esl), 0x27);
                    }
                    Ok(())
                },
            )
            .is_err()
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.transition_anchor
        );

        // Interrupted resume while Unexpected dbx is active refuses without moving NV.
        h.write_unexpected_dbx();
        assert!(
            test_support::drive_migration_cancel_with_writer_handle_for_test(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                writer_handle,
            )
            .is_err()
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.transition_anchor
        );

        // (c) Under Predecessor, anchor advances to Cancel; simulate drift at `after-nv-response`.
        h.write_predecessor_efivars();
        assert!(
            test_support::drive_migration_cancel_with_writer_handle_with_checkpoint(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                writer_handle,
                &mut |cp| {
                    if cp == "after-nv-response" {
                        h.write_unexpected_dbx();
                    }
                    Ok(())
                },
            )
            .is_err()
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.cancel_anchor
        );
        // Recovery reconciliation refuses RecordComplete while drifted (Target or Unexpected).
        for drift in [false, true] {
            if drift {
                h.write_efivars(Some(&h.target_dbx_esl), 0x27);
            } else {
                h.write_unexpected_dbx();
            }
            let snap = h.snapshot();
            assert!(
                test_support::drive_migration_cancel_with_writer_handle_for_test(
                    &h.efivars_dir,
                    &h.paths,
                    &mut tpm,
                    &h.publisher,
                    writer_handle,
                )
                .is_err()
            );
            h.assert_unchanged(&snap);
        }

        // (d) Under Predecessor, finishes RecordComplete -> clear-complete archives safely.
        h.write_predecessor_efivars();
        assert_eq!(
            test_support::drive_migration_cancel_with_writer_handle_for_test(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                writer_handle,
            )
            .unwrap(),
            RolloutStepOutcome::Complete
        );
        test_support::clear_completed_rollout_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
        )
        .unwrap();
        assert!(fs::read_dir(&h.paths.active_dir).unwrap().next().is_none());
    }
}

#[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
#[test]
fn disposable_migration_round_trip_absent_and_populated_dbx() {
    use omafaze_disk::boot::approval::approval_generation_file;
    use omafaze_disk::transaction::tuple_repository::{
        MigrationDbxApplyOutcome, MigrationOwnershipRecord,
        active_allows_migration_reconcile_protected, test_support,
    };

    for populated in [false, true] {
        let Some(mut h) = MigrationCancelHarness::new_with_tpm_writer(populated) else {
            return;
        };
        let writer_handle = h.tpm_writer_handle.unwrap();
        h.reset_esp_for_fresh_stage();
        h.extend_predecessor_closed_pcrs();
        let mut tpm = h.tpm();
        let inputs = h.inputs();

        // 1. Stage under disposable domain & Predecessor efivars -> PreUpdateCancelable.
        test_support::stage_rollout_with_efivars(&h.efivars_dir, &h.paths, &mut tpm, &inputs)
            .unwrap();
        let intent_raw = fs::read(h.paths.active_dir.join("intent.json")).unwrap();
        let identity = (Sha256::digest(&intent_raw).into(), h.intent.manifest);
        assert!(active_allows_migration_reconcile_protected(&h.paths, identity).unwrap());
        let ownership: MigrationOwnershipRecord = serde_json::from_slice(
            &fs::read(h.paths.active_dir.join("migration-ownership.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            ownership.ownership,
            omafaze_disk::transaction::tuple_repository::MigrationOwnership::PreUpdateCancelable
        );

        // 2. Execute transition advance Predecessor -> Transition (AwaitingBoot).
        assert_eq!(
            test_support::drive_migration_cancel_with_writer_handle_for_test(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                writer_handle,
            )
            .unwrap(),
            RolloutStepOutcome::AwaitingCandidateBoot
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.transition_anchor
        );
        assert!(
            h.work
                .path()
                .join("esp/approval")
                .join(approval_generation_file(h.transition_anchor))
                .is_file()
        );

        // 3. Apply before FirmwareUpdateCommitted MUST fail closed.
        assert!(
            test_support::apply_migration_dbx_with_writer_for_test(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                identity,
                &mut |_| Ok(()),
                &mut |_, _| Ok(()),
            )
            .is_err()
        );

        // 4. Durably commit FirmwareUpdateCommitted BEFORE firmware update, then apply dbx.
        test_support::commit_migration_firmware_update_with_efivars_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            Some(identity),
        )
        .unwrap();
        // Idempotent repeat commit succeeds while Predecessor still active.
        test_support::commit_migration_firmware_update_with_efivars_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            Some(identity),
        )
        .unwrap();
        // Post-commit cancellation MUST be permanently disabled even before dbx update!
        assert!(
            test_support::request_migration_cancel_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
            )
            .is_err()
        );

        let expected_blob = h.update_blob.clone();
        let target_dbx = h.target_dbx_esl.clone();
        let outcome = test_support::apply_migration_dbx_with_writer_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            identity,
            &mut |_| Ok(()),
            &mut |dir, blob| {
                assert_eq!(blob, expected_blob.as_slice());
                let mut raw = 0x27u32.to_le_bytes().to_vec();
                raw.extend_from_slice(&target_dbx);
                fs::write(dir.join("dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"), raw).unwrap();
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(outcome, MigrationDbxApplyOutcome::Applied);

        // Idempotent retry after apply observes AlreadyTarget without resubmitting.
        let retry = test_support::apply_migration_dbx_with_writer_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            identity,
            &mut |_| Ok(()),
            &mut |_, _| panic!("must not resubmit when already at target"),
        )
        .unwrap();
        assert_eq!(retry, MigrationDbxApplyOutcome::AlreadyTarget);

        // 5. Cold reboot TPM into candidate closed PCRs, finalize Transition -> Final, clear.
        drop(tpm);
        h.restart_cold_boot();
        h.extend_candidate_closed_pcrs();
        let mut tpm = h.tpm();
        assert_eq!(
            test_support::drive_migration_with_writer_handle_candidate_boot_for_test(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                writer_handle,
                &mut |_| Ok(()),
            )
            .unwrap(),
            RolloutStepOutcome::Complete
        );
        let rollout = Rollout::new(
            h.anchor0,
            h.intent.nonce,
            h.intent.root.bind_manifest(h.intent.manifest),
            h.previous_boot_tuple,
            h.candidate_tuple,
            h.intent.publication_boot,
        )
        .unwrap();
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap(),
            rollout.final_anchor()
        );
        test_support::clear_completed_rollout_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
        )
        .unwrap();
        let entries: Vec<_> = fs::read_dir(&h.paths.active_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(entries, vec![".omafaze-transaction.lock".to_owned()]);
    }
}

#[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
#[test]
fn disposable_migration_domain_separation_and_post_commit_controls() {
    use omafaze_disk::policy::tuple::canonical_unseal_policy_ref;
    use omafaze_disk::transaction::tuple_repository::{
        MigrationOwnership, active_allows_migration_reconcile_protected, test_support,
    };
    use omafaze_disk::transaction::tuple_rollout::Phase;

    let Some(h) = MigrationCancelHarness::new_with_tpm_writer(false) else {
        return;
    };
    let writer_handle = h.tpm_writer_handle.unwrap();
    let mut tpm = h.tpm();
    let mut inputs = h.inputs();

    // 1. Production unseal_policy_ref MUST ALWAYS be refused even inside disposable-issuer builds.
    let mut prod_authorities = h.authorities.clone();
    prod_authorities.unseal_policy_ref = canonical_unseal_policy_ref();
    inputs.authorities = &prod_authorities;
    assert!(
        test_support::stage_rollout_with_efivars(&h.efivars_dir, &h.paths, &mut tpm, &inputs)
            .is_err()
    );
    inputs.authorities = &h.authorities;

    // Wrong firmware profile (Insyde) refused.
    let insyde_baseline = TargetBaseline {
        schema_version: 1,
        profile: FirmwareProfile::InsydeSystemdStubV1,
    };
    inputs.target_baseline = &insyde_baseline;
    assert!(
        test_support::stage_rollout_with_efivars(&h.efivars_dir, &h.paths, &mut tpm, &inputs)
            .is_err()
    );

    // Stage cleanly under disposable domain, then tamper authorities.json to production domain:
    // active_allows_migration_reconcile_protected, commit, apply, and clear MUST refuse!
    let inputs = h.inputs();
    h.reset_esp_for_fresh_stage();
    h.extend_predecessor_closed_pcrs();
    test_support::stage_rollout_with_efivars(&h.efivars_dir, &h.paths, &mut tpm, &inputs).unwrap();
    let intent_raw = fs::read(h.paths.active_dir.join("intent.json")).unwrap();
    let identity = (Sha256::digest(&intent_raw).into(), h.intent.manifest);

    // Move to AwaitingBoot at Transition, then commit FirmwareUpdateCommitted.
    assert_eq!(
        test_support::drive_migration_cancel_with_writer_handle_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
            writer_handle,
        )
        .unwrap(),
        RolloutStepOutcome::AwaitingCandidateBoot
    );
    let pre_commit_snap = h.snapshot();
    // Apply refused under PreUpdateCancelable.
    assert!(
        test_support::apply_migration_dbx_with_writer_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            identity,
            &mut |_| Ok(()),
            &mut |_, _| panic!("apply must not run before commit"),
        )
        .is_err()
    );
    h.assert_unchanged(&pre_commit_snap);

    test_support::commit_migration_firmware_update_with_efivars_for_test(
        &h.efivars_dir,
        &h.paths,
        &mut tpm,
        Some(identity),
    )
    .unwrap();
    let committed_snap = h.snapshot();

    // Post-commit firmware rejection, silent no-op, and partial/unexpected readback ALL fail closed
    // while keeping FirmwareUpdateCommitted immutable and anchor untouched.
    assert!(
        test_support::apply_migration_dbx_with_writer_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            identity,
            &mut |_| Ok(()),
            &mut |_, _| anyhow::bail!("firmware EFI_SECURITY_VIOLATION"),
        )
        .is_err()
    );
    h.assert_unchanged(&committed_snap);

    // Silent no-op (dbx stays Predecessor) fails read-back.
    assert!(
        test_support::apply_migration_dbx_with_writer_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            identity,
            &mut |_| Ok(()),
            &mut |_, _| Ok(()),
        )
        .is_err()
    );
    h.assert_unchanged(&committed_snap);

    // Partial/unexpected dbx writeback fails read-back and keeps FirmwareUpdateCommitted.
    let err = test_support::apply_migration_dbx_with_writer_for_test(
        &h.efivars_dir,
        &h.paths,
        &mut tpm,
        identity,
        &mut |_| Ok(()),
        &mut |_, _| {
            h.write_unexpected_dbx();
            Ok(())
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("unexpected database"));
    // Resuming apply after Unexpected dbx ALSO fails closed.
    assert!(
        test_support::apply_migration_dbx_with_writer_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            identity,
            &mut |_| Ok(()),
            &mut |_, _| panic!("must not overwrite unexpected dbx"),
        )
        .is_err()
    );
    // Old-only cancel remains permanently locked out.
    h.write_predecessor_efivars();
    assert!(
        test_support::request_migration_cancel_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
        )
        .is_err()
    );
    assert!(active_allows_migration_reconcile_protected(&h.paths, identity).unwrap());
    // Applying to CancellationInProgress also fails unconditionally.
    test_support::stage_migration_active_with_ownership_for_test(
        &h.paths,
        &mut tpm,
        &inputs,
        Phase::AwaitingBoot,
        Some(MigrationOwnership::CancellationInProgress),
    )
    .unwrap();
    assert!(
        test_support::apply_migration_dbx_with_writer_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            identity,
            &mut |_| Ok(()),
            &mut |_, _| Ok(()),
        )
        .is_err()
    );
}

#[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
#[test]
fn disposable_migration_forward_toctou_drift_and_clear_controls() {
    use omafaze_disk::transaction::tuple_repository::test_support;

    // 1. Pre-update transition checkpoints block drift BEFORE NV extend and keep NV untouched.
    for cp in [
        "before-record-transition-intent",
        "before-approval-publication",
        "before-session",
        "before-nv-submit",
    ] {
        for use_target in [false, true] {
            let Some(h) = MigrationCancelHarness::new_with_tpm_writer(true) else {
                return;
            };
            h.reset_esp_for_fresh_stage();
            h.extend_predecessor_closed_pcrs();
            let mut tpm = h.tpm();
            test_support::stage_rollout_with_efivars(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.inputs(),
            )
            .unwrap();
            let err = test_support::drive_migration_cancel_with_writer_handle_with_checkpoint(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                h.tpm_writer_handle.unwrap(),
                &mut |seen| {
                    if seen == cp {
                        if use_target {
                            h.write_efivars(Some(&h.target_dbx_esl), 0x27);
                        } else {
                            h.write_unexpected_dbx();
                        }
                    }
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("Migration cancellation refused"),
                "cp={cp} err={err}"
            );
            assert_eq!(
                tpm.read_rollout_anchor(&h.definition).unwrap().value,
                h.anchor0.value
            );
        }
    }

    // 2. Finalization checkpoints block Target != dbx (Predecessor or Unexpected) BEFORE NV extend
    //    and BEFORE RecordComplete / ClearComplete.
    for cp in [
        "before-record-finalization-intent",
        "before-approval-publication",
        "before-session",
        "before-nv-submit",
    ] {
        let Some(mut h) = MigrationCancelHarness::new_with_tpm_writer(true) else {
            return;
        };
        let writer_handle = h.tpm_writer_handle.unwrap();
        h.reset_esp_for_fresh_stage();
        h.extend_predecessor_closed_pcrs();
        let mut tpm = h.tpm();
        test_support::stage_rollout_with_efivars(&h.efivars_dir, &h.paths, &mut tpm, &h.inputs())
            .unwrap();
        let intent_raw = fs::read(h.paths.active_dir.join("intent.json")).unwrap();
        let identity = (Sha256::digest(&intent_raw).into(), h.intent.manifest);
        test_support::drive_migration_cancel_with_writer_handle_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
            writer_handle,
        )
        .unwrap();
        test_support::commit_migration_firmware_update_with_efivars_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            Some(identity),
        )
        .unwrap();
        h.write_efivars(Some(&h.target_dbx_esl), 0x27);
        drop(tpm);
        h.restart_cold_boot();
        h.extend_candidate_closed_pcrs();
        let mut tpm = h.tpm();
        assert!(
            test_support::drive_migration_with_writer_handle_candidate_boot_for_test(
                &h.efivars_dir,
                &h.paths,
                &mut tpm,
                &h.publisher,
                writer_handle,
                &mut |seen| {
                    if seen == cp {
                        h.write_unexpected_dbx();
                    }
                    Ok(())
                },
            )
            .is_err()
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.definition).unwrap().value,
            h.transition_anchor
        );
    }

    // 3. Post-NV drift at after-nv-response and before-clear-complete fails closed, preserving active/.
    let Some(mut h) = MigrationCancelHarness::new_with_tpm_writer(false) else {
        return;
    };
    let writer_handle = h.tpm_writer_handle.unwrap();
    h.reset_esp_for_fresh_stage();
    h.extend_predecessor_closed_pcrs();
    let mut tpm = h.tpm();
    test_support::stage_rollout_with_efivars(&h.efivars_dir, &h.paths, &mut tpm, &h.inputs())
        .unwrap();
    let intent_raw = fs::read(h.paths.active_dir.join("intent.json")).unwrap();
    let identity = (Sha256::digest(&intent_raw).into(), h.intent.manifest);
    test_support::drive_migration_cancel_with_writer_handle_for_test(
        &h.efivars_dir,
        &h.paths,
        &mut tpm,
        &h.publisher,
        writer_handle,
    )
    .unwrap();
    test_support::commit_migration_firmware_update_with_efivars_for_test(
        &h.efivars_dir,
        &h.paths,
        &mut tpm,
        Some(identity),
    )
    .unwrap();
    h.write_efivars(Some(&h.target_dbx_esl), 0x27);
    drop(tpm);
    h.restart_cold_boot();
    h.extend_candidate_closed_pcrs();
    let mut tpm = h.tpm();
    assert!(
        test_support::drive_migration_with_writer_handle_candidate_boot_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
            writer_handle,
            &mut |seen| {
                if seen == "after-nv-response" {
                    h.write_unexpected_dbx();
                }
                Ok(())
            },
        )
        .is_err()
    );
    // Anchor moved to Final, phase stays FinalizationIntent until dbx re-verified.
    assert!(
        test_support::clear_completed_rollout_with_efivars(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
        )
        .is_err()
    );
    h.write_efivars(Some(&h.target_dbx_esl), 0x27);
    assert_eq!(
        test_support::drive_migration_with_writer_handle_candidate_boot_for_test(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
            writer_handle,
            &mut |_| Ok(()),
        )
        .unwrap(),
        RolloutStepOutcome::Complete
    );
    assert!(
        test_support::clear_completed_rollout_with_checkpoint(
            &h.efivars_dir,
            &h.paths,
            &mut tpm,
            &h.publisher,
            &mut |seen| {
                if seen == "before-clear-complete" {
                    h.write_unexpected_dbx();
                }
                Ok(())
            },
        )
        .is_err()
    );
    assert!(h.paths.active_dir.join("intent.json").is_file());
    h.write_efivars(Some(&h.target_dbx_esl), 0x27);
    test_support::clear_completed_rollout_with_efivars(
        &h.efivars_dir,
        &h.paths,
        &mut tpm,
        &h.publisher,
    )
    .unwrap();
    let entries: Vec<_> = fs::read_dir(&h.paths.active_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(entries, vec![".omafaze-transaction.lock".to_owned()]);
}

#[cfg(any(
    all(feature = "disposable-issuer", not(feature = "production-issuer")),
    all(feature = "production-issuer", not(feature = "disposable-issuer"))
))]
mod m4_recovery_tests {
    use super::*;
    use omafaze_disk::policy::tuple::{PCR11_PHASE_READY, PCR11_PHASE_SYSINIT};
    #[allow(unused_imports)]
    use omafaze_disk::transaction::{
        tuple_repository::{
            FailedTransactionBinding, IssuerLedgerSnapshot, MigrationOwnership,
            RECOVERY_AUTH_SCHEMA_VERSION, RECOVERY_INTENT_SCHEMA_VERSION, RecoveryAuthorization,
            RecoveryMode, TrustedBaselineBinding, recovery_intent_nonce, request_cancel,
            test_support,
        },
        tuple_rollout::{Action as RolloutAction, Observations, Phase},
    };

    const WITNESS_INDEX: u32 = 0x0150_2104;

    struct RecoveryBundleSpec {
        intent: Intent,
        authorities: RolloutAuthorities,
        sized_approval_pub: Vec<u8>,
        sized_writer_pub: Vec<u8>,
        recovery_auth_json: Vec<u8>,
        recovery_auth_sig: Vec<u8>,
        candidate_uki: Vec<u8>,
        candidate_initrd: Vec<u8>,
        recovery_uki: Vec<u8>,
        loader: Vec<u8>,
        pk_esl: Vec<u8>,
        kek_esl: Vec<u8>,
        db_esl: Vec<u8>,
        dbx_esl: Vec<u8>,
        authority_esl: Vec<u8>,
        event_log: Vec<u8>,
        tr_json: Vec<u8>,
        tr_meta: Vec<u8>,
        tr_pol: Vec<u8>,
        fn_json: Vec<u8>,
        fn_meta: Vec<u8>,
        fn_pol: Vec<u8>,
        tr_anchor: Hash,
        fn_anchor: Hash,
        recovery_runtime_tuple: UkiTuple,
        candidate_tuple: UkiTuple,
        baseline: TargetBaseline,
    }

    impl RecoveryBundleSpec {
        fn inputs(&self) -> StagedRolloutInputs<'_> {
            StagedRolloutInputs {
                intent: &self.intent,
                authorities: &self.authorities,
                approval_signer_pub: &self.sized_approval_pub,
                writer_signer_pub: &self.sized_writer_pub,
                candidate_uki: &self.candidate_uki,
                target_baseline: &self.baseline,
                target_loader: &self.loader,
                target_pk_esl: &self.pk_esl,
                target_kek_esl: &self.kek_esl,
                target_db_esl: &self.db_esl,
                target_dbx_esl: &self.dbx_esl,
                target_dbx_predecessor_esl: None,
                target_dbx_update: None,
                target_dbx_recovery: Some(&self.recovery_uki),
                target_authority_esl: &self.authority_esl,
                target_event_log: Some(&self.event_log),
                insyde_credentials: None,
                target_current_uki: Some(&self.recovery_uki),
                transition_approval_json: &self.tr_json,
                transition_metadata_sig: &self.tr_meta,
                transition_policy_sig: &self.tr_pol,
                final_approval_json: &self.fn_json,
                final_metadata_sig: &self.fn_meta,
                final_policy_sig: &self.fn_pol,
                cancel_approval_json: None,
                cancel_metadata_sig: None,
                cancel_policy_sig: None,
                transition_write_sig: None,
                final_write_sig: None,
                cancel_write_sig: None,
                recovery_auth_json: Some(&self.recovery_auth_json),
                recovery_auth_sig: Some(&self.recovery_auth_sig),
            }
        }
    }

    struct RecoverySwtpmHarness {
        inner: MigrationCancelHarness,
        approval: RsaAuthority,
        #[allow(dead_code)]
        writer_public: Public,
        recovery_uki: Vec<u8>,
        witness_index: u32,
        witness_policy: Hash,
        witness_name: Sha256Name,
        witness_anchor: Anchor,
        ledger_enrollment: Hash,
    }

    impl RecoverySwtpmHarness {
        #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
        fn new(populated_predecessor_dbx: bool) -> Option<Self> {
            Self::new_with_unseal_ref(populated_predecessor_dbx, disposable_unseal_policy_ref())
        }

        fn new_with_unseal_ref(populated_predecessor_dbx: bool, unseal_ref: Hash) -> Option<Self> {
            use tss_esapi::interface_types::reserved_handles::Hierarchy;
            use tss_esapi::structures::{HashScheme, RsaExponent, RsaScheme};
            use tss_esapi::utils::create_unrestricted_signing_rsa_public;

            let harness = SwtpmHarness::start()?;
            let (software_writer, delete, approval, policy_base, _, _) =
                setup_provisioned_tpm(&harness);
            let mut ctx = harness.raw_context();
            let template = create_unrestricted_signing_rsa_public(
                RsaScheme::RsaSsa(HashScheme::new(HashingAlgorithm::Sha256)),
                RsaKeyBits::Rsa2048,
                RsaExponent::default(),
            )
            .unwrap();
            let handle_num = 0x8100_0139u32;
            let persistent = PersistentTpmHandle::new(handle_num).unwrap();
            let mut writer_obj = ctx
                .execute_with_nullauth_session(|c| {
                    let primary =
                        c.create_primary(Hierarchy::Owner, template, None, None, None, None)?;
                    let ev = c.evict_control(
                        Provision::Owner,
                        primary.key_handle.into(),
                        Persistent::Persistent(persistent),
                    )?;
                    let _ = c.flush_context(primary.key_handle.into());
                    Ok::<_, tss_esapi::Error>(ev)
                })
                .unwrap();
            let (pub_obj, raw_name, _) = ctx
                .execute_without_session(|c| c.read_public(KeyHandle::from(writer_obj)))
                .unwrap();
            let _ = ctx.tr_close(&mut writer_obj);
            drop(ctx);
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&raw_name.value()[2..]);
            let writer_name = Sha256Name::from_digest(digest);

            let pub_bytes = pub_obj.marshall().unwrap();
            let mut sized = (pub_bytes.len() as u16).to_be_bytes().to_vec();
            sized.extend_from_slice(&pub_bytes);

            let policy = AnchorPolicy {
                writer_signer: writer_name,
                delete_signer: policy_base.delete_signer,
                genesis_ref: policy_base.genesis_ref,
                write_policy_ref: policy_base.write_policy_ref,
                grant_ref: policy_base.grant_ref,
                delete_ref: policy_base.delete_ref,
            };
            let witness_policy_struct = AnchorPolicy {
                writer_signer: writer_name,
                delete_signer: policy_base.delete_signer,
                genesis_ref: [0x61; 32],
                write_policy_ref: [0x62; 32],
                grant_ref: [0x63; 32],
                delete_ref: [0x64; 32],
            };
            let _ = delete;
            let mut tpm = harness.tpm();
            let anchor_idx = INDEX + 4;
            let definition = tpm.define_rollout_anchor(anchor_idx, &policy).unwrap();
            let anchor0 = test_support::genesis_with_enrolled_writer_for_test(
                &mut tpm,
                &definition,
                &policy,
                &pub_obj,
                [0xaa; 32],
                handle_num,
            )
            .unwrap();
            let witness_def = tpm
                .define_rollout_anchor(WITNESS_INDEX, &witness_policy_struct)
                .unwrap();
            let witness_anchor = test_support::genesis_with_enrolled_writer_for_test(
                &mut tpm,
                &witness_def,
                &witness_policy_struct,
                &pub_obj,
                [0xbb; 32],
                handle_num,
            )
            .unwrap();
            drop(tpm);

            let approval_for_rec = approval.clone();
            let writer_public = pub_obj;
            let inner = MigrationCancelHarness::finish_setup(
                harness,
                software_writer,
                approval,
                policy,
                definition,
                anchor0,
                Some(handle_num),
                sized,
                populated_predecessor_dbx,
                unseal_ref,
            )?;
            let recovery_uki = sign_pe(
                &build_pe(&[
                    (b".linux", b"recovery-kernel"),
                    (
                        b".cmdline",
                        b"omafaze.recovery=1 root=/dev/mapper/omafaze-root rw\0",
                    ),
                    (b".initrd", b"recovery-initrd"),
                ]),
                &inner.db_signer,
            );
            let recovery_name = format!(
                "omafaze-recovery-{}.efi",
                hex::encode(Sha256::digest(&recovery_uki))
            );
            fs::write(
                inner.work.path().join("esp/EFI/Linux").join(&recovery_name),
                &recovery_uki,
            )
            .unwrap();
            Some(Self {
                inner,
                approval: approval_for_rec,
                writer_public,
                recovery_uki,
                witness_index: witness_def.index,
                witness_policy: witness_def.authorization_policy,
                witness_name: witness_anchor.name,
                witness_anchor,
                ledger_enrollment: [0x5a; 32],
            })
        }

        fn snapshot(
            &self,
            generation: u64,
            anchor: Anchor,
            nv_debits: u64,
        ) -> IssuerLedgerSnapshot {
            IssuerLedgerSnapshot {
                generation,
                anchor,
                witness: self.witness_anchor,
                enrollment_fingerprint: self.ledger_enrollment,
                witness_index: self.witness_index,
                witness_auth_policy: self.witness_policy,
                witness_name: self.witness_name,
                nv_debits,
                nv_budget_cap:
                    omafaze_disk::transaction::tuple_repository::DEFAULT_ISSUER_WRITE_BUDGET,
                retry_origin_witness: None,
            }
        }

        fn write_live_efivars(&self, dbx_esl: &[u8]) {
            if dbx_esl.is_empty() {
                self.inner.write_efivars(None, 0x27);
            } else {
                self.inner.write_efivars(Some(dbx_esl), 0x27);
            }
        }

        #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
        fn extend_recovery_runtime_pcrs(
            &self,
            rec_uki: &[u8],
            dbx_esl: &[u8],
            runtime_expected: UkiTuple,
        ) {
            let ovmf = ovmf_verified_baseline(
                &self.inner.pk_esl,
                &self.inner.kek_esl,
                &self.inner.db_esl,
                dbx_esl,
                &self.inner.authority_esl,
                &self.inner.loader,
                rec_uki,
            )
            .unwrap();
            let mut ctx = self.inner._harness.raw_context();
            for (guid, name, val) in [
                (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8][..]),
                (&EFI_GLOBAL_GUID_LE, "PK", &self.inner.pk_esl),
                (&EFI_GLOBAL_GUID_LE, "KEK", &self.inner.kek_esl),
                (&EFI_IMAGE_SECURITY_GUID_LE, "db", &self.inner.db_esl),
                (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", dbx_esl),
            ] {
                extend_pcr(
                    &mut ctx,
                    PcrHandle::Pcr7,
                    &efi_variable_event_bytes(guid, name, val),
                );
            }
            extend_pcr(&mut ctx, PcrHandle::Pcr7, &[0u8; 4]);
            extend_pcr(
                &mut ctx,
                PcrHandle::Pcr7,
                &efi_variable_event_bytes(
                    &EFI_IMAGE_SECURITY_GUID_LE,
                    "db",
                    &ovmf.loader_authority,
                ),
            );
            extend_pcr(&mut ctx, PcrHandle::Pcr4, OVMF_BOOT_OPTION_ACTION);
            extend_pcr(&mut ctx, PcrHandle::Pcr4, &[0u8; 4]);
            extend_pcr_digest(
                &mut ctx,
                PcrHandle::Pcr4,
                pe_authenticode_sha256(&self.inner.loader).unwrap(),
            );
            extend_pcr_digest(
                &mut ctx,
                PcrHandle::Pcr4,
                pe_authenticode_sha256(rec_uki).unwrap(),
            );
            let cmd = omafaze_disk::boot::prospective::extract_uki_cmdline(rec_uki).unwrap();
            let cmd_nul = format!("{cmd}\0");
            for event in [
                &b".linux\0"[..],
                &b"recovery-kernel"[..],
                &b".cmdline\0"[..],
                cmd_nul.as_bytes(),
                &b".initrd\0"[..],
                &b"recovery-initrd"[..],
            ] {
                extend_pcr(&mut ctx, PcrHandle::Pcr11, event);
            }
            extend_pcr(&mut ctx, PcrHandle::Pcr11, PCR11_PHASE_SYSINIT);
            extend_pcr(&mut ctx, PcrHandle::Pcr11, PCR11_PHASE_READY);
            drop(ctx);
            assert_eq!(current_tuple(&mut self.inner.tpm()), runtime_expected);
        }

        #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
        fn extend_recovery_candidate_closed_pcrs(&self, spec: &RecoveryBundleSpec) {
            let ovmf = ovmf_verified_baseline(
                &spec.pk_esl,
                &spec.kek_esl,
                &spec.db_esl,
                &spec.dbx_esl,
                &spec.authority_esl,
                &spec.loader,
                &spec.candidate_uki,
            )
            .unwrap();
            let mut ctx = self.inner._harness.raw_context();
            for (guid, name, val) in [
                (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8][..]),
                (&EFI_GLOBAL_GUID_LE, "PK", &spec.pk_esl),
                (&EFI_GLOBAL_GUID_LE, "KEK", &spec.kek_esl),
                (&EFI_IMAGE_SECURITY_GUID_LE, "db", &spec.db_esl),
                (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", &spec.dbx_esl),
            ] {
                extend_pcr(
                    &mut ctx,
                    PcrHandle::Pcr7,
                    &efi_variable_event_bytes(guid, name, val),
                );
            }
            extend_pcr(&mut ctx, PcrHandle::Pcr7, &[0u8; 4]);
            extend_pcr(
                &mut ctx,
                PcrHandle::Pcr7,
                &efi_variable_event_bytes(
                    &EFI_IMAGE_SECURITY_GUID_LE,
                    "db",
                    &ovmf.loader_authority,
                ),
            );
            extend_pcr(&mut ctx, PcrHandle::Pcr4, OVMF_BOOT_OPTION_ACTION);
            extend_pcr(&mut ctx, PcrHandle::Pcr4, &[0u8; 4]);
            extend_pcr_digest(
                &mut ctx,
                PcrHandle::Pcr4,
                pe_authenticode_sha256(&spec.loader).unwrap(),
            );
            extend_pcr_digest(
                &mut ctx,
                PcrHandle::Pcr4,
                pe_authenticode_sha256(&spec.candidate_uki).unwrap(),
            );
            let cmd =
                omafaze_disk::boot::prospective::extract_uki_cmdline(&spec.candidate_uki).unwrap();
            let cmd_nul = format!("{cmd}\0");
            for event in [
                &b".linux\0"[..],
                &b"candidate-kernel"[..],
                &b".cmdline\0"[..],
                cmd_nul.as_bytes(),
                &b".initrd\0"[..],
                &spec.candidate_initrd[..],
            ] {
                extend_pcr(&mut ctx, PcrHandle::Pcr11, event);
            }
            extend_pcr(&mut ctx, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
            drop(ctx);
            assert_eq!(
                current_tuple(&mut self.inner.tpm()),
                spec.candidate_tuple.closed()
            );
        }

        #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
        #[allow(clippy::too_many_arguments)]
        fn build_bundle(
            &self,
            mode: RecoveryMode,
            generation: u64,
            anchor: Anchor,
            dbx_esl: &[u8],
            auth_nonce: [u8; 32],
            failed_tx: Option<FailedTransactionBinding>,
            custom_recovery_uki: Option<&[u8]>,
            custom_fallback: Option<&str>,
            custom_event_log_dbx: Option<&[u8]>,
            override_predecessor_witness: Option<Hash>,
        ) -> RecoveryBundleSpec {
            let rec_uki = custom_recovery_uki.unwrap_or(&self.recovery_uki).to_vec();
            let rec_sha: Hash = Sha256::digest(&rec_uki).into();
            let fallback = custom_fallback
                .map(str::to_owned)
                .unwrap_or_else(|| format!("omafaze-recovery-{}.efi", hex::encode(rec_sha)));
            let candidate_initrd = self.inner.candidate_initrd.clone();
            let candidate_cmdline = format!(
                "root=/dev/mapper/omafaze-root rootflags=subvol=/@ rw omafaze.unlock=1 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555 omafaze.fallback={fallback}\0"
            );
            let candidate_uki = sign_pe(
                &build_pe(&[
                    (b".linux", b"candidate-kernel"),
                    (b".cmdline", candidate_cmdline.as_bytes()),
                    (b".initrd", &candidate_initrd),
                ]),
                &self.inner.db_signer,
            );
            let rec_ovmf = ovmf_verified_baseline(
                &self.inner.pk_esl,
                &self.inner.kek_esl,
                &self.inner.db_esl,
                dbx_esl,
                &self.inner.authority_esl,
                &self.inner.loader,
                &rec_uki,
            )
            .unwrap();
            let rec_base =
                prospective_uki_tuple(rec_ovmf.pre_uki_pcr4, rec_ovmf.pcr7, [0u8; 32], &rec_uki)
                    .unwrap();
            let rec_runtime = rec_base.genesis_runtime();

            let cand_ovmf = ovmf_verified_baseline(
                &self.inner.pk_esl,
                &self.inner.kek_esl,
                &self.inner.db_esl,
                dbx_esl,
                &self.inner.authority_esl,
                &self.inner.loader,
                &candidate_uki,
            )
            .unwrap();
            let cand_tuple = prospective_uki_tuple(
                cand_ovmf.pre_uki_pcr4,
                cand_ovmf.pcr7,
                [0u8; 32],
                &candidate_uki,
            )
            .unwrap();

            let event_log = build_ovmf_event_log(
                &self.inner.pk_esl,
                &self.inner.kek_esl,
                &self.inner.db_esl,
                custom_event_log_dbx.unwrap_or(dbx_esl),
                &rec_ovmf.loader_authority,
                pe_authenticode_sha256(&self.inner.loader).unwrap(),
                pe_authenticode_sha256(&rec_uki).unwrap(),
                None,
            );
            let pub_boot = [0x44; 16];
            let manifest: Hash = Sha256::digest(&candidate_uki).into();
            let root = self.inner.intent.root;
            let unseal_ref = self.inner.authorities.unseal_policy_ref;
            let recovery_auth = RecoveryAuthorization {
                schema_version: RECOVERY_AUTH_SCHEMA_VERSION,
                mode,
                nv_index: self.inner.intent.nv_index,
                nv_auth_policy: self.inner.intent.nv_auth_policy,
                anchor_name: anchor.name,
                witness_index: self.witness_index,
                witness_auth_policy: self.witness_policy,
                witness_name: self.witness_name,
                approval_signer: self.inner.authorities.approval_signer,
                writer_signer: self.inner.authorities.anchor_policy.writer_signer,
                unseal_policy_ref: unseal_ref,
                root,
                header_bytes: self.inner.authorities.header_bytes,
                predecessor_generation: generation,
                predecessor_anchor: anchor.value,
                predecessor_witness: override_predecessor_witness
                    .unwrap_or(self.witness_anchor.value),
                ledger_enrollment: self.ledger_enrollment,
                failed_transaction: failed_tx,
                recovery_uki_sha256: rec_sha,
                recovery_base_tuple: rec_base,
                recovery_runtime_tuple: rec_runtime,
                baseline: TrustedBaselineBinding {
                    profile: FirmwareProfile::OvmfSystemdStubV1,
                    loader_sha256: Sha256::digest(&self.inner.loader).into(),
                    pk_esl_sha256: Sha256::digest(&self.inner.pk_esl).into(),
                    kek_esl_sha256: Sha256::digest(&self.inner.kek_esl).into(),
                    db_esl_sha256: Sha256::digest(&self.inner.db_esl).into(),
                    dbx_esl_sha256: Sha256::digest(dbx_esl).into(),
                    authority_esl_sha256: Sha256::digest(&self.inner.authority_esl).into(),
                    credentials_bundle_sha256: None,
                },
                candidate_manifest: manifest,
                candidate_tuple: cand_tuple,
                publication_boot: pub_boot,
                nonce: auth_nonce,
            };
            let recovery_auth_json = serde_json::to_vec(&recovery_auth).unwrap();
            let recovery_auth_sig = self
                .approval
                .sign_rsassa(
                    &[
                        &b"omafaze-disk/recovery-authorization/v1\0"[..],
                        &recovery_auth_json[..],
                    ]
                    .concat(),
                )
                .marshall()
                .unwrap();
            let intent_nonce = recovery_intent_nonce(&recovery_auth_json, auth_nonce);
            let intent = Intent {
                schema_version: RECOVERY_INTENT_SCHEMA_VERSION,
                nv_index: self.inner.intent.nv_index,
                nv_auth_policy: self.inner.intent.nv_auth_policy,
                predecessor: anchor.value,
                nonce: intent_nonce,
                manifest,
                previous_boot_tuple: rec_base,
                candidate_tuple: cand_tuple,
                publication_boot: pub_boot,
                root,
            };
            let rollout = Rollout::new(
                anchor,
                intent_nonce,
                root.bind_manifest(manifest),
                rec_base,
                cand_tuple,
                pub_boot,
            )
            .unwrap();
            let tr_anchor = rollout.transition_anchor().value;
            let fn_anchor = rollout.final_anchor().value;

            let sign_approval = |a_val: Hash| {
                let json = serde_json::to_vec(&Approval {
                    schema_version: 1,
                    anchor: a_val,
                    old: None,
                    candidate: cand_tuple,
                    artifacts_sha256: manifest,
                    root,
                    header_bytes: self.inner.authorities.header_bytes,
                })
                .unwrap();
                let meta = self
                    .approval
                    .sign_rsassa(&[&b"omafaze-disk/detached-approval/v1\0"[..], &json[..]].concat())
                    .marshall()
                    .unwrap();
                let approved = approved_policy(None, cand_tuple, anchor.name, a_val);
                let pol = self
                    .approval
                    .sign_rsassa(&[&approved[..], &unseal_ref[..]].concat())
                    .marshall()
                    .unwrap();
                (json, meta, pol)
            };
            let (tr_json, tr_meta, tr_pol) = sign_approval(tr_anchor);
            let (fn_json, fn_meta, fn_pol) = sign_approval(fn_anchor);

            RecoveryBundleSpec {
                intent,
                authorities: self.inner.authorities.clone(),
                sized_approval_pub: self.inner.sized_approval_pub.clone(),
                sized_writer_pub: self.inner.sized_writer_pub.clone(),
                recovery_auth_json,
                recovery_auth_sig,
                candidate_uki,
                candidate_initrd,
                recovery_uki: rec_uki,
                loader: self.inner.loader.clone(),
                pk_esl: self.inner.pk_esl.clone(),
                kek_esl: self.inner.kek_esl.clone(),
                db_esl: self.inner.db_esl.clone(),
                dbx_esl: dbx_esl.to_vec(),
                authority_esl: self.inner.authority_esl.clone(),
                event_log,
                tr_json,
                tr_meta,
                tr_pol,
                fn_json,
                fn_meta,
                fn_pol,
                tr_anchor,
                fn_anchor,
                recovery_runtime_tuple: rec_runtime,
                candidate_tuple: cand_tuple,
                baseline: TargetBaseline {
                    schema_version: 1,
                    profile: FirmwareProfile::OvmfSystemdStubV1,
                },
            }
        }

        #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
        fn active_failed_binding(&self) -> FailedTransactionBinding {
            let active_dir = &self.inner.paths.active_dir;
            let intent_raw = fs::read(active_dir.join("intent.json")).unwrap();
            let intent: Intent = serde_json::from_slice(&intent_raw).unwrap();
            let phase_v: serde_json::Value =
                serde_json::from_slice(&fs::read(active_dir.join("phase.json")).unwrap()).unwrap();
            let phase: Phase = serde_json::from_value(phase_v["phase"].clone()).unwrap();
            let own = fs::read(active_dir.join("migration-ownership.json"))
                .ok()
                .map(|b| serde_json::from_slice::<serde_json::Value>(&b).unwrap());
            let ownership: Option<MigrationOwnership> = own
                .as_ref()
                .map(|v| serde_json::from_value(v["ownership"].clone()).unwrap());
            let target_dbx_sha256 = fs::read(active_dir.join("target-dbx.esl"))
                .ok()
                .map(|b| Sha256::digest(&b).into());
            let dbx_update_sha256 = fs::read(active_dir.join("target-dbx-update.bin"))
                .ok()
                .map(|b| Sha256::digest(&b).into());
            FailedTransactionBinding {
                intent_sha256: Sha256::digest(&intent_raw).into(),
                manifest: intent.manifest,
                intent_schema_version: intent.schema_version,
                phase,
                migration_ownership: ownership,
                target_dbx_sha256,
                dbx_update_sha256,
            }
        }

        #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
        fn run_recovery_cycle(
            &mut self,
            writer: u32,
            generation: &mut u64,
            nv_debits: &mut u64,
            mode: RecoveryMode,
            live_dbx: &[u8],
            nonce_byte: u8,
        ) {
            let mut tpm = self.inner.tpm();
            let current_anchor = tpm.read_rollout_anchor(&self.inner.definition).unwrap();
            drop(tpm);
            let failed = (mode != RecoveryMode::IdleUnexpectedBaseline)
                .then(|| self.active_failed_binding());
            let snap0 = self.snapshot(*generation, current_anchor, *nv_debits);
            self.write_live_efivars(live_dbx);
            self.inner.restart_cold_boot();
            let spec = self.build_bundle(
                mode,
                *generation,
                current_anchor,
                live_dbx,
                [nonce_byte; 32],
                failed.clone(),
                None,
                None,
                None,
                None,
            );
            self.extend_recovery_runtime_pcrs(
                &spec.recovery_uki,
                live_dbx,
                spec.recovery_runtime_tuple,
            );

            let mut tpm = self.inner.tpm();
            test_support::validate_bundle_with_issuer_in_for_test(
                &self.inner.efivars_dir,
                &self.inner.paths,
                Some(&snap0),
                &mut tpm,
                &spec.inputs(),
                true,
            )
            .unwrap();
            if mode == RecoveryMode::TransitionUnexpectedBaseline {
                for checkpoint in ["before-forensic-exchange", "after-forensic-exchange"] {
                    let err = test_support::stage_recovery_with_checkpoint_for_test(
                        &self.inner.efivars_dir,
                        &self.inner.paths,
                        &snap0,
                        &mut tpm,
                        &spec.inputs(),
                        &mut |seen| {
                            if seen == checkpoint {
                                anyhow::bail!("interrupted {checkpoint}");
                            }
                            Ok(())
                        },
                    )
                    .unwrap_err();
                    assert_eq!(err.to_string(), format!("interrupted {checkpoint}"));
                    assert_eq!(
                        tpm.read_rollout_anchor(&self.inner.definition).unwrap(),
                        current_anchor
                    );
                }
            } else {
                test_support::stage_recovery_with_efivars_for_test(
                    &self.inner.efivars_dir,
                    &self.inner.paths,
                    &snap0,
                    &mut tpm,
                    &spec.inputs(),
                )
                .unwrap();
            }
            assert!(request_cancel(&self.inner.paths).is_err());
            assert!(
                test_support::request_migration_cancel_with_efivars(
                    &self.inner.efivars_dir,
                    &self.inner.paths,
                    &mut tpm,
                    &self.inner.publisher,
                )
                .is_err()
            );
            let step1 = test_support::drive_recovery_with_writer_handle_in_for_test(
                &self.inner.efivars_dir,
                &self.inner.paths,
                Some(&snap0),
                &mut tpm,
                &self.inner.publisher,
                writer,
                false,
                &mut |_| Ok(()),
            )
            .unwrap();
            assert_eq!(step1, RolloutStepOutcome::AwaitingCandidateBoot);
            assert_eq!(
                tpm.read_rollout_anchor(&self.inner.definition)
                    .unwrap()
                    .value,
                spec.tr_anchor
            );
            *generation += 1;
            *nv_debits += 2;
            let snap1 = self.snapshot(
                *generation,
                Anchor {
                    name: current_anchor.name,
                    value: spec.tr_anchor,
                },
                *nv_debits,
            );
            drop(tpm);

            self.inner.restart_cold_boot();
            self.extend_recovery_candidate_closed_pcrs(&spec);
            let mut tpm = self.inner.tpm();
            let step2 = test_support::drive_recovery_with_writer_handle_in_for_test(
                &self.inner.efivars_dir,
                &self.inner.paths,
                Some(&snap1),
                &mut tpm,
                &self.inner.publisher,
                writer,
                true,
                &mut |_| Ok(()),
            )
            .unwrap();
            assert_eq!(step2, RolloutStepOutcome::Complete);
            assert_eq!(
                tpm.read_rollout_anchor(&self.inner.definition)
                    .unwrap()
                    .value,
                spec.fn_anchor
            );
            *generation += 1;
            *nv_debits += 2;
            test_support::clear_completed_rollout_with_efivars(
                &self.inner.efivars_dir,
                &self.inner.paths,
                &mut tpm,
                &self.inner.publisher,
            )
            .unwrap();
            let rec_file: Vec<u8> =
                fs::read(self.inner.paths.active_dir.join("intent.json")).unwrap_or_default();
            assert!(rec_file.is_empty(), "active dir must be cleared");
            if let Some(f) = failed {
                let parent = self.inner.paths.active_dir.parent().unwrap();
                let archived = parent.join(format!(
                    "recovery-forensic-{}-gen{}",
                    hex::encode(f.intent_sha256),
                    *generation - 2
                ));
                assert!(
                    archived.join("intent.json").is_file(),
                    "forensic archive {} must survive clear-complete",
                    archived.display()
                );
            }
        }

        #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
        fn assert_stage_rejected(
            &self,
            anchor0: Anchor,
            spec: &RecoveryBundleSpec,
            snap: &IssuerLedgerSnapshot,
            msg: &str,
        ) {
            let mut tpm = self.inner.tpm();
            assert!(
                test_support::stage_recovery_with_efivars_for_test(
                    &self.inner.efivars_dir,
                    &self.inner.paths,
                    snap,
                    &mut tpm,
                    &spec.inputs(),
                )
                .is_err(),
                "expected failure: {msg}"
            );
            assert_eq!(
                tpm.read_rollout_anchor(&self.inner.definition).unwrap(),
                anchor0,
                "rejected op must not mutate TPM anchor: {msg}"
            );
            assert!(
                !self.inner.paths.active_dir.join("intent.json").exists(),
                "rejected op must not leave active state: {msg}"
            );
        }
    }

    #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
    #[test]
    fn m4_recovery_all_four_modes_roundtrip_and_forensic_preservation() {
        let Some(mut h) = RecoverySwtpmHarness::new(false) else {
            return;
        };
        let writer = h.inner.tpm_writer_handle.unwrap();
        let third_dbx = make_esl_entries(&SHA256_GUID_LE, &[&[0x99; 32]]);
        let mut generation = 4u64;
        let mut nv_debits = 10u64;

        // 1) IdleUnexpectedBaseline: idle with third_dbx active
        h.run_recovery_cycle(
            writer,
            &mut generation,
            &mut nv_debits,
            RecoveryMode::IdleUnexpectedBaseline,
            &third_dbx,
            0x01,
        );

        // Build failed schema_version=2 C6b state over third_dbx
        {
            let mut tpm = h.inner.tpm();
            let cur_anchor = tpm.read_rollout_anchor(&h.inner.definition).unwrap();
            drop(tpm);
            h.write_live_efivars(&third_dbx);
            let mut c6_intent = h.inner.intent.clone();
            c6_intent.predecessor = cur_anchor.value;
            let c6_raw = serde_json::to_vec(&c6_intent).unwrap();
            let c6_sha: Hash = Sha256::digest(&c6_raw).into();
            let c6_rollout = Rollout::new(
                cur_anchor,
                c6_intent.nonce,
                c6_intent.root.bind_manifest(c6_intent.manifest),
                c6_intent.previous_boot_tuple,
                c6_intent.candidate_tuple,
                c6_intent.publication_boot,
            )
            .unwrap();
            let tr_c6 = c6_rollout.transition_anchor();
            let tr_c6_commit = match c6_rollout.reconcile(
                Phase::TransitionIntent,
                &Observations {
                    anchor: Some(cur_anchor),
                    storage_reconciled: true,
                    candidate_staged: true,
                    candidate_published: false,
                    final_policy_staged: false,
                    current_boot: Some(c6_intent.publication_boot),
                    boot: None,
                    unlock_phase_closed: true,
                },
            ) {
                RolloutAction::ExtendTransition { commitment } => commitment,
                _ => panic!("expected transition commitment"),
            };
            h.inner.restart_cold_boot();
            h.inner.extend_predecessor_closed_pcrs();
            let mut tpm = h.inner.tpm();
            test_support::extend_with_enrolled_writer_for_test(
                &mut tpm,
                AnchorExtendRequest {
                    definition: h.inner.definition,
                    anchor_policy: h.inner.authorities.anchor_policy,
                    writer_signer: &h.writer_public,
                    closed_tuple: c6_intent.previous_boot_tuple.closed(),
                    predecessor: cur_anchor.value,
                    commitment: tr_c6_commit,
                    write_policy_signature: None,
                    phase: "transition",
                    grant_ttl_secs: None,
                },
                writer,
            )
            .unwrap();
            assert_eq!(tpm.read_rollout_anchor(&h.inner.definition).unwrap(), tr_c6);
            generation += 1;
            nv_debits += 2;
            fs::write(h.inner.paths.active_dir.join("intent.json"), &c6_raw).unwrap();
            fs::write(
                h.inner.paths.active_dir.join("phase.json"),
                serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1,
                    "intent_sha256": c6_sha.to_vec(),
                    "phase": "awaiting_boot",
                }))
                .unwrap(),
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("authorities.json"),
                serde_json::to_vec(&h.inner.authorities).unwrap(),
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-pk.esl"),
                &h.inner.pk_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-kek.esl"),
                &h.inner.kek_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-db.esl"),
                &h.inner.db_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-dbx.esl"),
                &h.inner.target_dbx_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-dbx-predecessor.esl"),
                &h.inner.predecessor_dbx_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-dbx-update.bin"),
                &h.inner.update_blob,
            )
            .unwrap();
            let own = serde_json::json!({
                "schema_version": 1,
                "intent_sha256": c6_sha.to_vec(),
                "manifest": c6_intent.manifest.to_vec(),
                "transition_anchor": tr_c6.value.to_vec(),
                "cancel_anchor": c6_rollout.cancel_anchor().value.to_vec(),
                "final_anchor": c6_rollout.final_anchor().value.to_vec(),
                "predecessor_dbx_sha256": Sha256::digest(&h.inner.predecessor_dbx_esl).to_vec(),
                "target_dbx_sha256": Sha256::digest(&h.inner.target_dbx_esl).to_vec(),
                "dbx_update_sha256": Sha256::digest(&h.inner.update_blob).to_vec(),
                "ownership": "pre_update_cancelable",
            });
            fs::write(
                h.inner.paths.active_dir.join("migration-ownership.json"),
                serde_json::to_vec(&own).unwrap(),
            )
            .unwrap();
        }
        // 2) TransitionUnexpectedBaseline (C6b)
        h.run_recovery_cycle(
            writer,
            &mut generation,
            &mut nv_debits,
            RecoveryMode::TransitionUnexpectedBaseline,
            &third_dbx,
            0x02,
        );

        // 3) TransitionFirmwareRejected (C3: FirmwareUpdateCommitted with predecessor dbx intact)
        {
            let mut tpm = h.inner.tpm();
            let cur_anchor = tpm.read_rollout_anchor(&h.inner.definition).unwrap();
            let mut c3_intent = h.inner.intent.clone();
            c3_intent.predecessor = cur_anchor.value;
            let c3_raw = serde_json::to_vec(&c3_intent).unwrap();
            let c3_sha: Hash = Sha256::digest(&c3_raw).into();
            let c3_rollout = Rollout::new(
                cur_anchor,
                c3_intent.nonce,
                c3_intent.root.bind_manifest(c3_intent.manifest),
                c3_intent.previous_boot_tuple,
                c3_intent.candidate_tuple,
                c3_intent.publication_boot,
            )
            .unwrap();
            let tr_c3 = c3_rollout.transition_anchor();
            let tr_c3_commit = match c3_rollout.reconcile(
                Phase::TransitionIntent,
                &Observations {
                    anchor: Some(cur_anchor),
                    storage_reconciled: true,
                    candidate_staged: true,
                    candidate_published: false,
                    final_policy_staged: false,
                    current_boot: Some(c3_intent.publication_boot),
                    boot: None,
                    unlock_phase_closed: true,
                },
            ) {
                RolloutAction::ExtendTransition { commitment } => commitment,
                _ => panic!("expected transition commitment"),
            };
            drop(tpm);
            h.inner.restart_cold_boot();
            h.inner.extend_predecessor_closed_pcrs();
            let mut tpm = h.inner.tpm();
            test_support::extend_with_enrolled_writer_for_test(
                &mut tpm,
                AnchorExtendRequest {
                    definition: h.inner.definition,
                    anchor_policy: h.inner.authorities.anchor_policy,
                    writer_signer: &h.writer_public,
                    closed_tuple: c3_intent.previous_boot_tuple.closed(),
                    predecessor: cur_anchor.value,
                    commitment: tr_c3_commit,
                    write_policy_signature: None,
                    phase: "transition",
                    grant_ttl_secs: None,
                },
                writer,
            )
            .unwrap();
            generation += 1;
            nv_debits += 2;
            fs::write(h.inner.paths.active_dir.join("intent.json"), &c3_raw).unwrap();
            fs::write(
                h.inner.paths.active_dir.join("phase.json"),
                serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1,
                    "intent_sha256": c3_sha.to_vec(),
                    "phase": "awaiting_boot",
                }))
                .unwrap(),
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("authorities.json"),
                serde_json::to_vec(&h.inner.authorities).unwrap(),
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-pk.esl"),
                &h.inner.pk_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-kek.esl"),
                &h.inner.kek_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-db.esl"),
                &h.inner.db_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-dbx.esl"),
                &h.inner.target_dbx_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-dbx-predecessor.esl"),
                &h.inner.predecessor_dbx_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-dbx-update.bin"),
                &h.inner.update_blob,
            )
            .unwrap();
            let own = serde_json::json!({
                "schema_version": 1,
                "intent_sha256": c3_sha.to_vec(),
                "manifest": c3_intent.manifest.to_vec(),
                "transition_anchor": tr_c3.value.to_vec(),
                "cancel_anchor": c3_rollout.cancel_anchor().value.to_vec(),
                "final_anchor": c3_rollout.final_anchor().value.to_vec(),
                "predecessor_dbx_sha256": Sha256::digest(&h.inner.predecessor_dbx_esl).to_vec(),
                "target_dbx_sha256": Sha256::digest(&h.inner.target_dbx_esl).to_vec(),
                "dbx_update_sha256": Sha256::digest(&h.inner.update_blob).to_vec(),
                "ownership": "firmware_update_committed",
            });
            fs::write(
                h.inner.paths.active_dir.join("migration-ownership.json"),
                serde_json::to_vec(&own).unwrap(),
            )
            .unwrap();
        }
        h.run_recovery_cycle(
            writer,
            &mut generation,
            &mut nv_debits,
            RecoveryMode::TransitionFirmwareRejected,
            &h.inner.predecessor_dbx_esl.clone(),
            0x03,
        );

        // 4) CancelPostNvDrift (C7: Complete/CancellationInProgress at Cancel anchor with Target dbx drift)
        {
            let mut tpm = h.inner.tpm();
            let cur_anchor = tpm.read_rollout_anchor(&h.inner.definition).unwrap();
            let mut c7_intent = h.inner.intent.clone();
            c7_intent.predecessor = cur_anchor.value;
            let c7_raw = serde_json::to_vec(&c7_intent).unwrap();
            let c7_sha: Hash = Sha256::digest(&c7_raw).into();
            let c7_rollout = Rollout::new(
                cur_anchor,
                c7_intent.nonce,
                c7_intent.root.bind_manifest(c7_intent.manifest),
                c7_intent.previous_boot_tuple,
                c7_intent.candidate_tuple,
                c7_intent.publication_boot,
            )
            .unwrap();
            let tr_c7 = c7_rollout.transition_anchor();
            let tr_c7_commit = match c7_rollout.reconcile(
                Phase::TransitionIntent,
                &Observations {
                    anchor: Some(cur_anchor),
                    storage_reconciled: true,
                    candidate_staged: true,
                    candidate_published: false,
                    final_policy_staged: false,
                    current_boot: Some(c7_intent.publication_boot),
                    boot: None,
                    unlock_phase_closed: true,
                },
            ) {
                RolloutAction::ExtendTransition { commitment } => commitment,
                _ => panic!("expected transition commitment"),
            };
            drop(tpm);
            h.inner.restart_cold_boot();
            h.inner.extend_predecessor_closed_pcrs();
            let mut tpm = h.inner.tpm();
            test_support::extend_with_enrolled_writer_for_test(
                &mut tpm,
                AnchorExtendRequest {
                    definition: h.inner.definition,
                    anchor_policy: h.inner.authorities.anchor_policy,
                    writer_signer: &h.writer_public,
                    closed_tuple: c7_intent.previous_boot_tuple.closed(),
                    predecessor: cur_anchor.value,
                    commitment: tr_c7_commit,
                    write_policy_signature: None,
                    phase: "transition",
                    grant_ttl_secs: None,
                },
                writer,
            )
            .unwrap();
            drop(tpm);
            h.inner.restart_cold_boot();
            h.inner.extend_candidate_closed_pcrs();
            let mut tpm = h.inner.tpm();
            let ca_c7_commit = c7_rollout.cancel_commitment();
            test_support::extend_with_enrolled_writer_for_test(
                &mut tpm,
                AnchorExtendRequest {
                    definition: h.inner.definition,
                    anchor_policy: h.inner.authorities.anchor_policy,
                    writer_signer: &h.writer_public,
                    closed_tuple: c7_intent.candidate_tuple.closed(),
                    predecessor: tr_c7.value,
                    commitment: ca_c7_commit,
                    write_policy_signature: None,
                    phase: "cancel",
                    grant_ttl_secs: None,
                },
                writer,
            )
            .unwrap();
            assert_eq!(
                tpm.read_rollout_anchor(&h.inner.definition).unwrap(),
                c7_rollout.cancel_anchor()
            );
            generation += 2;
            nv_debits += 4;
            fs::write(h.inner.paths.active_dir.join("intent.json"), &c7_raw).unwrap();
            fs::write(
                h.inner.paths.active_dir.join("phase.json"),
                serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1,
                    "intent_sha256": c7_sha.to_vec(),
                    "phase": "complete",
                }))
                .unwrap(),
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("authorities.json"),
                serde_json::to_vec(&h.inner.authorities).unwrap(),
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-pk.esl"),
                &h.inner.pk_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-kek.esl"),
                &h.inner.kek_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-db.esl"),
                &h.inner.db_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-dbx.esl"),
                &h.inner.target_dbx_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-dbx-predecessor.esl"),
                &h.inner.predecessor_dbx_esl,
            )
            .unwrap();
            fs::write(
                h.inner.paths.active_dir.join("target-dbx-update.bin"),
                &h.inner.update_blob,
            )
            .unwrap();
            let own = serde_json::json!({
                "schema_version": 1,
                "intent_sha256": c7_sha.to_vec(),
                "manifest": c7_intent.manifest.to_vec(),
                "transition_anchor": tr_c7.value.to_vec(),
                "cancel_anchor": c7_rollout.cancel_anchor().value.to_vec(),
                "final_anchor": c7_rollout.final_anchor().value.to_vec(),
                "predecessor_dbx_sha256": Sha256::digest(&h.inner.predecessor_dbx_esl).to_vec(),
                "target_dbx_sha256": Sha256::digest(&h.inner.target_dbx_esl).to_vec(),
                "dbx_update_sha256": Sha256::digest(&h.inner.update_blob).to_vec(),
                "ownership": "cancellation_in_progress",
            });
            fs::write(
                h.inner.paths.active_dir.join("migration-ownership.json"),
                serde_json::to_vec(&own).unwrap(),
            )
            .unwrap();
        }
        h.run_recovery_cycle(
            writer,
            &mut generation,
            &mut nv_debits,
            RecoveryMode::CancelPostNvDrift,
            &h.inner.target_dbx_esl.clone(),
            0x04,
        );
    }

    #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
    #[test]
    fn m4_recovery_negative_controls_fail_closed_without_mutation() {
        let Some(mut h) = RecoverySwtpmHarness::new(false) else {
            return;
        };
        let mut tpm = h.inner.tpm();
        let anchor0 = tpm.read_rollout_anchor(&h.inner.definition).unwrap();
        drop(tpm);
        let live_dbx = make_esl_entries(&SHA256_GUID_LE, &[&[0x88; 32]]);
        h.write_live_efivars(&live_dbx);
        let snap0 = h.snapshot(4, anchor0, 10);

        let valid = h.build_bundle(
            RecoveryMode::IdleUnexpectedBaseline,
            4,
            anchor0,
            &live_dbx,
            [0x11; 32],
            None,
            None,
            None,
            None,
            None,
        );

        // Control 1: recovery UKI missing omafaze.recovery=1
        h.inner.restart_cold_boot();
        let bad_rec_missing = sign_pe(
            &build_pe(&[
                (b".linux", b"recovery-kernel"),
                (b".cmdline", b"root=/dev/mapper/omafaze-root rw\0"),
                (b".initrd", b"recovery-initrd"),
            ]),
            &h.inner.db_signer,
        );
        let bad_rec_name = format!(
            "omafaze-recovery-{}.efi",
            hex::encode(Sha256::digest(&bad_rec_missing))
        );
        fs::write(
            h.inner
                .work
                .path()
                .join("esp/EFI/Linux")
                .join(&bad_rec_name),
            &bad_rec_missing,
        )
        .unwrap();
        let s1 = h.build_bundle(
            RecoveryMode::IdleUnexpectedBaseline,
            4,
            anchor0,
            &live_dbx,
            [0x12; 32],
            None,
            Some(&bad_rec_missing),
            None,
            None,
            None,
        );
        h.extend_recovery_runtime_pcrs(&bad_rec_missing, &live_dbx, s1.recovery_runtime_tuple);
        h.assert_stage_rejected(
            anchor0,
            &s1,
            &snap0,
            "recovery UKI without omafaze.recovery=1",
        );

        // Control 2: recovery UKI with omafaze.unlock=1
        h.inner.restart_cold_boot();
        let bad_rec_unlock = sign_pe(
            &build_pe(&[
                (b".linux", b"recovery-kernel"),
                (b".cmdline", b"omafaze.recovery=1 omafaze.unlock=1\0"),
                (b".initrd", b"recovery-initrd"),
            ]),
            &h.inner.db_signer,
        );
        let s2 = h.build_bundle(
            RecoveryMode::IdleUnexpectedBaseline,
            4,
            anchor0,
            &live_dbx,
            [0x13; 32],
            None,
            Some(&bad_rec_unlock),
            None,
            None,
            None,
        );
        h.extend_recovery_runtime_pcrs(&bad_rec_unlock, &live_dbx, s2.recovery_runtime_tuple);
        h.assert_stage_rejected(anchor0, &s2, &snap0, "recovery UKI with omafaze.unlock=1");

        // Now set valid runtime PCRs for remaining controls
        h.inner.restart_cold_boot();
        h.extend_recovery_runtime_pcrs(
            &valid.recovery_uki,
            &live_dbx,
            valid.recovery_runtime_tuple,
        );

        // Control 3: wrong fallback selector on candidate
        let s3 = h.build_bundle(
            RecoveryMode::IdleUnexpectedBaseline,
            4,
            anchor0,
            &live_dbx,
            [0x14; 32],
            None,
            None,
            Some("omafaze-recovery-0000000000000000000000000000000000000000000000000000000000000000.efi"),
            None,
            None,
        );
        h.assert_stage_rejected(
            anchor0,
            &s3,
            &snap0,
            "candidate fallback points to wrong UKI",
        );

        // Control 4: substituted event log (predecessor dbx in log != live dbx)
        let s4 = h.build_bundle(
            RecoveryMode::IdleUnexpectedBaseline,
            4,
            anchor0,
            &live_dbx,
            [0x15; 32],
            None,
            None,
            None,
            Some(&[]),
            None,
        );
        h.assert_stage_rejected(anchor0, &s4, &snap0, "substituted event log");

        // No fixture writer signature is supplied. Still reject the wrong
        // public key before creating or replacing active state.
        let mut wrong_writer = valid.inputs();
        wrong_writer.writer_signer_pub = &valid.sized_approval_pub;
        let mut tpm = h.inner.tpm();
        let error = test_support::stage_recovery_with_efivars_for_test(
            &h.inner.efivars_dir,
            &h.inner.paths,
            &snap0,
            &mut tpm,
            &wrong_writer,
        )
        .unwrap_err();
        assert!(error.to_string().contains("enrolled writer"));
        assert_eq!(
            tpm.read_rollout_anchor(&h.inner.definition).unwrap(),
            anchor0
        );
        assert_eq!(
            tpm.read_rollout_anchor(&AnchorDefinition {
                index: h.witness_index,
                authorization_policy: h.witness_policy,
            })
            .unwrap(),
            snap0.witness
        );
        assert!(!h.inner.paths.active_dir.join("intent.json").exists());
        drop(tpm);

        // Control 5: stale generation / wrong witness / wrong anchor in snapshot
        h.assert_stage_rejected(
            anchor0,
            &valid,
            &h.snapshot(3, anchor0, 10),
            "stale generation",
        );
        let bad_witness_s = h.build_bundle(
            RecoveryMode::IdleUnexpectedBaseline,
            4,
            anchor0,
            &live_dbx,
            [0x16; 32],
            None,
            None,
            None,
            None,
            Some([0xfe; 32]),
        );
        h.assert_stage_rejected(anchor0, &bad_witness_s, &snap0, "wrong predecessor_witness");

        // Control 6: unexpected third baseline active on efivars
        h.write_live_efivars(&make_esl_entries(&SHA256_GUID_LE, &[&[0x9a; 32]]));
        h.assert_stage_rejected(anchor0, &valid, &snap0, "unauthorized third dbx on efivars");
        h.write_live_efivars(&live_dbx);

        // Control 7: exercise the PE admission used by recovery for the
        // independent recovery UKI and loader, then reject a fully signed
        // recovery bundle whose candidate is revoked.
        for (label, image) in [
            ("recovery UKI", &valid.recovery_uki),
            ("loader", &valid.loader),
        ] {
            let image_digest = pe_authenticode_sha256(image).unwrap();
            let dbx = make_esl_entries(&SHA256_GUID_LE, &[&image_digest]);
            let error = omafaze_disk::boot::prospective::verify_signed_pe_with_db(
                image,
                &valid.db_esl,
                &dbx,
            )
            .unwrap_err();
            assert!(
                format!("{error:#}").contains("revoked"),
                "{label}: {error:#}"
            );
        }
        let cand_auth = pe_authenticode_sha256(&valid.candidate_uki).unwrap();
        let revoking_dbx = make_esl_entries(&SHA256_GUID_LE, &[&cand_auth]);
        h.write_live_efivars(&revoking_dbx);
        let rec_ovmf_rev = ovmf_verified_baseline(
            &h.inner.pk_esl,
            &h.inner.kek_esl,
            &h.inner.db_esl,
            &revoking_dbx,
            &h.inner.authority_esl,
            &h.inner.loader,
            &valid.recovery_uki,
        )
        .unwrap();
        let rec_base_rev = prospective_uki_tuple(
            rec_ovmf_rev.pre_uki_pcr4,
            rec_ovmf_rev.pcr7,
            [0u8; 32],
            &valid.recovery_uki,
        )
        .unwrap();
        let rec_runtime_rev = rec_base_rev.genesis_runtime();
        let mut auth7: RecoveryAuthorization =
            serde_json::from_slice(&valid.recovery_auth_json).unwrap();
        auth7.baseline.dbx_esl_sha256 = Sha256::digest(&revoking_dbx).into();
        auth7.recovery_base_tuple = rec_base_rev;
        auth7.recovery_runtime_tuple = rec_runtime_rev;
        auth7.nonce = [0x17; 32];
        let auth7_json = serde_json::to_vec(&auth7).unwrap();
        let auth7_sig = h
            .approval
            .sign_rsassa(
                &[
                    &b"omafaze-disk/recovery-authorization/v1\0"[..],
                    &auth7_json[..],
                ]
                .concat(),
            )
            .marshall()
            .unwrap();
        let mut intent7 = valid.intent.clone();
        intent7.previous_boot_tuple = rec_base_rev;
        intent7.nonce = recovery_intent_nonce(&auth7_json, auth7.nonce);
        let rollout7 = Rollout::new(
            anchor0,
            intent7.nonce,
            intent7.root.bind_manifest(intent7.manifest),
            intent7.previous_boot_tuple,
            intent7.candidate_tuple,
            intent7.publication_boot,
        )
        .unwrap();
        let sign7 = |a_val: Hash| {
            let json = serde_json::to_vec(&Approval {
                schema_version: 1,
                anchor: a_val,
                old: None,
                candidate: intent7.candidate_tuple,
                artifacts_sha256: intent7.manifest,
                root: intent7.root,
                header_bytes: h.inner.authorities.header_bytes,
            })
            .unwrap();
            let meta = h
                .approval
                .sign_rsassa(&[&b"omafaze-disk/detached-approval/v1\0"[..], &json[..]].concat())
                .marshall()
                .unwrap();
            let approved = approved_policy(None, intent7.candidate_tuple, anchor0.name, a_val);
            let pol = h
                .approval
                .sign_rsassa(&[&approved[..], &h.inner.authorities.unseal_policy_ref[..]].concat())
                .marshall()
                .unwrap();
            (json, meta, pol)
        };
        let (tr7_json, tr7_meta, tr7_pol) = sign7(rollout7.transition_anchor().value);
        let (fn7_json, fn7_meta, fn7_pol) = sign7(rollout7.final_anchor().value);
        let s7 = RecoveryBundleSpec {
            intent: intent7,
            authorities: valid.authorities.clone(),
            sized_approval_pub: valid.sized_approval_pub.clone(),
            sized_writer_pub: valid.sized_writer_pub.clone(),
            recovery_auth_json: auth7_json,
            recovery_auth_sig: auth7_sig,
            candidate_uki: valid.candidate_uki.clone(),
            candidate_initrd: valid.candidate_initrd.clone(),
            recovery_uki: valid.recovery_uki.clone(),
            loader: valid.loader.clone(),
            pk_esl: valid.pk_esl.clone(),
            kek_esl: valid.kek_esl.clone(),
            db_esl: valid.db_esl.clone(),
            dbx_esl: revoking_dbx.clone(),
            authority_esl: valid.authority_esl.clone(),
            event_log: build_ovmf_event_log(
                &h.inner.pk_esl,
                &h.inner.kek_esl,
                &h.inner.db_esl,
                &revoking_dbx,
                &rec_ovmf_rev.loader_authority,
                pe_authenticode_sha256(&h.inner.loader).unwrap(),
                pe_authenticode_sha256(&valid.recovery_uki).unwrap(),
                None,
            ),
            tr_json: tr7_json,
            tr_meta: tr7_meta,
            tr_pol: tr7_pol,
            fn_json: fn7_json,
            fn_meta: fn7_meta,
            fn_pol: fn7_pol,
            tr_anchor: rollout7.transition_anchor().value,
            fn_anchor: rollout7.final_anchor().value,
            recovery_runtime_tuple: rec_runtime_rev,
            candidate_tuple: valid.candidate_tuple,
            baseline: TargetBaseline {
                schema_version: 1,
                profile: FirmwareProfile::OvmfSystemdStubV1,
            },
        };
        h.inner.restart_cold_boot();
        h.extend_recovery_runtime_pcrs(&s7.recovery_uki, &revoking_dbx, s7.recovery_runtime_tuple);
        h.assert_stage_rejected(anchor0, &s7, &snap0, "revoked candidate UKI PE");

        // Control 8: unexpected PCR state (e.g. un-extended base tuple without sysinit/ready)
        h.inner.restart_cold_boot();
        h.write_live_efivars(&live_dbx);
        h.assert_stage_rejected(anchor0, &valid, &snap0, "wrong TPM PCR tuple");
    }

    #[cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))]
    #[test]
    fn m4_recovery_interruption_boundaries_preserve_forensics_and_recover() {
        let Some(mut h) = RecoverySwtpmHarness::new(false) else {
            return;
        };
        let writer = h.inner.tpm_writer_handle.unwrap();
        let mut tpm = h.inner.tpm();
        let anchor0 = tpm.read_rollout_anchor(&h.inner.definition).unwrap();
        drop(tpm);
        let live_dbx = make_esl_entries(&SHA256_GUID_LE, &[&[0x71; 32]]);
        h.write_live_efivars(&live_dbx);

        let snap0 = h.snapshot(4, anchor0, 10);
        let spec = h.build_bundle(
            RecoveryMode::IdleUnexpectedBaseline,
            4,
            anchor0,
            &live_dbx,
            [0x51; 32],
            None,
            None,
            None,
            None,
            None,
        );
        h.extend_recovery_runtime_pcrs(&spec.recovery_uki, &live_dbx, spec.recovery_runtime_tuple);

        let mut tpm = h.inner.tpm();
        test_support::stage_recovery_with_efivars_for_test(
            &h.inner.efivars_dir,
            &h.inner.paths,
            &snap0,
            &mut tpm,
            &spec.inputs(),
        )
        .unwrap();

        for cp in [
            "before-record-transition-intent",
            "before-approval-publication",
            "before-nv-submit",
            "after-nv-response",
            "before-record-awaiting-boot",
        ] {
            let mut fail_once = Some(cp);
            let res = test_support::drive_recovery_with_writer_handle_in_for_test(
                &h.inner.efivars_dir,
                &h.inner.paths,
                Some(&snap0),
                &mut tpm,
                &h.inner.publisher,
                writer,
                false,
                &mut |seen| {
                    if fail_once == Some(seen) {
                        fail_once = None;
                        anyhow::bail!("injected interruption at {seen}");
                    }
                    Ok(())
                },
            );
            assert!(res.is_err(), "expected fault injection error at {cp}");
            if matches!(cp, "after-nv-response" | "before-record-awaiting-boot") {
                break;
            }
        }
        // Resume cleanly after post-NV interruption
        let snap1 = h.snapshot(
            5,
            Anchor {
                name: anchor0.name,
                value: spec.tr_anchor,
            },
            12,
        );
        assert_eq!(
            test_support::drive_recovery_with_writer_handle_in_for_test(
                &h.inner.efivars_dir,
                &h.inner.paths,
                Some(&snap1),
                &mut tpm,
                &h.inner.publisher,
                writer,
                false,
                &mut |_| Ok(()),
            )
            .unwrap(),
            RolloutStepOutcome::AwaitingCandidateBoot
        );
        drop(tpm);
        h.inner.restart_cold_boot();
        h.extend_recovery_candidate_closed_pcrs(&spec);
        let mut tpm = h.inner.tpm();
        for cp in [
            "before-record-finalization-intent",
            "after-nv-response",
            "before-record-complete",
        ] {
            let current_anchor = tpm.read_rollout_anchor(&h.inner.definition).unwrap();
            let snap_loop = if current_anchor.value == spec.fn_anchor {
                h.snapshot(6, current_anchor, 14)
            } else {
                snap1
            };
            let mut fail_once = Some(cp);
            let res = test_support::drive_recovery_with_writer_handle_in_for_test(
                &h.inner.efivars_dir,
                &h.inner.paths,
                Some(&snap_loop),
                &mut tpm,
                &h.inner.publisher,
                writer,
                true,
                &mut |seen| {
                    if fail_once == Some(seen) {
                        fail_once = None;
                        anyhow::bail!("injected final fault at {seen}");
                    }
                    Ok(())
                },
            );
            assert!(res.is_err(), "expected final fault at {cp}");
        }
        let snap2 = h.snapshot(
            6,
            Anchor {
                name: anchor0.name,
                value: spec.fn_anchor,
            },
            14,
        );
        assert_eq!(
            test_support::drive_recovery_with_writer_handle_in_for_test(
                &h.inner.efivars_dir,
                &h.inner.paths,
                Some(&snap2),
                &mut tpm,
                &h.inner.publisher,
                writer,
                true,
                &mut |_| Ok(()),
            )
            .unwrap(),
            RolloutStepOutcome::Complete
        );
        assert!(
            test_support::clear_completed_rollout_with_checkpoint(
                &h.inner.efivars_dir,
                &h.inner.paths,
                &mut tpm,
                &h.inner.publisher,
                &mut |seen| {
                    if seen == "before-clear-complete" {
                        anyhow::bail!("injected clear fault");
                    }
                    Ok(())
                },
            )
            .is_err()
        );
        assert!(h.inner.paths.active_dir.join("intent.json").is_file());
        test_support::clear_completed_rollout_with_efivars(
            &h.inner.efivars_dir,
            &h.inner.paths,
            &mut tpm,
            &h.inner.publisher,
        )
        .unwrap();
        assert!(!h.inner.paths.active_dir.join("intent.json").exists());
    }

    #[cfg(all(feature = "production-issuer", not(feature = "disposable-issuer")))]
    fn build_insyde_event_log(
        pk_esl: &[u8],
        kek_esl: &[u8],
        db_esl: &[u8],
        dbx_esl: &[u8],
        matched_authority_entry: &[u8],
        loader_auth: Hash,
        uki_auth: Hash,
    ) -> Vec<u8> {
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
            (&EFI_GLOBAL_GUID_LE, "PK", pk_esl),
            (&EFI_GLOBAL_GUID_LE, "KEK", kek_esl),
            (&EFI_IMAGE_SECURITY_GUID_LE, "db", db_esl),
            (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", dbx_esl),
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
        push(
            &mut log,
            4,
            EV_EFI_ACTION,
            Sha256::digest(OVMF_BOOT_OPTION_ACTION).into(),
            OVMF_BOOT_OPTION_ACTION,
        );
        push(&mut log, 4, EV_SEPARATOR, sep_digest, &[0u8; 4]);
        let auth_data =
            efi_variable_event_bytes(&EFI_IMAGE_SECURITY_GUID_LE, "db", matched_authority_entry);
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
            EV_EFI_BOOT_SERVICES_APPLICATION,
            loader_auth,
            &[],
        );
        push(
            &mut log,
            7,
            EV_EFI_VARIABLE_AUTHORITY,
            Sha256::digest(&auth_data).into(),
            &auth_data,
        );
        push(&mut log, 4, EV_EFI_BOOT_SERVICES_APPLICATION, uki_auth, &[]);
        log
    }

    #[cfg(all(feature = "production-issuer", not(feature = "disposable-issuer")))]
    fn insyde_extend_recovery_runtime(
        h: &RecoverySwtpmHarness,
        rec_uki: &[u8],
        dbx_esl: &[u8],
        runtime_expected: UkiTuple,
    ) {
        insyde_extend_recovery_runtime_phased(h, rec_uki, dbx_esl, runtime_expected, true)
    }

    #[cfg(all(feature = "production-issuer", not(feature = "disposable-issuer")))]
    fn insyde_extend_recovery_runtime_phased(
        h: &RecoverySwtpmHarness,
        rec_uki: &[u8],
        dbx_esl: &[u8],
        runtime_expected: UkiTuple,
        include_phases: bool,
    ) {
        let loader_entry = omafaze_disk::boot::prospective::verify_signed_pe_with_db(
            &h.inner.loader,
            &h.inner.db_esl,
            dbx_esl,
        )
        .unwrap()
        .matched_db_authority;
        let rec_entry = omafaze_disk::boot::prospective::verify_signed_pe_with_db(
            rec_uki,
            &h.inner.db_esl,
            dbx_esl,
        )
        .unwrap()
        .matched_db_authority;
        let mut ctx = h.inner._harness.raw_context();
        for (guid, name, val) in [
            (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8][..]),
            (&EFI_GLOBAL_GUID_LE, "PK", &h.inner.pk_esl),
            (&EFI_GLOBAL_GUID_LE, "KEK", &h.inner.kek_esl),
            (&EFI_IMAGE_SECURITY_GUID_LE, "db", &h.inner.db_esl),
            (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", dbx_esl),
        ] {
            extend_pcr(
                &mut ctx,
                PcrHandle::Pcr7,
                &efi_variable_event_bytes(guid, name, val),
            );
        }
        extend_pcr(&mut ctx, PcrHandle::Pcr7, &[0u8; 4]);
        extend_pcr(
            &mut ctx,
            PcrHandle::Pcr7,
            &efi_variable_event_bytes(&EFI_IMAGE_SECURITY_GUID_LE, "db", &loader_entry),
        );
        extend_pcr(&mut ctx, PcrHandle::Pcr4, OVMF_BOOT_OPTION_ACTION);
        extend_pcr(&mut ctx, PcrHandle::Pcr4, &[0u8; 4]);
        extend_pcr_digest(
            &mut ctx,
            PcrHandle::Pcr4,
            pe_authenticode_sha256(&h.inner.loader).unwrap(),
        );
        extend_pcr(
            &mut ctx,
            PcrHandle::Pcr7,
            &efi_variable_event_bytes(&EFI_IMAGE_SECURITY_GUID_LE, "db", &rec_entry),
        );
        extend_pcr_digest(
            &mut ctx,
            PcrHandle::Pcr4,
            pe_authenticode_sha256(rec_uki).unwrap(),
        );
        let cmd = omafaze_disk::boot::prospective::extract_uki_cmdline(rec_uki).unwrap();
        let cmd_nul = format!("{cmd}\0");
        for event in [
            &b".linux\0"[..],
            &b"recovery-kernel"[..],
            &b".cmdline\0"[..],
            cmd_nul.as_bytes(),
            &b".initrd\0"[..],
            &b"recovery-initrd"[..],
        ] {
            extend_pcr(&mut ctx, PcrHandle::Pcr11, event);
        }
        if include_phases {
            extend_pcr(&mut ctx, PcrHandle::Pcr11, PCR11_PHASE_SYSINIT);
            extend_pcr(&mut ctx, PcrHandle::Pcr11, PCR11_PHASE_READY);
        }
        drop(ctx);
        assert_eq!(current_tuple(&mut h.inner.tpm()), runtime_expected);
    }

    #[cfg(all(feature = "production-issuer", not(feature = "disposable-issuer")))]
    fn insyde_extend_candidate_closed(h: &RecoverySwtpmHarness, spec: &RecoveryBundleSpec) {
        let loader_entry = omafaze_disk::boot::prospective::verify_signed_pe_with_db(
            &spec.loader,
            &spec.db_esl,
            &spec.dbx_esl,
        )
        .unwrap()
        .matched_db_authority;
        let cand_entry = omafaze_disk::boot::prospective::verify_signed_pe_with_db(
            &spec.candidate_uki,
            &spec.db_esl,
            &spec.dbx_esl,
        )
        .unwrap()
        .matched_db_authority;
        let mut ctx = h.inner._harness.raw_context();
        for (guid, name, val) in [
            (&EFI_GLOBAL_GUID_LE, "SecureBoot", &[1u8][..]),
            (&EFI_GLOBAL_GUID_LE, "PK", &spec.pk_esl),
            (&EFI_GLOBAL_GUID_LE, "KEK", &spec.kek_esl),
            (&EFI_IMAGE_SECURITY_GUID_LE, "db", &spec.db_esl),
            (&EFI_IMAGE_SECURITY_GUID_LE, "dbx", &spec.dbx_esl),
        ] {
            extend_pcr(
                &mut ctx,
                PcrHandle::Pcr7,
                &efi_variable_event_bytes(guid, name, val),
            );
        }
        extend_pcr(&mut ctx, PcrHandle::Pcr7, &[0u8; 4]);
        extend_pcr(
            &mut ctx,
            PcrHandle::Pcr7,
            &efi_variable_event_bytes(&EFI_IMAGE_SECURITY_GUID_LE, "db", &loader_entry),
        );
        extend_pcr(&mut ctx, PcrHandle::Pcr4, OVMF_BOOT_OPTION_ACTION);
        extend_pcr(&mut ctx, PcrHandle::Pcr4, &[0u8; 4]);
        extend_pcr_digest(
            &mut ctx,
            PcrHandle::Pcr4,
            pe_authenticode_sha256(&spec.loader).unwrap(),
        );
        extend_pcr(
            &mut ctx,
            PcrHandle::Pcr7,
            &efi_variable_event_bytes(&EFI_IMAGE_SECURITY_GUID_LE, "db", &cand_entry),
        );
        extend_pcr_digest(
            &mut ctx,
            PcrHandle::Pcr4,
            pe_authenticode_sha256(&spec.candidate_uki).unwrap(),
        );
        let cmd =
            omafaze_disk::boot::prospective::extract_uki_cmdline(&spec.candidate_uki).unwrap();
        let cmd_nul = format!("{cmd}\0");
        for event in [
            &b".linux\0"[..],
            &b"candidate-kernel"[..],
            &b".cmdline\0"[..],
            cmd_nul.as_bytes(),
            &b".initrd\0"[..],
            &spec.candidate_initrd[..],
        ] {
            extend_pcr(&mut ctx, PcrHandle::Pcr11, event);
        }
        extend_pcr(&mut ctx, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
        drop(ctx);
        assert_eq!(
            current_tuple(&mut h.inner.tpm()),
            spec.candidate_tuple.closed()
        );
    }

    #[cfg(all(feature = "production-issuer", not(feature = "disposable-issuer")))]
    fn build_insyde_bundle(
        h: &RecoverySwtpmHarness,
        generation: u64,
        anchor: Anchor,
        dbx_esl: &[u8],
        auth_nonce: [u8; 32],
    ) -> RecoveryBundleSpec {
        use omafaze_disk::boot::prospective::{
            insyde_prospective_uki_tuple, insyde_verified_baseline,
        };
        let rec_uki = h.recovery_uki.clone();
        let rec_sha: Hash = Sha256::digest(&rec_uki).into();
        let fallback = format!("omafaze-recovery-{}.efi", hex::encode(rec_sha));
        let candidate_initrd = h.inner.candidate_initrd.clone();
        let candidate_cmdline = format!(
            "root=/dev/mapper/omafaze-root rootflags=subvol=/@ rw omafaze.unlock=1 omafaze.esp=PARTUUID=11111111-2222-3333-4444-555555555555 omafaze.fallback={fallback}\0"
        );
        let candidate_uki = sign_pe(
            &build_pe(&[
                (b".linux", b"candidate-kernel"),
                (b".cmdline", candidate_cmdline.as_bytes()),
                (b".initrd", &candidate_initrd),
            ]),
            &h.inner.db_signer,
        );
        let loader_authority = omafaze_disk::boot::prospective::verify_signed_pe_with_db(
            &h.inner.loader,
            &h.inner.db_esl,
            dbx_esl,
        )
        .unwrap()
        .matched_db_authority;
        let event_log = build_insyde_event_log(
            &h.inner.pk_esl,
            &h.inner.kek_esl,
            &h.inner.db_esl,
            dbx_esl,
            &loader_authority,
            pe_authenticode_sha256(&h.inner.loader).unwrap(),
            pe_authenticode_sha256(&rec_uki).unwrap(),
        );
        let rec_baseline = insyde_verified_baseline(
            &event_log,
            &rec_uki,
            &h.inner.db_esl,
            dbx_esl,
            &h.inner.authority_esl,
            &[],
        )
        .unwrap();
        let rec_base = insyde_prospective_uki_tuple(&rec_baseline, &rec_uki).unwrap();
        let rec_runtime = rec_base.genesis_runtime();
        let cand_baseline = insyde_verified_baseline(
            &event_log,
            &candidate_uki,
            &h.inner.db_esl,
            dbx_esl,
            &h.inner.authority_esl,
            &[],
        )
        .unwrap();
        let cand_tuple = insyde_prospective_uki_tuple(&cand_baseline, &candidate_uki).unwrap();
        let pub_boot = [0x44; 16];
        let manifest: Hash = Sha256::digest(&candidate_uki).into();
        let root = h.inner.intent.root;
        let unseal_ref = h.inner.authorities.unseal_policy_ref;
        let recovery_auth = RecoveryAuthorization {
            schema_version: RECOVERY_AUTH_SCHEMA_VERSION,
            mode: RecoveryMode::IdleUnexpectedBaseline,
            nv_index: h.inner.intent.nv_index,
            nv_auth_policy: h.inner.intent.nv_auth_policy,
            anchor_name: anchor.name,
            witness_index: h.witness_index,
            witness_auth_policy: h.witness_policy,
            witness_name: h.witness_name,
            approval_signer: h.inner.authorities.approval_signer,
            writer_signer: h.inner.authorities.anchor_policy.writer_signer,
            unseal_policy_ref: unseal_ref,
            root,
            header_bytes: h.inner.authorities.header_bytes,
            predecessor_generation: generation,
            predecessor_anchor: anchor.value,
            predecessor_witness: h.witness_anchor.value,
            ledger_enrollment: h.ledger_enrollment,
            failed_transaction: None,
            recovery_uki_sha256: rec_sha,
            recovery_base_tuple: rec_base,
            recovery_runtime_tuple: rec_runtime,
            baseline: TrustedBaselineBinding {
                profile: FirmwareProfile::InsydeSystemdStubV1,
                loader_sha256: Sha256::digest(&h.inner.loader).into(),
                pk_esl_sha256: Sha256::digest(&h.inner.pk_esl).into(),
                kek_esl_sha256: Sha256::digest(&h.inner.kek_esl).into(),
                db_esl_sha256: Sha256::digest(&h.inner.db_esl).into(),
                dbx_esl_sha256: Sha256::digest(dbx_esl).into(),
                authority_esl_sha256: Sha256::digest(&h.inner.authority_esl).into(),
                credentials_bundle_sha256: None,
            },
            candidate_manifest: manifest,
            candidate_tuple: cand_tuple,
            publication_boot: pub_boot,
            nonce: auth_nonce,
        };
        let recovery_auth_json = serde_json::to_vec(&recovery_auth).unwrap();
        let recovery_auth_sig = h
            .approval
            .sign_rsassa(
                &[
                    &b"omafaze-disk/recovery-authorization/v1\0"[..],
                    &recovery_auth_json[..],
                ]
                .concat(),
            )
            .marshall()
            .unwrap();
        let intent_nonce = recovery_intent_nonce(&recovery_auth_json, auth_nonce);
        let intent = Intent {
            schema_version: RECOVERY_INTENT_SCHEMA_VERSION,
            nv_index: h.inner.intent.nv_index,
            nv_auth_policy: h.inner.intent.nv_auth_policy,
            predecessor: anchor.value,
            nonce: intent_nonce,
            manifest,
            previous_boot_tuple: rec_base,
            candidate_tuple: cand_tuple,
            publication_boot: pub_boot,
            root,
        };
        let rollout = Rollout::new(
            anchor,
            intent_nonce,
            root.bind_manifest(manifest),
            rec_base,
            cand_tuple,
            pub_boot,
        )
        .unwrap();
        let tr_anchor = rollout.transition_anchor().value;
        let fn_anchor = rollout.final_anchor().value;
        let sign_approval = |a_val: Hash| {
            let json = serde_json::to_vec(&Approval {
                schema_version: 1,
                anchor: a_val,
                old: None,
                candidate: cand_tuple,
                artifacts_sha256: manifest,
                root,
                header_bytes: h.inner.authorities.header_bytes,
            })
            .unwrap();
            let meta = h
                .approval
                .sign_rsassa(&[&b"omafaze-disk/detached-approval/v1\0"[..], &json[..]].concat())
                .marshall()
                .unwrap();
            let approved = approved_policy(None, cand_tuple, anchor.name, a_val);
            let pol = h
                .approval
                .sign_rsassa(&[&approved[..], &unseal_ref[..]].concat())
                .marshall()
                .unwrap();
            (json, meta, pol)
        };
        let (tr_json, tr_meta, tr_pol) = sign_approval(tr_anchor);
        let (fn_json, fn_meta, fn_pol) = sign_approval(fn_anchor);
        RecoveryBundleSpec {
            intent,
            authorities: h.inner.authorities.clone(),
            sized_approval_pub: h.inner.sized_approval_pub.clone(),
            sized_writer_pub: h.inner.sized_writer_pub.clone(),
            recovery_auth_json,
            recovery_auth_sig,
            candidate_uki,
            candidate_initrd,
            recovery_uki: rec_uki,
            loader: h.inner.loader.clone(),
            pk_esl: h.inner.pk_esl.clone(),
            kek_esl: h.inner.kek_esl.clone(),
            db_esl: h.inner.db_esl.clone(),
            dbx_esl: dbx_esl.to_vec(),
            authority_esl: h.inner.authority_esl.clone(),
            event_log,
            tr_json,
            tr_meta,
            tr_pol,
            fn_json,
            fn_meta,
            fn_pol,
            tr_anchor,
            fn_anchor,
            recovery_runtime_tuple: rec_runtime,
            candidate_tuple: cand_tuple,
            baseline: TargetBaseline {
                schema_version: 1,
                profile: FirmwareProfile::InsydeSystemdStubV1,
            },
        }
    }

    #[cfg(all(feature = "production-issuer", not(feature = "disposable-issuer")))]
    #[test]
    fn m3c_insyde_recovery_roundtrip_and_negative_controls() {
        let Some(mut h) = RecoverySwtpmHarness::new_with_unseal_ref(
            false,
            omafaze_disk::policy::tuple::canonical_unseal_policy_ref(),
        ) else {
            return;
        };
        let writer = h.inner.tpm_writer_handle.unwrap();
        let mut tpm = h.inner.tpm();
        let anchor0 = tpm.read_rollout_anchor(&h.inner.definition).unwrap();
        drop(tpm);
        let live_dbx = make_esl_entries(&SHA256_GUID_LE, &[&[0x88; 32]]);
        let snap0 = h.snapshot(4, anchor0, 10);
        let spec = build_insyde_bundle(&h, 4, anchor0, &live_dbx, [0x21; 32]);

        let assert_stage_rejected = |h: &RecoverySwtpmHarness,
                                     inputs: &StagedRolloutInputs<'_>,
                                     snap: &IssuerLedgerSnapshot,
                                     msg: &str| {
            let mut tpm = h.inner.tpm();
            assert!(
                test_support::stage_recovery_with_efivars_for_test(
                    &h.inner.efivars_dir,
                    &h.inner.paths,
                    snap,
                    &mut tpm,
                    inputs,
                )
                .is_err(),
                "expected failure: {msg}"
            );
            assert_eq!(
                tpm.read_rollout_anchor(&h.inner.definition).unwrap(),
                anchor0,
                "rejected op must not mutate TPM anchor: {msg}"
            );
            assert!(
                !h.inner.paths.active_dir.join("intent.json").exists(),
                "rejected op must not leave active state: {msg}"
            );
        };

        // Negative: wrong firmware profile (OVMF baseline against canonical domain).
        h.inner.restart_cold_boot();
        h.write_live_efivars(&live_dbx);
        insyde_extend_recovery_runtime(&h, &h.recovery_uki, &live_dbx, spec.recovery_runtime_tuple);
        {
            let mut inp = spec.inputs();
            let wrong = TargetBaseline {
                schema_version: 1,
                profile: FirmwareProfile::OvmfSystemdStubV1,
            };
            inp.target_baseline = &wrong;
            assert_stage_rejected(&h, &inp, &snap0, "wrong firmware profile");
        }

        // Negative: substituted recovery UKI bytes.
        let mut bad_spec = build_insyde_bundle(&h, 4, anchor0, &live_dbx, [0x22; 32]);
        bad_spec.recovery_uki.push(0);
        h.inner.restart_cold_boot();
        h.write_live_efivars(&live_dbx);
        insyde_extend_recovery_runtime(
            &h,
            &h.recovery_uki,
            &live_dbx,
            bad_spec.recovery_runtime_tuple,
        );
        assert_stage_rejected(&h, &bad_spec.inputs(), &snap0, "substituted recovery UKI");

        // Negative: substituted event log (different dbx measured).
        let mut sub_spec = build_insyde_bundle(&h, 4, anchor0, &live_dbx, [0x23; 32]);
        let other_dbx = make_esl_entries(&SHA256_GUID_LE, &[&[0x99; 32]]);
        let sub_loader_authority = omafaze_disk::boot::prospective::verify_signed_pe_with_db(
            &h.inner.loader,
            &h.inner.db_esl,
            &other_dbx,
        )
        .unwrap()
        .matched_db_authority;
        sub_spec.event_log = build_insyde_event_log(
            &h.inner.pk_esl,
            &h.inner.kek_esl,
            &h.inner.db_esl,
            &other_dbx,
            &sub_loader_authority,
            pe_authenticode_sha256(&h.inner.loader).unwrap(),
            pe_authenticode_sha256(&h.recovery_uki).unwrap(),
        );
        h.inner.restart_cold_boot();
        h.write_live_efivars(&live_dbx);
        insyde_extend_recovery_runtime(
            &h,
            &h.recovery_uki,
            &live_dbx,
            sub_spec.recovery_runtime_tuple,
        );
        assert_stage_rejected(&h, &sub_spec.inputs(), &snap0, "substituted event log");

        // Negative: stale generation snapshot.
        h.inner.restart_cold_boot();
        h.write_live_efivars(&live_dbx);
        insyde_extend_recovery_runtime(&h, &h.recovery_uki, &live_dbx, spec.recovery_runtime_tuple);
        assert_stage_rejected(
            &h,
            &spec.inputs(),
            &h.snapshot(3, anchor0, 10),
            "stale generation",
        );

        // Negative: unauthorized PK substitution in live efivars.
        h.inner.restart_cold_boot();
        h.write_live_efivars(&live_dbx);
        insyde_extend_recovery_runtime(&h, &h.recovery_uki, &live_dbx, spec.recovery_runtime_tuple);
        {
            let pk_path = h
                .inner
                .efivars_dir
                .join("PK-8be4df61-93ca-11d2-aa0d-00e098032b8c");
            let mut raw = 0x27u32.to_le_bytes().to_vec();
            raw.extend_from_slice(b"substituted-pk");
            fs::write(&pk_path, raw).unwrap();
        }
        assert_stage_rejected(&h, &spec.inputs(), &snap0, "substituted PK");
        h.write_live_efivars(&live_dbx);

        // Negative: live dbx revoking the candidate differs from signed baseline.
        h.inner.restart_cold_boot();
        let revoking_dbx = make_esl_entries(
            &SHA256_GUID_LE,
            &[&pe_authenticode_sha256(&spec.candidate_uki).unwrap()],
        );
        h.write_live_efivars(&revoking_dbx);
        insyde_extend_recovery_runtime(&h, &h.recovery_uki, &live_dbx, spec.recovery_runtime_tuple);
        assert_stage_rejected(
            &h,
            &spec.inputs(),
            &snap0,
            "revoked candidate baseline drift",
        );

        // Negative: PCR 11 stub form only (no sysinit/ready phases).
        h.inner.restart_cold_boot();
        h.write_live_efivars(&live_dbx);
        let rec_stub = omafaze_disk::boot::prospective::insyde_prospective_uki_tuple(
            &omafaze_disk::boot::prospective::insyde_verified_baseline(
                &spec.event_log,
                &spec.recovery_uki,
                &spec.db_esl,
                &spec.dbx_esl,
                &spec.authority_esl,
                &[],
            )
            .unwrap(),
            &spec.recovery_uki,
        )
        .unwrap();
        insyde_extend_recovery_runtime_phased(&h, &h.recovery_uki, &live_dbx, rec_stub, false);
        assert_stage_rejected(&h, &spec.inputs(), &snap0, "PCR11 stub-only phase");

        // Success: validate, stage, transition, proof, finalize, clear.
        h.inner.restart_cold_boot();
        h.write_live_efivars(&live_dbx);
        insyde_extend_recovery_runtime(&h, &h.recovery_uki, &live_dbx, spec.recovery_runtime_tuple);
        let mut tpm = h.inner.tpm();
        test_support::validate_bundle_with_issuer_in_for_test(
            &h.inner.efivars_dir,
            &h.inner.paths,
            Some(&snap0),
            &mut tpm,
            &spec.inputs(),
            true,
        )
        .unwrap();
        test_support::stage_recovery_with_efivars_for_test(
            &h.inner.efivars_dir,
            &h.inner.paths,
            &snap0,
            &mut tpm,
            &spec.inputs(),
        )
        .unwrap();
        assert!(request_cancel(&h.inner.paths).is_err());
        // Interruption before approval publication: no anchor advance, then clean resume.
        {
            let mut fail_once = Some("before-approval-publication");
            let res = test_support::drive_recovery_with_writer_handle_in_for_test(
                &h.inner.efivars_dir,
                &h.inner.paths,
                Some(&snap0),
                &mut tpm,
                &h.inner.publisher,
                writer,
                false,
                &mut |seen| {
                    if fail_once == Some(seen) {
                        fail_once = None;
                        anyhow::bail!("injected interruption at {seen}");
                    }
                    Ok(())
                },
            );
            assert!(res.is_err(), "expected injected approval-publication fault");
            assert_eq!(
                tpm.read_rollout_anchor(&h.inner.definition).unwrap(),
                anchor0
            );
        }
        assert_eq!(
            test_support::drive_recovery_with_writer_handle_in_for_test(
                &h.inner.efivars_dir,
                &h.inner.paths,
                Some(&snap0),
                &mut tpm,
                &h.inner.publisher,
                writer,
                false,
                &mut |_| Ok(()),
            )
            .unwrap(),
            RolloutStepOutcome::AwaitingCandidateBoot
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.inner.definition).unwrap().value,
            spec.tr_anchor
        );
        drop(tpm);
        h.inner.restart_cold_boot();
        insyde_extend_candidate_closed(&h, &spec);
        let mut tpm = h.inner.tpm();
        let snap1 = h.snapshot(
            5,
            Anchor {
                name: anchor0.name,
                value: spec.tr_anchor,
            },
            12,
        );
        // Interruption after the Final anchor NV response: anchor already
        // advanced faithfully; clean resume reconciles without another write.
        {
            let mut fail_once = Some("after-nv-response");
            let res = test_support::drive_recovery_with_writer_handle_in_for_test(
                &h.inner.efivars_dir,
                &h.inner.paths,
                Some(&snap1),
                &mut tpm,
                &h.inner.publisher,
                writer,
                true,
                &mut |seen| {
                    if fail_once == Some(seen) {
                        fail_once = None;
                        anyhow::bail!("injected interruption at {seen}");
                    }
                    Ok(())
                },
            );
            assert!(res.is_err(), "expected injected after-NV fault");
            assert_eq!(
                tpm.read_rollout_anchor(&h.inner.definition).unwrap().value,
                spec.fn_anchor
            );
        }
        let snap_final = h.snapshot(
            6,
            Anchor {
                name: anchor0.name,
                value: spec.fn_anchor,
            },
            14,
        );
        assert_eq!(
            test_support::drive_recovery_with_writer_handle_in_for_test(
                &h.inner.efivars_dir,
                &h.inner.paths,
                Some(&snap_final),
                &mut tpm,
                &h.inner.publisher,
                writer,
                true,
                &mut |_| Ok(()),
            )
            .unwrap(),
            RolloutStepOutcome::Complete
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.inner.definition).unwrap().value,
            spec.fn_anchor
        );
        test_support::clear_completed_rollout_with_efivars(
            &h.inner.efivars_dir,
            &h.inner.paths,
            &mut tpm,
            &h.inner.publisher,
        )
        .unwrap();
        assert!(!h.inner.paths.active_dir.join("intent.json").exists());
        drop(tpm);

        // Replay: the finalized bundle cannot be staged again at the old anchor.
        h.inner.restart_cold_boot();
        h.write_live_efivars(&live_dbx);
        insyde_extend_recovery_runtime(&h, &h.recovery_uki, &live_dbx, spec.recovery_runtime_tuple);
        {
            let mut tpm = h.inner.tpm();
            assert!(
                test_support::stage_recovery_with_efivars_for_test(
                    &h.inner.efivars_dir,
                    &h.inner.paths,
                    &snap0,
                    &mut tpm,
                    &spec.inputs(),
                )
                .is_err(),
                "expected failure: finalized bundle replay"
            );
            assert_eq!(
                tpm.read_rollout_anchor(&h.inner.definition).unwrap().value,
                spec.fn_anchor
            );
            assert!(!h.inner.paths.active_dir.join("intent.json").exists());
        }

        // Second cycle: populated -> populated baseline change.
        let dbx2 = make_esl_entries(&SHA256_GUID_LE, &[&[0x77; 32], &[0x88; 32]]);
        let fn_anchor = Anchor {
            name: anchor0.name,
            value: spec.fn_anchor,
        };
        let spec2 = build_insyde_bundle(&h, 6, fn_anchor, &dbx2, [0x24; 32]);
        let snap2 = h.snapshot(6, fn_anchor, 14);
        h.inner.restart_cold_boot();
        h.write_live_efivars(&dbx2);
        insyde_extend_recovery_runtime(&h, &h.recovery_uki, &dbx2, spec2.recovery_runtime_tuple);
        let mut tpm = h.inner.tpm();
        test_support::stage_recovery_with_efivars_for_test(
            &h.inner.efivars_dir,
            &h.inner.paths,
            &snap2,
            &mut tpm,
            &spec2.inputs(),
        )
        .unwrap();
        assert_eq!(
            test_support::drive_recovery_with_writer_handle_in_for_test(
                &h.inner.efivars_dir,
                &h.inner.paths,
                Some(&snap2),
                &mut tpm,
                &h.inner.publisher,
                writer,
                false,
                &mut |_| Ok(()),
            )
            .unwrap(),
            RolloutStepOutcome::AwaitingCandidateBoot
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.inner.definition).unwrap().value,
            spec2.tr_anchor
        );
        drop(tpm);
        h.inner.restart_cold_boot();
        insyde_extend_candidate_closed(&h, &spec2);
        let mut tpm = h.inner.tpm();
        let snap3 = h.snapshot(
            7,
            Anchor {
                name: anchor0.name,
                value: spec2.tr_anchor,
            },
            16,
        );
        assert_eq!(
            test_support::drive_recovery_with_writer_handle_in_for_test(
                &h.inner.efivars_dir,
                &h.inner.paths,
                Some(&snap3),
                &mut tpm,
                &h.inner.publisher,
                writer,
                true,
                &mut |_| Ok(()),
            )
            .unwrap(),
            RolloutStepOutcome::Complete
        );
        assert_eq!(
            tpm.read_rollout_anchor(&h.inner.definition).unwrap().value,
            spec2.fn_anchor
        );
        test_support::clear_completed_rollout_with_efivars(
            &h.inner.efivars_dir,
            &h.inner.paths,
            &mut tpm,
            &h.inner.publisher,
        )
        .unwrap();
        assert!(!h.inner.paths.active_dir.join("intent.json").exists());
    }
}

#[cfg(feature = "production-issuer")]
#[test]
fn m4_production_issuer_forbids_recovery_recalibration() {
    use omafaze_disk::transaction::tuple_repository::active_allows_recovery_reconcile_protected;
    let work = tempfile::tempdir().unwrap();
    let lock_dir = work.path().join("lock");
    let active_dir = work.path().join("active");
    fs::create_dir_all(&lock_dir).unwrap();
    fs::create_dir_all(&active_dir).unwrap();
    let paths = RolloutPaths {
        lock_dir,
        active_dir,
        protected: false,
    };
    let intent = Intent {
        schema_version: omafaze_disk::transaction::tuple_repository::RECOVERY_INTENT_SCHEMA_VERSION,
        nv_index: INDEX,
        nv_auth_policy: [0x11; 32],
        predecessor: [0x22; 32],
        nonce: [0x33; 32],
        manifest: [0x44; 32],
        previous_boot_tuple: UkiTuple {
            values: [[0x55; 32]; 4],
        },
        candidate_tuple: UkiTuple {
            values: [[0x66; 32]; 4],
        },
        publication_boot: [0x77; 16],
        root: RootBinding {
            uuid: [0x88; 16],
            slot: 1,
            header_sha256: [0x99; 32],
        },
    };
    let intent_raw = serde_json::to_vec(&intent).unwrap();
    let intent_sha: Hash = Sha256::digest(&intent_raw).into();
    fs::write(paths.active_dir.join("intent.json"), &intent_raw).unwrap();
    fs::write(
        paths.active_dir.join("phase.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "intent_sha256": intent_sha.to_vec(),
            "phase": "prepared",
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(
        !active_allows_recovery_reconcile_protected(&paths, (intent_sha, intent.manifest)).unwrap(),
        "production-issuer build must refuse recovery reconciliation"
    );
}
