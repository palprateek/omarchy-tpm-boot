#![cfg(feature = "tss-esapi")]

use anyhow::{Result, ensure};
use omafaze_disk::{
    boot::approval::{Approval, RootBinding, detached_approval_digest},
    platform::linux::current_boot_id,
    policy::{
        Hash,
        tuple::{
            AnchorPolicy, EARLY_UNLOCK_CLOSED_EVENT, Sha256Name, UkiTuple, approval_message,
            approved_policy, extended_anchor, nv_extend_cphash, write_approved_policy,
            writer_grant_tbs,
        },
    },
    tpm::{
        anchor::{Anchor, AnchorDefinition},
        native::{
            NativeTpm, UKI_PCR_SLOTS,
            writer::{
                AnchorExtendRequest, ExtendOutcome, StreamGrantAuthority, WriterGrant,
                WriterGrantAuthority, WriterGrantRequest,
            },
        },
    },
    transaction::{
        tuple_repository::{
            FilesystemCandidatePublisher, Intent, RolloutAuthorities, RolloutPaths,
            RolloutStepOutcome, StagedRolloutInputs, clear_completed_rollout,
            execute_active_rollout, stage_rollout,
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
    constants::{CommandCode, SessionType},
    handles::{NvIndexTpmHandle, ObjectHandle, PcrHandle, SessionHandle, TpmHandle},
    interface_types::{
        ArithmeticComparison,
        algorithm::HashingAlgorithm,
        key_bits::RsaKeyBits,
        reserved_handles::{Hierarchy, NvAuth},
        session_handles::{AuthSession, PolicySession},
    },
    structures::{
        Digest, DigestList, DigestValues, MaxNvBuffer, Nonce, PcrSelectionListBuilder, Public,
        PublicBuilder, PublicKeyRsa, PublicRsaParametersBuilder, RsaExponent, RsaScheme,
        RsaSignature, Signature, SymmetricDefinition,
    },
    traits::Marshall,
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
    _dir: TempDir,
    sock: PathBuf,
    child: Child,
}

impl SwtpmHarness {
    fn start() -> Option<Self> {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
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
            _dir: dir,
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

impl Drop for SwtpmHarness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct RsaAuthority {
    _dir: TempDir,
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
            _dir: dir,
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
                write_policy_signature: sig1.clone(),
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
                write_policy_signature: sig1.clone(),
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
                write_policy_signature: sig1,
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
                write_policy_signature: sig2,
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
                write_policy_signature: bad_write_sig,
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
                write_policy_signature: stale_sig,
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
                write_policy_signature: valid_sig.clone(),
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
                write_policy_signature: valid_sig.clone(),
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
    let candidate_tuple = UkiTuple {
        values: [[0x42; 32], old_tuple.values[1], [0x43; 32], [0; 32]],
    };
    let candidate_uki = b"signed-candidate-uki-bytes".to_vec();
    let manifest: Hash = Sha256::digest(&candidate_uki).into();
    let nonce = [0x77; 32];
    let boot_hex: String = current_boot_id()
        .unwrap()
        .chars()
        .filter(|&c| c != '-')
        .collect();
    let mut pub_boot = [0u8; 16];
    hex::decode_to_slice(&boot_hex, &mut pub_boot).unwrap();
    let root = RootBinding {
        uuid: [0x12; 16],
        slot: 1,
        header_sha256: [0x34; 32],
    };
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
    let unseal_ref = [0x99; 32];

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
            &StagedRolloutInputs {
                intent: &intent,
                authorities: &authorities,
                approval_signer_pub: &sized_approval_pub,
                writer_signer_pub: &sized_writer_pub,
                candidate_uki: &candidate_uki,
                transition_approval_json: &tr_json,
                transition_metadata_sig: &tr_meta,
                transition_policy_sig: &tr_pol,
                transition_write_sig: &bad_tr_write,
                final_approval_json: &fn_json,
                final_metadata_sig: &fn_meta,
                final_policy_sig: &fn_pol,
                final_write_sig: &fn_write,
            },
        )
        .is_err()
    );
    let entries: Vec<_> = fs::read_dir(&active_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec![".omafaze-transaction.lock".to_owned()]);

    // Valid staging succeeds cleanly.
    stage_rollout(
        &paths,
        &mut tpm,
        &StagedRolloutInputs {
            intent: &intent,
            authorities: &authorities,
            approval_signer_pub: &sized_approval_pub,
            writer_signer_pub: &sized_writer_pub,
            candidate_uki: &candidate_uki,
            transition_approval_json: &tr_json,
            transition_metadata_sig: &tr_meta,
            transition_policy_sig: &tr_pol,
            transition_write_sig: &tr_write,
            final_approval_json: &fn_json,
            final_metadata_sig: &fn_meta,
            final_policy_sig: &fn_pol,
            final_write_sig: &fn_write,
        },
    )
    .unwrap();

    // Open unlock phase blocks transition execution without extending TPM.
    let mut grant_signer = TestGrantSigner::new(&writer);
    let esp_uki = esp_dir.join("EFI/Linux/guest.efi");
    let esp_approval = esp_dir.join("approval");
    let mut publisher = FilesystemCandidatePublisher::new(&esp_uki, &esp_approval);
    assert!(
        execute_active_rollout(
            &paths,
            &mut tpm,
            &mut grant_signer,
            &mut publisher,
            Some(30)
        )
        .is_err()
    );
    assert_eq!(tpm.read_rollout_anchor(&definition).unwrap(), anchor0);
    assert!(!esp_uki.exists());

    // Close unlock phase -> executes transition, publishes candidate + approval, stops at AwaitingCandidateBoot.
    extend_pcr(&mut ctx, PcrHandle::Pcr11, EARLY_UNLOCK_CLOSED_EVENT);
    assert_eq!(
        execute_active_rollout(
            &paths,
            &mut tpm,
            &mut grant_signer,
            &mut publisher,
            Some(30)
        )
        .unwrap(),
        RolloutStepOutcome::AwaitingCandidateBoot
    );
    assert_eq!(
        tpm.read_rollout_anchor(&definition).unwrap().value,
        transition_anchor
    );
    assert_eq!(fs::read(&esp_uki).unwrap(), candidate_uki);
    assert_eq!(
        fs::read(esp_approval.join("approval.json")).unwrap(),
        tr_json
    );
    // Re-running on same publication_boot stays at AwaitingCandidateBoot and never finalizes.
    assert_eq!(
        execute_active_rollout(
            &paths,
            &mut tpm,
            &mut grant_signer,
            &mut publisher,
            Some(30)
        )
        .unwrap(),
        RolloutStepOutcome::AwaitingCandidateBoot
    );
    // Incomplete rollout cannot be cleared.
    assert!(clear_completed_rollout(&paths, &mut tpm).is_err());

    // Simulate a crash after Transition NV_Extend but before ESP publication / AwaitingBoot journal update:
    // reset phase.json to transition_intent, remove ESP files, and verify reconciliation finishes
    // publication & journal without re-extending TPM.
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
    fs::remove_file(&esp_uki).unwrap();
    fs::remove_file(esp_approval.join("approval.json")).unwrap();
    let count_before = grant_signer.captured_grants.len();
    assert_eq!(
        execute_active_rollout(
            &paths,
            &mut tpm,
            &mut grant_signer,
            &mut publisher,
            Some(30)
        )
        .unwrap(),
        RolloutStepOutcome::AwaitingCandidateBoot
    );
    assert_eq!(grant_signer.captured_grants.len(), count_before);
    assert_eq!(fs::read(&esp_uki).unwrap(), candidate_uki);
    assert_eq!(
        fs::read(esp_approval.join("approval.json")).unwrap(),
        tr_json
    );
    let _ = detached_approval_digest(&tr_json);
}
