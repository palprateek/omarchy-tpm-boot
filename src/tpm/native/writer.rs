//! Close-gated TPM rollback-anchor writer.
//!
//! Enforces `PolicyPCR` on the verified closed unlock tuple, `PolicyNV` on the
//! exact predecessor anchor, `PolicyCpHash` on the exact `TPM2_NV_Extend`
//! command, `PolicyAuthorize` on the staged write approval, and a fresh
//! `nonceTPM`-bound `PolicySigned` grant from an isolated writer authority.

use super::{NativeTpm, UKI_PCR_SLOTS, cleanup, parse_canonical_signature, tuple_pcr_digest};
use crate::{
    policy::{
        Hash,
        tuple::{
            AnchorPolicy, Sha256Name, UkiTuple, approval_message, extended_anchor,
            nv_extend_cphash, nv_undefine_space_special_cphash, write_approved_policy,
        },
    },
    tpm::anchor::{
        ACTIVE_ATTRIBUTES, ANCHOR_BYTES, Anchor, AnchorDefinition, UNWRITTEN_ATTRIBUTES,
    },
    transaction::storage::Storage,
};
use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Read, Write},
    sync::Mutex,
    time::{Duration, Instant},
};
use tss_esapi::{
    Context,
    attributes::NvIndexAttributes,
    constants::{CommandCode, NvIndexType, SessionType},
    handles::{NvIndexTpmHandle, ObjectHandle, SessionHandle, TpmHandle},
    interface_types::{
        ArithmeticComparison,
        algorithm::HashingAlgorithm,
        reserved_handles::{Hierarchy, NvAuth, Provision},
        session_handles::{AuthSession, PolicySession},
    },
    structures::{
        Digest, DigestList, MaxNvBuffer, Nonce, NvPublic, PcrSelectionListBuilder, Public,
        Signature, SymmetricDefinition,
    },
};

const MAX_GRANT_WIRE_BYTES: usize = 16 * 1024;
const MIN_GRANT_TTL_SECS: i32 = 1;
const MAX_GRANT_TTL_SECS: i32 = 300;
const DEFAULT_GRANT_TTL_SECS: i32 = 30;
const DEFAULT_GRANT_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriterGrantRequest {
    pub schema_version: u32,
    pub phase: String,
    pub nv_index: u32,
    pub anchor_name: Sha256Name,
    pub predecessor: Hash,
    pub commitment: Hash,
    pub closed_tuple: UkiTuple,
    pub nonce_tpm: Vec<u8>,
    pub cp_hash: Option<Hash>,
    pub grant_ref: Hash,
    pub expiration_secs: i32,
}

#[derive(Debug, Clone)]
pub struct WriterGrant {
    pub expiration_secs: i32,
    pub signature: Signature,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum WriterGrantWire {
    Error {
        schema_version: u32,
        error: String,
    },
    Grant {
        schema_version: u32,
        expiration_secs: i32,
        nonce_tpm: Vec<u8>,
        signature_bytes: Vec<u8>,
    },
}

pub trait WriterGrantAuthority {
    fn issue_grant(&mut self, request: &WriterGrantRequest) -> Result<WriterGrant>;
}

/// Line-delimited JSON transport to an isolated writer authority (for example,
/// a privilege-separated Unix socket or a virtio-serial port).
pub struct StreamGrantAuthority<S: Read + Write> {
    stream: BufReader<S>,
    timeout: Duration,
    poisoned: bool,
}

impl<S: Read + Write> StreamGrantAuthority<S> {
    pub fn new(stream: S) -> Self {
        Self::with_timeout(stream, DEFAULT_GRANT_EXCHANGE_TIMEOUT)
    }

    pub fn with_timeout(stream: S, timeout: Duration) -> Self {
        Self {
            stream: BufReader::new(stream),
            timeout,
            poisoned: false,
        }
    }

    pub fn issue_grant_with_deadline(
        &mut self,
        request: &WriterGrantRequest,
        deadline: Instant,
    ) -> Result<WriterGrant> {
        ensure!(
            !self.poisoned,
            "Writer grant stream was poisoned by an earlier framing or transport error"
        );
        ensure!(
            request.nonce_tpm.len() == 32,
            "Writer grant request requires a 32-byte SHA-256 nonceTPM"
        );
        ensure!(
            (MIN_GRANT_TTL_SECS..=MAX_GRANT_TTL_SECS).contains(&request.expiration_secs),
            "Writer grant request TTL is outside allowed bounds ({MIN_GRANT_TTL_SECS}..={MAX_GRANT_TTL_SECS}s)"
        );

        let mut line = serde_json::to_string(request)?;
        line.push('\n');
        ensure!(
            line.len() <= MAX_GRANT_WIRE_BYTES,
            "Oversized writer grant request"
        );

        let result: Result<WriterGrant> = (|| {
            write_all_with_deadline(self.stream.get_mut(), line.as_bytes(), deadline)?;
            let response =
                read_line_with_deadline(&mut self.stream, MAX_GRANT_WIRE_BYTES, deadline)?;

            let wire: WriterGrantWire = serde_json::from_slice(&response)?;
            match wire {
                WriterGrantWire::Error {
                    schema_version,
                    error,
                } => {
                    ensure!(schema_version == 1, "Unsupported writer grant version");
                    anyhow::bail!("Writer authority rejected grant: {error}");
                }
                WriterGrantWire::Grant {
                    schema_version,
                    expiration_secs,
                    nonce_tpm,
                    signature_bytes,
                } => {
                    ensure!(schema_version == 1, "Unsupported writer grant version");
                    ensure!(
                        nonce_tpm == request.nonce_tpm,
                        "Writer authority response nonceTPM does not match request"
                    );
                    ensure!(
                        (MIN_GRANT_TTL_SECS..=request.expiration_secs).contains(&expiration_secs),
                        "Writer authority returned invalid or over-long grant expiration"
                    );
                    Ok(WriterGrant {
                        expiration_secs,
                        signature: parse_canonical_signature(&signature_bytes)?,
                    })
                }
            }
        })();

        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}

fn write_all_with_deadline(
    writer: &mut impl Write,
    mut buf: &[u8],
    deadline: Instant,
) -> Result<()> {
    while !buf.is_empty() {
        ensure!(Instant::now() < deadline, "Writer grant request timed out");
        match writer.write(buf) {
            Ok(0) => anyhow::bail!("Writer grant authority closed connection during write"),
            Ok(n) => buf = &buf[n..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(err.into()),
        }
    }
    writer.flush()?;
    Ok(())
}

fn read_line_with_deadline<R: Read>(
    reader: &mut BufReader<R>,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut response = Vec::new();
    loop {
        ensure!(Instant::now() < deadline, "Writer grant response timed out");
        match reader.fill_buf() {
            Ok([]) => anyhow::bail!("Writer grant authority closed connection"),
            Ok(avail) => {
                let take = avail.len().min(limit + 1 - response.len());
                if let Some(pos) = avail[..take].iter().position(|&b| b == b'\n') {
                    let count = pos + 1;
                    response.extend_from_slice(&avail[..count]);
                    reader.consume(count);
                    ensure!(response.len() <= limit, "Oversized writer grant response");
                    return Ok(response);
                }
                response.extend_from_slice(&avail[..take]);
                reader.consume(take);
                ensure!(
                    response.len() <= limit,
                    "Oversized or unterminated writer grant response"
                );
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(err.into()),
        }
    }
}

impl<S: Read + Write> WriterGrantAuthority for StreamGrantAuthority<S> {
    fn issue_grant(&mut self, request: &WriterGrantRequest) -> Result<WriterGrant> {
        let deadline = Instant::now() + self.timeout;
        self.issue_grant_with_deadline(request, deadline)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum AnchorLedgerState {
    Idle {
        live_value: Hash,
    },
    InFlight {
        predecessor: Hash,
        commitment: Hash,
        phase: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedAnchorEntry {
    nv_index: u32,
    anchor_name: Sha256Name,
    state: AnchorLedgerState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedGrantLedger {
    schema_version: u32,
    entries: Vec<PersistedAnchorEntry>,
}

const GRANT_LEDGER_FILE: &str = "grant-ledger.json";
const MAX_GRANT_LEDGER_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconciledLedgerOutcome {
    Unchanged,
    Committed,
    Uncommitted,
}

/// Per-`(nv_index, anchor_name)` grant serialization ledger ensuring at most one
/// live/unreconciled mutation across competing writers until live NV state is observed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SerializedGrantLedger {
    anchors: BTreeMap<(u32, [u8; 34]), AnchorLedgerState>,
}

impl SerializedGrantLedger {
    pub fn load_from_storage(storage: &Storage) -> Result<Self> {
        ensure!(
            !storage.has_pending_publication(GRANT_LEDGER_FILE, MAX_GRANT_LEDGER_BYTES)?,
            "Writer grant ledger publication was interrupted; require explicit recovery"
        );
        let raw = storage
            .read_with_limit(GRANT_LEDGER_FILE, MAX_GRANT_LEDGER_BYTES)?
            .context("Writer grant ledger is missing; require explicit enrollment or recovery")?;
        let parsed: PersistedGrantLedger = serde_json::from_slice(&raw)?;
        ensure!(
            parsed.schema_version == 1,
            "Unsupported writer grant ledger schema version"
        );
        let mut ledger = Self::default();
        for entry in parsed.entries {
            let key = (entry.nv_index, entry.anchor_name.bytes());
            ensure!(
                !ledger.anchors.contains_key(&key),
                "Duplicate anchor record in persisted grant ledger"
            );
            ledger.anchors.insert(key, entry.state);
        }
        Ok(ledger)
    }

    pub fn persist_to_storage(&self, storage: &Storage) -> Result<()> {
        let mut entries = Vec::with_capacity(self.anchors.len());
        for (&(nv_index, raw_name), state) in &self.anchors {
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&raw_name[2..]);
            entries.push(PersistedAnchorEntry {
                nv_index,
                anchor_name: Sha256Name::from_digest(digest),
                state: state.clone(),
            });
        }
        let encoded = serde_json::to_vec(&PersistedGrantLedger {
            schema_version: 1,
            entries,
        })?;
        ensure!(
            encoded.len() <= MAX_GRANT_LEDGER_BYTES,
            "Serialized grant ledger exceeds metadata limit"
        );
        storage.publish(GRANT_LEDGER_FILE, &encoded)?;
        Ok(())
    }

    pub fn register_anchor(
        &mut self,
        nv_index: u32,
        anchor_name: Sha256Name,
        live_value: Hash,
    ) -> Result<()> {
        let key = (nv_index, anchor_name.bytes());
        ensure!(
            !self.anchors.contains_key(&key),
            "Rollback anchor is already registered in grant ledger"
        );
        self.anchors
            .insert(key, AnchorLedgerState::Idle { live_value });
        Ok(())
    }

    pub fn live_anchor(&self, nv_index: u32, anchor_name: Sha256Name) -> Option<Hash> {
        match self.anchors.get(&(nv_index, anchor_name.bytes())) {
            Some(AnchorLedgerState::Idle { live_value }) => Some(*live_value),
            _ => None,
        }
    }

    pub fn begin_grant(&mut self, request: &WriterGrantRequest) -> Result<()> {
        ensure!(
            request.schema_version == 1,
            "Unsupported writer grant request schema version"
        );
        ensure!(
            matches!(request.phase.as_str(), "transition" | "finalization"),
            "Unsupported rollout phase in grant ledger: {}",
            request.phase
        );
        ensure!(
            request.nonce_tpm.len() == 32,
            "Grant ledger requires a 32-byte SHA-256 nonceTPM"
        );
        ensure!(
            (MIN_GRANT_TTL_SECS..=MAX_GRANT_TTL_SECS).contains(&request.expiration_secs),
            "Grant ledger request TTL is outside allowed bounds"
        );
        ensure!(
            request.cp_hash == Some(nv_extend_cphash(request.anchor_name, request.commitment)),
            "Grant ledger requires exact NV_Extend cpHash matching anchor_name and commitment"
        );
        let key = (request.nv_index, request.anchor_name.bytes());
        let state = self
            .anchors
            .get_mut(&key)
            .context("Unknown rollback anchor in writer grant ledger")?;
        match state {
            AnchorLedgerState::InFlight { .. } => {
                anyhow::bail!(
                    "An unreconciled writer grant is already in flight for this rollback anchor"
                )
            }
            AnchorLedgerState::Idle { live_value } => {
                ensure!(
                    *live_value == request.predecessor,
                    "Writer grant predecessor does not match ledger live anchor"
                );
                *state = AnchorLedgerState::InFlight {
                    predecessor: request.predecessor,
                    commitment: request.commitment,
                    phase: request.phase.clone(),
                };
                Ok(())
            }
        }
    }

    pub fn reconcile_live_anchor(
        &mut self,
        nv_index: u32,
        anchor_name: Sha256Name,
        observed_live_value: Hash,
    ) -> Result<ReconciledLedgerOutcome> {
        let key = (nv_index, anchor_name.bytes());
        let state = self
            .anchors
            .get_mut(&key)
            .context("Unknown rollback anchor in writer grant ledger")?;
        match state {
            AnchorLedgerState::Idle { live_value } => {
                ensure!(
                    *live_value == observed_live_value,
                    "Live rollback anchor changed outside serialized writer ledger"
                );
                Ok(ReconciledLedgerOutcome::Unchanged)
            }
            AnchorLedgerState::InFlight {
                predecessor,
                commitment,
                ..
            } => {
                let expected = extended_anchor(*predecessor, *commitment);
                if observed_live_value == expected {
                    *state = AnchorLedgerState::Idle {
                        live_value: expected,
                    };
                    Ok(ReconciledLedgerOutcome::Committed)
                } else if observed_live_value == *predecessor {
                    // The TPM session that received the grant may still be
                    // usable. Observing the predecessor cannot retire it.
                    Ok(ReconciledLedgerOutcome::Uncommitted)
                } else {
                    anyhow::bail!(
                        "Observed live rollback anchor matches neither predecessor nor in-flight successor"
                    )
                }
            }
        }
    }
}

/// Thread-safe serialized writer grant authority wrapping an inner signer and
/// maintaining consistent `ledger -> inner` lock ordering.
pub struct SerializedGrantAuthority<A: WriterGrantAuthority> {
    ledger: Mutex<SerializedGrantLedger>,
    inner: Mutex<A>,
    storage: Option<Mutex<Storage>>,
}

impl<A: WriterGrantAuthority> SerializedGrantAuthority<A> {
    pub fn new(ledger: SerializedGrantLedger, inner: A) -> Self {
        Self {
            ledger: Mutex::new(ledger),
            inner: Mutex::new(inner),
            storage: None,
        }
    }

    /// Open an already-enrolled issuer ledger and hold its protected lock for
    /// the lifetime of the service. Provisioning is a separate operation.
    pub fn open_protected(directory: &std::path::Path, inner: A) -> Result<Self> {
        let storage = Storage::acquire_protected(directory)?;
        let mut authority = Self::new(SerializedGrantLedger::load_from_storage(&storage)?, inner);
        authority.storage = Some(Mutex::new(storage));
        Ok(authority)
    }

    pub fn reconcile_from_tpm(
        &self,
        definition: &AnchorDefinition,
        tpm: &mut NativeTpm,
    ) -> Result<ReconciledLedgerOutcome> {
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("Grant ledger lock poisoned"))?;
        let _inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Inner writer authority lock poisoned"))?;
        let anchor_name = definition.active_name()?;
        let observed = tpm.read_rollout_anchor(definition)?;
        ensure!(
            observed.name == anchor_name,
            "TPM anchor Name mismatch during grant ledger reconciliation"
        );
        let mut next = ledger.clone();
        let outcome = next.reconcile_live_anchor(definition.index, anchor_name, observed.value)?;
        if outcome == ReconciledLedgerOutcome::Committed {
            self.persist(&next)?;
            *ledger = next;
        }
        Ok(outcome)
    }

    pub fn issue_grant_shared(&self, request: &WriterGrantRequest) -> Result<WriterGrant> {
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("Grant ledger lock poisoned"))?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Inner writer authority lock poisoned"))?;
        ledger.begin_grant(request)?;
        self.persist(&ledger)?;
        drop(ledger);
        inner.issue_grant(request)
    }

    // Called under the ledger lock so a persisted state cannot be reordered
    // with issuance or reconciliation.
    fn persist(&self, ledger: &SerializedGrantLedger) -> Result<()> {
        if let Some(storage) = &self.storage {
            let storage = storage
                .lock()
                .map_err(|_| anyhow::anyhow!("Grant ledger storage lock poisoned"))?;
            ledger.persist_to_storage(&storage)?;
        }
        Ok(())
    }
}

impl<A: WriterGrantAuthority> WriterGrantAuthority for SerializedGrantAuthority<A> {
    fn issue_grant(&mut self, request: &WriterGrantRequest) -> Result<WriterGrant> {
        self.issue_grant_shared(request)
    }
}

pub struct AnchorExtendRequest<'a> {
    pub definition: AnchorDefinition,
    pub anchor_policy: AnchorPolicy,
    pub writer_signer: &'a Public,
    pub closed_tuple: UkiTuple,
    pub predecessor: Hash,
    pub commitment: Hash,
    pub write_policy_signature: Signature,
    pub phase: &'a str,
    pub grant_ttl_secs: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtendOutcome {
    Extended(Anchor),
    AlreadyCommitted(Anchor),
}

fn branch_digest_list(anchor_policy: &AnchorPolicy) -> Result<DigestList> {
    let mut list = DigestList::new();
    for branch in anchor_policy.branches() {
        list.add(Digest::from_bytes(&branch)?)?;
    }
    Ok(list)
}

fn load_verified_signer(
    ctx: &mut Context,
    signer: &Public,
    expected_name: Sha256Name,
) -> Result<tss_esapi::handles::KeyHandle> {
    let handle = ctx
        .execute_without_session(|ctx| ctx.load_external(None, signer.clone(), Hierarchy::Owner))?;
    match ctx.tr_get_name(handle.into()) {
        Ok(name) if name.value() == expected_name.bytes() => Ok(handle),
        Ok(_) => {
            let _ = ctx.flush_context(ObjectHandle::from(handle));
            anyhow::bail!("Unexpected signer key identity")
        }
        Err(error) => {
            let _ = ctx.flush_context(ObjectHandle::from(handle));
            Err(error.into())
        }
    }
}

fn expiration_duration(expiration_secs: i32, max_secs: i32) -> Result<Duration> {
    ensure!(
        (MIN_GRANT_TTL_SECS..=max_secs).contains(&expiration_secs)
            && max_secs <= MAX_GRANT_TTL_SECS,
        "PolicySigned grant expiration must be within {MIN_GRANT_TTL_SECS}..={max_secs} seconds"
    );
    Ok(Duration::from_secs(expiration_secs as u64))
}

fn session_nonce_sha256(ctx: &mut Context, session: AuthSession) -> Result<Nonce> {
    let nonce = ctx.tr_sess_get_nonce_tpm(session)?;
    ensure!(
        nonce.as_ref().len() == 32,
        "TPM policy session did not supply a 32-byte nonceTPM"
    );
    Ok(nonce)
}

impl NativeTpm {
    /// Provision an uninitialized extend-only rollback index under the Platform
    /// hierarchy with `POLICY_WRITE`, `EXTEND`, `POLICY_DELETE`, `AUTH_READ`,
    /// and `PLATFORM_CREATE`. Only for isolated test or explicit provisioning.
    pub fn define_rollout_anchor(
        &mut self,
        index: u32,
        anchor_policy: &AnchorPolicy,
    ) -> Result<AnchorDefinition> {
        anchor_policy.validate()?;
        ensure!(
            (0x0100_0000..=0x01ff_ffff).contains(&index),
            "Invalid rollback NV index"
        );
        let authorization_policy = anchor_policy.authorization_policy();
        let definition = AnchorDefinition {
            index,
            authorization_policy,
        };
        let attrs = NvIndexAttributes::builder()
            .with_policy_write(true)
            .with_nv_index_type(NvIndexType::Extend)
            .with_policy_delete(true)
            .with_auth_read(true)
            .with_platform_create(true)
            .build()?;
        ensure!(
            attrs.0 == UNWRITTEN_ATTRIBUTES,
            "Unexpected NV index attribute layout"
        );
        let public = NvPublic::builder()
            .with_nv_index(NvIndexTpmHandle::new(index)?)
            .with_index_name_algorithm(HashingAlgorithm::Sha256)
            .with_index_attributes(attrs)
            .with_index_auth_policy(Digest::from_bytes(&authorization_policy)?)
            .with_data_area_size(usize::from(ANCHOR_BYTES))
            .build()?;
        let handle = self.context.execute_with_nullauth_session(|ctx| {
            ctx.nv_define_space(Provision::Platform, None, public)
        })?;
        self.context.tr_close(&mut ObjectHandle::from(handle))?;
        Ok(definition)
    }

    /// Perform the one-shot genesis extension (`PolicyNvWritten(false)`). Once
    /// executed, the TPM permanently sets `WRITTEN=1` and this branch cannot
    /// be used again.
    pub fn genesis_rollout_anchor(
        &mut self,
        definition: &AnchorDefinition,
        anchor_policy: &AnchorPolicy,
        writer_signer: &Public,
        commitment: Hash,
        authority: &mut impl WriterGrantAuthority,
    ) -> Result<Anchor> {
        anchor_policy.validate()?;
        ensure!(
            anchor_policy.authorization_policy() == definition.authorization_policy,
            "Anchor authorization policy does not match enrollment"
        );
        let initial_name = definition.initial_name()?;
        let active_name = definition.active_name()?;
        let branch_list = branch_digest_list(anchor_policy)?;

        self.with_nv_handle(definition.index, |ctx, nv| {
            let (public, name) = ctx.execute_without_session(|ctx| ctx.nv_read_public(nv))?;
            ensure!(
                u32::from(public.nv_index()) == definition.index
                    && public.name_algorithm() == HashingAlgorithm::Sha256
                    && public.attributes().0 == UNWRITTEN_ATTRIBUTES
                    && public.data_size() == usize::from(ANCHOR_BYTES)
                    && public.authorization_policy().as_ref() == definition.authorization_policy
                    && name.value() == initial_name.bytes(),
                "Unexpected uninitialized rollback NV definition"
            );

            let signer = load_verified_signer(ctx, writer_signer, anchor_policy.writer_signer)?;
            let result = (|| {
                let session = ctx
                    .execute_without_session(|ctx| {
                        ctx.start_auth_session(
                            None,
                            None,
                            None,
                            SessionType::Policy,
                            SymmetricDefinition::AES_128_CFB,
                            HashingAlgorithm::Sha256,
                        )
                    })?
                    .context("TPM did not return a policy session")?;
                let result = (|| {
                    let policy = PolicySession::try_from(session)?;
                    ctx.execute_without_session(|ctx| ctx.policy_nv_written(policy, false))?;
                    let nonce_tpm = session_nonce_sha256(ctx, session)?;
                    let cp_hash = nv_extend_cphash(initial_name, commitment);
                    let grant = authority.issue_grant(&WriterGrantRequest {
                        schema_version: 1,
                        phase: "genesis".to_owned(),
                        nv_index: definition.index,
                        anchor_name: initial_name,
                        predecessor: [0; 32],
                        commitment,
                        closed_tuple: UkiTuple {
                            values: [[0; 32]; 4],
                        },
                        nonce_tpm: nonce_tpm.as_ref().to_vec(),
                        cp_hash: Some(cp_hash),
                        grant_ref: anchor_policy.genesis_ref,
                        expiration_secs: DEFAULT_GRANT_TTL_SECS,
                    })?;
                    let expiration =
                        expiration_duration(grant.expiration_secs, DEFAULT_GRANT_TTL_SECS)?;
                    ctx.execute_without_session(|ctx| {
                        ctx.policy_signed(
                            policy,
                            signer.into(),
                            nonce_tpm,
                            Digest::from_bytes(&cp_hash)?,
                            Nonce::from_bytes(&anchor_policy.genesis_ref)?,
                            Some(expiration),
                            grant.signature,
                        )
                    })?;
                    ctx.execute_without_session(|ctx| {
                        ctx.policy_command_code(policy, CommandCode::NvExtend)
                    })?;
                    ctx.execute_without_session(|ctx| ctx.policy_or(policy, branch_list.clone()))?;
                    let commit_buf = MaxNvBuffer::try_from(commitment.to_vec())?;
                    ctx.execute_with_session(Some(session), |ctx| {
                        ctx.nv_extend(NvAuth::NvIndex(nv), nv, commit_buf)
                    })?;
                    Ok(())
                })();
                cleanup(
                    result,
                    ctx.flush_context(SessionHandle::from(session).into()),
                )
            })();
            cleanup(result, ctx.flush_context(signer.into()))
        })?;

        let anchor = self.read_rollout_anchor(definition)?;
        let expected = extended_anchor([0; 32], commitment);
        ensure!(
            anchor.name == active_name && anchor.value == expected,
            "Genesis anchor value mismatch after extend"
        );
        Ok(anchor)
    }

    /// Execute a close-gated `TPM2_NV_Extend` bound to the verified closed PCR
    /// tuple, predecessor anchor value, exact `NV_Extend` `cpHash`, staged write
    /// approval (`PolicyAuthorize`), and fresh `nonceTPM`-bound writer grant.
    pub fn extend_rollout_anchor(
        &mut self,
        request: AnchorExtendRequest<'_>,
        authority: &mut impl WriterGrantAuthority,
    ) -> Result<ExtendOutcome> {
        request.anchor_policy.validate()?;
        ensure!(
            request.anchor_policy.authorization_policy() == request.definition.authorization_policy,
            "Anchor authorization policy does not match enrollment"
        );
        let active_name = request.definition.active_name()?;
        let expected_successor = extended_anchor(request.predecessor, request.commitment);

        self.verify_phase_counter_support()?;
        let before_pcrs = self.early_pcr_observation()?;
        ensure!(
            before_pcrs.tuple == request.closed_tuple,
            "Boot is outside the verified closed phase for this rollout extend"
        );

        let current_anchor = self.read_rollout_anchor(&request.definition)?;
        if current_anchor.value == expected_successor {
            return Ok(ExtendOutcome::AlreadyCommitted(current_anchor));
        }
        ensure!(
            current_anchor.value == request.predecessor,
            "Live rollback anchor does not match expected predecessor"
        );

        ensure!(
            matches!(request.phase, "transition" | "finalization"),
            "Invalid runtime rollout extend phase"
        );
        let ttl_secs = request.grant_ttl_secs.unwrap_or(DEFAULT_GRANT_TTL_SECS);
        ensure!(
            (MIN_GRANT_TTL_SECS..=MAX_GRANT_TTL_SECS).contains(&ttl_secs),
            "Writer grant TTL must be within {MIN_GRANT_TTL_SECS}..={MAX_GRANT_TTL_SECS} seconds"
        );

        let cp_hash = nv_extend_cphash(active_name, request.commitment);
        let approved = write_approved_policy(
            request.closed_tuple,
            active_name,
            request.predecessor,
            request.commitment,
        );
        let message = approval_message(approved, request.anchor_policy.write_policy_ref);
        let pcr_digest = tuple_pcr_digest(request.closed_tuple)?;
        let branch_list = branch_digest_list(&request.anchor_policy)?;

        self.with_nv_handle(request.definition.index, |ctx, nv| {
            let signer = load_verified_signer(
                ctx,
                request.writer_signer,
                request.anchor_policy.writer_signer,
            )?;
            let result = (|| {
                let signer_name = ctx.tr_get_name(signer.into())?;
                let ticket = ctx.execute_without_session(|ctx| {
                    ctx.verify_signature(
                        signer,
                        Digest::from_bytes(&message)?,
                        request.write_policy_signature,
                    )
                })?;

                let session = ctx
                    .execute_without_session(|ctx| {
                        ctx.start_auth_session(
                            None,
                            None,
                            None,
                            SessionType::Policy,
                            SymmetricDefinition::AES_128_CFB,
                            HashingAlgorithm::Sha256,
                        )
                    })?
                    .context("TPM did not return a policy session")?;

                let result = (|| {
                    let policy = PolicySession::try_from(session)?;
                    let selection = PcrSelectionListBuilder::new()
                        .with_selection(HashingAlgorithm::Sha256, &UKI_PCR_SLOTS)
                        .build()?;
                    ctx.execute_without_session(|ctx| {
                        ctx.policy_pcr(policy, pcr_digest, selection)
                    })?;
                    ctx.execute_with_nullauth_session(|ctx| {
                        ctx.policy_nv(
                            policy,
                            NvAuth::NvIndex(nv),
                            nv,
                            Digest::from_bytes(&request.predecessor)?,
                            0,
                            ArithmeticComparison::Eq,
                        )
                    })?;
                    ctx.execute_without_session(|ctx| {
                        ctx.policy_cp_hash(policy, Digest::from_bytes(&cp_hash)?)
                    })?;
                    ctx.execute_without_session(|ctx| {
                        ctx.policy_authorize(
                            policy,
                            Digest::from_bytes(&approved)?,
                            Nonce::from_bytes(&request.anchor_policy.write_policy_ref)?,
                            &signer_name,
                            ticket,
                        )
                    })?;
                    let nonce_tpm = session_nonce_sha256(ctx, session)?;
                    crate::transaction::tuple_repository::rollout_fault_point("before-grant");
                    let grant = authority.issue_grant(&WriterGrantRequest {
                        schema_version: 1,
                        phase: request.phase.to_owned(),
                        nv_index: request.definition.index,
                        anchor_name: active_name,
                        predecessor: request.predecessor,
                        commitment: request.commitment,
                        closed_tuple: request.closed_tuple,
                        nonce_tpm: nonce_tpm.as_ref().to_vec(),
                        cp_hash: Some(cp_hash),
                        grant_ref: request.anchor_policy.grant_ref,
                        expiration_secs: ttl_secs,
                    })?;
                    crate::transaction::tuple_repository::rollout_fault_point("after-grant");
                    let expiration = expiration_duration(grant.expiration_secs, ttl_secs)?;
                    ctx.execute_without_session(|ctx| {
                        ctx.policy_signed(
                            policy,
                            signer.into(),
                            nonce_tpm,
                            Digest::from_bytes(&cp_hash)?,
                            Nonce::from_bytes(&request.anchor_policy.grant_ref)?,
                            Some(expiration),
                            grant.signature,
                        )
                    })?;
                    ctx.execute_without_session(|ctx| {
                        ctx.policy_command_code(policy, CommandCode::NvExtend)
                    })?;
                    ctx.execute_without_session(|ctx| ctx.policy_or(policy, branch_list))?;
                    let commit_buf = MaxNvBuffer::try_from(request.commitment.to_vec())?;
                    crate::transaction::tuple_repository::rollout_fault_point("before-nv-submit");
                    ctx.execute_with_session(Some(session), |ctx| {
                        ctx.nv_extend(NvAuth::NvIndex(nv), nv, commit_buf)
                    })?;
                    crate::transaction::tuple_repository::rollout_fault_point("after-nv-response");
                    Ok(())
                })();
                cleanup(
                    result,
                    ctx.flush_context(SessionHandle::from(session).into()),
                )
            })();
            cleanup(result, ctx.flush_context(signer.into()))
        })?;

        let after_pcrs = self.early_pcr_observation()?;
        ensure!(
            after_pcrs == before_pcrs,
            "PCR phase changed during anchor extension"
        );
        let post_anchor = self.read_rollout_anchor(&request.definition)?;
        ensure!(
            post_anchor.value == expected_successor,
            "Post-extend rollback anchor value mismatch"
        );
        Ok(ExtendOutcome::Extended(post_anchor))
    }

    /// Exercise the separate offline deletion branch (`NV_UndefineSpaceSpecial`)
    /// under Platform authorization. Not exposed to normal runtime paths.
    pub fn delete_rollout_anchor(
        &mut self,
        definition: &AnchorDefinition,
        anchor_policy: &AnchorPolicy,
        delete_signer: &Public,
        authority: &mut impl WriterGrantAuthority,
    ) -> Result<()> {
        anchor_policy.validate()?;
        ensure!(
            anchor_policy.authorization_policy() == definition.authorization_policy,
            "Anchor authorization policy does not match enrollment"
        );
        let branch_list = branch_digest_list(anchor_policy)?;

        let mut object = self.context.execute_without_session(|ctx| {
            ctx.tr_from_tpm_public(TpmHandle::NvIndex(NvIndexTpmHandle::new(definition.index)?))
        })?;
        let mut undefine_succeeded = false;
        let result = (|| {
            let ctx = &mut self.context;
            let nv = object.into();
            let (public, name) = ctx.execute_without_session(|ctx| ctx.nv_read_public(nv))?;
            let initial_name = definition.initial_name()?;
            let active_name = definition.active_name()?;
            ensure!(
                u32::from(public.nv_index()) == definition.index
                    && public.name_algorithm() == HashingAlgorithm::Sha256
                    && (public.attributes().0 == UNWRITTEN_ATTRIBUTES
                        || public.attributes().0 == ACTIVE_ATTRIBUTES)
                    && public.data_size() == usize::from(ANCHOR_BYTES)
                    && public.authorization_policy().as_ref() == definition.authorization_policy
                    && (name.value() == initial_name.bytes()
                        || name.value() == active_name.bytes()),
                "Unexpected rollback NV definition"
            );
            let mut anchor_digest = [0u8; 32];
            anchor_digest.copy_from_slice(&name.value()[2..]);
            let anchor_name = Sha256Name::from_digest(anchor_digest);
            let cp_hash = nv_undefine_space_special_cphash(anchor_name);
            let signer = load_verified_signer(ctx, delete_signer, anchor_policy.delete_signer)?;
            let result = (|| {
                let session = ctx
                    .execute_without_session(|ctx| {
                        ctx.start_auth_session(
                            None,
                            None,
                            None,
                            SessionType::Policy,
                            SymmetricDefinition::AES_128_CFB,
                            HashingAlgorithm::Sha256,
                        )
                    })?
                    .context("TPM did not return a policy session")?;
                let result = (|| {
                    let policy = PolicySession::try_from(session)?;
                    let nonce_tpm = session_nonce_sha256(ctx, session)?;
                    let grant = authority.issue_grant(&WriterGrantRequest {
                        schema_version: 1,
                        phase: "delete".to_owned(),
                        nv_index: definition.index,
                        anchor_name,
                        predecessor: [0; 32],
                        commitment: [0; 32],
                        closed_tuple: UkiTuple {
                            values: [[0; 32]; 4],
                        },
                        nonce_tpm: nonce_tpm.as_ref().to_vec(),
                        cp_hash: Some(cp_hash),
                        grant_ref: anchor_policy.delete_ref,
                        expiration_secs: DEFAULT_GRANT_TTL_SECS,
                    })?;
                    let expiration =
                        expiration_duration(grant.expiration_secs, DEFAULT_GRANT_TTL_SECS)?;
                    ctx.execute_without_session(|ctx| {
                        ctx.policy_signed(
                            policy,
                            signer.into(),
                            nonce_tpm,
                            Digest::from_bytes(&cp_hash)?,
                            Nonce::from_bytes(&anchor_policy.delete_ref)?,
                            Some(expiration),
                            grant.signature,
                        )
                    })?;
                    ctx.execute_without_session(|ctx| {
                        ctx.policy_command_code(policy, CommandCode::NvUndefineSpaceSpecial)
                    })?;
                    ctx.execute_without_session(|ctx| ctx.policy_or(policy, branch_list))?;
                    ctx.execute_with_sessions(
                        (Some(session), Some(AuthSession::Password), None),
                        |ctx| ctx.nv_undefine_space_special(Provision::Platform, nv),
                    )?;
                    undefine_succeeded = true;
                    Ok(())
                })();
                cleanup(
                    result,
                    ctx.flush_context(SessionHandle::from(session).into()),
                )
            })();
            cleanup(result, ctx.flush_context(signer.into()))
        })();
        if undefine_succeeded {
            result
        } else {
            cleanup(result, self.context.tr_close(&mut object))
        }
    }
}
