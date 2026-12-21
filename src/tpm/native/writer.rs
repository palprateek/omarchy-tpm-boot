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
use sha2::{Digest as _, Sha256};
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
#[serde(deny_unknown_fields)]
struct WriterGrantErrorWire {
    schema_version: u32,
    error: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WriterGrantOkWire {
    schema_version: u32,
    expiration_secs: i32,
    nonce_tpm: Vec<u8>,
    signature_bytes: Vec<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum WriterGrantWire {
    Error(WriterGrantErrorWire),
    Grant(WriterGrantOkWire),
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
                WriterGrantWire::Error(WriterGrantErrorWire {
                    schema_version,
                    error,
                }) => {
                    ensure!(schema_version == 1, "Unsupported writer grant version");
                    anyhow::bail!("Writer authority rejected grant: {error}");
                }
                WriterGrantWire::Grant(WriterGrantOkWire {
                    schema_version,
                    expiration_secs,
                    nonce_tpm,
                    signature_bytes,
                }) => {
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
        #[serde(default)]
        worker_retired: bool,
        #[serde(default)]
        witness_sequence_consumed: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedAnchorEntry {
    nv_index: u32,
    anchor_name: Sha256Name,
    state: AnchorLedgerState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_witness: Option<(u32, Sha256Name)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedGrantLedger {
    schema_version: u32,
    entries: Vec<PersistedAnchorEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    witness_tracks: Vec<WitnessTrack>,
}

const GRANT_LEDGER_FILE: &str = "grant-ledger.json";
const GRANT_LEDGER_SCHEMA_VERSION: u32 = 2;
const MAX_GRANT_LEDGER_BYTES: usize = 384 * 1024;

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
    witness_bindings: BTreeMap<(u32, [u8; 34]), (u32, Sha256Name)>,
    witnesses: FreshnessWitnessLedger,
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
            parsed.schema_version == GRANT_LEDGER_SCHEMA_VERSION,
            "Unsupported writer grant ledger schema version"
        );
        let mut ledger = Self::default();
        for entry in parsed.entries {
            let key = (entry.nv_index, entry.anchor_name.bytes());
            ensure!(
                !ledger.anchors.contains_key(&key),
                "Duplicate anchor record in persisted grant ledger"
            );
            if let Some(witness) = entry.bound_witness {
                ensure!(
                    witness.0 != entry.nv_index,
                    "Bound freshness witness NV index must differ from anchor NV index"
                );
                ledger.witness_bindings.insert(key, witness);
            }
            ledger.anchors.insert(key, entry.state);
        }
        ledger.witnesses = FreshnessWitnessLedger::from_tracks(parsed.witness_tracks)?;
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
                bound_witness: self.witness_bindings.get(&(nv_index, raw_name)).copied(),
            });
        }
        let encoded = serde_json::to_vec(&PersistedGrantLedger {
            schema_version: GRANT_LEDGER_SCHEMA_VERSION,
            entries,
            witness_tracks: self.witnesses.tracks.values().cloned().collect(),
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

    pub fn register_bound_witness(
        &mut self,
        anchor_def: &AnchorDefinition,
        witness_def: &AnchorDefinition,
        observed_witness: Anchor,
    ) -> Result<()> {
        let anchor_name = anchor_def.active_name()?;
        let witness_name = witness_def.active_name()?;
        ensure!(
            witness_def.index != anchor_def.index && observed_witness.name == witness_name,
            "Invalid or aliased freshness witness definition"
        );
        let key = (anchor_def.index, anchor_name.bytes());
        ensure!(
            self.anchors.contains_key(&key),
            "Unknown rollback anchor for witness binding"
        );
        ensure!(
            !self.witness_bindings.contains_key(&key),
            "Rollback anchor already binds a freshness witness"
        );
        self.witnesses
            .register_witness(witness_def, observed_witness)?;
        self.witness_bindings
            .insert(key, (witness_def.index, witness_name));
        Ok(())
    }

    pub fn prepare_bound_witness_reservation(
        &mut self,
        anchor_def: &AnchorDefinition,
        witness_def: &AnchorDefinition,
        request: &WriterGrantRequest,
    ) -> Result<WitnessReservation> {
        let anchor_name = anchor_def.active_name()?;
        let witness_name = witness_def.active_name()?;
        ensure!(
            witness_def.index != anchor_def.index
                && request.nv_index == anchor_def.index
                && request.anchor_name == anchor_name,
            "Witness reservation request mismatches enrolled anchor"
        );
        let bound = self
            .witness_bindings
            .get(&(anchor_def.index, anchor_name.bytes()))
            .context("No freshness witness is bound to this anchor")?;
        ensure!(
            bound.0 == witness_def.index && bound.1 == witness_name,
            "Caller witness definition does not match bound enrollment"
        );
        self.witnesses.prepare_reservation(witness_def, request)
    }

    pub fn pending_bound_witness_reservation(
        &self,
        witness_def: &AnchorDefinition,
    ) -> Result<Option<&WitnessReservation>> {
        self.witnesses.pending_reservation(witness_def)
    }

    pub fn reconcile_bound_witness(
        &mut self,
        anchor_def: &AnchorDefinition,
        witness_def: &AnchorDefinition,
        observed_witness: Anchor,
    ) -> Result<ReconciledWitnessOutcome> {
        let anchor_name = anchor_def.active_name()?;
        let witness_name = witness_def.active_name()?;
        let bound = self
            .witness_bindings
            .get(&(anchor_def.index, anchor_name.bytes()))
            .context("No freshness witness is bound to this anchor")?;
        ensure!(
            bound.0 == witness_def.index && bound.1 == witness_name,
            "Caller witness definition does not match bound enrollment"
        );
        self.witnesses
            .reconcile_witness(witness_def, observed_witness)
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
        ensure!(
            !self.witness_bindings.contains_key(&key),
            "Anchors with a bound TPM freshness witness must use witness-gated issuance"
        );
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
                    worker_retired: false,
                    witness_sequence_consumed: None,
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

    /// Open with an already-acquired `Storage` handle (e.g. disposable unprivileged directory).
    pub fn open_with_storage(storage: Storage, inner: A) -> Result<Self> {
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

    pub fn prepare_bound_witness_reservation(
        &self,
        anchor_def: &AnchorDefinition,
        witness_def: &AnchorDefinition,
        request: &WriterGrantRequest,
    ) -> Result<WitnessReservation> {
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("Grant ledger lock poisoned"))?;
        let mut next = ledger.clone();
        let res = next.prepare_bound_witness_reservation(anchor_def, witness_def, request)?;
        self.persist(&next)?;
        *ledger = next;
        Ok(res)
    }

    pub fn pending_bound_witness_reservation(
        &self,
        witness_def: &AnchorDefinition,
    ) -> Result<Option<WitnessReservation>> {
        let ledger = self
            .ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("Grant ledger lock poisoned"))?;
        Ok(ledger
            .pending_bound_witness_reservation(witness_def)?
            .cloned())
    }

    pub fn reconcile_bound_witness_from_tpm(
        &self,
        anchor_def: &AnchorDefinition,
        witness_def: &AnchorDefinition,
        tpm: &mut NativeTpm,
    ) -> Result<ReconciledWitnessOutcome> {
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("Grant ledger lock poisoned"))?;
        let observed = tpm.read_rollout_anchor(witness_def)?;
        let mut next = ledger.clone();
        let outcome = next.reconcile_bound_witness(anchor_def, witness_def, observed)?;
        if outcome == ReconciledWitnessOutcome::Committed {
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
        let mut next = ledger.clone();
        next.begin_grant(request)?;
        self.persist(&next)?;
        *ledger = next;
        drop(ledger);
        inner.issue_grant(request)
    }

    /// Issue an initial transition/finalization grant bound atomically in persistent
    /// `grant-ledger.json` to an already-committed TPM freshness witness sequence
    /// and a live worker session lease (`worker_retired = false` persisted on disk).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_grant_with_bound_witness<'r>(
        &self,
        request: &WriterGrantRequest,
        anchor_def: &AnchorDefinition,
        witness_def: &AnchorDefinition,
        tpm: &mut NativeTpm,
        retirement: &'r WorkerRetirementTracker,
    ) -> Result<(WriterGrant, WorkerSessionLease<'r>)> {
        let lease = retirement.begin_worker_session(
            request.nv_index,
            request.anchor_name,
            request.predecessor,
        )?;
        let anchor_name = anchor_def.active_name()?;
        let witness_name = witness_def.active_name()?;
        ensure!(
            request.nv_index == anchor_def.index
                && request.anchor_name == anchor_name
                && witness_def.index != anchor_def.index
                && request.schema_version == 1
                && matches!(request.phase.as_str(), "transition" | "finalization")
                && request.nonce_tpm.len() == 32
                && (MIN_GRANT_TTL_SECS..=MAX_GRANT_TTL_SECS).contains(&request.expiration_secs)
                && request.cp_hash
                    == Some(nv_extend_cphash(request.anchor_name, request.commitment)),
            "Invalid witness-bound grant request"
        );
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("Grant ledger lock poisoned"))?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Inner writer authority lock poisoned"))?;
        let key = (request.nv_index, request.anchor_name.bytes());
        let bound = *ledger
            .witness_bindings
            .get(&key)
            .context("Rollback anchor has no bound freshness witness")?;
        ensure!(
            bound.0 == witness_def.index && bound.1 == witness_name,
            "Caller witness definition mismatches enrolled witness binding"
        );
        let observed_witness = tpm.read_rollout_anchor(witness_def)?;
        let witness_seq =
            ledger
                .witnesses
                .verify_predecessor_retry(witness_def, observed_witness, request)?;

        let mut next = ledger.clone();
        match next.anchors.get_mut(&key) {
            Some(state @ AnchorLedgerState::Idle { .. }) => {
                let AnchorLedgerState::Idle { live_value } = *state else {
                    unreachable!();
                };
                ensure!(
                    live_value == request.predecessor,
                    "Writer grant predecessor does not match ledger live anchor"
                );
                *state = AnchorLedgerState::InFlight {
                    predecessor: request.predecessor,
                    commitment: request.commitment,
                    phase: request.phase.clone(),
                    worker_retired: false,
                    witness_sequence_consumed: Some(witness_seq),
                };
            }
            _ => {
                anyhow::bail!("Cannot issue initial witness-bound grant while anchor is in flight")
            }
        }
        self.persist(&next)?;
        *ledger = next;
        drop(ledger);
        let grant = inner.issue_grant(request)?;
        Ok((grant, lease))
    }

    pub fn confirm_worker_session_retired(
        &self,
        anchor_def: &AnchorDefinition,
        predecessor: Hash,
        lease: WorkerSessionLease<'_>,
    ) -> Result<()> {
        let anchor_name = anchor_def.active_name()?;
        lease.confirm_session_retired()?;
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("Grant ledger lock poisoned"))?;
        let mut next = ledger.clone();
        match next
            .anchors
            .get_mut(&(anchor_def.index, anchor_name.bytes()))
        {
            Some(AnchorLedgerState::InFlight {
                predecessor: slot_pred,
                worker_retired,
                ..
            }) => {
                ensure!(
                    *slot_pred == predecessor,
                    "Worker retirement predecessor does not match active in-flight reservation"
                );
                *worker_retired = true;
            }
            _ => anyhow::bail!("No active in-flight reservation for worker retirement"),
        }
        self.persist(&next)?;
        *ledger = next;
        Ok(())
    }

    pub fn record_confirmed_external_retirement(
        &self,
        anchor_def: &AnchorDefinition,
        predecessor: Hash,
        retirement: &WorkerRetirementTracker,
    ) -> Result<()> {
        let anchor_name = anchor_def.active_name()?;
        retirement.mark_externally_retired(anchor_def.index, anchor_name, predecessor)?;
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("Grant ledger lock poisoned"))?;
        let mut next = ledger.clone();
        match next
            .anchors
            .get_mut(&(anchor_def.index, anchor_name.bytes()))
        {
            Some(AnchorLedgerState::InFlight {
                predecessor: slot_pred,
                worker_retired,
                ..
            }) => {
                ensure!(
                    *slot_pred == predecessor,
                    "External retirement predecessor does not match active in-flight reservation"
                );
                *worker_retired = true;
            }
            _ => anyhow::bail!("No active in-flight reservation for worker retirement"),
        }
        self.persist(&next)?;
        *ledger = next;
        Ok(())
    }

    /// Retry the *same* in-flight reservation while the rollout anchor still
    /// observes `predecessor`, only after establishing BOTH:
    /// 1. TPM-backed freshness (a bound, non-aliasing, strictly newer extend-only
    ///    NV witness sequence matches this exact persisted reservation), and
    /// 2. Persisted + verified writer session retirement (no worker holds an
    ///    unretired grant or saved policy session for that predecessor).
    #[allow(clippy::too_many_arguments)]
    pub fn retry_uncommitted_with_proofs<'r>(
        &self,
        request: &WriterGrantRequest,
        anchor_def: &AnchorDefinition,
        witness_def: &AnchorDefinition,
        witness_ledger: Option<&FreshnessWitnessLedger>,
        retirement: &'r WorkerRetirementTracker,
        tpm: &mut NativeTpm,
    ) -> Result<(WriterGrant, WorkerSessionLease<'r>)> {
        ensure!(
            request.schema_version == 1
                && matches!(request.phase.as_str(), "transition" | "finalization")
                && request.nonce_tpm.len() == 32
                && (MIN_GRANT_TTL_SECS..=MAX_GRANT_TTL_SECS).contains(&request.expiration_secs)
                && request.cp_hash
                    == Some(nv_extend_cphash(request.anchor_name, request.commitment)),
            "Invalid writer grant retry request"
        );
        let anchor_name = anchor_def.active_name()?;
        let witness_name = witness_def.active_name()?;
        ensure!(
            request.nv_index == anchor_def.index
                && request.anchor_name == anchor_name
                && witness_def.index != anchor_def.index,
            "Retry request or witness definition aliases/mismatches enrolled anchor definition"
        );
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("Grant ledger lock poisoned"))?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Inner writer authority lock poisoned"))?;

        let key = (request.nv_index, request.anchor_name.bytes());
        if let Some(bound) = ledger.witness_bindings.get(&key) {
            ensure!(
                bound.0 == witness_def.index && bound.1 == witness_name,
                "Caller witness definition does not match enrolled witness binding"
            );
        }
        let prev_consumed = match ledger.anchors.get(&key) {
            Some(AnchorLedgerState::InFlight {
                predecessor,
                commitment,
                phase,
                worker_retired,
                witness_sequence_consumed,
            }) => {
                ensure!(
                    *predecessor == request.predecessor
                        && *commitment == request.commitment
                        && *phase == request.phase,
                    "Predecessor retry must repeat the exact admitted in-flight transition"
                );
                if ledger.witness_bindings.contains_key(&key) {
                    ensure!(
                        *worker_retired,
                        "Persisted grant ledger shows prior worker session was not retired"
                    );
                }
                *witness_sequence_consumed
            }
            _ => anyhow::bail!("No uncommitted in-flight reservation exists at predecessor"),
        };

        let observed_anchor = tpm.read_rollout_anchor(anchor_def)?;
        ensure!(
            observed_anchor.name == anchor_name && observed_anchor.value == request.predecessor,
            "Live TPM rollout anchor does not match uncommitted predecessor"
        );

        let observed_witness = tpm.read_rollout_anchor(witness_def)?;
        let witness_seq = match (ledger.witness_bindings.contains_key(&key), witness_ledger) {
            (true, _) => {
                ledger
                    .witnesses
                    .verify_predecessor_retry(witness_def, observed_witness, request)?
            }
            (false, Some(ext_ledger)) => {
                ext_ledger.verify_predecessor_retry(witness_def, observed_witness, request)?
            }
            (false, None) => {
                anyhow::bail!("Missing freshness witness ledger for predecessor retry")
            }
        };
        if let Some(consumed_seq) = prev_consumed {
            ensure!(
                witness_seq > consumed_seq,
                "Freshness witness sequence {witness_seq} was already consumed; advance witness before retry"
            );
        }
        retirement.verify_retired(request.nv_index, request.anchor_name, request.predecessor)?;

        let lease = retirement.begin_worker_session(
            request.nv_index,
            request.anchor_name,
            request.predecessor,
        )?;
        let mut next = ledger.clone();
        if let Some(AnchorLedgerState::InFlight {
            worker_retired,
            witness_sequence_consumed,
            ..
        }) = next.anchors.get_mut(&key)
        {
            *worker_retired = false;
            *witness_sequence_consumed = Some(witness_seq);
        }
        self.persist(&next)?;
        *ledger = next;
        drop(ledger);
        let grant = inner.issue_grant(request)?;
        Ok((grant, lease))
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

const WITNESS_LEDGER_FILE: &str = "witness-ledger.json";
const MAX_WITNESS_LEDGER_BYTES: usize = 256 * 1024;
const MAX_WITNESS_RECORDS: usize = 32;

/// Compute the deterministic commitment extended into the second (freshness) NV
/// witness before releasing an issuer reservation at `predecessor`.
pub fn issuer_witness_commitment(
    nv_index: u32,
    anchor_name: Sha256Name,
    phase: &str,
    predecessor: Hash,
    commitment: Hash,
    witness_predecessor: Hash,
    sequence: u64,
) -> Hash {
    let mut digest = Sha256::new();
    digest.update(b"omafaze-disk/issuer-witness-reservation/v1\0");
    digest.update(nv_index.to_be_bytes());
    digest.update(anchor_name.bytes());
    digest.update((phase.len() as u16).to_be_bytes());
    digest.update(phase.as_bytes());
    digest.update(predecessor);
    digest.update(commitment);
    digest.update(witness_predecessor);
    digest.update(sequence.to_be_bytes());
    digest.finalize().into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessReservation {
    pub nv_index: u32,
    pub anchor_name: Sha256Name,
    pub phase: String,
    pub predecessor: Hash,
    pub commitment: Hash,
    pub witness_predecessor: Hash,
    pub witness_commitment: Hash,
    pub expected_witness: Hash,
    pub sequence: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconciledWitnessOutcome {
    Unchanged,
    Committed,
    PreExtend,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessTrack {
    witness_index: u32,
    witness_name: Sha256Name,
    live_value: Hash,
    sequence: u64,
    pending: Option<WitnessReservation>,
    records: Vec<WitnessReservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedWitnessLedger {
    schema_version: u32,
    tracks: Vec<WitnessTrack>,
}

/// Protected non-rollback freshness witness ledger bound to a second extend-only
/// TPM NV index. Records indexed by `expected_witness` are persisted *before*
/// extending the witness NV index so restored ledgers fail closed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FreshnessWitnessLedger {
    tracks: BTreeMap<(u32, [u8; 34]), WitnessTrack>,
}

impl FreshnessWitnessLedger {
    fn from_tracks(tracks: Vec<WitnessTrack>) -> Result<Self> {
        let mut ledger = Self::default();
        for track in tracks {
            let key = (track.witness_index, track.witness_name.bytes());
            ensure!(
                !ledger.tracks.contains_key(&key),
                "Duplicate track in freshness witness ledger"
            );
            ledger.tracks.insert(key, track);
        }
        Ok(ledger)
    }

    pub fn load_from_storage(storage: &Storage) -> Result<Self> {
        ensure!(
            !storage.has_pending_publication(WITNESS_LEDGER_FILE, MAX_WITNESS_LEDGER_BYTES)?,
            "Freshness witness ledger publication was interrupted; require explicit recovery"
        );
        let raw = storage
            .read_with_limit(WITNESS_LEDGER_FILE, MAX_WITNESS_LEDGER_BYTES)?
            .context("Freshness witness ledger is missing; cannot initialize from disk alone")?;
        let parsed: PersistedWitnessLedger = serde_json::from_slice(&raw)?;
        ensure!(
            parsed.schema_version == 1,
            "Unsupported freshness witness ledger schema version"
        );
        Self::from_tracks(parsed.tracks)
    }

    pub fn pending_reservation(
        &self,
        witness_def: &AnchorDefinition,
    ) -> Result<Option<&WitnessReservation>> {
        let witness_name = witness_def.active_name()?;
        let track = self
            .tracks
            .get(&(witness_def.index, witness_name.bytes()))
            .context("Unknown freshness witness index")?;
        Ok(track.pending.as_ref())
    }

    pub fn persist_to_storage(&self, storage: &Storage) -> Result<()> {
        let tracks: Vec<WitnessTrack> = self.tracks.values().cloned().collect();
        let encoded = serde_json::to_vec(&PersistedWitnessLedger {
            schema_version: 1,
            tracks,
        })?;
        ensure!(
            encoded.len() <= MAX_WITNESS_LEDGER_BYTES,
            "Freshness witness ledger exceeds size limit"
        );
        storage.publish(WITNESS_LEDGER_FILE, &encoded)?;
        Ok(())
    }

    pub fn register_witness(
        &mut self,
        witness_def: &AnchorDefinition,
        observed_witness: Anchor,
    ) -> Result<()> {
        let expected_name = witness_def.active_name()?;
        ensure!(
            observed_witness.name == expected_name,
            "Observed witness anchor Name does not match definition"
        );
        let key = (witness_def.index, expected_name.bytes());
        ensure!(
            !self.tracks.contains_key(&key),
            "Freshness witness index already registered"
        );
        self.tracks.insert(
            key,
            WitnessTrack {
                witness_index: witness_def.index,
                witness_name: expected_name,
                live_value: observed_witness.value,
                sequence: 0,
                pending: None,
                records: Vec::new(),
            },
        );
        Ok(())
    }

    pub fn prepare_reservation(
        &mut self,
        witness_def: &AnchorDefinition,
        request: &WriterGrantRequest,
    ) -> Result<WitnessReservation> {
        let witness_name = witness_def.active_name()?;
        let track = self
            .tracks
            .get_mut(&(witness_def.index, witness_name.bytes()))
            .context("Unknown freshness witness index")?;
        ensure!(
            track.pending.is_none(),
            "Previous freshness witness write is unreconciled"
        );
        let next_seq = track
            .sequence
            .checked_add(1)
            .context("Freshness witness sequence overflow")?;
        let witness_commitment = issuer_witness_commitment(
            request.nv_index,
            request.anchor_name,
            &request.phase,
            request.predecessor,
            request.commitment,
            track.live_value,
            next_seq,
        );
        let reservation = WitnessReservation {
            nv_index: request.nv_index,
            anchor_name: request.anchor_name,
            phase: request.phase.clone(),
            predecessor: request.predecessor,
            commitment: request.commitment,
            witness_predecessor: track.live_value,
            witness_commitment,
            expected_witness: extended_anchor(track.live_value, witness_commitment),
            sequence: next_seq,
        };
        if track.records.len() >= MAX_WITNESS_RECORDS {
            track.records.remove(0);
        }
        track.records.push(reservation.clone());
        track.pending = Some(reservation.clone());
        Ok(reservation)
    }

    pub fn reconcile_witness(
        &mut self,
        witness_def: &AnchorDefinition,
        observed_witness: Anchor,
    ) -> Result<ReconciledWitnessOutcome> {
        let witness_name = witness_def.active_name()?;
        ensure!(
            observed_witness.name == witness_name,
            "Witness anchor Name mismatch during reconciliation"
        );
        let track = self
            .tracks
            .get_mut(&(witness_def.index, witness_name.bytes()))
            .context("Unknown freshness witness index")?;
        if let Some(pending) = &track.pending {
            if observed_witness.value == pending.expected_witness {
                track.live_value = pending.expected_witness;
                track.sequence = pending.sequence;
                track.pending = None;
                Ok(ReconciledWitnessOutcome::Committed)
            } else if observed_witness.value == pending.witness_predecessor {
                Ok(ReconciledWitnessOutcome::PreExtend)
            } else {
                anyhow::bail!(
                    "Observed live witness matches neither expected predecessor nor expected successor"
                )
            }
        } else {
            ensure!(
                observed_witness.value == track.live_value,
                "Live TPM freshness witness diverged from persisted ledger (possible ledger rollback)"
            );
            Ok(ReconciledWitnessOutcome::Unchanged)
        }
    }

    pub fn verify_predecessor_retry(
        &self,
        witness_def: &AnchorDefinition,
        observed_witness: Anchor,
        request: &WriterGrantRequest,
    ) -> Result<u64> {
        let witness_name = witness_def.active_name()?;
        ensure!(
            observed_witness.name == witness_name,
            "Freshness witness Name mismatch"
        );
        let track = self
            .tracks
            .get(&(witness_def.index, witness_name.bytes()))
            .context("Unknown freshness witness index")?;
        ensure!(
            track.pending.is_none(),
            "Freshness witness write must be reconciled before predecessor retry"
        );
        ensure!(
            observed_witness.value == track.live_value,
            "Live TPM freshness witness moved ahead of persisted ledger (stale/restored ledger)"
        );
        let record = track
            .records
            .iter()
            .rev()
            .find(|rec| rec.expected_witness == observed_witness.value)
            .context("No persisted freshness reservation matches live TPM witness")?;
        ensure!(
            record.nv_index == request.nv_index
                && record.anchor_name == request.anchor_name
                && record.phase == request.phase
                && record.predecessor == request.predecessor
                && record.commitment == request.commitment,
            "Freshness witness record does not match the retried transition"
        );
        Ok(record.sequence)
    }
}

/// Proof source verifying that no prior writer worker still holds an
/// unretired TPM policy session or exported `PolicySigned` grant for a
/// predecessor anchor before retrying it.
pub trait GrantSessionRetirement {
    fn verify_retired(
        &self,
        nv_index: u32,
        anchor_name: Sha256Name,
        predecessor: Hash,
    ) -> Result<()>;
}

type WorkerSlotKey = (u32, [u8; 34], Hash);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct WorkerRetirementState {
    active_sessions: usize,
    unretired_drop: bool,
    confirmed_retired: bool,
}

/// Tracks single-worker in-session grant execution (`no-export` worker model)
/// and fails closed on active, unretired, or unknown worker slots.
#[derive(Debug, Default)]
pub struct WorkerRetirementTracker {
    slots: Mutex<BTreeMap<WorkerSlotKey, WorkerRetirementState>>,
}

impl WorkerRetirementTracker {
    pub fn begin_worker_session(
        &self,
        nv_index: u32,
        anchor_name: Sha256Name,
        predecessor: Hash,
    ) -> Result<WorkerSessionLease<'_>> {
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| anyhow::anyhow!("Worker retirement tracker lock poisoned"))?;
        let entry = slots
            .entry((nv_index, anchor_name.bytes(), predecessor))
            .or_default();
        ensure!(
            entry.active_sessions == 0,
            "Concurrent writer session already active for predecessor anchor"
        );
        entry.active_sessions = 1;
        entry.unretired_drop = false;
        entry.confirmed_retired = false;
        Ok(WorkerSessionLease {
            tracker: self,
            key: (nv_index, anchor_name.bytes(), predecessor),
            retired_cleanly: false,
        })
    }

    pub fn mark_externally_retired(
        &self,
        nv_index: u32,
        anchor_name: Sha256Name,
        predecessor: Hash,
    ) -> Result<()> {
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| anyhow::anyhow!("Worker retirement tracker lock poisoned"))?;
        let entry = slots
            .entry((nv_index, anchor_name.bytes(), predecessor))
            .or_default();
        ensure!(
            entry.active_sessions == 0,
            "Cannot retire predecessor while worker session is still running"
        );
        entry.unretired_drop = false;
        entry.confirmed_retired = true;
        Ok(())
    }
}

pub struct WorkerSessionLease<'a> {
    tracker: &'a WorkerRetirementTracker,
    key: WorkerSlotKey,
    retired_cleanly: bool,
}

impl WorkerSessionLease<'_> {
    /// Confirm that the worker's TPM policy session has executed or been
    /// explicitly flushed without exporting the `PolicySigned` grant.
    pub fn confirm_session_retired(mut self) -> Result<()> {
        let mut slots = self
            .tracker
            .slots
            .lock()
            .map_err(|_| anyhow::anyhow!("Worker retirement tracker lock poisoned"))?;
        if let Some(entry) = slots.get_mut(&self.key) {
            entry.active_sessions = entry.active_sessions.saturating_sub(1);
            entry.unretired_drop = false;
            entry.confirmed_retired = true;
        }
        self.retired_cleanly = true;
        Ok(())
    }
}

impl Drop for WorkerSessionLease<'_> {
    fn drop(&mut self) {
        if !self.retired_cleanly
            && let Ok(mut slots) = self.tracker.slots.lock()
            && let Some(entry) = slots.get_mut(&self.key)
        {
            entry.active_sessions = entry.active_sessions.saturating_sub(1);
            entry.unretired_drop = true;
            entry.confirmed_retired = false;
        }
    }
}

impl GrantSessionRetirement for WorkerRetirementTracker {
    fn verify_retired(
        &self,
        nv_index: u32,
        anchor_name: Sha256Name,
        predecessor: Hash,
    ) -> Result<()> {
        let slots = self
            .slots
            .lock()
            .map_err(|_| anyhow::anyhow!("Worker retirement tracker lock poisoned"))?;
        let state = slots
            .get(&(nv_index, anchor_name.bytes(), predecessor))
            .context("No confirmed worker session retirement recorded for predecessor anchor")?;
        ensure!(
            state.confirmed_retired && state.active_sessions == 0 && !state.unretired_drop,
            "Prior writer session for predecessor anchor is still active or unretired"
        );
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
    pub write_policy_signature: Option<Signature>,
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

#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
fn enrolled_grant(
    ctx: &mut Context,
    key_handle: u32,
    key_name: Sha256Name,
    request: &WriterGrantRequest,
) -> Result<WriterGrant> {
    let message = crate::policy::tuple::writer_grant_tbs(
        &request.nonce_tpm,
        request.expiration_secs,
        request.cp_hash,
        request.grant_ref,
    );
    Ok(WriterGrant {
        expiration_secs: request.expiration_secs,
        signature: sign_with_enrolled_writer(
            ctx,
            key_handle,
            key_name,
            Sha256::digest(message).into(),
        )?,
    })
}

#[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
pub(super) fn sign_with_enrolled_writer(
    ctx: &mut Context,
    handle: u32,
    expected_name: Sha256Name,
    digest: Hash,
) -> Result<Signature> {
    use tss_esapi::{
        handles::{KeyHandle, PersistentTpmHandle},
        structures::SignatureScheme,
    };
    let mut key = ctx.execute_without_session(|ctx| {
        ctx.tr_from_tpm_public(TpmHandle::Persistent(PersistentTpmHandle::new(handle)?))
    })?;
    let result = (|| {
        let (public, name, _) =
            ctx.execute_without_session(|ctx| ctx.read_public(KeyHandle::from(key)))?;
        let attrs = public.object_attributes();
        ensure!(
            name.value() == expected_name.bytes()
                && attrs.fixed_tpm()
                && attrs.fixed_parent()
                && attrs.sensitive_data_origin()
                && attrs.sign_encrypt()
                && !attrs.restricted()
                && !attrs.decrypt(),
            "Persistent TPM writer identity or signing attributes differ from enrollment"
        );
        ctx.execute_with_nullauth_session(|ctx| {
            ctx.sign(
                KeyHandle::from(key),
                Digest::from_bytes(&digest)?,
                SignatureScheme::Null,
                None,
            )
        })
        .map_err(Into::into)
    })();
    cleanup(result, ctx.tr_close(&mut key))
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
        self.genesis_with(
            definition,
            anchor_policy,
            writer_signer,
            commitment,
            |_, request| authority.issue_grant(request),
        )
    }

    #[cfg(any(
        all(feature = "disposable-issuer", debug_assertions),
        feature = "physical-fixture",
        feature = "production-issuer"
    ))]
    pub(crate) fn genesis_with_enrolled_writer(
        &mut self,
        definition: &AnchorDefinition,
        policy: &AnchorPolicy,
        public: &Public,
        commitment: Hash,
        handle: u32,
    ) -> Result<Anchor> {
        self.genesis_with(definition, policy, public, commitment, |ctx, request| {
            enrolled_grant(ctx, handle, policy.writer_signer, request)
        })
    }

    fn genesis_with(
        &mut self,
        definition: &AnchorDefinition,
        anchor_policy: &AnchorPolicy,
        writer_signer: &Public,
        commitment: Hash,
        issue_grant: impl FnOnce(&mut Context, &WriterGrantRequest) -> Result<WriterGrant>,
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
                    let grant = issue_grant(
                        ctx,
                        &WriterGrantRequest {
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
                        },
                    )?;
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
        self.extend_rollout_anchor_guarded(request, authority, |_| Ok(()))
    }

    pub(crate) fn extend_rollout_anchor_guarded(
        &mut self,
        request: AnchorExtendRequest<'_>,
        authority: &mut impl WriterGrantAuthority,
        pre_submit: impl FnMut(&str) -> Result<()>,
    ) -> Result<ExtendOutcome> {
        self.extend_rollout_anchor_guarded_with(
            request,
            |_, request| authority.issue_grant(request),
            pre_submit,
        )
    }

    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    #[allow(dead_code)]
    pub(crate) fn extend_with_enrolled_writer(
        &mut self,
        request: AnchorExtendRequest<'_>,
        key_handle: u32,
    ) -> Result<ExtendOutcome> {
        self.extend_with_enrolled_writer_guarded(request, key_handle, |_| Ok(()))
    }

    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    pub(crate) fn extend_with_enrolled_writer_guarded(
        &mut self,
        mut request: AnchorExtendRequest<'_>,
        key_handle: u32,
        pre_submit: impl FnMut(&str) -> Result<()>,
    ) -> Result<ExtendOutcome> {
        let key_name = request.anchor_policy.writer_signer;
        // The writer key is TPM-resident in this disposable model, so the
        // issuer computes the exact PolicyAuthorize approval for this
        // verified request instead of trusting a bundle-supplied signature.
        // The shared transcript below still verifies it against the enrolled
        // writer public key before PolicyAuthorize.
        let approved = write_approved_policy(
            request.closed_tuple,
            request.definition.active_name()?,
            request.predecessor,
            request.commitment,
        );
        let digest = approval_message(approved, request.anchor_policy.write_policy_ref);
        request.write_policy_signature = Some(sign_with_enrolled_writer(
            &mut self.context,
            key_handle,
            key_name,
            digest,
        )?);
        self.extend_rollout_anchor_guarded_with(
            request,
            |ctx, request| enrolled_grant(ctx, key_handle, key_name, request),
            pre_submit,
        )
    }

    fn extend_rollout_anchor_guarded_with(
        &mut self,
        request: AnchorExtendRequest<'_>,
        issue_grant: impl FnOnce(&mut Context, &WriterGrantRequest) -> Result<WriterGrant>,
        mut pre_submit: impl FnMut(&str) -> Result<()>,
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
            matches!(request.phase, "transition" | "finalization" | "cancel"),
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
        let write_sig = request
            .write_policy_signature
            .context("Missing write policy signature")?;
        let pcr_digest = tuple_pcr_digest(request.closed_tuple)?;
        let branch_list = branch_digest_list(&request.anchor_policy)?;
        pre_submit("before-session")?;

        self.with_nv_handle(request.definition.index, |ctx, nv| {
            let signer = load_verified_signer(
                ctx,
                request.writer_signer,
                request.anchor_policy.writer_signer,
            )?;
            let result = (|| {
                let signer_name = ctx.tr_get_name(signer.into())?;
                let ticket = ctx.execute_without_session(|ctx| {
                    ctx.verify_signature(signer, Digest::from_bytes(&message)?, write_sig)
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
                    let grant = issue_grant(
                        ctx,
                        &WriterGrantRequest {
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
                        },
                    )?;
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
                    pre_submit("before-nv-submit")?;
                    crate::transaction::tuple_repository::rollout_fault_point("before-nv-submit");
                    ctx.execute_with_session(Some(session), |ctx| {
                        ctx.nv_extend(NvAuth::NvIndex(nv), nv, commit_buf)
                    })?;
                    #[cfg(all(
                        feature = "fault-injection",
                        feature = "disposable-issuer",
                        not(feature = "production-issuer"),
                        debug_assertions
                    ))]
                    eprintln!(
                        "QUALIFICATION NV_EXTEND_OK index={:#010x}",
                        request.definition.index
                    );
                    crate::transaction::tuple_repository::rollout_fault_point("after-nv-response");
                    #[cfg(all(
                        feature = "fault-injection",
                        feature = "disposable-issuer",
                        not(feature = "production-issuer"),
                        debug_assertions
                    ))]
                    pre_submit("qualification-before-writer-flush")?;
                    Ok(())
                })();
                cleanup(
                    result,
                    ctx.flush_context(SessionHandle::from(session).into()),
                )?;
                #[cfg(all(
                    feature = "fault-injection",
                    feature = "disposable-issuer",
                    not(feature = "production-issuer"),
                    debug_assertions
                ))]
                eprintln!(
                    "QUALIFICATION POLICY_SESSION_FLUSH_OK index={:#010x}",
                    request.definition.index
                );
                Ok(())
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
        self.delete_with(definition, anchor_policy, delete_signer, |_, request| {
            authority.issue_grant(request)
        })
    }

    #[cfg(feature = "physical-fixture")]
    pub(crate) fn delete_with_enrolled_writer(
        &mut self,
        definition: &AnchorDefinition,
        anchor_policy: &AnchorPolicy,
        delete_signer: &Public,
        handle: u32,
    ) -> Result<()> {
        self.delete_with(definition, anchor_policy, delete_signer, |ctx, request| {
            enrolled_grant(ctx, handle, anchor_policy.delete_signer, request)
        })
    }

    fn delete_with(
        &mut self,
        definition: &AnchorDefinition,
        anchor_policy: &AnchorPolicy,
        delete_signer: &Public,
        issue_grant: impl FnOnce(&mut Context, &WriterGrantRequest) -> Result<WriterGrant>,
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
                    let grant = issue_grant(
                        ctx,
                        &WriterGrantRequest {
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
                        },
                    )?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct NonblockingMockTransport {
        write_wouldblocks: usize,
        read_chunks: VecDeque<io::Result<Vec<u8>>>,
        saturate_writes: bool,
        written: Vec<u8>,
    }

    impl Write for NonblockingMockTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.saturate_writes || self.write_wouldblocks > 0 {
                if self.write_wouldblocks > 0 {
                    self.write_wouldblocks -= 1;
                }
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let take = buf.len().min(64);
            self.written.extend_from_slice(&buf[..take]);
            Ok(take)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Read for NonblockingMockTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.read_chunks.pop_front() {
                Some(Ok(chunk)) => {
                    let take = chunk.len().min(buf.len());
                    buf[..take].copy_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        self.read_chunks.push_front(Ok(chunk[take..].to_vec()));
                    }
                    Ok(take)
                }
                Some(Err(err)) => Err(err),
                None => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            }
        }
    }

    fn sample_request() -> WriterGrantRequest {
        WriterGrantRequest {
            schema_version: 1,
            phase: "transition".to_owned(),
            nv_index: 0x0197_b6f9,
            anchor_name: Sha256Name::from_digest([0x11; 32]),
            predecessor: [0x22; 32],
            commitment: [0x33; 32],
            closed_tuple: UkiTuple {
                values: [[0x44; 32]; 4],
            },
            nonce_tpm: vec![0x55; 32],
            cp_hash: Some([0x66; 32]),
            grant_ref: [0x77; 32],
            expiration_secs: 30,
        }
    }

    #[test]
    fn stream_grant_authority_handles_wouldblock_saturation_and_poisons_on_error() {
        let req = sample_request();
        let mut fake_sig = vec![0x00, 0x14, 0x00, 0x0b, 0x01, 0x00];
        fake_sig.extend_from_slice(&[0xaa; 256]);
        let wire_ok = format!(
            "{{\"schema_version\":1,\"expiration_secs\":30,\"nonce_tpm\":{},\"signature_bytes\":{}}}\n",
            serde_json::to_string(&req.nonce_tpm).unwrap(),
            serde_json::to_string(&fake_sig).unwrap(),
        );
        let mid = wire_ok.len() / 2;
        let transport = NonblockingMockTransport {
            write_wouldblocks: 3,
            read_chunks: VecDeque::from([
                Err(io::Error::from(io::ErrorKind::WouldBlock)),
                Ok(wire_ok.as_bytes()[..mid].to_vec()),
                Err(io::Error::from(io::ErrorKind::WouldBlock)),
                Ok(wire_ok.as_bytes()[mid..].to_vec()),
            ]),
            saturate_writes: false,
            written: Vec::new(),
        };
        let mut auth = StreamGrantAuthority::with_timeout(transport, Duration::from_millis(500));
        let grant = auth.issue_grant(&req).unwrap();
        assert_eq!(grant.expiration_secs, 30);

        // Saturated write backlog hits deadline cleanly and poisons stream against reuse.
        let saturated_tx = NonblockingMockTransport {
            write_wouldblocks: 0,
            read_chunks: VecDeque::new(),
            saturate_writes: true,
            written: Vec::new(),
        };
        let mut sat_auth =
            StreamGrantAuthority::with_timeout(saturated_tx, Duration::from_millis(25));
        let err = sat_auth.issue_grant(&req).unwrap_err();
        assert!(format!("{err:#}").contains("timed out"));
        let err2 = sat_auth.issue_grant(&req).unwrap_err();
        assert!(format!("{err2:#}").contains("poisoned"));

        // Saturated read backlog also hits deadline cleanly and poisons.
        let stalled_rx = NonblockingMockTransport {
            write_wouldblocks: 0,
            read_chunks: VecDeque::from([Err(io::Error::from(io::ErrorKind::WouldBlock))]),
            saturate_writes: false,
            written: Vec::new(),
        };
        let mut rx_auth = StreamGrantAuthority::with_timeout(stalled_rx, Duration::from_millis(25));
        assert!(rx_auth.issue_grant(&req).is_err());
        assert!(format!("{:#}", rx_auth.issue_grant(&req).unwrap_err()).contains("poisoned"));

        // Oversized streaming frame without delimiter fails boundedly and poisons.
        let oversized = NonblockingMockTransport {
            write_wouldblocks: 0,
            read_chunks: VecDeque::from([Ok(vec![b'x'; MAX_GRANT_WIRE_BYTES + 128])]),
            saturate_writes: false,
            written: Vec::new(),
        };
        let mut big_auth =
            StreamGrantAuthority::with_timeout(oversized, Duration::from_millis(250));
        assert!(big_auth.issue_grant(&req).is_err());
        assert!(format!("{:#}", big_auth.issue_grant(&req).unwrap_err()).contains("poisoned"));
    }

    #[test]
    fn freshness_witness_ledger_and_retirement_enforce_recovery_invariants() {
        let req = sample_request();
        let witness_def = AnchorDefinition {
            index: 0x0197_b6fa,
            authorization_policy: [0x99; 32],
        };
        let wname = witness_def.active_name().unwrap();
        let w0 = Anchor {
            name: wname,
            value: [0x01; 32],
        };

        let mut wledger = FreshnessWitnessLedger::default();
        wledger.register_witness(&witness_def, w0).unwrap();
        let res1 = wledger.prepare_reservation(&witness_def, &req).unwrap();

        // While witness write is unreconciled, preparing another reservation or retrying is blocked.
        assert!(wledger.prepare_reservation(&witness_def, &req).is_err());
        assert!(
            wledger
                .verify_predecessor_retry(&witness_def, w0, &req)
                .is_err()
        );

        // PreExtend observation reports uncommitted cleanly; Committed promotes expected_witness.
        assert_eq!(
            wledger.reconcile_witness(&witness_def, w0).unwrap(),
            ReconciledWitnessOutcome::PreExtend
        );
        let w1 = Anchor {
            name: wname,
            value: res1.expected_witness,
        };
        assert_eq!(
            wledger.reconcile_witness(&witness_def, w1).unwrap(),
            ReconciledWitnessOutcome::Committed
        );
        assert!(
            wledger
                .verify_predecessor_retry(&witness_def, w1, &req)
                .is_ok()
        );

        // Restoring witness ledger to w0 while live TPM witness sits at w1 fails closed.
        let mut rolled_back = FreshnessWitnessLedger::default();
        rolled_back.register_witness(&witness_def, w0).unwrap();
        assert!(
            rolled_back
                .reconcile_witness(&witness_def, w1)
                .unwrap_err()
                .to_string()
                .contains("rollback")
        );
        assert!(
            rolled_back
                .verify_predecessor_retry(&witness_def, w1, &req)
                .is_err()
        );

        // Retrying a different transition commitment under the same witness reservation fails.
        let different_req = WriterGrantRequest {
            commitment: [0x99; 32],
            cp_hash: Some(nv_extend_cphash(req.anchor_name, [0x99; 32])),
            ..req.clone()
        };
        assert!(
            wledger
                .verify_predecessor_retry(&witness_def, w1, &different_req)
                .is_err()
        );

        // Worker retirement checks: unrecorded (None), active lease, or unretired drop all fail closed.
        let retirement = WorkerRetirementTracker::default();
        assert!(
            retirement
                .verify_retired(req.nv_index, req.anchor_name, req.predecessor)
                .is_err()
        );
        let lease = retirement
            .begin_worker_session(req.nv_index, req.anchor_name, req.predecessor)
            .unwrap();
        assert!(
            retirement
                .verify_retired(req.nv_index, req.anchor_name, req.predecessor)
                .is_err()
        );
        drop(lease); // dropped without confirm_session_retired -> unretired_drop
        assert!(
            retirement
                .verify_retired(req.nv_index, req.anchor_name, req.predecessor)
                .is_err()
        );
        retirement
            .mark_externally_retired(req.nv_index, req.anchor_name, req.predecessor)
            .unwrap();
        assert!(
            retirement
                .verify_retired(req.nv_index, req.anchor_name, req.predecessor)
                .is_ok()
        );

        let lease2 = retirement
            .begin_worker_session(req.nv_index, req.anchor_name, req.predecessor)
            .unwrap();
        lease2.confirm_session_retired().unwrap();
        assert!(
            retirement
                .verify_retired(req.nv_index, req.anchor_name, req.predecessor)
                .is_ok()
        );
    }
}
