# Production authority lifecycle design

Production issuance stays disabled until firmware admission, end-to-end
integration, and independent review pass. An issuer must independently
identify the installation and admitted firmware profile; an OVMF enum value,
measurement prediction, supplied event log, or successful diagnostic is
insufficient.

| Authority | Scope | Proposed custody |
| --- | --- | --- |
| Secure Boot | Sign complete UKIs and rotate trust in `db` | Scoped local UKI signer. Keep the key that changes firmware trust offline. |
| Approval | Sign exact installation, epoch, artifacts, and whole tuple | Dedicated local service with a non-exportable key; it verifies signed UKIs, installation policy, enrollment, and the predecessor before issuing. |
| Writer | Sign admitted extend-policy transcripts and nonce-bound grants | Dedicated local service with a non-exportable key, protected ledger and one issuer per enrolled device/index. No generic digest-signing API. |
| Deletion | Authorize index deletion only | Offline key or operator-held token; never part of the ordinary update or uninstall path. |
| Recovery | Recover data and authorize repair or replacement | Separate operator-held LUKS credential and independently authenticated offline boot media; external verified data and header backups. |

The practical default is a restricted local service, with keys in the on-board
TPM where the signing algorithm, firmware, TPM policy and provider are
validated. Non-exportability limits key extraction; it does not prevent an
attacker who can invoke the signer or a compromised trusted service from
obtaining signatures while it is running. Distinct services and Unix
credentials reduce reach from an unprivileged process; host root can normally
control all online services and their input and is outside the local threat
model. Separate keypairs and files under that principal do not change this.
Offline deletion and recovery retain a separate boundary only while the
credentials and trusted recovery environment stay outside the running host.

An external HSM or operator-held token is optional. It can keep material and
constraints outside the host, but a remote login/session exposing arbitrary
signing to host root does not create an independent issuance decision. A
higher-assurance installation needs an independently enforced policy over
attested device identity and the exact operation, or an independent operator
who approves that operation. Reject software fallback for a key enrolled as
non-exportable.

## Issuance and recovery

1. The installer records independently verified public fingerprints,
   enrolled device/parent/index identity, recovery prerequisites, and the
   one admitted profile. Keep enrollment activation separate from staging
   the package or generating an unsigned boot image.
2. Feed authenticated package provenance and an explicit update allowlist to
   a dedicated UKI builder. Sign only its fixed inputs and outputs. Automation
   queues behind a single active transaction and halts on unexpected signer,
   bootloader, stub, firmware, configuration, or snapshot changes. Initial
   production policy should require operator approval for trust-base changes;
   routine kernel updates can be automated only after the resulting exact
   tuples and recovery behavior have been validated.
3. Bind writer admission to the enrolled device, installed signer and policy
   reference, verified durable plan, phase, exact TPM predecessor and command
   hash, nonce, bounded expiry, and trusted transport peer. Persist the
   reservation before calling the key provider; ambiguous signing or release
   keeps it reserved. Persist reconciliation before allowing another grant.
   Observing the predecessor does not invalidate an outstanding session.
   Until trusted retirement is designed and validated, it requires operator
   recovery rather than automatic retry. A durable local ledger still assumes
   protected non-rollback storage; its lock only coordinates processes using
   that same repository.
4. Keep the deletion key and recovery credentials offline. Back up public
   enrollment records, trusted media hashes, data and header independently.
   A non-migratable TPM key cannot be restored from its public enrollment or
   by copying its private blob to another TPM. Treat TPM loss as recovery
   and re-enrollment, using the verified independent credential.
5. Rotate Secure Boot trust with an overlap, then test authenticated recovery
   before removing the old trust. The approval signer is bound into the
   sealed object's authorization policy and the writer/deletion names into the
   NV policy: replacing them requires a new enrollment or index, not replacing
   files in place. Verify boot and rollback/recovery on the new chain before
   retiring the old one. Do not claim that old header copies or compromised
   LUKS material are revoked by an NV rotation.
6. On suspected compromise, stop automated signing and new grants, preserve
   live and recorded state, and boot verified recovery if necessary. Assess
   all online authorities under the affected principal together. Rotate from
   a trusted environment; if disk credentials may have escaped, establish a
   new data encryption boundary. Any deletion, production key creation, or
   retirement needs its own approved operation.

### Predecessor recovery design boundary

Recovery needs two independent facts:

- **Retirement:** prove no process can submit the old authorization. For
  the local deployment, prefer a single trusted writer worker that uses
  the grant inside its TPM resource-manager session and never exports the
  grant or saves the context. Validate descriptor lifetime and command
  completion or cancellation across worker exit before relying on
  session eviction. An external issuer needs equivalent retirement proof.
- **Freshness:** distinguish a current ledger from a restore at the same
  live anchor. The rollout anchor detects some restores after advancement,
  but cannot detect that a reservation at the predecessor disappeared.
  A protected directory, signature or lock alone cannot solve that.
  Evaluate a separate TPM-backed freshness record or independently
  protected non-rollback issuer storage. Neither a host time delay nor
  another predecessor observation proves retirement or freshness.

With both proofs the worker can retry the same admitted transition at the
predecessor. With the expected successor it records completion without
submission. Missing, corrupted or restored state needs an independently
authenticated plan and freshness record before signing. Unavailable or
contradictory TPM observations remain unresolved. The protected wrapper
implements successor reconciliation and preserves the reservation. The
disposable implementation also has a witness and worker tracker, but the
independent review found gaps that prevent relying on them for safe
predecessor retry.

### Retirement trust decision (approved for disposable use)

Use local issuer-owned sessions. The external grant path remains a fixture,
and cannot supply protected retirement evidence. A simulator prerequisite test
demonstrates that reconnecting can restore a saved policy session, while
stopping and reaping the old simulator and starting with `Startup(CLEAR)`
on the same persistent state rejects the context and preserves the rollout
anchor. This is not yet an issuer recovery implementation.

Choose who owns the TPM authorization session before finalizing the issuer
recovery protocol. The current Unix/virtio grant path returns a signature
to an external worker. The issuer cannot verify that worker's actual
session was flushed, that it did not save the session context, or that an
in-flight TPM command finished. A local lease, disconnect, or external
boolean is not such evidence.

- **Local session owner (preferred):** the issuer itself owns the TPM
  context and executes the admitted extend without returning a grant or
  exporting a context. Recovery after issuer death still needs a verified
  session invalidation boundary, such as a validated resource-manager
  lifecycle or a separately permitted TPM reset followed by identity and
  anchor reconciliation. Test this in the disposable environment first.
- **Separate grant worker:** keep the external grant protocol and require
  an independently trusted retirement mechanism that can attest an exact
  attempt and session, including command completion and saved-context
  invalidation. No such mechanism is present in the repository today.

In either model, index an authenticated intent by the expected witness
value before moving NV. Include the installed TPM identity, witness and
anchor identities, authenticated plan digest, phase, exact command and
predecessor, and a unique attempt bound to the TPM nonce. After any restart
where that witness value is live, consider that attempt possibly issued.
Recover at the expected successor without resubmission; at the predecessor,
require verified retirement and a new witnessed attempt for the same plan.
Software may resume a prepared but not-yet-live witness update by checking
both live NV values. Do not recreate an absent or inconsistent ledger from
the live value alone.

Acceptance requires protected-path simulator cases for a crash before and
after each witness and anchor mutation, a restored pre-sign snapshot, a
delayed retirement proof from an older attempt, concurrent worker
exclusion, and successful retry after demonstrated retirement. A mock
retirement acknowledgement cannot provide the positive proof.

For a standalone deployment, the TPM freshness candidate is a second,
separately enrolled extend-only witness on the same TPM. The intent must
bind the exact installation, rollout phase, anchor predecessor, command,
and authenticated durable plan. Publish the record indexed by the
expected witness before updating the witness. Reconcile an uncertain
witness write by observation, then require the matching record before
signing. A restored or corrupted record with no match needs a separately
verified copy; never initialize the witness from disk alone. The rollout
anchor remains the authority on whether the actual boot transition
committed. The witness only establishes which reservation was admitted,
and does not retire its TPM session.

Compare this design with a separately administered non-rollback store
before selecting a production format. Validate write wear and availability,
the witness authorization and deletion policy, and interruption on both
sides of both TPM mutations. A new NV index requires its own approval
on physical hardware; simulator work does not grant that approval.
