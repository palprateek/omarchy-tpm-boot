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
