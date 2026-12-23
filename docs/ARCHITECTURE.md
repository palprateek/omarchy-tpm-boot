# Architecture

The approved next disposable issuer will own the TPM context and return
typed outcomes from authenticated rollouts. The existing Unix/virtio
grant stream remains legacy guest test infrastructure; it is not a
fallback for the protected issuer.

## Disposable issuer placement

The simulator supervisor owns its swtpm endpoint in the process namespace
where it starts the child. Native protected preparation, by contrast,
verifies `/proc`, the current boot handoff, the live root mapping, and
retained ESP descriptors from inside the booted guest. Mounting or reading
the guest disk externally while the guest can still write it does not
preserve these checks. A coordinator message asserting that they passed is
also insufficient.

For native integration, place the protected execution issuer in the guest's
trusted boot/update environment and keep lifecycle ownership with the
external simulator supervisor. The local issuer must own the authorization
session and read the artifact and device evidence itself. Define a trusted
supervisor-to-issuer restart boundary tied to a fresh boot and the same
persistent simulator state before allowing predecessor recovery. A fresh
process, returned epoch string, or reconnect remains insufficient.

The current supervisor preparation entry point is a feature-gated
verification seam. Its result describes the observations of a single call;
locks are not retained after that call returns. Future admission must
keep verification, reservation and execution in the same protected
transaction scope, rather than converting the returned result into a ticket.

The disposable guest library uses a protected issuer ledger and a separate
NV witness policy. It invokes the existing policy-session transcript using
a fixed-TPM signing key and returns only the observed anchor outcome.
Guest root, device ACLs, enrollment provisioning and the TPM backend are
trusted: a principal that can use the issuer's TPM signing key directly
or replace swtpm persistent state compromises this boundary. The
feature is separate from the legacy coordinator, and neither production
issuance nor predecessor retry is enabled.

The repository exposes two binaries:
- `omafaze-disk`: `digest`, target-bound `prospective-tuple`, diagnostic `preflight` and `diagnostic-tuple`, and (with `tss-esapi`) read-only `inspect` and `rollout-status`; the optional `initramfs` feature adds `early-unlock`. Keep NV writes, rollout staging, and ESP mutation out of this binary and out of the signed UKI initramfs.
- `omafaze-coordinator` (explicit `guest-coordinator` feature): disposable-guest `stage`, `reconcile`, and `clear-complete`, operating on protected storage, ESP publication paths, `/dev/tpmrm0` inside the guest, and a hardened `WriterGrantAuthority` transport (`StreamGrantAuthority`). The ordinary `initramfs` build excludes this executable.

No binary is installed system-wide, and no host boot, TPM, or LUKS integration is active.

The [authority lifecycle design](AUTHORITY_LIFECYCLE.md) defines the local
issuer, offline deletion and independent recovery boundaries. The only
predictive firmware profile is for OVMF guests. Physical investigation follows
the [hardware validation procedure](HARDWARE_VALIDATION.md) and does not
authorize issuance.

The OVMF predictor compares full `EFI_SIGNATURE_DATA` records, including
their owner GUIDs. Firmware identity and baseline provenance must be
established by a separately admitted target, outside candidate intake.

- `src/policy/mod.rs` reconstructs the systemd SHA-256 PCR prediction digest. It accepts two explicit prediction formats and the systemd 262 policy envelope. Envelope parsing checks shape and encoding; it does not attest or authorize the embedded TPM objects.
- `src/platform/live.rs` and `src/tpm/` collect kernel boot ID and TPM observations, rejecting inconsistent samples. `src/boot/` binds observations to a manifest-backed expectation. Its serialized evidence is a consistency record, not an authorization capability.
- `src/boot/approval.rs` defines signed approval envelopes and shared, deterministic names: `approval/<anchor-hex>.bundle` and `EFI/Linux/omafaze-<UKI-SHA256-hex>.efi`. There is no mutable active-approval pointer.
- `src/boot/prospective.rs` implements pure-Rust prospective PCR calculation from final signed PE/UKI bytes (`pe_authenticode_sha256`, `uki_pcr11_sha256`, `ovmf_pre_uki_pcr4`, `ovmf_pcr7`, `ovmf_verified_baseline` with `FirmwareProfile::OvmfSystemdStubV1` and enforced `authority_esl`, `extract_candidate_enrollment` strict `newc` cpio extraction, `verify_firmware_preflight`, diagnostic `EventLogBaseline::diagnostic_from_bytes`, and `prospective_uki_tuple`), rejecting embedded `.pcrsig` and duplicate unified sections. The calibrated `FirmwareProfile::InsydeSystemdStubV1` profile (physical Gate 8 host) implements last-BSA replacement for PCR 4, associated-authority replacement for PCR 7 (matching the Python predictor byte-for-byte from both pre- and post-boot logs), stub-section PCR 11, and loader-credentials cpio PCR 12 (`insyde_credentials_archive`, `insyde_verified_baseline`/`insyde_prospective_uki_tuple`, Insyde preflight arm); PCR 9 is excluded from the tuple (boot-secret unpredictability). Loader credential files ride the staged bundle as strict `target-credentials.bin` (`OMFCRD1` format) through sync, bundle tooling, coordinator decode, and protected-storage re-verification. The OVMF profile preflight accepts the same single credentials-archive PCR 12 event when credentials are supplied (`--credentials-dir`), and requires PCR 12 zero otherwise; the shared filename domain (ASCII-graphic `.cred`, ≤255 bytes, unique) and limits (≤64 files, ≤256 KiB/file, ≤1 MiB aggregate) are enforced identically by prep packing, both predictors, and the runtime verifier. `src/boot/authenticode.rs` enforces RSA key-shape, crypto-work, and certificate/ESL count bounds plus `dbx` precedence across multiple `WIN_CERTIFICATE`s.
- `src/boot/omarchy_staging.rs` defines the isolated Omarchy staging/commit contract (`StagedCandidateReceipt`, `OmarchyGeneration`, `verify_commit_preconditions`, `verify_commit_bundle_preconditions`, and `classify_snapshots`), tested with `scripts/omarchy-staging-prototype.sh` (`OMARCHY_BOOT_TEST=1`) using `<anchor>.bundle` and `omafaze-<sha256>.efi` away from host paths.
- `src/transaction/` binds an immutable record, manifest, and artifacts to a journal. The journal is published last. Generic advancement refuses `BOOT_VALIDATED`. The recovery planner computes actions; it does not perform them. Finalization precommit checks are consistency checks over supplied inputs.
- `src/platform/protected.rs` validates root ownership and permissions along the directory path. Transaction I/O and inventory use retained directory descriptors. Compatible storage is for a caller-controlled directory such as a test mount; it is not a privileged trust boundary.
- Publication writes and syncs an exclusive temporary file, renames it, then syncs the renamed file and directory. After uncertain publication or failed cleanup, the current storage handle rejects further mutations. `load()` only inspects the visible snapshot. A new handle and successful `fsync` do not prove a reported writeback error was repaired.
- A transaction is currently bounded to 128 artifacts, 256 MiB of artifact payloads, 96 MiB per file, 128 KiB per repository metadata file, and 512 inventory entries excluding the lock and dot entries (48 allowed entries in active tuple staging). Inventory requires canonical committed filenames; only recognized, validated temporaries may remain. `FilesystemCandidatePublisher` streams UKI SHA-256 verification and readback without duplicating large full-file buffers.
- `src/policy/tuple.rs` compiles both the whole-tuple unseal transcript (`approved_policy`, `approval_message`) and the 3-branch `AnchorPolicy` rollback-index transcript (`nv_extend_cphash`, `write_approved_policy`, `writer_grant_tbs`). `src/tpm/anchor.rs` computes both the unwritten (`initial_name`) and written (`active_name`) Names of the `TPM_NT_EXTEND` index. `NativeTpm::read_rollout_anchor` verifies the definition and samples the value twice; `src/tpm/native/writer.rs` (`tss-esapi`) implements `define_rollout_anchor`, `genesis_rollout_anchor`, close-gated `extend_rollout_anchor`, offline `delete_rollout_anchor`, single-deadline `StreamGrantAuthority`, and per-`(nv_index, anchor_name)` `SerializedGrantLedger`/`SerializedGrantAuthority`.

## Candidate lifecycle (sync pending state)

Authoritative state lives in the protected coordinator repository
(active intent + journal) cross-checked against live TPM anchor/
witness values. The canonical pending directory
 (`/var/lib/omafaze-disk/pending-candidate`, sync `PENDING_DIR`)
is **not** authoritative: it is a staging copy whose
`generation-receipt.json` records prepare-time identity only
(candidate manifest, Authenticode, loader.conf hash at prepare,
previous default entry). Consumers must treat it as untrusted
until bound to the staged bundle intent (genesis import and
deploy re-validate receipt manifest vs bundle intent vs actual
candidate bytes vs live loader.conf).

Invariants, enforced by `omafaze-omarchy-sync`:

1. A canonical pending candidate represents an outstanding
   preparation/deployment only. Once the coordinator reaches a
   terminal state and sync observes it (finalize/cancel
   `COMPLETE` + `clear-complete` outputs, loader default settled),
   sync atomically archives (renames, never deletes) the pending
   dir to `archive/pending-<manifest8>-<timestamp>` —
   `retire_pending_candidate`, filesystem-only, no TPM writes.
2. An active transition is never silently replaced: prepare
   refuses a different manifest while `active/phase.json` exists;
   retirement refuses while any canonical active rollout data
   remains or the issuer directory lacks a readable idle ledger.
3. A cancelled candidate cannot be redeployed via stale receipt:
   cancel retires pending after `clear-complete`; a legacy stale
   receipt found at deploy/genesis-import is archived only when
   no active rollout exists and its receipt parses, then the
   validated replacement is genesis-imported. Missing/malformed
   canonical receipts remain corruption and refuse.
4. Finalization advances the loader only after the coordinator
   confirms `Complete` at the live final anchor. Sync then clears
   the active rollout and retires pending. A retry without active
   state refuses to select an entry: idle status and a receipt
   cannot prove terminal candidate identity.
5. Retirement with no pending dir is a no-op after the state guards.
6. Archive destinations are unique (timestamp + collision
   suffix); evidence (receipt + candidate bytes) is preserved
   under `archive/` and never overwritten.

 Crash boundaries: before `clear-complete`, the active intent and
 journal remain available for a verified retry, including after the
 loader default was advanced. After `clear-complete`, pending may
 remain as evidence if retirement was interrupted; a retry does not
 change the loader or retire based on the receipt alone. During
 archive rename, an atomic rename either
completed (destination present, pending absent) or not (pending
 present); during prepare swap, `.prev` leftovers are
archived, never deleted. No window creates an ambiguous live
candidate: at most one canonical pending dir exists at any time,
and authorization decisions bind to bundle intent + live TPM
state, never to the receipt alone. Fixture tests prove process-level
crash windows; physical power-loss durability of the rename/sync
sequence remains a Gate-7-class assumption, not fixture-proven.

## Unattended lifecycle controller (8.6 candidate)

`omafaze-auto-reconcile` (`integrations/omarchy/`, stdlib Python) is
the only new lifecycle authority; it composes existing entry points
and introduces no new state semantics:

- **PostTransaction staging:** hook `90` (`prepare-candidate`, as
  before) then hook `95` (`auto-stage`, no `AbortOnFail` — deferred
  staging must never break pacman). Both hooks share the full
  initramfs-input trigger set (kernel/modules/extramodules, dkms,
  systemd units/binaries, cryptsetup/lvm/mdadm/libp11-kit/libpcsclite/TSS
  libraries, firmware, initcpio inputs), synced with
  `omarchy-boot-systemd`'s `90-mkinitcpio-install.hook` list.
- **Boot reconcile:** `omafaze-auto-reconcile.service` (oneshot,
  `RequiresMountsFor=/boot /var/lib/omafaze-disk`). With
  `armed.json` written before deploy, a later boot in
  `awaiting_boot/transition` either verifies evidence + finalizes
  (candidate entry), forward-cancels + records the failed manifest
  (previous entry, no EFI overrides, schema 1, opt-in), or stages a
  deferred pending candidate from idle. Notifications are
  best-effort via `loginctl` sessions and never fail the unit.
- **Packaged runtime:** the successor assembler and its verifier
  closure ship under `/usr/lib/omafaze-disk/scripts/` with the
  provenance manifest at `/usr/share/omafaze-disk/`; repo layout
  remains a fallback, and archive-dir checks only apply to
  directories that exist (packaged installs verify the installed
  payload). `omafaze-omarchy-sync` delegates `auto-stage`/
  `user-status`/`guard-*` before its blocking locks.
- **Decoupled boot provider:** `omafaze-boot-systemd` provides
  `omarchy-boot` with no ALPM publisher hooks; coordination and
  removal guards live in `/etc/pacman.d/hooks` from the integration
  package. See [OMARCHY_DECOUPLING.md](OMARCHY_DECOUPLING.md).

Legacy migration: installations with a stale finalized/cancelled
canonical receipt need no manual step — the next successor
prepare (swap archival), genesis import, or deploy auto-retires
it to `archive/` under invariant 3. The previously required
manual `g3-archive-superseded-pending.sh` step remains available
for out-of-band archival but is no longer on the normal path.

## Coordinator boundary

The proposed trusted paths are `/var/lib/omafaze-disk` and `/run/omafaze-disk`. Take the global lock first and per-transaction locks second. Discover the active transaction from protected storage rather than accepting a snapshot from a caller. Hold the global lock from discovery through the final live precondition and externally verified action or through reconciliation. Reopen and reconcile durable phases on every startup; a lock does not survive reboot.

Only the coordinator should be able to construct an internal authorization for the selected mechanism. A parsed artifact, successful `load()`, caller-supplied planner inputs, or a boot log is insufficient. Unknown or contradictory state must block new work.

`src/transaction/tuple_rollout.rs` models one durable decision at a time. It reconciles the predecessor, transition and final anchor values against explicit intent and publication phases. `tests/tuple_rollout.rs` drives the model through crash and rollback observations.

`src/transaction/tuple_repository.rs` acquires `GlobalTransactionLock` before opening the protected active directory. `stage_rollout` authenticates `RolloutAuthorities` and the signed tuple approvals (offline approval-signer signatures; bundle writer signatures are optional fixture artifacts, verified when present -- production execution recomputes writer signatures inside the issuer session from the verified staged intent) before parsing untrusted PE/X.509/cpio payloads, validates embedded candidate enrollment (`EmbeddedEnrollment`, `sealed.pub`, `sealed.priv`), enforces target-bound Secure Boot baseline and optional event-log preflight (`TargetBaseline`), and records intent. Coordinator grant transport (`open_grant_transport`) validates root-owned non-writable ancestor paths, connects Unix sockets through pinned directory fds (`socket_peercred` UID), binds `virtio-serial` ports via `/sys/class/virtio-ports/<name>` `omafaze.grant` + `major:minor`, and bounds the entire grant exchange to one shared monotonic `Instant` deadline. Before transition, the executor validates the current signed approval and its separately named UKI, then exclusively publishes, syncs, and independently streams readback of the candidate and successor approval. Before finalization it verifies the live transition pair and trusted candidate handoff (`tmpfs` `/run` + `/proc/self/mountinfo` `/` provenance), then does the same for the final approval. The live NV anchor determines whether an extension is needed. Reading the successor advances the journal without opening a grant connection or resubmitting the command. A missing or conflicting live generation stops automatic reconciliation. `clear-complete` verifies the live final pair before dropping protected staging inputs; it never removes ESP files. An intent marker is synced before touching the ESP; ambiguous preparation or writeback leaves it present and blocks further mutation pending authenticated repair.

The intended trusted boundary is a signed, self-contained UKI. `src/boot/early_unlock.rs` validates embedded `EmbeddedEnrollment` (including optional `root_uuid`), observes the actual TPM definition and anchor, and opens only the matching filename from `/run/omafaze-disk/approval`. The guest binds that directory directly from the read-only ESP before unlocking root. The helper retains the original signed metadata and TPM policy checks, sidecar rejection, LUKS header and `rdev` checks before and after activation (verifying `/sys/dev/block/<M>:<m>/slaves` binds the verified device and deactivating on mismatch), salted one-shot session, immediate `SensitiveData` zeroizing drop on all return paths, and verified PCR 11 phase closure. Companion resources are validated in two tiers: `os-release`/`profile` regular files and the synthesized 32-byte `boot-secret` are accepted structurally, while `/.extra/global_credentials` (systemd-stub's packing of ESP `loader/credentials/*.cred`, measured into PCR 12) is enumerated with bounded no-follow reads and verified by reconstructing the canonical archive (`insyde_credentials_archive`, shared with the predictors) and comparing the derived PCR 12 against the signed approval candidate tuple before unseal (`verify_global_credentials`); all other companion inputs (UKI-specific credentials, sysexts, confexts) remain rejected. Structured nonsecret diagnostics (`omafaze-diag` PCR observations labeled initial/pre-close/post-close and `omafaze-diag-failure code=…` tokens) distinguish companion, credential-mismatch, approval, and TPM-unseal failures in the persistent ESP diagnostic record. The resulting `/run/omafaze-disk/boot/handoff.json` resides on verified `tmpfs` and records the boot's approval source device and inode, signer and policy reference. The guest moves the already-mounted ESP into the live root; reconciliation and cleanup verify and use retained directory descriptors alongside live `/proc/self/mountinfo` root provenance. This assumes the privileged namespace and signed guest mount logic are trusted; it is not a portable firmware ESP-discovery interface.
