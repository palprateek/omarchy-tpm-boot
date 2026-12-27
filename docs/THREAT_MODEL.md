# Threat model

## Intended guarantees

Automatic unlock should work only for a deliberately authorized boot tuple, including during an update. The old boot can remain authorized through candidate validation; finalization must revoke it. Keep independently verified manual recovery. Fail closed on ambiguous hardware state, failed storage writes, unexpected boot measurements, and pending conflicts.

The design addresses offline boot-artifact modification, unprivileged runtime interference, interrupted updates, and unauthorized policy transitions. These guarantees are release targets; the current diagnostic build does not provide them.

## Trusted computing base and limitations

- Trust firmware, the TPM, the trusted kernel and initramfs, and the privileged update environment and its mount namespace. Root compromise or replacement of those components is outside the claimed protection. Advisory locks serialize only cooperating software.
- Secure Boot authenticates signed EFI images; separate Type 1 initramfs and entry contents need independently established measurement coverage. Actual TPM acceptance must cover complete boots, not independent PCR alternatives.
- The approved early-boot design requires authenticated execution before accepting recovery credentials. Normal boot does not solicit the manual recovery passphrase. The operator enters it only in a separately authenticated offline recovery environment; an untrusted screen or a familiar boot-menu label is not a trusted path. A TPM outage must not prevent using those media. A platform that cannot establish this trusted path cannot claim passphrase-phishing resistance.
- LUKS provides encryption, not root filesystem integrity. An authenticated boot and TPM-only unlock do not eliminate all physical theft attacks. A later face login cannot protect data that a compromised trusted boot environment already opened.
- A Linux boot ID can correlate reboot events; it is not authenticated hardware evidence. A TPM quote or matching PCRs do not identify the LUKS token that unlocked root. A successful independent token test proves usability, not what happened during this boot.
- Root-owned state, digests and TPM NV public names do not establish historical freshness. Btrfs snapshots can roll back the repository; recreating an NV definition can reproduce its Name. Recovery needs an independently anchored identity and rollback strategy.
- The extend-only NV design protects against disk rollback provided deletion/redefinition and the dedicated signers are isolated and an obsolete policy session cannot survive the trusted early phase. The design does not protect against compromised trusted code, firmware, signer keys, extraction of LUKS credentials before revocation, or cloning physical TPM state. A restored pre-migration LUKS header may carry an independent unlock path; rekey or migrate the volume before claiming revocation across those headers.
- A software TPM snapshot includes the rollback anchor and hierarchy seeds. Restoring it can re-enable an old approval; the integration test deliberately demonstrates this. External rollback tests preserve the current simulator TPM state. The header-restore test proves that an old header cannot revive a revoked **TPM approval**; the live approval can still supply the same slot credential to a header that retains that slot. Strict production header admission remains a helper responsibility.
- Physical Gate 7 observations (this platform only): after a normal reboot with TPM epoch advance (352 -> 353), a saved authorization session context was rejected at ContextLoad (0x1df), establishing reboot/epoch change as a session-retirement boundary here. By contrast, **s2idle suspend was not a session-retirement boundary**: across a verified same-boot suspend/resume pair (boot ID unchanged, journal pair observed), resetCount stayed 353 and the saved session remained usable (SESSION_SURVIVED_AFTER_SUSPEND). No design on this platform may assume suspend expires authorization sessions. Do not generalize to other TPMs, firmware, or suspend modes (deep sleep/hibernate remain unvalidated).
- Also observed at that reboot: passwordless TPM unlock did not happen unattended and the operator typed the production LUKS passphrase (header/slots verified unchanged). The manual passphrase path remained available as fallback; diagnosing/repairing passwordless boot is a separate production issue, unresolved at this writing.
- **Accepted backup risk (operator decision, Dec 13):** the operator
  explicitly declined G0 external backup creation and restore drill.
  There is therefore no current LUKS header backup: corruption/loss
  of the LUKS header area is unrecoverable for the encrypted volume,
  and the historical Dec 6 backup (stale PCR-policy tokens) must not
  be relied on as a current rollback. This risk is accepted in
  writing (risk-acceptance gate) rather than mitigated; tooling must
  never fabricate backup/drill attestations to conceal it. Slot-0
  passphrase verification remains mandatory and proves the independent
  credential against the intact header; it does not mitigate header
  loss. Preservation of the original entry/recovery entry (below) is
  an availability/recovery control, not a backup substitute.
- **Gate-classified residual risks (G1 does not accept these):**
  G1 proves the calibrated Insyde prospective model (PCR 4/7/11/12
  prediction parity on physical boots). It does not close: the
  unsigned Type #1 fallback initramfs executing pre-unlock code
  outside the tuple (PCR 9 excluded due to the OS-invisible
  boot-secret component; mixin file is root-trusted ESP input) —
  cutover blocker; early-unlock PCR 11 boundary reconstructed
  from the event log rather than sampled at unlock — G3 must
  prove it by successful policy-bound unlock; dbx/dbxDefault
  firmware enforcement unverified on Insyde — G3/cutover gate;
  TPM NV endurance unknown (200-debit cap is accounting, not
  endurance proof) — cutover acknowledgement; unauthenticated
  ledger under root TCB (B8 below).
- **Bounded fallback downgrade (explicit):** the enrolled UKI still
  fails closed and never prompts for a passphrase. On early-unlock
  failure the designated reference-host route flips loader.conf's
  default to the qualified hardened Type #2 recovery UKI (atomic ESP
  rewrite + receipt) and reboots once. Recovery does not initiate a
  second automatic reboot, and the flipped default persists until
  approved restoration. Neither fallback nor passphrase recovery
  advances TPM NV. An attacker able to force
  early-unlock failure (e.g. ESP approval deletion) can thereby
  force the operator to the recovery UKI's passphrase prompt — an
  availability/phishing surface that already existed as a
  denial-of-service (ESP tampering could always deny automatic
  unlock). Fallback grants no unlock: the recovery UKI requires the
  independent slot-0 passphrase. The original Type #1 remains a
  separate manual recovery path. Operators must treat an unexpected
  fallback-to-prompt after Omafaze failure as expected behaviour
  only when they know Omafaze was the selected entry; the prompt
  itself is never authenticated by Omafaze.
- **Global credentials are measured, not trusted (PCR 12):**
  systemd-stub packs ESP `loader/credentials/*.cred` files into one
  canonical CPIO archive (`.extra/global_credentials/…`) and
  extends its SHA-256 into PCR 12 before the kernel starts. The
  initramfs runtime therefore distinguishes *authorized measured*
  credentials from *unauthorized* ones by reconstruction: it
  enumerates the extracted `/.extra/global_credentials` with
  bounded descriptor-relative no-follow reads (regular files only,
  shared ASCII `.cred` filename domain, ≤64 files, ≤256 KiB/file,
  ≤1 MiB aggregate — the same limits prep enforces), rebuilds the
  canonical archive with the predictor's packing code, and
  requires the derived PCR 12 (single archive extend, or zero when
  absent) to equal the signed approval candidate tuple's PCR 12
  before any unseal attempt. Added, removed, renamed, or modified
  credentials change the archive digest and fail closed with a
  distinct `global-credentials-pcr12-mismatch` diagnostic;
  malformed resources fail as `companion-invalid`. No ESP filename
  allowlist is trusted: authorization comes only from the signed
  tuple binding. UKI-specific credentials, sysexts/confexts, and
  all other companion inputs remain rejected. (Empty nested
  directories on the ESP are inert — the stub enumerates only
  top-level regular `*.cred` files and never packs them.)
- **Original entry/recovery independence (invariant):** the original
  Omarchy Type #1 entry, its kernel/initramfs, keyslots 0-2, tokens
  0/1, and the original recovery entry are preserved byte-for-byte
  and bootable independently of Omafaze TPM anchor, issuer state,
  ledger, approvals, and enrollment failure, permanently including
  after cutover. No Omafaze automation deletes or rewrites them;
  removal requires a separate explicit operator decision. A restored
  pre-migration header (if one existed) could carry independent unlock
  paths outside Omafaze revocation — another reason the declined
  backup must not be treated as a rollback mechanism.
- Production residual (B8, explicit): the issuer ledger/enrollment
  store has no MAC and no remote/HSM custody. A compromised root
  (outside the TCB) can roll back or rewrite that store; the only
  binding check is live NV comparison at execute/reconcile time
  (fail-closed on mismatch), not store authentication. Reverting
  boot entries never reverses an NV advancement — after the
  anchor moves, the previous entry cannot TPM-unlock until a
  forward extension (finalize or forward-cancel) moves it again.
- Do not support hibernation, saved TPM sessions, or firmware resume fast paths on the strength of the simulated close test. Ordinary post-close policy verification binds the fresh PCR values; already authorized sessions depend on the TPM's command-time PCR update-counter check. Physical sleep, reset, and context behavior need separate validation before being enabled.
- Disposable issuer recovery trusts the supervisor that exclusively owns the
  simulator endpoint and persistent simulator state. Merely reconnecting
  does not retire sessions. A supervised TPM restart must establish command
  quiescence and an independently observed new startup epoch before any
  retry. Compromise of the supervisor, signer, or simulator state invalidates
  this assumption; it says nothing about physical resource-manager teardown.
- Verify recovery media independently of the affected disk: create it under operator control, keep it separate and write-protected where possible, and compare the boot image and signer against a known digest or authenticated distribution before use. Select that physical media explicitly. Secure Boot with an authorized signer list does not make a boot label or passphrase prompt independently authentic.
- Btrfs, FAT32, LUKS metadata, and the TPM do not form one atomic transaction. Reported writeback failure may leave readable cached data; a restart or later successful flush is insufficient evidence of persistence. Recovery must verify external state and repair from a trusted source before proceeding.
- The guest coordinator prepares generation-specific approvals before extending NV. A published future approval cannot satisfy `PolicyNV(EQ)` before its anchor is live, and restoring an old approval and UKI cannot satisfy that equality after finalization. That guarantee assumes one admitted plan per successor, an intact TPM anchor history, the installation signer and policy, and the verified phase closure.
- File and directory synchronization, no-replace publication, and readback establish the software publication barrier under the guest filesystem and virtual-disk durability assumptions. Readback does not prove physical persistence. Known sync errors stop mutation and require independently verified repair. Removal or corruption of the live generation can still deny automatic unlock; keep independently authenticated recovery.

- **Boot-phase PCR11 states (G3):** userspace transaction
  boundaries accept only deterministic PCR11 progressions:
  genesis-runtime (stub -> sysinit -> ready) for genesis
  predecessors, closed (stub -> early-unlock closure) for
  enrolled boots. Arbitrary, reordered, duplicated, or
  extra phase extensions fail closed with named per-PCR
  diagnostics. The handoff still binds the exact closed
  form; runtime phase acceptance never substitutes for a
  trusted handoff, journal text, or unseal policy.

- **Unattended mode (opt-in, `MODE=unattended`):** the packaged
  default remains `attended`. In unattended mode the root-owned
  lifecycle controller automatically prepares, assembles (signing
  with the existing on-disk issuer approval signer), stages and
  arms one-shot proof boots after routine updates, and finalizes
  or forward-cancels them at the next boot. This does not widen
  the offline/rollback guarantees — every existing signature,
  provenance, TPM-policy and live-validation gate still applies
  unchanged — but it does accept that a compromised live root
  session (already TCB-excluded above) could drive the signer.
  Deploying unattended mode is therefore a deliberate operator
  decision recorded in `/etc/omafaze-disk/automation.conf`, never
  the package default. Automatic cancellation is schema-1-only,
  failure-recorded (`failed-candidates.json`, no retry loops), and
  refused under EFI boot overrides; NV budget exhaustion refuses
  staging before any debit is reserved.
- **Early-boot diagnostics are untrusted evidence:** the
  initramfs hook may append bounded, nonsecret failure records
  (`loader/omafaze-diagnostics.txt` on the ESP) before poweroff.
  They are troubleshooting hints only -- never authorization
  evidence (an attacker who can write the ESP could forge
  them). Authorization continues to require TPM policy,
  signatures, PCR phase forms, and handoff verification.
  Records contain no credentials or session material.
- **Rate-limited automatic NV budget rotation (`0.1.0-8.12`):**
  `issuer-budget.json` renews only the cumulative `budget_cap` window
  (`+200` per `>= 30` days, hard ceiling `10_000`), never resetting or
  lowering `nv_debits` and never altering TPM NV indices or LUKS
  enrollment. It protects against runaway write loops under normal
  operation (both `>= 160` new debits and `>= 30` days plus clean
  30-day failure history are required between renewals). As with other
  root-owned state, wall-clock timestamps and `issuer-budget.json` sit
  inside the live-root TCB and cannot defend against a malicious root
  or spoofed RTC jump; physical TPM NV flash endurance remains
  unverified against vendor specs.
- **Versioned firmware policy & DBX/firmware adaptation (`0.1.0-8.13`):**
  `/etc/omafaze-disk/firmware-policy.json` replaces hardcoded
  `TTCN19WW` BIOS pins with a root-owned, monotonically-gated policy
  (`LENOVO`/`83UR`, floor `>= TTCN19WW`, 24h cooldown, downgrades and
  DMI mismatches unconditionally refused). Automated adaptation runs
  only in `MODE=unattended` during healthy recovery boots with matching
  pre-update snapshots and `fwupdmgr get-history` `SUCCESS` records
  (rate-limited to 24h per kind and max 4 per 30 days, cross-checked
  against `history.jsonl`). Unexplained PCR drift fails closed without
  explicit operator confirmation (`--confirm-firmware-adaptation` plus
  env gate), and shrunk/empty `dbx` is unconditionally refused. As with
  `issuer-budget.json`, root-owned policy/snapshot files and wall-clock
  timestamps sit within the live-root TCB.
- **ESP credential PCR 12 guard & recovery modules (`0.1.0-8.14`–`0.1.0-8.16`):**
  `RESTORE_SPLASH_CRED` defaults to `false` (alert-only, no automatic
  ESP writes). Opt-in `RESTORE_SPLASH_CRED=true` and manual
  `cred-restore` modify only `/boot/loader/credentials/omarchy-splash.cred`
  on healthy idle production boots where live PCR 12 matches the enrolled
  baseline and no other `.cred` or non-regular entry changed; unexpected
  or non-regular entries always alert and remain untouched. Automated
  schema-3 proof-boot finalization is restricted strictly to
  `idle_unexpected_baseline` (`failed_transaction is None`), keeping
  failed-transaction modes manual and schema-3 auto-cancel refused.
  Post-manual-finalize `baseline-stale` refreshes require `idle/idle`
  (`phase_consistent: true`), persistent-default UKI parity, live DMI
  policy `allowed`, on-disk `esp_credentials_pcr12 == live PCR 12`, and
  passing early-unlock evidence and LUKS root checks.
  `omafaze-recovery-modules` makes zero `/boot`, PCR, or TPM writes,
  validates `.pkg.tar.zst` paths/symlinks/sizes and `modules.dep`
  (including after `depmod -a -b` staging), and leaves
  `omafaze-recovery-modules.service` disabled until explicitly enabled.
