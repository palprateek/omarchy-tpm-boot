# Engineering decisions

## Maintained Type #1 qualification includes publication after return

Credit physical manual recovery only to the exact tested entry and
artifacts. A deferred loader default does not stop native entry
rotation or garbage collection. Require a final publication check
after fresh production return and requalify affected checks after
genuine kernel updates or applicable token retirement. Archive the
historical entry byte-for-byte; its FAT/VFAT limitation and the
separate original Omarchy recovery-entry check remain visible.

## M7 ESL revocation parsing remains strict

Use the standard UEFI wire GUIDs for full X.509 certificates and
X.509 SHA-512 revocations. The M7 helper extracts certificate bytes
for revocation comparison and rejects unsupported list types, even
after valid lists. Enrolled `db` certificate extraction and signature
trust verification are separate operations; finding certificate bytes
in an ESL does not establish that a kernel signature is trusted.

## KVM interruption qualification preserves guest authorization ownership

The guest issuer owns the TPM context and validates live boot and
protected state locally. Its disposable host-side supervisor only owns
swtpm. Test issuer death on a surviving backend independently from
backend loss and cold recovery. Count a successful flush or an observed
saved session disappearing on the surviving TPM as distinct evidence.
Backend loss cannot supply either kind of retirement proof.

## Package candidates can be admitted for one qualification baseline

Keep `qualified_release` authoritative for ordinary verification. The
finalized-successor assembler may explicitly select the versioned
qualification-only record by its reviewed digest at the operator assembly
gate. The record binds the qualified baseline archive, predecessor and
recovery UKIs, source/build/evidence references, exact new archive and
installed inventory. A new UKI must embed that same new release and
unchanged enrollment. No caller-selected executable pin can replace those
identities. Admission and review are read-only; promotion is an independent
post-proof provenance change. Recovery and cancellation retain their
existing protected transaction and TPM checks.

## Transaction guards explicitly release their flock

Linux associates `flock` with the open file description. `O_CLOEXEC`
prevents inheritance across successful `exec`; it cannot prevent
transient retention between a concurrent fork and exec. The global
transaction and storage guards now explicitly unlock in `Drop`, then
close normally. Lock admission remains exclusive and nonblocking, with
the existing file validation and ordering. On an unlock error the
descriptor still closes; any surviving ownership continues to block
acquisition. A child that merely inherits a descriptor is not a
transaction owner.

## Physical successors use an independently pinned Type #2 recovery image

New physical successors sign a content-addressed Type #2 fallback
selector into the candidate. Cancellation verifies those exact bytes
against the staged Secure Boot baseline and compares the live four-PCR
tuple, after validating predecessor publication. Neither a fallback
receipt nor a filename without matching bytes is authorization. The
pre-existing Type #1 entry remains manual recovery only.

EFI boot overrides belong to the operator unless the current deploy
creates its proof one-shot into an empty slot. Omafaze does not delete
EFI defaults, firmware BootNext, the timeout, or a pre-existing
one-shot. If an override would conflict, stop before changing protected
state rather than infer ownership from its value. Cancel cleanup has
no EFI mutations and retains the authenticated terminal transaction
through an atomic exchange of the active directory.

## Release provenance manifest pins the packaged artifact

The authoritative `EXPECTED_DISK_SHA256` no longer identifies an
independently compiled development binary. `packaging/arch/production/release-provenance.json`
records the qualified production package (SHA-256) and its final
packaged component hashes; prep/verify/assemble resolve the default
pin from the manifest (explicit env pins still win), verify any
package archive against the manifest package hash before trusting
it, and fall back to extracting the packaged disk binary from that
verified archive when the repo release build differs. The manifest
lives outside the package (no circular hash dependency) and is
updated only from independently qualified build/test evidence.
Bit-for-bit reproducibility across build environments is not
required: Arch makepkg's `RUSTFLAGS=-C force-frame-pointers=yes`
(`/etc/makepkg.conf.d/rust.conf`) legitimately changes `.text`
versus a plain shell `cargo build`, with identical source
semantics; stripped packaged bytes are reproducible from the
unstripped production binary via `strip --strip-all`.

## Global credentials are authorized by PCR 12 reconstruction, not by presence

`src/boot/early_unlock.rs` previously rejected any
`/.extra/global_credentials` companion directory, contradicting the
predictors (which model systemd-stub's canonical credentials CPIO
archive extended into PCR 12) and breaking the enrolled boot on the
physical Omarchy ESP, which legitimately carries
`loader/credentials/*.cred`. Resolution: the extracted credential
files are enumerated with bounded descriptor-relative no-follow
reads under the shared prep limits/domain, the canonical archive is
rebuilt with the predictor's own packing function, and the derived
PCR 12 must equal the **signed approval candidate tuple's** PCR 12
(not the live observation tuple, which would be tautological)
before unseal. This binds authorization to the signed tuple — no
ESP filename allowlist is trusted — while tampering with the ESP
credential set changes the archive digest and fails closed as
`global-credentials-pcr12-mismatch`. The OVMF predictor profile
gained the same single-event PCR 12 model (EV_IPL
"Global credentials initrd", digest = archive SHA-256) gated on
explicitly supplied credentials. PCR 11 modeling and closure are
unchanged.

## Initrd ELF closure is verified against the extracted filesystem

Candidate verification must not grep archive listings for library
paths: merged-/usr layouts make the interpreter reachable only
through in-root symlinks (`lib64 -> usr/lib`, `usr/lib64 -> lib`,
interpreter at `usr/lib/ld-linux-x86-64.so.2`), which produced a
confirmed false positive on a valid physical candidate.
`verify-initrd-elf-closure.py` instead resolves every path inside
the extracted initramfs root (absolute symlink targets are
re-rooted at the initramfs root and never resolved against the
host; `..` traversal above the root, dangling links, and symlink
cycles fail closed), checks exact soname identity, and walks the
recursive DT_NEEDED closure using loader search semantics
(RPATH only without RUNPATH, RUNPATH per needing object, $ORIGIN
expansion only, default trusted dirs /lib64, /usr/lib64, /lib,
/usr/lib; ld.so.cache is rejected, matching the runtime hook).
Mandatory runtime helpers and the dlopen'ed TPM TCTI device
backend are required, static binaries need no interpreter, and
missing readelf fails closed. Extracted binaries are never
executed during verification.

## FAT inode numbers are mount-instance volatile

Linux vfat inode numbers are not stable across mounts: each fresh
mount of the same FAT filesystem allocates inode numbers from a
per-mount counter (verified empirically on the fixture ESP image:
successive ro/rw mounts of the identical image reported increasing
inode numbers for the same directory, while bind mounts preserve the
source inode). The unlock-time initramfs ESP mount and the
finalize-time ESP mount are normally different mount instances, so
`verify_guest_boot_source` must not require the approval directory
inode recorded in the handoff to equal the finalize-time inode.
The retained binding is the ESP device (`st_dev`), reopen-under-lock
directory identity, mountinfo source verification, and
MSDOS_SUPER_MAGIC, plus the handoff signer/policy/root/tuple
bindings. The recorded inode remains in the handoff schema for
diagnostics only.

## Disposable issuer owns authorization sessions

The approved design moves the sensitive authorization exchange into the
issuer. The coordinator presents authenticated plans and gets typed
outcomes. It does not receive a grant, session handle, or saved context.
Preserve the writer, approval, Secure Boot and deletion authority boundaries.
The disposable quiescence candidate is an exclusive supervisor stop/reap
and restart of the same simulator state with `Startup(CLEAR)` (distinct
from `TPM2_Clear`). Do not infer an equivalent physical-TPM mechanism.

## Unsupported revocations block admission

For the OVMF development profile, reject a `dbx` baseline containing
revocation list types the verifier does not enforce. Exact X.509
revocation compares certificate bytes independently of whether the
certificate can serve as a supported signer. TBS-hash matches remain
conservatively revoked; this does not establish timestamp or other firmware
policy parity. Revalidate new revocation support with the admitted
firmware profile.

## Production coordinator build gate

The guest proves parts of the tuple lifecycle in a controlled environment.
The production path needs reboot-safe approval publication, trusted enrollment
admission, a supported firmware profile and a production issuer. Keep the
mutating coordinator behind an explicit `guest-coordinator` build feature
until those review gates close. A standard diagnostics or
`initramfs` release build must not ship the guest coordinator.

### Issuer reservation and trust

Persist the writer reservation before invoking the signer. Treat a missing
ledger as a recovery or enrollment condition. A predecessor observation
leaves an outstanding reservation in place: neither elapsed host time nor
a repeated PCR/NV read proves a previous TPM session was retired. Permit
successor reconciliation with an exact trusted anchor observation. The
initial local design deliberately sacrifices automatic retry after an
unresolved grant; a future retry mechanism needs independent evidence of
session retirement and durable serialization across restart. See the
[authority lifecycle design](AUTHORITY_LIFECYCLE.md) for custody and the
limits of a single-host deployment.

The listener wrapper persists a reservation and witness checks before invoking
`WorkerSessionLease`. `WorkerRetirementTracker` (`no-export` worker model) tracks active sessions and refuses predecessor retry while a session is live or dropped without confirming flush/exit (`confirm_session_retired`). `FreshnessWitnessLedger` binds an extend-only secondary NV witness commitment (`issuer_witness_commitment`) so `SerializedGrantAuthority::retry_uncommitted_with_proofs` permits predecessor retry only when both live TPM witness freshness and worker session retirement hold.

### Firmware authority is profile-specific

Keep the custom verifier scoped to the OVMF diagnostic and disposable
guest path. Do not extend it to implement general Authenticode or enroll a
physical profile on the strength of parser tests. The profile consumes the
exact `EFI_SIGNATURE_DATA` (owner GUID and DER), not a certificate-only alias.

| Implementation | Appropriate role | Gap for authorization |
| --- | --- | --- |
| [`sbsigntools` / `sbverify`](https://git.kernel.org/pub/scm/linux/kernel/git/jejb/sbsigntools.git/) | Independent build check that an EFI artifact verifies against its expected certificate. | A supplied certificate is not the target's `db`, `dbx`, and timestamp policy; the CLI lacks the firmware authority event. |
| [`osslsigncode`](https://github.com/mtrojnar/osslsigncode) / OpenSSL | Reuse Authenticode/CMS and certificate primitives and compare with a second implementation. | Authenticode verification with OpenSSL trust inputs does not identify the EFI signature list entry selected for PCR 7. |
| [EDK II verification](https://github.com/tianocore/edk2/blob/master/SecurityPkg/Library/DxeImageVerificationLib/DxeImageVerificationLib.c) | Pinned OVMF differential oracle for image hashes, revoked X.509 chains and timestamped revocations, plus the measured authority event. | It calls firmware variable, device-path and measurement services. It is not a portable host verifier for arbitrary vendor firmware. |
| [shim](https://github.com/rhboot/shim/blob/main/verify.c) | A verifier when shim is actually in the measured chain. | Its vendor databases and additional trust policy change the decision; it does not model direct systemd-boot. |

Prefer established crypto verification for any production path and use
measured firmware behavior to validate its policy adapter. A boolean
`signature valid` is insufficient for an authority measurement.
Enrollment must pin firmware identity and profile separately from the
candidate bundle. Fresh attestation must bind the pinned device, boot
chain, firmware code/configuration and Secure Boot evidence to the
observed PCR bank. Replay the event log and verify event payloads
against independently read variables and selected artifacts. Keep absent
`dbx`, unavailable `dbx`, and empty `dbx` as separate observations.
DMI strings and supplied profile names are metadata, not attestation.

### Omarchy publication boundary

Build the production UKI independently of the Type 1 publisher. The package
transaction is an input to eligibility, not authorization to replace a live
entry. A privileged service must admit a stable package state, preserve the
previous UKI, and drive publication and boot selection only from the verified
rollout. Enable a package hook only after confirming the supported Omarchy
version has a way to delegate or disable competing publication. The fixture
shell script and caller-supplied status are not eligible integration seams.

### Approval publication before the TPM write

The successor must be independently readable from early boot before each
`NV_Extend`. A forward-recovery journal on encrypted root cannot satisfy this
condition. Use separate immutable approval files for the current and proposed
anchor, indexed by the exact SHA-256 anchor value. The lookup key is only a
locator: early boot verifies the signed envelope, pinned installation key,
signed anchor, tuple, and root binding before using it. Reject malformed or
ambiguous records for the selected anchor. Never fall back to an old anchor
when the live anchor is readable.

At transition, keep the last verified UKI boot-selectable under a distinct
entry. Write and verify the new approval and candidate bytes before requesting
a writer grant; publishing the candidate's pending boot selection is a
separate operation after reconciliation proves the transition anchor. A
failed candidate must be able to boot the previous entry under the transition
approval. At finalization, durably publish the candidate-only successor
approval before requesting its grant. Retain repair inputs until the live
anchor and exact durable publication agree. Interrupted or unacknowledged
writes require observation and reconciliation before any further grant.

The guest implements this layout with a FAT32 `RENAME_NOREPLACE` publication
barrier and readback through the same held directory descriptor. Its signed
initramfs exposes the real ESP read-only to the helper. Its verified runtime
handoff pins the expected device and running enrollment for the coordinator.
The test harness chooses independently discoverable Type 2 entries; production
default and one-shot ownership remain to be integrated. Cleanup removes only
protected staging inputs; obsolete ESP generations remain inert under TPM
policy until a separate reviewed space-reclamation design exists.

This design requires a helper that implements the new lookup in every
retained normal boot image before the first advance using it. No assumption
that an older helper can read new approval layout is permitted. A reported
writeback error blocks mutation until authenticated repair; the ability to
reread cached bytes is not equivalent to a verified repair.

## Exact tuple rollout: approved direction

systemd 262 PCR-lock constructs a singleton `PolicyPCR` for fixed registers and a separate `PolicyPCR`/`PolicyOR` per varying register before `PolicyAuthorizeNV`. See the audited `~/Projects/pcrlock-audit/tpm2-util.c` at `tpm2_calculate_policy_super_pcr` and `tpm2_pcrlock_policy_super_pcr`. The prediction generator iterates component variants independently per PCR (`pcrlock.c`). Multiple changing PCRs can therefore authorize mixed tuples if those states are reachable. Software validation after boot cannot narrow this. Stock unlock cannot replay a custom whole-tuple OR transcript by changing only the NV payload or JSON.

**Approved:** use minimal tuple-aware early unlock with a TPM-anchored revocation mechanism. Stock separate `linux`/`initrd` Type 1 does not provide an authenticated password prompt or authenticated helper: an unmeasured or changed initrd can run even when TPM unseal fails. Prefer a Secure Boot-signed UKI with the kernel, initramfs, command line and early helper inside the signed object. Retain systemd-boot and Omarchy's boot/snapshot integration where supported. Type 2 UKI discovery or a Type 1 entry referring to a UKI are candidates for disposable boot validation; the latter does not retain separate initramfs delivery. A separate-artifact design would require a trusted first stage that authenticates every effective input before executing it or accepting a passphrase, and controls other boot paths. That introduces another trusted verifier with no demonstrated advantage here.

- A stock slot per tuple can provide exact authorization but restoring an old header can restore a revoked slot. It does not meet the approved revocation requirement on its own.
- Standard signed PCR policy provisioning alone has the equivalent problem with older signed approvals. Erasing files is not revocation.

### TPM anchor and policy

Use an initialized SHA-256 `TPM_NT_EXTEND` index with synchronous persistence, policy-only write, index read, and platform creation with `POLICY_DELETE`. Verify that platform authorization can provision this safely and keep deletion authority separate and out of normal runtime. There must be no ordinary undefine route and no reusable genesis credentials. Initialize with a fresh installation commitment and pin the **written** Name, since first extend changes it. On clear or anchor loss, enter authenticated recovery; recovery re-enrolls in a new provisioning domain. Use a nonduplicable, policy-only sealed object under the storage hierarchy so a clear/seed change invalidates historical blobs. Equivalent Names do not prove continuity if deletion and recreation are possible.

Each action extends `H(oldAnchor || commitment)`, with the commitment domain-separated by phase and bound to a random attempt nonce, immutable enrollment/artifact intent, pre-publication boot ID and complete old/new tuples. Never sign multiple plans for the same successor and never sign arbitrary digests or a replacement tuple set at the **current** anchor. Preserve signed approval data for the old and candidate boots at the transition anchor, then advance to an anchor whose approval covers only the candidate. A failed update can eventually be canceled with an explicitly authorized **forward** extension to an old-only epoch; that path is not implemented.

On each unseal, run one `PolicyPCR` over all chosen SHA-256 PCRs, then `PolicyOR` over the ordered old and candidate branch digests if two distinct tuples are intended. Run `PolicyNV(EQ, offset=0)` against the current 32-byte anchor, verify the installation approval for `H(approvedPolicy || policyRef)` with TPM `VerifySignature`, then run `PolicyAuthorize` and `PolicyCommandCode(Unseal)`. Bind a fixed installation-and-purpose reference and the exact TPM signer Name into the sealed object's policy. Maintain distinct Secure Boot, TPM approval and TPM writer authorities. This transcript follows the [TPM command reference](https://github.com/microsoft/ms-tpm-20-ref/tree/main/TPMCmd/tpm/src/command).

`PolicyNV` is a point-in-time check. Use fresh one-shot sessions, flush them on every exit, and close the authorized early PCR phase before enabling runtime writes. For writing, `AnchorPolicy` compiles a 3-branch `PolicyOR` (`genesis`, `extend`, `delete`) without platform-password runtime dependency:
1. One-shot genesis (`PolicyNvWritten(false)` -> `PolicySigned(writer_signer, genesis_ref)` -> `PolicyCommandCode(NV_Extend)`), permanently disabled once `TPM2_NV_Extend` sets `TPMA_NV_WRITTEN`.
2. Close-gated extend (`PolicyPCR` on `EARLY_UNLOCK_CLOSED_EVENT`-extended tuple -> `PolicyNV(EQ, offset=0)` on predecessor -> `PolicyCpHash` on `nv_extend_cphash(active_name, commitment)` -> `PolicyAuthorize(writer_signer, write_policy_ref)` over `write_approved_policy` -> `PolicySigned(writer_signer, grant_ref)` bound to `nonceTPM`, exact `cpHash`, and non-negative TTL so no reusable `PolicyTicket` can be produced -> `PolicyCommandCode(NV_Extend)`).
3. Offline deletion (`PolicySigned(delete_signer, delete_ref)` -> `PolicyCommandCode(NV_UndefineSpaceSpecial)`).

Keep `writer_signer`, `approval_signer`, and `delete_signer` pairwise distinct alongside domain refs (`genesis_ref`, `write_policy_ref`, `grant_ref`, `delete_ref`, `unseal_policy_ref`), enforced by `AnchorPolicy::validate`. Isolate writer authority over a separate channel (`StreamGrantAuthority` / `virtio-serial` in the guest harness), serialize cooperating access under `GlobalTransactionLock`, read before and after, and reconcile interrupted extends before retrying (`ExtendOutcome::AlreadyCommitted`).

The lifecycle fixture confirmed that an already-approved session can still unseal after `NV_Extend`. It checked that the TPM held a saved policy session, copied its serialized context before the PCR 11 close event, and restored it afterward. The restored session was rejected when `Unseal` executed (`TPM_RC_PCR_CHANGED`), proving a command-time check in the tested implementation. `PolicyPCR` records the update counter that survives policy authorization and context save; the subsequent extend invalidates that counter. This is not a proof for every physical TPM or reset/suspend, fast-resume, or firmware path. Runtime mutation must be gated on that close event and scheduled handoff, with the phase change also enforced on failure exits. The fixture uses separate hierarchy secrets for test-only administration; its authorization is not the production write-grant design. The simulator reset its platform authorization during `Startup(CLEAR)`. Do not rely on a runtime-set platform password surviving boot. Require independent deletion authorization and verify whether the target firmware permits creating and controlling the protected index without leaving a replay route.

The helper rejects a zero PCR update counter and verifies that closure changes both PCR 11 and the counter. In the TPM reference implementation, `CheckPolicyAuthSession` calls `SessionPCRValueIsCurrent` at the protected command, and a zero saved counter is a sentinel for no counter binding. A matching closed PCR tuple alone is not the complete session-lifetime check.

### Boot artifacts, detached approvals and recovery

- The trial selection is SHA-256 PCRs 4, 7, 11 and 12 at the exact unlock phase. Measure actual unlock-time events in a disposable boot, including PCR 9 for external initrds and PCR 13 for system extensions where applicable. Reject or exclude every external executable/configuration input outside the verified boundary; adjust the mask or ordering if exclusions cannot be proved.
- Sign the self-contained UKI first. Provision the sealed object and pinned public definitions before signing, so that the enrollment can be embedded without a PCR dependency. Compute prospective measurements (`omafaze-disk prospective-tuple` / `src/boot/prospective.rs`) from those **final bytes** (PE32+ Authenticode + pre-UKI loader/TCG2 event-log baseline for PCR 4, OVMF Secure Boot authority/event-log baseline for PCR 7, canonical `systemd-stub` section measurements rejecting `.pcrsig` and duplicate sections for PCR 11, and empty PCR 12 for self-contained UKIs), then generate bounded detached approvals. The helper checks a separate domain-separated signature over exact approval metadata, which binds the intended volume, header and slot, in addition to the TPM policy signature. Do not embed a signature or approval in an image or sidecar measured by the policy it authorizes; even a UKI `.pcrsig` can alter PCR 4. Reading guest PCRs for signer input is a fixture shortcut, not the production provisioning protocol.
- The helper uses a salted policy session with response encryption, drops the credential after the selected libcryptsetup activation, and closes the early phase before reporting success. The handoff binds boot ID, anchor, artifact/enrollment identity and unlock tuple. Late verification must account for later PCR phase extensions and reject fallback or stale evidence.
- A normal boot failure must not prompt for the reusable recovery secret. Use independently authenticated recovery media under operator control, usable without the TPM. A signature on the normal UKI does not prevent some other firmware-trusted image from spoofing a prompt. Document and test the recovery trust path and account for alternative firmware-trusted boot routes before making phishing-resistance claims.
- Migration from any historical automatic slot that wrapped the same volume key requires rekeying or moving to a fresh encrypted volume. Keep manual recovery. Bind the intended header/token/slot identity to the authenticated manifest before activation. Old ciphertext and copied secrets cannot be revoked retroactively. Verify whether the platform can safely manage an enrollment, trust policy and recovery boot without relying on current disk state.

### Omarchy integration

- Installed `/usr/share/omarchy/bin/omarchy-boot-rebuild` invokes `/etc/boot/hooks/pre.d` before mkinitcpio, runs `omarchy-boot-sync import` on completed inputs, then calls `sync`. `omarchy-boot-sync` contains both Type 1 and UKI publishers. A pre-hook cannot verify an initramfs that has yet to be built; identify a supported staged-input boundary before integrating. Preserve snapshot and restore entrants and model recovery boots separately.
- The installed `omarchy-boot-sync` selects the separate Type 1 renderer when Secure Boot mode is enabled. The UKI path writes the image directly to the boot filesystem and can immediately select it. `OMARCHY_BOOT_DEFER_DEFAULT` is an internal switch used by mode changes; it does not expose an independently staged signed candidate. Production integration needs a supported staging/commit seam or an explicitly coordinated owner for the signed boot entries. Do not reuse `secure-disable`, which is not a viable Secure Boot-preserving integration.
- The independent staging prototype builds signed test images away from the live boot menu and copies completed images and detached approvals onto a guest ESP. The installed native interface cannot provide that boundary. For Omarchy, prefer a supported upstream staged-image/commit extension that preserves native package/snapshot ownership. An independent publisher remains viable if it owns a distinct entry namespace and can negotiate default selection and update ordering with Omarchy; do not make both tools independently rewrite the same default. Carry a downstream patch only if both approaches fail.
- The upstream staging interface should return the exact signed UKI bytes or an immutable identifier and digest, the intended entry/profile, and the package and snapshot generation. Commit should recheck that generation and activate only the approved image. Keep construction separate from publication, retain the previous boot until finalization, and establish one lock order across the outer update orchestrator and the two tools. Snapshot entries that are no longer authorized can remain available through explicit authenticated recovery; the snapshot feature must not silently reapprove obsolete measurements.
- `src/boot/omarchy_staging.rs`, `scripts/omarchy-staging-prototype.sh`, and `scripts/test-omarchy-staging.sh` implement and verify that contract (`stage`, `commit`, `finalize`, `cancel`, `OMAFAZE_OUTER_LOCK` -> `OMARCHY_BOOT_LOCK`, generation-checked commit, `<anchor>.bundle` `SignedApprovalBundle` envelopes, unified `omafaze-<sha256>.efi` entry naming, `--rollout-status` status checking instead of env flags, and non-reapproving snapshot classification via `classify_snapshots`) strictly under `OMARCHY_BOOT_TEST=1` in scratch paths away from host `/var/lib/omarchy/boot`, `/boot`, and `/efi`.
- Use pinned `tss-esapi` 8 prerelease for `PolicyNV`; 7.7 lacks the command. The prerelease and system TSS/cryptsetup version matrix need release review. The lifecycle fixture retains independent `tpm2-tools` verification.

### Phase 1 review security hardening

- Separate issuance CLI (`omafaze-disk prospective-tuple`, requiring an explicit `FirmwareProfile`, `loader`, `pk`/`kek`/`db`/`dbx`, and single `authority_esl` without raw hex overrides) from diagnostic inspection (`preflight` and `diagnostic-tuple`). Never admit staged candidates whose target Secure Boot baseline or embedded `EmbeddedEnrollment` (`enrollment.json`, `signer.pub`, `sealed.pub`, `sealed.priv`, optional `root_uuid`) fails verification.
- Authenticate signed `RolloutAuthorities`, epoch `Approval`s, and writer policy signatures in `verify_stage_inputs` before parsing untrusted PE, Authenticode, X.509, or `newc` cpio candidate payloads. Bound `WIN_CERTIFICATE` counts, embedded certificates, ESL sizes, crypto work (`CryptoBudget(64)`), RSA key shape (`2048`/`3072`/`4096` and odd `<=4`-byte exponent `>=3`), and fail closed on ambiguous multiple-chain authorization or any `dbx` match across multiple signatures.
- Serialize writer grant issuance per `(nv_index, anchor_name)` with a `PendingCommit` unreconciled gate (`SerializedGrantLedger`/`SerializedGrantAuthority`) requiring live TPM NV reconciliation before granting another mutation, and enforce root-owned non-writable transport ancestor chains, `O_PATH` pinned Unix socket connection, `socket_peercred` UID checks, `virtio-ports` `omafaze.grant` + `major:minor` binding, and a single shared monotonic deadline across the full coordinator/writer exchange.
- Verify `tmpfs` (`fstatfs` + `/proc/self/mountinfo`) for `/run/omafaze-disk/boot`, re-verify LUKS `rdev` + raw header SHA-256 and DM backing `/sys/dev/block/<M>:<m>/slaves` pre- and post-activation in `early_unlock` (deactivating on mismatch), and require `/proc/self/mountinfo` `/` root provenance from `/dev/mapper/omafaze-root` across `ext4` and `btrfs` before finalization. `SensitiveData` wraps `zeroize::Zeroizing<Vec<u8>>` for Rust-side drop zeroization across all exit paths; `tss-esapi` `Context::unseal` allocates an internal C `TPM2B_SENSITIVE_DATA` freed via `Esys_Free` without explicit C wiping because `mut_context()` is private.

### Native Omarchy, Btrfs/systemd 262, and packaging decisions

- Real `systemd` `262.1-1`/`262.2-1` `systemd-stub` unconditionally synthesizes a 32-byte `/.extra/boot-secret` regular file alongside `os-release` and `profile` when EFI RNG or `LoaderSystemToken` is available. `early_unlock::reject_companion_inputs` permits `/.extra/boot-secret` iff it is a regular file (`is_file()`) of exact length `32`, while still rejecting `credentials`, `global_credentials`, `sysext`, `global_sysext`, `confext`, `global_confext`, and any other file or non-regular entry.
- Real `mkinitcpio` (`bsdtar --format=newc`) emits archives with `nlink == 0` alongside concatenated uncompressed microcode + zstd-compressed initramfs segments and omitted or present `TRAILER!!!` segments. `prospective::extract_candidate_enrollment` accepts `nlink <= 1` while still rejecting `nlink >= 2` hardlinks.
- Real Omarchy Btrfs root (`@` on `/dev/mapper/omafaze-root`) plus FAT32 ESP (`/boot`) requires `verify_esp_mount` (`vfat`), `verify_dm_slave_devs`, and `verify_btrfs_backing_devices` (`/sys/fs/btrfs/*/devices/*`) rejecting multi-device Btrfs pools and slave mismatches. `integrations/omarchy/mkinitcpio-hook-omafaze-disk` masks `systemd-pcrphase{,-sysinit}.service` before `switch_root`, binds `/boot` read-only for early unlock, refuses `omarchy.restore=` and snapshot root subvolumes (`subvol=*/.snapshots/[0-9]*/snapshot` and `subvol=.snapshots/[0-9]*/snapshot`), and powers off on failure without falling back to a passphrase prompt.
- Because Arch kernel upgrades run `kernel-modules-save/restore` retaining the running `/usr/lib/modules/<old>/vmlinuz` until reboot, `integrations/omarchy/omafaze-omarchy-sync` discovers candidate kernels via `pacman -Qql linux-omarchy` + `sort -V`, resolves `omafaze.grant` via `/sys/class/virtio-ports/vport*/name` (`/dev/vport*`) without symlinks (`open_grant_transport` rejects symlinks), keeps `90-omarchy-omafaze-rebuild.hook` strictly limited to `prepare-candidate` (never updating `loader.conf` prior to approval), and classifies Snapper snapshots as `recovery_only`.
- Arch PKGBUILDs linking `zstd-sys` static C objects (`packaging/arch/PKGBUILD`, `packaging/arch/integration/PKGBUILD`) require `options=('!debug' '!lto')` so `/etc/makepkg.conf`'s default `lto` flag does not emit GCC GIMPLE IR rejected by `rust-lld` (`ZSTD_decompressStream`).

### Secure Boot efivar namespace provenance (Gate 8)

- The canonical `EFI_GLOBAL_VARIABLE_GUID` `8be4df61-93ca-11d2-aa0d-00e098032b8c` (UEFI Specification Section 3.3, global-variable namespace) is authoritative for `SecureBoot`/`SetupMode`/`PK`/`KEK` on all firmware, including both QEMU/OVMF and Lenovo 83UR / Insyde BIOS TTCN19WW. `EFI_IMAGE_SECURITY_DATABASE_GUID` `d719b2cb-3d3a-4596-a3bc-dad00e67656f` is authoritative for `db` and `dbx`.
- Earlier Gate 8 revisions mistakenly recorded a non-specification GUID (`8be4df61-93ca-11d2-aa4d-00a0c95c7b0d`) as canonical and DMI-gated the real specification GUID as an Insyde alias. That erroneous GUID is removed from active code paths (`src/boot/mod.rs` defines the single shared constants and selector used across early unlock, issuer, and transaction checks); `db`/`dbx` retain the existing DMI-gated global-GUID alias fallback in `lib-efivar-db.sh` and `omafaze-auto-reconcile` while failing closed on disagreement.
- Unified discovery policy across Rust, Python, and shell: match `{name}-` prefix exactly (`SecureBootData-*` never matches `SecureBoot-`), compare GUID suffixes case-insensitively, require regular non-symlink files (`O_NOFOLLOW` / `! -L && -f`), ignore same-name variables under non-allowlisted GUIDs (never trusted; fail closed if no allowlisted copy exists), and fail closed whenever two allowlisted (including case-variant) copies disagree. Unit tests cover spec-only, legacy-`aa4d`-only, disagreeing case-variant duplicates, unknown GUIDs, and prefix collisions.

### Gate 8 Stage 1/2 calibration and provisioning decisions

- **PCR 7 associated-authority replacement (calibrated):** prospective PCR 7 retains logged authority events that precede the first BSA (the loader's own signer event on the Gate 8 host) and replaces only the authority event associated with the final loaded image with the computed candidate-signer event. Appending unconditionally double-counts on UKI-boot logs; excluding all authority events loses the loader event. Both Rust (`insyde_pcr7_replay_excl_final_image`) and the Python predictor implement this and agree byte-for-byte from Type #1 and UKI logs.
- **PCR 9 exclusion stands:** the combined initrd measured into PCR 9 includes a boot-secret cpio derived from a boot-services-only EFI variable, not prospectively computable from OS data. PCR 9 remains diagnostic; the enrolled tuple binds the embedded initrd via PCR 4 Authenticode and PCR 11 section hashes instead. The boot-secret mixin file is treated as root-trusted ESP input (ESP write access is root-equivalent under existing assumptions).
- **PCR 11 unlock boundary is reconstructed, not sampled:** G1 established stub/sysinit/ready folds and event-log sequencing; actual early-unlock timing (pcrphase vs cryptsetup order in initramfs) remains a G3 operational proof obligation (successful policy-bound unlock), with preserved passphrase fallback making a wrong fold fail safe.
- **efivarfs reads are sequential-only in tooling:** GNU `cp` fails on efivarfs (`Illegal seek`); all script-side efivar reads use `cat` with size verification. `db` variable selection mirrors the Rust issuer allowlist (canonical security GUID; Insyde namespace only when DMI-bound to the Gate 7 identity).
- **Distinctness means signed-content difference:** calibration/prospective candidates are distinguished by Authenticode (and section payloads), not raw file hash — sbsign regenerates the PKCS7 table per run, and byte-for-byte reproducibility is neither expected nor claimed. Prospective candidates carry an inert `omafaze.stage1_marker` cmdline token guaranteeing a payload difference.
- **G2 allocation is fixed and collision-checked:** anchor `0x01500141`, witness `0x01500142`, writer `0x81000141` (RSA-2048), delete `0x81000142` (RSA-3072); genesis costs exactly 2 cumulative debits. Nonstandard allocations require an explicit documented override. Release production binaries must not enable `fault-injection`, `isolated-production-test`, `disposable-issuer`, `fixture-signing`, or `physical-fixture` features (verified by help-surface and string inspection at G2 preparation).
- **Outstanding risks are gate-classified, not G1-accepted:** unsigned Type #1 fallback initramfs, dbx/dbxDefault enforcement, NV endurance, and ledger-under-root-TCB residuals are tracked as separate cutover blockers; G1 passage does not accept them.

### Production bundle authorization without fixture writer signatures (G3 deployment)

- **Writer signatures are execution-time, not bundle-time, in production.** Bundle `*-write.sig` files were a fixture artifact (software writer in the guest harness). The production execute path (`extend_with_enrolled_writer`) already recomputed the exact write-approval signature internally from the verified staged intent and verified it against the enrolled writer public key before `PolicyAuthorize`; the bundle-supplied value was ignored. Stage therefore treats writer signatures as optional: when a fixture bundle supplies them they are verified; production bundles supply none, and no signing oracle or generic digest-signing command is introduced. Authorization binding is unchanged: offline approval-signer approvals (metadata + policy signatures) are verified at stage and re-verified at execute preparation, and the writer signature is computed inside the issuer session only from the staged intent's closed tuple, predecessor anchor, commitment, anchor Name and write-policy ref, under the existing same-epoch/reservation/debit/replay controls.
- **Genesis activation from a recovery boot** needs no live Omafaze handoff: when the handoff file is absent (not merely invalid), transition preparation trusts the staged intent + closed-phase PCR check + verified predecessor publication instead of a live handoff file — but **only for the genesis transition** (predecessor anchor == genesis anchor derived from the protected provision intent; post-genesis rollouts always have a live handoff and a missing one fails closed). A present-but-mismatched handoff still fails closed. Publication-directory identity is re-derived from the live ESP mounts in that case. The predecessor publication itself is the initial approval for the predecessor (recovery) tuple at the genesis anchor, published to the ESP approval directory during bundle assembly.
- **`rollout-status` idle is a first-class state:** `Phase::Idle`/`AnchorPosition::Idle` when the active repository holds no canonical rollout files; partial state (intent without journal, etc.) still fails closed. The transaction lock directory under `/run` is securely created on demand (existing components verified, never repaired) so status/staging work from native and recovery boots.

### Staged preflight log is the live predecessor log (G3)

The bundle's `target-event-log.bin` is staged evidence for two
distinct Rust checks that must consume the *same* log: candidate
derivation (prefix/trailing/PCR7-exclusion) and predecessor
preflight (observed replay vs predecessor tuple). It is therefore
the live recovery-boot log the predecessor tuple was derived
from, not the historical Type #1 prediction baseline used at
candidate prep. Assembly parity-checks that live-log candidate
derivation reproduces the prep tuple; stage enforces both
equalities fail-closed. No schema change and no genesis
exception: the Type #1 log remains an offline prediction
cross-check only.

### Embedded executable provenance distinguishes packaged vs repo binaries (G3)

The mkinitcpio install hook embeds the installed packaged
`/usr/bin/omafaze-disk`; the staged verified repo copy is used
only for host-side prospective computations. Prep establishes
the expected embedded hash before construction (explicit pin >
package-archive extraction > recorded installed hash), requires
the installed binary to match, and sync records it in the
generation receipt. Verification resolves the same expectation
independently. The two hashes are never conflated or silently
derived from whichever binary is present.

### Deterministic PCR11 boot-phase forms (G3)

Signed tuples keep their raw stub PCR11 (unseal/handoff
identity) and `closed()` keeps its exact early-unlock
meaning. Userspace transaction boundaries additionally
accept exactly one deterministic progression per predecessor
kind: genesis predecessors present stub -> sysinit -> ready
(`genesis_runtime()`, gated by provision-intent genesis
derivation); enrolled boots preserve `closed()` exactly via
initramfs phase-service masking and accept no runtime
variant on the supported Omarchy profile. PCR4/PCR7/PCR12
equality is required in every form; handoff verification
still binds the exact closed form. No arbitrary extension
history is ever accepted.

### Recovery-context cancellation (G3/G4)

A committed transition whose candidate cannot boot (no trusted handoff can exist) may be forward-cancelled from recovery context. At genesis, this is the genesis predecessor boot; post-genesis, when bounded fallback lands on the independent recovery UKI (`omafaze.fallback=<entry>.efi` extracted from the staged, manifest-verified candidate UKI), `CancelIntent` at the transition anchor accepts either the predecessor UKI forms or the verified fallback UKI (verified via `verify_signed_uki`, absence of `omafaze.unlock=`, and `TargetBaseline` tuple derivation), in `closed()`, `genesis_runtime()` (`sysinit -> ready`), or `genesis_sysinit()` (`sysinit` only, e.g. emergency mode when old recovery kernel modules are pruned from root). Missing/corrupted candidate publication on the ESP does not block `CancelIntent` (the exact predecessor UKI named by `cancel_approval` is verified instead), while `FinalizationIntent` and `TransitionIntent` phase/handoff bounds and `predecessor_phase_form`/`candidate_phase_form` remain strictly unchanged. Live PCRs are enforced by `PolicyPCR` with the enrolled writer recomputing its signature in-session over the verified live tuple.

### Admission vs revocation cmdline validation (G3)

New-candidate admission (stage, transition, finalization)
applies the full current cmdline contract, including
mandatory `omafaze.esp`. Historical-artifact verification
for authenticated cancellation and terminal cleanup applies
the same checks except that a *missing* esp selector is
tolerated in a candidate committed before the contract
existed (present-but-malformed selectors still reject).
The mode is derived from durable transaction phase
(CancelIntent/Complete = revocation context), never from
operator assertion, and cannot authorize a new transition
or finalization. This prevents validation upgrades from
stranding committed transactions without creating a general
policy-version framework.

### Finalize before discarding the active rollout

An idle repository and a matching candidate image are not evidence
that the issuer finalized that candidate. Sync requires a consistent
`Complete` at the live final anchor before updating the default and
retains the active rollout until the default update is durable. If
the rollout has already been cleared, a retry refuses default
advancement and preserves the receipt. The evidence collector
requires a fresh finalized boot; mutable loader selection is not a
substitute for the handoff's anchor binding.

## OVMF dbx migration admission

M3A authorizes preparation and validation only. Keep the existing issuer,
approval signer, root binding, anchor/witness, and LUKS enrollment.
Validate the predecessor using the unchanged measured-boot verifier and
derive a successor from the signed EFI dbx append and otherwise identical
Secure Boot databases. Bind the exact update container and both database
digests to the signed rollout through the nonce; reject a re-encoding
even when the signed ESL bytes are the same. Version 2 intents belong
only to validation and are refused at stage, active-state load, and sync
deployment. Applying dbx can make the old tuple unbootable, so the
existing old-only cancel authorization is insufficient after application.

### Migration cancellation admission and deployment gate (M3B)

Old-baseline migration cancellation (`schema_version == 2`) fits the
existing `Anchor` + `Witness` + `Issuer` + `writer_signer` +
`approval_signer` + `cancel_anchor` + `previous_boot_tuple`
authorization architecture without TPM NV resets or synthesized
predecessor approvals, subject to two strict invariants:

1. **Platform-evidenced admission (`efivars`, never phase markers):**
   TPM 2.0 `PolicyPCR([4,7,11,12])` + `PolicyNV` cannot inspect UEFI
   NVRAM `dbx` directly and does not observe same-boot `SetVariable`
   writes until reboot. Therefore every cancellation boundary
   (`request_migration_cancel_in`, `authorize_cancel_boot_phase_in`,
   `drive_active_rollout_in`, `with_issuer_preparation_in`,
   `clear_completed_rollout_in`, `omafaze-coordinator request-cancel`,
   and `omafaze-omarchy-sync cancel-transition`) independently reads live
   `SecureBoot`, `SetupMode`, `PK`, `KEK`, `db`, and `dbx` via
   `O_NOFOLLOW` regular-file opens, derives fallback recovery tuple
   predictions against `predecessor_dbx` (`derive_predecessor_ovmf_tuple`),
   and admits old-only cancellation **only** when `dbx` matches the
   exact `Predecessor` bytes and `0x27` attributes (or absent when
   predecessor was empty). Active `Target` `dbx`, unexpected/reordered/appended
   entries, attribute drift, missing/tampered recovery UKI, or
   unusable PCRs fail closed before any writer grant, NV extend,
   `loader.conf` edit, or `clear-complete`, preserving `/var/lib/omafaze-disk/{active,issuer}`
   and recovery UKI access. Lower-level `request_cancel` and coordinator
   `request-cancel` without `--esp-uki-dir` / `--esp-approval-dir`
   reject `schema_version == 2`.
2. **Deployment remains disabled; future Insyde/recovery constraints:**
   `stage_rollout`, non-cancel `Command::ReconcileProtected`, and
   `omafaze-omarchy-sync` `deploy-transition`/`finalize-boot` continue to
   refuse `schema_version == 2` until operator review and downstream
   stages complete. Future **Insyde predictor extension** must prove
   vendor-specific active/default `dbx`, PCR 7 authority, and packed
   PCR 12 models under DMI-bound GUIDs and enforce the identical
   pre-`dbx`-only cancellation gate; future **full recovery recalibration**
   must authorize re-enrollment from live post-`dbx` measurements under
   separate approval and never synthesize predecessor approvals or reset
   NV counters.

### Migration ownership & TOCTOU closure (M3B closure)

- **Explicit migration ownership (`migration-ownership.json`):** `schema_version == 2` active rollouts require a protected `MigrationOwnershipRecord` (`PreUpdateCancelable`, `CancellationInProgress`, `FirmwareUpdateCommitted`) bound to exact `intent_sha256`, `manifest`, `transition_anchor`, `cancel_anchor`, `final_anchor`, `predecessor_dbx_sha256`, `target_dbx_sha256`, and `dbx_update_sha256`. `schema_version == 1` active directories forbid `migration-ownership.json`.
- **Mutual exclusion & irreversible commitment:** Cooperating migration cancellation claims `CancellationInProgress` inside `GlobalTransactionLock` + `Storage(active)` only after live `efivars/dbx == Predecessor` and closed predecessor tuple verification; cooperating firmware updates must call `transition_to_firmware_update_committed_in` (currently exposed only via `test_support::commit_migration_firmware_update_for_test` while deployment remains disabled) before triggering UEFI updates or ESRT capsules, permanently disabling cancellation even if live `efivars/dbx` still reads `Predecessor` until reboot.
- **No false atomicity claim & defense-in-depth revalidation:** Userspace locks (`omafaze-omarchy-sync`, `GlobalTransactionLock`, `Storage(active)`, `Storage(issuer)`) cannot prevent non-cooperating privileged EFI variable writers or make EFI variable reads and TPM `nv_extend` atomic. Protected paths therefore retain `O_NOFOLLOW` `efivars` + `dbx` revalidation at `request_migration_cancel_with_checkpoint_in`, `before-approval-publication`, `before-issuer-admission`, `before-witness-extend`, `before-session`, `before-nv-submit`, `after-nv-response` (after persisting `Ledger::Idle` faithfully), `before-record-complete`, `omafaze-omarchy-sync` pre-loader-restoration `reconcile-protected`, and `before-clear-complete`, failing closed and preserving recovery access on any drift.
- **Deployment stays disabled:** `stage_rollout`, active loading outside cancellation/audit paths, `omafaze-omarchy-sync` deployment, and non-cancel `reconcile-protected` continue refusing `schema_version == 2` until Insyde predictor extension, full recovery recalibration, and operator review of M3C firmware-update sequencing are complete.

### Controlled disposable guest migration execution (M3B.4)

- **Strict compile-time and runtime domain separation (no production bypass):** Forward OVMF `schema_version == 2` execution (`disposable_migration_execution_compiled()`, `Command::CommitMigrationFirmwareUpdate`, `Command::ApplyMigrationDbx`, and forward `Command::ReconcileProtected` / `omafaze-omarchy-sync` admission) is compiled **only** when `cfg(all(feature = "disposable-issuer", not(feature = "production-issuer")))` holds (`src/transaction/tuple_repository.rs`, `src/bin/omafaze-coordinator.rs`). Production builds (`production-issuer`), `initramfs`, `default`, `tss-esapi`, and `--all-features` exclude those commands and refuse forward migration execution. No environment-variable or CLI override is provided.
- **Disposable domain binding:** Runtime disposable admission (`require_disposable_migration_runtime()` and `require_disposable_migration_guest()`) binds execution to `disposable_unseal_policy_ref()` (`SHA-256("omafaze-disk/disposable/unseal-policy/v1")` in `src/policy/tuple.rs`), `FirmwareProfile::OvmfSystemdStubV1`, and sysfs `/sys/class/dmi/id/sys_vendor == "QEMU"`, refusing `canonical_unseal_policy_ref()`, non-QEMU DMI, or Insyde baselines.
- **Ordered firmware-update commitment & `efivarfs` append:** Cooperating OVMF updates must durably publish `MigrationOwnership::FirmwareUpdateCommitted` via `commit_migration_firmware_update` before `apply_migration_dbx_update` submits the staged intent-bound `target-dbx-update.bin` via `write_authenticated_efivar_append_in` (`EFIVARFS_MAGIC` check, `FS_IMMUTABLE_FL` guard, `0x67` LE atomic write, exact `0x27` `Target` read-back). Unexpected `dbx` contents or rejected updates leave `FirmwareUpdateCommitted` immutable and fail closed to recovery passphrase access (`slot 0`), never reopening old-baseline cancellation or fabricating approvals/NV resets.
- **Production stop gate:** Production migration deployment stays disabled until Insyde predictor qualification and forward recovery recalibration complete.

### Protected forward-recovery recalibration architecture (M4)

Audit conclusion against M4 Section A and Section B invariants:

- **Existing TPM hardware and key primitives satisfy all invariants without any new TPM NV index, NV `authPolicy` change, TPM NV reset/rollback, sealed-object replacement, LUKS slot change, or weaker trust assumption:**
  - `sealed.pub`/`sealed.priv` under `parent_handle` enforces `unseal_policy(approval_signer, unseal_policy_ref)` (`PolicyAuthorize` + `PolicyCommandCode(UNSEAL)`), binding only to `approval_signer` and live NV equality at whichever forward `anchor` `approval_signer` authorizes. The original sealed LUKS secret and LUKS slot stay untouched across all recovery paths.
  - Both NV `anchor` and `witness` enforce `AnchorPolicy::extend_branch()` (`PolicyAuthorize(writer_signer, write_policy_ref)` + `PolicySigned(writer_signer, grant_ref)` + `PolicyCommandCode(NV_EXTEND)`), whose `PolicyPCR` check verifies live platform `PCR[4,7,11,12]` as signed inside the issuer session over `write_approved_policy`. When booted manually into an `Omafaze Recovery` UKI (`omafaze-recovery-<sha256>.efi`, slot-0 passphrase only, no `omafaze.unlock=`, `genesis_runtime()` PCR 11 progression previously established in G3/G4), hardware `PolicyPCR` cryptographically enforces the recovery UKI and live Secure Boot baseline (`PK/KEK/db/dbx/authority`).
  - However, existing unsigned `Intent` (`schema_version = 1 | 2`) plus `Approval` (`schema_version = 1`) cannot alone enforce Section B bindings because `Approval` does not bind `ledger.generation`, `ledger.witness`, `failed_transaction`, `recovery_uki_sha256`, `recovery_runtime_tuple`, or the exact new trusted Secure Boot baseline digests.
- **Selected software mechanism (`schema_version = 3` recovery recalibration, disposable-guest-only):**
  - **C3 retry first:** When `active.phase == awaiting_boot`, `migration_ownership == firmware_update_committed`, live TPM anchor is `transition_anchor`, and live `dbx` is still `predecessor`, `apply-migration-dbx` / forward `deploy-transition` resume retries strictly the exact bound `active/target-dbx-update.bin` (`0` extra NV debits; completes in `+2` remaining Transition->Final debits, `+4` total). Post-commit cancellation stays permanently refused.
  - **Signed `RecoveryAuthorization` (`schema_version = 1`, domain separator `omafaze-disk/recovery-authorization/v1\0`):** Signed by the installation's existing `approval_signer` (`recovery-auth.json` + `recovery-auth.sig`). Validation, staging, reconciliation and terminal cleanup reverify it in `tuple_repository`. `issuer::execute_prepared` supplies the locked ledger snapshot and invokes `with_issuer_preparation_in` before reserving an attempt. Binds:
    - `mode`: `transition_unexpected_baseline`, `transition_firmware_rejected`, `cancel_post_nv_drift`, or `idle_unexpected_baseline`;
    - exact installation/enrollment authorities (`nv_index`, `nv_auth_policy`, `anchor_name`, `witness_index`, `witness_auth_policy`, `witness_name`, `approval_signer`, `writer_signer`, `unseal_policy_ref`, `root`, `header_bytes`, `ledger_enrollment`);
    - live locked issuer state (`predecessor_generation`, `predecessor_anchor`, `predecessor_witness`) read directly from `issuer-attempt.json` (`Idle` only; pending issuer attempts must reconcile via `recover_pending` before recovery staging) and cross-checked against live TPM NV;
    - `failed_transaction`: `Some(...)` matching EVERY field of existing active/archived `intent_sha256`, `manifest`, `intent_schema_version`, `phase`, `migration_ownership`, `target_dbx_sha256`, and `dbx_update_sha256` when recovering from an active/blocked state, or strictly `None` when recovering from `Idle`;
    - exact `recovery_uki_sha256`, `recovery_base_tuple`, and `recovery_runtime_tuple = recovery_base_tuple.genesis_runtime()`, verified against staged `target-dbx-recovery.efi`, ESP `omafaze-recovery-<sha256>.efi`, candidate `omafaze.fallback=`, `verify_signed_pe_with_db(target_db, target_dbx)`, `target-event-log.bin` measured-boot replay, live `PCR[4,7,11,12]`, and strict **absence** of `/run/omafaze-disk/boot/handoff.json` at Step R1;
    - exact `baseline` (`TrustedBaselineBinding`: profile + SHA-256 digests of loader, `PK`, `KEK`, `db`, `dbx`, authority ESLs, and optional credentials) matching BOTH staged inputs AND live efivars (`SecureBoot=1`, `SetupMode=0`, `PK`, `KEK`, `db`, `dbx`) at every pre-mutation and post-NV checkpoint (never auto-blessing live firmware state);
    - `candidate_manifest`, `candidate_tuple`, `publication_boot`, and deterministic `Intent` (`schema_version = 3`) `nonce` (`omafaze-disk/recovery-intent-nonce/v1\0`).
  - **Minimum-privilege epoch approvals & no backward cancellation:** Both `transition-approval` and `final-approval` use `old: None` (candidate-only, never granting unseal authorization to the recovery tuple or obsolete broken baseline). `cancel-approval` is absent and forbidden (`request-cancel` and `Action::ExtendCancel` fail closed on `schema_version == 3`, and post-`FirmwareUpdateCommitted` cancellation is never reopened).
  - **Explicit review and enrollment preservation:** Recovery signing requires the exact digest of the previously generated unsigned review. Initial protected staging compares the candidate's embedded enrollment and sealed object with the canonical enrollment while holding issuer and transaction locks. The originally approved boot ID gates initial staging; an admitted intent can resume after a cold reset with the exact signed recovery PCRs, live baseline and ledger. Only a recovery transition may record its signed predecessor witness as the retry origin. Reconciliation after session retirement preserves consumed debits and binds a changed witness to the same intent.
  - **Forensic preservation & NV accounting:** Prior active/blocked `active/` state is atomically swapped via `RenameFlags::EXCHANGE` with the staged recovery transaction. Both directory locks remain held through the swap. If interrupted after exchange, verified reconciliation finishes the no-replace archive move to `recovery-forensic-<failed_intent_sha256>-gen<generation>/`. Completion archives the signed recovery transaction as `recovered-<recovery_intent_sha256>/`. The clean path advances twice (`A_0 -> A_rec_tr -> A_rec_final`, two witness and two anchor debits). An interrupted attempt keeps its full reservation and a post-witness retry must still have budget for both transitions. Production/physical builds continue to refuse recovery staging/execution and forward migration deployment; Insyde predictor work remains deferred.

### Insyde prospective migration evidence gate (M3C)

- **Stopped before implementation:** Preserved physical Gate 7 evidence establishes the absent-`dbx` predecessor sequence, including a zero-length named `dbx` event and no separate `dbxDefault` PCR 7 event. It does not establish the populated-`dbx` event bytes, final variable attributes/measurement, `dbxDefault` interaction, or complete authority-event ordering on this firmware. Replacing the empty event by analogy with OVMF would manufacture a future PCR, so Rust and Python ordinary Insyde predictors remain unchanged and no future tuple is authorized.
- **Authenticated data is separate from measurement qualification:** The exact Microsoft append reauthenticates against the physical KEK and derives the expected absent-predecessor active ESL. The signed loader copy checks against the physical `db` under that database. Exact production/recovery UKI revocation checks remain outstanding because the protected ESP artifacts were not readable in the unprivileged session.
- **M4 physical admission remains excluded:** Digest, signature, issuer, witness and forensic mechanisms are firmware-independent, but current recovery tuple derivation, preflight, efivar namespace handling and physical session-retirement assumptions are OVMF-qualified or explicitly restricted. A future Insyde path must bind the actual Insyde event association and recovery PCR phase without weakening those guarantees. Production schema-v2/v3 migration and recovery execution remain disabled.
- **Recovery-first is the preferred next Insyde path (M3C.1, assessment only):** Prefer observing the actual post-update Secure Boot baseline in a verified hardened recovery boot and explicitly authorizing that observed baseline through schema v3, rather than predicting the firmware's future populated-`dbx` event sequence. Ordinary Insyde candidate prediction under an observed log is already calibrated; firmware-baseline prediction is not. This requires a separate physical admission profile (canonical reference, exact DMI identity, Insyde event-log branch, DMI-bound EFI namespace handling, exact PCR 11 runtime phase and PCR 12 bundle binding) and pre-update proofs that the recovery UKI, loader and candidate signer chain survive the target revocations. No implementation is authorized until the collected physical evidence and recovery-boot drill pass.
- **Collected M3C.1 evidence confirms the pre-update prerequisites:** Same-boot replay reconstructs PCR 4/7/12 exactly and PCR 11 stub/closed forms; Rust/Python parity holds for the exact production UKI; the unique hardened slot-0 recovery UKI (`01289190…`), production UKI and booted loader all verify against the authenticated target dbx with signer chains in the physical `db`, and none is revoked by the target or `dbxDefault`. This production boot's live PCR 11 is the closed form, so the recovery boot's PCR 11 phase remains the one unobserved admission input and must be pinned by a read-only drill before implementation.
- **Insyde recovery-first admission implemented with execution disabled (M3C.3):** Schema-v3 verification now dispatches by an explicit domain/profile pair (disposable+OVMF or canonical+Insyde) with exact-DMI physical gating, an Insyde event-log verification branch, and canonical/alias EFI-variable agreement checks. The M3C.2 drill established that the physical recovery boot reaches `genesis_runtime()` PCR 11, so the existing runtime binding is reused unchanged. Protected physical staging/execution/clearing refuse while `PHYSICAL_INSYDE_RECOVERY_EXECUTION_ENABLED` is false; read-only live validation is available in production builds. Enabling execution requires a separate security review; no bypass flag was introduced.
- **Insyde recovery-first execution enabled in candidate build only (M6.2):** After M6.1 closed with all physical prerequisites passing (USB rescue, offline LUKS header backup/restore, read-only assembler drill with independent review verification and wrong-digest refusal, verified return to production, atomic pending restoration; accounting unchanged at generation 8 / 18), `PHYSICAL_INSYDE_RECOVERY_EXECUTION_ENABLED` was flipped to `true` (`e1d2e67`) for the canonical-enrollment Insyde profile only. Every other gate is unchanged and rechecked at runtime: production-exclusive build, exact Lenovo 83UR/TTCN19WW DMI identity, explicit signed authorization over the exact observed baseline and tuples, anchor/witness/generation/ledger binding, byte-for-byte sealed-enrollment preservation, forward-only advancement, and disposable/canonical domain separation (pinning test rewritten to assert enablement plus gate refusal outside the qualified build/DMI). No runtime bypass flag exists; prospective schema-v2 Insyde migration remains excluded and disposable-only. The enabled code shipped only in the non-installed `0.1.0-7` candidate package (`803758e0…`, disk `d18faa9c…`, coordinator `c69a60fa…`); installed physical binaries, firmware, and TPM/LUKS/ESP state were not modified in M6.2. The signed M6.1 drill bundle (installed `-4` binary, drill-boot-bound) must not be reused for M7; M7 prepares a fresh candidate with the final installed binary. Recommendation: GO for M7 conditional on per-stage operator gates, with the populated-`dbx` Insyde measurement still unobserved by design until the authorized recovery boot binds it exactly.

## G5-3 native Type #1 recovery lifecycle correction (offline implementation)

- **Build configuration isolation:** Production Type #2 UKI preparation now builds with an explicit private `mkinitcpio -c` configuration assembled from `/etc/mkinitcpio.conf`, sorted native drop-ins, and `/usr/lib/omafaze-disk/mkinitcpio-production.conf`; the global `/etc/mkinitcpio.conf.d/01-omafaze-disk.conf` drop-in is removed from packages and refused if a residual exists. Ordinary Omarchy Type #1 builds keep the native configuration (`tpm-unlock` followed by `encrypt`) with no Omafaze hook or enrollment artifacts. Before signing, `validate-initramfs.py production` checks exact hook membership, hook bytes against installed hooks, the embedded `omafaze-disk` ELF digest, storage/console module closure, exactly-once byte-identical enrollment, and cmdline policy; native rebuilds use the `native` profile and a protected adapter that invokes `mkinitcpio --nopost` with input hashing and before/after mutation checks.
- **Publication lifecycle durability:** Native sync stages complete image directories under `$STORE/transactions/tx-*`, records an explicit journal state (`prepared`, `committing`, `esp`, `committed`, `cleanup`), rolls back `prepared`, rolls forward committed states with digest readback and durable sync, and refuses mutation/GC while an unresolved or invalid transaction/qualified record exists. Multi-file ESP publication is not claimed atomic: interruption recovery reconciles to the last journaled state while the predecessor remains selectable. Signature admission for every published kernel is unchanged (`verify_signed_efi`, pinned CA, live db membership and dbx/dbxDefault revocation checks).
- **Scoped kernel admission:** An unrestricted batch (`SCOPE=all`) fails closed if any installed kernel is omitted or untrusted. An explicitly targeted rebuild validates and publishes only the requested admitted kernel, so an untrusted secondary kernel cannot block an independently scoped `linux-omarchy` recovery rebuild and is never published by that rebuild. Certificate admission checks are not weakened.
- **Persistent ownership and recovery preservation:** Activation writes a root-owned 0600 `/var/lib/omarchy/boot/omafaze-ownership.conf` binding canonical store/ESP, protected builder/validator/policy, and the pinned Omarchy CA; protected mode refuses loader/default/Windows/restore/secure-enable/secure-disable/switch/raw-import mutations, incompatible environment overrides, and active non-native kernel-install publishers. Uninstall refuses while ownership is active (explicit handback), then restores only package-owned masks and preserves LUKS keyslots, recovery UKIs, and issuer state. The qualified recovery retention record binds exact entry/image/kernel/initramfs digests and is preserved across successor publication and GC; `qualified-recovery.py` reports a functional recovery environment only while the matching rootfs module tree exists, otherwise `ARCHIVED_MODULES_MISSING` (preserved artifacts are not silently substituted or claimed functional).
- **No Rust or TPM-policy changes:** The canonical qualified release remains `0.1.0-7.1`; candidate packages are qualification candidates only and are not promoted to canonical. Physical deployment remains NO-GO pending the separately approved requalification sequence.
- **Blocker-resolution follow-up (2026-12-21):** Native `omarchy` now `provides=('omarchy-boot-protection=1')`, and both integration packages `depends=('omarchy-boot-protection=1')`; real pacman resolution rejects an unpatched mock `omarchy 4.6.2-1` and accepts a patched provider (`scripts/test-g5-3-dependency-contract.sh`). The obsolete `/usr/local/bin/omarchy-boot-sync` shim and `10-omafaze-defer.conf` drop-ins were removed because patched native sync defers automatically under protected ownership and the shim shadowed the patched command. Real pacman does not abort on a failing `pre_remove`, so handback-gated uninstall is enforced by native ALPM `PreTransaction` hook `02-omafaze-ownership-removal-guard.hook` (`AbortOnFail`) plus the existing scriptlet guard; verified with real `.pkg.tar.zst` `-7.1 -> 0.1.0-8.3 -> handback -> uninstall`. Coordinator drift `6270966e… -> 2def2e61…` is isolated to the unconditional `src/tpm/native/writer.rs` cleanup tail-expression change; `omafaze-disk` remains byte-identical `ceef827e…`, and no Rust/TPM-policy source was modified by this work. Final candidate artifacts are `omarchy 4.6.1-1.3` (`c22f32f9…`), `omafaze-disk-integration 0.1.0-8.3` (`4df54c52…`), and guest `0.1.0-13` (`0d6dffab…`).
- **Direct-audit follow-up (2026-12-22):** Bare and `--yes` `omarchy-boot-switch` are explicitly refused under protected ownership (read-only `--available`/`--check`/`status` remain allowed; `--apply`/`confirm`/`revert`/`install` already guarded). `tx_reconcile` accepts missing `$txbase/images` once every journaled entry is digest-verified under `$STORE/images` and finalizes `STATE=cleanup` after txbase removal; non-Secure-Boot sync parses the qualified recovery record before rebuilding `$STORE/entries`. Native `omarchy-boot-systemd` ships active `60-mkinitcpio-remove.hook`/`90-mkinitcpio-install.hook` overrides for `omarchy-boot-rebuild --pacman-remove`/`--pacman-install`, so restoring `-7.1`-created masks on upgrade is required (verified by real package lifecycle). `omafaze-coordinator` `2def2e61…` is accepted as qualification candidate with zero Rust changes. Final candidates are `omarchy 4.6.1-1.4` (`7c7773f8…`), `omafaze-disk-integration 0.1.0-8.4` (`6b1b1423…`), and guest `0.1.0-14` (`00a4af41…`); physical deployment remains NO-GO and canonical release remains `0.1.0-7.1`.

## Unattended lifecycle controller and auto-signing trust boundary (8.6 candidate)

- **Controller:** `omafaze-auto-reconcile` (stdlib Python, installed
  `/usr/bin` from `integrations/omarchy/`) owns the unattended
  lifecycle; `omafaze-omarchy-sync` delegates `auto-stage`,
  `user-status` and the `guard-*` commands to it **before** taking
  its blocking sync locks (PreTransaction guards must probe locks
  non-blocking while libalpm holds `db.lck`; auto-stage must never
  hold `/run/omafaze-omarchy-sync.lock` across assembler/sync
  children, which flock it themselves — the controller probes it
  non-blocking and defers instead of waiting, and serializes only
  its own instances via `/run/omafaze-auto-reconcile.lock`).
- **Modes:** `MODE=attended` (packaged default in
  `/usr/share/omafaze-disk/automation.conf`, overridable at
  `/etc/omafaze-disk/automation.conf`) keeps run/auto-stage as
  no-ops; the manual attended workflow is unchanged.
  `MODE=unattended` enables: PostTransaction `95` hook (prepare by
  `90`, then assemble → arm → `deploy-transition`) and
  `omafaze-auto-reconcile.service` at boot (evidence → finalize, or
  forward-cancel schema-1 fallback with failure recording, or stage
  a deferred pending candidate). Exactly one proof reboot.
- **Trust boundary (explicit):** unattended signing uses the
  existing root-owned local approval signer
  (`/var/lib/omafaze-disk/issuer-approval/signer.pem` via the
  existing assemblers). It protects against offline UKI/loader/
  rollback attacks (the signed tuple, TPM anchor, provenance and
  `validate-bundle --live-check` gates are unchanged and never
  bypassed) but **not** against an already-compromised live root
  session — live root is TCB, as before. No new key format, no
  generic signing oracle, no hardcoded rolling hashes: predecessor,
  disk and loader pins are derived from live state
  (`pending-candidate/generation-receipt.json`, `loader.conf`,
  `loader-deployed.sha256`, `/usr/bin/omafaze-disk` digest) at run
  time. Schema 2/3 rollouts are never auto-finalized/cancelled.
- **Failure accounting:** auto-cancelled manifests are recorded in
  `failed-candidates.json` and skipped by later staging (no NV debit
  burn loops) until `--retry <manifest>`; `armed.json` (boot_id +
  manifest) is written atomically before deploy and cleared only on
  confirmed terminal/idle states; same-boot post-finalize staging
  defers via `/run/omafaze-disk-finalized-this-boot`; evidence dirs
  are bounded (`EVIDENCE_KEEP`, default 10) under `EVIDENCE_DIR`.

## NV debit budget policy (unchanged cap, explicit UX)

- `ISSUER_WRITE_BUDGET = 200` stays the issuer-enforced cumulative
  cap (`src/tpm/native/issuer.rs`); the controller's
  `NV_BUDGET_CAP` (default 200) is a pre-check mirror (`debits + 4`
  for one standard rollout), never a way to raise the real cap.
  Ledger checks are never disabled; wear/rotation remedy is
  re-provisioning under separate approval, not ledger edits.
- `NV_WARN_REMAINING` (default 20 ≈ 5 rollouts) triggers a critical
  desktop notification + history event; `status` always shows
  used/remaining/≈rollouts (warning fires at `180 / 200` on the
  initial 200-debit window).
- **Decision checklist at `180 / 200`:** (1) inspect cumulative
  debits, retries, and rollout cadence; (2) evaluate physical TPM NV
  write-cycle endurance for indices `0x01500141`/`0x01500142` against
  hardware/vendor specs (especially on fTPM/SPI flash); (3) select
  either a reviewed `ISSUER_WRITE_BUDGET` bump + `NV_BUDGET_CAP` mirror
  (new candidate build, full gates, proof boot, provenance promotion —
  never raise `NV_BUDGET_CAP` alone) or a fresh issuer epoch /
  re-provisioning with collision-checked NV indices and preserved
  Slot-0 passphrase recovery. Never edit `issuer-attempt.json` or
  disable ledger checks. See [UPGRADING.md](UPGRADING.md).

## Rate-limited automatic TPM NV budget rotation (`0.1.0-8.12`)

- `nv_debits` in `issuer-attempt.json` is strictly monotonic and
  cumulative (`ensure_ledger_accounting` enforces
  `nv_debits >= 2 + 2 * generation`); it can **never** be reset to `0`
  on the same `(anchor, witness)` epoch without breaking accounting and
  hiding real TPM flash wear. Automatic TPM NV index re-provisioning
  remains forbidden (requires offline delete authority, LUKS slot
  re-sealing, and explicit per-step approval).
- Safe automatic budget renewal therefore leaves `issuer-attempt.json`
  and `nv_debits` untouched and maintains a separate durable
  `issuer/issuer-budget.json` written exclusively by
  `omafaze-coordinator rotate-nv-budget` (gated by
  `OMAFAZE_ROTATE_NV_BUDGET=YES-ROTATE-NV-BUDGET`, atomic `Storage::publish`,
  verifying live TPM anchor/witness match the idle ledger):
  - Starts at `200` (`DEFAULT_ISSUER_WRITE_BUDGET`) when absent.
  - Renews only `budget_cap` in fixed `+200` steps up to the hard
    safety fuse `BUDGET_MAX_CAP = 10_000` (50 windows / 2,500 rollouts).
  - Binds `enrollment` fingerprint, exact arithmetic
    `budget_cap == 200 + 200 * rotation_count`,
    `last_rotated_from_cap`, `last_rotated_at_debits >= from_cap - 20`,
    and `nv_debits >= last_rotated_at_debits` (rollback fails closed).
  - Independently enforces `remaining <= 20`, idle ledger, and
    `>= 30 days` cooldown (`now >= last_rotated_epoch_secs + 30d`,
    backwards clock refused) in **both** Rust and
    `omafaze-auto-reconcile`.
- `omafaze-auto-reconcile` (`boot_run` after `finalize-boot` and on
  idle boots, plus `rotate-budget --dry-run`) additionally requires
  `MODE=unattended`, `NV_AUTO_ROTATE=true`, `rollout-status`
  `idle/idle` with `phase_consistent: true`, absent `armed.json` /
  `active/{phase,intent}.json`, absent or empty real
  `pending-candidate/`, empty `failed-candidates.json`, no blocking
  failure/rollback event in `history.jsonl` within 30 days, and
  `history.jsonl` cooldown agreement. Every rotation logs
  `nv-budget-rotated` and sends a desktop notification; skips/failures
  never break boot reconciliation.
- `IssuerLedgerSnapshot.nv_budget_cap` (default `200`) updates
  `verify_issuer_snapshot_for_recovery` (`src/transaction/tuple_repository.rs`)
  so schema-3 recovery recalibration does not hit a hardcoded `200`
  cliff past `196` debits. This updates both `omafaze-disk` and
  `omafaze-coordinator` hashes (recorded in `release-provenance.json`;
  `0.1.0-8.11`'s `ceef827e…` / `2def2e61…` remain preserved in
  `qualified_release_0_1_0_8_11_historical`).

## Automated weekly ESP cleanup timer (`0.1.0-8.10`)

- Automated `/boot/EFI/Linux/omafaze-<64hex>.efi` pruning is shipped
  as an isolated systemd timer/service (`omafaze-esp-cleanup.timer`,
  `omafaze-esp-cleanup.service`) invoking the fail-safe wrapper
  `/usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup`, which delegates
  to `esp-cleanup-dryrun.py --keep-prev 1 --apply` with
  `OMAFAZE_ESP_CLEANUP=YES-DELETE-OLD-UKIS`. Keeping it separate from
  `omafaze-auto-reconcile` keeps boot-time finalization minimal and
  leaves `omafaze-disk`, `omafaze-coordinator`, `omafaze-omarchy-sync`,
  and `omafaze-auto-reconcile` byte-identical to `0.1.0-8.9` / `8.7`.
- Enabling the timer is a deliberate operator action (the package
  installs units disabled). Any failed gate skips cleanly (`exit 0`,
  nothing deleted): enrolled marker, `ESP_CLEANUP_ENABLED`,
  `ESP_CLEANUP_KEEP_PREV >= 1`, non-blocking controller lock and free
  sync/native-boot locks, absence of `armed.json`,
  `active/{phase,intent}.json`, and any non-empty/non-directory/symlink
  `pending-candidate` (an empty real `pending-candidate/` created by
  the package scriptlet is allowed in `0.1.0-8.11+`), idle issuer
  ledger, `rollout-status` `idle/idle` with `phase_consistent: true`,
  no EFI boot overrides, `loader.conf` default matching
  `omafaze-<64hex>.efi` and `loader-deployed.sha256`, `bootctl`
  `Current Entry` matching `loader.conf` default, and `/boot` usage
  `>= 65%` (`ESP_CLEANUP_MIN_USED_PCT`). `esp-cleanup-dryrun.py`
  additionally `fsync`s `/boot/EFI/Linux` after unlinking. Recovery
  UKIs, `omafaze.fallback=` selectors, `omarchy-*` entries, unrelated
  files, symlinks, and approval bundles are never deleted.

## `0.1.0-8.8` provenance-clean repackaging (zero payload delta)

- A single-archive build cannot bake its own promoted archive SHA-256
  into `usr/share/omafaze-disk/release-provenance.json` (circular
  self-hash), so promoting `0.1.0-8.7` left that one file altered
  under `pacman -Qkk`. `0.1.0-8.8` repackages the identical proven
  `0.1.0-8.7` payload (`omafaze-disk ceef827e…`, `omafaze-coordinator
  2def2e61…`, `omafaze-auto-reconcile 23c5602b…`, all other payload
  files unchanged) with the promoted `0.1.0-8.7` manifest baked in
  verbatim so `pacman -Qkk` reports `0 altered files` without weakening
  verification: `qualified_release` stays bound to the proven
  `0.1.0-8.7` archive (`4d7852da…`), and `resolve-release-pin.py
  --verify-installed` passes against the extracted `0.1.0-8.8` tarball.
- The optional `/boot` >= 80% warning in `omafaze-auto-reconcile
  status` is deferred to the next runtime feature release so `8.8`
  keeps `usr/bin/omafaze-auto-reconcile` byte-identical to `8.7`;
  read-only ESP usage reporting and >= 80% warning live in
  `scripts/esp-cleanup-dryrun.py`.

## Omarchy decoupling decision (8.6 candidate)

Recorded in full in [OMARCHY_DECOUPLING.md](OMARCHY_DECOUPLING.md):
the patched `omarchy 4.6.1-1.5` was built from
`packaging/arch/native/` in this repo (not the omarchy checkout);
production `8.6` drops the `omarchy-boot-protection=1` dependency,
`omafaze-boot-systemd` provides unversioned `omarchy-boot` with no
publisher hooks, ALPM coordination/removal guards and the
`91`-initcpio shadow move into `omafaze-disk-integration`
(`/etc/pacman.d/hooks`, same-basename overrides), and the native
boot services are drop-in guarded only where they can mutate loader
state (`omarchy-boot-confirm` neutralized; `omarchy-boot-sync`
defer-env). Accepted residuals: direct root CLI against stock
native commands, and no qualified-retention pin in stock sync GC —
both documented, neither silently claimed away. The guest edition
keeps the patched route for disposable qualification. No Rust,
TPM-policy, LUKS or firmware change is part of 8.6; canonical
`qualified_release` promotion still requires separate physical
acceptance.
