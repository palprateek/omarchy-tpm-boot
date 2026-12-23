# Upgrading (kernel/package updates on a qualified host)

## Supported workflow

Use the Omarchy entry point — direct `pacman -Syu` is aborted by
the stock `00-omarchy-update-guard` hook unless you explicitly set
`OMARCHY_ALLOW_DIRECT_PACMAN=1` (the guard is intentionally not
shadowed; see `docs/OMARCHY_DECOUPLING.md`):

```bash
omarchy update
# or, deliberately:
sudo env OMARCHY_ALLOW_DIRECT_PACMAN=1 pacman -Syu
```

### Unattended mode (opt-in, 8.6+)

With `MODE=unattended` in `/etc/omafaze-disk/automation.conf` and
`omafaze-auto-reconcile.service` enabled, the steps below happen
automatically: PostTransaction hooks prepare + assemble + arm a
one-shot proof boot, and the next boot verifies, finalizes (or
safely rolls back and pauses retries for that exact update).
Exactly **one** reboot, zero manual scripts. Check state any time
with `omafaze-auto-reconcile status` (or
`omafaze-omarchy-sync user-status`). Attended mode (the packaged
default) is a no-op for the controller and keeps the manual steps
below exactly as before.

`omarchy update` takes the Omarchy update lock, snapshots, then
runs the transaction via `omarchy-update-pacman` (guard-satisfying,
PID 1 scope). During the transaction, Omafaze's PostTransaction
hook (`90-omarchy-omafaze-rebuild.hook`) runs
`prepare-candidate` automatically for kernel/initcpio/stub/
library changes: it builds the successor UKI in pending state
only — no NV debits, no ESP/default changes. Preparation failure
does not break the running system; the finalized predecessor
remains bootable.

## Qualifying changes

A transaction qualifies for a protected cycle when it touches
kernel/initcpio/stub/systemd-boot, `libcryptsetup`/TSS2 libraries,
firmware (dbx), or the omafaze binaries themselves. Ordinary
package-only upgrades that touch none of these need no cycle.

## After the transaction (gated steps, in order)

1. Verify the prepared candidate (independent qualification):
   ```bash
   sudo env CANDIDATE_DIR=/var/lib/omafaze-disk/pending-candidate \
     EXPECTED_DISK_SHA256=d18faa9cff8bdc363468ee5ab5b47240f3ed222fbaf2e21457f6cb2d100442eb \
     EXPECTED_LOADER_CONF_SHA256=<current-finalized-pin> \
     bash scripts/g3-verify-candidate.sh
   ```
   The loader.conf pin is generation-derived at verification time
   (`scripts/resolve-loader-conf-pin.py` via the verifier);
   explicit pins must match the derived value. Baseline logs must
   be same-epoch (full SecureBoot/PK/KEK/db/dbx equality) and
   from a **different boot** than the current one.
2. Assemble the successor bundle (`g4-assemble-production-successor.sh`
   with explicit predecessor/disk/loader pins; archive provenance
   is enforced at this boundary — keep the qualified archive at
   `OMAFAZE_ARCHIVE_DIR` or the recorded `~/.local/state/` path).
3. Deploy: `sudo /usr/bin/omafaze-omarchy-sync deploy-transition <bundle>`
   → generation +1 / +2 debits, one-shot armed for the candidate.
4. Reboot: candidate must unlock unattended
   (`EARLY_UNLOCK_EVIDENCE_OK`). Failure flips bounded to the
   recovery fallback — recover per `docs/RECOVERY.md`.
5. Finalize: `sudo /usr/bin/omafaze-omarchy-sync finalize-boot`
   → generation +1 / +2, default advanced, pending retired.
6. Cold-boot verify on a fresh boot (expected PCR11 is the
   production **closed** form; the predictor's `PCR11_live_pred`
   genesis form applies to recovery boots only).

Expected accounting per uninterrupted cycle: **+1 generation,
+2 debits at deploy, +2 at finalize** (this host: 12/26 → 14/30
for Cycle 2). Interrupted attempts cost their persisted
reservations (+2 per attempt) — never assumed free.

> Physical qualification status: one genuine ordinary cycle is
> complete (G4 Cycle 1, 7.3.6-17 → 7.3.10-1). Cycle 2 awaits the
> next genuine kernel update. Interrupted-deployment and
> cancellation paths are qualified in guests/swtpm; physical
> ordinary cancellation has **not** yet been exercised.

## Decoupled stock Omarchy upgrades (8.6+)

`omafaze-disk-integration 0.1.0-8.6` no longer requires the locally
patched `omarchy` package. Install `omafaze-boot-systemd` (provides
`omarchy-boot`, conflicts with stock `omarchy-boot-systemd`) together
with the integration package, then stock `omarchy`,
`omarchy-settings` and `omarchy-boot-secure` upgrade via normal
`pacman -Syu`/`omarchy update` — no `IgnorePkg`, no rebases. Before
the first stock upgrade, confirm `/etc/pam.d/omarchy-login` (locally
modified, not package-owned) is backed up, and after installing read
the stock `00-omarchy-update-guard.hook` to confirm the guard
semantics above. Full audit: `docs/OMARCHY_DECOUPLING.md`.

## Promotion after the first unattended success (required)

A `--qualify-candidate` record is **predecessor-bound**
(`resolve-release-pin.py` refuses any other predecessor), so it
permits exactly one rollout generation — never repeated unattended
rollouts. After the first 8.6 unattended cycle succeeds:

1. Update `packaging/arch/production/release-provenance.json`:
   preserve the 8.4 entry as `qualified_release_0_1_0_8_4_historical`;
   set `qualified_release` to the 8.6 package (file/sha256,
   components, `regular_file_sha256` from the tarball,
   source_commit, build info).
2. Install the promoted manifest file to
   `/usr/share/omafaze-disk/release-provenance.json` (the shipped
   copy inside any single archive necessarily predates promotion —
   it cannot contain its own archive hash; the promoted manifest
   therefore excludes its own path from `regular_file_sha256`).
   Package integrity will show that one file as altered until a
   future rebuild ships the promoted copy; ordinary
   `--verify-installed` (which checks every listed payload file)
   passes with the installed promoted manifest.
3. Empty `QUALIFICATION_RECORD_SHA256=` in
   `/etc/omafaze-disk/automation.conf`; keep `ARCHIVE_DIR` pointing
   at a root-readable dir containing the promoted package file (or
   empty for installed-payload verification only).
4. Verify: `python3 /usr/lib/omafaze-disk/scripts/resolve-release-pin.py
   --manifest /usr/share/omafaze-disk/release-provenance.json
   --verify-installed` exits 0. Ordinary repeated rollouts are
   permitted only from this point.
5. Preserve `qualification-candidate.json` as a historical
   `qualification-candidate-<version>.json` beside the manifest.
