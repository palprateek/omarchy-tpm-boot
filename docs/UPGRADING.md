# Upgrading (kernel/package updates on a qualified host)

## Supported workflow

Use the Omarchy entry point — **never direct `pacman -Syu`**
(the `00-omarchy-update-guard` ALPM hook aborts it by design):

```bash
omarchy update
```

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
