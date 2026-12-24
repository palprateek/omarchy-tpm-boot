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
   zero-payload-delta repackage bakes the promoted manifest in
   verbatim; ordinary `--verify-installed` (which checks every
   listed payload file) passes with the installed promoted manifest.
   - **Current example (`0.1.0-8.7` → `0.1.0-8.8`):** `0.1.0-8.8`
     (`~/.local/state/m6-candidate-0.1.0-8.8/omafaze-disk-integration-0.1.0-8.8-x86_64.pkg.tar.zst`,
     SHA-256 `3fd93518abd9a0bfbe2aecbf723f5e94f3dd02c77f10d8eb02454710d5a96f33`)
     repackages the identical proven `0.1.0-8.7` payload
     (`omafaze-disk ceef827e…`, `omafaze-coordinator 2def2e61…`,
     `omafaze-auto-reconcile 23c5602b…`) with the promoted
     `0.1.0-8.7` `release-provenance.json` baked in verbatim
     (`fa41c084…`), so `pacman -Qkk omafaze-disk-integration` reports
     `0 altered files` while `qualified_release` stays truthfully
     bound to `0.1.0-8.7` (`4d7852da…`). `0.1.0-8.8`'s own tarball
     SHA-256 lives in handover/docs, never inside its baked manifest,
     avoiding the circular self-hash.
3. Empty `QUALIFICATION_RECORD_SHA256=` in
   `/etc/omafaze-disk/automation.conf`; keep `ARCHIVE_DIR=` empty on
   packaged installs (verifies installed payload against
   `/usr/share/omafaze-disk/release-provenance.json` only — requires
   `0.1.0-8.9+`, which removed the stale
   `m6-candidate-0.1.0-8.4` fallback from
   `g4-assemble-production-successor.sh`), or set `ARCHIVE_DIR`
   explicitly to a root-readable dir containing the promoted package
   file (e.g. `~/.local/state/m6-candidate-0.1.0-8.9`).
4. Verify: `python3 /usr/lib/omafaze-disk/scripts/resolve-release-pin.py
   --manifest /usr/share/omafaze-disk/release-provenance.json
   --verify-installed` exits 0 (and after installing `0.1.0-8.8`,
   `pacman -Qkk omafaze-disk-integration` reports `0 altered files`).
   Ordinary repeated rollouts are permitted only from this point.
5. Preserve `qualification-candidate.json` as a historical
   `qualification-candidate-<version>.json` beside the manifest.

## Next real `linux-omarchy` kernel update checklist

Current live baseline (2026-12-23, `boot_id=02d342b6-5856-4ab4-8eb9-787be4153c76`,
running `7.3.10-5-omarchy`): `omafaze-disk-integration 0.1.0-8.7`
(`0.1.0-8.8` built and pending gated install), `omafaze-boot-systemd
0.1.0-1`, stock `omarchy 4.6.2-1` / `omarchy-settings 4.6.2-1` /
`omarchy-boot-secure 1.1.8-1` (no `IgnorePkg`), `MODE=unattended`,
finalized manifest `dba38073…`, `loader.conf` /
`loader-deployed.sha256` `8cc47286…`, NV debits `42 / 200`, four
managed `/dev/null` hook masks (`60-mkinitcpio-remove.hook`,
`90-mkinitcpio-install.hook`, `90-omarchy-boot-splash.hook`,
`91-omarchy-initcpio-rebuild.hook`), stale ownership config
quarantined at
`/var/lib/omafaze-disk/hook-backups/omafaze-ownership.conf.pre-stock`.

When the next real `linux-omarchy` update lands:

1. Run `omarchy update` (stock `00` guard active; hooks `90`/`95`
   prepare, assemble, and arm a one-shot proof boot automatically).
2. Reboot **once**.
3. Run `sudo omafaze-auto-reconcile status`.
4. Confirm `State: finalized (idle)` on the new running kernel
   (expected cost: `+4` NV debits).

Note: `~/Projects/omarchy` (`paltestuser/quattro`, 14
non-boot commits/files) is a separate AUR-helper fork unrelated to
Omafaze Disk — leave it untouched.

## ESP & evidence retention

- **Evidence dirs** (`/var/lib/omafaze-g3-unlock-evidence-*`):
  `omafaze-auto-reconcile` already prunes these automatically inside
  `run_evidence()` down to `EVIDENCE_KEEP` (default `10`, configured
  in `automation.conf`).
- **ESP UKIs** (`/boot/EFI/Linux/omafaze-*.efi`): `0.1.0-8.10+`
  ships an opt-in weekly timer (`omafaze-esp-cleanup.timer` +
  `omafaze-esp-cleanup.service`) that runs
  `/usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup` — a fail-safe
  wrapper over `esp-cleanup-dryrun.py --keep-prev 1 --apply` (with
  `OMAFAZE_ESP_CLEANUP=YES-DELETE-OLD-UKIS`). It skips cleanly
  (exit `0`, nothing deleted) unless the host is enrolled, controller
  / sync / native boot locks are free, `armed.json`,
  `active/{phase,intent}.json`, and any non-empty or non-directory
  `pending-candidate` are absent (an empty real `pending-candidate/`
  created by `pacman` install/upgrade is allowed since `0.1.0-8.11`),
  `issuer-attempt.json` is `idle` (when present), `rollout-status` is
  `idle`/`idle` with `phase_consistent: true`, no EFI boot overrides
  are set, `bootctl` `Current Entry` matches `loader.conf` `default`
  (an `omafaze-<64hex>.efi` entry, matching `loader-deployed.sha256`
  when present), and `/boot` usage is `>= 65%`
  (`ESP_CLEANUP_MIN_USED_PCT`, default `65`; `ESP_CLEANUP_KEEP_PREV`,
  default `1`, min `1`; kill switch `ESP_CLEANUP_ENABLED=false`).
  Preview what the timer would do at any time with:
  ```bash
  sudo /usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup --dry-run
  ```
  Manual read-only report / deletion remain available via
  `esp-cleanup-dryrun.py`:
  ```bash
  sudo python3 scripts/esp-cleanup-dryrun.py
  ```
  It prints `/boot` usage (with a `WARNING:` line at `>= 80%`) and
  evidence counts/sizes while unconditionally keeping the currently
  running **and** default entries, `--keep-prev` rollback UKIs
  (default `1`), every `omafaze-recovery*.efi` (and any
  `omafaze.fallback=` selector), and all `omarchy-*` files. Deleting
  reported `DELETE-CANDIDATE` files requires both `--apply` and
  `OMAFAZE_ESP_CLEANUP=YES-DELETE-OLD-UKIS`:
  ```bash
  sudo env OMAFAZE_ESP_CLEANUP=YES-DELETE-OLD-UKIS \
    python3 scripts/esp-cleanup-dryrun.py --apply
  ```
- Baseline `/boot` ESP snapshot (Step 6): `2.0G` total, `758M` used,
  `1.3G` free (`38%`); live read-only `df -h /boot` at housekeeping
  time reported `843M` used, `1.2G` avail (`42%`).

## NV debit budget (`200` cap) & rotation plan

- **Current usage:** `42 / 200` (`158` left, `~39` standard rollouts
  at 4 debits/rollout). Warning notification + history event fires at
  `NV_WARN_REMAINING=20` remaining (`180 / 200`, `~5` rollouts).
- **Hard enforcement:** `ISSUER_WRITE_BUDGET = 200` in
  `src/tpm/native/issuer.rs`; `NV_BUDGET_CAP=200` in
  `automation.conf` is only a pre-check mirror (`debits + 4`). Never
  edit `issuer-attempt.json`, never disable ledger checks, and never
  raise `NV_BUDGET_CAP` alone (the issuer still refuses above `200`).
- **Decision checklist when approaching `180 / 200`:**
  1. Inspect cumulative debits, failed/retried attempts, and rollout
     cadence (`sudo omafaze-auto-reconcile status` and
     `sudo jq . /var/lib/omafaze-disk/issuer/issuer-attempt.json`).
  2. Evaluate physical TPM NV wear endurance for indices `0x01500141`
     (anchor) and `0x01500142` (witness) against the vendor/hardware
     datasheet (do not assume unlimited endurance on fTPM/SPI flash).
  3. Pick one separately approved path:
     - **Option A — Bump `ISSUER_WRITE_BUDGET`:** only when NV
       endurance margin is justified. Update `ISSUER_WRITE_BUDGET`
       and its unit tests in `src/tpm/native/issuer.rs` plus the
       `NV_BUDGET_CAP` mirror, build a new candidate package, pass
       all validation gates, execute a qualification-admission proof
       boot, and promote provenance (same anchor/witness epoch).
     - **Option B — Fresh issuer epoch / re-provisioning:** confirm
       Slot-0 passphrase unlock and offline LUKS header backup first,
       allocate a new collision-checked `(anchor, witness)` NV index
       pair (retiring old indices only via offline delete authority),
       initialize a fresh ledger at `0`, re-enroll production, and
       complete G2/G3 verification.
  4. Archive pre-change `issuer-attempt.json` and evidence records
     before executing either option.
