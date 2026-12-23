# Omarchy decoupling: retiring the patched `omarchy` package

Status: implemented offline in `0.1.0-8.6` + `omafaze-boot-systemd
0.1.0-1` (candidate, not yet physically promoted). Live-host adoption
is the gated deployment plan at the end of this document. The guest
edition (`packaging/arch/integration`, disposable qualification) still
uses the patched native route by design.

## Where `omarchy 4.6.1-1.5` actually came from

Not from `~/Projects/omarchy`: that checkout (`quattro`
plus AUR-helper commits, HEAD `4cb17750c`) contains no `obp_*` code.
The installed `omarchy 4.6.1-1.5` was built from **this repository**:
`packaging/arch/native/PKGBUILD` wraps the pinned upstream
`omarchy-4.6.1-1` archive (`0294d1b4…`) and applies, unprivileged:

| Source (this repo) | Installed effect |
|---|---|
| `patches/omarchy-boot-sync.patch` (935 lines) | `obp_load_ownership`/`obp_is_protected` gating in `omarchy-boot-sync`: protected loader deferral, refusal of raw import, windows edit, prefer, restore stage/commit/cancel, secure-enable/disable; protected snapshot/restore invariants |
| `patches/omarchy-boot-rebuild.patch` (387) | Protected batch rebuild rules and publisher admission in `omarchy-boot-rebuild` via the sources above |
| `patches/omarchy-boot-switch.patch` (85) | Protected refusal for bare/`--yes`/`--apply`/`confirm`/`revert`/`install` in `omarchy-boot-switch` (read-only queries allowed) |
| `patches/omarchy-boot-sync-initcpio.patch` (65) | Protected-path pinning + env-override refusal in `omarchy-boot-sync-initcpio` |
| `patches/90-omarchy-boot-splash.hook.patch`, `omarchy-update-boot-splash.patch` | Splash hook path/behaviour adjustments |
| `files/lib.sh` | `obp_is_protected`, `obp_apply_protected_paths`, `obp_verify_native_publishers`, `obp_protected_snapshot`, qualified-recovery parsing, ownership-config parsing |
| `files/adapter-mkinitcpio`, `verify-efi-policy.py`, `qualified-recovery.py` | Native-profile builder adapter + EFI policy/retention verifiers under `/usr/lib/omarchy/boot-protection/` |
| `integrations/omarchy/validate-initramfs.py` | Copied into `/usr/lib/omarchy/boot-protection/` |
| `files/omarchy-boot-coordination` + `files/01-omarchy-boot-coordination.hook` | ALPM `PreTransaction` (all ops) non-blocking lock probe, `AbortOnFail` |
| `files/02-omafaze-ownership-removal-guard.hook` | ALPM `PreTransaction` removal refusal while ownership active, `AbortOnFail` |
| `PKGBUILD provides` | `omarchy-boot-protection=1` (versioned capability the old integration packages required) |

Stock `omarchy 4.6.2-1` carries none of the above. Its relevant
upstream seams, verified against the installed patched payload and
upstream comments: `OMARCHY_BOOT_DEFER_DEFAULT=1` leaves
`loader.conf` untouched in sync; the boot packages are split as
`omarchy` (unversioned dep `omarchy-boot`, exact dep
`omarchy-settings=4.6.2`) + `omarchy-boot-systemd` (`Provides:
omarchy-boot`, conflicts limine providers, deps systemd/systemd-ukify/
efibootmgr/snapper, owns active `/etc/pacman.d/hooks/{60,90}-mkinitcpio-*.hook`
calling `omarchy-boot-rebuild --pacman-remove/--pacman-install`).

## Native boot services on the reference host (verified installed)

- `omarchy-boot-confirm.service` (**enabled**, oneshot):
  `omarchy-boot-switch confirm` (finishes a native switch/restore —
  can move the loader default) then `-omarchy-boot-sync windows`
  (rewrites `loader.conf` timeout/Windows/BitLocker entries). Both
  mutate loader state → guarded (below).
- `omarchy-boot-sync.service` (**static**, oneshot):
  `omarchy-boot-sync sync` publishes Type #1/snapshot entries and,
  without deferral, rewrites the `loader.conf` default → guarded by
  defer env (below). Residual stock risk: entry rotation/GC has no
  qualified-retention pin (the patched sync had one); see Residuals.
- `omarchy-shutdown-ramfs.timer`: shutdown-ramfs only; unrelated to
  boot publication. Untouched.
- `00-omarchy-update-guard.hook` (stock, also in patched build):
  PreTransaction `Exec=/usr/bin/omarchy-update-pacman-guard`,
  `AbortOnFail`. It refuses a direct `pacman -Syu` unless
  `OMARCHY_UPDATE_PACMAN=1` (set by `omarchy update`) or the operator
  explicitly sets `OMARCHY_ALLOW_DIRECT_PACMAN=1`. **Decision: do not
  shadow it.** Omafaze hooks are PostTransaction, so both
  `omarchy update` and an explicit-env direct `pacman -Syu` drive the
  same prepare/stage lifecycle; the upstream guard's snapshot/
  migration bookkeeping is preserved.
- `91-omarchy-initcpio-rebuild.hook` (stock): on `omarchy-settings`
  install/upgrade runs `omarchy-boot-sync-initcpio --pacman-hook`,
  a native Type #1 rebuild. Its inputs (`/etc/initcpio/hooks/omarchy-*`,
  mkinitcpio drop-ins) are already triggers of Omafaze hooks 90/95 →
  shadowed in `/etc` while protected (scriptlet, backup-recorded).
- `90-omarchy-boot-splash.hook` (stock, verified in 4.6.2-1): on
  sway/seatd/quickshell/libwlroots upgrades runs
  `omarchy-update-boot-splash` → `omarchy-boot-rebuild` →
  `omarchy-boot-sync sync` **without** `OMARCHY_BOOT_DEFER_DEFAULT=1`,
  which would move the loader default. The splash script itself only
  triggers that rebuild (the `omarchy-splash` install hook copies the
  binaries into images at build time; no build-required file is
  skipped by shadowing). Shadowed in `/etc` while protected alongside
  `91`; hooks 90/95 now also trigger on the splash inputs
  (`usr/bin/{sway,seatd,seatd-launch,quickshell}`,
  `usr/lib/libwlroots-0.20.so*`) so the production candidate still
  rebuilds for them. A full grep of stock 4.6.2 bin/hooks found no
  other automatic callers: remaining `omarchy-boot-rebuild/sync/switch`
  invocations are operator-initiated setup/maintenance commands
  (factory reset, secure-boot setup, hibernation, keyboard, kernel
  prefer, install-time provisioning), and `omarchy-snapshot create`'s
  sync call is gated on the stock snapper plugin marker that
  `omafaze-boot-systemd` deliberately does not ship.
- Stock `omarchy-boot-sync` with `OMARCHY_BOOT_DEFER_DEFAULT=1`
  (verified in the downloaded 4.6.2-1 payload): still publishes
  updated `omarchy-$ns-*.efi` images and Type #1 entries when their
  content changes, but never moves `loader.conf` default/editor,
  never deletes unwanted images/entries (cleanup is defer-skipped),
  and every ESP glob is `omarchy-$ns-*` — `omafaze-*.efi` and
  `omafaze-recovery-*.efi` are unreachable. `gc_images()` deletes
  only unkept `$STORE/images/<dir>` store dirs (the documented
  qualified-retention residual).

## Decoupling replacement map

| Patched-omarchy mechanism | Decoupled replacement |
|---|---|
| `omarchy-boot-protection=1` dep | Dropped. Production integration depends on unversioned `omarchy-boot`; `omafaze-boot-systemd` provides it (conflicts stock publisher + limine providers; ships **no** 60/90 hooks) |
| `01-omarchy-boot-coordination.hook` (patched) | Same-basename hook in `/etc/pacman.d/hooks` from `omafaze-disk-integration` → `omafaze-omarchy-sync guard-pre-transaction` → `omafaze-auto-reconcile` (non-blocking probe of rebuild+sync locks only while protected) |
| `02-omafaze-ownership-removal-guard.hook` (patched) | Same-basename `/etc` hook → `guard-pre-transaction-remove` (refuses removal while ownership config present) |
| `obp_*` loader guards in native commands | Cooperative guards only: services drop-in guarded; ALPM lock coordination; documented residual for direct root CLI (below). `/etc` same-name hooks override the stock `/usr/share` hooks while the integration package is installed |
| `91-omarchy-initcpio-rebuild.hook`, `90-omarchy-boot-splash.hook`, stock `60/90-mkinitcpio-*.hook` | Scriptlet shadows in `/etc/pacman.d/hooks/… -> /dev/null` with backup manifest while protected; restored on handback/uninstall. The mkinitcpio pair matters once `omarchy-boot-systemd` is replaced: unshadowed stock hooks expose `/usr/share/libalpm/scripts/mkinitcpio` preset generation (competing publisher) |
| boot-confirm mutation | Package drop-in `10-omafaze-guard.conf` neutralizes `ExecStart` to `/bin/true` (service runs, mutates nothing) |
| boot-sync default rewrite | Package drop-in sets `Environment=OMARCHY_BOOT_DEFER_DEFAULT=1` |
| Native rebuild publisher hooks 60/90 | Not shipped by the provider; kernel/initramfs inputs drive Omafaze 90 (prepare) + 95 (auto-stage). Native Type #1 refresh becomes manual/service-driven, never automatic against protected ownership |
| Patched `omarchy` package itself | Stock `omarchy`/`omarchy-settings`/`omarchy-boot-secure` upgrade via normal `pacman -Syu`/`omarchy update`; no `IgnorePkg`, no rebase. The separate AUR-helper fork checkout is untouched by any of this |

Scriptlet route selection: when the patched payload is still present
(`/usr/lib/omarchy/boot-protection/lib.sh`), the legacy strict
verification and ownership-config activation run unchanged; otherwise
the scriptlet verifies this package's own runtime helpers and keys
protection signals off the enrolled marker + production artifacts
(mirroring `obp_load_ownership`'s ambiguous-state rule). On the stock
route a leftover patched-native `omafaze-ownership.conf` (stale
`NATIVE_VERSION`/builder paths stock omarchy no longer ships) is
quarantined once to `hook-backups/omafaze-ownership.conf.pre-stock`:
stock commands do not read it, and the removal guard keys on its
presence. Packaged qualification lookup resolves the candidate
record via `$OMAFAZE_QUALIFICATION_RECORD`, beside the manifest, or
in `--archive-dir` (no manual copy beside the shipped manifest).

## Residuals accepted by decoupling (explicit)

1. **Direct root CLI**: stock `omarchy-boot-sync/rebuild/switch`
   invoked manually as root can still mutate `loader.conf` — the
   in-band `obp_*` refusals are gone. Root is TCB in the threat
   model; the ALPM hooks, service guards and this document cover the
   automatic/accidental paths, not a determined root operator. (This
   is the honest price of dropping the patched package; a ~20-line
   upstream `OMARCHY_BOOT_DEFER_DEFAULT` recognition in
   `omarchy-boot-sync windows`/switch-confirm remains a desirable
   upstream contribution, not a local patch.)
2. **Type #1 retention**: stock sync GC/rotation has no qualified
   pin. The T1 backup procedure in `G5_3_G5_7_IDLE_RUNBOOK.md`
   remains mandatory before any native sync on the enrolled host.
3. **`/etc/pam.d/omarchy-login`** local modification (face-auth/PAM)
   is not package-owned by any of these packages and is preserved by
   stock upgrades; verify with `pacman -Qkk`/backup before the first
   stock upgrade regardless.

## Gated live-host deployment (per-step approval required)

Exact command plan is in the operator rollout sequence in
`docs/HANDOVER.md` / `docs/PROGRESS.md` checkpoint for this work:
build/inspect packages → install provider+integration → dry-run →
enable service + `MODE=unattended` → stock upgrades (verify pam.d
preserved, read the installed stock `00` guard) → one real
update + single proof reboot → rollback commands. Nothing here was
executed on the live host as part of this change.
