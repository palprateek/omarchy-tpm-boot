# Omafaze Disk — Omarchy Guest Integration

Files in this directory integrate Omafaze Disk with Omarchy's `systemd-boot` UKI
and `mkinitcpio` pipeline (disposable/guest-validated only; not yet enabled for
unreviewed production hardware):

- `01-omafaze-disk.conf`: `/etc/mkinitcpio.conf.d/01-omafaze-disk.conf` inserts
  `omafaze-disk` before `encrypt` and drops `encrypt` when `/etc/omafaze-disk/enrolled`
  exists so enrolled normal UKIs fail closed without prompting for the reusable
  recovery passphrase.
- `mkinitcpio-install-omafaze-disk`: `/etc/initcpio/install/omafaze-disk` bundles
  `/usr/bin/omafaze-disk`, `libgcc_s.so.1`, `libtss2-*` TCTI plugins, TPM/vfat/dm-crypt
  kernel modules, and `/var/lib/omafaze-disk/enrollment/*` when `/etc/omafaze-disk/enrolled` exists.
- `mkinitcpio-hook-omafaze-disk`: `/etc/initcpio/hooks/omafaze-disk` rejects
  injected `/etc/ld.so.preload` / `/etc/ld.so.cache` (the install hook
  suppresses ldconfig cache generation with a placeholder directory), requires `omafaze.unlock=1`
  when enrolled, verifies `LoaderEntrySelected` (`omafaze-*.efi`), allowlists
  `rootflags` `subvol=/@` or `subvol=@`, refuses `omarchy.restore=` and `subvolid=`,
  mounts the ESP read-only, runs `/usr/bin/omafaze-disk early-unlock`, masks
  `systemd-pcrphase{,-sysinit,-factory-reset}.service` before `switch_root`, and
  fails closed (`poweroff -f`) with no passphrase fallback on error.
- `omafaze-omarchy-sync`: holds `/run/omarchy-boot.lock` before its sync lock,
  builds single-profile signed UKIs atomically (`prepare-candidate`, no-op when
  unenrolled), verifies staged `intent.json` manifest consistency (`deploy-transition`),
  finalizes after candidate boot (`finalize-boot`), and classifies Snapper
  snapshots as `recovery_only`.
- `90-omarchy-omafaze-rebuild.hook`: ALPM `PostTransaction` hook running
  `prepare-candidate` on kernel, stub, bootloader, cryptsetup, tss, firmware,
  initcpio, or binary updates without advancing `loader.conf` before TPM/authority approval.

## Opt-In Enrollment & Recovery-Preserving Removal

The native guest package uses `reconcile-protected` for transition and
finalization. It requires separately provisioned issuer enrollment, issuer
ledger, persistent TPM writer and witness under the disposable guest
installation. Installing the package does not provision them. This path
cannot fall back to the legacy virtio exported-grant command. Predecessor
retry after an ambiguous issuer attempt is still disabled.

Installing `omafaze-disk-guest-integration` does not mask existing Arch/Omarchy
hooks on unenrolled systems. Only when `/etc/omafaze-disk/enrolled` is present
are legacy hooks backed up under `/var/lib/omafaze-disk/hook-backups` and
`omarchy-boot-{sync,confirm}.service` masked; uninstalling restores backed-up
hooks, removes `/dev/null` masks and `/etc/omafaze-disk/enrolled`, and preserves
existing LUKS keyslots and operator-authenticated recovery UKIs.
