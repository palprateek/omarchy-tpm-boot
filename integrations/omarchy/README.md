# Omafaze Disk — Omarchy Integration

Files in this directory integrate Omafaze Disk with Omarchy's `systemd-boot` UKI
and `mkinitcpio` pipeline:

- `01-omafaze-disk.conf`: `/etc/mkinitcpio.conf.d/01-omafaze-disk.conf` inserts
  `omafaze-disk` directly before `encrypt` while keeping `encrypt` present for
  explicit non-TPM recovery (`omafaze.unlock=0`).
- `mkinitcpio-install-omafaze-disk`: `/etc/initcpio/install/omafaze-disk` bundles
  `/usr/bin/omafaze-disk`, `libgcc_s.so.1`, `libtss2-*` TCTI plugins, TPM/vfat/dm-crypt
  kernel modules, and `/var/lib/omafaze-disk/enrollment/*` when `/etc/omafaze-disk/enrolled` exists.
- `mkinitcpio-hook-omafaze-disk`: `/etc/initcpio/hooks/omafaze-disk` gates on
  `omafaze.unlock=1`, refuses `omarchy.restore=` and `subvol=*/.snapshots/[0-9]*/snapshot`,
  mounts the ESP read-only, runs `/usr/bin/omafaze-disk early-unlock`, masks
  `systemd-pcrphase{,-sysinit}.service` in `/run/systemd/system` before `switch_root`,
  and fails closed (`poweroff -f`) with no passphrase fallback on error.
- `omafaze-omarchy-sync`: builds single-profile signed UKIs (`prepare-candidate`),
  deploys transitions (`deploy-transition`), finalizes after candidate boot
  (`finalize-boot`), and classifies Snapper snapshots as `recovery_only`.
- `90-omarchy-omafaze-rebuild.hook`: ALPM `PostTransaction` hook running
  `prepare-candidate` on kernel, stub, initcpio, or binary updates without
  advancing `loader.conf` before TPM/authority approval.

## Recovery-Preserving Removal

Uninstalling `omafaze-disk-integration` removes `/etc/mkinitcpio.conf.d/01-omafaze-disk.conf`
and unmasks Arch/Omarchy ALPM hooks and `omarchy-boot-{sync,confirm}.service`
while preserving existing LUKS keyslots (including manual passphrase Slot 0) and
all signed recovery UKIs on the ESP.
