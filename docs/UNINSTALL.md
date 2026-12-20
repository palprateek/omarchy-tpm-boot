# Uninstall and return to conventional boot

> **Qualification status:** package removal semantics are
> implemented and guest/dry-run tested (recovery-preserving
> scriptlet, hook-mask restoration). A physical uninstall drill
> on the qualified host has **not** been performed — production
> remains installed. Treat the first physical uninstall as a
> gated procedure with recovery media attached.

## Prerequisites (all mandatory)

1. Verified bootable fallback: the original Type #1 entry and
   the hardened recovery UKI both boot to a passphrase prompt on
   the current firmware baseline (verify before removing anything).
2. LUKS slot-0 passphrase known and tested (it is the permanent
   independent credential).
3. Current encrypted LUKS header backup available and
   restore-verified on a disposable image (see `docs/RECOVERY.md`).
4. Bootable USB rescue media present.

## Procedure outline

1. Confirm the system boots the original entry unattended-by-
   passphrase (manual test boot of the Type #1 entry).
2. Remove the integration package:
   `sudo pacman -R omafaze-disk-integration`
   The scriptlet restores exactly the hook/unit masks it created
   (backup manifests in `/var/lib/omafaze-disk/hook-backups`),
   removes the enrolled marker, and **never** touches LUKS
   keyslots, recovery UKIs, or TPM state. Package removal itself
   changes no boot behavior until the default entry is changed.
3. Restore conventional boot behavior:
   - Set the systemd-boot default back to the original Type #1
     entry (`bootctl set-default <original-entry>` or edit
     `loader.conf` default deliberately) and reboot once to prove
     passphrase boot.
   - Optionally clear any stale `LoaderEntryOneShot`
     (`sudo bootctl set-oneshot ""`).
4. Verify Secure Boot, disk unlock by passphrase, and recovery
   entry boot. Only then consider cleanup of Omafaze UKIs/state
   as a separate, explicitly approved step.

## Token retirement (separate, later, per-token approvals)

Retiring old TPM tokens/keyslots is **not** part of uninstall.
It requires, per token/keyslot: explicit operator approval,
slot-0 passphrase re-verification immediately before removal,
and confirmation that the remaining unlock path (passphrase)
works. Slot 0 and the original recovery entry are retained
permanently unless the operator directs otherwise in a separate
approval. No token-retirement tooling ships with the package —
use `cryptsetup luksKillSlot`/`luksRemoveKey` by hand only under
that approval, with the header backup verified first.

## Rollback of the uninstall itself

Reinstalling the qualified archive (hash-verified against
`qualified_release` in provenance) restores binaries/hooks;
enrollment state on disk is plain filesystem state with no
format migration. A system already returned to passphrase boot
stays bootable throughout — uninstall never strands the host
without the slot-0 path.
