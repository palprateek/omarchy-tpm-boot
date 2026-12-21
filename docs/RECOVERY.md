# Recovery

## Failed unlock / failed candidate boot

The candidate either proves early unlock unattended or fails closed.
For the qualified reference configuration, the signed fallback selector
names the hardened Type #2 recovery UKI. On the bounded fallback path
the initramfs prints a failure code, flips the boot default to that
recovery UKI, records an ESP receipt, and reboots once. The enrolled UKI
does not prompt for a passphrase; the recovery UKI provides independent
slot-0 unlock without a TPM token or another automatic reboot. Fallback
and manual recovery do not advance TPM NV. The original Type #1 entry
remains available for manual recovery and must pass its own bootability
check. See the [revised G5-7 criterion](PRODUCTION_MIGRATION.md#stage-5--cutover).

To recover manually:

1. Boot the **hardened recovery UKI** (`omafaze-recovery-01289190….efi`):
   select it at the systemd-boot menu (Space at startup), via
   one-shot (`sudo bootctl set-oneshot omafaze-recovery-01289190….efi`
   then reboot — this sets systemd-boot's `LoaderEntryOneShot`,
   not firmware BootNext), or from USB media
   (`\EFI\BOOT\BOOTX64.EFI` direct fallback).
2. Unlock with the **slot-0 passphrase only** (the recovery hook
   is slot-0-only by construction).
3. From the recovery boot, diagnose with the collectors in
   `docs/TROUBLESHOOTING.md`. For a failed ordinary candidate,
   forward-cancel is available:
   `sudo env OMAFAZE_CANCEL_TRANSITION=YES-CANCEL-TRANSITION /usr/bin/omafaze-omarchy-sync cancel-transition`
   (schema-1 only; schema-3 recovery migrations cannot cancel
   backward — they recover forward with a fresh authorization).
   **Physical ordinary cancellation has not yet been exercised
   on hardware** (guest-qualified); treat the first physical use
   as a drill, not a routine operation.

## Interrupted rollout

Never edit journals, ledgers, or receipts by hand. Reboot into
recovery or production as directed by the last completed phase
and re-run the normal entry point (`deploy-transition`,
`finalize-boot`, or `cancel-transition`); reconciliation resumes
from the protected active intent and preserves consumed debits.
Pending-state damage beyond the transaction journals is repaired
only via the verified-backup exchange helper
(`scripts/m6-restore-pending.py`, atomic `RENAME_EXCHANGE` under
the established locks) — see `docs/DBX_M6_1_OPERATIONAL_READINESS.md`.

## USB rescue media

Qualified media: GPT/FAT32 USB with the hardened recovery UKI at
both `\EFI\BOOT\BOOTX64.EFI` and `\EFI\Linux\`, Secure-Boot
bootable, slot-0 unlock verified (M6.1 drill). Measurements from
the USB path differ (PCR4/7/12) and are for manual rescue only —
never use them for authorization. If a USB boot leaves a
systemd-boot one-shot armed, clear it from a booted system with
`sudo bootctl set-oneshot ""` before the next internal boot.

## LUKS header restoration

The offline encrypted header backup restores **metadata and
credentials only** (keyslots/tokens verified on a disposable
image). Procedure and limits: `docs/DBX_M6_1_OPERATIONAL_READINESS.md`
§B. Restore onto the production disk only as a last resort under
separate approval — header restore does not by itself recover
encrypted data if the data area is damaged, and TPM tokens bound
to the old header state will not unlock afterward (slot-0
passphrase + full re-enrollment then apply).

## When to stop

Any PCR/baseline mismatch, ledger/NV disagreement, or missing
approval file is a hard stop: stay in manual recovery, preserve
evidence outside `/tmp`, and collect diagnostics per
`docs/TROUBLESHOOTING.md` before any further gated step.
