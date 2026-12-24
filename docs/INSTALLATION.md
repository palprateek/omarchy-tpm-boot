# Installation (qualified platform only)

> **Qualification status:** installation and enrollment were
> physically executed and verified on the reference host
> (Lenovo 83UR / Insyde `TTCN19WW`). A **fresh-host**
> installation by a new operator has **not** yet been physically
> exercised end-to-end — treat this procedure as qualified only
> on the reference platform until a second-host run completes.

## Prerequisites (all mandatory)

1. **Exact platform:** Lenovo 83UR, Insyde `TTCN19WW`, hardware
   TPM 2.0, Secure Boot enabled, SetupMode off. Anything else is
   refused by DMI/profile gating — do not attempt to bypass it.
2. **Disk layout:** LUKS2 root (slot 0 passphrase retained
   permanently), Btrfs single-device `/` with `subvol=@`, FAT32
   ESP with space for the production + recovery UKIs (reference
   host: ≥1.4 GB free after installation).
3. **Rescue readiness before any enrollment:**
   - Bootable USB rescue media containing the hardened recovery
     UKI as `\EFI\BOOT\BOOTX64.EFI`, boot-tested with Secure Boot
     on (see `docs/RECOVERY.md`).
   - Encrypted offline LUKS header backup, restore-verified on a
     disposable image only. Never restore onto the
     production disk during qualification.
4. **Build and provenance verification:** build
   `omafaze-disk-integration` (and `omafaze-boot-systemd` for the
   stock-omarchy route) from `packaging/arch/production/PKGBUILD` and
   `packaging/arch/boot-systemd/PKGBUILD`, and retain the archive if
   using explicit `ARCHIVE_DIR` verification. Packaged installs with
   `ARCHIVE_DIR=` empty verify the installed payload against
   `/usr/share/omafaze-disk/release-provenance.json`.

## Installation outline (gated)

1. Verify the package archive hash against
   `qualified_release.package.sha256` in
   `packaging/arch/production/release-provenance.json`, then install
   the packages (`sudo pacman -U ...`).
   The scriptlet creates state directories and (enrolled only)
   manages hook shadows with backup manifests; it never stages,
   writes the ESP, or touches TPM/LUKS state.
2. Copy the promoted manifest to
   `/usr/share/omafaze-disk/release-provenance.json`, verify binaries
   with `resolve-release-pin.py --verify-installed`, and check
   `pacman -Qkk omafaze-disk-integration`.
3. Provision the issuer, enroll production, and complete the initial
   deployment + proof boot as separate operator-approved steps using
   the `g2-*` / `g3-*` / `g4-*` helper scripts under `scripts/`.
   Adoption of an existing canonical bundle is scripted in
   `scripts/g4-adopt-enrollment.sh` where applicable.
4. Enable `omafaze-auto-reconcile.service` and (optionally)
   `omafaze-esp-cleanup.timer`, then verify: `EARLY_UNLOCK_EVIDENCE_OK`
   on a fresh boot, rollout `idle`/`phase_consistent: true`, issuer
   ledger accounting, and recovery UKI bootability via
   `bootctl set-oneshot`.

Unsupported configurations (other DMI/firmware, multi-device
Btrfs, no ESP space, Secure Boot off) must stop before any
privileged change.
