# Installation (qualified platform only)

> **Qualification status:** installation and enrollment were
> physically executed and qualified on the reference host
> (Lenovo 83UR / Insyde `TTCN19WW`) through the gated G2→G3→G4/M7
> sequence documented in `docs/HANDOVER.md`. A **fresh-host**
> installation by a new operator has **not** yet been physically
> exercised end-to-end — treat this procedure as qualified only
> on the reference host until a second-host run completes
> (RELEASE_READINESS_AUDIT R-3).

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
     on (procedure: `docs/DBX_M6_1_OPERATIONAL_READINESS.md` §A).
   - Encrypted offline LUKS header backup, restore-verified on a
     disposable image only (§B there). Never restore onto the
     production disk during qualification.
4. **Qualified archive retained:** the verified
   `0.1.0-7` package archive (SHA-256 `803758e0…`) must be
   preserved at a known root-accessible path (e.g.
   `~/.local/state/m6-candidate-0.1.0-7/` recorded in
   `packaging/arch/production/release-provenance.json`
   `qualified_release`), or copied to root-private storage
   (`OMAFAZE_ARCHIVE_DIR`). Successor assembly refuses to run
   without a provenance-verified archive (P1.1a §B).

## Installation outline (gated; exact commands in the linked plan)

1. Verify the package archive hash against
   `qualified_release.package.sha256`, then install:
   `sudo pacman -U omafaze-disk-integration-0.1.0-7-x86_64.pkg.tar.zst`
   The scriptlet creates state directories and (enrolled only)
   masks legacy hooks with backup manifests; it never stages,
   writes the ESP, or touches TPM/LUKS state.
2. Verify binaries against provenance pins (`resolve-release-pin.py`)
   and `pacman -Qkk` integrity.
3. Follow the gated provisioning/enrollment/deployment sequence in
   `docs/PRODUCTION_MIGRATION.md` (Stages 0–4) and
   `docs/G4_PHYSICAL_QUALIFICATION.md` — each stage is a separate
   operator approval. Enrollment publishes the canonical bundle
   last; adoption of a historical bundle is scripted in
   `scripts/g4-adopt-enrollment.sh` where applicable.
4. Verify: `EARLY_UNLOCK_EVIDENCE_OK` on a fresh boot, rollout
   idle/phase-consistent, Serialized ledger accounting, and the
   recovery UKI bootable via one-shot (`bootctl set-oneshot` —
   systemd-boot `LoaderEntryOneShot`, not firmware BootNext).

Unsupported configurations (other DMI/firmware, multi-device
Btrfs, no ESP space, Secure Boot off) must stop before any
privileged change.
