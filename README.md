# Omafaze Disk

TPM-bound unattended LUKS unlock for Omarchy/Arch systems: a
production UKI boots, measures itself into TPM PCRs, unseals the
LUKS passphrase only if the exact approved tuple and anchor match,
and unlocks without a prompt. Rollouts are protected transactions:
every production UKI change is prepared, independently verified,
signed, deployed against the TPM anchor/witness, proof-booted, and
finalized — with a hardened recovery UKI as the bounded fallback.

## Status (2026-12-20)

- **Qualified platform (only):** Lenovo IdeaPad Slim 3 15IPH11
  (83UR) / Insyde `TTCN19WW`, TPM 2.0, Secure Boot on. Any other
  hardware or firmware is **refused by design** (exact-DMI and
  firmware-profile gating fail closed).
- **Release:** `omafaze-disk-integration 0.1.0-7` (source
  `e1d2e67`; canonical provenance in
  `packaging/arch/production/release-provenance.json` →
  `qualified_release`). Gate 7 (physical validation) CLOSED;
  G4 cycle 1 CLOSED; G4 overall 1/2.
- **Personal production use:** ready on the qualified host.
  **Public release: not yet ready** — see
  `docs/RELEASE_READINESS_AUDIT.md`.

## Architecture in one paragraph

`omafaze-disk` (initramfs binary) performs early unlock;
`omafaze-coordinator` (production issuer) stages/transitions/
finalizes rollouts against TPM anchor+witness NV indices;
`omafaze-omarchy-sync` drives preparation/deployment/finalization
and integrates with ALPM prepare-before-advance hooks. Approvals
are signed bundles binding candidate/recovery tuples, the exact
Secure Boot variable baseline, anchor/witness/generation, and
enrollment — forward-only, with no backward cancel for schema-3
recovery migrations and a bounded fallback to the recovery UKI.

## Documentation

| Audience | Doc |
|---|---|
| Install (qualified platform) | `docs/INSTALLATION.md` |
| Upgrading kernels/packages | `docs/UPGRADING.md` |
| Recovery procedures | `docs/RECOVERY.md` |
| Removal | `docs/UNINSTALL.md` |
| Security model & reporting | `SECURITY.md`, `docs/SECURITY_REQUALIFICATION.md` |
| Troubleshooting | `docs/TROUBLESHOOTING.md` |
| Full history | `docs/HANDOVER.md`, `docs/PROGRESS.md` |

## Limitations (explicit)

- Single qualified platform/firmware; no universal compatibility.
- NV endurance unverified (200-debit accounting cap is enforced,
  cell endurance is not proven).
- Physical power-loss durability and physical ordinary
  cancellation are not yet exercised on hardware (qualified in
  swtpm/disposable guests).
- Trusted-root threat model: a compromised root can forge
  approvals/ledger state; see `SECURITY.md`.
