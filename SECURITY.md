# Security policy

## Supported configurations

| Dimension | Supported |
|---|---|
| Hardware/firmware | Lenovo 83UR / Insyde `TTCN19WW` only (exact-DMI + firmware-profile gating, fail-closed) |
| Operator model | Single operator, trusted root + supervisor (see threat model below) |
| Secure Boot | Enabled, SetupMode off, enrolled PK/KEK/db |
| TPM | Hardware TPM 2.0, SHA-256 PCR bank |
| LUKS | LUKS2, slot-0 passphrase retained permanently |

Everything else is **unsupported**: other DMI/firmware profiles
are refused by design (not a bug), multi-operator or delegated
signing is out of scope for the initial release, and the
protected executor must never be pointed at substitute firmware
measurements. See `docs/SECURITY_REQUALIFICATION.md` for the
evidence-backed verdicts and `docs/THREAT_MODEL.md` for the
full model.

## Threat model (summary)

- **Trusted:** host root, the TPM supervisor process, the
  approval-signing key custody on the host, and the firmware's
  measurement of Secure Boot variables into PCRs.
- **Not protected against:** compromised root (can rewrite
  ledger/enrollment storage and invoke signing oracles within
  authenticated-plan constraints), malicious firmware/hardware,
  physical attacks, and supply-chain compromise of the build
 host. The ledger has no MAC; integrity rests on root-only
  storage plus live-anchor equality at every mutation.
- **Residual known limitations:** libcryptsetup C-side secret
  copies are not explicitly wiped (SR-10); `dbxDefault`
  enforcement alongside an active dbx is unverified on Insyde
  (artifacts are proven non-revoked under either interpretation);
  NV endurance is unverified (200-debit cap is accounting, not
  endurance proof); physical power-loss durability and physical
  ordinary cancellation are not yet exercised on hardware.

## Reporting a vulnerability

This is currently a single-operator project. Report suspected
vulnerabilities privately to the maintainer (repository owner)
with: affected commit/package hash, reproduction steps, and
impact. Do not open a public issue for a suspected
unauthorized-unseal path before maintainer triage. Reports are
acknowledged on a best-effort basis; there is no SLA and no
bug-bounty program. Please include the `SECURITY_REQUALIFICATION`
finding IDs (SR-xx) where relevant.
