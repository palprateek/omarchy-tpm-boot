# Troubleshooting

Safe diagnostic collection first (read-only, preserve evidence
outside `/tmp` before any reboot):

```bash
sudo bash scripts/m3c-collect-physical-evidence.sh          # production boot
sudo bash scripts/m3c-collect-physical-evidence.sh recovery  # recovery boot
sudo /usr/bin/omafaze-disk rollout-status
sudo jq . /var/lib/omafaze-disk/issuer/issuer-attempt.json
pacman -Qkk omafaze-disk-integration
```

## Common failures

| Symptom | Likely cause | Safe next step |
|---|---|---|
| Invocation refused: wrong DMI/firmware | Exact-DMI profile gating (by design) | Stop. Unsupported platform — do not bypass |
| `pacman -Syu` aborted by omarchy guard | Direct system upgrade outside `omarchy update` | Use `omarchy update`; never set the bypass env |
| Type #1 vs current predictions DISAGREE | Baseline log from a different trust epoch (e.g. pre-M7 absent-dbx vs populated) or different PK/KEK/db/SecureBoot state | Verify with `scripts/g3-baseline-epoch.py` semantics: select a same-epoch, **different-boot** log (full trust-map equality); never skip the comparison |
| PCR11 mismatch (proof boot) | Wrong phase form expected: production = closed form `closed(stub)`; genesis form (`PCR11_live_pred`, sysinit+ready) is recovery-context only | Recompute both forms; compare against the boot context (production proof ⇒ closed) |
| Stale evidence rejected | Evidence from another boot (boot_id mismatch) or pre-epoch-change | Re-collect in the current boot; epoch selection refuses stale/mismatched baselines fail-closed |
| Qualified archive missing at assembly | Successor assembly requires the provenance-verified `-7` archive (`OMAFAZE_ARCHIVE_DIR` or `~/.local/state/m6-candidate-0.1.0-7/`) | Restore/copy the archive to a root-accessible path and verify its SHA-256 against `qualified_release` before retrying; never weaken the check |
| Explicit pin conflicts | Env pin ≠ canonical provenance pin | Align the pin with `release-provenance.json:qualified_release`; explicit pins cannot override provenance |
| Loader.conf hash differs from pin | Genuine drift, or stale generation pin | Derive the pin for the current finalized generation (`resolve-loader-conf-pin.py` via verifier); investigate any unexplained drift before proceeding — external edits between prepare and deploy are refused by design |
| Contention / lock errors (`Resource temporarily unavailable`) | Another operation holds the boot/sync/global/storage locks, or (in tests) parallel flock contention | Wait and retry the *operator* command once; if it persists, check for a stuck sync/coordinator process. Never delete lock files by hand |
| Rollout inconsistent / phase mismatch | Interrupted transaction or external state change | Stop; reboot into recovery and reconcile via the normal entry points (`finalize-boot`/`cancel-transition`/`deploy-transition`). Never edit journals/ledgers by hand |
| TPM unavailable / Secure Boot off | Firmware state changed | Restore Secure Boot enrollment only under separate approval; Omafaze refuses to operate outside the qualified profile |
| ESP full | Candidate publication fails before NV spend | Free space by archiving obsolete UKIs off-ESP (operator procedure), then retry; intent markers block unsafe retries until recovered |

## Secret-handling notes for diagnostics

Early unlock sets `PR_SET_DUMPABLE=0` before unsealing and the
initramfs activates no swap before unlock, so secret buffers are
not expected to reach core dumps or swap. Do not add swap to the
initramfs or unmask pcrphase services without a security review
(`docs/SR06_SR10_FINAL_AUDIT.md`).

## Support bundle

Attach (privately, never publicly — evidence contains device
identifiers): collector evidence directory, `rollout-status`
output, ledger JSON, package integrity (`pacman -Qkk`), and the
exact failing command output. Redact nothing silently; instead
note redactions explicitly when sharing.
