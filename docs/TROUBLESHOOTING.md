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
| `pacman -Syu` aborted by omarchy guard | Direct system upgrade outside `omarchy update` (stock `00-omarchy-update-guard`, deliberately not shadowed) | Use `omarchy update`, or deliberately `sudo env OMARCHY_ALLOW_DIRECT_PACMAN=1 pacman -Syu` |
| Update never staged (unattended) | Attended mode, not enrolled, active rollout, same-boot post-finalize marker, sync lock held, or NV budget cap — all logged in `/var/lib/omafaze-disk/history.jsonl` | `sudo omafaze-auto-reconcile status`; check `history.jsonl` events `auto-stage-skip/-defer/-refuse` |
| Update rolled back automatically | Proof boot fell back to the previous entry (schema-1, no EFI overrides, `AUTO_CANCEL_ON_FALLBACK=true`) | You are on the previous version. The exact update is held in `failed-candidates.json`; retry explicitly with `sudo omafaze-auto-reconcile --retry <manifest> auto-stage` only after diagnosing why it failed |
| NV budget low / exhausted | Cumulative debits near current cap (`200` initial, `+200` per `>= 30d` auto-rotation up to `10_000` in `0.1.0-8.12+`) | `sudo omafaze-auto-reconcile status` and `sudo omafaze-auto-reconcile --dry-run rotate-budget`; check `history.jsonl` for `nv-budget-rotate-skip`/`-failed` (requires idle/healthy state, empty `failed-candidates.json`, clean 30d history, >= 30d cooldown). Never edit `issuer-attempt.json` or disable ledger checks |
| Evidence dirs filling `/var/lib` | Unbounded collection (pre-8.6) | 8.6+ keeps `EVIDENCE_KEEP` (default 10) under `EVIDENCE_DIR`; older dirs are pruned automatically by `omafaze-auto-reconcile` inside `run_evidence()` |
| `pacman -Qkk` flags `/usr/share/omafaze-disk/release-provenance.json` | Expected after promoting `0.1.0-8.7` in place (single archive cannot embed its own promoted hash) | Install the zero-payload-delta `0.1.0-8.8` repackage (bakes the promoted `8.7` manifest verbatim → `0 altered files`). `resolve-release-pin.py --verify-installed` still verifies every listed payload file |
| Stock `omarchy-boot-*` CLI mutated loader.conf | Decoupled route has no in-band `obp_*` guards (documented residual) | Restore loader from backup/T1 archive; services are drop-in guarded, manual root CLI is not. See `docs/OMARCHY_DECOUPLING.md` |
| Type #1 vs current predictions DISAGREE | Baseline log from a different trust epoch (e.g. pre-M7 absent-dbx vs populated) or different PK/KEK/db/SecureBoot state | Verify with `scripts/g3-baseline-epoch.py` semantics: select a same-epoch, **different-boot** log (full trust-map equality); never skip the comparison |
| PCR11 mismatch (proof boot) | Wrong phase form expected: production = closed form `closed(stub)`; genesis form (`PCR11_live_pred`, sysinit+ready) is recovery-context only | Recompute both forms; compare against the boot context (production proof ⇒ closed) |
| Stale evidence rejected | Evidence from another boot (boot_id mismatch) or pre-epoch-change | Re-collect in the current boot; epoch selection refuses stale/mismatched baselines fail-closed |
| Qualified archive missing at assembly | Successor assembly enforces `OMAFAZE_ARCHIVE_DIR` when set (e.g. `~/.local/state/m6-candidate-0.1.0-8.9/`); on `0.1.0-8.7`/`0.1.0-8.8`, `g4-assemble-production-successor.sh` also probed stale `$(archive_home)/.local/state/m6-candidate-0.1.0-8.4` when `ARCHIVE_DIR=` was empty (fixed in `0.1.0-8.9`) | Upgrade to `0.1.0-8.9` (with promoted `release-provenance.json`) so `ARCHIVE_DIR=` empty verifies installed files only, or set `OMAFAZE_ARCHIVE_DIR` explicitly to the verified archive; never weaken the check |
| Explicit pin conflicts | Env pin ≠ canonical provenance pin | Align the pin with `release-provenance.json:qualified_release`; explicit pins cannot override provenance |
| Loader.conf hash differs from pin | Genuine drift, or stale generation pin | Derive the pin for the current finalized generation (`resolve-loader-conf-pin.py` via verifier); investigate any unexplained drift before proceeding — external edits between prepare and deploy are refused by design |
| Contention / lock errors (`Resource temporarily unavailable`) | Another operation holds the boot/sync/global/storage locks, or (in tests) parallel flock contention | Wait and retry the *operator* command once; if it persists, check for a stuck sync/coordinator process. Never delete lock files by hand |
| Rollout inconsistent / phase mismatch | Interrupted transaction or external state change | Stop; reboot into recovery and reconcile via the normal entry points (`finalize-boot`/`cancel-transition`/`deploy-transition`). Never edit journals/ledgers by hand |
| TPM unavailable / Secure Boot off | Firmware state changed | Restore Secure Boot enrollment only under separate approval; Omafaze refuses to operate outside the qualified profile |
| ESP full | Candidate publication fails before NV spend | Check `systemctl status omafaze-esp-cleanup.timer` / `sudo /usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup --dry-run` (`0.1.0-8.10+` prunes automatically weekly when idle and `/boot >= 65%`), or run read-only `sudo python3 scripts/esp-cleanup-dryrun.py` (never deletes current/default, `--keep-prev` rollback, `omafaze-recovery*.efi`/`omafaze.fallback=`, or `omarchy-*` files); gated delete uses `OMAFAZE_ESP_CLEANUP=YES-DELETE-OLD-UKIS ... --apply` (see `docs/UPGRADING.md`), then retry. Intent markers block unsafe retries until recovered |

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
