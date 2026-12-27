# Omafaze Disk

[![Production qualification](https://github.com/palprateek/omarchy-tpm-boot/actions/workflows/diagnostics.yml/badge.svg)](https://github.com/palprateek/omarchy-tpm-boot/actions/workflows/diagnostics.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An Arch / Omarchy integration layer (`omafaze-disk-integration`) for fail-closed, unattended boot-time rollout reconciliation of signed Unified Kernel Images (UKIs) with TPM 2.0-backed early LUKS unlock (`omafaze-disk`).

> This repository (`omarchy-tpm-boot`) builds and installs the `omafaze-disk` / `omafaze-coordinator` binaries and the `omafaze-disk-integration` Arch package.

Every production UKI change is prepared, verified against the measured Secure Boot baseline and provenance manifest, signed into a deterministic approval bundle, staged against extend-only TPM NV anchor/witness indices, proof-booted once, and finalized automatically — while preserving an independent slot-0 passphrase recovery UKI and original `omarchy-*` boot entries.

## What is implemented and verified

- **Zero-touch unattended rollouts (`MODE=unattended`, opt-in):** Routine kernel and stock `omarchy` / `omarchy-settings` updates (decoupled via `omafaze-boot-systemd`) are prepared and armed by PostTransaction ALPM hooks (`90`/`95`), verified by `omafaze-auto-reconcile.service` on the single proof boot, and finalized automatically in one reboot. The packaged default remains `MODE=attended`.
- **Fail-closed coordination and recovery:**
  - `01-omarchy-boot-coordination.hook` and `02-omafaze-ownership-removal-guard.hook` guard ALPM transactions and block removal while protected ownership is active.
  - Signed approval bundles bind candidate/recovery tuples (PCRs 4/7/11/12), Secure Boot ESLs, anchor/witness/generation, and embedded enrollment; invalid or mismatched boots fail closed with bounded fallback to the slot-0 recovery UKI.
  - Forward-cancel for schema-1 fallbacks records failed manifests in `failed-candidates.json` (no retry loops); EFI boot overrides (`LoaderEntryOneShot`, `BootNext`) refuse automatic cancellation.
  - `omafaze-omarchy-sync` and systemd drop-ins defer native `omarchy-boot-sync` / `omarchy-boot-confirm` default mutations.
- **Automated weekly `/boot` ESP cleanup (`omafaze-esp-cleanup.timer`):**
  - Opt-in weekly systemd timer (`OnCalendar=weekly`, `Persistent=true`, `RandomizedDelaySec=1h`, shipped disabled) invoking `/usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup` over `esp-cleanup-dryrun.py --keep-prev 1 --apply` with `OMAFAZE_ESP_CLEANUP=YES-DELETE-OLD-UKIS`.
  - Runs only when enrolled, enabled, controller/sync/native-boot locks are free, `armed.json` / `active/{phase,intent}.json` and any non-empty/non-directory `pending-candidate` are absent (an empty real `pending-candidate/` created by pacman is allowed), `issuer-attempt.json` is `idle`, `rollout-status` is `idle/idle` (`phase_consistent: true`), no EFI overrides exist, `bootctl` `Current Entry` matches `loader.conf` `default` (`omafaze-<64hex>.efi`, matching `loader-deployed.sha256` when present), and `/boot` usage is `>= 65%` (`ESP_CLEANUP_MIN_USED_PCT`).
  - Always preserves the running/default entry, newest previous rollback UKI (`--keep-prev 1`), every `omafaze-recovery*.efi` and `omafaze.fallback=` selector, all `omarchy-*` entries, unrelated files, and symlinks, and `fsync`s `/boot/EFI/Linux` after deletions.
- **Evidence pruning:** `omafaze-auto-reconcile` prunes `/var/lib/omafaze-g3-unlock-evidence-*` directories down to `EVIDENCE_KEEP` (default `10`).
- **Rate-limited automatic TPM NV debit budget rotation (`0.1.0-8.12`):**
  - `nv_debits` in `issuer-attempt.json` is strictly monotonic (`nv_debits >= 2 + 2 * generation`) and is never reset or edited.
  - When remaining debits drop to `<= 20` in `MODE=unattended`, `omafaze-auto-reconcile` invokes `omafaze-coordinator rotate-nv-budget` (gated by `OMAFAZE_ROTATE_NV_BUDGET=YES-ROTATE-NV-BUDGET`) to renew only the separate cumulative `budget_cap` in `issuer/issuer-budget.json` by `+200` (hard safety ceiling `10_000`), only when healthy/idle, free of held failures and blocking failure/rollback events in the past 30 days, and `>= 30` days after the previous rotation (enforced independently in both Rust and Python).
  - Logs `nv-budget-rotated` in `history.jsonl` and notifies the active desktop session.
- **Firmware, TPM, and UEFI `dbx` resilience (`0.1.0-8.13`):**
  - **Versioned, monotonically-gated firmware policy:** `/etc/omafaze-disk/firmware-policy.json` (`src/boot/firmware_policy.rs`, default `LENOVO`/`83UR` floor `>= TTCN19WW`) replaces hardcoded `TTCN19WW` pins in `issuer.rs`, `tuple_repository.rs`, `omafaze-omarchy-sync`, `lib-efivar-db.sh`, and `g4-assemble-insyde-recovery.sh`. Inspect read-only with `omafaze-disk firmware-policy [--json] [--require-allowed]` and promote monotonically with gated `omafaze-coordinator promote-firmware-policy` (`OMAFAZE_PROMOTE_FIRMWARE_POLICY=YES-PROMOTE-FIRMWARE-POLICY`, live-DMI match, downgrade refusal, and 24h cooldown).
  - **Offline `fwupdmgr` pre-update warning & snapshot:** `omafaze-auto-reconcile firmware-check` and `firmware-snapshot` query `fwupdmgr` offline (`--no-unreported-check --no-remote-check --no-reboot-check --json`) for pending `UEFI dbx`, `System Firmware`, and `TPM` updates, recording pre-update PCRs (`0/2/4/7/11/12`), `bios_version`, `dbx` hash/state, `tpm_version`, and `uki_sha256` without overwriting the snapshot after drift.
  - **Zero-lockout drift classification:** Recovery LUKS passphrase slots are never modified or destroyed. Changed boots are explicitly classified as `firmware-version-changed`, `dbx-changed`, or `pcr-drift` in `omafaze-auto-reconcile status` (text and `--json`), `history.jsonl`, and desktop notifications (while normal kernel UKI updates updating PCR 4 alongside `uki_sha256` stay `ok`).
  - **Verified adaptation & fail-closed guardrails:** In `MODE=unattended` during a healthy recovery boot (`omafaze.recovery=1`, `idle/idle`, `phase_consistent: true`, issuer `idle`, `nv_debits + 4 <= cap`), verified DBX-only updates (unchanged `bios_version`, PCR `0/2/4/12`, UKI hash/signature, non-empty `dbx`, matching `expected_dbx_sha256` when pinned, and matching `fwupdmgr get-history` `SUCCESS`) and monotonic Lenovo `83UR` BIOS/TPM upgrades (requiring confirmed healthy LUKS root unlock) re-seal via schema-3 recovery (`g4-assemble-insyde-recovery.sh`) and refuse auto-cancel on schema-3 fallback. Unexplained `pcr-drift` is refused without explicit operator confirmation (`--confirm-firmware-adaptation` + `OMAFAZE_CONFIRM_FIRMWARE_ADAPTATION=YES-CONFIRM-FIRMWARE-ADAPTATION`); downgrades, DMI mismatches, and shrunk/empty `dbx` are unconditionally refused even with operator confirm. Rate-limited to a 24h per-kind cooldown and max 4 adaptations per 30 days (cross-checked against both `firmware-adapt-state.json` and `history.jsonl`).
- **Recovery fixes, ESP credential PCR 12 guard, and recovery kernel modules (`0.1.0-8.14`–`0.1.0-8.16`):**
  - **Recovery-incident fixes (`0.1.0-8.14`):** `assemble-authorize` parses, validates, and passes `sha256(recovery-auth-review.json)` cross-checked against `RECOVERY_REVIEW_SHA256`; manual schema-3 `idle_unexpected_baseline` proof boots (`failed_transaction is None`) auto-finalize while failed-transaction modes stay manual (`schema-3-failed-tx-manual`) and schema-3 auto-cancel stays refused; `--confirm-firmware-adaptation` is forwarded on `run` and rejected (exit 2) on unsupported subcommands; post-manual-finalize `baseline-stale` detection refreshes `firmware-baseline.json` (including ledger `generation` and splash backup sync) only when `rollout-status` is `idle/idle` (`phase_consistent: true`), running UKI matches `loader.conf`, on-disk `esp_credentials_pcr12 == live PCR 12`, live DMI is `allowed`, and early-unlock evidence + healthy LUKS checks pass.
  - **ESP credential PCR 12 guard (`0.1.0-8.14`–`0.1.0-8.15`):** `omafaze-cred-watch.{path,service}` (shipped disabled) invokes `omafaze-auto-reconcile cred-check` on `/boot/loader/credentials` changes. The default is `RESTORE_SPLASH_CRED=false` (alert-only, zero surprise ESP writes) with manual 0-NV-debit `cred-restore` handling both present (restore from verified root-only backup) and absent (unlink) baseline states for `omarchy-splash.cred`. Opt-in `RESTORE_SPLASH_CRED=true` silently restores/unlinks splash-only drift on healthy idle production boots where live PCR 12 matches baseline (structured `splash-cred-restored` audit log retained; critical alerts remain for default alert-only, non-splash/unexpected/non-regular entries, and refused/failed restores with a `refused:` dedupe prefix). Transient splash temp files settle before alerting, legacy pre-PCR-12 baselines backfill on healthy idle boots, `esp-credentials-changed` re-sealing is gated under operator confirm + env gate, and recovery diagnostics distinguish expected recovery PCR 4 deltas from PCR 12 drift and `omafaze-diagnostics.txt` failures (hidden on healthy `ok`/`baseline-stale` status text, retained in `--json`).
  - **Pinned recovery UKI kernel module preservation (`0.1.0-8.15`–`0.1.0-8.16`):** `03-omafaze-preserve-recovery-modules.hook` (`When = PreTransaction`, no `AbortOnFail`) runs `/usr/lib/omafaze-disk/scripts/omafaze-recovery-modules preserve` (pure-stdlib PE `.uname` parser; copies runtime modules excluding `build/`, `source/`, `vmlinuz`; prunes only superseded trees). `omafaze-recovery-modules.service` (shipped disabled, ordered `After=systemd-remount-fs.service`, `Before=systemd-modules-load.service systemd-udevd.service systemd-udev-trigger.service`) performs an idempotent read-only bind-mount when live `modules.dep` is missing and preserved modules exist (reusing empty leftover mountpoints, refusing symlinks/non-empty dirs, graceful busy `unmount`, `pci`/`i2c`/`hid`/`net`/`acpi`/`platform` fallback `udevadm trigger` when `systemd-udevd` is already active). `backfill --pkg` decompresses `.pkg.tar.zst` via `zstd -dc` into Python `tarfile` with traversal/symlink/size validation and automatically runs `depmod -a -b` on a temporary staging root (`lib/modules/<kver>`) when a raw package omits `modules.dep` (recording `depmod_generated`, rejecting symlink/non-regular or empty post-`depmod` `modules.dep`). Missing recovery modules surface as a non-alarm note + backfill hint in `omafaze-auto-reconcile status`.
- **Components:**
  - `omafaze-disk` (`src/main.rs`, `--features initramfs`): early unlock, prospective tuple prediction, diagnostics, read-only `inspect` / `rollout-status`, and `firmware-policy`.
  - `omafaze-coordinator` (`src/bin/omafaze-coordinator.rs`, `--features production-issuer,tss-esapi`): protected staging, reconciliation, enrollment/provisioning, rate-limited `rotate-nv-budget`, and gated `promote-firmware-policy`.
  - `omafaze-omarchy-sync`, `omafaze-auto-reconcile`, `omafaze-esp-cleanup`, `omafaze-recovery-modules`, and ALPM/systemd integration under `integrations/omarchy/`.
- **Verified offline test suites (`0.1.0-8.16`; no Rust changes since `0.1.0-8.13`):**
  - Rust (unchanged since `0.1.0-8.13`): `cargo test --locked --all-features` (`336 passed, 0 failed, 10 ignored`), `--features tss-esapi` (`310 passed, 0 failed, 5 ignored`), `--features initramfs` (`318 passed, 0 failed, 5 ignored`), default (`267 passed, 0 failed, 0 ignored`).
  - Python / packaging: `scripts/test-auto-reconcile.py` (`199 passed, 0 failed`), `scripts/test-recovery-modules.py` (`24 passed, 0 failed`), `scripts/test-esp-cleanup.py` (`40 passed, 0 failed`), `scripts/test-release-provenance.sh` (pass), `scripts/check-qualification-syntax.sh` (pass), plus `0.1.0-8.16` archive checks (`scripts/test-g3-install.sh`, `scripts/test-production-packaging.sh`). (`0.1.0-8.13` also verified `scripts/test-g4-production-assembly.py` `21/21`, `scripts/test-qualification-admission.py` `8/8`, `scripts/test-g3-sync-insyde.sh`, `scripts/test-stage1-prepare-resolution.sh`, and `scripts/test-g5-3-dependency-contract.sh`.)

## Honest limitations and scope

- **Single qualified hardware/firmware profile:** Tested on Arch-based Omarchy (`7.3.10-x-omarchy`, stock-omarchy route) on Lenovo 83UR / Insyde `TTCN19WW` with hardware TPM 2.0 and Secure Boot enabled. Other DMI/firmware profiles are refused by design (`fail-closed`); this is not a drop-in for arbitrary distributions without adaptation.
- **`pacman -Qkk` and `release-provenance.json`:** Copying the post-build promoted `release-provenance.json` to `/usr/share/omafaze-disk/release-provenance.json` leaves that single file flagged by `pacman -Qkk` (circular self-hash constraint: an archive cannot embed its own SHA-256). Payload files report `0` alterations, and `resolve-release-pin.py --verify-installed` checks every listed runtime file.
- **NV budget rotation is intentionally rate-limited:** At most `+200` debits per `>= 30` days (up to `BUDGET_MAX_CAP = 10_000`) to protect TPM NV flash against runaway write loops. Actual TPM NV cell endurance is not vendor-verified, and wall-clock timestamps sit within the trusted-root boundary.
- **Binary qualification status (`0.1.0-8.13`–`0.1.0-8.16`):** `omafaze-disk` (`b8b750ef…`), `omafaze-coordinator` (`fe636d0e…`), and `omafaze-omarchy-sync` (`3f3de487…`) are unchanged from `0.1.0-8.13` through `0.1.0-8.16`. `0.1.0-8.14`–`0.1.0-8.16` update only the Python/systemd/ALPM automation layer; `0.1.0-8.16` is offline-verified and pending operator installation (with `omafaze-cred-watch.path` and `omafaze-recovery-modules.service` shipped disabled).
- **Threat model:** Single-operator, trusted-root model. A compromised live root or firmware is outside the claimed protection. See `SECURITY.md` and `docs/THREAT_MODEL.md`.
- **Fresh-host install / physical uninstall / physical cancel:** Physically proven on the reference host for enrolled updates and bounded recovery fallback; fresh second-host installs, physical uninstall, and physical power-loss durability remain unexercised on hardware.

## How to replicate

### Prerequisites

- Arch Linux / Omarchy (`omarchy-boot-systemd` replaced by `omafaze-boot-systemd` for the stock-omarchy route)
- Hardware TPM 2.0 (SHA-256 PCR bank), Secure Boot enabled (`SetupMode=0`), enrolled PK/KEK/db
- LUKS2 root (retaining an independent slot-0 passphrase) on single-device Btrfs (`subvol=@`) with a FAT32 ESP
- `sbctl`, `mkinitcpio`, `systemd-ukify`, `cryptsetup`, `tpm2-tss`, `tpm2-tools`, `efibootmgr`, `jq`, `python`, `python-pefile`, `openssl`, `cargo`
- Bootable USB rescue media and an offline encrypted LUKS header backup before any enrollment

### Build, verify provenance, and install (unprivileged build; `sudo` only to install)

```bash
# 1. Build packages unprivileged (offline Cargo cache populated)
(cd packaging/arch/boot-systemd && makepkg --nodeps --noconfirm -f)
(cd packaging/arch/production && CARGO_NET_OFFLINE=true makepkg --nodeps --noconfirm -f)

# 2. Inspect/install (replace <pkg-file> with the built .pkg.tar.zst)
sudo pacman -U <omafaze-boot-systemd.pkg.tar.zst> <omafaze-disk-integration.pkg.tar.zst>
sudo install -Dm644 packaging/arch/production/release-provenance.json \
  /usr/share/omafaze-disk/release-provenance.json

# 3. Verify installed payload against provenance
python3 /usr/lib/omafaze-disk/scripts/resolve-release-pin.py \
  --manifest /usr/share/omafaze-disk/release-provenance.json --verify-installed
pacman -Qkk omafaze-disk-integration
```

Note: provisioning/enrollment/initial deployment are separate gated operator steps (`docs/INSTALLATION.md`, `scripts/g2-*`, `scripts/g3-*`, `scripts/g4-*`). Installing the packages alone never modifies LUKS, TPM NV, or boot entries.

### Enable automated services

```bash
# Copy /usr/share/omafaze-disk/automation.conf to /etc/omafaze-disk/automation.conf
# (root-owned 0600) and set MODE=unattended only after enrollment is verified.
sudo systemctl daemon-reload
sudo systemctl enable --now omafaze-auto-reconcile.service
sudo systemctl enable --now omafaze-esp-cleanup.timer
# Optional PCR 12 splash credential watcher and recovery kernel module mount (both ship disabled):
sudo systemctl enable --now omafaze-cred-watch.path
sudo systemctl enable omafaze-recovery-modules.service
```

### Run tests unprivileged

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo test --locked --features tss-esapi
cargo test --locked --features initramfs
cargo test --locked

python3 scripts/test-auto-reconcile.py
python3 scripts/test-recovery-modules.py
python3 scripts/test-esp-cleanup.py
python3 scripts/test-g4-production-assembly.py
python3 scripts/test-qualification-admission.py
bash scripts/test-g5-3-dependency-contract.sh
bash scripts/test-release-provenance.sh
bash scripts/check-qualification-syntax.sh
```

(Exact-archive checks accept `PRODUCTION_PACKAGE=/path/to/omafaze-disk-integration-*.pkg.tar.zst` for `scripts/test-g3-install.sh` and `scripts/test-production-packaging.sh`.)

### Day-to-day commands

```bash
omarchy update                                                # routine updates (one proof reboot in unattended mode)
sudo omafaze-auto-reconcile status                            # state, mode, NV debits/rotations, next action
sudo omafaze-disk rollout-status                              # read-only TPM/phase consistency JSON
sudo omafaze-disk firmware-policy --json --require-allowed    # check live DMI against firmware-policy.json
sudo omafaze-auto-reconcile --dry-run firmware-check --json   # preview firmware/dbx update & drift checks
sudo omafaze-auto-reconcile firmware-snapshot                 # record pre-update PCR/BIOS/dbx snapshot
sudo omafaze-auto-reconcile --dry-run rotate-budget           # preview NV budget rotation gates
sudo omafaze-auto-reconcile cred-restore                      # remediate omarchy-splash.cred drift (0 NV debits)
sudo /usr/lib/omafaze-disk/scripts/omafaze-recovery-modules status --json  # check pinned recovery kernel modules
sudo /usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup --dry-run  # preview weekly ESP cleanup gates
systemctl list-timers omafaze-esp-cleanup.timer               # check cleanup timer schedule
```

## Documentation

| Topic | Document |
|---|---|
| Security policy & supported profile | [SECURITY.md](SECURITY.md) |
| Threat model | [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| Architecture | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Authority lifecycle | [docs/AUTHORITY_LIFECYCLE.md](docs/AUTHORITY_LIFECYCLE.md) |
| Engineering decisions | [docs/DECISIONS.md](docs/DECISIONS.md) |
| Omarchy decoupling | [docs/OMARCHY_DECOUPLING.md](docs/OMARCHY_DECOUPLING.md) |
| Installation | [docs/INSTALLATION.md](docs/INSTALLATION.md) |
| Upgrading & retention | [docs/UPGRADING.md](docs/UPGRADING.md) |
| Recovery | [docs/RECOVERY.md](docs/RECOVERY.md) |
| Troubleshooting | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) |
| Uninstall | [docs/UNINSTALL.md](docs/UNINSTALL.md) |

## License

Licensed under the [MIT License](LICENSE).
