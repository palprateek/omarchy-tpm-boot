# Engineering decisions

## Exact tuple rollout: production mechanism pending

systemd 262 PCR-lock constructs a singleton `PolicyPCR` for fixed registers and a separate `PolicyPCR`/`PolicyOR` per varying register before `PolicyAuthorizeNV`. See the audited `~/Projects/pcrlock-audit/tpm2-util.c` at `tpm2_calculate_policy_super_pcr` and `tpm2_pcrlock_policy_super_pcr`. The prediction generator iterates component variants independently per PCR (`pcrlock.c`). Multiple changing PCRs can therefore authorize mixed tuples if those states are reachable. Software validation after boot cannot narrow this. Stock unlock cannot replay a custom whole-tuple OR transcript by changing only the NV payload or JSON.

**Stock Type 1 option:** prove one direct systemd TPM enrollment per exact tuple on a disposable LUKS2 volume. Stock unlock can replay a multi-PCR `PolicyPCR`. Keep the previous enrollment and recovery while staging the new one, then retire the obsolete token and slot only after fresh candidate validation. This changes the recovery protocol to reconcile LUKS metadata rather than NV; an old restored LUKS header can restore old slots, so rollback-resistant revocation must be designed and proven before choosing this for production. Verify token selection and fallback while both slots exist.

Alternatives:

- **Recommended for TPM-anchored revocation:** tuple-aware initrd unlock with whole-tuple branches under `PolicyAuthorizeNV`. Requires a matching producer and early-boot consumer, trusted delivery without a measurement cycle, and a reviewed recovery and update mechanism. This adds trusted early-boot code, so decide on that change before implementation.
- Signed PCR policies can sign complete PCR selections. Stock UKI tooling targets PCR 11; native Type 1 needs different signature provisioning. Deleting a signature from `/boot` cannot revoke preserved copies.
- Stock PCR-lock with only one varying measured register can be exact. Keeping all relevant boot inputs covered is mandatory; dropping PCRs to force this property is unacceptable.

The sealed authorization material in a full systemd policy is sensitive. Digest compatibility does not validate `nvPublic`, handles, or sealed TPM object semantics. Keep the current diagnostics independent of privileged authorization.

## Early-boot evidence and Omarchy integration

- systemd 262's `tpm2-measure-keyslot-nvpcr=` is opt-in and measures the activated keyslot and mechanism plus device identity. It does not identify a token JSON ID. Confirm native Type 1 emission on a disposable setup and bind the slot and mechanism to a unique token in the intended header. Keep a separate proof of candidate token usability that does not export the volume key.
- Stock systemd PCR-lock credential handoff on the ESP is documented for systemd-stub. Plain `linux` entries cannot assume it; embedding changing policy material in a measured initramfs can create a dependency cycle.
- Installed `/usr/share/omarchy/bin/omarchy-boot-rebuild` invokes `/etc/boot/hooks/pre.d` before mkinitcpio, runs `omarchy-boot-sync import` on completed inputs, then calls `sync`. `omarchy-boot-sync` contains both Type 1 and UKI publishers. A pre-hook cannot verify an initramfs that has yet to be built; identify a supported staged-input boundary before integrating. Preserve snapshot and restore entrants and model recovery boots separately.
