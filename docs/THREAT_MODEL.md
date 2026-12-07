# Threat model

## Intended guarantees

Automatic unlock should work only for a deliberately authorized boot tuple, including during an update. The old boot can remain authorized through candidate validation; finalization must revoke it. Keep independently verified manual recovery. Fail closed on ambiguous hardware state, failed storage writes, unexpected boot measurements, and pending conflicts.

The design addresses offline boot-artifact modification, unprivileged runtime interference, interrupted updates, and unauthorized policy transitions. These guarantees are release targets; the current diagnostic build does not provide them.

## Trusted computing base and limitations

- Trust firmware, the TPM, the trusted kernel and initramfs, and the privileged update environment and its mount namespace. Root compromise or replacement of those components is outside the claimed protection. Advisory locks serialize only cooperating software.
- Secure Boot authenticates signed EFI images; separate Type 1 initramfs and entry contents need independently established measurement coverage. Actual TPM acceptance must cover complete boots, not independent PCR alternatives.
- The approved early-boot design requires authenticated execution before accepting recovery credentials. Normal boot does not solicit the manual recovery passphrase. The operator enters it only in a separately authenticated offline recovery environment; an untrusted screen or a familiar boot-menu label is not a trusted path. A TPM outage must not prevent using those media. A platform that cannot establish this trusted path cannot claim passphrase-phishing resistance.
- LUKS provides encryption, not root filesystem integrity. An authenticated boot and TPM-only unlock do not eliminate all physical theft attacks. A later face login cannot protect data that a compromised trusted boot environment already opened.
- A Linux boot ID can correlate reboot events; it is not authenticated hardware evidence. A TPM quote or matching PCRs do not identify the LUKS token that unlocked root. A successful independent token test proves usability, not what happened during this boot.
- Root-owned state, digests and TPM NV public names do not establish historical freshness. Btrfs snapshots can roll back the repository; recreating an NV definition can reproduce its Name. Recovery needs an independently anchored identity and rollback strategy.
- The extend-only NV design protects against disk rollback provided deletion/redefinition and the dedicated signers are isolated and an obsolete policy session cannot survive the trusted early phase. The design does not protect against compromised trusted code, firmware, signer keys, extraction of LUKS credentials before revocation, or cloning physical TPM state. A restored pre-migration LUKS header may carry an independent unlock path; rekey or migrate the volume before claiming revocation across those headers.
- A software TPM snapshot includes the rollback anchor and hierarchy seeds. Restoring it can re-enable an old approval; the integration test deliberately demonstrates this. External rollback tests preserve the current simulator TPM state. The header-restore test proves that an old header cannot revive a revoked **TPM approval**; the live approval can still supply the same slot credential to a header that retains that slot. Strict production header admission remains a helper responsibility.
- Btrfs, FAT32, LUKS metadata, and the TPM do not form one atomic transaction. Reported writeback failure may leave readable cached data; a restart or later successful flush is insufficient evidence of persistence. Recovery must verify external state and repair from a trusted source before proceeding.
