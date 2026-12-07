# Threat model

## Intended guarantees

Automatic unlock should work only for a deliberately authorized boot tuple, including during an update. The old boot can remain authorized through candidate validation; finalization must revoke it. Keep independently verified manual recovery. Fail closed on ambiguous hardware state, failed storage writes, unexpected boot measurements, and pending conflicts.

The design addresses offline boot-artifact modification, unprivileged runtime interference, interrupted updates, and unauthorized policy transitions. These guarantees are release targets; the current diagnostic build does not provide them.

## Trusted computing base and limitations

- Trust firmware, the TPM, the trusted kernel and initramfs, and the privileged update environment and its mount namespace. Root compromise or replacement of those components is outside the claimed protection. Advisory locks serialize only cooperating software.
- Secure Boot authenticates signed EFI images; separate Type 1 initramfs and entry contents need independently established measurement coverage. Actual TPM acceptance must cover complete boots, not independent PCR alternatives.
- LUKS provides encryption, not root filesystem integrity. An authenticated boot and TPM-only unlock do not eliminate all physical theft attacks. A later face login cannot protect data that a compromised trusted boot environment already opened.
- A Linux boot ID can correlate reboot events; it is not authenticated hardware evidence. A TPM quote or matching PCRs do not identify the LUKS token that unlocked root. A successful independent token test proves usability, not what happened during this boot.
- Root-owned state, digests and TPM NV public names do not establish historical freshness. Btrfs snapshots can roll back the repository; recreating an NV definition can reproduce its Name. Recovery needs an independently anchored identity and rollback strategy.
- Btrfs, FAT32, LUKS metadata, and the TPM do not form one atomic transaction. Reported writeback failure may leave readable cached data; a restart or later successful flush is insufficient evidence of persistence. Recovery must verify external state and repair from a trusted source before proceeding.
