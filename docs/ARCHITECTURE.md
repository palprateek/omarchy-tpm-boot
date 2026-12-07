# Architecture

The current binary exposes `digest` and, with `tss-esapi`, read-only `inspect`. There is no installed coordinator, TPM writer, or update hook.

- `src/policy/mod.rs` reconstructs the systemd SHA-256 PCR prediction digest. It accepts two explicit prediction formats and the systemd 262 policy envelope. Envelope parsing checks shape and encoding; it does not attest or authorize the embedded TPM objects.
- `src/platform/live.rs` and `src/tpm/` collect kernel boot ID and TPM observations, rejecting inconsistent samples. `src/boot/` binds observations to a manifest-backed expectation. Its serialized evidence is a consistency record, not an authorization capability.
- `src/transaction/` binds an immutable record, manifest, and artifacts to a journal. The journal is published last. Generic advancement refuses `BOOT_VALIDATED`. The recovery planner computes actions; it does not perform them. Finalization precommit checks are consistency checks over supplied inputs.
- `src/platform/protected.rs` validates root ownership and permissions along the directory path. Transaction I/O and inventory use retained directory descriptors. Compatible storage is for a caller-controlled directory such as a test mount; it is not a privileged trust boundary.
- Publication writes and syncs an exclusive temporary file, renames it, then syncs the renamed file and directory. After uncertain publication or failed cleanup, the current storage handle rejects further mutations. `load()` only inspects the visible snapshot. A new handle and successful `fsync` do not prove a reported writeback error was repaired.
- A transaction is currently bounded to 128 artifacts, 256 MiB of artifact payloads, 96 MiB per file, 128 KiB per repository metadata file, and 512 inventory entries excluding the lock and dot entries. Inventory requires canonical committed filenames; only recognized, validated temporaries may remain. Large payloads are still materialized in memory.

## Coordinator boundary

The proposed trusted paths are `/var/lib/omafaze-disk` and `/run/omafaze-disk`. Take the global lock first and per-transaction locks second. Discover the active transaction from protected storage rather than accepting a snapshot from a caller. Hold the global lock from discovery through the final live precondition and externally verified action or through reconciliation. Reopen and reconcile durable phases on every startup; a lock does not survive reboot.

Only the coordinator should be able to construct an internal authorization for the selected mechanism. A parsed artifact, successful `load()`, caller-supplied planner inputs, or a boot log is insufficient. Unknown or contradictory state must block new work.
