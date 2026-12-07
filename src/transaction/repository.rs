use super::{
    journal::Journal,
    manifest::Manifest,
    record::TransactionRecord,
    state::JournalState,
    storage::{MAX_FILE_BYTES, Storage},
};
use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, path::Path};

const MAX_ARTIFACTS: usize = 128;
const MAX_TRANSACTION_BYTES: u64 = 256 * 1024 * 1024;

pub struct TransactionRepository {
    storage: Storage,
}

pub struct TransactionSnapshot {
    pub journal: Journal,
    pub record: TransactionRecord,
    pub manifest: Manifest,
    pub files: BTreeMap<String, Vec<u8>>,
}

impl TransactionRepository {
    pub fn acquire(path: &Path) -> Result<Self> {
        Ok(Self {
            storage: Storage::acquire(path)?,
        })
    }

    pub fn acquire_protected(path: &Path) -> Result<Self> {
        Ok(Self {
            storage: Storage::acquire_protected(path)?,
        })
    }

    fn validate_limits(manifest: &Manifest) -> Result<()> {
        ensure!(
            manifest.artifacts.len() <= MAX_ARTIFACTS,
            "Too many transaction artifacts"
        );

        let mut total = 0u64;

        for artifact in &manifest.artifacts {
            ensure!(
                artifact.size <= MAX_FILE_BYTES as u64,
                "Artifact exceeds file size limit"
            );

            total = total
                .checked_add(artifact.size)
                .context("Transaction size overflow")?;

            ensure!(
                total <= MAX_TRANSACTION_BYTES,
                "Transaction exceeds aggregate size limit"
            );
        }

        Ok(())
    }

    fn read_required(&self, name: &str) -> Result<Vec<u8>> {
        self.storage
            .read(name)?
            .with_context(|| format!("Missing required file: {name}"))
    }

    fn read_json<T: DeserializeOwned>(&self, name: &str) -> Result<T> {
        Ok(serde_json::from_slice(&self.read_required(name)?)?)
    }

    fn write_json<T: Serialize>(&mut self, name: &str, value: &T) -> Result<()> {
        self.storage.recover_orphan(name)?;

        self.storage.publish(name, &serde_json::to_vec(value)?)?;

        Ok(())
    }

    fn write_immutable(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        if let Some(existing) = self.storage.read(name)? {
            ensure!(existing == bytes, "Immutable file mismatch: {name}");
        }

        self.storage.recover_orphan(name)?;
        self.storage.publish(name, bytes)?;

        Ok(())
    }

    fn validate_artifact_name(name: &str) -> Result<()> {
        ensure!(
            !name.is_empty()
                && name.len() <= 200
                && !name.starts_with('.')
                && !name.ends_with('.')
                && name.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'.' | b'-' | b'_')),
            "Unsupported repository artifact name: {name}"
        );

        ensure!(
            !matches!(
                name,
                "record.json" | "manifest.json" | "journal.json" | "boot-evidence.json"
            ),
            "Reserved repository filename: {name}"
        );

        Ok(())
    }

    pub fn initialize(
        &mut self,
        journal: &Journal,
        manifest: &Manifest,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> Result<()> {
        ensure!(
            journal.state == JournalState::Prepared,
            "New transaction must be PREPARED"
        );

        ensure!(
            self.storage.read("journal.json")?.is_none(),
            "Transaction already initialized"
        );

        Self::validate_limits(manifest)?;

        let record = TransactionRecord::new(journal, manifest, files)?;

        for name in files.keys() {
            Self::validate_artifact_name(name)?;
        }

        // Bind the intended transaction before staging artifacts.
        self.write_immutable("record.json", &serde_json::to_vec(&record)?)?;

        self.write_immutable("manifest.json", &serde_json::to_vec(manifest)?)?;

        for (name, bytes) in files {
            self.write_immutable(name, bytes)?;
        }

        // Publish the journal only after immutable files.
        self.write_json("journal.json", journal)?;

        self.load()?;

        Ok(())
    }

    pub fn load(&self) -> Result<TransactionSnapshot> {
        let journal: Journal = self.read_json("journal.json")?;

        let record: TransactionRecord = self.read_json("record.json")?;

        let manifest: Manifest = self.read_json("manifest.json")?;

        manifest.validate()?;
        Self::validate_limits(&manifest)?;

        let mut files = BTreeMap::new();
        let mut total = 0u64;

        for artifact in &manifest.artifacts {
            Self::validate_artifact_name(&artifact.name)?;

            let bytes = self.read_required(&artifact.name)?;

            ensure!(
                bytes.len() as u64 == artifact.size,
                "Artifact size mismatch: {}",
                artifact.name
            );

            total = total
                .checked_add(bytes.len() as u64)
                .context("Transaction size overflow")?;

            ensure!(
                total <= MAX_TRANSACTION_BYTES,
                "Transaction exceeds aggregate size limit"
            );

            files.insert(artifact.name.clone(), bytes);
        }

        record.verify(&journal, &manifest, &files)?;

        Ok(TransactionSnapshot {
            journal,
            record,
            manifest,
            files,
        })
    }

    pub fn advance(&mut self, expected: JournalState, next: JournalState) -> Result<()> {
        ensure!(
            next != JournalState::BootValidated,
            "BOOT_VALIDATED requires authenticated boot evidence"
        );

        let mut snapshot = self.load()?;

        ensure!(
            snapshot.journal.state == expected,
            "Unexpected current journal state"
        );

        snapshot.journal.advance(next)?;

        self.write_json("journal.json", &snapshot.journal)?;

        let persisted = self.load()?;

        ensure!(
            persisted.journal.state == next,
            "Persisted journal state mismatch"
        );

        Ok(())
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;
    use crate::transaction::manifest::Artifact;

    fn manifest_with_sizes(sizes: &[u64]) -> Manifest {
        Manifest {
            schema_version: 1,
            artifacts: sizes
                .iter()
                .enumerate()
                .map(|(index, size)| Artifact {
                    name: format!("artifact-{index}.bin"),
                    size: *size,
                    sha256: "00".repeat(32),
                })
                .collect(),
        }
    }

    #[test]
    fn valid_resource_limits_accepted() {
        let manifest = manifest_with_sizes(&[1024, 2048]);

        TransactionRepository::validate_limits(&manifest).unwrap();
    }

    #[test]
    fn excessive_artifact_count_rejected() {
        let manifest = manifest_with_sizes(&vec![1; MAX_ARTIFACTS + 1]);

        assert!(TransactionRepository::validate_limits(&manifest).is_err());
    }

    #[test]
    fn oversized_artifact_rejected() {
        let manifest = manifest_with_sizes(&[MAX_FILE_BYTES as u64 + 1]);

        assert!(TransactionRepository::validate_limits(&manifest).is_err());
    }

    #[test]
    fn excessive_aggregate_size_rejected() {
        let manifest = manifest_with_sizes(&[MAX_FILE_BYTES as u64; 5]);

        assert!(TransactionRepository::validate_limits(&manifest).is_err());
    }

    #[test]
    fn exact_aggregate_limit_accepted() {
        let manifest = manifest_with_sizes(&[MAX_FILE_BYTES as u64; 4]);

        TransactionRepository::validate_limits(&manifest).unwrap();
    }
}
