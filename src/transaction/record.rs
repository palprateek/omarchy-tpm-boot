use super::{journal::Journal, manifest::Manifest, planner::TransactionKind};
use crate::policy::calculate_nv;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const RECORD_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionRecord {
    pub schema_version: u32,
    pub transaction_id: String,
    pub kind: TransactionKind,
    pub previous_nv: String,
    pub candidate_nv: String,
    pub manifest_sha256: String,
}

fn manifest_digest(manifest: &Manifest) -> Result<String> {
    manifest.validate()?;

    Ok(hex::encode(Sha256::digest(serde_json::to_vec(manifest)?)))
}

impl TransactionRecord {
    pub fn new(
        journal: &Journal,
        manifest: &Manifest,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self> {
        let record = Self {
            schema_version: RECORD_VERSION,
            transaction_id: journal.transaction_id.clone(),
            kind: journal.kind,
            previous_nv: journal.previous_nv.clone(),
            candidate_nv: journal.candidate_nv.clone(),
            manifest_sha256: manifest_digest(manifest)?,
        };

        record.verify(journal, manifest, files)?;

        Ok(record)
    }

    pub fn verify(
        &self,
        journal: &Journal,
        manifest: &Manifest,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> Result<()> {
        journal.validate()?;

        ensure!(
            self.schema_version == RECORD_VERSION,
            "Unsupported transaction record version"
        );

        ensure!(
            self.transaction_id == journal.transaction_id,
            "Transaction identifier mismatch"
        );

        ensure!(self.kind == journal.kind, "Transaction kind mismatch");

        ensure!(
            self.previous_nv == journal.previous_nv,
            "Previous NV mismatch"
        );

        ensure!(
            self.candidate_nv == journal.candidate_nv,
            "Candidate NV mismatch"
        );

        ensure!(
            self.manifest_sha256 == manifest_digest(manifest)?,
            "Manifest digest mismatch"
        );

        manifest.verify(files)?;

        for (name, expected) in [
            ("previous.json", &self.previous_nv),
            ("candidate.json", &self.candidate_nv),
        ] {
            let policy = files.get(name).with_context(|| format!("Missing {name}"))?;

            let calculated = calculate_nv(policy)?;

            ensure!(
                hex::encode(calculated) == *expected,
                "Policy digest mismatch: {name}"
            );
        }

        Ok(())
    }
}
