use omafaze_disk::transaction::{
    journal::{Journal, SCHEMA_VERSION},
    manifest::Manifest,
    planner::TransactionKind,
    record::TransactionRecord,
    state::JournalState,
};
use std::collections::BTreeMap;

fn fixture() -> (Journal, Manifest, BTreeMap<String, Vec<u8>>) {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/policy_vectors.json")).unwrap();

    let vectors = vectors.as_array().unwrap();

    let previous = &vectors[0];
    let candidate = &vectors[1];

    let files = BTreeMap::from([
        (
            "previous.json".into(),
            serde_json::to_vec(&previous["policy"]).unwrap(),
        ),
        (
            "candidate.json".into(),
            serde_json::to_vec(&candidate["policy"]).unwrap(),
        ),
    ]);

    let journal = Journal {
        schema_version: SCHEMA_VERSION,
        transaction_id: "0123456789abcdef0123456789abcdef".into(),
        kind: TransactionKind::Transition,
        state: JournalState::Prepared,
        previous_nv: previous["expected_nv"].as_str().unwrap().into(),
        candidate_nv: candidate["expected_nv"].as_str().unwrap().into(),
    };

    let manifest = Manifest::new(&files).unwrap();

    (journal, manifest, files)
}

#[test]
fn valid_transaction_record() {
    let (journal, manifest, files) = fixture();

    let record = TransactionRecord::new(&journal, &manifest, &files).unwrap();

    record.verify(&journal, &manifest, &files).unwrap();
}

#[test]
fn transaction_substitution_rejected() {
    let (mut journal, manifest, files) = fixture();

    let record = TransactionRecord::new(&journal, &manifest, &files).unwrap();

    journal.transaction_id = "ffffffffffffffffffffffffffffffff".into();

    assert!(record.verify(&journal, &manifest, &files).is_err());
}

#[test]
fn transaction_kind_substitution_rejected() {
    let (mut journal, manifest, files) = fixture();

    let record = TransactionRecord::new(&journal, &manifest, &files).unwrap();

    journal.kind = TransactionKind::Finalization;

    assert!(record.verify(&journal, &manifest, &files).is_err());
}

#[test]
fn regenerated_manifest_rejected() {
    let (journal, manifest, mut files) = fixture();

    let record = TransactionRecord::new(&journal, &manifest, &files).unwrap();

    files.insert("extra.bin".into(), vec![1, 2, 3]);

    let replacement = Manifest::new(&files).unwrap();

    assert!(record.verify(&journal, &replacement, &files).is_err());
}

#[test]
fn incorrect_nv_digest_rejected() {
    let (mut journal, manifest, files) = fixture();

    journal.candidate_nv = format!("000b{}", "00".repeat(32));

    assert!(TransactionRecord::new(&journal, &manifest, &files).is_err());
}

#[test]
fn missing_policy_rejected() {
    let (journal, _, mut files) = fixture();

    files.remove("candidate.json");

    let manifest = Manifest::new(&files).unwrap();

    assert!(TransactionRecord::new(&journal, &manifest, &files).is_err());
}

#[test]
fn journal_progress_preserves_record_binding() {
    let (mut journal, manifest, files) = fixture();

    let record = TransactionRecord::new(&journal, &manifest, &files).unwrap();

    journal.advance(JournalState::Committing).unwrap();
    journal.advance(JournalState::NvCommitted).unwrap();

    record.verify(&journal, &manifest, &files).unwrap();
}

#[test]
fn record_serialization_roundtrip() {
    let (journal, manifest, files) = fixture();

    let record = TransactionRecord::new(&journal, &manifest, &files).unwrap();

    let bytes = serde_json::to_vec(&record).unwrap();

    let decoded: TransactionRecord = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(record, decoded);

    decoded.verify(&journal, &manifest, &files).unwrap();
}

#[test]
fn unsupported_record_version_rejected() {
    let (journal, manifest, files) = fixture();

    let mut record = TransactionRecord::new(&journal, &manifest, &files).unwrap();

    record.schema_version = 999;

    assert!(record.verify(&journal, &manifest, &files).is_err());
}

mod repository_tests {
    use super::fixture;
    use omafaze_disk::transaction::{repository::TransactionRepository, state::JournalState};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn initialize_and_reload() {
        let dir = tempdir().unwrap();
        let (journal, manifest, files) = fixture();

        {
            let mut repo = TransactionRepository::acquire(dir.path()).unwrap();

            repo.initialize(&journal, &manifest, &files).unwrap();
        }

        let repo = TransactionRepository::acquire(dir.path()).unwrap();

        let snapshot = repo.load().unwrap();

        assert_eq!(snapshot.journal.state, JournalState::Prepared);

        assert_eq!(snapshot.manifest, manifest);
        assert_eq!(snapshot.files, files);
    }

    #[test]
    fn duplicate_initialization_rejected() {
        let dir = tempdir().unwrap();
        let (journal, manifest, files) = fixture();

        let mut repo = TransactionRepository::acquire(dir.path()).unwrap();

        repo.initialize(&journal, &manifest, &files).unwrap();

        assert!(repo.initialize(&journal, &manifest, &files).is_err());
    }

    #[test]
    fn journal_progress_survives_reopening() {
        let dir = tempdir().unwrap();
        let (journal, manifest, files) = fixture();

        {
            let mut repo = TransactionRepository::acquire(dir.path()).unwrap();

            repo.initialize(&journal, &manifest, &files).unwrap();

            repo.advance(JournalState::Prepared, JournalState::Committing)
                .unwrap();
        }

        let repo = TransactionRepository::acquire(dir.path()).unwrap();

        assert_eq!(repo.load().unwrap().journal.state, JournalState::Committing);
    }

    #[test]
    fn stale_journal_state_rejected() {
        let dir = tempdir().unwrap();
        let (journal, manifest, files) = fixture();

        let mut repo = TransactionRepository::acquire(dir.path()).unwrap();

        repo.initialize(&journal, &manifest, &files).unwrap();

        repo.advance(JournalState::Prepared, JournalState::Committing)
            .unwrap();

        assert!(
            repo.advance(JournalState::Prepared, JournalState::Committing,)
                .is_err()
        );
    }

    #[test]
    fn illegal_journal_transition_rejected() {
        let dir = tempdir().unwrap();
        let (journal, manifest, files) = fixture();

        let mut repo = TransactionRepository::acquire(dir.path()).unwrap();

        repo.initialize(&journal, &manifest, &files).unwrap();

        assert!(
            repo.advance(JournalState::Prepared, JournalState::BootValidated,)
                .is_err()
        );

        assert_eq!(repo.load().unwrap().journal.state, JournalState::Prepared);
    }

    #[test]
    fn modified_artifact_blocks_progress() {
        let dir = tempdir().unwrap();
        let (journal, manifest, files) = fixture();

        let mut repo = TransactionRepository::acquire(dir.path()).unwrap();

        repo.initialize(&journal, &manifest, &files).unwrap();

        fs::write(dir.path().join("candidate.json"), b"modified").unwrap();

        assert!(repo.load().is_err());

        assert!(
            repo.advance(JournalState::Prepared, JournalState::Committing,)
                .is_err()
        );
    }

    #[test]
    fn modified_record_blocks_loading() {
        let dir = tempdir().unwrap();
        let (journal, manifest, files) = fixture();

        let mut repo = TransactionRepository::acquire(dir.path()).unwrap();

        repo.initialize(&journal, &manifest, &files).unwrap();

        fs::write(dir.path().join("record.json"), b"{}").unwrap();

        assert!(repo.load().is_err());
    }

    #[test]
    fn repository_lock_is_exclusive() {
        let dir = tempdir().unwrap();

        let first = TransactionRepository::acquire(dir.path()).unwrap();

        assert!(TransactionRepository::acquire(dir.path()).is_err());

        drop(first);

        assert!(TransactionRepository::acquire(dir.path()).is_ok());
    }

    #[test]
    fn interrupted_initialization_can_resume() {
        let dir = tempdir().unwrap();
        let (journal, manifest, files) = fixture();

        let record = super::TransactionRecord::new(&journal, &manifest, &files).unwrap();

        fs::write(
            dir.path().join("record.json"),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();

        let mut repo = TransactionRepository::acquire(dir.path()).unwrap();

        assert!(repo.load().is_err());

        repo.initialize(&journal, &manifest, &files).unwrap();

        assert!(repo.load().is_ok());
    }

    #[test]
    fn conflicting_partial_record_rejected() {
        let dir = tempdir().unwrap();
        let (journal, manifest, files) = fixture();

        fs::write(dir.path().join("record.json"), b"conflicting").unwrap();

        let mut repo = TransactionRepository::acquire(dir.path()).unwrap();

        assert!(repo.initialize(&journal, &manifest, &files).is_err());

        assert!(!dir.path().join("journal.json").exists());

        assert_eq!(
            fs::read(dir.path().join("record.json")).unwrap(),
            b"conflicting"
        );
    }
}
