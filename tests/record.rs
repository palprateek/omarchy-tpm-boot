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
