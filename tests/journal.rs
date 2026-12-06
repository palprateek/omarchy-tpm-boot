use omafaze_disk::transaction::{
    journal::{Journal, SCHEMA_VERSION},
    planner::TransactionKind,
    state::JournalState,
};

fn journal(kind: TransactionKind) -> Journal {
    Journal {
        schema_version: SCHEMA_VERSION,
        transaction_id: "a".repeat(32),
        kind,
        state: JournalState::Prepared,
        previous_nv: format!("000b{}", "11".repeat(32)),
        candidate_nv: format!("000b{}", "22".repeat(32)),
    }
}

#[test]
fn transition_lifecycle() {
    use JournalState::*;

    let mut j = journal(TransactionKind::Transition);

    for state in [
        Committing,
        NvCommitted,
        CandidateValidated,
        AwaitingBoot,
        BootValidated,
    ] {
        j.advance(state).unwrap();
    }

    assert_eq!(j.state, BootValidated);
    assert!(j.advance(Committed).is_err());
}

#[test]
fn finalization_lifecycle() {
    use JournalState::*;

    let mut j = journal(TransactionKind::Finalization);

    for state in [Committing, NvCommitted, CandidateValidated, Committed] {
        j.advance(state).unwrap();
    }

    assert_eq!(j.state, Committed);
}

#[test]
fn premature_commit_rejected() {
    let mut j = journal(TransactionKind::Finalization);

    assert!(j.advance(JournalState::Committed).is_err());
    assert_eq!(j.state, JournalState::Prepared);
}

#[test]
fn backward_transition_rejected() {
    let mut j = journal(TransactionKind::Transition);

    j.advance(JournalState::Committing).unwrap();

    assert!(j.advance(JournalState::Prepared).is_err());
}

#[test]
fn repeated_transition_is_idempotent() {
    let mut j = journal(TransactionKind::Transition);

    for _ in 0..100 {
        j.advance(JournalState::Prepared).unwrap();
    }

    assert_eq!(j.state, JournalState::Prepared);
}

#[test]
fn unsupported_schema_rejected() {
    let mut j = journal(TransactionKind::Transition);

    j.schema_version = 999;

    assert!(j.validate().is_err());
}

#[test]
fn malformed_transaction_id_rejected() {
    let mut j = journal(TransactionKind::Transition);

    j.transaction_id = "../invalid".into();

    assert!(j.validate().is_err());
}

#[test]
fn malformed_nv_rejected() {
    let mut j = journal(TransactionKind::Transition);

    j.candidate_nv = "abcd".into();

    assert!(j.validate().is_err());
}

#[test]
fn invalid_kind_state_rejected() {
    let mut j = journal(TransactionKind::Transition);

    j.state = JournalState::Committed;

    assert!(j.validate().is_err());
}

#[test]
fn journal_serialization_roundtrip() {
    let j = journal(TransactionKind::Finalization);

    let encoded = serde_json::to_vec(&j).unwrap();

    let decoded: Journal = serde_json::from_slice(&encoded).unwrap();

    decoded.validate().unwrap();

    assert_eq!(decoded.state, j.state);
    assert_eq!(decoded.previous_nv, j.previous_nv);
    assert_eq!(decoded.candidate_nv, j.candidate_nv);
}

#[test]
fn unknown_journal_fields_rejected() {
    let j = journal(TransactionKind::Transition);

    let mut value = serde_json::to_value(j).unwrap();

    value["unexpected"] = serde_json::json!(true);

    assert!(serde_json::from_value::<Journal>(value).is_err());
}

#[test]
fn changed_artifacts_can_require_boot_revalidation() {
    use JournalState::*;

    let mut j = journal(TransactionKind::Transition);

    for state in [
        Committing,
        NvCommitted,
        CandidateValidated,
        AwaitingBoot,
        BootValidated,
        AwaitingBoot,
    ] {
        j.advance(state).unwrap();
    }

    assert_eq!(j.state, AwaitingBoot);
}
