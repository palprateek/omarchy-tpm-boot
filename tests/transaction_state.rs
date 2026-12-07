use omafaze_disk::transaction::{
    planner::{Action, RecoveryContext, TransactionKind, plan},
    state::{JournalState, NvState, classify},
};

fn nv(value: u8) -> [u8; 34] {
    let mut data = [value; 34];
    data[..2].copy_from_slice(&[0, 11]);
    data
}

#[test]
fn nv_classification() {
    let previous = nv(1);
    let candidate = nv(2);

    assert_eq!(
        classify(&previous, &candidate, &previous).unwrap(),
        NvState::NotCommitted
    );

    assert_eq!(
        classify(&previous, &candidate, &candidate).unwrap(),
        NvState::NvCommitted
    );

    assert_eq!(
        classify(&previous, &candidate, &nv(3)).unwrap(),
        NvState::Unknown
    );

    assert_eq!(
        classify(&candidate, &candidate, &candidate).unwrap(),
        NvState::NoChange
    );
}

#[test]
fn malformed_nv_rejected() {
    assert!(classify(&nv(1), &nv(2), &[0; 10]).is_err());
    assert!(classify(&nv(1), &nv(2), &[0; 34]).is_err());
}

fn context() -> RecoveryContext {
    RecoveryContext {
        kind: TransactionKind::Finalization,
        nv_state: NvState::NvCommitted,
        journal: JournalState::Committed,
        nv_identity_matches: true,
        manifest_valid: true,
        parent_boot_verified: true,
        runtime_matches: true,
        persistent_matches: true,
        persistent_credential_matches: true,
        esp_credential_matches: true,
        boot_artifacts_match: true,
    }
}

#[test]
fn healthy_transaction_requires_verification_only() {
    assert_eq!(
        plan(&context()),
        vec![
            Action::ValidateTpmToken,
            Action::VerifyPublication,
            Action::VerifyNvUnchanged,
        ]
    );
}

#[test]
fn unknown_nv_stops_recovery() {
    let mut ctx = context();
    ctx.nv_state = NvState::Unknown;

    assert_eq!(plan(&ctx), vec![Action::StopUnknownNv]);
}

#[test]
fn invalid_manifest_stops_recovery() {
    let mut ctx = context();
    ctx.manifest_valid = false;

    assert_eq!(plan(&ctx), vec![Action::StopInvalidManifest]);
}

#[test]
fn invalid_nv_identity_stops_recovery() {
    let mut ctx = context();
    ctx.nv_identity_matches = false;

    assert_eq!(plan(&ctx), vec![Action::StopNvIdentityMismatch]);
}

#[test]
fn committed_journal_with_previous_nv_is_rejected() {
    let mut ctx = context();
    ctx.nv_state = NvState::NotCommitted;

    assert_eq!(plan(&ctx), vec![Action::StopInconsistentState]);
}

#[test]
fn interrupted_commit_recovers_publication() {
    let mut ctx = context();

    ctx.journal = JournalState::Committing;
    ctx.runtime_matches = false;
    ctx.persistent_matches = false;
    ctx.persistent_credential_matches = false;
    ctx.esp_credential_matches = false;

    assert_eq!(
        plan(&ctx),
        vec![
            Action::MarkNvCommitted,
            Action::RestoreRuntimePolicy,
            Action::ValidateTpmToken,
            Action::MarkCandidateValidated,
            Action::PublishPersistentPolicy,
            Action::PublishPersistentCredential,
            Action::PublishEspCredential,
            Action::VerifyPublication,
            Action::VerifyNvUnchanged,
            Action::MarkCommitted,
        ]
    );
}

#[test]
fn transition_requires_boot_validation() {
    let mut ctx = context();

    ctx.kind = TransactionKind::Transition;
    ctx.journal = JournalState::Committing;
    ctx.boot_artifacts_match = false;

    let actions = plan(&ctx);

    assert!(actions.contains(&Action::PublishBootArtifacts));
    assert!(actions.contains(&Action::MarkAwaitingBoot));
    assert!(!actions.contains(&Action::MarkCommitted));
}

#[test]
fn changed_boot_artifacts_require_revalidation() {
    let mut ctx = context();

    ctx.kind = TransactionKind::Transition;
    ctx.journal = JournalState::BootValidated;
    ctx.boot_artifacts_match = false;

    let actions = plan(&ctx);

    assert!(actions.contains(&Action::InvalidateBootValidation));
    assert!(!actions.contains(&Action::PreserveBootValidated));
}

#[test]
fn boot_validation_preserved_when_repairing_credentials() {
    let mut ctx = context();

    ctx.kind = TransactionKind::Transition;
    ctx.journal = JournalState::BootValidated;
    ctx.esp_credential_matches = false;

    let actions = plan(&ctx);

    assert!(actions.contains(&Action::PublishEspCredential));
    assert!(actions.contains(&Action::PreserveBootValidated));
    assert!(!actions.contains(&Action::MarkCommitted));
}

#[test]
fn unknown_journal_states_rejected() {
    for value in [
        r#""UNKNOWN""#,
        r#""INVALID""#,
        r#""committed""#,
        r#""""#,
        "null",
        "42",
    ] {
        assert!(serde_json::from_str::<JournalState>(value).is_err());
    }
}

#[test]
fn journal_states_roundtrip() {
    for state in [
        JournalState::Prepared,
        JournalState::Committing,
        JournalState::NvCommitted,
        JournalState::CandidateValidated,
        JournalState::AwaitingBoot,
        JournalState::BootValidated,
        JournalState::Committed,
    ] {
        let encoded = serde_json::to_string(&state).unwrap();

        let decoded: JournalState = serde_json::from_str(&encoded).unwrap();

        assert_eq!(state, decoded);
    }
}

#[test]
fn prepared_with_committed_nv_is_rejected() {
    let mut ctx = context();
    ctx.journal = JournalState::Prepared;

    assert_eq!(plan(&ctx), vec![Action::StopInconsistentState]);
}

#[test]
fn prepared_no_change_requires_review() {
    let mut ctx = context();
    ctx.journal = JournalState::Prepared;
    ctx.nv_state = NvState::NoChange;

    assert_eq!(plan(&ctx), vec![Action::ReviewUncommittedTransaction]);
}

#[test]
fn committing_no_change_requires_validation() {
    let mut ctx = context();
    ctx.journal = JournalState::Committing;
    ctx.nv_state = NvState::NoChange;

    assert_eq!(
        plan(&ctx),
        vec![
            Action::MarkNvCommitted,
            Action::ValidateTpmToken,
            Action::MarkCandidateValidated,
            Action::VerifyPublication,
            Action::VerifyNvUnchanged,
            Action::MarkCommitted,
        ]
    );
}

#[test]
fn finalization_requires_verified_parent() {
    let mut ctx = context();
    ctx.parent_boot_verified = false;

    assert_eq!(plan(&ctx), vec![Action::StopUnverifiedParent]);
}

#[test]
fn finalization_cannot_repair_boot_artifacts() {
    let mut ctx = context();
    ctx.boot_artifacts_match = false;

    assert_eq!(plan(&ctx), vec![Action::StopBootArtifactMismatch]);
}

#[test]
fn boot_validation_invalidated_before_publication() {
    let mut ctx = context();
    ctx.kind = TransactionKind::Transition;
    ctx.journal = JournalState::BootValidated;
    ctx.boot_artifacts_match = false;

    let actions = plan(&ctx);

    assert_eq!(actions.first(), Some(&Action::InvalidateBootValidation));

    assert!(actions.contains(&Action::PublishBootArtifacts));
    assert!(!actions.contains(&Action::PreserveBootValidated));
}

#[test]
fn intermediate_states_are_not_skipped() {
    let mut ctx = context();
    ctx.journal = JournalState::Committing;

    let actions = plan(&ctx);

    assert_eq!(
        actions,
        vec![
            Action::MarkNvCommitted,
            Action::ValidateTpmToken,
            Action::MarkCandidateValidated,
            Action::VerifyPublication,
            Action::VerifyNvUnchanged,
            Action::MarkCommitted,
        ]
    );
}

#[test]
fn exhaustive_recovery_planning() {
    use Action::*;

    let kinds = [TransactionKind::Transition, TransactionKind::Finalization];

    let states = [
        NvState::NotCommitted,
        NvState::NvCommitted,
        NvState::NoChange,
        NvState::Unknown,
    ];

    let journals = [
        JournalState::Prepared,
        JournalState::Committing,
        JournalState::NvCommitted,
        JournalState::CandidateValidated,
        JournalState::AwaitingBoot,
        JournalState::BootValidated,
        JournalState::Committed,
    ];

    let mut count = 0;

    for kind in kinds {
        for nv_state in states {
            for journal in journals {
                for flags in 0u16..256 {
                    let flag = |bit: u8| flags & (1u16 << bit) != 0;

                    let ctx = RecoveryContext {
                        kind,
                        nv_state,
                        journal,
                        nv_identity_matches: flag(0),
                        manifest_valid: flag(1),
                        runtime_matches: flag(2),
                        persistent_matches: flag(3),
                        persistent_credential_matches: flag(4),
                        esp_credential_matches: flag(5),
                        boot_artifacts_match: flag(6),
                        parent_boot_verified: flag(7),
                    };

                    let actions = plan(&ctx);

                    assert!(!actions.is_empty());
                    assert_eq!(actions, plan(&ctx));

                    for (i, action) in actions.iter().enumerate() {
                        assert!(!actions[..i].contains(action));
                    }

                    let invalid_lifecycle = matches!(
                        (kind, journal),
                        (TransactionKind::Transition, JournalState::Committed)
                            | (
                                TransactionKind::Finalization,
                                JournalState::AwaitingBoot | JournalState::BootValidated
                            )
                    );

                    let blocked = !ctx.nv_identity_matches
                        || !ctx.manifest_valid
                        || nv_state == NvState::Unknown
                        || invalid_lifecycle
                        || journal == JournalState::Prepared
                        || nv_state == NvState::NotCommitted
                        || (kind == TransactionKind::Finalization
                            && (!ctx.parent_boot_verified || !ctx.boot_artifacts_match));

                    if blocked {
                        assert_eq!(actions.len(), 1);

                        assert!(matches!(
                            actions[0],
                            StopNvIdentityMismatch
                                | StopInvalidManifest
                                | StopUnknownNv
                                | StopInconsistentState
                                | StopUnverifiedParent
                                | StopBootArtifactMismatch
                                | ReviewUncommittedTransaction
                        ));
                    } else {
                        let position = |action: Action| actions.iter().position(|a| *a == action);

                        let validation = position(ValidateTpmToken).unwrap();

                        let verification = position(VerifyPublication).unwrap();

                        let nv_verification = position(VerifyNvUnchanged).unwrap();

                        assert!(validation < verification);
                        assert!(verification < nv_verification);

                        for action in [
                            PublishPersistentPolicy,
                            PublishPersistentCredential,
                            PublishEspCredential,
                            PublishBootArtifacts,
                        ] {
                            if let Some(p) = position(action) {
                                assert!(validation < p);
                                assert!(p < verification);
                            }
                        }

                        if journal == JournalState::Committing {
                            assert!(position(MarkNvCommitted).unwrap() < validation);
                        }

                        if matches!(
                            journal,
                            JournalState::Committing | JournalState::NvCommitted
                        ) {
                            let p = position(MarkCandidateValidated).unwrap();

                            assert!(validation < p);
                            assert!(p < verification);
                        }

                        if let Some(p) = position(MarkCommitted) {
                            assert!(nv_verification < p);
                            assert!(ctx.parent_boot_verified);
                            assert!(ctx.boot_artifacts_match);
                        }

                        if let Some(p) = position(MarkAwaitingBoot) {
                            assert!(nv_verification < p);
                        }

                        if let Some(p) = position(InvalidateBootValidation) {
                            assert!(p < position(PublishBootArtifacts).unwrap());

                            assert!(!actions.contains(&PreserveBootValidated));
                        }
                    }

                    if kind == TransactionKind::Transition {
                        assert!(!actions.contains(&MarkCommitted));
                    }

                    if kind == TransactionKind::Finalization {
                        assert!(!actions.contains(&PublishBootArtifacts));
                    }

                    count += 1;
                }
            }
        }
    }

    assert_eq!(count, 14336);

    println!("PASS: All {count} hardened recovery scenarios validated.");
}
