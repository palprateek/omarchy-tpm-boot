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
        runtime_matches: true,
        persistent_matches: true,
        persistent_credential_matches: true,
        esp_credential_matches: true,
        boot_artifacts_match: true,
    }
}

#[test]
fn healthy_transaction_requires_verification_only() {
    assert_eq!(plan(&context()), vec![Action::VerifyOnly]);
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
            Action::RestoreRuntimePolicy,
            Action::ValidateTpmToken,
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

    assert!(actions.contains(&Action::MarkAwaitingBoot));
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
                for flags in 0u8..128 {
                    let flag = |bit: u8| flags & (1u8 << bit) != 0;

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
                    };

                    let actions = plan(&ctx);

                    assert!(!actions.is_empty());
                    assert_eq!(actions, plan(&ctx));

                    for (i, action) in actions.iter().enumerate() {
                        assert!(!actions[..i].contains(action));
                    }

                    if !ctx.nv_identity_matches {
                        assert_eq!(actions, vec![StopNvIdentityMismatch]);
                    } else if !ctx.manifest_valid {
                        assert_eq!(actions, vec![StopInvalidManifest]);
                    } else if nv_state == NvState::Unknown {
                        assert_eq!(actions, vec![StopUnknownNv]);
                    } else if nv_state == NvState::NotCommitted {
                        assert_eq!(
                            actions,
                            match journal {
                                JournalState::Prepared | JournalState::Committing => {
                                    vec![ReviewUncommittedTransaction]
                                }
                                _ => vec![StopInconsistentState],
                            }
                        );
                    } else if (kind == TransactionKind::Transition
                        && journal == JournalState::Committed)
                        || (kind == TransactionKind::Finalization
                            && matches!(
                                journal,
                                JournalState::AwaitingBoot | JournalState::BootValidated
                            ))
                    {
                        assert_eq!(actions, vec![StopInconsistentState]);
                    } else {
                        let healthy = ctx.runtime_matches
                            && ctx.persistent_matches
                            && ctx.persistent_credential_matches
                            && ctx.esp_credential_matches
                            && ctx.boot_artifacts_match;

                        if healthy
                            && matches!(
                                journal,
                                JournalState::Committed
                                    | JournalState::AwaitingBoot
                                    | JournalState::BootValidated
                            )
                        {
                            assert_eq!(actions, vec![VerifyOnly]);
                        } else {
                            assert_eq!(
                                actions.contains(&RestoreRuntimePolicy),
                                !ctx.runtime_matches
                            );

                            assert_eq!(
                                actions.contains(&PublishPersistentPolicy),
                                !ctx.persistent_matches
                            );

                            assert_eq!(
                                actions.contains(&PublishPersistentCredential),
                                !ctx.persistent_credential_matches
                            );

                            assert_eq!(
                                actions.contains(&PublishEspCredential),
                                !ctx.esp_credential_matches
                            );

                            assert_eq!(
                                actions.contains(&PublishBootArtifacts),
                                !ctx.boot_artifacts_match
                            );

                            assert!(actions.contains(&ValidateTpmToken));
                            assert!(actions.contains(&VerifyPublication));
                            assert!(actions.contains(&VerifyNvUnchanged));

                            let terminal = match kind {
                                TransactionKind::Finalization => MarkCommitted,
                                TransactionKind::Transition => {
                                    if journal == JournalState::BootValidated
                                        && ctx.boot_artifacts_match
                                    {
                                        PreserveBootValidated
                                    } else {
                                        MarkAwaitingBoot
                                    }
                                }
                            };

                            assert_eq!(actions.last(), Some(&terminal));

                            let validation =
                                actions.iter().position(|a| *a == ValidateTpmToken).unwrap();

                            let verification = actions
                                .iter()
                                .position(|a| *a == VerifyPublication)
                                .unwrap();

                            assert!(validation < verification);

                            for action in [
                                PublishPersistentPolicy,
                                PublishPersistentCredential,
                                PublishEspCredential,
                                PublishBootArtifacts,
                            ] {
                                if let Some(position) = actions.iter().position(|a| *a == action) {
                                    assert!(validation < position);
                                    assert!(position < verification);
                                }
                            }
                        }
                    }

                    if kind == TransactionKind::Transition {
                        assert!(!actions.contains(&MarkCommitted));
                    }

                    count += 1;
                }
            }
        }
    }

    assert_eq!(count, 7168);

    println!("PASS: All {count} recovery scenarios validated.");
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
