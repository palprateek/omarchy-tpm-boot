use omafaze_disk::{
    policy::tuple::{Sha256Name, UkiTuple, approved_policy, extended_anchor},
    tpm::anchor::Anchor,
    transaction::tuple_rollout::{
        Action, Observations, ObservedBoot, Phase, Rollout, UnlockMethod,
    },
};

const BEFORE: [u8; 16] = [1; 16];
const AFTER: [u8; 16] = [2; 16];
const OLD: UkiTuple = UkiTuple {
    values: [[3; 32]; 4],
};
const NEW: UkiTuple = UkiTuple {
    values: [[4; 32]; 4],
};

#[test]
fn unchanged_tuple_cannot_be_started_as_a_revoking_rollout() {
    let (anchor, _, _) = fixture();
    assert!(Rollout::new(anchor, [7; 32], [8; 32], OLD, OLD, BEFORE).is_err());
}

fn fixture() -> (Anchor, Rollout, Observations) {
    let anchor = Anchor {
        name: Sha256Name::from_digest([5; 32]),
        value: [6; 32],
    };
    let rollout = Rollout::new(anchor, [7; 32], [8; 32], OLD, NEW, BEFORE).unwrap();
    let facts = Observations {
        anchor: Some(anchor),
        storage_reconciled: true,
        candidate_staged: false,
        candidate_published: false,
        final_policy_staged: false,
        current_boot: Some(BEFORE),
        boot: None,
        unlock_phase_closed: true,
    };
    (anchor, rollout, facts)
}

#[test]
fn an_open_unlock_phase_refuses_both_anchor_extends() {
    let (_, rollout, mut facts) = fixture();
    facts.candidate_staged = true;
    facts.candidate_published = true;
    facts.final_policy_staged = true;
    facts.unlock_phase_closed = false;
    assert_eq!(
        rollout.reconcile(Phase::TransitionIntent, &facts),
        Action::StopForRecovery
    );

    facts.anchor = Some(rollout.transition_anchor());
    facts.current_boot = Some(AFTER);
    facts.boot = Some(boot(&rollout));
    assert_eq!(
        rollout.reconcile(Phase::FinalizationIntent, &facts),
        Action::StopForRecovery
    );
}

fn boot(rollout: &Rollout) -> ObservedBoot {
    ObservedBoot {
        id: AFTER,
        tuple: NEW,
        method: UnlockMethod::IntendedTpmToken,
        unlock_anchor: rollout.transition_anchor(),
    }
}

#[test]
fn full_rollout_reconciles_ambiguous_extend_without_repeating_it() {
    use Action::*;
    let (anchor, rollout, mut facts) = fixture();
    let mut phase = Phase::Prepared;
    assert_eq!(rollout.reconcile(phase, &facts), StageCandidate);
    facts.candidate_staged = true;
    assert_eq!(rollout.reconcile(phase, &facts), RecordTransitionIntent);
    phase = Phase::TransitionIntent;
    let ExtendTransition { commitment } = rollout.reconcile(phase, &facts) else {
        panic!("expected transition extend");
    };

    // Simulate the command committing while its response or journal update is lost.
    let mut active = Anchor {
        value: extended_anchor(anchor.value, commitment),
        ..anchor
    };
    assert_eq!(active, rollout.transition_anchor());
    facts.anchor = Some(active);
    assert_eq!(rollout.reconcile(phase, &facts), PublishCandidate);
    facts.candidate_published = true;
    assert_eq!(rollout.reconcile(phase, &facts), RecordAwaitingBoot);
    phase = Phase::AwaitingBoot;
    assert_eq!(rollout.reconcile(phase, &facts), AwaitTrustedCandidateBoot);
    facts.current_boot = Some(AFTER);
    facts.boot = Some(boot(&rollout));
    assert_eq!(rollout.reconcile(phase, &facts), StageFinalPolicy);
    facts.final_policy_staged = true;
    assert_eq!(rollout.reconcile(phase, &facts), RecordFinalizationIntent);
    phase = Phase::FinalizationIntent;
    let ExtendFinalization { commitment } = rollout.reconcile(phase, &facts) else {
        panic!("expected finalization extend");
    };
    active.value = extended_anchor(active.value, commitment);
    assert_eq!(active, rollout.final_anchor());

    // Restart with no current boot witness. A committed extend must be
    // reconciled, while an uncommitted extend needs a fresh witness.
    facts.anchor = Some(active);
    facts.boot = None;
    assert_eq!(rollout.reconcile(phase, &facts), RecordComplete);
    assert_eq!(rollout.reconcile(Phase::Complete, &facts), Complete);
}

#[test]
fn no_finalization_for_failed_fallback_same_boot_or_stale_tuple() {
    let (_, rollout, mut facts) = fixture();
    facts.anchor = Some(rollout.transition_anchor());
    facts.candidate_staged = true;
    facts.candidate_published = true;
    facts.final_policy_staged = true;
    facts.current_boot = Some(AFTER);
    let valid = boot(&rollout);
    for input in [
        None,
        Some(ObservedBoot {
            id: BEFORE,
            ..valid
        }),
        Some(ObservedBoot {
            id: [0; 16],
            ..valid
        }),
        Some(ObservedBoot {
            tuple: OLD,
            ..valid
        }),
        Some(ObservedBoot {
            method: UnlockMethod::ManualRecovery,
            ..valid
        }),
        Some(ObservedBoot {
            id: [9; 16],
            ..valid
        }),
        Some(ObservedBoot {
            unlock_anchor: rollout.final_anchor(),
            ..valid
        }),
    ] {
        facts.boot = input;
        for phase in [Phase::AwaitingBoot, Phase::FinalizationIntent] {
            assert_eq!(
                rollout.reconcile(phase, &facts),
                Action::AwaitTrustedCandidateBoot
            );
        }
    }
}

#[test]
fn restored_disk_state_and_wrong_anchor_stop_recovery() {
    let (anchor, rollout, mut facts) = fixture();
    facts.candidate_staged = true;
    facts.anchor = Some(rollout.final_anchor());
    for phase in [
        Phase::Prepared,
        Phase::TransitionIntent,
        Phase::AwaitingBoot,
    ] {
        assert_eq!(rollout.reconcile(phase, &facts), Action::StopForRecovery);
    }
    for replacement in [
        None,
        Some(Anchor {
            name: Sha256Name::from_digest([9; 32]),
            ..anchor
        }),
        Some(Anchor {
            value: [0; 32],
            ..anchor
        }),
    ] {
        facts.anchor = replacement;
        assert_eq!(
            rollout.reconcile(Phase::Prepared, &facts),
            Action::StopForRecovery
        );
    }
    facts.anchor = Some(anchor);
    facts.storage_reconciled = false;
    assert_eq!(
        rollout.reconcile(Phase::TransitionIntent, &facts),
        Action::StopForRecovery
    );
}

#[test]
fn abandoned_attempt_and_old_approval_cannot_match_current_anchor() {
    let (anchor, rollout, _) = fixture();
    let abandoned = Rollout::new(anchor, [9; 32], [8; 32], OLD, NEW, BEFORE).unwrap();
    assert_ne!(rollout.transition_anchor(), abandoned.transition_anchor());
    let current = rollout.final_anchor();
    let replayed = approved_policy(
        Some(OLD),
        NEW,
        anchor.name,
        rollout.transition_anchor().value,
    );
    // Even retaining the entire old LUKS header and the old signed approval
    // cannot recreate the signed digest with the current NV value.
    assert_ne!(
        replayed,
        approved_policy(Some(OLD), NEW, current.name, current.value)
    );
    assert_ne!(
        approved_policy(None, OLD, current.name, current.value),
        approved_policy(None, NEW, current.name, current.value)
    );
}

#[test]
fn missing_staged_files_stop_instead_of_committing() {
    let (anchor, rollout, mut facts) = fixture();
    assert_eq!(
        rollout.reconcile(Phase::TransitionIntent, &facts),
        Action::StopForRecovery
    );
    facts.anchor = Some(rollout.transition_anchor());
    assert_eq!(
        rollout.reconcile(Phase::AwaitingBoot, &facts),
        Action::StopForRecovery
    );
    facts.anchor = Some(anchor);
    assert_eq!(
        rollout.reconcile(Phase::Complete, &facts),
        Action::StopForRecovery
    );
    facts.anchor = Some(rollout.final_anchor());
    assert_eq!(
        rollout.reconcile(Phase::FinalizationIntent, &facts),
        Action::StopForRecovery
    );
}

#[test]
fn cancel_proceeds_when_candidate_publication_is_missing_but_blocks_on_open_phase() {
    let (_, rollout, mut facts) = fixture();
    facts.anchor = Some(rollout.transition_anchor());
    facts.candidate_staged = true;
    facts.candidate_published = false;
    facts.unlock_phase_closed = true;
    assert_eq!(
        rollout.reconcile(Phase::CancelIntent, &facts),
        Action::ExtendCancel {
            commitment: rollout.cancel_commitment(),
        }
    );

    facts.unlock_phase_closed = false;
    assert_eq!(
        rollout.reconcile(Phase::CancelIntent, &facts),
        Action::StopForRecovery
    );

    facts.unlock_phase_closed = true;
    facts.candidate_staged = false;
    assert_eq!(
        rollout.reconcile(Phase::CancelIntent, &facts),
        Action::StopForRecovery
    );
}
