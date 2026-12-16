//! Pure recovery decisions for an extend-only rollback anchor. No action
//! produced here is an authorization to mutate storage or the TPM.

use crate::{
    policy::{
        Hash,
        tuple::{UkiTuple, extended_anchor},
    },
    tpm::anchor::Anchor,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub type BootId = [u8; 16];

pub struct Rollout {
    previous: Anchor,
    transition_commitment: Hash,
    transition_value: Hash,
    final_commitment: Hash,
    final_value: Hash,
    #[allow(dead_code)]
    cancel_commitment: Hash,
    cancel_value: Hash,
    publication_boot: BootId,
    candidate: UkiTuple,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Idle,
    Prepared,
    TransitionIntent,
    AwaitingBoot,
    FinalizationIntent,
    CancelIntent,
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorPosition {
    Idle,
    Predecessor,
    Transition,
    Final,
    Cancel,
    Unexpected,
}

impl Phase {
    pub fn permits(self, position: AnchorPosition) -> bool {
        use AnchorPosition::{Cancel, Final, Idle, Predecessor, Transition};
        matches!(
            (self, position),
            (Self::Idle, Idle)
                | (Self::Prepared | Self::TransitionIntent, Predecessor)
                | (
                    Self::TransitionIntent
                        | Self::AwaitingBoot
                        | Self::FinalizationIntent
                        | Self::CancelIntent,
                    Transition
                )
                | (Self::FinalizationIntent | Self::Complete, Final)
                | (Self::CancelIntent, Cancel)
                | (Self::Complete, Cancel)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockMethod {
    IntendedTpmToken,
    ManualRecovery,
}

/// A fixture observation. A privileged executor must obtain fresh facts
/// directly, including the successful unlock mechanism and its root identity.
#[derive(Debug, Clone, Copy)]
pub struct ObservedBoot {
    pub id: BootId,
    pub tuple: UkiTuple,
    pub method: UnlockMethod,
    pub unlock_anchor: Anchor,
}

#[derive(Debug, Clone, Copy)]
pub struct Observations {
    pub anchor: Option<Anchor>,
    pub storage_reconciled: bool,
    /// Durable candidate files and both early-boot environments' access to
    /// the exact transition approval, without selecting the candidate yet.
    pub candidate_staged: bool,
    pub candidate_published: bool,
    pub final_policy_staged: bool,
    pub current_boot: Option<BootId>,
    pub boot: Option<ObservedBoot>,
    /// Fixture representation of freshly verifying the live closed phase.
    /// The production writer must obtain this from its own platform read.
    pub unlock_phase_closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    StopForRecovery,
    StageCandidate,
    RecordTransitionIntent,
    ExtendTransition { commitment: Hash },
    PublishCandidate,
    RecordAwaitingBoot,
    AwaitTrustedCandidateBoot,
    StageFinalPolicy,
    RecordFinalizationIntent,
    ExtendFinalization { commitment: Hash },
    ExtendCancel { commitment: Hash },
    RecordComplete,
    Complete,
}

fn commitment(
    label: &[u8],
    nonce: Hash,
    manifest: Hash,
    publication_boot: BootId,
    old: UkiTuple,
    new: UkiTuple,
) -> Hash {
    let mut digest = Sha256::new();
    digest.update(b"omafaze-disk/anchor-intent/v1\0");
    digest.update(label);
    digest.update(nonce);
    digest.update(manifest);
    digest.update(publication_boot);
    for value in old.values.into_iter().chain(new.values) {
        digest.update(value);
    }
    digest.finalize().into()
}

impl Rollout {
    /// `nonce` must be unique per attempt and obtained from an OS CSPRNG.
    /// `manifest` binds the immutable files and enrollment identity.
    pub fn new(
        previous: Anchor,
        nonce: Hash,
        manifest: Hash,
        old: UkiTuple,
        candidate: UkiTuple,
        publication_boot: BootId,
    ) -> Result<Self> {
        ensure!(nonce != [0; 32], "Missing attempt nonce");
        ensure!(publication_boot != [0; 16], "Missing publication boot ID");
        ensure!(
            old != candidate,
            "Rollout must change the measured boot tuple"
        );
        let transition_commitment = commitment(
            b"transition\0",
            nonce,
            manifest,
            publication_boot,
            old,
            candidate,
        );
        let transition_value = extended_anchor(previous.value, transition_commitment);
        let final_commitment = commitment(
            b"finalization\0",
            nonce,
            manifest,
            publication_boot,
            old,
            candidate,
        );
        let final_value = extended_anchor(transition_value, final_commitment);
        // Forward-cancel commitment is deterministically derived from the
        // transition+final commitments (no new secret material): a cancel
        // extension from the transition anchor lands on an old-only epoch.
        let cancel_commitment: Hash = {
            let mut digest = Sha256::new();
            digest.update(b"omafaze-disk/anchor-cancel/v1\0");
            digest.update(transition_commitment);
            digest.update(final_commitment);
            digest.finalize().into()
        };
        let cancel_value = extended_anchor(transition_value, cancel_commitment);
        Ok(Self {
            previous,
            transition_commitment,
            transition_value,
            final_commitment,
            final_value,
            cancel_commitment,
            cancel_value,
            publication_boot,
            candidate,
        })
    }

    #[cfg(any(feature = "disposable-issuer", feature = "production-issuer"))]
    pub(crate) fn commitment_for_predecessor(&self, anchor: Anchor) -> anyhow::Result<Hash> {
        match self.anchor_position(anchor) {
            AnchorPosition::Predecessor => Ok(self.transition_commitment),
            AnchorPosition::Transition => Ok(self.final_commitment),
            _ => anyhow::bail!("No extend is defined for this anchor position"),
        }
    }

    pub fn transition_anchor(&self) -> Anchor {
        Anchor {
            name: self.previous.name,
            value: self.transition_value,
        }
    }

    pub fn final_anchor(&self) -> Anchor {
        Anchor {
            name: self.previous.name,
            value: self.final_value,
        }
    }

    /// Forward-cancel successor: an extension from the transition anchor
    /// whose approval (when staged) covers only the previous tuple.
    pub fn cancel_anchor(&self) -> Anchor {
        Anchor {
            name: self.previous.name,
            value: self.cancel_value,
        }
    }

    pub fn cancel_commitment(&self) -> Hash {
        self.cancel_commitment
    }

    pub fn anchor_position(&self, observed: Anchor) -> AnchorPosition {
        if observed == self.previous {
            AnchorPosition::Predecessor
        } else if observed == self.transition_anchor() {
            AnchorPosition::Transition
        } else if observed == self.final_anchor() {
            AnchorPosition::Final
        } else if observed == self.cancel_anchor() {
            AnchorPosition::Cancel
        } else {
            AnchorPosition::Unexpected
        }
    }

    fn witnessed_candidate(&self, facts: &Observations) -> bool {
        facts.boot.is_some_and(|boot| {
            boot.id != [0; 16]
                && facts.current_boot == Some(boot.id)
                && boot.id != self.publication_boot
                && boot.tuple == self.candidate
                && boot.method == UnlockMethod::IntendedTpmToken
                && boot.unlock_anchor == self.transition_anchor()
        })
    }

    pub fn reconcile(&self, phase: Phase, facts: &Observations) -> Action {
        use Action::*;
        let Some(anchor) = facts.anchor else {
            return StopForRecovery;
        };
        let position = self.anchor_position(anchor);
        if !phase.permits(position) || !facts.storage_reconciled {
            return StopForRecovery;
        }

        match (phase, position) {
            (Phase::Prepared, AnchorPosition::Predecessor) => {
                if facts.candidate_staged {
                    RecordTransitionIntent
                } else {
                    StageCandidate
                }
            }
            (Phase::TransitionIntent, AnchorPosition::Predecessor) => {
                if facts.candidate_staged && facts.unlock_phase_closed {
                    ExtendTransition {
                        commitment: self.transition_commitment,
                    }
                } else {
                    StopForRecovery
                }
            }
            (Phase::TransitionIntent | Phase::AwaitingBoot, AnchorPosition::Transition) => {
                if !facts.candidate_staged {
                    return StopForRecovery;
                }
                if !facts.candidate_published {
                    return PublishCandidate;
                }
                if phase == Phase::TransitionIntent {
                    return RecordAwaitingBoot;
                }
                if !self.witnessed_candidate(facts) {
                    return AwaitTrustedCandidateBoot;
                }
                if facts.final_policy_staged {
                    RecordFinalizationIntent
                } else {
                    StageFinalPolicy
                }
            }
            (Phase::FinalizationIntent, AnchorPosition::Transition) => {
                if !facts.candidate_published
                    || !facts.final_policy_staged
                    || !facts.unlock_phase_closed
                {
                    return StopForRecovery;
                }
                if !self.witnessed_candidate(facts) {
                    return AwaitTrustedCandidateBoot;
                }
                ExtendFinalization {
                    commitment: self.final_commitment,
                }
            }
            (Phase::CancelIntent, AnchorPosition::Transition) => {
                // Missing/corrupted candidate publication on the ESP is a
                // primary reason an operator cancels; require only staged
                // cancel state and closed/recovery PCR authorization here
                // while preparation verifies predecessor UKI presence.
                if !facts.candidate_staged || !facts.unlock_phase_closed {
                    return StopForRecovery;
                }
                ExtendCancel {
                    commitment: self.cancel_commitment,
                }
            }
            (Phase::CancelIntent, AnchorPosition::Cancel) => RecordComplete,
            (Phase::Complete, AnchorPosition::Cancel) => Complete,
            (Phase::FinalizationIntent | Phase::Complete, AnchorPosition::Final) => {
                if !facts.candidate_published || !facts.final_policy_staged {
                    return StopForRecovery;
                }
                if phase == Phase::FinalizationIntent {
                    RecordComplete
                } else {
                    Complete
                }
            }
            _ => StopForRecovery,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_derivation_position_and_permits() {
        let previous = Anchor {
            name: crate::policy::tuple::Sha256Name::from_digest([1; 32]),
            value: [2; 32],
        };
        let old = UkiTuple {
            values: [[10; 32], [11; 32], [12; 32], [13; 32]],
        };
        let candidate = UkiTuple {
            values: [[20; 32], [21; 32], [22; 32], [23; 32]],
        };
        let rollout = Rollout::new(previous, [3; 32], [4; 32], old, candidate, [5; 16]).unwrap();
        // Independently recompute the cancel commitment derivation.
        let mut digest = Sha256::new();
        digest.update(b"omafaze-disk/anchor-cancel/v1\0");
        digest.update(rollout.transition_commitment);
        digest.update(rollout.final_commitment);
        let expected_commitment: Hash = digest.finalize().into();
        assert_eq!(rollout.cancel_commitment(), expected_commitment);
        assert_eq!(
            rollout.cancel_anchor().value,
            extended_anchor(rollout.transition_value, expected_commitment)
        );
        assert_eq!(rollout.cancel_anchor().name, previous.name);
        assert_eq!(
            rollout.anchor_position(rollout.cancel_anchor()),
            AnchorPosition::Cancel
        );
        assert!(Phase::CancelIntent.permits(AnchorPosition::Transition));
        assert!(Phase::Complete.permits(AnchorPosition::Cancel));
        assert!(!Phase::FinalizationIntent.permits(AnchorPosition::Cancel));
        assert!(Phase::CancelIntent.permits(AnchorPosition::Cancel));
        // Reconcile from transition anchor in CancelIntent yields the cancel extend.
        let action = rollout.reconcile(
            Phase::CancelIntent,
            &Observations {
                anchor: Some(rollout.transition_anchor()),
                storage_reconciled: true,
                candidate_staged: true,
                candidate_published: true,
                final_policy_staged: true,
                current_boot: Some([9; 16]),
                boot: None,
                unlock_phase_closed: true,
            },
        );
        assert_eq!(
            action,
            Action::ExtendCancel {
                commitment: expected_commitment
            }
        );
        // After the cancel extend lands, reconciliation records completion.
        let action = rollout.reconcile(
            Phase::CancelIntent,
            &Observations {
                anchor: Some(rollout.cancel_anchor()),
                storage_reconciled: true,
                candidate_staged: true,
                candidate_published: true,
                final_policy_staged: true,
                current_boot: Some([9; 16]),
                boot: None,
                unlock_phase_closed: false,
            },
        );
        assert_eq!(action, Action::RecordComplete);
    }
}
