use super::state::{JournalState, NvState};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransactionKind {
    Transition,
    Finalization,
}

#[derive(Debug, Clone, Copy)]
pub struct RecoveryContext {
    pub kind: TransactionKind,
    pub nv_state: NvState,
    pub journal: JournalState,
    pub nv_identity_matches: bool,
    pub manifest_valid: bool,
    pub parent_boot_verified: bool,
    pub runtime_matches: bool,
    pub persistent_matches: bool,
    pub persistent_credential_matches: bool,
    pub esp_credential_matches: bool,
    pub boot_artifacts_match: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    StopNvIdentityMismatch,
    StopInvalidManifest,
    StopUnknownNv,
    StopInconsistentState,
    StopUnverifiedParent,
    StopBootArtifactMismatch,
    ReviewUncommittedTransaction,
    MarkNvCommitted,
    InvalidateBootValidation,
    RestoreRuntimePolicy,
    ValidateTpmToken,
    MarkCandidateValidated,
    PublishPersistentPolicy,
    PublishPersistentCredential,
    PublishEspCredential,
    PublishBootArtifacts,
    VerifyPublication,
    VerifyNvUnchanged,
    MarkAwaitingBoot,
    PreserveBootValidated,
    MarkCommitted,
}

pub fn plan(ctx: &RecoveryContext) -> Vec<Action> {
    use Action::*;

    if !ctx.nv_identity_matches {
        return vec![StopNvIdentityMismatch];
    }

    if !ctx.manifest_valid {
        return vec![StopInvalidManifest];
    }

    if ctx.nv_state == NvState::Unknown {
        return vec![StopUnknownNv];
    }

    if matches!(
        (ctx.kind, ctx.journal),
        (TransactionKind::Transition, JournalState::Committed)
            | (
                TransactionKind::Finalization,
                JournalState::AwaitingBoot | JournalState::BootValidated
            )
    ) {
        return vec![StopInconsistentState];
    }

    if ctx.journal == JournalState::Prepared {
        return match ctx.nv_state {
            NvState::NotCommitted | NvState::NoChange => {
                vec![ReviewUncommittedTransaction]
            }
            _ => vec![StopInconsistentState],
        };
    }

    if ctx.nv_state == NvState::NotCommitted {
        return if ctx.journal == JournalState::Committing {
            vec![ReviewUncommittedTransaction]
        } else {
            vec![StopInconsistentState]
        };
    }

    if ctx.kind == TransactionKind::Finalization {
        if !ctx.parent_boot_verified {
            return vec![StopUnverifiedParent];
        }

        if !ctx.boot_artifacts_match {
            return vec![StopBootArtifactMismatch];
        }
    }

    let mut actions = Vec::new();

    if ctx.journal == JournalState::Committing {
        actions.push(MarkNvCommitted);
    }

    let invalidate_boot = ctx.kind == TransactionKind::Transition
        && ctx.journal == JournalState::BootValidated
        && !ctx.boot_artifacts_match;

    if invalidate_boot {
        actions.push(InvalidateBootValidation);
    }

    if !ctx.runtime_matches {
        actions.push(RestoreRuntimePolicy);
    }

    actions.push(ValidateTpmToken);

    if matches!(
        ctx.journal,
        JournalState::Committing | JournalState::NvCommitted
    ) {
        actions.push(MarkCandidateValidated);
    }

    if !ctx.persistent_matches {
        actions.push(PublishPersistentPolicy);
    }

    if !ctx.persistent_credential_matches {
        actions.push(PublishPersistentCredential);
    }

    if !ctx.esp_credential_matches {
        actions.push(PublishEspCredential);
    }

    if !ctx.boot_artifacts_match {
        actions.push(PublishBootArtifacts);
    }

    actions.push(VerifyPublication);
    actions.push(VerifyNvUnchanged);

    match ctx.kind {
        TransactionKind::Transition => {
            if ctx.journal == JournalState::BootValidated && !invalidate_boot {
                actions.push(PreserveBootValidated);
            } else if !matches!(
                ctx.journal,
                JournalState::AwaitingBoot | JournalState::BootValidated
            ) {
                actions.push(MarkAwaitingBoot);
            }
        }
        TransactionKind::Finalization => {
            if ctx.journal != JournalState::Committed {
                actions.push(MarkCommitted);
            }
        }
    }

    actions
}
