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
    ReviewUncommittedTransaction,
    RestoreRuntimePolicy,
    ValidateTpmToken,
    PublishPersistentPolicy,
    PublishPersistentCredential,
    PublishEspCredential,
    PublishBootArtifacts,
    VerifyPublication,
    VerifyNvUnchanged,
    VerifyOnly,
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

    if ctx.nv_state == NvState::NotCommitted {
        return match ctx.journal {
            JournalState::Prepared | JournalState::Committing => {
                vec![ReviewUncommittedTransaction]
            }
            _ => vec![StopInconsistentState],
        };
    }

    if ctx.kind == TransactionKind::Transition && ctx.journal == JournalState::Committed {
        return vec![StopInconsistentState];
    }

    if ctx.kind == TransactionKind::Finalization
        && matches!(
            ctx.journal,
            JournalState::AwaitingBoot | JournalState::BootValidated
        )
    {
        return vec![StopInconsistentState];
    }

    let healthy = ctx.runtime_matches
        && ctx.persistent_matches
        && ctx.persistent_credential_matches
        && ctx.esp_credential_matches
        && ctx.boot_artifacts_match;

    if healthy
        && matches!(
            ctx.journal,
            JournalState::Committed | JournalState::AwaitingBoot | JournalState::BootValidated
        )
    {
        return vec![VerifyOnly];
    }

    let mut actions = Vec::new();

    if !ctx.runtime_matches {
        actions.push(RestoreRuntimePolicy);
    }

    actions.push(ValidateTpmToken);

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

    actions.push(match ctx.kind {
        TransactionKind::Transition => {
            if ctx.journal == JournalState::BootValidated && ctx.boot_artifacts_match {
                PreserveBootValidated
            } else {
                MarkAwaitingBoot
            }
        }
        TransactionKind::Finalization => MarkCommitted,
    });

    actions
}
