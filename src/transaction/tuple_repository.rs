//! Protected acquisition of the active tuple-rollout record. Inspection
//! reports consistency only; it never returns a mutation capability.

use super::{
    storage::{Storage, temporary_name},
    tuple_rollout::{AnchorPosition, BootId, Phase, Rollout},
};
use crate::{
    boot::tuple_handoff::{ExpectedHandoff, RootBinding},
    platform::lock::GlobalTransactionLock,
    policy::{Hash, tuple::UkiTuple},
    tpm::{
        anchor::{Anchor, AnchorDefinition},
        native::NativeTpm,
    },
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

const ACTIVE_DIRECTORY: &str = "/var/lib/omafaze-disk/active";
const INTENT: &str = "intent.json";
const JOURNAL: &str = "phase.json";
const MAX_METADATA: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema_version: u32,
    nv_index: u32,
    nv_auth_policy: Hash,
    predecessor: Hash,
    nonce: Hash,
    manifest: Hash,
    previous_boot_tuple: UkiTuple,
    candidate_tuple: UkiTuple,
    publication_boot: BootId,
    root: RootBinding,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema_version: u32,
    intent_sha256: Hash,
    phase: Phase,
}

struct ActiveRollout {
    anchor_definition: AnchorDefinition,
    rollout: Rollout,
    phase: Phase,
    handoff: ExpectedHandoff,
}

#[derive(Debug, Serialize)]
pub struct RolloutStatus {
    phase: Phase,
    anchor_position: AnchorPosition,
    phase_consistent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    handoff_consistent: Option<bool>,
}

impl ActiveRollout {
    fn load(storage: &Storage) -> Result<Self> {
        let intent_temp = temporary_name(INTENT);
        let journal_temp = temporary_name(JOURNAL);
        let entries = storage.inventory(4)?;
        for entry in &entries {
            if entry == intent_temp.as_bytes() {
                ensure!(
                    storage.inspect_temporary(&intent_temp, MAX_METADATA)?,
                    "Intent temporary disappeared"
                );
            } else if entry == journal_temp.as_bytes() {
                ensure!(
                    storage.inspect_temporary(&journal_temp, MAX_METADATA)?,
                    "Journal temporary disappeared"
                );
            } else {
                ensure!(
                    entry == INTENT.as_bytes() || entry == JOURNAL.as_bytes(),
                    "Unexpected active-rollout repository entry"
                );
            }
        }
        for name in [INTENT, JOURNAL] {
            ensure!(
                entries.iter().any(|entry| entry == name.as_bytes()),
                "Missing canonical active-rollout entry: {name}"
            );
        }

        let intent_raw = storage
            .read_with_limit(INTENT, MAX_METADATA)?
            .context("Missing active rollout intent")?;
        let journal: Journal = serde_json::from_slice(
            &storage
                .read_with_limit(JOURNAL, MAX_METADATA)?
                .context("Missing active rollout phase")?,
        )?;
        ensure!(journal.schema_version == 1, "Unsupported phase format");
        ensure!(
            journal.intent_sha256.as_slice() == Sha256::digest(&intent_raw).as_slice(),
            "Phase does not match current rollout intent"
        );
        let intent: Intent = serde_json::from_slice(&intent_raw)?;
        ensure!(intent.schema_version == 1, "Unsupported intent format");
        ensure!(
            intent.root.uuid != [0; 16] && intent.root.slot < 32,
            "Invalid LUKS root binding"
        );
        let anchor_definition = AnchorDefinition {
            index: intent.nv_index,
            authorization_policy: intent.nv_auth_policy,
        };
        let bound_manifest = intent.root.bind_manifest(intent.manifest);
        let rollout = Rollout::new(
            Anchor {
                name: anchor_definition.active_name()?,
                value: intent.predecessor,
            },
            intent.nonce,
            bound_manifest,
            intent.previous_boot_tuple,
            intent.candidate_tuple,
            intent.publication_boot,
        )?;
        let handoff = ExpectedHandoff {
            publication_boot: intent.publication_boot,
            manifest_sha256: bound_manifest,
            root: intent.root,
            anchor: rollout.transition_anchor(),
            unlock_tuple: intent.candidate_tuple,
        };
        Ok(Self {
            anchor_definition,
            rollout,
            phase: journal.phase,
            handoff,
        })
    }

    fn status(&self, anchor: Anchor) -> RolloutStatus {
        let anchor_position = self.rollout.anchor_position(anchor);
        RolloutStatus {
            phase: self.phase,
            anchor_position,
            phase_consistent: self.phase.permits(anchor_position),
            handoff_consistent: None,
        }
    }
}

/// Acquire the global lock before opening protected persistent state, then
/// collect the anchor internally. Matching disk metadata remains only a
/// consistency observation, even when the phase and anchor agree.
pub fn inspect_active_rollout(check_handoff: bool) -> Result<RolloutStatus> {
    let _global_lock = GlobalTransactionLock::acquire()?;
    let storage = Storage::acquire_protected(Path::new(ACTIVE_DIRECTORY))?;
    let active = ActiveRollout::load(&storage)?;
    let mut tpm = NativeTpm::connect()?;
    let anchor = tpm.read_rollout_anchor(&active.anchor_definition)?;
    let mut status = active.status(anchor);
    if check_handoff {
        ensure!(
            status.anchor_position == AnchorPosition::Transition
                && matches!(
                    active.phase,
                    Phase::AwaitingBoot | Phase::FinalizationIntent
                ),
            "The active rollout is not awaiting candidate handoff verification"
        );
        active
            .handoff
            .verify_live(&mut tpm, &active.anchor_definition)?;
        status.handoff_consistent = Some(true);
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture(path: &Path) -> (Storage, Vec<u8>) {
        let storage = Storage::acquire(path).unwrap();
        let tuple = UkiTuple {
            values: [[7; 32]; 4],
        };
        let intent = serde_json::to_vec(&json!({
            "schema_version": 1, "nv_index": 0x01000001, "nv_auth_policy": vec![1; 32],
            "predecessor": vec![2; 32], "nonce": vec![3; 32], "manifest": vec![4; 32],
            "previous_boot_tuple": tuple,
            "candidate_tuple": UkiTuple { values: [[8; 32]; 4] },
            "publication_boot": vec![6; 16],
            "root": { "uuid": vec![8; 16], "slot": 1, "header_sha256": vec![9; 32] }
        }))
        .unwrap();
        storage.publish(INTENT, &intent).unwrap();
        (storage, intent)
    }

    fn phase(storage: &Storage, phase: Phase, intent_bytes: &[u8]) {
        let intent_sha256: Hash = Sha256::digest(intent_bytes).into();
        storage
            .publish(
                JOURNAL,
                &serde_json::to_vec(
                    &json!({ "schema_version": 1, "phase": phase, "intent_sha256": intent_sha256 }),
                )
                .unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn recovered_transition_classifies_but_restored_journal_is_inconsistent() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, intent) = fixture(dir.path());
        phase(&storage, Phase::TransitionIntent, &intent);
        let loaded = ActiveRollout::load(&storage).unwrap();
        let active = loaded.rollout.transition_anchor();
        assert!(loaded.status(active).phase_consistent);
        assert_eq!(
            loaded.status(active).anchor_position,
            AnchorPosition::Transition
        );
        phase(&storage, Phase::Prepared, &intent);
        assert!(
            !ActiveRollout::load(&storage)
                .unwrap()
                .status(active)
                .phase_consistent
        );
    }

    #[test]
    fn missing_journal_and_unbound_journal_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, _) = fixture(dir.path());
        assert!(ActiveRollout::load(&storage).is_err());
        phase(&storage, Phase::Prepared, b"a different record");
        assert!(ActiveRollout::load(&storage).is_err());
    }
}
