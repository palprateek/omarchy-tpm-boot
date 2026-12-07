use omafaze_disk::{
    boot::{measurements::PcrMeasurements, nv_identity::NvIdentity},
    policy::calculate_nv,
    tpm::reader::TpmSnapshot,
    transaction::{
        authorization::{parent_record_digest, verify_finalization_precommit},
        journal::{Journal, SCHEMA_VERSION},
        manifest::Manifest,
        planner::TransactionKind,
        record::TransactionRecord,
        repository::TransactionSnapshot,
        state::JournalState,
    },
};
use std::collections::BTreeMap;

fn policy(index: usize) -> Vec<u8> {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/policy_vectors.json")).unwrap();

    serde_json::to_vec(&vectors[index]["policy"]).unwrap()
}

fn prospective() -> PcrMeasurements {
    PcrMeasurements {
        pcr4: "85e801fc663037250c74ff0b00fc97a2f2d63a9e7951d2fbe54b81a1bcc03db1".into(),
        pcr7: "e258c10381039e0ce1b8534109bcf199faf616b1abfb46883371c71bd29ac231".into(),
        pcr9: "e021b86df3ec014e895ecca6bb43577a519d695493e71562262f202bcd444d9b".into(),
        pcr12: "7ae86c0000cdf54631269a7b1fbf20f53053ebf12f470faada3a646bf42bd597".into(),
    }
}

fn identity() -> NvIdentity {
    NvIdentity {
        index: 0x0197b6f9,
        name: "000bc253a50ef30013d3a2f8f1872cfc642b430b8af9a26575565bacd9f815bb7424".into(),
        name_algorithm: 0x000b,
        attributes: 0x20021008,
        data_size: 34,
        authorization_policy: "a53bcdde5a83a6124051c9e50dc99005cd33f2ad8014056832581f3a2cf958d1"
            .into(),
    }
}

fn rebuild(snapshot: &mut TransactionSnapshot) {
    snapshot.journal.previous_nv =
        hex::encode(calculate_nv(&snapshot.files["previous.json"]).unwrap());

    snapshot.journal.candidate_nv =
        hex::encode(calculate_nv(&snapshot.files["candidate.json"]).unwrap());

    snapshot.manifest = Manifest::new(&snapshot.files).unwrap();

    snapshot.record =
        TransactionRecord::new(&snapshot.journal, &snapshot.manifest, &snapshot.files).unwrap();
}

fn transaction(
    id: &str,
    kind: TransactionKind,
    state: JournalState,
    files: BTreeMap<String, Vec<u8>>,
) -> TransactionSnapshot {
    let journal = Journal {
        schema_version: SCHEMA_VERSION,
        transaction_id: id.into(),
        kind,
        state,
        previous_nv: hex::encode(calculate_nv(&files["previous.json"]).unwrap()),
        candidate_nv: hex::encode(calculate_nv(&files["candidate.json"]).unwrap()),
    };

    let manifest = Manifest::new(&files).unwrap();

    let record = TransactionRecord::new(&journal, &manifest, &files).unwrap();

    TransactionSnapshot {
        journal,
        record,
        manifest,
        files,
    }
}

struct Fixture {
    parent: TransactionSnapshot,
    child: TransactionSnapshot,
    observed: TpmSnapshot,
    expected_identity: NvIdentity,
    expected_boot: PcrMeasurements,
}

impl Fixture {
    fn verify(&self) -> anyhow::Result<()> {
        verify_finalization_precommit(
            &self.parent,
            &self.child,
            &self.observed,
            &self.expected_identity,
            &self.expected_boot,
        )
    }

    fn rejects(&self, expected: &str) {
        let error = self.verify().unwrap_err();

        assert!(
            error.to_string().contains(expected),
            "Expected {expected:?}, got {error:#}"
        );
    }
}

fn fixture() -> Fixture {
    let parent = transaction(
        "11111111111111111111111111111111",
        TransactionKind::Transition,
        JournalState::BootValidated,
        BTreeMap::from([
            ("previous.json".into(), policy(0)),
            ("candidate.json".into(), policy(1)),
        ]),
    );

    let child = transaction(
        "22222222222222222222222222222222",
        TransactionKind::Finalization,
        JournalState::Prepared,
        BTreeMap::from([
            ("previous.json".into(), policy(1)),
            ("candidate.json".into(), policy(2)),
            (
                "parent-record.sha256".into(),
                parent_record_digest(&parent).unwrap().into_bytes(),
            ),
        ]),
    );

    Fixture {
        parent,
        child,
        observed: TpmSnapshot {
            measurements: prospective(),
            identity: identity(),
            nv_policy: calculate_nv(&policy(1)).unwrap(),
        },
        expected_identity: identity(),
        expected_boot: prospective(),
    }
}

#[test]
fn valid_finalization_accepted() {
    fixture().verify().unwrap();
}

#[test]
fn unvalidated_parent_rejected() {
    let mut f = fixture();
    f.parent.journal.state = JournalState::AwaitingBoot;

    f.rejects("Parent boot is not validated");
}

#[test]
fn nonprepared_child_rejected() {
    let mut f = fixture();
    f.child.journal.state = JournalState::Committing;

    f.rejects("Child must be PREPARED");
}

#[test]
fn incorrect_child_kind_rejected() {
    let mut f = fixture();
    f.child.journal.kind = TransactionKind::Transition;
    rebuild(&mut f.child);

    f.rejects("Child must be a finalization");
}

#[test]
fn identical_transaction_ids_rejected() {
    let mut f = fixture();

    f.child.journal.transaction_id = f.parent.journal.transaction_id.clone();

    rebuild(&mut f.child);

    f.rejects("identifiers must differ");
}

#[test]
fn missing_parent_binding_rejected() {
    let mut f = fixture();

    f.child.files.remove("parent-record.sha256");
    rebuild(&mut f.child);

    f.rejects("Missing parent record binding");
}

#[test]
fn incorrect_parent_binding_rejected() {
    let mut f = fixture();

    f.child
        .files
        .insert("parent-record.sha256".into(), "00".repeat(32).into_bytes());

    rebuild(&mut f.child);

    f.rejects("Parent record binding mismatch");
}

#[test]
fn substituted_parent_rejected() {
    let mut f = fixture();

    f.parent.journal.transaction_id = "33333333333333333333333333333333".into();

    rebuild(&mut f.parent);

    f.rejects("Parent record binding mismatch");
}

#[test]
fn incorrect_nv_continuity_rejected() {
    let mut f = fixture();

    f.child.files.insert("previous.json".into(), policy(0));

    rebuild(&mut f.child);

    f.rejects("Parent-child NV continuity mismatch");
}

#[test]
fn equivalent_but_different_metadata_rejected() {
    let mut f = fixture();

    f.child.files.get_mut("previous.json").unwrap().push(b'\n');

    rebuild(&mut f.child);

    f.rejects("Parent-child policy metadata mismatch");
}

#[test]
fn unexpected_live_nv_rejected() {
    let mut f = fixture();

    f.observed.nv_policy = calculate_nv(&policy(2)).unwrap();

    f.rejects("Live NV policy differs");
}

#[test]
fn previous_boot_rejected() {
    let mut f = fixture();

    f.observed.measurements.pcr9 =
        "6db03e7ff962680942e001a5e9c3876ed7a47a74e954d26f13ebb47ddbccf5b9".into();

    f.observed.measurements.pcr12 =
        "d19bda3af5b5f15d8a9db42e1ae37368e33832e761f904c77aa257f5d60c831e".into();

    assert!(f.verify().is_err());
}

#[test]
fn mixed_boot_rejected() {
    let mut f = fixture();

    f.observed.measurements.pcr9 =
        "6db03e7ff962680942e001a5e9c3876ed7a47a74e954d26f13ebb47ddbccf5b9".into();

    assert!(f.verify().is_err());
}

#[test]
fn modified_nv_identity_rejected() {
    let mut f = fixture();

    f.observed.identity.attributes ^= 1;

    assert!(f.verify().is_err());
}

#[test]
fn overly_permissive_finalization_rejected() {
    let mut f = fixture();

    f.child.files.insert("candidate.json".into(), policy(1));

    rebuild(&mut f.child);

    f.rejects("Finalization must authorize only current boot");
}

#[test]
fn modified_parent_artifact_rejected() {
    let mut f = fixture();

    f.parent
        .files
        .get_mut("candidate.json")
        .unwrap()
        .push(b'\n');

    assert!(f.verify().is_err());
}

#[test]
fn modified_child_artifact_rejected() {
    let mut f = fixture();

    f.child.files.get_mut("candidate.json").unwrap().push(b'\n');

    assert!(f.verify().is_err());
}

#[test]
fn modified_parent_record_rejected() {
    let mut f = fixture();

    f.parent.record.manifest_sha256 = "00".repeat(32);

    assert!(f.verify().is_err());
}

#[test]
fn modified_child_record_rejected() {
    let mut f = fixture();

    f.child.record.manifest_sha256 = "00".repeat(32);

    assert!(f.verify().is_err());
}

mod boot_evidence_tests {
    use super::*;
    use omafaze_disk::{
        boot::{
            evidence::{BootEvidence, validate_boot_id},
            expectation::{BootExpectation, EXPECTATION_VERSION},
        },
        transaction::repository::TransactionRepository,
    };

    const BOOT_ID: &str = "12345678-1234-4321-8765-123456789abc";

    const OTHER_BOOT: &str = "87654321-1234-4321-8765-123456789abc";

    fn boot_fixture() -> Fixture {
        let mut f = fixture();

        f.parent.journal.state = JournalState::AwaitingBoot;

        let expectation = BootExpectation {
            schema_version: EXPECTATION_VERSION,
            transaction_id: f.parent.journal.transaction_id.clone(),
            measurements: f.expected_boot.clone(),
            identity: f.expected_identity.clone(),
            nv_policy: hex::encode(f.observed.nv_policy),
        };

        f.parent.files.insert(
            "boot-expectation.json".into(),
            serde_json::to_vec(&expectation).unwrap(),
        );

        rebuild(&mut f.parent);

        f
    }

    fn expectation(f: &Fixture) -> BootExpectation {
        BootExpectation::from_transaction(&f.parent).unwrap()
    }

    fn replace_expectation(f: &mut Fixture, expected: &BootExpectation) {
        f.parent.files.insert(
            "boot-expectation.json".into(),
            serde_json::to_vec(expected).unwrap(),
        );

        rebuild(&mut f.parent);
    }

    fn evidence(f: &Fixture) -> BootEvidence {
        BootEvidence::collect(&f.parent, &f.observed, BOOT_ID).unwrap()
    }

    #[test]
    fn valid_expectation_accepted() {
        let f = boot_fixture();
        let expected = expectation(&f);

        assert_eq!(expected.measurements, f.expected_boot);
    }

    #[test]
    fn missing_expectation_rejected() {
        let mut f = boot_fixture();

        f.parent.files.remove("boot-expectation.json");

        rebuild(&mut f.parent);

        assert!(BootExpectation::from_transaction(&f.parent).is_err());
    }

    #[test]
    fn wrong_expectation_transaction_rejected() {
        let mut f = boot_fixture();
        let mut expected = expectation(&f);

        expected.transaction_id = "aa".repeat(16);

        replace_expectation(&mut f, &expected);

        assert!(BootExpectation::from_transaction(&f.parent).is_err());
    }

    #[test]
    fn wrong_expectation_policy_rejected() {
        let mut f = boot_fixture();
        let mut expected = expectation(&f);

        expected.nv_policy = hex::encode(calculate_nv(&policy(2)).unwrap());

        replace_expectation(&mut f, &expected);

        assert!(BootExpectation::from_transaction(&f.parent).is_err());
    }

    #[test]
    fn unauthorized_expected_pcr_rejected() {
        let mut f = boot_fixture();
        let mut expected = expectation(&f);

        expected.measurements.pcr9 = "00".repeat(32);

        replace_expectation(&mut f, &expected);

        assert!(BootExpectation::from_transaction(&f.parent).is_err());
    }

    #[test]
    fn unsupported_expectation_version_rejected() {
        let mut f = boot_fixture();
        let mut expected = expectation(&f);

        expected.schema_version = 999;

        replace_expectation(&mut f, &expected);

        assert!(BootExpectation::from_transaction(&f.parent).is_err());
    }

    #[test]
    fn valid_boot_evidence_accepted() {
        let f = boot_fixture();

        evidence(&f)
            .verify_consistency(&f.parent, &f.observed, BOOT_ID)
            .unwrap();
    }

    #[test]
    fn evidence_serialization_roundtrip() {
        let f = boot_fixture();
        let original = evidence(&f);

        let decoded: BootEvidence =
            serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();

        assert_eq!(original, decoded);

        decoded
            .verify_consistency(&f.parent, &f.observed, BOOT_ID)
            .unwrap();
    }

    #[test]
    fn evidence_from_another_boot_rejected() {
        let f = boot_fixture();

        assert!(
            evidence(&f)
                .verify_consistency(&f.parent, &f.observed, OTHER_BOOT,)
                .is_err()
        );
    }

    #[test]
    fn malformed_boot_ids_rejected() {
        for id in [
            "",
            "invalid",
            "00000000-0000-0000-0000-000000000000",
            "12345678-1234-4321-8765-123456789ABC",
            "12345678123443218765123456789abc",
        ] {
            assert!(
                validate_boot_id(id).is_err(),
                "Accepted invalid boot ID: {id}"
            );
        }

        validate_boot_id(BOOT_ID).unwrap();
    }

    #[test]
    fn substituted_evidence_transaction_rejected() {
        let f = boot_fixture();
        let mut proof = evidence(&f);

        proof.transaction_id = "bb".repeat(16);

        assert!(
            proof
                .verify_consistency(&f.parent, &f.observed, BOOT_ID,)
                .is_err()
        );
    }

    #[test]
    fn substituted_parent_digest_rejected() {
        let f = boot_fixture();
        let mut proof = evidence(&f);

        proof.parent_record_sha256 = "00".repeat(32);

        assert!(
            proof
                .verify_consistency(&f.parent, &f.observed, BOOT_ID,)
                .is_err()
        );
    }

    #[test]
    fn changed_live_pcr_rejected() {
        let mut f = boot_fixture();
        let proof = evidence(&f);

        f.observed.measurements.pcr12 = "00".repeat(32);

        assert!(
            proof
                .verify_consistency(&f.parent, &f.observed, BOOT_ID,)
                .is_err()
        );
    }

    #[test]
    fn changed_live_nv_rejected() {
        let mut f = boot_fixture();
        let proof = evidence(&f);

        f.observed.nv_policy = calculate_nv(&policy(2)).unwrap();

        assert!(
            proof
                .verify_consistency(&f.parent, &f.observed, BOOT_ID,)
                .is_err()
        );
    }

    #[test]
    fn changed_live_identity_rejected() {
        let mut f = boot_fixture();
        let proof = evidence(&f);

        f.observed.identity.attributes ^= 1;

        assert!(
            proof
                .verify_consistency(&f.parent, &f.observed, BOOT_ID,)
                .is_err()
        );
    }

    #[test]
    fn premature_evidence_collection_rejected() {
        let mut f = boot_fixture();

        f.parent.journal.state = JournalState::Prepared;

        assert!(BootEvidence::collect(&f.parent, &f.observed, BOOT_ID,).is_err());
    }

    #[test]
    fn unsupported_evidence_version_rejected() {
        let f = boot_fixture();
        let mut proof = evidence(&f);

        proof.schema_version = 999;

        assert!(
            proof
                .verify_consistency(&f.parent, &f.observed, BOOT_ID,)
                .is_err()
        );
    }

    #[test]
    fn generic_boot_validation_blocked() {
        let mut f = boot_fixture();
        let dir = tempfile::tempdir().unwrap();

        f.parent.journal.state = JournalState::Prepared;

        let mut repo = TransactionRepository::acquire(dir.path()).unwrap();

        repo.initialize(&f.parent.journal, &f.parent.manifest, &f.parent.files)
            .unwrap();

        for (previous, next) in [
            (JournalState::Prepared, JournalState::Committing),
            (JournalState::Committing, JournalState::NvCommitted),
            (JournalState::NvCommitted, JournalState::CandidateValidated),
            (JournalState::CandidateValidated, JournalState::AwaitingBoot),
        ] {
            repo.advance(previous, next).unwrap();
        }

        let error = repo
            .advance(JournalState::AwaitingBoot, JournalState::BootValidated)
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("requires authenticated boot evidence")
        );

        assert_eq!(
            repo.load().unwrap().journal.state,
            JournalState::AwaitingBoot
        );
    }
}
