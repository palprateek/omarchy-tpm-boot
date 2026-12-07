use omafaze_disk::boot::{measurements::PcrMeasurements, nv_identity::NvIdentity};

fn prospective() -> PcrMeasurements {
    PcrMeasurements {
        pcr4: "85e801fc663037250c74ff0b00fc97a2f2d63a9e7951d2fbe54b81a1bcc03db1".into(),
        pcr7: "e258c10381039e0ce1b8534109bcf199faf616b1abfb46883371c71bd29ac231".into(),
        pcr9: "e021b86df3ec014e895ecca6bb43577a519d695493e71562262f202bcd444d9b".into(),
        pcr12: "7ae86c0000cdf54631269a7b1fbf20f53053ebf12f470faada3a646bf42bd597".into(),
    }
}

fn nv_identity() -> NvIdentity {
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

#[test]
fn hardware_pcr_tuple_verified() {
    prospective().verify_exact(&prospective()).unwrap();
}

#[test]
fn previous_boot_rejected() {
    let mut actual = prospective();

    actual.pcr9 = "6db03e7ff962680942e001a5e9c3876ed7a47a74e954d26f13ebb47ddbccf5b9".into();

    actual.pcr12 = "d19bda3af5b5f15d8a9db42e1ae37368e33832e761f904c77aa257f5d60c831e".into();

    assert!(actual.verify_exact(&prospective()).is_err());
}

#[test]
fn mixed_pcr_tuple_rejected() {
    let mut actual = prospective();

    actual.pcr9 = "6db03e7ff962680942e001a5e9c3876ed7a47a74e954d26f13ebb47ddbccf5b9".into();

    assert!(actual.verify_exact(&prospective()).is_err());
}

#[test]
fn every_pcr_is_required() {
    for pcr in [4, 7, 9, 12] {
        let mut actual = prospective();

        match pcr {
            4 => actual.pcr4 = "00".repeat(32),
            7 => actual.pcr7 = "00".repeat(32),
            9 => actual.pcr9 = "00".repeat(32),
            12 => actual.pcr12 = "00".repeat(32),
            _ => unreachable!(),
        }

        assert!(actual.verify_exact(&prospective()).is_err());
    }
}

#[test]
fn malformed_pcr_rejected() {
    let mut actual = prospective();

    actual.pcr4 = "abcd".into();

    assert!(actual.validate().is_err());
}

#[test]
fn hardware_nv_name_independently_verified() {
    nv_identity().validate().unwrap();
}

#[test]
fn nv_identity_exact_match() {
    nv_identity().verify_exact(&nv_identity()).unwrap();
}

#[test]
fn modified_nv_index_rejected() {
    let mut actual = nv_identity();

    actual.index += 1;

    assert!(actual.validate().is_err());
}

#[test]
fn modified_nv_name_rejected() {
    let mut actual = nv_identity();

    actual.name = format!("000b{}", "00".repeat(32));

    assert!(actual.validate().is_err());
}

#[test]
fn modified_nv_attributes_rejected() {
    let mut actual = nv_identity();

    actual.attributes ^= 1;

    assert!(actual.validate().is_err());
}

#[test]
fn modified_nv_policy_rejected() {
    let mut actual = nv_identity();

    actual.authorization_policy = "00".repeat(32);

    assert!(actual.validate().is_err());
}

#[test]
fn modified_nv_size_rejected() {
    let mut actual = nv_identity();

    actual.data_size = 32;

    assert!(actual.validate().is_err());
}

#[test]
fn unsupported_nv_algorithm_rejected() {
    let mut actual = nv_identity();

    actual.name_algorithm = 0x0004;

    assert!(actual.validate().is_err());
}

#[test]
fn nv_identity_serialization_roundtrip() {
    let original = nv_identity();

    let encoded = serde_json::to_vec(&original).unwrap();

    let decoded: NvIdentity = serde_json::from_slice(&encoded).unwrap();

    decoded.verify_exact(&original).unwrap();
}

fn policy_fixture(index: usize) -> Vec<u8> {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/policy_vectors.json")).unwrap();

    serde_json::to_vec(&vectors[index]["policy"]).unwrap()
}

#[test]
fn transition_authorizes_prospective_boot() {
    use omafaze_disk::policy::authorizes_tuple;

    let tuple = prospective().as_tuple().unwrap();

    assert!(authorizes_tuple(&policy_fixture(1), &tuple).unwrap());
}

#[test]
fn finalization_authorizes_only_prospective_boot() {
    use omafaze_disk::policy::authorizes_only_tuple;

    let tuple = prospective().as_tuple().unwrap();

    assert!(authorizes_only_tuple(&policy_fixture(2), &tuple).unwrap());
}

#[test]
fn transition_is_not_a_valid_finalization_policy() {
    use omafaze_disk::policy::authorizes_only_tuple;

    let tuple = prospective().as_tuple().unwrap();

    assert!(!authorizes_only_tuple(&policy_fixture(1), &tuple).unwrap());
}

#[test]
fn finalization_rejects_modified_measurements() {
    use omafaze_disk::policy::authorizes_only_tuple;

    let mut measurements = prospective();

    measurements.pcr9 = "00".repeat(32);

    let tuple = measurements.as_tuple().unwrap();

    assert!(!authorizes_only_tuple(&policy_fixture(2), &tuple).unwrap());
}

#[test]
fn incomplete_tuple_rejected() {
    use omafaze_disk::policy::authorizes_tuple;

    let mut tuple = prospective().as_tuple().unwrap();

    tuple.remove(&12);

    assert!(authorizes_tuple(&policy_fixture(1), &tuple).is_err());
}

#[test]
fn unexpected_pcr_in_tuple_rejected() {
    use omafaze_disk::policy::authorizes_tuple;

    let mut tuple = prospective().as_tuple().unwrap();

    tuple.insert(23, [0u8; 32]);

    assert!(authorizes_tuple(&policy_fixture(1), &tuple).is_err());
}
