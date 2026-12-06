use omafaze_disk::policy::calculate_nv;
use serde_json::{Value, json};

fn fixtures() -> Vec<Value> {
    serde_json::from_str(include_str!("fixtures/policy_vectors.json")).unwrap()
}

#[test]
fn historical_hardware_vectors() {
    let vectors = fixtures();
    assert_eq!(vectors.len(), 4);

    for vector in vectors {
        let input = serde_json::to_vec(&vector["policy"]).unwrap();
        let calculated = calculate_nv(&input).unwrap();

        assert_eq!(
            hex::encode(calculated),
            vector["expected_nv"].as_str().unwrap(),
            "Vector: {}",
            vector["name"]
        );
    }
}

#[test]
fn metadata_format_supported() {
    let vectors = fixtures();

    for vector in vectors {
        let metadata = json!({
            "pcrBank": "sha256",
            "pcrValues": vector["policy"]["sha256"]
        });

        let calculated = calculate_nv(&serde_json::to_vec(&metadata).unwrap()).unwrap();

        assert_eq!(
            hex::encode(calculated),
            vector["expected_nv"].as_str().unwrap()
        );
    }
}

#[test]
fn invalid_json_rejected() {
    assert!(calculate_nv(b"invalid").is_err());
}

#[test]
fn empty_policy_rejected() {
    assert!(calculate_nv(br#"{"sha256":[]}"#).is_err());
}

#[test]
fn unsupported_bank_rejected() {
    assert!(calculate_nv(br#"{"pcrBank":"sha1","pcrValues":[]}"#).is_err());
}

#[test]
fn duplicate_pcr_rejected() {
    let mut policy = fixtures()[0]["policy"].clone();

    let records = policy["sha256"].as_array_mut().unwrap();
    records.push(records[0].clone());

    assert!(calculate_nv(&serde_json::to_vec(&policy).unwrap()).is_err());
}

#[test]
fn missing_pcr_rejected() {
    let mut policy = fixtures()[0]["policy"].clone();

    policy["sha256"].as_array_mut().unwrap().pop();

    assert!(calculate_nv(&serde_json::to_vec(&policy).unwrap()).is_err());
}

#[test]
fn invalid_digest_rejected() {
    let mut policy = fixtures()[0]["policy"].clone();

    policy["sha256"][0]["values"][0] = json!("abcd");

    assert!(calculate_nv(&serde_json::to_vec(&policy).unwrap()).is_err());
}

fn calculate(policy: &Value) -> Result<[u8; 34], omafaze_disk::policy::PolicyError> {
    calculate_nv(&serde_json::to_vec(policy).unwrap())
}

#[test]
fn empty_alternatives_rejected() {
    let mut policy = fixtures()[0]["policy"].clone();
    policy["sha256"][0]["values"] = json!([]);

    assert!(calculate(&policy).is_err());
}

#[test]
fn excessive_alternatives_rejected() {
    let mut policy = fixtures()[0]["policy"].clone();

    let alternatives: Vec<String> = (0..9).map(|i| format!("{i:064x}")).collect();

    policy["sha256"][0]["values"] = json!(alternatives);

    assert!(calculate(&policy).is_err());
}

#[test]
fn eight_alternatives_accepted() {
    let mut policy = fixtures()[0]["policy"].clone();

    let alternatives: Vec<String> = (0..8).map(|i| format!("{i:064x}")).collect();

    policy["sha256"][0]["values"] = json!(alternatives);

    assert!(calculate(&policy).is_ok());
}

#[test]
fn unexpected_pcr_rejected() {
    let mut policy = fixtures()[0]["policy"].clone();
    policy["sha256"][0]["pcr"] = json!(23);

    assert!(calculate(&policy).is_err());
}

#[test]
fn duplicate_alternative_rejected() {
    let mut policy = fixtures()[0]["policy"].clone();

    let values = policy["sha256"][0]["values"].as_array_mut().unwrap();

    values.push(values[0].clone());

    assert!(calculate(&policy).is_err());
}

#[test]
fn ambiguous_document_rejected() {
    let records = fixtures()[0]["policy"]["sha256"].clone();

    let policy = json!({
        "pcrBank": "sha256",
        "pcrValues": records,
        "sha256": records,
    });

    assert!(calculate(&policy).is_err());
}

#[test]
fn incomplete_metadata_rejected() {
    let records = fixtures()[0]["policy"]["sha256"].clone();

    let policy = json!({
        "pcrValues": records,
    });

    assert!(calculate(&policy).is_err());
}

#[test]
fn unknown_record_field_rejected() {
    let mut policy = fixtures()[0]["policy"].clone();

    policy["sha256"][0]["unexpected"] = json!(true);

    assert!(calculate(&policy).is_err());
}

#[test]
fn alternative_order_is_significant() {
    let mut policy = fixtures()[1]["policy"].clone();

    let original = calculate(&policy).unwrap();

    let records = policy["sha256"].as_array_mut().unwrap();

    let record = records
        .iter_mut()
        .find(|record| record["values"].as_array().unwrap().len() > 1)
        .expect("Transition vector must contain alternatives");

    record["values"].as_array_mut().unwrap().reverse();

    assert_ne!(calculate(&policy).unwrap(), original);
}

#[test]
fn pcr_record_order_is_irrelevant() {
    let mut policy = fixtures()[1]["policy"].clone();

    let original = calculate(&policy).unwrap();

    policy["sha256"].as_array_mut().unwrap().reverse();

    assert_eq!(calculate(&policy).unwrap(), original);
}

#[test]
fn duplicate_json_key_rejected() {
    let policy = br#"{"sha256":[],"sha256":[]}"#;

    assert!(calculate_nv(policy).is_err());
}
