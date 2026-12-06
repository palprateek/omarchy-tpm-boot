use omafaze_disk::transaction::manifest::{Artifact, Manifest, ManifestError};
use std::collections::BTreeMap;

fn files() -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        ("previous.json".into(), b"previous".to_vec()),
        ("candidate.json".into(), b"candidate".to_vec()),
        (
            "components/710-kernel-cmdline.pcrlock".into(),
            b"component".to_vec(),
        ),
        ("boot/initramfs.img".into(), b"initramfs".to_vec()),
    ])
}

#[test]
fn valid_manifest_verified() {
    let files = files();
    let manifest = Manifest::new(&files).unwrap();

    assert!(manifest.verify(&files).is_ok());
}

#[test]
fn modified_artifact_rejected() {
    let mut files = files();
    let manifest = Manifest::new(&files).unwrap();

    files.get_mut("candidate.json").unwrap()[0] ^= 1;

    assert!(matches!(
        manifest.verify(&files),
        Err(ManifestError::DigestMismatch(_))
    ));
}

#[test]
fn truncated_artifact_rejected() {
    let mut files = files();
    let manifest = Manifest::new(&files).unwrap();

    files.get_mut("candidate.json").unwrap().pop();

    assert!(matches!(
        manifest.verify(&files),
        Err(ManifestError::SizeMismatch(_))
    ));
}

#[test]
fn missing_artifact_rejected() {
    let mut files = files();
    let manifest = Manifest::new(&files).unwrap();

    files.remove("candidate.json");

    assert!(matches!(
        manifest.verify(&files),
        Err(ManifestError::MissingArtifact(_))
    ));
}

#[test]
fn unexpected_artifact_rejected() {
    let mut files = files();
    let manifest = Manifest::new(&files).unwrap();

    files.insert("unexpected.json".into(), vec![1]);

    assert!(matches!(
        manifest.verify(&files),
        Err(ManifestError::UnexpectedArtifact(_))
    ));
}

#[test]
fn duplicate_artifact_rejected() {
    let mut manifest = Manifest::new(&files()).unwrap();

    manifest.artifacts.push(manifest.artifacts[0].clone());

    assert!(matches!(
        manifest.validate(),
        Err(ManifestError::DuplicateArtifact(_))
    ));
}

#[test]
fn case_insensitive_collision_rejected() {
    let mut files = files();

    files.insert("CANDIDATE.JSON".into(), vec![1]);

    assert!(matches!(
        Manifest::new(&files),
        Err(ManifestError::DuplicateArtifact(_))
    ));
}

#[test]
fn unsafe_artifact_names_rejected() {
    for name in [
        "",
        "../candidate.json",
        "/etc/shadow",
        "components/../../candidate.json",
        "components//file",
        "./candidate.json",
        "components/.",
        "components/..",
        "components/",
        "components\\file",
        "file:stream",
        "file\nname",
        ".hidden",
    ] {
        assert!(
            Artifact::from_bytes(name, b"data").is_err(),
            "Accepted unsafe name: {name:?}"
        );
    }
}

#[test]
fn malformed_digest_rejected() {
    let mut manifest = Manifest::new(&files()).unwrap();

    manifest.artifacts[0].sha256 = "abcd".into();

    assert!(matches!(
        manifest.validate(),
        Err(ManifestError::InvalidDigest(_))
    ));
}

#[test]
fn unsupported_version_rejected() {
    let mut manifest = Manifest::new(&files()).unwrap();

    manifest.schema_version = 999;

    assert!(matches!(
        manifest.validate(),
        Err(ManifestError::UnsupportedVersion)
    ));
}

#[test]
fn empty_manifest_rejected() {
    assert!(matches!(
        Manifest::new(&BTreeMap::new()),
        Err(ManifestError::EmptyManifest)
    ));
}

#[test]
fn deterministic_manifest_generation() {
    let files = files();
    let expected = Manifest::new(&files).unwrap();

    for _ in 0..100 {
        assert_eq!(Manifest::new(&files).unwrap(), expected);
    }
}

#[test]
fn manifest_serialization_roundtrip() {
    let files = files();
    let manifest = Manifest::new(&files).unwrap();

    let encoded = serde_json::to_vec(&manifest).unwrap();

    let decoded: Manifest = serde_json::from_slice(&encoded).unwrap();

    assert_eq!(manifest, decoded);
    assert!(decoded.verify(&files).is_ok());
}

#[test]
fn unknown_manifest_fields_rejected() {
    let manifest = Manifest::new(&files()).unwrap();

    let mut value = serde_json::to_value(manifest).unwrap();

    value["unexpected"] = serde_json::json!(true);

    assert!(serde_json::from_value::<Manifest>(value).is_err());
}

#[test]
fn known_sha256_vector() {
    let artifact = Artifact::from_bytes("test.bin", b"abc").unwrap();

    assert_eq!(
        artifact.sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    assert_eq!(artifact.size, 3);
}
