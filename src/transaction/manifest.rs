use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

pub const MANIFEST_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("Unsupported manifest version")]
    UnsupportedVersion,

    #[error("Invalid artifact name: {0}")]
    InvalidName(String),

    #[error("Duplicate artifact: {0}")]
    DuplicateArtifact(String),

    #[error("Missing artifact: {0}")]
    MissingArtifact(String),

    #[error("Unexpected artifact: {0}")]
    UnexpectedArtifact(String),

    #[error("Artifact size mismatch: {0}")]
    SizeMismatch(String),

    #[error("Artifact digest mismatch: {0}")]
    DigestMismatch(String),

    #[error("Invalid digest encoding: {0}")]
    InvalidDigest(String),

    #[error("Empty artifact manifest")]
    EmptyManifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub artifacts: Vec<Artifact>,
}

fn validate_name(name: &str) -> Result<(), ManifestError> {
    let valid = !name.is_empty()
        && name.len() <= 240
        && name.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        });

    if !valid {
        return Err(ManifestError::InvalidName(name.into()));
    }

    Ok(())
}

impl Artifact {
    pub fn from_bytes(name: &str, data: &[u8]) -> Result<Self, ManifestError> {
        validate_name(name)?;

        Ok(Self {
            name: name.into(),
            size: data.len() as u64,
            sha256: hex::encode(Sha256::digest(data)),
        })
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        validate_name(&self.name)?;

        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(ManifestError::InvalidDigest(self.name.clone()));
        }

        Ok(())
    }

    pub fn verify(&self, data: &[u8]) -> Result<(), ManifestError> {
        self.validate()?;

        if self.size != data.len() as u64 {
            return Err(ManifestError::SizeMismatch(self.name.clone()));
        }

        if self.sha256 != hex::encode(Sha256::digest(data)) {
            return Err(ManifestError::DigestMismatch(self.name.clone()));
        }

        Ok(())
    }
}

impl Manifest {
    pub fn new(files: &BTreeMap<String, Vec<u8>>) -> Result<Self, ManifestError> {
        let artifacts = files
            .iter()
            .map(|(name, data)| Artifact::from_bytes(name, data))
            .collect::<Result<Vec<_>, _>>()?;

        let manifest = Self {
            schema_version: MANIFEST_VERSION,
            artifacts,
        };

        manifest.validate()?;

        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != MANIFEST_VERSION {
            return Err(ManifestError::UnsupportedVersion);
        }

        if self.artifacts.is_empty() {
            return Err(ManifestError::EmptyManifest);
        }

        let mut names = std::collections::BTreeSet::new();

        for artifact in &self.artifacts {
            artifact.validate()?;

            // FAT32 filenames are case-insensitive.
            if !names.insert(artifact.name.to_ascii_lowercase()) {
                return Err(ManifestError::DuplicateArtifact(artifact.name.clone()));
            }
        }

        Ok(())
    }

    pub fn verify(&self, files: &BTreeMap<String, Vec<u8>>) -> Result<(), ManifestError> {
        self.validate()?;

        for artifact in &self.artifacts {
            let data = files
                .get(&artifact.name)
                .ok_or_else(|| ManifestError::MissingArtifact(artifact.name.clone()))?;

            artifact.verify(data)?;
        }

        for name in files.keys() {
            if !self.artifacts.iter().any(|artifact| artifact.name == *name) {
                return Err(ManifestError::UnexpectedArtifact(name.clone()));
            }
        }

        Ok(())
    }
}
