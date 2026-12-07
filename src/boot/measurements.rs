use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PcrMeasurements {
    pub pcr4: String,
    pub pcr7: String,
    pub pcr9: String,
    pub pcr12: String,
}

pub(crate) fn validate_hex(value: &str, bytes: usize) -> Result<()> {
    ensure!(
        value.len() == bytes * 2
            && value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "Invalid hexadecimal encoding"
    );

    Ok(())
}

impl PcrMeasurements {
    pub fn validate(&self) -> Result<()> {
        for value in [&self.pcr4, &self.pcr7, &self.pcr9, &self.pcr12] {
            validate_hex(value, 32)?;
        }

        Ok(())
    }

    pub fn verify_exact(&self, expected: &Self) -> Result<()> {
        self.validate()?;
        expected.validate()?;

        for (pcr, actual, expected) in [
            (4, &self.pcr4, &expected.pcr4),
            (7, &self.pcr7, &expected.pcr7),
            (9, &self.pcr9, &expected.pcr9),
            (12, &self.pcr12, &expected.pcr12),
        ] {
            ensure!(actual == expected, "PCR {pcr} mismatch");
        }

        Ok(())
    }
}
