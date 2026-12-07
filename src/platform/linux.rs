use crate::boot::evidence::validate_boot_id;
use anyhow::{Context, Result};
use std::fs;

const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

pub fn current_boot_id() -> Result<String> {
    let raw = fs::read_to_string(BOOT_ID_PATH).context("Reading kernel boot identifier")?;

    parse_kernel_boot_id(&raw)
}

fn parse_kernel_boot_id(raw: &str) -> Result<String> {
    let value = raw.strip_suffix('\n').unwrap_or(raw);

    validate_boot_id(value)?;

    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "12345678-1234-4321-8765-123456789abc";

    #[test]
    fn valid_kernel_boot_id() {
        assert_eq!(parse_kernel_boot_id(VALID).unwrap(), VALID);
    }

    #[test]
    fn trailing_newline_accepted() {
        assert_eq!(parse_kernel_boot_id(&format!("{VALID}\n")).unwrap(), VALID);
    }

    #[test]
    fn malformed_kernel_boot_id_rejected() {
        assert!(parse_kernel_boot_id("invalid").is_err());
    }

    #[test]
    fn whitespace_injection_rejected() {
        for raw in [
            format!(" {VALID}"),
            format!("{VALID} "),
            format!("{VALID}\n\n"),
            format!("{VALID}\r\n"),
        ] {
            assert!(parse_kernel_boot_id(&raw).is_err());
        }
    }

    #[test]
    fn live_kernel_boot_id_is_valid() {
        let id = current_boot_id().unwrap();
        validate_boot_id(&id).unwrap();
    }

    #[test]
    fn live_boot_id_is_stable() {
        assert_eq!(current_boot_id().unwrap(), current_boot_id().unwrap());
    }
}
