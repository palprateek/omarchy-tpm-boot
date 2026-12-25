//! Versioned, monotonically-gated firmware identity policy.
//!
//! Replaces hardcoded `TTCN19WW` BIOS pins so a verified Lenovo `83UR`
//! firmware upgrade can be promoted without recompiling Rust, while
//! keeping DMI vendor/product/BIOS-vendor checks and downgrade protection
//! strictly fail-closed.

use anyhow::{Context, Result, ensure};
use rustix::fs::{Mode, OFlags, fstat, open};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub const DEFAULT_POLICY_PATH: &str = "/etc/omafaze-disk/firmware-policy.json";
pub const DEFAULT_DMI_DIR: &str = "/sys/class/dmi/id";
pub const POLICY_SCHEMA_VERSION: u32 = 1;
pub const BASELINE_SYS_VENDOR: &str = "LENOVO";
pub const BASELINE_PRODUCT_TOKENS: [&str; 2] = ["83UR", "IdeaPad"];
pub const BASELINE_BIOS_VENDORS: [&str; 2] = ["LENOVO", "Insyde"];
pub const BASELINE_BIOS_PREFIX: &str = "TTCN";
pub const BASELINE_BIOS_SUFFIX: &str = "WW";
pub const BASELINE_MIN_BIOS_VERSION: &str = "TTCN19WW";
pub const BASELINE_MIN_BIOS_NUM: u32 = 19;
pub const POLICY_MAX_BYTES: usize = 16 * 1024;
pub const POLICY_MAX_PROMOTIONS: u32 = 1000;
pub const POLICY_MAX_ALLOWED_VERSIONS: usize = 8;
pub const POLICY_PROMOTE_MIN_INTERVAL_SECS: u64 = 24 * 60 * 60;
const MAX_DMI_FIELD_BYTES: usize = 256;
const MAX_TPM_VERSION_LEN: usize = 64;

pub const ALLOWED_PROMOTION_SOURCES: [&str; 3] =
    ["initial-baseline", "fwupd-snapshot", "operator-confirmed"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DmiIdentity {
    pub sys_vendor: String,
    pub product_name: String,
    pub bios_vendor: String,
    pub bios_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirmwarePolicy {
    pub schema_version: u32,
    pub sys_vendor: String,
    pub product_tokens: Vec<String>,
    pub bios_vendors: Vec<String>,
    pub bios_version_prefix: String,
    pub bios_version_suffix: String,
    pub min_bios_version: String,
    pub allowed_bios_versions: Vec<String>,
    pub promotion_count: u32,
    pub last_promoted_epoch_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_bios_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tpm_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_dbx_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_promotion_source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum DmiVerdict {
    Allowed,
    NewerPendingPromotion {
        current_version: String,
        current_num: u32,
        min_version: String,
        min_num: u32,
    },
    Downgrade {
        current_version: String,
        current_num: u32,
        min_version: String,
        min_num: u32,
    },
    UnlistedVersion {
        current_version: String,
    },
    InvalidBiosVersion {
        current_version: String,
    },
    DmiMismatch {
        reason: String,
    },
}

impl DmiVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCheckReport {
    pub policy_source: String,
    pub policy_path: String,
    pub min_bios_version: String,
    pub allowed_bios_versions: Vec<String>,
    pub promotion_count: u32,
    pub dmi: DmiIdentity,
    pub trusted: bool,
    #[serde(flatten)]
    pub verdict: DmiVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionResult {
    pub policy_path: String,
    pub previous_min_bios_version: String,
    pub new_bios_version: String,
    pub promotion_count: u32,
    pub last_promoted_epoch_secs: u64,
    pub source: String,
    pub min_interval_hours: u64,
}

/// Strictly parse an Insyde Lenovo BIOS version matching `<prefix><digits><suffix>`
/// (2 to 4 ASCII digits, non-zero, no whitespace or trailing characters).
pub fn parse_insyde_bios_version(version: &str, prefix: &str, suffix: &str) -> Option<u32> {
    if !version.is_ascii() || prefix.is_empty() || suffix.is_empty() {
        return None;
    }
    let body = version.strip_prefix(prefix)?.strip_suffix(suffix)?;
    if !(2..=4).contains(&body.len()) || !body.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num: u32 = body.parse().ok()?;
    if num == 0 {
        return None;
    }
    Some(num)
}

fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_tpm_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TPM_VERSION_LEN
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"'))
}

impl FirmwarePolicy {
    /// Conservative Gate 7 baseline: exact Lenovo 83UR / TTCN19WW.
    pub fn default_lenovo_83ur() -> Self {
        Self {
            schema_version: POLICY_SCHEMA_VERSION,
            sys_vendor: BASELINE_SYS_VENDOR.to_owned(),
            product_tokens: BASELINE_PRODUCT_TOKENS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            bios_vendors: BASELINE_BIOS_VENDORS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            bios_version_prefix: BASELINE_BIOS_PREFIX.to_owned(),
            bios_version_suffix: BASELINE_BIOS_SUFFIX.to_owned(),
            min_bios_version: BASELINE_MIN_BIOS_VERSION.to_owned(),
            allowed_bios_versions: vec![BASELINE_MIN_BIOS_VERSION.to_owned()],
            promotion_count: 0,
            last_promoted_epoch_secs: 0,
            previous_bios_version: None,
            last_tpm_version: None,
            last_dbx_sha256: None,
            last_promotion_source: Some("initial-baseline".to_owned()),
        }
    }

    /// Enforce platform-family pinning and monotonic floor invariants.
    /// A policy file can never widen `sys_vendor`, product tokens, BIOS
    /// vendors, prefix/suffix, or lower `min_bios_version` below TTCN19WW.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == POLICY_SCHEMA_VERSION,
            "Unsupported firmware policy schema_version {}",
            self.schema_version
        );
        ensure!(
            self.sys_vendor == BASELINE_SYS_VENDOR,
            "Firmware policy sys_vendor must remain {BASELINE_SYS_VENDOR}"
        );
        ensure!(
            !self.product_tokens.is_empty(),
            "Firmware policy product_tokens must be non-empty"
        );
        let mut seen_products = BTreeSet::new();
        for tok in &self.product_tokens {
            ensure!(
                BASELINE_PRODUCT_TOKENS.contains(&tok.as_str()),
                "Firmware policy contains disallowed product token: {tok}"
            );
            ensure!(
                seen_products.insert(tok.as_str()),
                "Firmware policy contains duplicate product token: {tok}"
            );
        }
        ensure!(
            !self.bios_vendors.is_empty(),
            "Firmware policy bios_vendors must be non-empty"
        );
        let mut seen_vendors = BTreeSet::new();
        for v in &self.bios_vendors {
            ensure!(
                BASELINE_BIOS_VENDORS.contains(&v.as_str()),
                "Firmware policy contains disallowed bios_vendor: {v}"
            );
            ensure!(
                seen_vendors.insert(v.as_str()),
                "Firmware policy contains duplicate bios_vendor: {v}"
            );
        }
        ensure!(
            self.bios_version_prefix == BASELINE_BIOS_PREFIX
                && self.bios_version_suffix == BASELINE_BIOS_SUFFIX,
            "Firmware policy BIOS version format must remain {BASELINE_BIOS_PREFIX}<digits>{BASELINE_BIOS_SUFFIX}"
        );
        let min_num = parse_insyde_bios_version(
            &self.min_bios_version,
            &self.bios_version_prefix,
            &self.bios_version_suffix,
        )
        .with_context(|| {
            format!(
                "Invalid firmware policy min_bios_version: {}",
                self.min_bios_version
            )
        })?;
        ensure!(
            min_num >= BASELINE_MIN_BIOS_NUM,
            "Firmware policy min_bios_version {} is below baseline {BASELINE_MIN_BIOS_VERSION}",
            self.min_bios_version
        );
        ensure!(
            !self.allowed_bios_versions.is_empty()
                && self.allowed_bios_versions.len() <= POLICY_MAX_ALLOWED_VERSIONS,
            "Firmware policy allowed_bios_versions count out of bounds"
        );
        let mut seen_versions = BTreeSet::new();
        for ver in &self.allowed_bios_versions {
            let num = parse_insyde_bios_version(
                ver,
                &self.bios_version_prefix,
                &self.bios_version_suffix,
            )
            .with_context(|| format!("Invalid allowed_bios_versions entry: {ver}"))?;
            ensure!(
                num >= min_num,
                "Allowed BIOS version {ver} is below min_bios_version {}",
                self.min_bios_version
            );
            ensure!(
                seen_versions.insert(ver.as_str()),
                "Duplicate allowed_bios_versions entry: {ver}"
            );
        }
        ensure!(
            self.promotion_count <= POLICY_MAX_PROMOTIONS,
            "Firmware policy promotion_count exceeds ceiling {POLICY_MAX_PROMOTIONS}"
        );
        ensure!(
            (self.promotion_count == 0) == (self.last_promoted_epoch_secs == 0),
            "Firmware policy promotion_count and last_promoted_epoch_secs disagree"
        );
        if let Some(prev) = &self.previous_bios_version {
            let prev_num = parse_insyde_bios_version(
                prev,
                &self.bios_version_prefix,
                &self.bios_version_suffix,
            )
            .with_context(|| format!("Invalid previous_bios_version: {prev}"))?;
            ensure!(
                prev_num < min_num,
                "previous_bios_version {prev} must be strictly below min_bios_version {}",
                self.min_bios_version
            );
        }
        if let Some(tpm_ver) = &self.last_tpm_version {
            ensure!(
                valid_tpm_version(tpm_ver),
                "Invalid last_tpm_version in firmware policy"
            );
        }
        if let Some(dbx_sha) = &self.last_dbx_sha256 {
            ensure!(
                is_lower_sha256_hex(dbx_sha),
                "Invalid last_dbx_sha256 in firmware policy"
            );
        }
        if let Some(src) = &self.last_promotion_source {
            ensure!(
                ALLOWED_PROMOTION_SOURCES.contains(&src.as_str()),
                "Invalid last_promotion_source in firmware policy: {src}"
            );
        }
        Ok(())
    }

    /// Evaluate a live DMI identity against this validated policy.
    pub fn evaluate_dmi(&self, dmi: &DmiIdentity) -> DmiVerdict {
        let vendor = dmi.sys_vendor.trim();
        let product = dmi.product_name.trim();
        let bios_vendor = dmi.bios_vendor.trim();
        let bios_version = dmi.bios_version.trim();

        if vendor != self.sys_vendor {
            return DmiVerdict::DmiMismatch {
                reason: format!(
                    "sys_vendor mismatch: expected {}, got {vendor}",
                    self.sys_vendor
                ),
            };
        }
        if !self.product_tokens.iter().any(|tok| product.contains(tok)) {
            return DmiVerdict::DmiMismatch {
                reason: format!("product_name mismatch: got {product}"),
            };
        }
        if !self.bios_vendors.iter().any(|v| bios_vendor.contains(v)) {
            return DmiVerdict::DmiMismatch {
                reason: format!("bios_vendor mismatch: got {bios_vendor}"),
            };
        }
        let Some(min_num) = parse_insyde_bios_version(
            &self.min_bios_version,
            &self.bios_version_prefix,
            &self.bios_version_suffix,
        ) else {
            return DmiVerdict::InvalidBiosVersion {
                current_version: bios_version.to_owned(),
            };
        };
        let Some(current_num) = parse_insyde_bios_version(
            bios_version,
            &self.bios_version_prefix,
            &self.bios_version_suffix,
        ) else {
            return DmiVerdict::InvalidBiosVersion {
                current_version: bios_version.to_owned(),
            };
        };
        if current_num < min_num {
            return DmiVerdict::Downgrade {
                current_version: bios_version.to_owned(),
                current_num,
                min_version: self.min_bios_version.clone(),
                min_num,
            };
        }
        if self.allowed_bios_versions.iter().any(|v| v == bios_version) {
            return DmiVerdict::Allowed;
        }
        let max_allowed_num = self
            .allowed_bios_versions
            .iter()
            .filter_map(|v| {
                parse_insyde_bios_version(v, &self.bios_version_prefix, &self.bios_version_suffix)
            })
            .max()
            .unwrap_or(min_num);
        if current_num > max_allowed_num {
            DmiVerdict::NewerPendingPromotion {
                current_version: bios_version.to_owned(),
                current_num,
                min_version: self.min_bios_version.clone(),
                min_num,
            }
        } else {
            DmiVerdict::UnlistedVersion {
                current_version: bios_version.to_owned(),
            }
        }
    }
}

/// Promote a policy monotonically to a newly booted, verified Lenovo `83UR`
/// BIOS version. Always refuses DMI mismatches, downgrades, equal/unlisted
/// versions, backwards clocks, cooldown violations, and invalid metadata.
#[allow(clippy::too_many_arguments)]
pub fn promote_policy(
    current: &FirmwarePolicy,
    dmi: &DmiIdentity,
    new_version: &str,
    now_epoch_secs: u64,
    source: &str,
    min_interval_secs: u64,
    dbx_sha256: Option<String>,
    tpm_version: Option<String>,
) -> Result<FirmwarePolicy> {
    current.validate()?;
    ensure!(
        source == "fwupd-snapshot" || source == "operator-confirmed",
        "Promotion source must be fwupd-snapshot or operator-confirmed"
    );
    ensure!(
        dmi.bios_version.trim() == new_version,
        "Live DMI bios_version ({}) does not match requested promotion target ({new_version})",
        dmi.bios_version.trim()
    );
    let verdict = current.evaluate_dmi(dmi);
    match verdict {
        DmiVerdict::NewerPendingPromotion { .. } => {}
        DmiVerdict::Allowed => {
            anyhow::bail!("BIOS version {new_version} is already allowed by firmware policy")
        }
        DmiVerdict::Downgrade {
            current_version,
            min_version,
            ..
        } => {
            anyhow::bail!("Refusing BIOS downgrade from floor {min_version} to {current_version}")
        }
        DmiVerdict::DmiMismatch { reason } => {
            anyhow::bail!("Refusing firmware policy promotion on DMI mismatch: {reason}")
        }
        DmiVerdict::InvalidBiosVersion { current_version } => {
            anyhow::bail!(
                "Refusing firmware policy promotion for invalid BIOS version: {current_version}"
            )
        }
        DmiVerdict::UnlistedVersion { current_version } => {
            anyhow::bail!(
                "Refusing non-monotonic firmware policy promotion for unlisted BIOS version: {current_version}"
            )
        }
    }
    ensure!(
        now_epoch_secs > 0,
        "System clock returned epoch 0; refusing"
    );
    ensure!(
        current.promotion_count < POLICY_MAX_PROMOTIONS,
        "Firmware policy promotion ceiling {POLICY_MAX_PROMOTIONS} reached; refusing"
    );
    if current.promotion_count > 0 {
        ensure!(
            now_epoch_secs >= current.last_promoted_epoch_secs,
            "System clock moved backwards relative to last firmware promotion ({now_epoch_secs} < {})",
            current.last_promoted_epoch_secs
        );
        let elapsed = now_epoch_secs - current.last_promoted_epoch_secs;
        ensure!(
            elapsed >= min_interval_secs,
            "Firmware policy promotion cooldown active ({elapsed}s elapsed, need {min_interval_secs}s)"
        );
    }
    let next_dbx = match dbx_sha256 {
        Some(sha) => {
            ensure!(is_lower_sha256_hex(&sha), "Invalid dbx SHA-256 digest");
            Some(sha)
        }
        None => current.last_dbx_sha256.clone(),
    };
    let next_tpm = match tpm_version {
        Some(ver) => {
            ensure!(
                valid_tpm_version(&ver),
                "Invalid TPM firmware version string"
            );
            Some(ver)
        }
        None => current.last_tpm_version.clone(),
    };
    let next = FirmwarePolicy {
        schema_version: POLICY_SCHEMA_VERSION,
        sys_vendor: current.sys_vendor.clone(),
        product_tokens: current.product_tokens.clone(),
        bios_vendors: current.bios_vendors.clone(),
        bios_version_prefix: current.bios_version_prefix.clone(),
        bios_version_suffix: current.bios_version_suffix.clone(),
        min_bios_version: new_version.to_owned(),
        // Replace allowed set with only the new floor so downgrade back
        // to the superseded BIOS version is refused immediately.
        allowed_bios_versions: vec![new_version.to_owned()],
        promotion_count: current.promotion_count + 1,
        last_promoted_epoch_secs: now_epoch_secs,
        previous_bios_version: Some(current.min_bios_version.clone()),
        last_tpm_version: next_tpm,
        last_dbx_sha256: next_dbx,
        last_promotion_source: Some(source.to_owned()),
    };
    next.validate()?;
    Ok(next)
}

fn check_owner_and_mode(meta: &std::fs::Metadata, label: &str) -> Result<()> {
    ensure!(
        meta.uid() == 0 && (meta.mode() & 0o022) == 0,
        "Unsafe ownership or permissions on {label} (uid={}, mode={:#o}); refusing",
        meta.uid(),
        meta.mode() & 0o777
    );
    Ok(())
}

/// Load and validate `firmware-policy.json`. Absence (`ENOENT`) returns
/// `(default_lenovo_83ur(), "default")`; symlinks, oversized files, unsafe
/// permissions (when `require_root_owner` is true), or invalid policies
/// fail closed with an error.
pub fn load_policy(
    path: &Path,
    require_root_owner: bool,
) -> Result<(FirmwarePolicy, &'static str)> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("Firmware policy path missing parent directory")?;
    if require_root_owner {
        match open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(dir_fd) => {
                let dir_meta = std::fs::File::from(dir_fd).metadata()?;
                check_owner_and_mode(&dir_meta, &parent.display().to_string())?;
            }
            Err(rustix::io::Errno::NOENT) => {
                return Ok((FirmwarePolicy::default_lenovo_83ur(), "default"));
            }
            Err(err) => {
                return Err(anyhow::Error::from(err).context(format!(
                    "Cannot open firmware policy directory {}",
                    parent.display()
                )));
            }
        }
    }
    let fd = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => {
            return Ok((FirmwarePolicy::default_lenovo_83ur(), "default"));
        }
        Err(err) => {
            return Err(anyhow::Error::from(err)
                .context(format!("Cannot open firmware policy {}", path.display())));
        }
    };
    let stat = fstat(&fd)?;
    let mut file = std::fs::File::from(fd);
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && stat.st_size >= 0 && (stat.st_size as usize) <= POLICY_MAX_BYTES,
        "Firmware policy {} must be a regular file <= {POLICY_MAX_BYTES} bytes",
        path.display()
    );
    if require_root_owner {
        check_owner_and_mode(&meta, &path.display().to_string())?;
    }
    let mut raw = Vec::new();
    (&mut file)
        .take((POLICY_MAX_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    ensure!(
        raw.len() <= POLICY_MAX_BYTES,
        "Firmware policy {} exceeded size bound",
        path.display()
    );
    let policy: FirmwarePolicy = serde_json::from_slice(&raw)
        .with_context(|| format!("Invalid firmware policy JSON: {}", path.display()))?;
    policy.validate()?;
    Ok((policy, "file"))
}

fn read_dmi_field(dmi_dir: &Path, name: &str) -> Result<String> {
    let path = dmi_dir.join(name);
    let fd = open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("Cannot open DMI field {}", path.display()))?;
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take((MAX_DMI_FIELD_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    ensure!(
        buf.len() <= MAX_DMI_FIELD_BYTES,
        "DMI field {} exceeded bound",
        path.display()
    );
    Ok(String::from_utf8(buf)
        .with_context(|| format!("Non-UTF-8 DMI field {}", path.display()))?
        .trim()
        .to_owned())
}

pub fn load_live_dmi(dmi_dir: &Path) -> Result<DmiIdentity> {
    Ok(DmiIdentity {
        sys_vendor: read_dmi_field(dmi_dir, "sys_vendor")?,
        product_name: read_dmi_field(dmi_dir, "product_name")?,
        bios_vendor: read_dmi_field(dmi_dir, "bios_vendor")?,
        bios_version: read_dmi_field(dmi_dir, "bios_version")?,
    })
}

pub fn check_firmware_policy(
    policy_path: &Path,
    dmi_dir: &Path,
    require_root_owner: bool,
) -> Result<PolicyCheckReport> {
    let (policy, source) = load_policy(policy_path, require_root_owner)?;
    let dmi = load_live_dmi(dmi_dir)?;
    let verdict = policy.evaluate_dmi(&dmi);
    let trusted = verdict.is_allowed();
    Ok(PolicyCheckReport {
        policy_source: source.to_owned(),
        policy_path: policy_path.display().to_string(),
        min_bios_version: policy.min_bios_version,
        allowed_bios_versions: policy.allowed_bios_versions,
        promotion_count: policy.promotion_count,
        dmi,
        trusted,
        verdict,
    })
}

pub fn is_dmi_trusted_with(policy_path: &Path, dmi_dir: &Path, require_root_owner: bool) -> bool {
    check_firmware_policy(policy_path, dmi_dir, require_root_owner)
        .is_ok_and(|report| report.trusted)
}

/// Authoritative runtime check used by `issuer.rs` and `tuple_repository.rs`.
/// Always fails closed on missing DMI, invalid policy, symlinks, unsafe
/// permissions, DMI mismatches, downgrades, or unpromoted newer versions.
pub fn is_live_insyde_dmi_trusted() -> bool {
    is_dmi_trusted_with(
        Path::new(DEFAULT_POLICY_PATH),
        Path::new(DEFAULT_DMI_DIR),
        true,
    )
}

/// Atomically write a validated policy file with mode `0644` (root-writable
/// only, world-readable so unprivileged `status` can inspect it).
pub fn write_policy_atomic(path: &Path, policy: &FirmwarePolicy) -> Result<()> {
    use std::io::Write;
    policy.validate()?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("Firmware policy path missing parent directory")?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("Invalid firmware policy filename")?;
    let dir_fd = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("Cannot open firmware policy directory {}", parent.display()))?;
    let tmp_name = format!(".{file_name}.tmp.{}", std::process::id());
    let tmp_path: PathBuf = parent.join(&tmp_name);
    let bytes = serde_json::to_vec_pretty(policy)?;
    let mut payload = bytes;
    payload.push(b'\n');

    let write_res = (|| -> Result<()> {
        let fd = open(
            &tmp_path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )?;
        let mut file = std::fs::File::from(fd);
        file.write_all(&payload)?;
        file.sync_all()?;
        drop(file);
        rustix::fs::renameat(&dir_fd, &tmp_name, &dir_fd, file_name)?;
        std::fs::File::from(dir_fd).sync_all()?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Promote the live firmware policy file on disk using the real DMI directory.
#[allow(clippy::too_many_arguments)]
pub fn promote_firmware_policy_on_disk(
    policy_path: &Path,
    dmi_dir: &Path,
    new_version: &str,
    now_epoch_secs: u64,
    source: &str,
    min_interval_secs: u64,
    dbx_sha256: Option<String>,
    tpm_version: Option<String>,
    require_root_owner: bool,
) -> Result<PromotionResult> {
    let (current, _) = load_policy(policy_path, require_root_owner)?;
    let dmi = load_live_dmi(dmi_dir)?;
    let prev_min = current.min_bios_version.clone();
    let next = promote_policy(
        &current,
        &dmi,
        new_version,
        now_epoch_secs,
        source,
        min_interval_secs,
        dbx_sha256,
        tpm_version,
    )?;
    write_policy_atomic(policy_path, &next)?;
    Ok(PromotionResult {
        policy_path: policy_path.display().to_string(),
        previous_min_bios_version: prev_min,
        new_bios_version: next.min_bios_version,
        promotion_count: next.promotion_count,
        last_promoted_epoch_secs: next.last_promoted_epoch_secs,
        source: source.to_owned(),
        min_interval_hours: min_interval_secs / 3600,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lenovo_dmi(bios_version: &str) -> DmiIdentity {
        DmiIdentity {
            sys_vendor: "LENOVO".to_owned(),
            product_name: "83UR".to_owned(),
            bios_vendor: "LENOVO".to_owned(),
            bios_version: bios_version.to_owned(),
        }
    }

    fn write_dmi(dir: &Path, dmi: &DmiIdentity) {
        std::fs::write(dir.join("sys_vendor"), format!("{}\n", dmi.sys_vendor)).unwrap();
        std::fs::write(dir.join("product_name"), format!("{}\n", dmi.product_name)).unwrap();
        std::fs::write(dir.join("bios_vendor"), format!("{}\n", dmi.bios_vendor)).unwrap();
        std::fs::write(dir.join("bios_version"), format!("{}\n", dmi.bios_version)).unwrap();
    }

    #[test]
    fn parses_lenovo_insyde_versions_numerically() {
        assert_eq!(
            parse_insyde_bios_version("TTCN19WW", "TTCN", "WW"),
            Some(19)
        );
        assert_eq!(
            parse_insyde_bios_version("TTCN20WW", "TTCN", "WW"),
            Some(20)
        );
        assert_eq!(
            parse_insyde_bios_version("TTCN99WW", "TTCN", "WW"),
            Some(99)
        );
        assert_eq!(
            parse_insyde_bios_version("TTCN100WW", "TTCN", "WW"),
            Some(100)
        );
        // Reject malformed, trailing, lowercase, zero, or wrong prefix/suffix.
        for bad in [
            "",
            "TTCN0WW",
            "TTCN00WW",
            "TTCN19WW\n",
            " TTCN19WW",
            "ttcn19ww",
            "TTCN19WX",
            "ABCD19WW",
            "TTCN19WW-beta",
            "TTCN12345WW",
        ] {
            assert_eq!(
                parse_insyde_bios_version(bad, "TTCN", "WW"),
                None,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn default_policy_matches_gate7_and_classifies_upgrades_and_downgrades() {
        let policy = FirmwarePolicy::default_lenovo_83ur();
        policy.validate().unwrap();
        assert_eq!(
            policy.evaluate_dmi(&lenovo_dmi("TTCN19WW")),
            DmiVerdict::Allowed
        );
        assert_eq!(
            policy.evaluate_dmi(&DmiIdentity {
                product_name: "IdeaPad Slim 3 15IPH11".to_owned(),
                bios_vendor: "Insyde".to_owned(),
                ..lenovo_dmi("TTCN19WW")
            }),
            DmiVerdict::Allowed
        );
        assert!(matches!(
            policy.evaluate_dmi(&lenovo_dmi("TTCN20WW")),
            DmiVerdict::NewerPendingPromotion {
                current_num: 20,
                min_num: 19,
                ..
            }
        ));
        assert!(matches!(
            policy.evaluate_dmi(&lenovo_dmi("TTCN18WW")),
            DmiVerdict::Downgrade {
                current_num: 18,
                min_num: 19,
                ..
            }
        ));
        assert!(matches!(
            policy.evaluate_dmi(&lenovo_dmi("TTCN19WW-mod")),
            DmiVerdict::InvalidBiosVersion { .. }
        ));
        assert!(matches!(
            policy.evaluate_dmi(&DmiIdentity {
                sys_vendor: "DELL".to_owned(),
                ..lenovo_dmi("TTCN19WW")
            }),
            DmiVerdict::DmiMismatch { .. }
        ));
        assert!(matches!(
            policy.evaluate_dmi(&DmiIdentity {
                product_name: "ThinkPad X1".to_owned(),
                ..lenovo_dmi("TTCN19WW")
            }),
            DmiVerdict::DmiMismatch { .. }
        ));
        assert!(matches!(
            policy.evaluate_dmi(&DmiIdentity {
                bios_vendor: "AMI".to_owned(),
                ..lenovo_dmi("TTCN19WW")
            }),
            DmiVerdict::DmiMismatch { .. }
        ));
    }

    #[test]
    fn promotion_is_monotonic_rate_limited_and_blocks_downgrades() {
        let t0 = 1_800_000_000u64;
        let p0 = FirmwarePolicy::default_lenovo_83ur();
        let d20 = lenovo_dmi("TTCN20WW");

        // Promote TTCN19WW -> TTCN20WW.
        let p1 = promote_policy(
            &p0,
            &d20,
            "TTCN20WW",
            t0,
            "fwupd-snapshot",
            POLICY_PROMOTE_MIN_INTERVAL_SECS,
            Some("ab".repeat(32)),
            Some("700.21.2.1380".to_owned()),
        )
        .unwrap();
        assert_eq!(p1.min_bios_version, "TTCN20WW");
        assert_eq!(p1.allowed_bios_versions, vec!["TTCN20WW"]);
        assert_eq!(p1.previous_bios_version.as_deref(), Some("TTCN19WW"));
        assert_eq!(p1.promotion_count, 1);
        assert_eq!(p1.evaluate_dmi(&d20), DmiVerdict::Allowed);
        // Old TTCN19WW is now refused as a downgrade!
        assert!(matches!(
            p1.evaluate_dmi(&lenovo_dmi("TTCN19WW")),
            DmiVerdict::Downgrade { .. }
        ));

        // Cooldown blocks TTCN21WW inside 24h.
        let d21 = lenovo_dmi("TTCN21WW");
        assert!(
            promote_policy(
                &p1,
                &d21,
                "TTCN21WW",
                t0 + POLICY_PROMOTE_MIN_INTERVAL_SECS - 1,
                "fwupd-snapshot",
                POLICY_PROMOTE_MIN_INTERVAL_SECS,
                None,
                None,
            )
            .is_err()
        );
        // Backwards clock blocked.
        assert!(
            promote_policy(
                &p1,
                &d21,
                "TTCN21WW",
                t0 - 1,
                "fwupd-snapshot",
                POLICY_PROMOTE_MIN_INTERVAL_SECS,
                None,
                None,
            )
            .is_err()
        );
        // Downgrade blocked even after cooldown.
        assert!(
            promote_policy(
                &p1,
                &lenovo_dmi("TTCN19WW"),
                "TTCN19WW",
                t0 + POLICY_PROMOTE_MIN_INTERVAL_SECS + 10,
                "operator-confirmed",
                POLICY_PROMOTE_MIN_INTERVAL_SECS,
                None,
                None,
            )
            .is_err()
        );
        // DMI mismatch blocked even after cooldown.
        assert!(
            promote_policy(
                &p1,
                &DmiIdentity {
                    sys_vendor: "QEMU".to_owned(),
                    ..d21.clone()
                },
                "TTCN21WW",
                t0 + POLICY_PROMOTE_MIN_INTERVAL_SECS + 10,
                "operator-confirmed",
                POLICY_PROMOTE_MIN_INTERVAL_SECS,
                None,
                None,
            )
            .is_err()
        );
        // Target must match live booted DMI bios_version.
        assert!(
            promote_policy(
                &p1,
                &d20,
                "TTCN21WW",
                t0 + POLICY_PROMOTE_MIN_INTERVAL_SECS + 10,
                "fwupd-snapshot",
                POLICY_PROMOTE_MIN_INTERVAL_SECS,
                None,
                None,
            )
            .is_err()
        );
        // Promotion after cooldown succeeds; numeric comparison handles TTCN100WW > TTCN99WW.
        let p2 = promote_policy(
            &p1,
            &lenovo_dmi("TTCN100WW"),
            "TTCN100WW",
            t0 + POLICY_PROMOTE_MIN_INTERVAL_SECS,
            "fwupd-snapshot",
            POLICY_PROMOTE_MIN_INTERVAL_SECS,
            None,
            None,
        )
        .unwrap();
        assert_eq!(p2.min_bios_version, "TTCN100WW");
        assert!(matches!(
            p2.evaluate_dmi(&lenovo_dmi("TTCN99WW")),
            DmiVerdict::Downgrade { .. }
        ));
    }

    #[test]
    fn policy_validation_blocks_widening_or_lowering_floor() {
        let mut bad = FirmwarePolicy::default_lenovo_83ur();
        bad.sys_vendor = "QEMU".to_owned();
        assert!(bad.validate().is_err());

        let mut bad = FirmwarePolicy::default_lenovo_83ur();
        bad.product_tokens.push("ThinkPad".to_owned());
        assert!(bad.validate().is_err());

        let mut bad = FirmwarePolicy::default_lenovo_83ur();
        bad.min_bios_version = "TTCN18WW".to_owned();
        bad.allowed_bios_versions = vec!["TTCN18WW".to_owned()];
        assert!(bad.validate().is_err());

        let mut bad = FirmwarePolicy::default_lenovo_83ur();
        bad.allowed_bios_versions = vec!["TTCN19WW".to_owned(), "TTCN19WW".to_owned()];
        assert!(bad.validate().is_err());
    }

    #[test]
    fn load_and_write_policy_rejects_symlinks_and_corrupt_files() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("firmware-policy.json");
        let dmi_dir = dir.path().join("dmi");
        std::fs::create_dir(&dmi_dir).unwrap();
        write_dmi(&dmi_dir, &lenovo_dmi("TTCN19WW"));

        // Missing policy falls back to default TTCN19WW.
        assert!(is_dmi_trusted_with(&policy_path, &dmi_dir, false));
        write_dmi(&dmi_dir, &lenovo_dmi("TTCN20WW"));
        assert!(!is_dmi_trusted_with(&policy_path, &dmi_dir, false));

        // Promote to TTCN20WW on disk.
        let t0 = 1_800_000_000u64;
        let res = promote_firmware_policy_on_disk(
            &policy_path,
            &dmi_dir,
            "TTCN20WW",
            t0,
            "fwupd-snapshot",
            POLICY_PROMOTE_MIN_INTERVAL_SECS,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(res.new_bios_version, "TTCN20WW");
        assert!(is_dmi_trusted_with(&policy_path, &dmi_dir, false));
        write_dmi(&dmi_dir, &lenovo_dmi("TTCN19WW"));
        assert!(!is_dmi_trusted_with(&policy_path, &dmi_dir, false));

        // Corrupt JSON fails closed.
        std::fs::write(&policy_path, b"{not json").unwrap();
        assert!(!is_dmi_trusted_with(&policy_path, &dmi_dir, false));

        // Symlink fails closed.
        let real = dir.path().join("real.json");
        write_policy_atomic(&real, &FirmwarePolicy::default_lenovo_83ur()).unwrap();
        std::fs::remove_file(&policy_path).unwrap();
        std::os::unix::fs::symlink(&real, &policy_path).unwrap();
        write_dmi(&dmi_dir, &lenovo_dmi("TTCN19WW"));
        assert!(!is_dmi_trusted_with(&policy_path, &dmi_dir, false));
    }
}
