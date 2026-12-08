use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use omafaze_disk::{
    boot::prospective::{
        FirmwarePreflightRequest, FirmwareProfile, ovmf_verified_baseline, pe_authenticode_sha256,
        prospective_uki_tuple, verify_firmware_preflight, verify_signed_uki,
    },
    policy::{Hash, MAX_POLICY_BYTES, calculate_nv},
    transaction::storage::MAX_FILE_BYTES,
};

const MAX_ESL_BYTES: usize = 4 * 1024 * 1024;
const MAX_EVENT_LOG_BYTES: usize = 1024 * 1024;
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

#[cfg(feature = "tss-esapi")]
use omafaze_disk::tpm::{native::NativeTpm, reader::TpmReader};

#[derive(Parser)]
#[command(version, about = "TPM-backed disk unlock management")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Args)]
struct SecureBootEslArgs {
    #[arg(long)]
    pk_esl: PathBuf,

    #[arg(long)]
    kek_esl: PathBuf,

    #[arg(long)]
    db_esl: PathBuf,

    #[arg(long)]
    dbx_esl: Option<PathBuf>,

    #[arg(long)]
    authority_esl: Option<PathBuf>,
}

struct LoadedEsls {
    pk: Vec<u8>,
    kek: Vec<u8>,
    db: Vec<u8>,
    dbx: Vec<u8>,
    authority: Option<Vec<u8>>,
}

fn read_esl_inputs(args: &SecureBootEslArgs) -> Result<LoadedEsls> {
    Ok(LoadedEsls {
        pk: read_bounded(&args.pk_esl, MAX_ESL_BYTES)?,
        kek: read_bounded(&args.kek_esl, MAX_ESL_BYTES)?,
        db: read_bounded(&args.db_esl, MAX_ESL_BYTES)?,
        dbx: match &args.dbx_esl {
            Some(path) => read_bounded(path, MAX_ESL_BYTES)?,
            None => Vec::new(),
        },
        authority: match &args.authority_esl {
            Some(path) => Some(read_bounded(path, MAX_ESL_BYTES)?),
            None => None,
        },
    })
}

#[derive(clap::Args)]
struct ProspectiveTupleArgs {
    #[arg(long, default_value = "ovmf-systemd-stub-v1")]
    profile: String,

    #[arg(long)]
    uki: PathBuf,

    #[arg(long)]
    loader: PathBuf,

    #[command(flatten)]
    esls: SecureBootEslArgs,

    #[arg(long, requires = "current_uki")]
    event_log: Option<PathBuf>,

    #[arg(long, requires = "event_log")]
    current_uki: Option<PathBuf>,
}

#[derive(clap::Args)]
struct PreflightArgs {
    #[arg(long, default_value = "ovmf-systemd-stub-v1")]
    profile: String,

    #[arg(long)]
    event_log: PathBuf,

    #[arg(long)]
    loader: PathBuf,

    #[arg(long)]
    current_uki: PathBuf,

    #[command(flatten)]
    esls: SecureBootEslArgs,

    #[cfg(feature = "tss-esapi")]
    #[arg(long)]
    live_tpm: bool,
}

#[derive(clap::Args)]
struct DiagnosticTupleArgs {
    #[arg(long)]
    uki: PathBuf,

    #[arg(long)]
    pre_uki_pcr4: String,

    #[arg(long)]
    pcr7: String,

    #[arg(long)]
    pcr12: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Calculate or verify TPM NV policy.
    Digest {
        policy: PathBuf,

        #[arg(long)]
        verify: Option<PathBuf>,
    },

    /// Calculate target-bound prospective SHA-256 unlock PCR tuple from final signed UKI bytes.
    ProspectiveTuple(Box<ProspectiveTupleArgs>),

    /// Verify measured-boot event log and Secure Boot databases against an explicit firmware profile (diagnostic).
    Preflight(Box<PreflightArgs>),

    /// Diagnostic calculation of a UKI tuple from raw hex pre-UKI PCR 4 and PCR 7 values (never for issuance).
    DiagnosticTuple(Box<DiagnosticTupleArgs>),

    /// Read TPM measurements and NV policy.
    #[cfg(feature = "tss-esapi")]
    Inspect {
        #[arg(long)]
        nv_index: String,
    },

    /// Compare the protected tuple-rollout journal with the live anchor.
    #[cfg(feature = "tss-esapi")]
    RolloutStatus {
        /// Check the protected handoff against the live, closed candidate boot phase.
        #[arg(long)]
        check_handoff: bool,
    },
    /// Activate the signed initramfs's enrolled root volume without prompting.
    #[cfg(feature = "initramfs")]
    EarlyUnlock,
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags, open};
    let entry = File::from(open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
    .metadata()
    .and_then(|meta| {
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Expected a regular file",
            ));
        }
        Ok(File::from(open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?))
    })
    .with_context(|| format!("Opening {}", path.display()))?;
    let mut data = Vec::new();
    entry
        .take(limit as u64 + 1)
        .read_to_end(&mut data)
        .with_context(|| format!("Reading {}", path.display()))?;
    ensure!(
        data.len() <= limit,
        "{} exceeds {limit} bytes",
        path.display()
    );
    Ok(data)
}

fn decode_hash(hex_str: &str) -> Result<Hash> {
    let mut hash = [0u8; 32];
    hex::decode_to_slice(hex_str.trim(), &mut hash).context("Invalid 32-byte hex digest")?;
    Ok(hash)
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Digest { policy, verify } => {
            let json = read_bounded(&policy, MAX_POLICY_BYTES)?;

            let expected = calculate_nv(&json)?;

            println!("Calculated NV: {}", hex::encode(expected));

            if let Some(path) = verify {
                let actual = read_bounded(&path, expected.len())?;

                println!("Actual NV:     {}", hex::encode(&actual));

                ensure!(
                    actual.as_slice() == expected.as_slice(),
                    "NV policy digest mismatch"
                );

                println!("PASS: Exact NV digest match");
            }
        }

        Command::ProspectiveTuple(args) => {
            let profile: FirmwareProfile = args.profile.parse()?;
            let uki_bytes = read_bounded(&args.uki, MAX_FILE_BYTES)?;
            let loader_bytes = read_bounded(&args.loader, MAX_FILE_BYTES)?;
            let esls = read_esl_inputs(&args.esls)?;
            let baseline = match profile {
                FirmwareProfile::OvmfSystemdStubV1 => ovmf_verified_baseline(
                    &esls.pk,
                    &esls.kek,
                    &esls.db,
                    &esls.dbx,
                    esls.authority.as_deref(),
                    &loader_bytes,
                    &uki_bytes,
                )?,
            };
            if let (Some(log_path), Some(current_path)) = (&args.event_log, &args.current_uki) {
                let log_bytes = read_bounded(log_path, MAX_EVENT_LOG_BYTES)?;
                let current_bytes = read_bounded(current_path, MAX_FILE_BYTES)?;
                let preflight = verify_firmware_preflight(&FirmwarePreflightRequest {
                    profile,
                    event_log: &log_bytes,
                    pk_esl: &esls.pk,
                    kek_esl: &esls.kek,
                    db_esl: &esls.db,
                    dbx_esl: &esls.dbx,
                    authority_esl: esls.authority.as_deref(),
                    loader_pe: &loader_bytes,
                    current_uki_pe: &current_bytes,
                    observed_pcrs: None,
                })?;
                ensure!(
                    preflight.pre_uki_pcr4 == baseline.pre_uki_pcr4
                        && preflight.observed_pcr7 == baseline.pcr7,
                    "Measured-boot preflight baseline diverges from target Secure Boot ESLs"
                );
            }

            let tuple =
                prospective_uki_tuple(baseline.pre_uki_pcr4, baseline.pcr7, [0u8; 32], &uki_bytes)?;
            let output = serde_json::json!({
                "profile": profile.as_str(),
                "tuple": tuple,
                "authenticode_sha256": hex::encode(pe_authenticode_sha256(&uki_bytes)?),
                "artifacts_sha256": hex::encode({
                    use sha2::{Digest, Sha256};
                    Sha256::digest(&uki_bytes)
                }),
                "pre_uki_pcr4": hex::encode(baseline.pre_uki_pcr4),
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
        }

        Command::Preflight(args) => {
            let profile: FirmwareProfile = args.profile.parse()?;
            let log_bytes = read_bounded(&args.event_log, MAX_EVENT_LOG_BYTES)?;
            let loader_bytes = read_bounded(&args.loader, MAX_FILE_BYTES)?;
            let current_bytes = read_bounded(&args.current_uki, MAX_FILE_BYTES)?;
            let esls = read_esl_inputs(&args.esls)?;
            #[cfg(feature = "tss-esapi")]
            let observed_pcrs = if args.live_tpm {
                let mut tpm = NativeTpm::connect()?;
                Some(tpm.early_pcr_observation()?.tuple)
            } else {
                None
            };
            #[cfg(not(feature = "tss-esapi"))]
            let observed_pcrs = None;

            let result = verify_firmware_preflight(&FirmwarePreflightRequest {
                profile,
                event_log: &log_bytes,
                pk_esl: &esls.pk,
                kek_esl: &esls.kek,
                db_esl: &esls.db,
                dbx_esl: &esls.dbx,
                authority_esl: esls.authority.as_deref(),
                loader_pe: &loader_bytes,
                current_uki_pe: &current_bytes,
                observed_pcrs,
            })?;
            let output = serde_json::json!({
                "diagnostic_only": true,
                "profile": result.profile.as_str(),
                "pre_uki_pcr4": hex::encode(result.pre_uki_pcr4),
                "observed_pcr4": hex::encode(result.observed_pcr4),
                "observed_pcr7": hex::encode(result.observed_pcr7),
                "current_pcr11": hex::encode(result.current_pcr11),
                "live_tpm_verified": observed_pcrs.is_some(),
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
        }

        Command::DiagnosticTuple(args) => {
            let uki_bytes = read_bounded(&args.uki, MAX_FILE_BYTES)?;
            let _ = verify_signed_uki(&uki_bytes)?;
            let pre4 = decode_hash(&args.pre_uki_pcr4)?;
            let resolved_pcr7 = decode_hash(&args.pcr7)?;
            let resolved_pcr12 = match args.pcr12 {
                Some(hex_pcr12) => decode_hash(&hex_pcr12)?,
                None => [0u8; 32],
            };
            let tuple = prospective_uki_tuple(pre4, resolved_pcr7, resolved_pcr12, &uki_bytes)?;
            let output = serde_json::json!({
                "diagnostic_only": true,
                "tuple": tuple,
                "authenticode_sha256": hex::encode(pe_authenticode_sha256(&uki_bytes)?),
                "artifacts_sha256": hex::encode({
                    use sha2::{Digest, Sha256};
                    Sha256::digest(&uki_bytes)
                }),
                "pre_uki_pcr4": hex::encode(pre4),
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
        }

        #[cfg(feature = "tss-esapi")]
        Command::Inspect { nv_index } => {
            let index = u32::from_str_radix(nv_index.trim_start_matches("0x"), 16)?;

            let mut tpm = NativeTpm::connect()?;
            let snapshot = tpm.read_snapshot(index)?;

            let output = serde_json::json!({
                "measurements": snapshot.measurements,
                "identity": snapshot.identity,
                "nv_policy": hex::encode(snapshot.nv_policy),
            });

            println!("{}", serde_json::to_string_pretty(&output)?);
        }

        #[cfg(feature = "tss-esapi")]
        Command::RolloutStatus { check_handoff } => {
            let status =
                omafaze_disk::transaction::tuple_repository::inspect_active_rollout(check_handoff)?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }

        #[cfg(feature = "initramfs")]
        Command::EarlyUnlock => omafaze_disk::boot::early_unlock::run()?,
    }

    Ok(())
}
