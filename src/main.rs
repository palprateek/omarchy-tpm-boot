use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use omafaze_disk::{
    boot::prospective::{
        EventLogBaseline, ovmf_pcr7, ovmf_pre_uki_pcr4, pe_authenticode_sha256,
        prospective_uki_tuple,
    },
    policy::{Hash, MAX_POLICY_BYTES, calculate_nv},
    transaction::storage::MAX_FILE_BYTES,
};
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
struct ProspectiveTupleArgs {
    #[arg(long)]
    uki: PathBuf,

    #[arg(long, conflicts_with_all = ["pre_uki_pcr4", "event_log"])]
    loader: Option<PathBuf>,

    #[arg(long, conflicts_with_all = ["loader", "event_log"])]
    pre_uki_pcr4: Option<String>,

    #[arg(long, requires = "current_uki")]
    event_log: Option<PathBuf>,

    #[arg(long)]
    current_uki: Option<PathBuf>,

    #[arg(long)]
    pcr7: Option<String>,

    #[arg(long)]
    pk_esl: Option<PathBuf>,

    #[arg(long)]
    kek_esl: Option<PathBuf>,

    #[arg(long)]
    db_esl: Option<PathBuf>,

    #[arg(long)]
    dbx_esl: Option<PathBuf>,

    #[arg(long)]
    authority_esl: Option<PathBuf>,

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

    /// Calculate prospective SHA-256 unlock PCR tuple from final signed UKI bytes.
    ProspectiveTuple(Box<ProspectiveTupleArgs>),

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
    let mut data = Vec::new();
    File::open(path)
        .with_context(|| format!("Opening {}", path.display()))?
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
            let ProspectiveTupleArgs {
                uki,
                loader,
                pre_uki_pcr4,
                event_log,
                current_uki,
                pcr7,
                pk_esl,
                kek_esl,
                db_esl,
                dbx_esl,
                authority_esl,
                pcr12,
            } = *args;
            let uki_bytes = read_bounded(&uki, MAX_FILE_BYTES)?;
            let (pre4, log_pcr7) = if let Some(loader_path) = loader {
                let loader_bytes = read_bounded(&loader_path, MAX_FILE_BYTES)?;
                (ovmf_pre_uki_pcr4(&loader_bytes)?, None)
            } else if let Some(hex_pcr4) = pre_uki_pcr4 {
                (decode_hash(&hex_pcr4)?, None)
            } else if let Some(log_path) = event_log {
                let log_bytes = read_bounded(&log_path, 1024 * 1024)?;
                let current_path = current_uki.context("Missing --current-uki for --event-log")?;
                let current_bytes = read_bounded(&current_path, MAX_FILE_BYTES)?;
                let baseline = EventLogBaseline::from_bytes(
                    &log_bytes,
                    pe_authenticode_sha256(&current_bytes)?,
                )?;
                (baseline.pre_uki_pcr4, Some(baseline.observed_pcr7))
            } else {
                anyhow::bail!("Specify --loader, --pre-uki-pcr4, or --event-log");
            };

            let resolved_pcr7 = if let Some(hex_pcr7) = pcr7 {
                decode_hash(&hex_pcr7)?
            } else if let (Some(pk), Some(kek), Some(db), Some(auth)) =
                (pk_esl, kek_esl, db_esl, authority_esl)
            {
                let dbx_bytes = match dbx_esl {
                    Some(path) => read_bounded(&path, MAX_POLICY_BYTES)?,
                    None => Vec::new(),
                };
                ovmf_pcr7(
                    &read_bounded(&pk, MAX_POLICY_BYTES)?,
                    &read_bounded(&kek, MAX_POLICY_BYTES)?,
                    &read_bounded(&db, MAX_POLICY_BYTES)?,
                    &dbx_bytes,
                    &read_bounded(&auth, MAX_POLICY_BYTES)?,
                )?
            } else {
                log_pcr7.context("Specify --pcr7, ESL inputs, or --event-log")?
            };

            let resolved_pcr12 = match pcr12 {
                Some(hex_pcr12) => decode_hash(&hex_pcr12)?,
                None => [0u8; 32],
            };
            let tuple = prospective_uki_tuple(pre4, resolved_pcr7, resolved_pcr12, &uki_bytes)?;
            let output = serde_json::json!({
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
