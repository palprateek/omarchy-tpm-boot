use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use omafaze_disk::policy::{MAX_POLICY_BYTES, calculate_nv};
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

#[derive(Subcommand)]
enum Command {
    /// Calculate or verify TPM NV policy.
    Digest {
        policy: PathBuf,

        #[arg(long)]
        verify: Option<PathBuf>,
    },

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
