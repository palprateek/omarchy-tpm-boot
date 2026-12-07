use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use omafaze_disk::policy::calculate_nv;
use std::{fs, path::PathBuf};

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
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Digest { policy, verify } => {
            let json =
                fs::read(&policy).with_context(|| format!("Reading {}", policy.display()))?;

            let expected = calculate_nv(&json)?;

            println!("Calculated NV: {}", hex::encode(expected));

            if let Some(path) = verify {
                let actual = fs::read(&path)?;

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
    }

    Ok(())
}
