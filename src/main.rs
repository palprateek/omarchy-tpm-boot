use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use omafaze_disk::policy::calculate_nv;
use std::{fs, path::PathBuf};

#[derive(Parser)]
#[command(version, about = "TPM-backed disk unlock management")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Calculate or verify expected TPM NV policy contents.
    Digest {
        /// Policy metadata or prediction JSON.
        policy: PathBuf,

        /// Optional binary NV snapshot to verify.
        #[arg(long)]
        verify: Option<PathBuf>,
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
                let actual =
                    fs::read(&path).with_context(|| format!("Reading {}", path.display()))?;

                println!("Actual NV:     {}", hex::encode(&actual));

                ensure!(
                    actual.as_slice() == expected.as_slice(),
                    "NV policy digest mismatch"
                );

                println!("PASS: Exact NV digest match");
            }
        }
    }

    Ok(())
}
