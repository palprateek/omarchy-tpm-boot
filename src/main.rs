use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use omafaze_disk::{
    boot::{
        authenticode::EfiSignatureDatabase,
        prospective::{
            EventLogBaseline, ovmf_verified_pre_uki_and_pcr7, pe_authenticode_sha256,
            prospective_uki_tuple, verify_signed_uki,
        },
    },
    policy::{Hash, MAX_POLICY_BYTES, calculate_nv},
    transaction::storage::MAX_FILE_BYTES,
};

const MAX_ESL_BYTES: usize = 4 * 1024 * 1024;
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
            let _ = verify_signed_uki(&uki_bytes)?;
            let (pre4, resolved_pcr7) = if let Some(loader_path) = loader {
                let loader_bytes = read_bounded(&loader_path, MAX_FILE_BYTES)?;
                if let Some(hex_pcr7) = pcr7 {
                    let pre = omafaze_disk::boot::prospective::ovmf_pre_uki_pcr4(&loader_bytes)?;
                    (pre, decode_hash(&hex_pcr7)?)
                } else {
                    let pk = read_bounded(
                        &pk_esl.context("Missing --pk-esl for --loader")?,
                        MAX_ESL_BYTES,
                    )?;
                    let kek = read_bounded(
                        &kek_esl.context("Missing --kek-esl for --loader")?,
                        MAX_ESL_BYTES,
                    )?;
                    let db = read_bounded(
                        &db_esl.context("Missing --db-esl for --loader")?,
                        MAX_ESL_BYTES,
                    )?;
                    let dbx = match dbx_esl {
                        Some(path) => read_bounded(&path, MAX_ESL_BYTES)?,
                        None => Vec::new(),
                    };
                    let (pre, calc_pcr7) = ovmf_verified_pre_uki_and_pcr7(
                        &pk,
                        &kek,
                        &db,
                        &dbx,
                        &loader_bytes,
                        &uki_bytes,
                    )?;
                    if let Some(auth_path) = authority_esl {
                        let auth_bytes = read_bounded(&auth_path, MAX_ESL_BYTES)?;
                        let expected_auth = EfiSignatureDatabase::parse(&auth_bytes, false)?;
                        ensure!(
                            expected_auth.has_x509_certs(),
                            "Authority ESL contains no X.509 certificates"
                        );
                    }
                    (pre, calc_pcr7)
                }
            } else if let Some(hex_pcr4) = pre_uki_pcr4 {
                let resolved_pcr7 =
                    decode_hash(&pcr7.context("Specify --pcr7 with --pre-uki-pcr4")?)?;
                (decode_hash(&hex_pcr4)?, resolved_pcr7)
            } else if let Some(log_path) = event_log {
                let log_bytes = read_bounded(&log_path, 1024 * 1024)?;
                let current_path = current_uki.context("Missing --current-uki for --event-log")?;
                let current_bytes = read_bounded(&current_path, MAX_FILE_BYTES)?;
                let current_auth = verify_signed_uki(&current_bytes)?;
                let baseline = EventLogBaseline::from_bytes(&log_bytes, current_auth)?;
                let resolved_pcr7 = match pcr7 {
                    Some(hex_pcr7) => decode_hash(&hex_pcr7)?,
                    None => baseline.observed_pcr7,
                };
                (baseline.pre_uki_pcr4, resolved_pcr7)
            } else {
                anyhow::bail!("Specify --loader, --pre-uki-pcr4, or --event-log");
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
