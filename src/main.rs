use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use omafaze_disk::{
    boot::prospective::{
        FirmwarePreflightRequest, FirmwareProfile, insyde_credentials_archive,
        insyde_prospective_uki_tuple, insyde_verified_baseline, ovmf_verified_baseline,
        pe_authenticode_sha256, prospective_uki_tuple, sha256_extend, verify_firmware_preflight,
        verify_ovmf_dbx_migration, verify_ovmf_dbx_migration_preflight, verify_signed_pe_with_db,
        verify_signed_uki,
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
    authority_esl: PathBuf,
}

struct LoadedEsls {
    pk: Vec<u8>,
    kek: Vec<u8>,
    db: Vec<u8>,
    dbx: Vec<u8>,
    authority: Vec<u8>,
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
        authority: read_bounded(&args.authority_esl, MAX_ESL_BYTES)?,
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

    /// Loader credentials directory (*.cred files) whose packed
    /// archive is measured into PCR 12.
    #[arg(long)]
    credentials_dir: Option<PathBuf>,

    /// OVMF prospective dbx migration: observed predecessor dbx ESL file
    /// (may be empty for an absent predecessor dbx variable). Requires
    /// --dbx-update-blob, --event-log, and --current-uki. In migration
    /// mode --dbx-esl must not be supplied; the target dbx is derived
    /// from the authenticated update.
    #[arg(long, requires = "dbx_update_blob")]
    predecessor_dbx_esl: Option<PathBuf>,

    /// Authenticated EFI variable-update blob for `dbx` (append
    /// attributes, KEK-signed), applied to the predecessor dbx to derive
    /// the effective successor dbx.
    #[arg(long, requires = "predecessor_dbx_esl")]
    dbx_update_blob: Option<PathBuf>,
}

/// Read *.cred regular files from a loader credentials directory
/// (name, contents) in sorted path order. Name/limit validation is
/// enforced by the archive packers (shared domain).
fn read_credentials_dir(dir: &Option<PathBuf>) -> Result<Vec<(String, Vec<u8>)>> {
    let mut files = Vec::new();
    if let Some(dir) = dir {
        let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file() && p.extension().map(|x| x == "cred").unwrap_or(false))
            .collect();
        paths.sort();
        for path in paths {
            let name = path
                .file_name()
                .context("Credential filename missing")?
                .to_string_lossy()
                .into_owned();
            files.push((name, std::fs::read(&path)?));
        }
    }
    Ok(files)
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

    /// Loader credentials directory (*.cred files) measured into PCR 12.
    #[arg(long)]
    credentials_dir: Option<PathBuf>,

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
    /// Verify an authenticated dbx append against a captured KEK and active dbx.
    VerifyDbxUpdate {
        #[arg(long)]
        update: PathBuf,
        #[arg(long)]
        kek_esl: PathBuf,
        #[arg(long)]
        predecessor_dbx_esl: PathBuf,
        /// Trust database for checking the image signatures and their signing chains.
        #[arg(long)]
        db_esl: Option<PathBuf>,
        #[arg(long, requires = "db_esl")]
        image: Vec<PathBuf>,
    },
    /// Calculate or verify TPM NV policy.
    Digest {
        policy: PathBuf,

        #[arg(long)]
        verify: Option<PathBuf>,
    },

    /// Calculate target-bound prospective SHA-256 unlock PCR tuple from final signed UKI bytes.
    ProspectiveTuple(Box<ProspectiveTupleArgs>),

    /// Check the canonical enrollment files without accessing TPM or LUKS state.
    #[cfg(feature = "initramfs")]
    VerifyEnrollment {
        #[arg(long)]
        directory: PathBuf,
        #[arg(long)]
        predecessor_uki: Option<PathBuf>,
    },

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
    /// Inspect the live DMI identity against the versioned firmware policy (read-only).
    FirmwarePolicy {
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = omafaze_disk::boot::firmware_policy::DEFAULT_POLICY_PATH)]
        policy_path: PathBuf,
        #[arg(long, default_value = omafaze_disk::boot::firmware_policy::DEFAULT_DMI_DIR)]
        dmi_dir: PathBuf,
        #[arg(long)]
        require_allowed: bool,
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
        Command::VerifyDbxUpdate {
            update,
            kek_esl,
            predecessor_dbx_esl,
            db_esl,
            image,
        } => {
            let verified = verify_ovmf_dbx_migration(
                &read_bounded(&kek_esl, MAX_ESL_BYTES)?,
                &read_bounded(&predecessor_dbx_esl, MAX_ESL_BYTES)?,
                &read_bounded(&update, MAX_ESL_BYTES + 64 * 1024)?,
            )?;
            if let Some(db_esl) = db_esl {
                let db = read_bounded(&db_esl, MAX_ESL_BYTES)?;
                for path in image {
                    let bytes = read_bounded(&path, MAX_FILE_BYTES)?;
                    let verified_image =
                        verify_signed_pe_with_db(&bytes, &db, &verified.effective_dbx_esl)
                            .with_context(|| format!("Checking {}", path.display()))?;
                    eprintln!(
                        "{}: {}",
                        path.display(),
                        hex::encode(verified_image.authenticode_sha256)
                    );
                }
            }
            println!(
                "{}",
                serde_json::json!({
                    "effective_dbx_hex": hex::encode(&verified.effective_dbx_esl),
                    "effective_dbx_sha256": hex::encode(verified.effective_dbx_sha256),
                    "update_sha256": hex::encode(verified.update_blob_sha256),
                    "signer_sha256": hex::encode(verified.signer_cert_sha256),
                    "timestamp_hex": hex::encode(verified.timestamp),
                })
            );
        }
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

        #[cfg(feature = "initramfs")]
        Command::VerifyEnrollment {
            directory,
            predecessor_uki,
        } => {
            use omafaze_disk::{
                boot::{
                    approval::{EmbeddedEnrollment, MAX_APPROVAL_METADATA, MAX_TPM_BLOB},
                    prospective::{ExtractedCandidateEnrollment, extract_candidate_enrollment},
                },
                policy::tuple::unseal_policy,
                tpm::native::parse_sized_public,
            };
            let files = ExtractedCandidateEnrollment {
                enrollment_json: read_bounded(
                    &directory.join("enrollment.json"),
                    MAX_APPROVAL_METADATA,
                )?,
                signer_pub: read_bounded(&directory.join("signer.pub"), MAX_TPM_BLOB)?,
                sealed_pub: read_bounded(&directory.join("sealed.pub"), MAX_TPM_BLOB)?,
                sealed_priv: read_bounded(&directory.join("sealed.priv"), MAX_TPM_BLOB)?,
            };
            let enrollment: EmbeddedEnrollment = serde_json::from_slice(&files.enrollment_json)?;
            enrollment.validate()?;
            parse_sized_public(&files.signer_pub)?;
            let sealed = parse_sized_public(&files.sealed_pub)?;
            ensure!(
                sealed.object_attributes().fixed_tpm()
                    && sealed.object_attributes().fixed_parent()
                    && !sealed.object_attributes().user_with_auth()
                    && sealed.auth_policy().as_ref()
                        == unseal_policy(enrollment.signer_name, enrollment.policy_ref),
                "Canonical sealed object does not match enrollment policy"
            );
            let (size, body) = files
                .sealed_priv
                .split_at_checked(2)
                .context("Truncated canonical sealed private blob")?;
            ensure!(
                !body.is_empty() && usize::from(u16::from_be_bytes(size.try_into()?)) == body.len(),
                "Invalid canonical sealed private blob size"
            );
            if let Some(path) = predecessor_uki {
                let uki = read_bounded(&path, MAX_FILE_BYTES)?;
                ensure!(
                    extract_candidate_enrollment(&uki)? == files,
                    "Canonical enrollment differs from the installed predecessor UKI"
                );
            }
            println!("CANONICAL_ENROLLMENT_VERIFIED");
        }

        Command::ProspectiveTuple(args) => {
            let profile: FirmwareProfile = args.profile.parse()?;
            let uki_bytes = read_bounded(&args.uki, MAX_FILE_BYTES)?;
            let loader_bytes = read_bounded(&args.loader, MAX_FILE_BYTES)?;
            let esls = read_esl_inputs(&args.esls)?;
            let mut migration_output: Option<serde_json::Value> = None;
            let (tuple, pre_uki_pcr4_out) = match profile {
                FirmwareProfile::InsydeSystemdStubV1
                    if args.dbx_update_blob.is_some() || args.predecessor_dbx_esl.is_some() =>
                {
                    anyhow::bail!(
                        "Prospective dbx migration mode is OVMF-only (M3A); Insyde predictor extension is a separate gate"
                    )
                }
                FirmwareProfile::OvmfSystemdStubV1 => {
                    let credentials = read_credentials_dir(&args.credentials_dir)?;
                    if let (Some(pred_path), Some(blob_path)) =
                        (&args.predecessor_dbx_esl, &args.dbx_update_blob)
                    {
                        // Explicit prospective dbx migration (OVMF): the
                        // observed predecessor baseline comes from the live
                        // event log verified against the predecessor dbx;
                        // the successor dbx is derived from the
                        // authenticated update, never from a raw override.
                        ensure!(
                            args.esls.dbx_esl.is_none(),
                            "--dbx-esl must not be supplied in dbx migration mode; target dbx is derived from the authenticated update"
                        );
                        let (Some(log_path), Some(current_path)) =
                            (&args.event_log, &args.current_uki)
                        else {
                            anyhow::bail!(
                                "Dbx migration mode requires --event-log and --current-uki (observed predecessor boot)"
                            );
                        };
                        let predecessor_dbx = read_bounded(pred_path, MAX_ESL_BYTES)?;
                        let update_blob = read_bounded(blob_path, MAX_ESL_BYTES + 64 * 1024)?;
                        let log_bytes = read_bounded(log_path, MAX_EVENT_LOG_BYTES)?;
                        let current_bytes = read_bounded(current_path, MAX_FILE_BYTES)?;
                        let preflight = verify_ovmf_dbx_migration_preflight(
                            &log_bytes,
                            &esls.pk,
                            &esls.kek,
                            &esls.db,
                            &esls.authority,
                            &loader_bytes,
                            &current_bytes,
                            None,
                            Some(&credentials),
                            &predecessor_dbx,
                            &update_blob,
                        )?;
                        let baseline = ovmf_verified_baseline(
                            &esls.pk,
                            &esls.kek,
                            &esls.db,
                            &preflight.migration.effective_dbx_esl,
                            &esls.authority,
                            &loader_bytes,
                            &uki_bytes,
                        )?;
                        ensure!(
                            baseline.pre_uki_pcr4 == preflight.predecessor_pre_uki_pcr4,
                            "Dbx migration successor pre-UKI PCR 4 diverges from predecessor baseline"
                        );
                        migration_output = Some(serde_json::json!({
                            "mode": "ovmf-prospective-dbx-migration",
                            "predecessor_dbx_sha256": hex::encode(preflight.migration.predecessor_dbx_sha256),
                            "update_blob_sha256": hex::encode(preflight.migration.update_blob_sha256),
                            "update_data_sha256": hex::encode(preflight.migration.update_data_sha256),
                            "effective_dbx_sha256": hex::encode(preflight.migration.effective_dbx_sha256),
                            "signer_cert_sha256": hex::encode(preflight.migration.signer_cert_sha256),
                            "predecessor_pcr7": hex::encode(preflight.predecessor_pcr7),
                        }));
                        let pcr12: Hash = if credentials.is_empty() {
                            [0u8; 32]
                        } else {
                            use sha2::{Digest, Sha256};
                            sha256_extend(
                                [0u8; 32],
                                Sha256::digest(insyde_credentials_archive(&credentials)?).into(),
                            )
                        };
                        let tuple = prospective_uki_tuple(
                            baseline.pre_uki_pcr4,
                            baseline.pcr7,
                            pcr12,
                            &uki_bytes,
                        )?;
                        (tuple, baseline.pre_uki_pcr4)
                    } else {
                        let baseline = ovmf_verified_baseline(
                            &esls.pk,
                            &esls.kek,
                            &esls.db,
                            &esls.dbx,
                            &esls.authority,
                            &loader_bytes,
                            &uki_bytes,
                        )?;
                        if let (Some(log_path), Some(current_path)) =
                            (&args.event_log, &args.current_uki)
                        {
                            let log_bytes = read_bounded(log_path, MAX_EVENT_LOG_BYTES)?;
                            let current_bytes = read_bounded(current_path, MAX_FILE_BYTES)?;
                            let preflight = verify_firmware_preflight(&FirmwarePreflightRequest {
                                profile,
                                event_log: &log_bytes,
                                pk_esl: &esls.pk,
                                kek_esl: &esls.kek,
                                db_esl: &esls.db,
                                dbx_esl: &esls.dbx,
                                authority_esl: Some(&esls.authority),
                                loader_pe: &loader_bytes,
                                current_uki_pe: &current_bytes,
                                observed_pcrs: None,
                                insyde_credentials: Some(&credentials),
                            })?;
                            ensure!(
                                preflight.pre_uki_pcr4 == baseline.pre_uki_pcr4
                                    && preflight.observed_pcr7 == baseline.pcr7,
                                "Measured-boot preflight baseline diverges from target Secure Boot ESLs"
                            );
                        }
                        let pcr12: Hash = if credentials.is_empty() {
                            [0u8; 32]
                        } else {
                            use sha2::{Digest, Sha256};
                            sha256_extend(
                                [0u8; 32],
                                Sha256::digest(insyde_credentials_archive(&credentials)?).into(),
                            )
                        };
                        let tuple = prospective_uki_tuple(
                            baseline.pre_uki_pcr4,
                            baseline.pcr7,
                            pcr12,
                            &uki_bytes,
                        )?;
                        (tuple, baseline.pre_uki_pcr4)
                    }
                }
                FirmwareProfile::InsydeSystemdStubV1 => {
                    let log_path = args.event_log.as_ref().context(
                        "Insyde prospective tuple requires --event-log (pre-boot TCG2 log)",
                    )?;
                    let log_bytes = read_bounded(log_path, MAX_EVENT_LOG_BYTES)?;
                    let credentials = read_credentials_dir(&args.credentials_dir)?;
                    let baseline = insyde_verified_baseline(
                        &log_bytes,
                        &uki_bytes,
                        &esls.db,
                        &esls.dbx,
                        &esls.authority,
                        &credentials,
                    )?;
                    let tuple = insyde_prospective_uki_tuple(&baseline, &uki_bytes)?;
                    (tuple, baseline.pcr4_prefix)
                }
            };
            let mut output = serde_json::json!({
                "profile": profile.as_str(),
                "tuple": tuple,
                "authenticode_sha256": hex::encode(pe_authenticode_sha256(&uki_bytes)?),
                "artifacts_sha256": hex::encode({
                    use sha2::{Digest, Sha256};
                    Sha256::digest(&uki_bytes)
                }),
                "pre_uki_pcr4": hex::encode(pre_uki_pcr4_out),
            });
            if let Some(migration) = migration_output {
                output["migration"] = migration;
            }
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

            let credentials = read_credentials_dir(&args.credentials_dir)?;
            let result = verify_firmware_preflight(&FirmwarePreflightRequest {
                profile,
                event_log: &log_bytes,
                pk_esl: &esls.pk,
                kek_esl: &esls.kek,
                db_esl: &esls.db,
                dbx_esl: &esls.dbx,
                authority_esl: Some(&esls.authority),
                loader_pe: &loader_bytes,
                current_uki_pe: &current_bytes,
                observed_pcrs,
                insyde_credentials: Some(&credentials),
            })?;
            let output = serde_json::json!({
                "diagnostic_only": true,
                "profile": result.profile.as_str(),
                "pre_uki_pcr4": hex::encode(result.pre_uki_pcr4),
                "observed_pcr4": hex::encode(result.observed_pcr4),
                "observed_pcr7": hex::encode(result.observed_pcr7),
                "current_pcr11": hex::encode(result.current_pcr11),
                "observed_pcr12": hex::encode(result.observed_pcr12),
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

        Command::FirmwarePolicy {
            json,
            policy_path,
            dmi_dir,
            require_allowed,
        } => {
            let require_root =
                policy_path == Path::new(omafaze_disk::boot::firmware_policy::DEFAULT_POLICY_PATH);
            let report = omafaze_disk::boot::firmware_policy::check_firmware_policy(
                &policy_path,
                &dmi_dir,
                require_root,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "policy={} min={} allowed={} dmi={}/{}/{}/{} trusted={}",
                    report.policy_source,
                    report.min_bios_version,
                    report.allowed_bios_versions.join(","),
                    report.dmi.sys_vendor,
                    report.dmi.product_name,
                    report.dmi.bios_vendor,
                    report.dmi.bios_version,
                    report.trusted
                );
            }
            if require_allowed && !report.trusted {
                anyhow::bail!("Live DMI identity is not allowed by firmware policy");
            }
        }

        #[cfg(feature = "initramfs")]
        Command::EarlyUnlock => omafaze_disk::boot::early_unlock::run()?,
    }

    Ok(())
}
