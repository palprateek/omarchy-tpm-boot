//! Lifecycle control for an explicitly isolated, disposable swtpm instance.
use super::NativeTpm;
use crate::{
    tpm::anchor::{Anchor, AnchorDefinition},
    transaction::{
        storage::Storage,
        tuple_repository::{
            FilesystemCandidatePublisher, IssuerPlan, RolloutAuthorities, RolloutPaths,
            VerifiedIssuerPreparation, verify_issuer_preparation,
        },
    },
};
use anyhow::{Context as _, Result, ensure};
use rustix::process::{Signal, getpid, getppid, set_parent_process_death_signal};
use std::{
    fs::{self, DirBuilder},
    os::unix::{fs::DirBuilderExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub struct DisposableSupervisor {
    directory: PathBuf,
    executable: PathBuf,
    libraries: String,
    instance: Option<Instance>,
    // Drop only after stopping the child.
    _lock: Storage,
}

struct Instance {
    child: Child,
    directory: PathBuf,
    reset_count: u32,
}

impl Instance {
    fn connect(&self) -> Result<NativeTpm> {
        NativeTpm::connect_tcti(&format!(
            "swtpm:path={}",
            self.directory.join("tpm.sock").display()
        ))
    }

    fn stop(&mut self) -> std::io::Result<()> {
        if self.child.try_wait()?.is_none() {
            self.child.kill()?;
            self.child.wait()?;
        }
        Ok(())
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        if self.stop().is_ok() {
            let _ = fs::remove_file(self.directory.join("tpm.sock"));
            let _ = fs::remove_file(self.directory.join("tpm.sock.ctrl"));
            let _ = fs::remove_dir(&self.directory);
        }
    }
}

impl DisposableSupervisor {
    /// Endpoint for attaching an isolated QEMU guest to the owned simulator.
    #[cfg(all(debug_assertions, not(feature = "production-issuer")))]
    pub fn control_socket(&self) -> Result<PathBuf> {
        Ok(self
            .instance
            .as_ref()
            .context("No running simulator")?
            .directory
            .join("tpm.sock.ctrl"))
    }

    /// Initialize only the supervisor's private simulator, before firmware.
    #[cfg(debug_assertions)]
    pub fn provision_before_firmware(
        &mut self,
        issuer_directory: &Path,
        template: Option<&[u8]>,
    ) -> Result<()> {
        let instance = self.instance.as_mut().context("No running simulator")?;
        ensure!(instance.child.try_wait()?.is_none(), "Simulator exited");
        let mut tpm = instance.connect()?;
        if let Some(template) = template {
            super::issuer::provision_from_template(&mut tpm, issuer_directory, template)
        } else {
            super::issuer::create_fresh_writer(&mut tpm, issuer_directory)
        }
    }
    /// The directory and its `state` child must be explicitly provisioned
    /// for swtpm and isolated from unrelated processes. The bundle must be
    /// a verified fixture extraction. This API never selects a host TCTI.
    pub fn open(directory: &Path, bundle: &Path) -> Result<Self> {
        let lock = Storage::acquire_protected(directory)?;
        let state = crate::platform::protected::open_protected_directory(&directory.join("state"))?;
        drop(state);
        let directory = directory.canonicalize()?;
        ensure!(
            directory.to_str().is_some_and(|path| !path.contains(',')),
            "Invalid simulator state path"
        );
        let mut supervisor = Self {
            _lock: lock,
            directory,
            executable: bundle.join("usr/bin/swtpm").canonicalize()?,
            libraries: std::env::join_paths([
                bundle.join("usr/lib"),
                bundle.join("usr/lib/swtpm"),
            ])?
            .into_string()
            .map_err(|_| anyhow::anyhow!("Invalid simulator library path"))?,
            instance: None,
        };
        supervisor.launch()?;
        Ok(supervisor)
    }

    fn launch(&mut self) -> Result<()> {
        ensure!(self.instance.is_none(), "Old simulator is still owned");
        let id = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
        let id = id.trim();
        ensure!(
            id.len() == 36 && id.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'),
            "Invalid kernel UUID"
        );
        let directory = self.directory.join(id);
        let socket = directory.join("tpm.sock");
        let control = directory.join("tpm.sock.ctrl");
        ensure!(
            control.as_os_str().as_encoded_bytes().len() < 108,
            "Simulator socket path is too long"
        );
        DirBuilder::new().mode(0o700).create(&directory)?;
        let mut cmd = Command::new(&self.executable);
        cmd.env_clear().env("LD_LIBRARY_PATH", &self.libraries);
        cmd.args(["socket", "--tpm2", "--tpmstate"])
            .arg(format!(
                "dir={},mode=0600,lock",
                self.directory.join("state").display()
            ))
            .arg("--server")
            .arg(format!("type=unixio,path={},mode=0600", socket.display()))
            .arg("--ctrl")
            .arg(format!("type=unixio,path={},mode=0600", control.display()))
            .args(["--flags", "not-need-init,startup-clear"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let parent = getpid();
        // SAFETY: the hook uses only process syscalls and constructs an
        // errno-based error. The parent check closes the fork/prctl race.
        unsafe {
            cmd.pre_exec(move || {
                set_parent_process_death_signal(Some(Signal::KILL))?;
                if getppid() != Some(parent) {
                    return Err(std::io::Error::from_raw_os_error(3));
                }
                Ok(())
            });
        }
        let child = cmd.spawn().context("Cannot start disposable swtpm")?;
        let mut instance = Instance {
            child,
            directory,
            reset_count: 0,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            ensure!(
                instance.child.try_wait()?.is_none(),
                "Simulator exited during startup"
            );
            if socket.exists() && control.exists() {
                let mut tpm = instance.connect()?;
                instance.reset_count = tpm.context.read_clock()?.clock_info().reset_count();
                break;
            }
            ensure!(Instant::now() < deadline, "Simulator startup timed out");
            thread::sleep(Duration::from_millis(20));
        }
        self.instance = Some(instance);
        Ok(())
    }

    /// Check the protected rollout through the supervisor's own endpoint.
    /// This can synchronize prepared files and record a preparation fault,
    /// but it cannot authorize an NV write or a retry.
    pub fn verify_preparation(
        &mut self,
        paths: &RolloutPaths,
        publisher: &FilesystemCandidatePublisher,
        plan: IssuerPlan,
        enrollment: &DisposableEnrollment,
    ) -> Result<VerifiedIssuerPreparation> {
        let instance = self.instance.as_mut().context("No running simulator")?;
        ensure!(instance.child.try_wait()?.is_none(), "Simulator exited");
        let mut tpm = instance.connect()?;
        ensure!(
            enrollment.witness.index != enrollment.anchor.index,
            "Issuer witness aliases enrolled rollout anchor"
        );
        let verify_epoch_and_witness = |tpm: &mut NativeTpm| -> Result<()> {
            let clock = tpm.context.read_clock()?;
            ensure!(
                clock.clock_info().reset_count() == instance.reset_count
                    && tpm.read_rollout_anchor(&enrollment.witness)? == enrollment.expected_witness,
                "Simulator epoch or enrolled witness differs from issuer expectation"
            );
            Ok(())
        };
        verify_epoch_and_witness(&mut tpm)?;
        let verified = verify_issuer_preparation(
            paths,
            &mut tpm,
            publisher,
            plan,
            &enrollment.anchor,
            &enrollment.authorities,
        )?;
        verify_epoch_and_witness(&mut tpm)?;
        Ok(verified)
    }

    /// Stop/reap the owned endpoint before starting on the same state.
    /// This observation is not an issuer retirement proof: it is not
    /// bound to an enrolled TPM, witness, or durable attempt.
    pub fn restart(&mut self) -> Result<()> {
        let old = self.instance.as_mut().context("No running simulator")?;
        let reset_count = old.reset_count;
        old.stop()?;
        self.instance = None;
        self.launch()?;
        if self
            .instance
            .as_ref()
            .is_some_and(|new| new.reset_count > reset_count)
        {
            return Ok(());
        }
        self.instance = None;
        anyhow::bail!("Simulator restart did not advance TPM reset count");
    }

    /// Fixture-only (debug `disposable-issuer,fault-injection`): pid of the
    /// owned swtpm backend child. The guest coordinator owns its own ESYS
    /// authorization session; this supervisor owns only the backend process
    /// and endpoints, never the guest session.
    #[cfg(all(
        debug_assertions,
        feature = "disposable-issuer",
        feature = "fault-injection",
        not(feature = "production-issuer")
    ))]
    pub fn backend_pid(&self) -> Result<u32> {
        Ok(self
            .instance
            .as_ref()
            .context("No running simulator")?
            .child
            .id())
    }

    /// Fixture-only: verified pidfd for the owned backend. Identity is
    /// checked against `/proc/<pid>/comm` and the canonical executable
    /// before the pidfd is opened, so the signal in [`Self::kill_backend`]
    /// cannot be redirected by pid reuse.
    #[cfg(all(
        debug_assertions,
        feature = "disposable-issuer",
        feature = "fault-injection",
        not(feature = "production-issuer")
    ))]
    pub fn backend_pidfd(&mut self) -> Result<rustix::fd::OwnedFd> {
        use rustix::process::{Pid, PidfdFlags, pidfd_open};
        let instance = self.instance.as_mut().context("No running simulator")?;
        ensure!(instance.child.try_wait()?.is_none(), "Simulator exited");
        let pid = instance.child.id();
        let comm =
            fs::read_to_string(format!("/proc/{pid}/comm")).context("Cannot read backend comm")?;
        ensure!(comm.trim() == "swtpm", "Backend comm is not swtpm");
        let exe = fs::canonicalize(format!("/proc/{pid}/exe"))
            .context("Cannot resolve backend executable")?;
        ensure!(exe == self.executable, "Backend executable mismatch");
        let raw = i32::try_from(pid).context("Backend pid out of range")?;
        let pid = Pid::from_raw(raw).context("Invalid backend pid")?;
        Ok(pidfd_open(pid, PidfdFlags::empty())?)
    }

    /// Fixture-only: terminate the owned backend through its verified
    /// pidfd, reap it, and verify quiescence (process gone, endpoint
    /// refuses connections). Returns the killed backend pid. This proves
    /// backend-supervisor death only; like [`Self::restart`], it is not
    /// bound to an issuer attempt and is not a session-retirement proof.
    /// Binding death to a durable attempt is the caller's job: compare
    /// the parked attempt/NV snapshot before the kill with the fresh
    /// snapshot after [`Self::restart`] on this unchanged state dir.
    #[cfg(all(
        debug_assertions,
        feature = "disposable-issuer",
        feature = "fault-injection",
        not(feature = "production-issuer")
    ))]
    pub fn kill_backend(&mut self) -> Result<u32> {
        use rustix::process::{Signal, pidfd_send_signal};
        use std::os::unix::process::ExitStatusExt;
        let pidfd = self.backend_pidfd()?;
        let pid = self.backend_pid()?;
        pidfd_send_signal(&pidfd, Signal::KILL)?;
        let instance = self.instance.as_mut().context("No running simulator")?;
        let status = instance.child.wait()?;
        // Linux SIGKILL is signal 9.
        ensure!(
            status.signal() == Some(9),
            "Backend did not exit via SIGKILL"
        );
        ensure!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "Backend process still present after reap"
        );
        ensure!(
            instance.connect().is_err(),
            "Backend endpoint still accepts connections after kill"
        );
        Ok(pid)
    }

    /// Fixture-only: whether the owned backend process is still present.
    #[cfg(all(
        debug_assertions,
        feature = "disposable-issuer",
        feature = "fault-injection",
        not(feature = "production-issuer")
    ))]
    pub fn backend_alive(&self) -> bool {
        self.instance
            .as_ref()
            .is_some_and(|instance| Path::new(&format!("/proc/{}", instance.child.id())).exists())
    }

    /// Fixture-only: last observed TPM reset count (epoch) of the owned
    /// backend instance. An epoch observation alone is never a
    /// session-retirement proof.
    #[cfg(all(
        debug_assertions,
        feature = "disposable-issuer",
        feature = "fault-injection",
        not(feature = "production-issuer")
    ))]
    pub fn reset_count(&self) -> Result<u32> {
        Ok(self
            .instance
            .as_ref()
            .context("No running simulator")?
            .reset_count)
    }

    /// Fixture-only: endpoint path relative to the supervisor directory,
    /// for handing to a guest launcher after a restart without leaking
    /// host-side absolute paths into evidence logs.
    #[cfg(all(
        debug_assertions,
        feature = "disposable-issuer",
        feature = "fault-injection",
        not(feature = "production-issuer")
    ))]
    pub fn control_socket_name(&self) -> Result<PathBuf> {
        let instance = self.instance.as_ref().context("No running simulator")?;
        let name = instance
            .directory
            .file_name()
            .context("Invalid simulator instance directory")?;
        Ok(PathBuf::from(name).join("tpm.sock.ctrl"))
    }

    /// Fixture-only: SHA-256 of the persistent simulator state file.
    /// Recorded before/after a backend kill as observations; persistent
    /// NV equality after restart (checked by the caller against the
    /// durable attempt) is the binding evidence, since the state file
    /// legitimately changes with the reset count and clock.
    #[cfg(all(
        debug_assertions,
        feature = "disposable-issuer",
        feature = "fault-injection",
        not(feature = "production-issuer")
    ))]
    pub fn simulator_state_sha256(&self) -> Result<String> {
        use sha2::{Digest as _, Sha256};
        let state = self.directory.join("state").join("tpm2-00.permall");
        let data = fs::read(&state).context("Cannot read simulator state")?;
        Ok(Sha256::digest(&data)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }
}

/// Public enrollment expectations for checking staged artifacts. A future
/// execution entry point must load these from trusted enrollment and bind
/// the live witness to its durable reservation before issuing any command.
pub struct DisposableEnrollment {
    pub anchor: AnchorDefinition,
    pub witness: AnchorDefinition,
    pub expected_witness: Anchor,
    pub authorities: RolloutAuthorities,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tss_esapi::TctiNameConf;

    #[test]
    #[ignore = "requires a verified swtpm bundle and an isolated root user namespace"]
    fn protected_supervisor_excludes_concurrent_owner_and_replaces_endpoint() -> Result<()> {
        let bundle = PathBuf::from(std::env::var("OMAFAZE_SWTPM_BUNDLE")?);
        let directory = tempfile::tempdir_in("/")?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        DirBuilder::new()
            .mode(0o700)
            .create(directory.path().join("state"))?;
        let mut owner = DisposableSupervisor::open(directory.path(), &bundle)?;
        assert!(DisposableSupervisor::open(directory.path(), &bundle).is_err());
        let old = owner.instance.as_ref().unwrap().directory.clone();
        let old_tcti: TctiNameConf =
            format!("swtpm:path={}", old.join("tpm.sock").display()).parse()?;
        let mut stale = tss_esapi::Context::new(old_tcti.clone())?;
        stale.read_clock()?;
        owner.restart()?;
        assert_ne!(owner.instance.as_ref().unwrap().directory, old);
        assert!(!old.exists());
        assert!(stale.read_clock().is_err());
        assert!(tss_esapi::Context::new(old_tcti).is_err());
        assert!(DisposableSupervisor::open(directory.path(), &bundle).is_err());
        drop(owner);
        DisposableSupervisor::open(directory.path(), &bundle)?;
        Ok(())
    }

    #[cfg(all(
        debug_assertions,
        feature = "disposable-issuer",
        feature = "fault-injection",
        not(feature = "production-issuer")
    ))]
    #[test]
    #[ignore = "requires a verified swtpm bundle and an isolated root user namespace"]
    fn fixture_kill_backend_via_pidfd_then_restart_advances_epoch() -> Result<()> {
        let bundle = PathBuf::from(std::env::var("OMAFAZE_SWTPM_BUNDLE")?);
        let directory = tempfile::tempdir_in("/")?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        DirBuilder::new()
            .mode(0o700)
            .create(directory.path().join("state"))?;
        let mut owner = DisposableSupervisor::open(directory.path(), &bundle)?;
        let epoch_before = owner.reset_count()?;
        let pid = owner.kill_backend()?;
        assert!(pid > 0);
        assert!(!owner.backend_alive());
        assert!(owner.instance.as_ref().unwrap().connect().is_err());
        owner.restart()?;
        assert!(owner.reset_count()? > epoch_before);
        assert!(owner.backend_alive());
        Ok(())
    }

    #[cfg(debug_assertions)]
    #[test]
    #[ignore = "requires a verified swtpm bundle and an isolated root user namespace"]
    fn enrolled_writer_provisions_distinct_anchors_in_supervised_tpm() -> Result<()> {
        use crate::policy::tuple::Sha256Name;
        use tss_esapi::{
            handles::{KeyHandle, PersistentTpmHandle},
            interface_types::{
                algorithm::HashingAlgorithm,
                data_handles::Persistent,
                key_bits::RsaKeyBits,
                reserved_handles::{Hierarchy, Provision},
            },
            structures::{Digest, HashScheme, RsaExponent, RsaScheme},
            utils::create_unrestricted_signing_rsa_public,
        };
        let bundle = PathBuf::from(std::env::var("OMAFAZE_SWTPM_BUNDLE")?);
        let directory = tempfile::tempdir_in("/")?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        DirBuilder::new()
            .mode(0o700)
            .create(directory.path().join("state"))?;
        let owner = DisposableSupervisor::open(directory.path(), &bundle)?;
        let mut tpm = owner.instance.as_ref().unwrap().connect()?;
        let public = create_unrestricted_signing_rsa_public(
            RsaScheme::RsaSsa(HashScheme::new(HashingAlgorithm::Sha256)),
            RsaKeyBits::Rsa2048,
            RsaExponent::default(),
        )?;
        let key = tpm.context.execute_with_nullauth_session(|ctx| {
            ctx.create_primary(Hierarchy::Owner, public, None, None, None, None)
        })?;
        let handle = 0x8100_0137;
        let mut persistent = tpm.context.execute_with_nullauth_session(|ctx| {
            ctx.evict_control(
                Provision::Owner,
                key.key_handle.into(),
                Persistent::Persistent(PersistentTpmHandle::new(handle)?),
            )
        })?;
        let (_, name, _) = tpm.context.read_public(KeyHandle::from(persistent))?;
        let name = Sha256Name::from_digest(name.value()[2..].try_into()?);
        tpm.context.tr_close(&mut persistent)?;
        let hash = [0x42; 32];
        let signature =
            super::super::writer::sign_with_enrolled_writer(&mut tpm.context, handle, name, hash)?;
        tpm.context
            .verify_signature(key.key_handle, Digest::from_bytes(&hash)?, signature)?;
        assert!(
            super::super::writer::sign_with_enrolled_writer(
                &mut tpm.context,
                handle,
                Sha256Name::from_digest([0x43; 32]),
                hash,
            )
            .is_err()
        );
        tpm.context.flush_context(key.key_handle.into())?;
        let issuer_directory = directory.path().join("issuer");
        DirBuilder::new().mode(0o700).create(&issuer_directory)?;
        let anchor_policy = crate::policy::tuple::AnchorPolicy {
            writer_signer: name,
            delete_signer: Sha256Name::from_digest([10; 32]),
            genesis_ref: [1; 32],
            write_policy_ref: [2; 32],
            grant_ref: [3; 32],
            delete_ref: [4; 32],
        };
        let witness_policy = crate::policy::tuple::AnchorPolicy {
            genesis_ref: [5; 32],
            write_policy_ref: [6; 32],
            grant_ref: [7; 32],
            delete_ref: [8; 32],
            ..anchor_policy
        };
        let anchor = AnchorDefinition {
            index: 0x0150_0137,
            authorization_policy: anchor_policy.authorization_policy(),
        };
        let witness = AnchorDefinition {
            index: 0x0150_0138,
            authorization_policy: witness_policy.authorization_policy(),
        };
        let enrollment = serde_json::to_vec(&serde_json::json!({
            "anchor": anchor,
            "witness": witness,
            "witness_policy": witness_policy,
            "writer_handle": handle,
            "authorities": RolloutAuthorities {
                schema_version: 1,
                approval_signer: Sha256Name::from_digest([11; 32]),
                unseal_policy_ref: [9; 32],
                anchor_policy,
                header_bytes: 16_777_216,
            },
        }))?;
        super::super::issuer::provision_fresh(&mut tpm, &issuer_directory, &enrollment)?;
        let anchor_value = tpm.read_rollout_anchor(&anchor)?;
        let witness_value = tpm.read_rollout_anchor(&witness)?;
        assert!(
            super::super::issuer::provision_fresh(&mut tpm, &issuer_directory, &enrollment)
                .is_err()
        );
        assert_eq!(anchor_value, tpm.read_rollout_anchor(&anchor)?);
        assert_eq!(witness_value, tpm.read_rollout_anchor(&witness)?);
        Ok(())
    }

    #[cfg(feature = "physical-fixture")]
    #[test]
    #[ignore = "requires a verified swtpm bundle and an isolated root user namespace"]
    fn physical_fixture_lifecycle_on_disposable_swtpm() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let bundle = PathBuf::from(std::env::var("OMAFAZE_SWTPM_BUNDLE")?);
        let directory = tempfile::tempdir_in("/")?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        DirBuilder::new()
            .mode(0o700)
            .create(directory.path().join("state"))?;
        let fixture_dir = directory.path().join("omafaze-physical-fixture");
        DirBuilder::new().mode(0o700).create(&fixture_dir)?;
        // Disposable regular-file LUKS volume for identity checks only.
        let luks_file = directory.path().join("disposable-luks.img");
        let pass_file = directory.path().join("disposable-pass");
        fs::write(&pass_file, b"fixture-passphrase-for-disposable-test\n")?;
        fs::set_permissions(&pass_file, fs::Permissions::from_mode(0o600))?;
        // SAFETY: single-threaded ignored test harness.
        unsafe {
            std::env::set_var("OMAFAZE_PHYSICAL_FIXTURE", "DISPOSABLE-PHYSICAL-FIXTURE");
            std::env::set_var("OMAFAZE_FIXTURE_PASSPHRASE_FILE", pass_file.as_os_str())
        };
        let created_uuid = super::super::physical_fixture::init_luks(&fixture_dir, &luks_file)?;
        assert!(!created_uuid.is_empty());
        // SAFETY: as above.
        unsafe { std::env::remove_var("OMAFAZE_FIXTURE_PASSPHRASE_FILE") };
        // SAFETY: test harness runs this single test with --test-threads=1.
        unsafe { std::env::set_var("OMAFAZE_PHYSICAL_FIXTURE", "DISPOSABLE-PHYSICAL-FIXTURE") };
        let supervisor = DisposableSupervisor::open(directory.path(), &bundle)?;
        let mut tpm = supervisor.instance.as_ref().unwrap().connect()?;
        let pf = super::super::physical_fixture::preflight(&mut tpm, &fixture_dir, &luks_file)?;
        assert!(pf.starts_with("PREFLIGHT_OK"), "{pf}");
        super::super::physical_fixture::provision(&mut tpm, &fixture_dir, &luks_file)?;
        assert!(
            super::super::physical_fixture::preflight(&mut tpm, &fixture_dir, &luks_file).is_ok()
        );
        let a1 = super::super::physical_fixture::extend(
            &mut tpm,
            &fixture_dir,
            &luks_file,
            "transition",
        )?;
        let a2 = super::super::physical_fixture::extend(
            &mut tpm,
            &fixture_dir,
            &luks_file,
            "finalization",
        )?;
        assert_ne!(a1.value, a2.value);
        assert_eq!(
            super::super::physical_fixture::reconcile(&mut tpm, &fixture_dir, &luks_file)?,
            "idle"
        );
        assert!(
            super::super::physical_fixture::delete(&mut tpm, &fixture_dir, &luks_file).is_err()
        );
        // SAFETY: as above.
        unsafe { std::env::set_var("OMAFAZE_PHYSICAL_DELETE", "DELETE-DISPOSABLE-INDICES") };
        super::super::physical_fixture::delete(&mut tpm, &fixture_dir, &luks_file)?;
        // SAFETY: as above.
        unsafe { std::env::remove_var("OMAFAZE_PHYSICAL_DELETE") };
        let pf2 = super::super::physical_fixture::preflight(&mut tpm, &fixture_dir, &luks_file)?;
        assert!(pf2.starts_with("PREFLIGHT_OK"), "{pf2}");
        Ok(())
    }
}
