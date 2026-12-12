//! Lifecycle control for an explicitly isolated, disposable swtpm instance.
use super::{NativeTpm, TctiNameConf};
use crate::transaction::storage::Storage;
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
                let tcti: TctiNameConf = format!("swtpm:path={}", socket.display()).parse()?;
                let mut tpm = NativeTpm {
                    context: tss_esapi::Context::new(tcti)?,
                };
                instance.reset_count = tpm.context.read_clock()?.clock_info().reset_count();
                break;
            }
            ensure!(Instant::now() < deadline, "Simulator startup timed out");
            thread::sleep(Duration::from_millis(20));
        }
        self.instance = Some(instance);
        Ok(())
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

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
}
