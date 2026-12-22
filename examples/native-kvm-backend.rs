//! Fixture-only persistent native KVM backend supervisor (Option 1).
//!
//! Owns the sole disposable swtpm backend across a guest launch while the
//! guest coordinator executes `reconcile-protected` natively against it
//! (no virtio grant channel). The guest owns its ESYS authorization
//! session; this supervisor owns only the backend process/endpoints and
//! never claims that session. Debug + `disposable-issuer,fault-injection`
//! only; refuses to serve in production or ordinary release builds.
//!
//! Stdin line protocol (one reply line per command, flushed):
//!   READY <supervisor_pid> <control_socket> <backend_pid> <reset_count> <state_sha256>
//!   KILL_BACKEND  -> BACKEND_KILLED <backend_pid>
//!   RESTART       -> RESTARTED <reset_count> <control_socket_name> <backend_pid> <state_sha256>
//!   STATUS        -> STATUS alive=<0|1> backend_pid=<n> reset_count=<n> state_sha256=<hex>
//!   QUIT | EOF    -> exit (dropping the supervisor stops a live backend)
//!
//! Run inside an isolated root user namespace with a private simulator
//! state clone at the sim path and a verified tools bundle. Defaults
//! match the fixture harness mounts: sim=/sim tools=/tools; override
//! with positional args `<sim_dir> <tools_dir>`.

#[cfg(all(
    debug_assertions,
    feature = "disposable-issuer",
    feature = "fault-injection",
    not(feature = "production-issuer")
))]
fn main() -> anyhow::Result<()> {
    use anyhow::bail;
    use omafaze_disk::tpm::native::supervisor::DisposableSupervisor;
    use std::{
        io::{BufRead, Write},
        path::Path,
    };

    let mut args = std::env::args().skip(1);
    let sim = args.next().unwrap_or_else(|| "/sim".to_owned());
    let tools = args.next().unwrap_or_else(|| "/tools".to_owned());
    let mut supervisor = DisposableSupervisor::open(Path::new(&sim), Path::new(&tools))?;
    println!(
        "READY {} {} {} {} {}",
        std::process::id(),
        supervisor.control_socket()?.display(),
        supervisor.backend_pid()?,
        supervisor.reset_count()?,
        supervisor.simulator_state_sha256()?
    );
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        match line?.trim() {
            "KILL_BACKEND" => {
                let pid = supervisor.kill_backend()?;
                println!("BACKEND_KILLED {pid}");
            }
            "RESTART" => {
                // Epoch advance on unchanged state, as observed by
                // restart(); not a session-retirement proof.
                supervisor.restart()?;
                println!(
                    "RESTARTED {} {} {} {}",
                    supervisor.reset_count()?,
                    supervisor.control_socket_name()?.display(),
                    supervisor.backend_pid()?,
                    supervisor.simulator_state_sha256()?
                );
            }
            "STATUS" => {
                println!(
                    "STATUS alive={} backend_pid={} reset_count={} state_sha256={}",
                    u8::from(supervisor.backend_alive()),
                    supervisor.backend_pid()?,
                    supervisor.reset_count()?,
                    supervisor.simulator_state_sha256()?
                );
            }
            "QUIT" => break,
            "" => {}
            other => bail!("unknown supervisor command: {other}"),
        }
        std::io::stdout().flush()?;
    }
    Ok(())
}

#[cfg(any(
    not(debug_assertions),
    not(feature = "disposable-issuer"),
    not(feature = "fault-injection"),
    feature = "production-issuer"
))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
