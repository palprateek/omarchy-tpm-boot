//! Keep the disposable simulator alive across a KVM guest boot.
//! Run inside an isolated root user namespace with a private state clone.

#[cfg(all(debug_assertions, not(feature = "production-issuer")))]
fn main() -> anyhow::Result<()> {
    use omafaze_disk::tpm::native::supervisor::DisposableSupervisor;
    use std::{io, path::Path};

    // The launcher supplies only a private simulator clone and verified tools.
    let supervisor = DisposableSupervisor::open(Path::new("/sim"), Path::new("/tools"))?;
    println!(
        "READY {} {}",
        std::process::id(),
        supervisor.control_socket()?.display()
    );
    io::copy(&mut io::stdin().lock(), &mut io::sink())?;
    Ok(())
}

#[cfg(any(not(debug_assertions), feature = "production-issuer"))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
