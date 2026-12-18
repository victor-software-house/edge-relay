//! OS trust store adapters (Linux, macOS, and Windows) and child process
//! runner.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;
use tokio::time::timeout;

use crate::error::SystemSetupError;

/// Default Linux CA destination read by `update-ca-certificates`.
pub const LINUX_CA_CERT_PATH: &str = "/usr/local/share/ca-certificates/edge-relay.crt";

const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Controls how the ephemeral local CA is added to and removed from the trust
/// store.
#[derive(Debug, Clone)]
pub enum TrustMode {
    /// Mutates the host trust store (Linux, macOS System keychain, or Windows
    /// Root store).
    System {
        /// Destination path on Linux; unused on macOS and Windows.
        linux_ca_path: PathBuf,
    },
    /// Records nothing in OS trust stores; intended for hermetic tests.
    Noop,
}

impl Default for TrustMode {
    fn default() -> Self {
        Self::System {
            linux_ca_path: PathBuf::from(LINUX_CA_CERT_PATH),
        }
    }
}

/// Installs the ephemeral local CA certificate (`ca_pem`) into the configured
/// trust store.
///
/// # Errors
///
/// Returns an error if writing the CA file or running the OS trust tool fails.
pub async fn install_ca(
    mode: &TrustMode,
    ca_cert_path: &Path,
    ca_pem: &str,
) -> Result<(), SystemSetupError> {
    match mode {
        TrustMode::Noop => Ok(()),
        TrustMode::System { linux_ca_path } => {
            install_system_ca(linux_ca_path, ca_cert_path, ca_pem).await
        }
    }
}

/// Removes the ephemeral local CA certificate from the configured trust store.
///
/// # Errors
///
/// Returns an error if removing the CA file or running the OS trust tool fails.
pub async fn remove_ca(
    mode: &TrustMode,
    ca_cert_path: &Path,
    ca_thumbprint_sha1: &str,
) -> Result<(), SystemSetupError> {
    match mode {
        TrustMode::Noop => Ok(()),
        TrustMode::System { linux_ca_path } => {
            remove_system_ca(linux_ca_path, ca_cert_path, ca_thumbprint_sha1).await
        }
    }
}

#[cfg(target_os = "linux")]
async fn install_system_ca(
    linux_ca_path: &Path,
    _ca_cert_path: &Path,
    ca_pem: &str,
) -> Result<(), SystemSetupError> {
    install_linux_ca_with(linux_ca_path, ca_pem, &["update-ca-certificates"]).await
}

#[cfg(target_os = "linux")]
async fn install_linux_ca_with(
    linux_ca_path: &Path,
    ca_pem: &str,
    command: &[&str],
) -> Result<(), SystemSetupError> {
    use std::fs;
    use std::io::Error as IoError;

    use crate::daemon::state::write_private_file;

    if let Some(parent) = linux_ca_path.parent() {
        fs::create_dir_all(parent).map_err(|source| SystemSetupError::Io {
            action: "create ca-certificates directory",
            path: parent.to_path_buf(),
            source,
        })?;
    }
    write_private_file(linux_ca_path, ca_pem.as_bytes(), 0o644).map_err(|err| {
        SystemSetupError::Io {
            action: "write linux ca certificate",
            path: linux_ca_path.to_path_buf(),
            source: IoError::other(err.to_string()),
        }
    })?;
    run_checked_command(command).await
}

#[cfg(target_os = "linux")]
async fn remove_system_ca(
    linux_ca_path: &Path,
    _ca_cert_path: &Path,
    _ca_thumbprint_sha1: &str,
) -> Result<(), SystemSetupError> {
    remove_linux_ca_with(linux_ca_path, &["update-ca-certificates", "--fresh"]).await
}

#[cfg(target_os = "linux")]
async fn remove_linux_ca_with(
    linux_ca_path: &Path,
    command: &[&str],
) -> Result<(), SystemSetupError> {
    use std::fs;

    if linux_ca_path.exists() {
        fs::remove_file(linux_ca_path).map_err(|source| SystemSetupError::Io {
            action: "remove linux ca certificate",
            path: linux_ca_path.to_path_buf(),
            source,
        })?;
    }
    run_checked_command(command).await
}

#[cfg(target_os = "macos")]
async fn install_system_ca(
    _linux_ca_path: &Path,
    ca_cert_path: &Path,
    _ca_pem: &str,
) -> Result<(), SystemSetupError> {
    let cert_arg = ca_cert_path.to_string_lossy();
    run_checked_command(&[
        "security",
        "add-trusted-cert",
        "-d",
        "-r",
        "trustRoot",
        "-k",
        "/Library/Keychains/System.keychain",
        cert_arg.as_ref(),
    ])
    .await
}

#[cfg(target_os = "macos")]
async fn remove_system_ca(
    _linux_ca_path: &Path,
    ca_cert_path: &Path,
    _ca_thumbprint_sha1: &str,
) -> Result<(), SystemSetupError> {
    if !ca_cert_path.exists() {
        return Ok(());
    }
    let cert_arg = ca_cert_path.to_string_lossy();
    run_checked_command(&["security", "remove-trusted-cert", "-d", cert_arg.as_ref()]).await
}

#[cfg(target_os = "windows")]
async fn install_system_ca(
    _linux_ca_path: &Path,
    ca_cert_path: &Path,
    _ca_pem: &str,
) -> Result<(), SystemSetupError> {
    let cert_arg = ca_cert_path.to_string_lossy();
    run_checked_command(&["certutil", "-addstore", "-f", "Root", cert_arg.as_ref()]).await
}

#[cfg(target_os = "windows")]
async fn remove_system_ca(
    _linux_ca_path: &Path,
    _ca_cert_path: &Path,
    ca_thumbprint_sha1: &str,
) -> Result<(), SystemSetupError> {
    if ca_thumbprint_sha1.is_empty() {
        return Ok(());
    }
    run_checked_command(&["certutil", "-delstore", "Root", ca_thumbprint_sha1]).await
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
async fn install_system_ca(
    _linux_ca_path: &Path,
    _ca_cert_path: &Path,
    _ca_pem: &str,
) -> Result<(), SystemSetupError> {
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
async fn remove_system_ca(
    _linux_ca_path: &Path,
    _ca_cert_path: &Path,
    _ca_thumbprint_sha1: &str,
) -> Result<(), SystemSetupError> {
    Ok(())
}

async fn run_checked_command(command: &[&str]) -> Result<(), SystemSetupError> {
    let Some((program, rest)) = command.split_first() else {
        return Ok(());
    };
    let mut cmd = Command::new(program);
    cmd.args(rest)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let Ok(joined) = timeout(COMMAND_TIMEOUT, cmd.output()).await else {
        return Err(SystemSetupError::CommandFailed {
            argv: command.join(" "),
            status: "timed out".to_owned(),
            stderr: "command exceeded deadline".to_owned(),
        });
    };
    let output = joined.map_err(|source| SystemSetupError::Spawn {
        argv: command.join(" "),
        source,
    })?;
    if !output.status.success() {
        return Err(SystemSetupError::from_exit(
            command,
            output.status,
            &output.stderr,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
