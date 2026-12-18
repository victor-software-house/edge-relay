//! Stop logic: revoke the job cert, end the daemon, and clean up.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use rustls::RootCertStore;

use crate::daemon::process::stop_daemon_process;
use crate::daemon::state::{CA_CERT_FILE_NAME, ClientIdentity, RelayState};
use crate::error::RelayError;
use crate::net::http_client::default_root_store;
use crate::system::hosts::restore_hosts_file;
use crate::system::trust::{LINUX_CA_CERT_PATH, TrustMode, remove_ca};
use crate::tls::edge_client::revoke_client_certificate;

/// Parameters for `edge-relay stop`.
#[derive(Debug, Clone)]
pub struct StopOptions {
    /// State directory created by `start`.
    pub state_dir: PathBuf,
    /// Optional root store override (injectable for tests).
    pub roots_override: Option<Arc<RootCertStore>>,
    /// Optional trust store override (injectable for tests).
    pub trust_override: Option<TrustMode>,
}

/// Revokes the active cert, stops the daemon, and restores host files.
///
/// # Errors
///
/// Returns the first error from `/ci/revoke`, daemon stop, hosts restore, or CA
/// cleanup after running all steps.
pub async fn stop(options: StopOptions) -> Result<(), RelayError> {
    let state = RelayState::read_from(&options.state_dir)?;
    let roots = options.roots_override.unwrap_or_else(default_root_store);
    let mut first_error: Option<RelayError> = None;

    match ClientIdentity::from_pem(state.client_cert_pem.clone(), state.client_key_pem.clone()) {
        Ok(identity) => {
            if let Err(err) =
                revoke_client_certificate(&state.issuer, &state.issuer_addrs, identity, roots).await
            {
                first_error = Some(err);
            }
        }
        Err(err) => first_error = Some(err),
    }

    if let Err(err) = stop_daemon_process(&options.state_dir, state.pid, &state.control_token).await
        && first_error.is_none()
    {
        first_error = Some(err);
    }

    if let Err(err) = restore_hosts_file(&state.hosts_path)
        && first_error.is_none()
    {
        first_error = Some(RelayError::System(err));
    }

    if state.trust_installed {
        let trust_mode = options.trust_override.unwrap_or_else(|| TrustMode::System {
            linux_ca_path: state
                .linux_ca_path
                .clone()
                .unwrap_or_else(|| PathBuf::from(LINUX_CA_CERT_PATH)),
        });
        let ca_path = options.state_dir.join(CA_CERT_FILE_NAME);
        if let Err(err) = remove_ca(&trust_mode, &ca_path, &state.local_ca_thumbprint_sha1).await
            && first_error.is_none()
        {
            first_error = Some(RelayError::System(err));
        }
    }

    if let Some(pid_path) = state.pid_file.as_ref() {
        let _ = fs::remove_file(pid_path);
    }
    if let Err(source) = fs::remove_dir_all(&options.state_dir)
        && first_error.is_none()
    {
        first_error = Some(RelayError::StateIo {
            action: "remove state directory",
            path: options.state_dir,
            source,
        });
    }

    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}
