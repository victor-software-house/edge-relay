//! State files (`0600`) and swappable client cert storage.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::SystemTime;

use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::sign::CertifiedKey;
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::pem::PemObject as _;
use serde::{Deserialize, Serialize};

use crate::error::RelayError;
use crate::tls::x509::{parse_leaf_metadata, parse_pem_chain};

/// Default state filename inside `<state-dir>`.
pub const STATE_FILE_NAME: &str = "state.json";
/// Default local CA certificate filename inside `<state-dir>`.
pub const CA_CERT_FILE_NAME: &str = "ca.crt";
/// Default PID filename inside `<state-dir>`.
pub const PID_FILE_NAME: &str = "edge-relay.pid";
/// Readiness marker filename inside `<state-dir>`.
pub(crate) const READY_FILE_NAME: &str = "ready";
/// Daemon lock filename inside `<state-dir>`.
pub(crate) const LOCK_FILE_NAME: &str = "daemon.lock";
/// File storing the loopback control address inside `<state-dir>`.
pub(crate) const CONTROL_ADDR_FILE_NAME: &str = "control.addr";

/// Persisted state metadata (`0600`) for running and tearing down `edge-relay`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayState {
    /// Base issuer URL, such as `https://releases.vsh.dev`.
    pub issuer: String,
    /// Hostname extracted from `issuer`.
    pub issuer_host: String,
    /// Resolved upstream socket addresses for `issuer_host` before hosts
    /// edits.
    pub issuer_addrs: Vec<SocketAddr>,
    /// Intercepted `--host` names.
    pub hosts: Vec<String>,
    /// Resolved upstream socket addresses per intercepted host.
    pub upstreams: BTreeMap<String, Vec<SocketAddr>>,
    /// Local TLS listen port.
    pub listen_port: u16,
    /// Optional path to the PID file written by `start`.
    pub pid_file: Option<PathBuf>,
    /// Daemon process ID once launched.
    pub pid: Option<u32>,
    /// Random per-job secret token authenticating loopback shutdown requests.
    pub control_token: String,
    /// Ephemeral local CA certificate PEM.
    pub local_ca_cert_pem: String,
    /// Lowercase hex SHA-1 thumbprint of the ephemeral local CA certificate.
    pub local_ca_thumbprint_sha1: String,
    /// Ephemeral local leaf server certificate PEM.
    pub local_server_cert_pem: String,
    /// Ephemeral local leaf server private key PEM.
    pub local_server_key_pem: String,
    /// Active client cert chain PEM.
    pub client_cert_pem: String,
    /// Active client private key PEM.
    pub client_key_pem: String,
    /// Hex serial of the active client certificate.
    pub client_serial: String,
    /// Expiry of the active client certificate as Unix seconds.
    pub client_not_after_unix: u64,
    /// Optional `X-Job-Session` identifier for correlation across renewals.
    pub job_session: Option<String>,
    /// Path to `/etc/hosts` (or custom test path) mutated on `start`.
    pub hosts_path: PathBuf,
    /// Optional Linux CA destination path used on `start`.
    pub linux_ca_path: Option<PathBuf>,
    /// Whether the OS trust store was updated and must be cleaned on `stop`.
    pub trust_installed: bool,
}

impl RelayState {
    /// Writes `self` atomically with `0600` permissions inside `state_dir`.
    ///
    /// # Errors
    ///
    /// Returns an error if creating `state_dir`, serializing JSON, or
    /// atomically writing fails.
    pub fn write_atomic(&self, state_dir: &Path) -> Result<(), RelayError> {
        ensure_private_dir(state_dir)?;
        let target = state_dir.join(STATE_FILE_NAME);
        let temp = state_dir.join("state.json.tmp");
        let payload = serde_json::to_vec_pretty(self).map_err(|source| RelayError::StateJson {
            path: target.clone(),
            source,
        })?;
        write_private_file(&temp, &payload, 0o600)?;
        fs::rename(&temp, &target).map_err(|source| RelayError::StateIo {
            action: "rename state file",
            path: target,
            source,
        })
    }

    /// Reads `state.json` from `state_dir`.
    ///
    /// # Errors
    ///
    /// Returns an error if `state.json` cannot be read or parsed.
    pub fn read_from(state_dir: &Path) -> Result<Self, RelayError> {
        let path = state_dir.join(STATE_FILE_NAME);
        let bytes = fs::read(&path).map_err(|source| RelayError::StateIo {
            action: "read state file",
            path: path.clone(),
            source,
        })?;
        serde_json::from_slice(&bytes).map_err(|source| RelayError::StateJson { path, source })
    }
}

/// Active client certificate and private key held in memory for lock-free TLS
/// handshakes.
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    /// Active client cert and key held in memory.
    pub certified_key: Arc<CertifiedKey>,
    /// PEM cert chain.
    pub cert_pem: String,
    /// PEM private key.
    pub key_pem: String,
    /// Hex serial sent in `X-Replace-Serial`.
    pub serial_hex: String,
    /// Expiry timestamp.
    pub not_after: SystemTime,
}

impl ClientIdentity {
    /// Parses a client cert chain PEM and private key PEM into a
    /// `ClientIdentity`.
    ///
    /// # Errors
    ///
    /// Returns an error if either PEM payload is invalid or key parsing fails.
    pub fn from_pem(cert_pem: String, key_pem: String) -> Result<Self, RelayError> {
        let certs = parse_pem_chain(cert_pem.as_bytes())?;
        let leaf = parse_leaf_metadata(certs[0].as_ref())?;
        let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|err| {
            RelayError::Config {
                reason: format!("invalid client private key pem: {err}"),
            }
        })?;
        let signing_key = any_supported_type(&key_der).map_err(RelayError::Tls)?;
        let certified_key = Arc::new(CertifiedKey::new(certs, signing_key));
        let not_after = leaf.not_after_time();
        Ok(Self {
            certified_key,
            cert_pem,
            key_pem,
            serial_hex: leaf.serial_hex,
            not_after,
        })
    }
}

/// Swappable client certificate resolver backed by
/// `Arc<RwLock<ClientIdentity>>`.
#[derive(Debug, Clone)]
pub struct ClientIdentityStore {
    inner: Arc<RwLock<ClientIdentity>>,
}

impl ClientIdentityStore {
    /// Creates a store seeded with the initial `identity`.
    #[must_use]
    pub fn new(identity: ClientIdentity) -> Self {
        Self {
            inner: Arc::new(RwLock::new(identity)),
        }
    }

    /// Returns a cloned snapshot of the active identity without holding the
    /// lock.
    #[must_use]
    pub fn snapshot(&self) -> ClientIdentity {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.clone()
    }

    /// Replaces the active identity atomically for subsequent upstream
    /// handshakes.
    pub fn replace(&self, next: ClientIdentity) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        *guard = next;
    }
}

impl ResolvesClientCert for ClientIdentityStore {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        Some(Arc::clone(&guard.certified_key))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Creates `dir` (and parents) with `0700` permissions on Unix.
///
/// # Errors
///
/// Returns an error if directory creation fails.
pub fn ensure_private_dir(dir: &Path) -> Result<(), RelayError> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|source| RelayError::StateIo {
        action: "create state directory",
        path: dir.to_path_buf(),
        source,
    })
}

/// Writes `bytes` to `path` with explicit Unix file mode (`0600` or `0644`).
///
/// # Errors
///
/// Returns an error if creating, writing, or syncing the file fails.
pub fn write_private_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), RelayError> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        options.mode(mode);
    }
    let mut file = options.open(path).map_err(|source| RelayError::StateIo {
        action: "open file for write",
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(bytes)
        .map_err(|source| RelayError::StateIo {
            action: "write file",
            path: path.to_path_buf(),
            source,
        })?;
    file.sync_all().map_err(|source| RelayError::StateIo {
        action: "sync file",
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|source| {
            RelayError::StateIo {
                action: "set file permissions",
                path: path.to_path_buf(),
                source,
            }
        })?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}
