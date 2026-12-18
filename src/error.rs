//! Typed errors for `edge-relay`.

use std::io;
use std::path::PathBuf;
use std::process::ExitStatus;

use rustls_pki_types::InvalidDnsNameError;
use rustls_pki_types::pem::Error as PemError;
use thiserror::Error;

/// Error returned while reading a cert in binary or PEM form.
#[derive(Debug, Error)]
pub enum CertificateParseError {
    /// No cert block was present in the PEM payload.
    #[error("missing certificate block in pem response")]
    MissingPemCertificate,
    /// Invalid PEM encoding in cert payload.
    #[error("invalid pem certificate")]
    InvalidPem(#[source] PemError),
    /// Malformed binary structure in the leaf cert.
    #[error("malformed x509 certificate at {field}")]
    MalformedDer {
        /// Field being decoded.
        field: &'static str,
    },
    /// Invalid validity timestamp string.
    #[error("invalid certificate validity timestamp {raw:?}")]
    InvalidValidity {
        /// Raw timestamp string.
        raw: String,
    },
}

/// Error returned by the HTTP/1.1 + rustls client.
#[derive(Debug, Error)]
pub enum HttpClientError {
    /// Invalid URL supplied to the HTTP client.
    #[error("invalid url {url:?}: {reason}")]
    InvalidUrl {
        /// URL string that failed validation.
        url: String,
        /// Reason validation failed.
        reason: &'static str,
    },
    /// DNS resolution returned no addresses for the target host.
    #[error("no addresses resolved for {host}")]
    NoResolvedAddresses {
        /// Target hostname.
        host: String,
    },
    /// Invalid TLS server name for host routing.
    #[error("invalid tls server name {host:?}")]
    InvalidServerName {
        /// Hostname rejected by `ServerName`.
        host: String,
        /// Underlying DNS name error.
        #[source]
        source: InvalidDnsNameError,
    },
    /// Failed to build the rustls client configuration.
    #[error("failed to configure tls client")]
    TlsConfig(#[source] rustls::Error),
    /// TCP connection or TLS handshake failed or timed out.
    #[error("failed to connect to {host}")]
    Connect {
        /// Target hostname.
        host: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Connection attempt exceeded the timeout.
    #[error("connection to {host} timed out")]
    Timeout {
        /// Target hostname.
        host: String,
    },
    /// HTTP I/O or malformed response framing error.
    #[error("http transport failed for {host}")]
    Transport {
        /// Target hostname.
        host: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Response exceeded the permitted byte limit.
    #[error("http response from {host} exceeded {limit} bytes")]
    ResponseTooLarge {
        /// Target hostname.
        host: String,
        /// Maximum permitted bytes.
        limit: usize,
    },
    /// Malformed HTTP status line or headers.
    #[error("malformed http response from {host}: {reason}")]
    MalformedResponse {
        /// Target hostname.
        host: String,
        /// Specific framing defect.
        reason: &'static str,
    },
}

/// Error returned while managing `/etc/hosts` or system CA trust stores.
#[derive(Debug, Error)]
pub enum SystemSetupError {
    /// Reading or writing a system file failed.
    #[error("failed to {action} {path}")]
    Io {
        /// Operation attempted.
        action: &'static str,
        /// Target filesystem path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// A child process failed to launch, timed out, or exited non-zero.
    #[error("command {argv} failed ({status}): {stderr}")]
    CommandFailed {
        /// Joined command argv.
        argv: String,
        /// Exit status or failure summary.
        status: String,
        /// Captured stderr output.
        stderr: String,
    },
    /// Spawning a system child process failed.
    #[error("failed to spawn {argv}")]
    Spawn {
        /// Joined command argv.
        argv: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
}

impl SystemSetupError {
    /// Formats an exited child status and stderr into a structured error.
    pub(crate) fn from_exit(argv: &[&str], status: ExitStatus, stderr: &[u8]) -> Self {
        let joined = argv.join(" ");
        let detail = String::from_utf8_lossy(stderr).trim().to_owned();
        Self::CommandFailed {
            argv: joined,
            status: status.to_string(),
            stderr: if detail.is_empty() { "no stderr".to_owned() } else { detail },
        }
    }
}

/// Error returned by the relay lifecycle (`start`, `stop`, or `daemon`).
#[derive(Debug, Error)]
pub enum RelayError {
    /// GitHub OIDC environment variables are missing or invalid.
    #[error("missing or invalid oidc environment variable {name}")]
    MissingOidcEnv {
        /// Variable name.
        name: &'static str,
    },
    /// OIDC endpoint returned a non-2xx status or invalid JSON payload.
    #[error("oidc token request failed with status {status}: {body}")]
    OidcRejected {
        /// HTTP status code.
        status: u16,
        /// Truncated response body.
        body: String,
    },
    /// Parsing OIDC JSON failed.
    #[error("failed to parse oidc response json")]
    OidcJson(#[source] serde_json::Error),
    /// `POST /ci/certificate` or `POST /ci/revoke` returned an error status.
    #[error("edge endpoint {endpoint} returned status {status}: {body}")]
    EdgeRejected {
        /// Endpoint path.
        endpoint: &'static str,
        /// HTTP status code.
        status: u16,
        /// Truncated response body.
        body: String,
    },
    /// Cert request or local CA cert creation failed.
    #[error("certificate generation failed")]
    Keygen(#[source] rcgen::Error),
    /// X.509 parsing failed.
    #[error(transparent)]
    CertificateParse(#[from] CertificateParseError),
    /// HTTP transport error.
    #[error(transparent)]
    Http(#[from] HttpClientError),
    /// Host trust store or `/etc/hosts` operation failed.
    #[error(transparent)]
    System(#[from] SystemSetupError),
    /// Rustls configuration or key parsing failed.
    #[error("tls configuration error")]
    Tls(#[source] rustls::Error),
    /// Local state serialization or file I/O failed.
    #[error("state operation {action} failed at {path}")]
    StateIo {
        /// Action performed.
        action: &'static str,
        /// Target path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// State JSON failed to parse or serialize.
    #[error("invalid state json at {path}")]
    StateJson {
        /// State file path.
        path: PathBuf,
        /// Underlying serde error.
        #[source]
        source: serde_json::Error,
    },
    /// Another daemon already holds the instance lock.
    #[error("relay daemon is already running for state dir {state_dir}")]
    AlreadyRunning {
        /// Locked state directory.
        state_dir: PathBuf,
    },
    /// Daemon failed to become ready before timeout.
    #[error("relay daemon failed to start within deadline in {state_dir}")]
    StartTimeout {
        /// State directory.
        state_dir: PathBuf,
    },
    /// Daemon exited before signalling readiness.
    #[error("relay daemon exited early with status {status}")]
    DaemonExitedEarly {
        /// Child exit status.
        status: String,
    },
    /// Invalid CLI or runtime configuration.
    #[error("invalid configuration: {reason}")]
    Config {
        /// Description of the invalid option.
        reason: String,
    },
}
