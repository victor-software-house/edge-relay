//! Start logic for detached and foreground modes.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::mem::DropGuard;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
#[cfg(windows)]
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use std::{env, thread};

use aws_lc_rs::rand;
use rustls::RootCertStore;
use tokio::runtime::Builder;
use tokio::sync::watch;

use crate::daemon::process::{terminate_fallback, wait_for_daemon_ready, write_pid_file};
use crate::daemon::state::{
    CA_CERT_FILE_NAME, ClientIdentity, ClientIdentityStore, READY_FILE_NAME, RelayState,
    ensure_private_dir, write_private_file,
};
use crate::error::RelayError;
use crate::net::http_client::{default_root_store, parse_https_url, resolve_host_addrs};
use crate::net::oidc::OidcProvider;
use crate::net::proxy::{BoundRelay, RelayServerConfig, RenewalSettings};
use crate::system::hosts::{LoopbackFamily, install_hosts_file_for, restore_hosts_file};
use crate::system::trust::{TrustMode, install_ca, remove_ca};
use crate::tls::edge_client::{
    CertificateExchange, generate_local_tls_material, request_client_certificate,
};

/// Options for `edge-relay start`.
#[derive(Debug, Clone)]
pub struct StartOptions {
    /// Base `edge` issuer URL (for example `https://releases.vsh.dev`).
    pub issuer: String,
    /// Hostnames routed through mTLS.
    pub hosts: Vec<String>,
    /// State directory path.
    pub state_dir: PathBuf,
    /// Local TLS port (`443` by default).
    pub listen_port: u16,
    /// Optional PID file path.
    pub pid_file: Option<PathBuf>,
    /// Optional `X-Job-Session` ID.
    pub job_session: Option<String>,
    /// Path to the hosts file (override for tests).
    pub hosts_path: PathBuf,
    /// Trust store mode (override for tests).
    pub trust_mode: TrustMode,
    /// Optional OIDC override for tests.
    pub oidc_override: Option<OidcProvider>,
    /// Optional root store override for tests.
    pub roots_override: Option<Arc<RootCertStore>>,
    /// Optional upstream address map for tests.
    pub upstreams_override: Option<BTreeMap<String, Vec<SocketAddr>>>,
    /// Optional issuer addresses for tests.
    pub issuer_addrs_override: Option<Vec<SocketAddr>>,
    /// Max open streams (`0` uses the default).
    pub max_connections: usize,
}

/// Starts `edge-relay` in detached daemon mode.
///
/// # Errors
///
/// Returns an error if token exchange, lookup, trust setup, hosts update, or
/// daemon start fails. Partial edits roll back on error.
pub async fn start_daemonized(options: StartOptions) -> Result<RelayState, RelayError> {
    let state = prepare_state(&options).await?;
    let ca_path = options.state_dir.join(CA_CERT_FILE_NAME);
    let trust_guard = DropGuard::new(
        (
            options.trust_mode.clone(),
            ca_path.clone(),
            state.local_ca_thumbprint_sha1.clone(),
        ),
        |(mode, cert_path, thumbprint)| {
            rollback_trust_sync(&mode, &cert_path, &thumbprint);
        },
    );
    install_ca(&options.trust_mode, &ca_path, &state.local_ca_cert_pem).await?;

    let ready_path = options.state_dir.join(READY_FILE_NAME);
    let _ = fs::remove_file(&ready_path);

    let mut child = spawn_daemon_child(&options.state_dir)?;
    let child_pid = child.id();
    let child_guard = DropGuard::new(child_pid, |pid| {
        terminate_fallback(Some(pid));
    });
    write_pid_file(&options.state_dir, options.pid_file.as_deref(), child_pid)?;

    let family = wait_for_daemon_ready(&mut child, &ready_path, &options.state_dir).await?;
    let hosts_guard = DropGuard::new(options.hosts_path.clone(), |path| {
        let _ = restore_hosts_file(&path);
    });
    install_hosts_file_for(&options.hosts_path, &options.hosts, family)?;

    let mut final_state = RelayState::read_from(&options.state_dir).unwrap_or(state);
    final_state.pid = final_state.pid.or(Some(child_pid));
    let _ = DropGuard::dismiss(hosts_guard);
    let _ = DropGuard::dismiss(child_guard);
    let _ = DropGuard::dismiss(trust_guard);
    Ok(final_state)
}

/// Runs `edge-relay start --foreground` in the current process until `shutdown`
/// signals `true`.
///
/// # Errors
///
/// Returns an error if setup, port binding, or running the relay fails.
pub async fn start_foreground(
    options: StartOptions,
    shutdown: watch::Receiver<bool>,
) -> Result<RelayState, RelayError> {
    let mut state = prepare_state(&options).await?;
    state.pid = Some(process::id());
    state.write_atomic(&options.state_dir)?;
    write_pid_file(
        &options.state_dir,
        options.pid_file.as_deref(),
        process::id(),
    )?;

    let roots = options
        .roots_override
        .clone()
        .unwrap_or_else(default_root_store);
    let oidc = match options.oidc_override.clone() {
        Some(provider) => provider,
        None => OidcProvider::from_env(Arc::clone(&roots))?,
    };
    let identity =
        ClientIdentity::from_pem(state.client_cert_pem.clone(), state.client_key_pem.clone())?;
    let store = ClientIdentityStore::new(identity);
    let bound = BoundRelay::bind(
        RelayServerConfig {
            listen_port: options.listen_port,
            local_server_cert_pem: state.local_server_cert_pem.clone(),
            local_server_key_pem: state.local_server_key_pem.clone(),
            upstreams: state.upstreams.clone(),
            upstream_roots: Arc::clone(&roots),
            max_connections: options.max_connections,
            state_dir: Some(options.state_dir.clone()),
            persisted_state: Some(state.clone()),
            renewal: Some(RenewalSettings {
                issuer: state.issuer.clone(),
                issuer_addrs: state.issuer_addrs.clone(),
                job_session: state.job_session.clone(),
                oidc,
                lead_time: None,
            }),
        },
        store,
    )
    .await?;

    let ca_path = options.state_dir.join(CA_CERT_FILE_NAME);
    let hosts_guard = DropGuard::new(options.hosts_path.clone(), |path| {
        let _ = restore_hosts_file(&path);
    });
    let trust_guard = DropGuard::new(
        (
            options.trust_mode.clone(),
            ca_path.clone(),
            state.local_ca_thumbprint_sha1.clone(),
        ),
        |(mode, cert_path, thumbprint)| {
            rollback_trust_sync(&mode, &cert_path, &thumbprint);
        },
    );
    let family = if bound.ipv6_addr().is_some() {
        LoopbackFamily::DualStack
    } else {
        LoopbackFamily::Ipv4Only
    };
    install_ca(&options.trust_mode, &ca_path, &state.local_ca_cert_pem).await?;
    install_hosts_file_for(&options.hosts_path, &options.hosts, family)?;

    state.listen_port = bound.ipv4_addr().port();
    state.write_atomic(&options.state_dir)?;
    bound.serve(shutdown).await;

    let _ = restore_hosts_file(&options.hosts_path);
    let _ = remove_ca(
        &options.trust_mode,
        &ca_path,
        &state.local_ca_thumbprint_sha1,
    )
    .await;
    let mut final_state = RelayState::read_from(&options.state_dir).unwrap_or(state);
    final_state.pid = None;
    let _ = final_state.write_atomic(&options.state_dir);
    let _ = DropGuard::dismiss(hosts_guard);
    let _ = DropGuard::dismiss(trust_guard);
    Ok(final_state)
}

fn spawn_daemon_child(state_dir: &Path) -> Result<process::Child, RelayError> {
    let exe = env::current_exe().map_err(|source| RelayError::StateIo {
        action: "locate current executable",
        path: state_dir.to_path_buf(),
        source,
    })?;
    let log_path = state_dir.join("relay.log");
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|source| RelayError::StateIo {
            action: "open daemon log file",
            path: log_path,
            source,
        })?;
    let stderr_file = log_file.try_clone().map_err(|source| RelayError::StateIo {
        action: "clone daemon log file handle",
        path: state_dir.to_path_buf(),
        source,
    })?;

    let mut cmd = Command::new(exe);
    cmd.arg("daemon")
        .arg("--state-dir")
        .arg(state_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(stderr_file));
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    cmd.spawn().map_err(|source| RelayError::StateIo {
        action: "spawn relay daemon",
        path: state_dir.to_path_buf(),
        source,
    })
}

async fn prepare_state(options: &StartOptions) -> Result<RelayState, RelayError> {
    if options.hosts.is_empty() {
        return Err(RelayError::Config {
            reason: "at least one --host is required".to_owned(),
        });
    }
    let parsed_issuer = parse_https_url(&options.issuer)?;
    let roots = options
        .roots_override
        .clone()
        .unwrap_or_else(default_root_store);
    let oidc = match options.oidc_override.clone() {
        Some(provider) => provider,
        None => OidcProvider::from_env(Arc::clone(&roots))?,
    };

    let issuer_addrs = match options.issuer_addrs_override.clone() {
        Some(addrs) => addrs,
        None => resolve_host_addrs(&parsed_issuer.host, parsed_issuer.port).await?,
    };
    let mut upstreams = options.upstreams_override.clone().unwrap_or_default();
    for host in &options.hosts {
        if !upstreams.contains_key(host) {
            let addrs = resolve_host_addrs(host, 443).await?;
            upstreams.insert(host.clone(), addrs);
        }
    }

    let oidc_jwt = oidc.fetch_jwt().await?;
    let identity = request_client_certificate(CertificateExchange {
        issuer: &options.issuer,
        issuer_addrs: &issuer_addrs,
        oidc_jwt: &oidc_jwt,
        job_session: options.job_session.as_deref(),
        replace_serial: None,
        roots,
    })
    .await?;

    let session_label = options
        .job_session
        .as_deref()
        .unwrap_or(&identity.serial_hex);
    let local_tls = generate_local_tls_material(&options.hosts, session_label)?;
    let control_token = generate_control_token()?;

    ensure_private_dir(&options.state_dir)?;
    let ca_path = options.state_dir.join(CA_CERT_FILE_NAME);
    write_private_file(&ca_path, local_tls.ca_cert_pem.as_bytes(), 0o644)?;

    let not_after_unix = identity
        .not_after
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs());
    let linux_ca_path = match &options.trust_mode {
        TrustMode::System { linux_ca_path } => Some(linux_ca_path.clone()),
        TrustMode::Noop => None,
    };

    let state = RelayState {
        issuer: options.issuer.clone(),
        issuer_host: parsed_issuer.host,
        issuer_addrs,
        hosts: options.hosts.clone(),
        upstreams,
        listen_port: options.listen_port,
        pid_file: options.pid_file.clone(),
        pid: None,
        control_token,
        local_ca_cert_pem: local_tls.ca_cert_pem,
        local_ca_thumbprint_sha1: local_tls.ca_thumbprint_sha1,
        local_server_cert_pem: local_tls.server_cert_pem,
        local_server_key_pem: local_tls.server_key_pem,
        client_cert_pem: identity.cert_pem,
        client_key_pem: identity.key_pem,
        client_serial: identity.serial_hex,
        client_not_after_unix: not_after_unix,
        job_session: options.job_session.clone(),
        hosts_path: options.hosts_path.clone(),
        linux_ca_path,
        trust_installed: !matches!(options.trust_mode, TrustMode::Noop),
    };
    state.write_atomic(&options.state_dir)?;
    Ok(state)
}

fn generate_control_token() -> Result<String, RelayError> {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes).map_err(|err| RelayError::Config {
        reason: format!("failed to generate random control token: {err}"),
    })?;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

fn rollback_trust_sync(mode: &TrustMode, ca_path: &Path, thumbprint: &str) {
    let mode_owned = mode.clone();
    let path_owned = ca_path.to_path_buf();
    let thumbprint_owned = thumbprint.to_owned();
    let _ = thread::spawn(move || {
        if let Ok(rt) = Builder::new_current_thread().enable_all().build() {
            let _ = rt.block_on(remove_ca(&mode_owned, &path_owned, &thumbprint_owned));
        }
    })
    .join();
}
