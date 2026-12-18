//! Background daemon loop, lock file, signals, and stop socket.

use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::{self, Child};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::constant_time;
#[cfg(unix)]
use rustix::process::{Pid, Signal, kill_process};
use rustls::RootCertStore;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal as unix_signal};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use tracing::{info, warn};

use crate::daemon::state::{
    CONTROL_ADDR_FILE_NAME, ClientIdentity, ClientIdentityStore, LOCK_FILE_NAME, PID_FILE_NAME,
    READY_FILE_NAME, RelayState, ensure_private_dir, write_private_file,
};
use crate::error::RelayError;
use crate::net::http_client::default_root_store;
use crate::net::oidc::OidcProvider;
use crate::net::proxy::{BoundRelay, RelayServerConfig, RenewalSettings};
use crate::system::hosts::LoopbackFamily;

const READY_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(50);
const STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONTROL_LINE_BYTES: u64 = 256;

/// Runs the internal detached `edge-relay daemon --state-dir <dir>` loop.
///
/// # Errors
///
/// Returns an error if OIDC env variables are missing, the instance lock is
/// held, state is unreadable, or binding fails.
pub async fn run_daemon(state_dir: &Path) -> Result<(), RelayError> {
    let roots = default_root_store();
    let oidc = OidcProvider::from_env(Arc::clone(&roots))?;
    run_daemon_with(state_dir, roots, oidc).await
}

/// Runs the daemon loop using explicit TLS roots and OIDC provider.
///
/// # Errors
///
/// Returns an error if the instance lock is held, state is unreadable, or
/// binding fails.
pub async fn run_daemon_with(
    state_dir: &Path,
    roots: Arc<RootCertStore>,
    oidc: OidcProvider,
) -> Result<(), RelayError> {
    let lock_file = acquire_instance_lock(state_dir)?;
    let mut state = RelayState::read_from(state_dir)?;
    state.pid = Some(process::id());
    state.write_atomic(state_dir)?;
    let identity =
        ClientIdentity::from_pem(state.client_cert_pem.clone(), state.client_key_pem.clone())?;
    let store = ClientIdentityStore::new(identity);

    let bound = BoundRelay::bind(
        RelayServerConfig {
            listen_port: state.listen_port,
            local_server_cert_pem: state.local_server_cert_pem.clone(),
            local_server_key_pem: state.local_server_key_pem.clone(),
            upstreams: state.upstreams.clone(),
            upstream_roots: Arc::clone(&roots),
            max_connections: 0,
            state_dir: Some(state_dir.to_path_buf()),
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

    state.listen_port = bound.ipv4_addr().port();
    state.write_atomic(state_dir)?;

    let (tx, rx) = watch::channel(false);
    spawn_signal_watcher(tx.clone());
    if let Some(ctrl_addr) = spawn_control_listener(state.control_token, tx).await {
        write_private_file(
            &state_dir.join(CONTROL_ADDR_FILE_NAME),
            ctrl_addr.to_string().as_bytes(),
            0o600,
        )?;
    }

    let ready_marker = if bound.ipv6_addr().is_some() {
        b"dual-stack\n".as_slice()
    } else {
        b"ipv4\n".as_slice()
    };
    let ready_tmp = state_dir.join("ready.tmp");
    write_private_file(&ready_tmp, ready_marker, 0o600)?;
    fs::rename(&ready_tmp, state_dir.join(READY_FILE_NAME)).map_err(|source| {
        RelayError::StateIo {
            action: "publish ready marker",
            path: state_dir.join(READY_FILE_NAME),
            source,
        }
    })?;
    info!("edge-relay listening on {}", bound.ipv4_addr());
    bound.serve(rx).await;
    drop(lock_file);
    Ok(())
}

pub(crate) fn write_pid_file(
    state_dir: &Path,
    explicit_pid_file: Option<&Path>,
    pid: u32,
) -> Result<(), RelayError> {
    let target = explicit_pid_file.map_or_else(|| state_dir.join(PID_FILE_NAME), Path::to_path_buf);
    if let Some(parent) = target.parent() {
        ensure_private_dir(parent)?;
    }
    write_private_file(&target, format!("{pid}\n").as_bytes(), 0o600)
}

pub(crate) async fn wait_for_daemon_ready(
    child: &mut Child,
    ready_path: &Path,
    state_dir: &Path,
) -> Result<LoopbackFamily, RelayError> {
    let deadline = Instant::now() + READY_WAIT_TIMEOUT;
    loop {
        if let Ok(marker) = fs::read_to_string(ready_path)
            && !marker.trim().is_empty()
        {
            return Ok(if marker.trim() == "dual-stack" {
                LoopbackFamily::DualStack
            } else {
                LoopbackFamily::Ipv4Only
            });
        }
        if let Some(status) = child.try_wait().map_err(|source| RelayError::StateIo {
            action: "poll relay daemon status",
            path: state_dir.to_path_buf(),
            source,
        })? {
            return Err(RelayError::DaemonExitedEarly {
                status: status.to_string(),
            });
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RelayError::StartTimeout {
                state_dir: state_dir.to_path_buf(),
            });
        }
        sleep(READY_POLL_INTERVAL).await;
    }
}

pub(crate) async fn stop_daemon_process(
    state_dir: &Path,
    pid: Option<u32>,
    control_token: &str,
) -> Result<(), RelayError> {
    let addr_path = state_dir.join(CONTROL_ADDR_FILE_NAME);
    if let Ok(raw_addr) = fs::read_to_string(&addr_path)
        && let Ok(addr) = raw_addr.trim().parse::<SocketAddr>()
    {
        let _sent = send_control_stop(addr, control_token).await;
    }

    let lock_path = state_dir.join(LOCK_FILE_NAME);
    if !lock_path.exists() || wait_for_lock_release(&lock_path, STOP_WAIT_TIMEOUT).await {
        return Ok(());
    }

    if pid != Some(process::id()) {
        terminate_fallback(pid);
        let _ = wait_for_lock_release(&lock_path, Duration::from_secs(3)).await;
    }
    Ok(())
}

async fn send_control_stop(addr: SocketAddr, control_token: &str) -> bool {
    let Ok(Ok(mut stream)) = timeout(CONTROL_IO_TIMEOUT, TcpStream::connect(addr)).await else {
        return false;
    };
    let msg = format!("stop {control_token}\n");
    if timeout(CONTROL_IO_TIMEOUT, stream.write_all(msg.as_bytes()))
        .await
        .is_err()
    {
        return false;
    }
    let _ = stream.flush().await;
    let mut ack = [0u8; 16];
    let _ = timeout(CONTROL_IO_TIMEOUT, stream.read(&mut ack)).await;
    true
}

#[cfg(unix)]
pub(crate) fn terminate_fallback(pid: Option<u32>) {
    if let Some(raw_pid) = pid
        && let Ok(signed) = i32::try_from(raw_pid)
        && let Some(target) = Pid::from_raw(signed)
    {
        let _ = kill_process(target, Signal::TERM);
    }
}

#[cfg(windows)]
pub(crate) fn terminate_fallback(pid: Option<u32>) {
    use std::process::{Command, Stdio};

    if let Some(raw_pid) = pid {
        let _ = Command::new("taskkill")
            .args(["/PID", &raw_pid.to_string(), "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn terminate_fallback(_pid: Option<u32>) {}

fn acquire_instance_lock(state_dir: &Path) -> Result<File, RelayError> {
    let lock_path = state_dir.join(LOCK_FILE_NAME);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|source| RelayError::StateIo {
            action: "open daemon lock file",
            path: lock_path,
            source,
        })?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(RelayError::AlreadyRunning {
            state_dir: state_dir.to_path_buf(),
        }),
        Err(fs::TryLockError::Error(source)) => Err(RelayError::StateIo {
            action: "lock daemon file",
            path: state_dir.join(LOCK_FILE_NAME),
            source,
        }),
    }
}

async fn wait_for_lock_release(lock_path: &Path, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
            return true;
        };
        if file.try_lock().is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(50)).await;
    }
}

fn spawn_signal_watcher(shutdown: watch::Sender<bool>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut sigterm = unix_signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = signal::ctrl_c() => {}
                () = async {
                    if let Some(sig) = sigterm.as_mut() {
                        let _ = sig.recv().await;
                    } else {
                        future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = signal::ctrl_c().await;
        }
        let _ = shutdown.send(true);
    });
}

async fn spawn_control_listener(
    control_token: String,
    shutdown: watch::Sender<bool>,
) -> Option<SocketAddr> {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listener = match TcpListener::bind(bind_addr).await {
        Ok(sock) => sock,
        Err(err) => {
            warn!("failed to bind loopback control listener: {err}");
            return None;
        }
    };
    let addr = listener.local_addr().ok()?;
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let mut reader = BufReader::new(stream.take(MAX_CONTROL_LINE_BYTES));
            let mut line = String::new();
            let read_ok = matches!(
                timeout(CONTROL_IO_TIMEOUT, reader.read_line(&mut line)).await,
                Ok(Ok(_))
            );
            if !read_ok {
                continue;
            }
            let Some(candidate) = line.trim().strip_prefix("stop ") else {
                continue;
            };
            if constant_time::verify_slices_are_equal(
                candidate.as_bytes(),
                control_token.as_bytes(),
            )
            .is_ok()
            {
                let mut stream = reader.into_inner().into_inner();
                let _ = stream.write_all(b"ok\n").await;
                let _ = stream.flush().await;
                let _ = shutdown.send(true);
                break;
            }
        }
    });
    Some(addr)
}
