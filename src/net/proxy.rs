//! Local TLS 1.3 server, upstream mTLS client, and cert rotation.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fmt, future, io};

use rustls::client::{ResolvesClientCert, Resumption};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig, version};
use tokio::io::{AsyncWriteExt as _, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

use crate::daemon::state::{ClientIdentity, ClientIdentityStore, RelayState};
use crate::error::RelayError;
use crate::net::oidc::OidcProvider;
use crate::tls::edge_client::{CertificateExchange, request_client_certificate};
use crate::tls::x509::parse_pem_chain;

const DEFAULT_MAX_CONNECTIONS: usize = 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_RENEWAL_DELAY: Duration = Duration::from_secs(1);
const RENEWAL_RETRY_DELAY: Duration = Duration::from_secs(10);

/// Settings for the TLS 1.3 proxy server and cert rotation loop.
#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    /// Port to bind on `127.0.0.1` and `[::1]` (`0` picks a free port).
    pub listen_port: u16,
    /// Local server leaf cert PEM.
    pub local_server_cert_pem: String,
    /// Local server leaf key PEM.
    pub local_server_key_pem: String,
    /// Allowed `--host` names mapped to upstream addresses.
    pub upstreams: BTreeMap<String, Vec<SocketAddr>>,
    /// Root store that checks upstream TLS certs.
    pub upstream_roots: Arc<RootCertStore>,
    /// Max open streams.
    pub max_connections: usize,
    /// Optional state directory for saving rotated certs.
    pub state_dir: Option<PathBuf>,
    /// Optional saved state updated when certs rotate.
    pub persisted_state: Option<RelayState>,
    /// Optional OIDC settings for cert rotation.
    pub renewal: Option<RenewalSettings>,
}

/// Settings for renewing client certs before expiry.
#[derive(Debug, Clone)]
pub struct RenewalSettings {
    /// Base issuer URL (`POST <issuer>/ci/certificate`).
    pub issuer: String,
    /// Saved upstream socket addresses for `issuer`.
    pub issuer_addrs: Vec<SocketAddr>,
    /// Optional `X-Job-Session` ID.
    pub job_session: Option<String>,
    /// OIDC client fetched on each rotation.
    pub oidc: OidcProvider,
    /// Lead time before expiry to rotate (`None` uses 1/3 of lifetime).
    pub lead_time: Option<Duration>,
}

/// Bound local relay sockets ready to accept TLS 1.3 connections.
pub struct BoundRelay {
    ipv4_listener: TcpListener,
    ipv6_listener: Option<TcpListener>,
    ipv4_addr: SocketAddr,
    ipv6_addr: Option<SocketAddr>,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    upstreams: Arc<BTreeMap<String, Vec<SocketAddr>>>,
    identity_store: ClientIdentityStore,
    max_connections: usize,
    state_dir: Option<PathBuf>,
    persisted_state: Option<RelayState>,
    renewal: Option<RenewalSettings>,
}

impl fmt::Debug for BoundRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundRelay")
            .field("ipv4_addr", &self.ipv4_addr)
            .field("ipv6_addr", &self.ipv6_addr)
            .field("max_connections", &self.max_connections)
            .field("state_dir", &self.state_dir)
            .finish_non_exhaustive()
    }
}

impl BoundRelay {
    /// Binds `127.0.0.1:<port>` (and `[::1]:<port>` when present) and sets up
    /// TLS.
    ///
    /// # Errors
    ///
    /// Returns an error if the local cert or key is bad, TLS setup fails, or
    /// binding `127.0.0.1:<port>` fails.
    pub async fn bind(
        config: RelayServerConfig,
        identity_store: ClientIdentityStore,
    ) -> Result<Self, RelayError> {
        let server_cfg =
            build_server_config(&config.local_server_cert_pem, &config.local_server_key_pem)?;
        let client_cfg = build_upstream_client_config(
            Arc::clone(&config.upstream_roots),
            Arc::new(identity_store.clone()),
        )?;

        let ipv4_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), config.listen_port);
        let ipv4_listener =
            TcpListener::bind(ipv4_bind)
                .await
                .map_err(|source| RelayError::StateIo {
                    action: "bind ipv4 listener",
                    path: PathBuf::from(ipv4_bind.to_string()),
                    source,
                })?;
        let ipv4_addr = ipv4_listener
            .local_addr()
            .map_err(|source| RelayError::StateIo {
                action: "read ipv4 listener address",
                path: PathBuf::from(ipv4_bind.to_string()),
                source,
            })?;

        let ipv6_port = if config.listen_port == 0 { ipv4_addr.port() } else { config.listen_port };
        let ipv6_bind = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), ipv6_port);
        let (ipv6_listener, ipv6_addr) = match TcpListener::bind(ipv6_bind).await {
            Ok(listener) => {
                let addr = listener.local_addr().ok();
                (Some(listener), addr)
            }
            Err(err) => {
                debug!("skipping ipv6 loopback listener on {ipv6_bind}: {err}");
                (None, None)
            }
        };

        let max_connections = if config.max_connections == 0 {
            DEFAULT_MAX_CONNECTIONS
        } else {
            config.max_connections
        };

        Ok(Self {
            ipv4_listener,
            ipv6_listener,
            ipv4_addr,
            ipv6_addr,
            acceptor: TlsAcceptor::from(server_cfg),
            connector: TlsConnector::from(client_cfg),
            upstreams: Arc::new(config.upstreams),
            identity_store,
            max_connections,
            state_dir: config.state_dir,
            persisted_state: config.persisted_state,
            renewal: config.renewal,
        })
    }

    /// Returns the bound IPv4 loopback address.
    #[must_use]
    pub const fn ipv4_addr(&self) -> SocketAddr {
        self.ipv4_addr
    }

    /// Returns the bound IPv6 loopback address, if bound.
    #[must_use]
    pub const fn ipv6_addr(&self) -> Option<SocketAddr> {
        self.ipv6_addr
    }

    /// Serves incoming connections and background cert renewal until `shutdown`
    /// signals `true`.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) {
        let semaphore = Arc::new(Semaphore::new(self.max_connections));
        let mut tasks = JoinSet::new();

        if let Some(renewal) = self.renewal {
            let store = self.identity_store.clone();
            let state_dir = self.state_dir.clone();
            let persisted = self.persisted_state.clone();
            let roots = Arc::clone(&renewal.oidc.roots);
            let renewal_shutdown = shutdown.clone();
            tasks.spawn(async move {
                run_renewal_loop(
                    renewal,
                    store,
                    state_dir,
                    persisted,
                    roots,
                    renewal_shutdown,
                )
                .await;
            });
        }

        let shared = ProxyShared {
            acceptor: self.acceptor,
            connector: self.connector,
            upstreams: self.upstreams,
            semaphore,
        };

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accepted = self.ipv4_listener.accept() => {
                    spawn_accepted(accepted, &shared, &mut tasks);
                }
                accepted = accept_optional(self.ipv6_listener.as_ref()) => {
                    spawn_accepted(accepted, &shared, &mut tasks);
                }
            }
        }

        drop(self.ipv4_listener);
        drop(self.ipv6_listener);
        drain_tasks(tasks).await;
    }
}

#[derive(Clone)]
struct ProxyShared {
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    upstreams: Arc<BTreeMap<String, Vec<SocketAddr>>>,
    semaphore: Arc<Semaphore>,
}

async fn accept_optional(listener: Option<&TcpListener>) -> io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(sock) => sock.accept().await,
        None => future::pending().await,
    }
}

fn spawn_accepted(
    accepted: io::Result<(TcpStream, SocketAddr)>,
    shared: &ProxyShared,
    tasks: &mut JoinSet<()>,
) {
    let (stream, peer) = match accepted {
        Ok(pair) => pair,
        Err(err) => {
            warn!("accept failed: {err}");
            return;
        }
    };
    let Ok(permit) = Arc::clone(&shared.semaphore).try_acquire_owned() else {
        warn!("connection limit reached; rejecting {peer}");
        return;
    };
    let cloned = shared.clone();
    tasks.spawn(async move {
        let _permit = permit;
        if let Err(err) = handle_connection(stream, cloned).await {
            debug!("proxied connection from {peer} ended: {err}");
        }
    });
}

async fn drain_tasks(mut tasks: JoinSet<()>) {
    let deadline = timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
        while tasks.join_next().await.is_some() {}
    });
    if deadline.await.is_err() {
        warn!("shutdown drain deadline reached; aborting remaining tasks");
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

async fn handle_connection(client_tcp: TcpStream, shared: ProxyShared) -> io::Result<()> {
    let _ = client_tcp.set_nodelay(true);
    let Ok(handshake) = timeout(HANDSHAKE_TIMEOUT, shared.acceptor.accept(client_tcp)).await else {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "local tls handshake timed out",
        ));
    };
    let mut client_tls = handshake?;

    let Some(sni) = client_tls.get_ref().1.server_name().map(str::to_owned) else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "missing sni hostname",
        ));
    };
    let Some(addrs) = shared.upstreams.get(&sni) else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("sni host {sni:?} is not configured"),
        ));
    };

    let upstream_tcp = connect_upstream_tcp(addrs).await?;
    let server_name = ServerName::try_from(sni)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    let Ok(upstream_handshake) = timeout(
        HANDSHAKE_TIMEOUT,
        shared.connector.connect(server_name, upstream_tcp),
    )
    .await
    else {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "upstream tls handshake timed out",
        ));
    };
    let mut upstream_tls = upstream_handshake?;
    let relay_result = copy_bidirectional(&mut client_tls, &mut upstream_tls).await;
    let _ = client_tls.shutdown().await;
    match relay_result {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
        Err(err) => Err(err),
    }
}

async fn connect_upstream_tcp(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last_err = None;
    for addr in addrs {
        match timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => {
                last_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream tcp connect timed out",
                ));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("no upstream addresses")))
}

fn build_server_config(cert_pem: &str, key_pem: &str) -> Result<Arc<ServerConfig>, RelayError> {
    let certs: Vec<CertificateDer<'static>> = parse_pem_chain(cert_pem.as_bytes())?;
    let key =
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|err| RelayError::Config {
            reason: format!("invalid local server key pem: {err}"),
        })?;
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&version::TLS13])
        .map_err(RelayError::Tls)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(RelayError::Tls)?;
    Ok(Arc::new(config))
}

fn build_upstream_client_config(
    roots: Arc<RootCertStore>,
    resolver: Arc<dyn ResolvesClientCert>,
) -> Result<Arc<ClientConfig>, RelayError> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(RelayError::Tls)?
        .with_root_certificates(roots)
        .with_client_cert_resolver(resolver);
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

/// Computes the sleep duration before renewing a certificate expiring at
/// `not_after`.
#[must_use]
pub fn compute_renewal_delay(
    now: SystemTime,
    not_after: SystemTime,
    lead_time: Option<Duration>,
) -> Duration {
    let Ok(remaining) = not_after.duration_since(now) else {
        return MIN_RENEWAL_DELAY;
    };
    let lead = lead_time.unwrap_or_else(|| remaining / 3);
    let wait = remaining.saturating_sub(lead);
    wait.max(MIN_RENEWAL_DELAY)
}

async fn run_renewal_loop(
    settings: RenewalSettings,
    store: ClientIdentityStore,
    state_dir: Option<PathBuf>,
    mut persisted_state: Option<RelayState>,
    roots: Arc<RootCertStore>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let current = store.snapshot();
        let delay = compute_renewal_delay(SystemTime::now(), current.not_after, settings.lead_time);
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            () = sleep(delay) => {}
        }

        let current = store.snapshot();
        match perform_renewal(&settings, &current.serial_hex, Arc::clone(&roots)).await {
            Ok(next) => {
                info!("rotated client certificate to serial {}", next.serial_hex);
                let not_after_unix = next
                    .not_after
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |dur| dur.as_secs());
                if let Some(dir) = state_dir.as_ref()
                    && let Some(mut state) = RelayState::read_from(dir)
                        .ok()
                        .or_else(|| persisted_state.clone())
                {
                    state.client_cert_pem.clone_from(&next.cert_pem);
                    state.client_key_pem.clone_from(&next.key_pem);
                    state.client_serial.clone_from(&next.serial_hex);
                    state.client_not_after_unix = not_after_unix;
                    persisted_state = Some(state.clone());
                    if let Err(err) = state.write_atomic(dir) {
                        warn!("failed to persist rotated certificate state: {err}");
                    }
                }
                store.replace(next);
            }
            Err(err) => {
                warn!("client certificate renewal failed; retrying: {err}");
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            return;
                        }
                    }
                    () = sleep(RENEWAL_RETRY_DELAY) => {}
                }
            }
        }
    }
}

async fn perform_renewal(
    settings: &RenewalSettings,
    current_serial: &str,
    roots: Arc<RootCertStore>,
) -> Result<ClientIdentity, RelayError> {
    let oidc_jwt = settings.oidc.fetch_jwt().await?;
    request_client_certificate(CertificateExchange {
        issuer: &settings.issuer,
        issuer_addrs: &settings.issuer_addrs,
        oidc_jwt: &oidc_jwt,
        job_session: settings.job_session.as_deref(),
        replace_serial: Some(current_serial),
        roots,
    })
    .await
}
