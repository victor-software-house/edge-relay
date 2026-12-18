//! Tests for the daemon, stop socket, and proxy errors.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use edge_relay::daemon::{
    StartOptions, StopOptions, run_daemon_with, start_daemonized, start_foreground, stop,
};
use edge_relay::edge_client::{
    CertificateExchange, generate_local_tls_material, request_client_certificate,
};
use edge_relay::error::RelayError;
use edge_relay::oidc::OidcProvider;
use edge_relay::proxy::{BoundRelay, RelayServerConfig, RenewalSettings};
use edge_relay::state::{ClientIdentityStore, RelayState, write_private_file};
use edge_relay::trust::TrustMode;
use indoc::indoc;
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use rustls::version::TLS13;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

use crate::common::{MockCluster, TestWorkspace, file_exists, root_store_from_pem};

fn tls13_connector(ca_pem: &str) -> TlsConnector {
    let roots = root_store_from_pem(ca_pem);
    let cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&TLS13])
        .expect("tls 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

async fn relay_get(relay_addr: SocketAddr, host: &str, path: &str, ca_pem: &str) -> String {
    let connector = tls13_connector(ca_pem);
    let tcp = TcpStream::connect(relay_addr).await.expect("connect");
    let sni = ServerName::try_from(host.to_owned()).expect("sni");
    let mut tls = connector.connect(sni, tcp).await.expect("handshake");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await.expect("write");
    tls.flush().await.expect("flush");
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await.expect("read");
    String::from_utf8(raw).expect("utf8")
}

async fn build_daemon_state(
    cluster: &MockCluster,
    hosts_path: PathBuf,
    pid_file: PathBuf,
) -> RelayState {
    let oidc = cluster.oidc_provider();
    let jwt = oidc.fetch_jwt().await.expect("jwt");
    let identity = request_client_certificate(CertificateExchange {
        issuer: &cluster.edge_url,
        issuer_addrs: &[cluster.edge_addr],
        oidc_jwt: &jwt,
        job_session: Some("daemon-session"),
        replace_serial: None,
        roots: Arc::clone(&cluster.server_roots),
    })
    .await
    .expect("client cert");
    let local_tls =
        generate_local_tls_material(&["releases.vsh.dev".to_owned()], "daemon").expect("local tls");
    let not_after_unix = identity
        .not_after
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs());

    RelayState {
        issuer: cluster.edge_url.clone(),
        issuer_host: "releases.vsh.dev".to_owned(),
        issuer_addrs: vec![cluster.edge_addr],
        hosts: vec!["releases.vsh.dev".to_owned()],
        upstreams: cluster.upstreams(&["releases.vsh.dev"]),
        listen_port: 0,
        pid_file: Some(pid_file),
        pid: None,
        control_token: "secret-control-token".to_owned(),
        local_ca_cert_pem: local_tls.ca_cert_pem,
        local_ca_thumbprint_sha1: local_tls.ca_thumbprint_sha1,
        local_server_cert_pem: local_tls.server_cert_pem,
        local_server_key_pem: local_tls.server_key_pem,
        client_cert_pem: identity.cert_pem,
        client_key_pem: identity.key_pem,
        client_serial: identity.serial_hex,
        client_not_after_unix: not_after_unix,
        job_session: Some("daemon-session".to_owned()),
        hosts_path,
        linux_ca_path: None,
        trust_installed: true,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_loop_serves_enforces_lock_validates_control_socket_and_stops_cleanly() {
    let cluster = MockCluster::start(Duration::from_mins(15)).await;
    let ws = TestWorkspace::new();
    let hosts_path = ws.write_file(
        "etc-hosts",
        indoc! {"
            127.0.0.1 localhost
            127.0.0.1 releases.vsh.dev # edge-relay
        "},
    );
    let pid_file = ws.write_file("relay.pid", "12345\n");
    let state_dir = ws.root.join("daemon-state");

    let state = build_daemon_state(&cluster, hosts_path, pid_file.clone()).await;
    state.write_atomic(&state_dir).expect("write initial state");

    let daemon_dir = state_dir.clone();
    let daemon_roots = Arc::clone(&cluster.server_roots);
    let daemon_oidc = cluster.oidc_provider();
    let daemon_task =
        tokio::spawn(async move { run_daemon_with(&daemon_dir, daemon_roots, daemon_oidc).await });

    let ready_path = state_dir.join("ready");
    timeout(Duration::from_secs(5), async {
        loop {
            if ready_path.exists() {
                return;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("daemon became ready");

    let dup_err = run_daemon_with(
        &state_dir,
        Arc::clone(&cluster.server_roots),
        cluster.oidc_provider(),
    )
    .await
    .expect_err("second daemon must fail with AlreadyRunning");
    assert!(matches!(
        dup_err,
        RelayError::AlreadyRunning { state_dir: _ }
    ));

    let loaded = RelayState::read_from(&state_dir).expect("read daemon state");
    assert_ne!(loaded.listen_port, 0);
    let relay_addr = SocketAddr::from(([127, 0, 0, 1], loaded.listen_port));
    let resp = relay_get(
        relay_addr,
        "releases.vsh.dev",
        "/daemon-check",
        &state.local_ca_cert_pem,
    )
    .await;
    assert!(
        resp.ends_with(&format!("serial={}", state.client_serial)),
        "unexpected daemon response: {resp:?}"
    );

    let ctrl_raw = ws.read_file("daemon-state/control.addr");
    let ctrl_addr: SocketAddr = ctrl_raw.trim().parse().expect("parse control addr");
    let mut bad_cmd = TcpStream::connect(ctrl_addr).await.expect("connect ctrl");
    bad_cmd
        .write_all(b"invalid-command\n")
        .await
        .expect("write bad cmd");
    drop(bad_cmd);
    let mut wrong_tok = TcpStream::connect(ctrl_addr).await.expect("connect ctrl");
    wrong_tok
        .write_all(b"stop wrong-token\n")
        .await
        .expect("write wrong token");
    drop(wrong_tok);

    stop(StopOptions {
        state_dir: state_dir.clone(),
        roots_override: Some(Arc::clone(&cluster.server_roots)),
        trust_override: Some(TrustMode::Noop),
    })
    .await
    .expect("stop daemon");

    daemon_task
        .await
        .expect("join daemon task")
        .expect("daemon exited cleanly");
    assert!(!file_exists(&state_dir), "state dir removed");
    assert!(!file_exists(&pid_file), "pid file removed");
    assert_eq!(ws.read_file("etc-hosts"), "127.0.0.1 localhost\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_shutdown_preserves_rotated_certificate_in_state() {
    let cluster = MockCluster::start(Duration::from_secs(3)).await;
    let ws = TestWorkspace::new();
    let hosts_path = ws.write_file("etc-hosts", "127.0.0.1 localhost\n");
    let state_dir = ws.root.join("fg-rotate");

    let options = StartOptions {
        issuer: cluster.edge_url.clone(),
        hosts: vec!["releases.vsh.dev".to_owned()],
        state_dir: state_dir.clone(),
        listen_port: 0,
        pid_file: None,
        job_session: Some("fg-rot".to_owned()),
        hosts_path,
        trust_mode: TrustMode::Noop,
        oidc_override: Some(cluster.oidc_provider()),
        roots_override: Some(Arc::clone(&cluster.server_roots)),
        upstreams_override: Some(cluster.upstreams(&["releases.vsh.dev"])),
        issuer_addrs_override: Some(vec![cluster.edge_addr]),
        max_connections: 16,
    };

    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(async move { start_foreground(options, rx).await });

    let initial_serial = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(loaded) = RelayState::read_from(&state_dir)
                && loaded.listen_port != 0
            {
                return loaded.client_serial;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("initial foreground state");

    let rotated_serial = timeout(Duration::from_secs(6), async {
        loop {
            if let Ok(loaded) = RelayState::read_from(&state_dir)
                && loaded.client_serial != initial_serial
            {
                return loaded.client_serial;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("foreground state rotated");

    let _ = tx.send(true);
    let returned = handle
        .await
        .expect("join fg task")
        .expect("foreground exited cleanly");
    assert_eq!(returned.client_serial, rotated_serial);
    assert_eq!(returned.pid, None);

    let on_disk = RelayState::read_from(&state_dir).expect("read state after fg shutdown");
    assert_eq!(on_disk.client_serial, rotated_serial);
    assert_eq!(on_disk.pid, None);

    stop(StopOptions {
        state_dir,
        roots_override: Some(Arc::clone(&cluster.server_roots)),
        trust_override: Some(TrustMode::Noop),
    })
    .await
    .expect("stop after fg rotation");
    let recorded = cluster.state.lock().expect("lock").clone();
    assert!(
        recorded.revoked_serials.contains(&rotated_serial),
        "expected rotated serial {rotated_serial} to be revoked, got {:?}",
        recorded.revoked_serials
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_daemonized_validates_hosts_and_rolls_back_on_child_exit() {
    let cluster = MockCluster::start(Duration::from_mins(15)).await;
    let ws = TestWorkspace::new();
    let hosts_path = ws.write_file("etc-hosts", "127.0.0.1 localhost\n");

    let empty_err = start_daemonized(StartOptions {
        issuer: cluster.edge_url.clone(),
        hosts: Vec::new(),
        state_dir: ws.root.join("empty-hosts"),
        listen_port: 0,
        pid_file: None,
        job_session: None,
        hosts_path: hosts_path.clone(),
        trust_mode: TrustMode::Noop,
        oidc_override: Some(cluster.oidc_provider()),
        roots_override: Some(Arc::clone(&cluster.server_roots)),
        upstreams_override: Some(BTreeMap::new()),
        issuer_addrs_override: Some(vec![cluster.edge_addr]),
        max_connections: 0,
    })
    .await
    .expect_err("empty hosts must fail");
    assert!(matches!(empty_err, RelayError::Config { reason: _ }));

    let early_err = start_daemonized(StartOptions {
        issuer: cluster.edge_url.clone(),
        hosts: vec!["releases.vsh.dev".to_owned()],
        state_dir: ws.root.join("daemon-early-exit"),
        listen_port: 0,
        pid_file: Some(ws.root.join("nested").join("daemon.pid")),
        job_session: None,
        hosts_path,
        trust_mode: TrustMode::Noop,
        oidc_override: Some(cluster.oidc_provider()),
        roots_override: Some(Arc::clone(&cluster.server_roots)),
        upstreams_override: Some(cluster.upstreams(&["releases.vsh.dev"])),
        issuer_addrs_override: Some(vec![cluster.edge_addr]),
        max_connections: 0,
    })
    .await
    .expect_err("test binary cannot run daemon subcommand");
    assert!(matches!(
        early_err,
        RelayError::DaemonExitedEarly { status: _ }
    ));
}

#[tokio::test]
async fn stop_cleans_up_even_when_client_pem_is_invalid() {
    let ws = TestWorkspace::new();
    let hosts_path = ws.write_file(
        "etc-hosts",
        indoc! {"
            127.0.0.1 localhost
            127.0.0.1 releases.vsh.dev # edge-relay
        "},
    );
    let pid_file = ws.write_file("broken.pid", "999999\n");
    let state_dir = ws.root.join("broken-state");

    let state = RelayState {
        issuer: "https://releases.vsh.dev".to_owned(),
        issuer_host: "releases.vsh.dev".to_owned(),
        issuer_addrs: Vec::new(),
        hosts: vec!["releases.vsh.dev".to_owned()],
        upstreams: BTreeMap::new(),
        listen_port: 0,
        pid_file: Some(pid_file.clone()),
        pid: None,
        control_token: "tok".to_owned(),
        local_ca_cert_pem: String::new(),
        local_ca_thumbprint_sha1: String::new(),
        local_server_cert_pem: String::new(),
        local_server_key_pem: String::new(),
        client_cert_pem: "not-a-pem".to_owned(),
        client_key_pem: "not-a-key".to_owned(),
        client_serial: "dead".to_owned(),
        client_not_after_unix: 0,
        job_session: None,
        hosts_path,
        linux_ca_path: None,
        trust_installed: false,
    };
    state.write_atomic(&state_dir).expect("write broken state");
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = dead_listener.local_addr().expect("addr");
    drop(dead_listener);
    write_private_file(
        &state_dir.join("control.addr"),
        dead_addr.to_string().as_bytes(),
        0o600,
    )
    .expect("write dead control addr");

    let err = stop(StopOptions {
        state_dir: state_dir.clone(),
        roots_override: None,
        trust_override: Some(TrustMode::Noop),
    })
    .await
    .expect_err("invalid client cert must report error");
    assert!(matches!(err, RelayError::CertificateParse(_)));
    assert!(!file_exists(&state_dir), "state dir cleaned up");
    assert!(!file_exists(&pid_file), "pid file cleaned up");
    assert_eq!(ws.read_file("etc-hosts"), "127.0.0.1 localhost\n");
}

async fn probe_closed_tls_stream(connector: &TlsConnector, addr: SocketAddr, host: &str) {
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut tls = connector
        .connect(ServerName::try_from(host.to_owned()).expect("sni"), tcp)
        .await
        .expect("local handshake");
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
    assert_eq!(buf, Vec::<u8>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bound_relay_handles_bad_config_unknown_sni_dead_upstream_and_renewal_retry() {
    let cluster = MockCluster::start(Duration::from_secs(2)).await;
    let oidc = cluster.oidc_provider();
    let jwt = oidc.fetch_jwt().await.expect("jwt");
    let identity = request_client_certificate(CertificateExchange {
        issuer: &cluster.edge_url,
        issuer_addrs: &[cluster.edge_addr],
        oidc_jwt: &jwt,
        job_session: None,
        replace_serial: None,
        roots: Arc::clone(&cluster.server_roots),
    })
    .await
    .expect("client cert");
    let store = ClientIdentityStore::new(identity);

    let local_tls = generate_local_tls_material(
        &[
            "allowed.vsh.dev".to_owned(),
            "unconfigured.vsh.dev".to_owned(),
        ],
        "proxy-edge",
    )
    .expect("local tls");

    let bad_cfg_err = BoundRelay::bind(
        RelayServerConfig {
            listen_port: 0,
            local_server_cert_pem: local_tls.server_cert_pem.clone(),
            local_server_key_pem: "not-a-private-key".to_owned(),
            upstreams: BTreeMap::new(),
            upstream_roots: Arc::clone(&cluster.server_roots),
            max_connections: 0,
            state_dir: None,
            persisted_state: None,
            renewal: None,
        },
        store.clone(),
    )
    .await
    .expect_err("bad server key must fail");
    assert!(matches!(bad_cfg_err, RelayError::Config { reason: _ }));

    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = dead_listener.local_addr().expect("addr");
    drop(dead_listener);
    let mut upstreams = BTreeMap::new();
    upstreams.insert("allowed.vsh.dev".to_owned(), vec![dead_addr]);

    let failing_oidc = OidcProvider {
        request_url: cluster.oidc_url.clone(),
        request_token: "wrong-bearer".to_owned(),
        roots: Arc::clone(&cluster.server_roots),
        connect_addrs: Some(vec![cluster.oidc_addr]),
    };

    let bound = BoundRelay::bind(
        RelayServerConfig {
            listen_port: 0,
            local_server_cert_pem: local_tls.server_cert_pem,
            local_server_key_pem: local_tls.server_key_pem,
            upstreams,
            upstream_roots: Arc::clone(&cluster.server_roots),
            max_connections: 0,
            state_dir: None,
            persisted_state: None,
            renewal: Some(RenewalSettings {
                issuer: cluster.edge_url.clone(),
                issuer_addrs: vec![cluster.edge_addr],
                job_session: None,
                oidc: failing_oidc,
                lead_time: Some(Duration::from_secs(10)),
            }),
        },
        store,
    )
    .await
    .expect("bind relay");
    let debug_text = format!("{bound:?}");
    assert!(debug_text.contains("BoundRelay"));
    let relay_addr = bound.ipv4_addr();
    let _ipv6 = bound.ipv6_addr();

    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(bound.serve(rx));

    let connector = tls13_connector(&local_tls.ca_cert_pem);
    probe_closed_tls_stream(&connector, relay_addr, "unconfigured.vsh.dev").await;
    probe_closed_tls_stream(&connector, relay_addr, "allowed.vsh.dev").await;

    sleep(Duration::from_millis(1300)).await;
    let _ = tx.send(true);
    task.await.expect("join proxy task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_propagates_revoke_and_cleanup_errors_without_aborting() {
    let cluster = MockCluster::start(Duration::from_mins(15)).await;
    let ws = TestWorkspace::new();
    let state_dir = ws.root.join("stop-errs");
    let pid_file = ws.write_file("p.pid", "1\n");
    let mut state = build_daemon_state(&cluster, ws.root.clone(), pid_file).await;
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = dead_listener.local_addr().expect("addr");
    drop(dead_listener);
    state.issuer_addrs = vec![dead_addr];
    state.write_atomic(&state_dir).expect("write state");

    #[cfg(target_os = "linux")]
    let trust_override = Some(TrustMode::System {
        linux_ca_path: ws.root.clone(),
    });
    #[cfg(not(target_os = "linux"))]
    let trust_override = Some(TrustMode::Noop);

    let err = stop(StopOptions {
        state_dir: state_dir.clone(),
        roots_override: Some(Arc::clone(&cluster.server_roots)),
        trust_override,
    })
    .await
    .expect_err("dead issuer must fail revoke");
    assert!(matches!(err, RelayError::Http(_)));
    assert!(!file_exists(&state_dir), "state dir still removed");
}
