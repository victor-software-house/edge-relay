//! End-to-end TLS 1.3 relay roundtrip, cert rotation (`X-Replace-Serial`), and
//! `/ci/revoke`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use edge_relay::daemon::{StartOptions, StopOptions, start_foreground, stop};
use edge_relay::edge_client::{
    CertificateExchange, generate_local_tls_material, request_client_certificate,
};
use edge_relay::error::RelayError;
use edge_relay::http_client::{HttpRequest, send_request};
use edge_relay::proxy::{BoundRelay, RelayServerConfig, RenewalSettings};
use edge_relay::state::{ClientIdentity, ClientIdentityStore, RelayState};
use edge_relay::trust::TrustMode;
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use rustls::version::TLS13;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

use crate::common::{
    MockCluster, RecordedEdgeState, TestWorkspace, file_exists, root_store_from_pem,
};

async fn send_through_relay(
    relay_addr: SocketAddr,
    host: &str,
    path: &str,
    ca_pem: &str,
) -> String {
    let roots = root_store_from_pem(ca_pem);
    let cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&TLS13])
        .expect("tls 1.3 client")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(relay_addr).await.expect("connect relay");
    let sni = ServerName::try_from(host.to_owned()).expect("sni");
    let mut tls = connector.connect(sni, tcp).await.expect("tls handshake");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await.expect("write req");
    tls.flush().await.expect("flush req");
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await.expect("read resp");
    String::from_utf8(raw).expect("utf8 resp")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_to_end_tls_relay_forwards_mtls_and_revokes_on_stop() {
    let cluster = MockCluster::start(Duration::from_mins(15)).await;
    let ws = TestWorkspace::new();
    let hosts_path = ws.write_file("etc-hosts", "127.0.0.1 localhost\n");
    let state_dir = ws.root.join("state");

    let options = StartOptions {
        issuer: cluster.edge_url.clone(),
        hosts: vec![
            "releases.vsh.dev".to_owned(),
            "nix-cache.vsh.dev".to_owned(),
        ],
        state_dir: state_dir.clone(),
        listen_port: 0,
        pid_file: None,
        job_session: Some("session-e2e".to_owned()),
        hosts_path: hosts_path.clone(),
        trust_mode: TrustMode::Noop,
        oidc_override: Some(cluster.oidc_provider()),
        roots_override: Some(Arc::clone(&cluster.server_roots)),
        upstreams_override: Some(cluster.upstreams(&["releases.vsh.dev", "nix-cache.vsh.dev"])),
        issuer_addrs_override: Some(vec![cluster.edge_addr]),
        max_connections: 64,
    };

    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(async move { start_foreground(options, rx).await });

    let state = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(loaded) = RelayState::read_from(&state_dir)
                && loaded.listen_port != 0
            {
                return loaded;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("relay bound within deadline");

    let hosts_text = ws.read_file("etc-hosts");
    let ipv4_and_base: Vec<&str> = hosts_text
        .lines()
        .filter(|line| !line.starts_with("::1 "))
        .collect();
    assert_eq!(
        ipv4_and_base,
        vec![
            "127.0.0.1 localhost",
            "127.0.0.1 nix-cache.vsh.dev # edge-relay",
            "127.0.0.1 releases.vsh.dev # edge-relay",
        ]
    );

    let relay_addr = SocketAddr::from(([127, 0, 0, 1], state.listen_port));
    let resp = send_through_relay(
        relay_addr,
        "releases.vsh.dev",
        "/nix-cache-info",
        &state.local_ca_cert_pem,
    )
    .await;
    let expected = format!("ok path=/nix-cache-info serial={}", state.client_serial);
    assert!(
        resp.ends_with(&expected),
        "unexpected relay response {resp:?}, expected suffix {expected:?}"
    );

    let _ = tx.send(true);
    let _ = handle.await.expect("foreground task");

    stop(StopOptions {
        state_dir: state_dir.clone(),
        roots_override: Some(Arc::clone(&cluster.server_roots)),
        trust_override: Some(TrustMode::Noop),
    })
    .await
    .expect("stop relay");

    assert!(
        !file_exists(&state_dir),
        "state directory should be removed"
    );
    assert_eq!(ws.read_file("etc-hosts"), "127.0.0.1 localhost\n");

    let recorded = cluster.state.lock().expect("lock recorded").clone();
    assert!(
        recorded.revoked_serials.contains(&state.client_serial),
        "client serial should be revoked on stop"
    );
    assert_eq!(
        recorded.job_session_headers,
        vec![Some("session-e2e".to_owned())]
    );

    let revoked_identity =
        ClientIdentity::from_pem(state.client_cert_pem, state.client_key_pem).expect("identity");
    let after_revoke = send_request(HttpRequest {
        method: "GET",
        url: &format!("{}/nix-cache-info", cluster.edge_url),
        headers: &[],
        body: &[],
        connect_addrs: Some(&[cluster.edge_addr]),
        roots: Arc::clone(&cluster.server_roots),
        client_cert: Some(Arc::new(ClientIdentityStore::new(revoked_identity))),
    })
    .await
    .expect("direct request after revoke");
    assert_eq!(after_revoke.status, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_renewal_sends_replace_serial_and_rotates_live_client_cert() {
    let cluster = MockCluster::start(Duration::from_secs(6)).await;
    let ws = TestWorkspace::new();
    let state_dir = ws.root.join("state-renew");

    let oidc = cluster.oidc_provider();
    let jwt = oidc.fetch_jwt().await.expect("initial jwt");
    let initial = request_client_certificate(CertificateExchange {
        issuer: &cluster.edge_url,
        issuer_addrs: &[cluster.edge_addr],
        oidc_jwt: &jwt,
        job_session: Some("session-rotate"),
        replace_serial: None,
        roots: Arc::clone(&cluster.server_roots),
    })
    .await
    .expect("initial cert");
    let first_serial = initial.serial_hex.clone();

    let local_tls =
        generate_local_tls_material(&["releases.vsh.dev".to_owned()], "rotate").expect("local tls");
    let store = ClientIdentityStore::new(initial);
    let bound = BoundRelay::bind(
        RelayServerConfig {
            listen_port: 0,
            local_server_cert_pem: local_tls.server_cert_pem,
            local_server_key_pem: local_tls.server_key_pem,
            upstreams: cluster.upstreams(&["releases.vsh.dev"]),
            upstream_roots: Arc::clone(&cluster.server_roots),
            max_connections: 16,
            state_dir: Some(state_dir),
            persisted_state: None,
            renewal: Some(RenewalSettings {
                issuer: cluster.edge_url.clone(),
                issuer_addrs: vec![cluster.edge_addr],
                job_session: Some("session-rotate".to_owned()),
                oidc,
                lead_time: Some(Duration::from_secs(4)),
            }),
        },
        store.clone(),
    )
    .await
    .expect("bind relay");

    let relay_addr = bound.ipv4_addr();
    let (tx, rx) = watch::channel(false);
    let server_task = tokio::spawn(bound.serve(rx));

    let first_resp = send_through_relay(
        relay_addr,
        "releases.vsh.dev",
        "/before-rotate",
        &local_tls.ca_cert_pem,
    )
    .await;
    assert!(
        first_resp.ends_with(&format!("serial={first_serial}")),
        "unexpected pre-rotation response {first_resp:?}"
    );

    timeout(Duration::from_secs(5), async {
        loop {
            if store.snapshot().serial_hex != first_serial {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("cert rotated within deadline");

    let second_resp = send_through_relay(
        relay_addr,
        "releases.vsh.dev",
        "/after-rotate",
        &local_tls.ca_cert_pem,
    )
    .await;
    let recorded = cluster.state.lock().expect("lock recorded").clone();
    assert_rotated_response(&second_resp, &first_serial, &recorded);

    let _ = tx.send(true);
    let _ = server_task.await;
}

fn assert_rotated_response(second_resp: &str, first_serial: &str, recorded: &RecordedEdgeState) {
    let body = second_resp
        .split_once("\r\n\r\n")
        .map_or("", |(_, body_part)| body_part);
    let after_serial = body
        .strip_prefix("ok path=/after-rotate serial=")
        .expect("rotated response serial prefix");
    assert_ne!(after_serial, first_serial);
    assert!(
        recorded.issued_serials.len() >= 2,
        "expected at least 2 issued certificates"
    );
    assert!(
        recorded.issued_serials[1..]
            .iter()
            .any(|serial| serial == after_serial),
        "post-rotation serial {after_serial} was not from a rotated cert: {:?}",
        recorded.issued_serials
    );
    assert_eq!(recorded.replace_serial_headers[0], None);
    assert_eq!(
        recorded.replace_serial_headers[1].as_deref(),
        Some(first_serial)
    );
    assert_eq!(
        recorded.job_session_headers[1].as_deref(),
        Some("session-rotate")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bound_relay_rejects_port_conflict_bad_tls_and_serves_ipv6() {
    let cluster = MockCluster::start(Duration::from_mins(15)).await;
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
    let serial = identity.serial_hex.clone();
    let store = ClientIdentityStore::new(identity);
    let local_tls =
        generate_local_tls_material(&["releases.vsh.dev".to_owned()], "v6").expect("local tls");

    let occupied = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let busy_port = occupied.local_addr().expect("addr").port();
    let bind_err = BoundRelay::bind(
        RelayServerConfig {
            listen_port: busy_port,
            local_server_cert_pem: local_tls.server_cert_pem.clone(),
            local_server_key_pem: local_tls.server_key_pem.clone(),
            upstreams: cluster.upstreams(&["releases.vsh.dev"]),
            upstream_roots: Arc::clone(&cluster.server_roots),
            max_connections: 1,
            state_dir: None,
            persisted_state: None,
            renewal: None,
        },
        store.clone(),
    )
    .await
    .expect_err("busy port must fail");
    assert!(matches!(
        bind_err,
        RelayError::StateIo {
            action: _,
            path: _,
            source: _,
        }
    ));
    drop(occupied);

    let bound = BoundRelay::bind(
        RelayServerConfig {
            listen_port: 0,
            local_server_cert_pem: local_tls.server_cert_pem,
            local_server_key_pem: local_tls.server_key_pem,
            upstreams: cluster.upstreams(&["releases.vsh.dev"]),
            upstream_roots: Arc::clone(&cluster.server_roots),
            max_connections: 1,
            state_dir: None,
            persisted_state: None,
            renewal: None,
        },
        store,
    )
    .await
    .expect("bind relay");
    let v4_addr = bound.ipv4_addr();
    let v6_addr = bound.ipv6_addr();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(bound.serve(rx));

    let mut plain = TcpStream::connect(v4_addr).await.expect("plain tcp");
    let _ = plain.write_all(b"not-tls\r\n").await;
    drop(plain);

    let hold = TcpStream::connect(v4_addr).await.expect("hold slot");
    sleep(Duration::from_millis(50)).await;
    let mut rejected = TcpStream::connect(v4_addr).await.expect("over limit");
    let mut empty = Vec::new();
    let _ = timeout(Duration::from_millis(300), rejected.read_to_end(&mut empty)).await;
    drop(hold);
    drop(rejected);

    if let Some(addr6) = v6_addr {
        let resp =
            send_through_relay(addr6, "releases.vsh.dev", "/v6", &local_tls.ca_cert_pem).await;
        assert!(
            resp.ends_with(&format!("serial={serial}")),
            "unexpected ipv6 response: {resp:?}"
        );
    }

    let _ = tx.send(true);
    task.await.expect("join relay");
}
