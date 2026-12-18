//! Shared test harness: mock OIDC, mock `edge` mTLS server, and temp workspace
//! helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use std::{fs, str};

use edge_relay::oidc::OidcProvider;
use edge_relay::x509::parse_leaf_metadata;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
    SerialNumber,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::{RootCertStore, ServerConfig};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::csr::{CsrPublicKey, parse_csr_pubkey};

/// Temporary workspace for hermetic filesystem tests.
pub(crate) struct TestWorkspace {
    _dir: TempDir,
    pub(crate) root: PathBuf,
}

impl TestWorkspace {
    pub(crate) fn new() -> Self {
        let dir = TempDir::new().expect("create temp workspace");
        let root = dir.path().to_path_buf();
        Self { _dir: dir, root }
    }

    pub(crate) fn write_file(&self, rel: &str, contents: &str) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent directory");
        }
        fs::write(&path, contents).expect("write test fixture file");
        path
    }

    pub(crate) fn read_file(&self, rel: &str) -> String {
        fs::read_to_string(self.root.join(rel)).expect("read test file")
    }
}

/// Recorded request metadata observed by the mock `edge` server.
#[derive(Debug, Clone, Default)]
pub(crate) struct RecordedEdgeState {
    pub(crate) oidc_requests: usize,
    pub(crate) issued_serials: Vec<String>,
    pub(crate) replace_serial_headers: Vec<Option<String>>,
    pub(crate) job_session_headers: Vec<Option<String>>,
    pub(crate) revoked_serials: BTreeSet<String>,
    pub(crate) proxied_calls: Vec<(String, String)>,
}

/// Running mock OIDC + mock `edge` HTTPS/mTLS server cluster on loopback.
pub(crate) struct MockCluster {
    pub(crate) oidc_url: String,
    pub(crate) oidc_addr: SocketAddr,
    pub(crate) edge_url: String,
    pub(crate) edge_addr: SocketAddr,
    pub(crate) server_roots: Arc<RootCertStore>,
    pub(crate) state: Arc<Mutex<RecordedEdgeState>>,
    shutdown: watch::Sender<bool>,
}

impl MockCluster {
    pub(crate) async fn start(cert_lifetime: Duration) -> Self {
        let _ = aws_lc_rs::default_provider().install_default();
        let state = Arc::new(Mutex::new(RecordedEdgeState::default()));
        let (shutdown, rx) = watch::channel(false);

        let (server_ca_pem, server_cert_pem, server_key_pem) =
            make_server_pki(&["oidc.local", "releases.vsh.dev", "nix-cache.vsh.dev"]);
        let server_roots = root_store_from_pem(&server_ca_pem);

        let ci_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("ci ca key");
        let mut ci_ca_params = CertificateParams::default();
        ci_ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ci_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let mut ci_dn = DistinguishedName::new();
        ci_dn.push(DnType::CommonName, "test-ci-ca");
        ci_ca_params.distinguished_name = ci_dn;
        let ci_ca =
            Arc::new(CertifiedIssuer::self_signed(ci_ca_params, ci_ca_key).expect("sign ci ca"));

        let oidc_addr = spawn_oidc_server(
            &server_cert_pem,
            &server_key_pem,
            Arc::clone(&state),
            rx.clone(),
        )
        .await;
        let edge_addr = spawn_edge_server(
            &server_cert_pem,
            &server_key_pem,
            ci_ca,
            cert_lifetime,
            Arc::clone(&state),
            rx,
        )
        .await;

        Self {
            oidc_url: format!("https://oidc.local:{}/token", oidc_addr.port()),
            oidc_addr,
            edge_url: format!("https://releases.vsh.dev:{}", edge_addr.port()),
            edge_addr,
            server_roots,
            state,
            shutdown,
        }
    }

    pub(crate) fn oidc_provider(&self) -> OidcProvider {
        OidcProvider {
            request_url: self.oidc_url.clone(),
            request_token: "test-actions-bearer".to_owned(),
            roots: Arc::clone(&self.server_roots),
            connect_addrs: Some(vec![self.oidc_addr]),
        }
    }

    pub(crate) fn upstreams(&self, hosts: &[&str]) -> BTreeMap<String, Vec<SocketAddr>> {
        let mut map = BTreeMap::new();
        for host in hosts {
            map.insert((*host).to_owned(), vec![self.edge_addr]);
        }
        map
    }
}

impl Drop for MockCluster {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

pub(crate) fn root_store_from_pem(ca_pem: &str) -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        let cert = item.expect("valid test ca pem");
        store.add(cert).expect("add test ca to root store");
    }
    Arc::new(store)
}

pub(crate) fn make_server_pki(sans: &[&str]) -> (String, String, String) {
    let now = SystemTime::now();
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("ca key");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca_params.not_before = (now - Duration::from_mins(1)).into();
    ca_params.not_after = (now + Duration::from_hours(1)).into();
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("self signed test ca");

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let mut leaf_params = CertificateParams::default();
    leaf_params.subject_alt_names = sans
        .iter()
        .map(|name| SanType::DnsName((*name).to_owned().try_into().expect("dns name")))
        .collect();
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.not_before = (now - Duration::from_mins(1)).into();
    leaf_params.not_after = (now + Duration::from_hours(1)).into();
    let leaf = leaf_params.signed_by(&leaf_key, &ca).expect("sign leaf");
    (ca.pem(), leaf.pem(), leaf_key.serialize_pem())
}

async fn spawn_oidc_server(
    cert_pem: &str,
    key_pem: &str,
    state: Arc<Mutex<RecordedEdgeState>>,
    mut shutdown: watch::Receiver<bool>,
) -> SocketAddr {
    let cfg = build_tls_server_config(cert_pem, key_pem, None);
    let acceptor = TlsAcceptor::from(cfg);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock oidc");
    let addr = listener.local_addr().expect("oidc local addr");

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let acc = acceptor.clone();
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acc.accept(tcp).await else { return; };
                        let Some(req) = read_http_req(&mut tls).await else { return; };
                        let count = {
                            let mut guard = st.lock().expect("lock state");
                            guard.oidc_requests += 1;
                            guard.oidc_requests
                        };
                        let ok = req.path.contains("audience=edge")
                            && req.header("authorization") == Some("Bearer test-actions-bearer");
                        if ok {
                            let body = format!(r#"{{"value":"mock-oidc-jwt-{count}"}}"#);
                            write_http_resp(&mut tls, 200, "application/json", body.as_bytes()).await;
                        } else {
                            write_http_resp(&mut tls, 403, "text/plain", b"forbidden").await;
                        }
                    });
                }
            }
        }
    });
    addr
}

async fn spawn_edge_server(
    cert_pem: &str,
    key_pem: &str,
    ci_ca: Arc<CertifiedIssuer<'static, KeyPair>>,
    cert_lifetime: Duration,
    state: Arc<Mutex<RecordedEdgeState>>,
    mut shutdown: watch::Receiver<bool>,
) -> SocketAddr {
    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(ci_ca.der().clone())
        .expect("add ci ca root");
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::new(aws_lc_rs::default_provider()),
    )
    .allow_unauthenticated()
    .build()
    .expect("build client verifier");
    let cfg = build_tls_server_config(cert_pem, key_pem, Some(verifier));
    let acceptor = TlsAcceptor::from(cfg);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock edge");
    let addr = listener.local_addr().expect("edge local addr");

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let acc = acceptor.clone();
                    let st = Arc::clone(&state);
                    let ca = Arc::clone(&ci_ca);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acc.accept(tcp).await else { return; };
                        let peer_serial = tls
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .and_then(|leaf| parse_leaf_metadata(leaf.as_ref()).ok())
                            .map(|meta| meta.serial_hex);
                        let Some(req) = read_http_req(&mut tls).await else { return; };
                        handle_edge_request(&mut tls, &req, peer_serial, &ca, cert_lifetime, &st).await;
                    });
                }
            }
        }
    });
    addr
}

async fn handle_edge_request<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    req: &ParsedHttpReq,
    peer_serial: Option<String>,
    ci_ca: &CertifiedIssuer<'static, KeyPair>,
    cert_lifetime: Duration,
    state: &Arc<Mutex<RecordedEdgeState>>,
) {
    if req.method == "POST" && req.path == "/ci/certificate" {
        let auth_ok = req
            .header("authorization")
            .is_some_and(|v| v.starts_with("Bearer mock-oidc-jwt-"));
        let ct_ok = req.header("content-type") == Some("application/pkcs10");
        if !auth_ok || !ct_ok || req.body.is_empty() || req.body.len() > 8192 {
            write_http_resp(stream, 403, "text/plain", b"rejected").await;
            return;
        }
        let csr_pubkey = parse_csr_pubkey(&req.body);
        let (pem, serial) = sign_client_cert(&csr_pubkey, ci_ca, cert_lifetime);
        {
            let mut guard = state.lock().expect("lock state");
            guard.issued_serials.push(serial);
            guard
                .replace_serial_headers
                .push(req.header("x-replace-serial").map(str::to_owned));
            guard
                .job_session_headers
                .push(req.header("x-job-session").map(str::to_owned));
        }
        write_http_resp(
            stream,
            200,
            "application/pem-certificate-chain",
            pem.as_bytes(),
        )
        .await;
        return;
    }

    if req.method == "POST" && req.path == "/ci/revoke" {
        let Some(serial) = peer_serial else {
            write_http_resp(stream, 403, "text/plain", b"missing client cert").await;
            return;
        };
        {
            let mut guard = state.lock().expect("lock state");
            guard.revoked_serials.insert(serial);
        }
        write_http_resp(stream, 204, "text/plain", b"").await;
        return;
    }

    let Some(serial) = peer_serial else {
        write_http_resp(stream, 403, "text/plain", b"missing client cert").await;
        return;
    };
    let revoked = {
        let mut guard = state.lock().expect("lock state");
        let is_revoked = guard.revoked_serials.contains(&serial);
        if !is_revoked {
            guard.proxied_calls.push((req.path.clone(), serial.clone()));
        }
        is_revoked
    };
    if revoked {
        write_http_resp(stream, 403, "text/plain", b"revoked").await;
        return;
    }
    let body = format!("ok path={} serial={serial}", req.path);
    write_http_resp(stream, 200, "text/plain", body.as_bytes()).await;
}

fn sign_client_cert(
    pubkey: &CsrPublicKey,
    ci_ca: &CertifiedIssuer<'static, KeyPair>,
    lifetime: Duration,
) -> (String, String) {
    let mut rng_bytes = [0u8; 16];
    aws_lc_rs::default_provider();
    let now = SystemTime::now();
    let counter = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let raw = counter.to_be_bytes();
    rng_bytes.copy_from_slice(&raw);
    rng_bytes[0] &= 0x7f;
    if rng_bytes[0] == 0 {
        rng_bytes[0] = 0x11;
    }
    let mut serial_hex = String::with_capacity(32);
    for b in rng_bytes {
        let _ = write!(serial_hex, "{b:02x}");
    }

    let mut params = CertificateParams::default();
    params.serial_number = Some(SerialNumber::from_slice(&rng_bytes));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.not_before = (now - Duration::from_mins(1)).into();
    params.not_after = (now + lifetime).into();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "100/200/1");
    dn.push(DnType::OrganizationName, "victor-software-house/test");
    params.distinguished_name = dn;
    let cert = params.signed_by(pubkey, ci_ca).expect("sign client cert");
    (cert.pem(), serial_hex)
}

fn build_tls_server_config(
    cert_pem: &str,
    key_pem: &str,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
) -> Arc<ServerConfig> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .map(|res| res.expect("server cert pem"))
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("server key pem");
    let builder = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("tls versions");
    let cfg = match client_verifier {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    }
    .with_single_cert(certs, key)
    .expect("server cert");
    Arc::new(cfg)
}

struct ParsedHttpReq {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ParsedHttpReq {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn read_http_req<R: AsyncReadExt + Unpin>(reader: &mut R) -> Option<ParsedHttpReq> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = reader.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = str::from_utf8(&buf[..head_end]).ok()?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut headers = Vec::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim().to_owned();
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = val.parse().unwrap_or(0);
            }
            headers.push((k.trim().to_owned(), val));
        }
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < content_len {
        let n = reader.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some(ParsedHttpReq {
        method,
        path,
        headers,
        body,
    })
}

async fn write_http_resp<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    status: u16,
    content_type: &str,
    body: &[u8],
) {
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = writer.write_all(head.as_bytes()).await;
    let _ = writer.write_all(body).await;
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
}

/// Checks whether `path` is writable and exists, returning its content.
pub(crate) fn file_exists(path: &Path) -> bool {
    path.exists()
}
