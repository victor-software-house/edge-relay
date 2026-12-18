//! Client for `edge` `/ci/certificate`, `/ci/revoke`, and ephemeral local TLS
//! material.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::RootCertStore;

use crate::daemon::state::{ClientIdentity, ClientIdentityStore};
use crate::error::RelayError;
use crate::net::http_client::{HttpRequest, parse_https_url, send_request};

const CERTIFICATE_PATH: &str = "/ci/certificate";
const REVOKE_PATH: &str = "/ci/revoke";

/// Ephemeral per-job local CA and server leaf material for terminating client
/// TLS 1.3.
#[derive(Debug, Clone)]
pub struct LocalTlsMaterial {
    /// Local CA certificate PEM installed in the OS trust store.
    pub ca_cert_pem: String,
    /// Hex SHA-1 thumbprint of the local CA cert bytes.
    pub ca_thumbprint_sha1: String,
    /// Local server leaf cert PEM covering all `--host` names.
    pub server_cert_pem: String,
    /// Local server leaf private key PEM.
    pub server_key_pem: String,
}

/// Generates an ephemeral P-256 CA and server leaf covering every hostname in
/// `hosts`.
///
/// # Errors
///
/// Returns an error if key creation, host validation, or cert signing fails.
pub fn generate_local_tls_material(
    hosts: &[String],
    session_label: &str,
) -> Result<LocalTlsMaterial, RelayError> {
    if hosts.is_empty() {
        return Err(RelayError::Config {
            reason: "at least one --host is required".to_owned(),
        });
    }
    let now = SystemTime::now();
    let not_before = now
        .checked_sub(Duration::from_secs(60))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let not_after = now + Duration::from_secs(24 * 3600);

    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(RelayError::Keygen)?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.not_before = not_before.into();
    ca_params.not_after = not_after.into();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, format!("edge-relay CA {session_label}"));
    ca_params.distinguished_name = ca_dn;
    let ca_issuer = CertifiedIssuer::self_signed(ca_params, ca_key).map_err(RelayError::Keygen)?;
    let ca_thumbprint_sha1 = sha1_hex(ca_issuer.der().as_ref());

    let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(RelayError::Keygen)?;
    let mut san_types = Vec::with_capacity(hosts.len());
    for host in hosts {
        let dns = host.clone().try_into().map_err(RelayError::Keygen)?;
        san_types.push(SanType::DnsName(dns));
    }
    let mut server_params = CertificateParams::default();
    server_params.subject_alt_names = san_types;
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.not_before = not_before.into();
    server_params.not_after = not_after.into();
    let mut server_dn = DistinguishedName::new();
    server_dn.push(DnType::CommonName, hosts[0].clone());
    server_params.distinguished_name = server_dn;
    let server_cert = server_params
        .signed_by(&server_key, &ca_issuer)
        .map_err(RelayError::Keygen)?;

    Ok(LocalTlsMaterial {
        ca_cert_pem: ca_issuer.pem(),
        ca_thumbprint_sha1,
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
    })
}

/// Computes lowercase hex SHA-1 thumbprint for `der_bytes`.
#[must_use]
pub fn sha1_hex(der_bytes: &[u8]) -> String {
    let sum = digest(&SHA1_FOR_LEGACY_USE_ONLY, der_bytes);
    let mut out = String::with_capacity(sum.as_ref().len() * 2);
    for byte in sum.as_ref() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Parameters for exchanging an OIDC token and cert request at
/// `POST <issuer>/ci/certificate`.
#[derive(Debug)]
pub struct CertificateExchange<'a> {
    /// Base issuer URL, such as `https://releases.vsh.dev`.
    pub issuer: &'a str,
    /// Pre-resolved socket addresses for the issuer host.
    pub issuer_addrs: &'a [SocketAddr],
    /// GitHub Actions OIDC JWT (`audience=edge`).
    pub oidc_jwt: &'a str,
    /// Optional `X-Job-Session` header value.
    pub job_session: Option<&'a str>,
    /// Optional `X-Replace-Serial` header value sent on background renewal.
    pub replace_serial: Option<&'a str>,
    /// Root store that verifies the `edge` server TLS cert.
    pub roots: Arc<RootCertStore>,
}

/// Creates a P-256 keypair and cert request and posts it to
/// `POST /ci/certificate`.
///
/// # Errors
///
/// Returns an error if key creation fails, the HTTP call fails, `edge`
/// rejects the request, or the returned PEM cert cannot be parsed.
pub async fn request_client_certificate(
    exchange: CertificateExchange<'_>,
) -> Result<ClientIdentity, RelayError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(RelayError::Keygen)?;
    let csr_params = CertificateParams::default();
    let csr = csr_params
        .serialize_request(&key_pair)
        .map_err(RelayError::Keygen)?;
    let csr_pem = csr.pem().map_err(RelayError::Keygen)?;
    let key_pem = key_pair.serialize_pem();

    let url = join_issuer_path(exchange.issuer, CERTIFICATE_PATH)?;
    let auth = format!("Bearer {}", exchange.oidc_jwt);
    let mut headers = vec![
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/pkcs10"),
    ];
    if let Some(session) = exchange.job_session {
        headers.push(("X-Job-Session", session));
    }
    if let Some(serial) = exchange.replace_serial {
        headers.push(("X-Replace-Serial", serial));
    }

    let response = send_request(HttpRequest {
        method: "POST",
        url: &url,
        headers: &headers,
        body: csr_pem.as_bytes(),
        connect_addrs: Some(exchange.issuer_addrs),
        roots: exchange.roots,
        client_cert: None,
    })
    .await?;

    if !(200..300).contains(&response.status) {
        let preview = String::from_utf8_lossy(&response.body)
            .chars()
            .take(256)
            .collect();
        return Err(RelayError::EdgeRejected {
            endpoint: CERTIFICATE_PATH,
            status: response.status,
            body: preview,
        });
    }

    let Ok(cert_pem) = String::from_utf8(response.body) else {
        return Err(RelayError::EdgeRejected {
            endpoint: CERTIFICATE_PATH,
            status: response.status,
            body: "non-utf8 certificate response".to_owned(),
        });
    };
    ClientIdentity::from_pem(cert_pem, key_pem)
}

/// Calls `POST <issuer>/ci/revoke` presenting `identity` as the mTLS client
/// certificate.
///
/// # Errors
///
/// Returns an error if the URL is invalid, the TLS/HTTP request fails, or
/// `edge` answers with a non-2xx status.
pub async fn revoke_client_certificate(
    issuer: &str,
    issuer_addrs: &[SocketAddr],
    identity: ClientIdentity,
    roots: Arc<RootCertStore>,
) -> Result<(), RelayError> {
    let url = join_issuer_path(issuer, REVOKE_PATH)?;
    let resolver = Arc::new(ClientIdentityStore::new(identity));
    let response = send_request(HttpRequest {
        method: "POST",
        url: &url,
        headers: &[],
        body: &[],
        connect_addrs: Some(issuer_addrs),
        roots,
        client_cert: Some(resolver),
    })
    .await?;

    if !(200..300).contains(&response.status) {
        let preview = String::from_utf8_lossy(&response.body)
            .chars()
            .take(256)
            .collect();
        return Err(RelayError::EdgeRejected {
            endpoint: REVOKE_PATH,
            status: response.status,
            body: preview,
        });
    }
    Ok(())
}

/// Joins `issuer` base URL with `endpoint`, preserving any non-root base path.
///
/// # Errors
///
/// Returns an error if `issuer` is not a valid `https://` URL.
pub fn join_issuer_path(issuer: &str, endpoint: &str) -> Result<String, RelayError> {
    let _parsed = parse_https_url(issuer)?;
    let trimmed = issuer.trim_end_matches('/');
    Ok(format!("{trimmed}{endpoint}"))
}
