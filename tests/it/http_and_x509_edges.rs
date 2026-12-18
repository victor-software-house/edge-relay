//! Tests for HTTP client, cert parser, OIDC, and `edge` error paths.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use edge_relay::edge_client::{
    CertificateExchange, generate_local_tls_material, request_client_certificate,
    revoke_client_certificate,
};
use edge_relay::error::{CertificateParseError, HttpClientError, RelayError};
use edge_relay::http_client::{
    HttpRequest, default_root_store, parse_https_url, resolve_host_addrs, send_request,
};
use edge_relay::oidc::OidcProvider;
use edge_relay::state::ClientIdentity;
use edge_relay::x509::{parse_leaf_metadata, parse_pem_chain};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rstest::rstest;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::common::{make_server_pki, root_store_from_pem};

async fn spawn_raw_tls_once(raw_response: Vec<u8>) -> (SocketAddr, Arc<RootCertStore>) {
    let _ = aws_lc_rs::default_provider().install_default();
    let (ca_pem, cert_pem, key_pem) = make_server_pki(&["mock.local"]);
    let roots = root_store_from_pem(&ca_pem);
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .map(|res| res.expect("server cert pem"))
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("server key pem");
    let cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert");
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut req_buf = [0u8; 4096];
        let _ = tls.read(&mut req_buf).await;
        let _ = tls.write_all(&raw_response).await;
        let _ = tls.flush().await;
        let _ = tls.shutdown().await;
    });
    (addr, roots)
}

#[rstest]
#[case::non_https("http://example.com")]
#[case::missing_host("https:///only-path")]
#[case::unclosed_ipv6("https://[::1/path")]
#[case::trailing_after_ipv6("https://[::1]junk/path")]
#[case::invalid_port("https://example.com:notaport/path")]
#[case::zero_port("https://example.com:0/path")]
fn parse_https_url_rejects_invalid_inputs(#[case] raw: &str) {
    let err = parse_https_url(raw).expect_err("expected invalid url error");
    assert!(matches!(
        err,
        HttpClientError::InvalidUrl { url: _, reason: _ }
    ));
}

#[test]
fn parse_https_url_accepts_ipv6_default_port_and_default_roots_non_empty() {
    let parsed = parse_https_url("https://[::1]/v1").expect("valid ipv6 url");
    assert_eq!(parsed.host, "::1");
    assert_eq!(parsed.port, 443);
    assert_eq!(parsed.path_and_query, "/v1");
    assert_eq!(parsed.host_header, "::1");
    assert!(!default_root_store().is_empty());
}

#[tokio::test]
async fn resolve_host_addrs_resolves_localhost_and_errors_on_unknown() {
    let addrs = resolve_host_addrs("localhost", 443)
        .await
        .expect("resolve localhost");
    assert_ne!(addrs.len(), 0);

    let err = resolve_host_addrs("nonexistent.invalid.edge-relay.local", 443)
        .await
        .expect_err("unknown host must fail");
    assert!(matches!(
        err,
        HttpClientError::Connect { host: _, source: _ }
    ));
}

#[tokio::test]
async fn send_request_decodes_chunked_response_and_handles_explicit_content_length() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec();
    let (addr, roots) = spawn_raw_tls_once(raw).await;
    let resp = send_request(HttpRequest {
        method: "POST",
        url: &format!("https://mock.local:{}/chunked", addr.port()),
        headers: &[("Content-Length", "0")],
        body: b"",
        connect_addrs: Some(&[addr]),
        roots,
        client_cert: None,
    })
    .await
    .expect("chunked request");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello world");
}

#[rstest]
#[case::eof_before_headers(b"".as_slice())]
#[case::non_utf8_headers(b"\xff\xfe\r\n\r\n".as_slice())]
#[case::missing_status_code(b"HTTP/1.1\r\n\r\n".as_slice())]
#[case::invalid_status_code(b"HTTP/1.1 nope OK\r\n\r\n".as_slice())]
#[case::invalid_content_length(b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n".as_slice())]
#[case::truncated_chunk_header(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5".as_slice())]
#[case::non_utf8_chunk_size(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\xff\r\n".as_slice())]
#[case::invalid_chunk_size(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".as_slice())]
#[case::truncated_chunk_body(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi".as_slice())]
#[tokio::test]
async fn send_request_rejects_malformed_http_responses(#[case] raw: &[u8]) {
    let (addr, roots) = spawn_raw_tls_once(raw.to_vec()).await;
    let err = send_request(HttpRequest {
        method: "GET",
        url: &format!("https://mock.local:{}/bad", addr.port()),
        headers: &[],
        body: &[],
        connect_addrs: Some(&[addr]),
        roots,
        client_cert: None,
    })
    .await
    .expect_err("expected malformed response error");
    assert!(matches!(
        err,
        HttpClientError::MalformedResponse { host: _, reason: _ }
    ));
}

#[tokio::test]
async fn send_request_rejects_oversized_headers_and_body_and_connect_errors() {
    let big_headers = vec![b'a'; 36 * 1024];
    let (hdr_addr, hdr_roots) = spawn_raw_tls_once(big_headers).await;
    let hdr_err = send_request(HttpRequest {
        method: "GET",
        url: &format!("https://mock.local:{}/big-hdr", hdr_addr.port()),
        headers: &[],
        body: &[],
        connect_addrs: Some(&[hdr_addr]),
        roots: hdr_roots,
        client_cert: None,
    })
    .await
    .expect_err("oversized headers must fail");
    assert!(matches!(
        hdr_err,
        HttpClientError::ResponseTooLarge { host: _, limit: _ }
    ));

    let mut big_body = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    big_body.resize(big_body.len() + 1024 * 1024 + 32, b'x');
    let (body_addr, body_roots) = spawn_raw_tls_once(big_body).await;
    let body_err = send_request(HttpRequest {
        method: "GET",
        url: &format!("https://mock.local:{}/big-body", body_addr.port()),
        headers: &[],
        body: &[],
        connect_addrs: Some(&[body_addr]),
        roots: body_roots,
        client_cert: None,
    })
    .await
    .expect_err("oversized body must fail");
    assert!(matches!(
        body_err,
        HttpClientError::ResponseTooLarge { host: _, limit: _ }
    ));

    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let closed_addr = closed_listener.local_addr().expect("addr");
    drop(closed_listener);
    let conn_err = send_request(HttpRequest {
        method: "GET",
        url: &format!("https://mock.local:{}/closed", closed_addr.port()),
        headers: &[],
        body: &[],
        connect_addrs: Some(&[closed_addr]),
        roots: default_root_store(),
        client_cert: None,
    })
    .await
    .expect_err("closed port must fail");
    assert!(matches!(
        conn_err,
        HttpClientError::Connect { host: _, source: _ }
    ));

    let bad_sni = send_request(HttpRequest {
        method: "GET",
        url: "https://bad host/x",
        headers: &[],
        body: &[],
        connect_addrs: Some(&[closed_addr]),
        roots: default_root_store(),
        client_cert: None,
    })
    .await
    .expect_err("invalid server name must fail");
    assert!(matches!(
        bad_sni,
        HttpClientError::InvalidServerName { host: _, source: _ }
    ));
}

#[tokio::test]
async fn oidc_and_edge_client_handle_rejection_and_invalid_payloads() {
    let (addr_403, roots_403) =
        spawn_raw_tls_once(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied".to_vec())
            .await;
    let oidc_403 = OidcProvider {
        request_url: format!("https://mock.local:{}/token", addr_403.port()),
        request_token: "tok".to_owned(),
        roots: roots_403,
        connect_addrs: Some(vec![addr_403]),
    };
    let err = oidc_403.fetch_jwt().await.expect_err("403 must fail");
    assert!(matches!(
        err,
        RelayError::OidcRejected {
            status: 403,
            body: _,
        }
    ));

    let (addr_bad_json, roots_bad_json) =
        spawn_raw_tls_once(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{{{".to_vec()).await;
    let oidc_bad = OidcProvider {
        request_url: format!("https://mock.local:{}/token", addr_bad_json.port()),
        request_token: "tok".to_owned(),
        roots: roots_bad_json,
        connect_addrs: Some(vec![addr_bad_json]),
    };
    assert!(matches!(
        oidc_bad.fetch_jwt().await.expect_err("bad json"),
        RelayError::OidcJson(_)
    ));

    let (addr_empty, roots_empty) = spawn_raw_tls_once(
        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"value\":\"\"}".to_vec(),
    )
    .await;
    let oidc_empty = OidcProvider {
        request_url: format!("https://mock.local:{}/token", addr_empty.port()),
        request_token: "tok".to_owned(),
        roots: roots_empty,
        connect_addrs: Some(vec![addr_empty]),
    };
    assert!(matches!(
        oidc_empty.fetch_jwt().await.expect_err("empty jwt"),
        RelayError::OidcRejected {
            status: 200,
            body: _,
        }
    ));
}

#[tokio::test]
async fn edge_client_handles_rejection_and_invalid_payloads() {
    let empty_hosts = generate_local_tls_material(&[], "empty").expect_err("empty hosts");
    assert!(matches!(empty_hosts, RelayError::Config { reason: _ }));

    let (edge_403, edge_roots) =
        spawn_raw_tls_once(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope".to_vec())
            .await;
    let cert_err = request_client_certificate(CertificateExchange {
        issuer: &format!("https://mock.local:{}", edge_403.port()),
        issuer_addrs: &[edge_403],
        oidc_jwt: "jwt",
        job_session: None,
        replace_serial: None,
        roots: edge_roots,
    })
    .await
    .expect_err("edge 403");
    assert!(matches!(
        cert_err,
        RelayError::EdgeRejected {
            endpoint: _,
            status: 403,
            body: _,
        }
    ));

    let (edge_bin, bin_roots) =
        spawn_raw_tls_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\xff\xfe".to_vec()).await;
    let non_utf8_err = request_client_certificate(CertificateExchange {
        issuer: &format!("https://mock.local:{}", edge_bin.port()),
        issuer_addrs: &[edge_bin],
        oidc_jwt: "jwt",
        job_session: None,
        replace_serial: None,
        roots: bin_roots,
    })
    .await
    .expect_err("non-utf8 cert");
    assert!(matches!(
        non_utf8_err,
        RelayError::EdgeRejected {
            endpoint: _,
            status: 200,
            body: _,
        }
    ));

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
    let cert = CertificateParams::default()
        .self_signed(&key)
        .expect("self signed");
    let identity =
        ClientIdentity::from_pem(cert.pem(), key.serialize_pem()).expect("client identity");
    let (rev_addr, rev_roots) =
        spawn_raw_tls_once(b"HTTP/1.1 500 Err\r\nContent-Length: 4\r\n\r\nfail".to_vec()).await;
    let rev_err = revoke_client_certificate(
        &format!("https://mock.local:{}", rev_addr.port()),
        &[rev_addr],
        identity,
        rev_roots,
    )
    .await
    .expect_err("revoke 500");
    assert!(matches!(
        rev_err,
        RelayError::EdgeRejected {
            endpoint: _,
            status: 500,
            body: _,
        }
    ));
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(u8::try_from(content.len()).expect("short len"));
    } else {
        let len_bytes = content.len().to_be_bytes();
        let start = len_bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(len_bytes.len() - 1);
        let slice = &len_bytes[start..];
        out.push(0x80 | u8::try_from(slice.len()).expect("len count"));
        out.extend_from_slice(slice);
    }
    out.extend_from_slice(content);
    out
}

fn minimal_cert_with_not_after(time_tag: u8, not_after: &[u8]) -> Vec<u8> {
    let serial = der_tlv(0x02, &[0x01, 0x02]);
    let alg = der_tlv(0x30, &[]);
    let issuer = der_tlv(0x30, &[]);
    let not_before = der_tlv(0x17, b"260101000000Z");
    let not_after_tlv = der_tlv(time_tag, not_after);
    let mut val_body = Vec::new();
    val_body.extend_from_slice(&not_before);
    val_body.extend_from_slice(&not_after_tlv);
    let validity = der_tlv(0x30, &val_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&alg);
    tbs_body.extend_from_slice(&issuer);
    tbs_body.extend_from_slice(&validity);
    let tbs = der_tlv(0x30, &tbs_body);
    der_tlv(0x30, &tbs)
}

#[test]
fn x509_parser_handles_generalized_time_and_utc_1900s() {
    let gen_cert = minimal_cert_with_not_after(0x18, b"20550615123045Z");
    let gen_meta = parse_leaf_metadata(&gen_cert).expect("generalized time");
    assert_eq!(gen_meta.serial_hex, "0102");
    assert!(
        gen_meta.not_after_time() > SystemTime::UNIX_EPOCH + Duration::from_secs(2_600_000_000)
    );

    let utc_1999 = minimal_cert_with_not_after(0x17, b"991231235959Z");
    let utc_meta = parse_leaf_metadata(&utc_1999).expect("utc 1999 time");
    assert_eq!(utc_meta.not_after_unix, 946_684_799);
}

#[rstest]
#[case::truncated(&[0x30])]
#[case::wrong_outer_tag(&[0x31, 0x00])]
#[case::indefinite_len(&[0x30, 0x80, 0x00, 0x00])]
#[case::truncated_body(&[0x30, 0x10, 0x01])]
fn x509_parser_rejects_malformed_der(#[case] der: &[u8]) {
    let err = parse_leaf_metadata(der).expect_err("malformed der");
    assert!(matches!(
        err,
        CertificateParseError::MalformedDer { field: _ }
    ));
}

#[rstest]
#[case::bad_utc_len(0x17, b"260101Z".as_slice())]
#[case::bad_gen_len(0x18, b"20550615Z".as_slice())]
#[case::non_digit(0x17, b"26ab01000000Z".as_slice())]
#[case::bad_month(0x17, b"261301000000Z".as_slice())]
#[case::bad_hour(0x17, b"260101250000Z".as_slice())]
#[case::pre_epoch(0x18, b"19600101000000Z".as_slice())]
fn x509_parser_rejects_invalid_validity(#[case] tag: u8, #[case] raw: &[u8]) {
    let cert = minimal_cert_with_not_after(tag, raw);
    let err = parse_leaf_metadata(&cert).expect_err("invalid validity");
    assert!(matches!(
        err,
        CertificateParseError::InvalidValidity { raw: _ }
    ));
}

#[test]
fn x509_parser_rejects_wrong_time_tag_and_empty_pem() {
    let wrong_tag = minimal_cert_with_not_after(0x04, b"260101000000Z");
    assert!(matches!(
        parse_leaf_metadata(&wrong_tag).expect_err("wrong tag"),
        CertificateParseError::MalformedDer { field: _ }
    ));

    let non_utf8 = minimal_cert_with_not_after(0x17, &[0xff; 13]);
    assert!(matches!(
        parse_leaf_metadata(&non_utf8).expect_err("non utf8 time"),
        CertificateParseError::MalformedDer { field: _ }
    ));

    assert!(matches!(
        parse_pem_chain(b"").expect_err("empty pem"),
        CertificateParseError::MissingPemCertificate
    ));
}
