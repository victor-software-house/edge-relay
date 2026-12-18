//! Tests for `/etc/hosts` edits, cert parsing, URL parsing, and rotation
//! timing.

use std::time::{Duration, SystemTime};

use edge_relay::edge_client::{generate_local_tls_material, join_issuer_path, sha1_hex};
use edge_relay::hosts::{
    LoopbackFamily, apply_hosts_entries, apply_hosts_entries_for, default_hosts_path,
    install_hosts_file, remove_hosts_entries, restore_hosts_file,
};
use edge_relay::http_client::parse_https_url;
use edge_relay::oidc::append_audience;
use edge_relay::proxy::compute_renewal_delay;
use edge_relay::x509::{parse_leaf_metadata, parse_pem_chain};
use indoc::indoc;
use insta::assert_snapshot;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, SerialNumber};
use rstest::rstest;

use crate::common::TestWorkspace;

#[test]
fn hosts_roundtrip_preserves_existing_lines_and_comments() {
    let original = indoc! {"
        127.0.0.1 localhost
        ::1 localhost
        # existing comment
        192.0.2.5 docs.example
    "};
    let hosts = vec![
        "releases.vsh.dev".to_owned(),
        "nix-cache.vsh.dev".to_owned(),
        "releases.vsh.dev".to_owned(),
    ];
    let updated = apply_hosts_entries(original, &hosts);
    assert_snapshot!(updated, @r"
    127.0.0.1 localhost
    ::1 localhost
    # existing comment
    192.0.2.5 docs.example
    127.0.0.1 nix-cache.vsh.dev # edge-relay
    ::1 nix-cache.vsh.dev # edge-relay
    127.0.0.1 releases.vsh.dev # edge-relay
    ::1 releases.vsh.dev # edge-relay
    ");

    let reapplied = apply_hosts_entries(&updated, &["releases.vsh.dev".to_owned()]);
    assert_snapshot!(reapplied, @r"
    127.0.0.1 localhost
    ::1 localhost
    # existing comment
    192.0.2.5 docs.example
    127.0.0.1 releases.vsh.dev # edge-relay
    ::1 releases.vsh.dev # edge-relay
    ");

    let restored = remove_hosts_entries(&reapplied);
    assert_eq!(restored, original);
}

#[rstest]
#[case::without_trailing_newline("127.0.0.1 localhost")]
#[case::empty_file("")]
#[case::crlf_windows_file("127.0.0.1 localhost\r\n::1 localhost\r\n")]
fn hosts_roundtrip_handles_edge_formatting(#[case] initial: &str) {
    let ws = TestWorkspace::new();
    let path = ws.write_file("hosts", initial);
    install_hosts_file(&path, &["releases.vsh.dev".to_owned()]).expect("install hosts");
    let modified = ws.read_file("hosts");
    assert_ne!(modified, initial);
    if initial.contains("\r\n") {
        assert!(
            modified.contains("\r\n127.0.0.1 releases.vsh.dev # edge-relay\r\n"),
            "expected CRLF entries in modified hosts: {modified:?}"
        );
    }
    restore_hosts_file(&path).expect("restore hosts");
    let expected = if initial.is_empty() {
        ""
    } else if initial.contains("\r\n") || (cfg!(windows) && !initial.contains('\n')) {
        "127.0.0.1 localhost\r\n"
    } else {
        "127.0.0.1 localhost\n"
    };
    let restored = ws.read_file("hosts");
    if initial.contains("::1") {
        assert_eq!(restored, initial);
    } else {
        assert_eq!(restored, expected);
    }
}

#[test]
fn hosts_ipv4_only_omits_ipv6_loopback_entries() {
    let updated = apply_hosts_entries_for(
        "127.0.0.1 localhost\n",
        &["releases.vsh.dev".to_owned()],
        LoopbackFamily::Ipv4Only,
    );
    assert_eq!(
        updated,
        indoc! {"
            127.0.0.1 localhost
            127.0.0.1 releases.vsh.dev # edge-relay
        "}
    );
}

#[test]
fn default_hosts_path_is_platform_appropriate() {
    let path = default_hosts_path();
    assert!(
        !path.as_os_str().is_empty(),
        "default hosts path must not be empty"
    );
}

#[rstest]
#[case::top_bit_clear(&[0x12, 0x34, 0xab, 0xcd], "1234abcd")]
#[case::high_bit_with_der_sign_pad(&[0x9a, 0xbc, 0xde, 0xf0], "9abcdef0")]
fn x509_leaf_parser_extracts_serial_and_expiry(
    #[case] raw_serial: &[u8],
    #[case] expected_hex: &str,
) {
    let now = SystemTime::now();
    let target_expiry = now + Duration::from_mins(15);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keypair");
    let mut params = CertificateParams::default();
    params.serial_number = Some(SerialNumber::from_slice(raw_serial));
    params.not_before = (now - Duration::from_mins(1)).into();
    params.not_after = target_expiry.into();
    let cert = params.self_signed(&key).expect("self signed cert");

    let chain = parse_pem_chain(cert.pem().as_bytes()).expect("parse pem");
    assert_eq!(chain.len(), 1);
    let meta = parse_leaf_metadata(chain[0].as_ref()).expect("parse leaf metadata");
    assert_eq!(meta.serial_hex, expected_hex);
    let delta = meta
        .not_after_time()
        .duration_since(target_expiry)
        .unwrap_or_else(|err| err.duration());
    assert!(
        delta <= Duration::from_secs(2),
        "parsed notAfter delta exceeded 2s: {delta:?}"
    );
}

#[test]
fn local_tls_material_covers_all_requested_hosts() {
    let hosts = vec![
        "releases.vsh.dev".to_owned(),
        "nix-cache.vsh.dev".to_owned(),
    ];
    let material = generate_local_tls_material(&hosts, "job-1").expect("local tls material");
    let ca = parse_pem_chain(material.ca_cert_pem.as_bytes()).expect("ca pem");
    let leaf = parse_pem_chain(material.server_cert_pem.as_bytes()).expect("leaf pem");
    assert_eq!(ca.len(), 1);
    assert_eq!(leaf.len(), 1);
    assert_eq!(material.ca_thumbprint_sha1.len(), 40);
    assert_eq!(material.ca_thumbprint_sha1, sha1_hex(ca[0].as_ref()));
}

#[rstest]
#[case::no_query(
    "https://token.actions.githubusercontent.com/id",
    "https://token.actions.githubusercontent.com/id?audience=edge"
)]
#[case::with_query(
    "https://token.actions.githubusercontent.com/id?foo=bar",
    "https://token.actions.githubusercontent.com/id?foo=bar&audience=edge"
)]
fn oidc_audience_query_joins_cleanly(#[case] base: &str, #[case] expected: &str) {
    assert_eq!(append_audience(base, "edge"), expected);
}

#[rstest]
#[case::default_port("https://releases.vsh.dev", "releases.vsh.dev", 443, "/")]
#[case::explicit_port_and_path("https://127.0.0.1:8443/prefix", "127.0.0.1", 8443, "/prefix")]
#[case::ipv6_literal("https://[::1]:9443/a", "::1", 9443, "/a")]
fn https_url_parser_splits_authority_and_path(
    #[case] url: &str,
    #[case] host: &str,
    #[case] port: u16,
    #[case] path: &str,
) {
    let parsed = parse_https_url(url).expect("valid url");
    assert_eq!(parsed.host, host);
    assert_eq!(parsed.port, port);
    assert_eq!(parsed.path_and_query, path);
    assert_eq!(
        join_issuer_path("https://releases.vsh.dev/", "/ci/certificate").expect("join"),
        "https://releases.vsh.dev/ci/certificate"
    );
}

#[rstest]
#[case::default_third(900, None, 600)]
#[case::custom_lead(900, Some(300), 600)]
#[case::already_expired(0, None, 1)]
fn renewal_delay_computes_expected_wait(
    #[case] remaining_secs: u64,
    #[case] lead_secs: Option<u64>,
    #[case] expected_secs: u64,
) {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let not_after = now + Duration::from_secs(remaining_secs);
    let delay = compute_renewal_delay(now, not_after, lead_secs.map(Duration::from_secs));
    assert_eq!(delay, Duration::from_secs(expected_secs));
}
