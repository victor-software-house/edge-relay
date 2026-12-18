//! CLI parsing and error message tests.

use std::path::PathBuf;

use clap::Parser as _;
use edge_relay::cli::{Cli, Command};
use edge_relay::error::{CertificateParseError, HttpClientError, RelayError};
use insta::assert_snapshot;
use rstest::rstest;

#[test]
fn cli_parses_start_flags_and_repeated_hosts() {
    let cli = Cli::try_parse_from([
        "edge-relay",
        "start",
        "--issuer",
        "https://releases.vsh.dev",
        "--host",
        "releases.vsh.dev",
        "--host",
        "nix-cache.vsh.dev",
        "--state-dir",
        "/tmp/relay-state",
        "--listen-port",
        "8443",
        "--pid-file",
        "/tmp/relay.pid",
        "--job-session",
        "run-42",
        "--foreground",
    ])
    .expect("parse start args");

    match cli.command {
        Command::Start(args) => {
            assert_eq!(args.issuer, "https://releases.vsh.dev");
            assert_eq!(args.hosts, vec!["releases.vsh.dev", "nix-cache.vsh.dev"]);
            assert_eq!(args.state_dir, Some(PathBuf::from("/tmp/relay-state")));
            assert_eq!(args.listen_port, 8443);
            assert_eq!(args.pid_file, Some(PathBuf::from("/tmp/relay.pid")));
            assert_eq!(args.job_session.as_deref(), Some("run-42"));
            assert!(args.foreground, "expected foreground flag");
        }
        other @ (Command::Stop(_) | Command::Daemon(_)) => {
            panic!("unexpected command variant: {other:?}")
        }
    }
}

#[test]
fn cli_parses_stop_flags() {
    let cli = Cli::try_parse_from(["edge-relay", "stop", "--state-dir", "/tmp/relay-state"])
        .expect("parse stop args");
    match cli.command {
        Command::Stop(args) => {
            assert_eq!(args.state_dir, Some(PathBuf::from("/tmp/relay-state")));
        }
        other @ (Command::Start(_) | Command::Daemon(_)) => {
            panic!("unexpected command variant: {other:?}")
        }
    }
}

#[rstest]
#[case::missing_host(&["edge-relay", "start", "--issuer", "https://releases.vsh.dev"])]
#[case::missing_issuer(&["edge-relay", "start", "--host", "releases.vsh.dev"])]
fn cli_rejects_missing_required_args(#[case] argv: &[&str]) {
    assert!(
        Cli::try_parse_from(argv).is_err(),
        "expected missing required argument error"
    );
}

#[test]
fn error_messages_stay_concise_and_lowercase() {
    let cert_err = RelayError::from(CertificateParseError::MissingPemCertificate);
    assert_snapshot!(cert_err.to_string(), @"missing certificate block in pem response");

    let url_err = RelayError::from(HttpClientError::InvalidUrl {
        url: "http://example.com".to_owned(),
        reason: "scheme must be https://",
    });
    assert_snapshot!(
        url_err.to_string(),
        @r#"invalid url "http://example.com": scheme must be https://"#
    );
}
