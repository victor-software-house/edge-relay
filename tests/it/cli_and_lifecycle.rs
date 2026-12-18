//! CLI parsing, binary dispatch, state, hosts, and error message tests.

use std::path::PathBuf;
use std::process::Command as ProcessCommand;

use clap::Parser as _;
use edge_relay::cli::{Cli, Command};
use edge_relay::daemon::{default_hosts_path, default_state_dir};
use edge_relay::error::{CertificateParseError, HttpClientError, RelayError, SystemSetupError};
use edge_relay::hosts::{
    apply_hosts_entries, install_hosts_file, remove_hosts_entries, restore_hosts_file,
};
use edge_relay::state::{
    ClientIdentity, ClientIdentityStore, RelayState, STATE_FILE_NAME, ensure_private_dir,
    write_private_file,
};
use insta::assert_snapshot;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rstest::rstest;
use rustls::client::ResolvesClientCert as _;

use crate::common::TestWorkspace;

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

            let options = args.into_options();
            assert_eq!(options.state_dir, PathBuf::from("/tmp/relay-state"));
            assert_eq!(options.listen_port, 8443);
            assert_eq!(options.hosts_path, default_hosts_path());
        }
        other @ (Command::Stop(_) | Command::Daemon(_)) => {
            panic!("unexpected command variant: {other:?}")
        }
    }
}

#[test]
fn cli_parses_stop_and_daemon_flags_and_default_paths() {
    let cli = Cli::try_parse_from(["edge-relay", "stop", "--state-dir", "/tmp/relay-state"])
        .expect("parse stop args");
    match cli.command {
        Command::Stop(args) => {
            assert_eq!(args.state_dir, Some(PathBuf::from("/tmp/relay-state")));
            let options = args.into_options();
            assert_eq!(options.state_dir, PathBuf::from("/tmp/relay-state"));
        }
        other @ (Command::Start(_) | Command::Daemon(_)) => {
            panic!("unexpected command variant: {other:?}")
        }
    }

    let default_stop = Cli::try_parse_from(["edge-relay", "stop"]).expect("default stop");
    match default_stop.command {
        Command::Stop(args) => {
            assert_eq!(args.into_options().state_dir, default_state_dir());
        }
        other @ (Command::Start(_) | Command::Daemon(_)) => {
            panic!("unexpected command variant: {other:?}")
        }
    }

    let daemon = Cli::try_parse_from(["edge-relay", "daemon", "--state-dir", "/tmp/d"])
        .expect("parse daemon args");
    match daemon.command {
        Command::Daemon(args) => {
            assert_eq!(args.state_dir, PathBuf::from("/tmp/d"));
        }
        other @ (Command::Start(_) | Command::Stop(_)) => {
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

#[rstest]
#[case::stop_missing_state(&["stop", "--state-dir"])]
#[case::daemon_missing_env(&["daemon", "--state-dir"])]
#[case::start_foreground_missing_env(&["start", "--foreground", "--issuer", "https://127.0.0.1:1", "--host", "example.test", "--state-dir"])]
#[case::start_daemonized_missing_env(&["start", "--issuer", "https://127.0.0.1:1", "--host", "example.test", "--state-dir"])]
fn binary_subcommands_fail_cleanly_on_missing_state_or_oidc_env(#[case] args: &[&str]) {
    let ws = TestWorkspace::new();
    let state_dir = ws.root.join("missing");
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_edge-relay"))
        .args(args)
        .arg(&state_dir)
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .output()
        .expect("run edge-relay binary");
    assert!(
        !output.status.success(),
        "expected non-zero exit for {args:?}"
    );
}

#[test]
fn state_and_hosts_error_paths_and_resolver_methods() {
    let ws = TestWorkspace::new();
    assert!(matches!(
        RelayState::read_from(&ws.root.join("nope")).expect_err("missing state"),
        RelayError::StateIo {
            action: _,
            path: _,
            source: _,
        }
    ));

    let bad_dir = ws.root.join("bad-json");
    let _ = ws.write_file(&format!("bad-json/{STATE_FILE_NAME}"), "not json");
    assert!(matches!(
        RelayState::read_from(&bad_dir).expect_err("bad state json"),
        RelayError::StateJson { path: _, source: _ }
    ));

    assert!(matches!(
        write_private_file(&ws.root, b"x", 0o600).expect_err("write to dir"),
        RelayError::StateIo {
            action: _,
            path: _,
            source: _,
        }
    ));
    let file_as_dir = ws.write_file("not-a-dir", "x");
    assert!(matches!(
        ensure_private_dir(&file_as_dir).expect_err("dir over file"),
        RelayError::StateIo {
            action: _,
            path: _,
            source: _,
        }
    ));

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
    let cert = CertificateParams::default()
        .self_signed(&key)
        .expect("cert");
    assert!(matches!(
        ClientIdentity::from_pem(cert.pem(), "bad-key".to_owned()).expect_err("bad key"),
        RelayError::Config { reason: _ }
    ));
    let identity = ClientIdentity::from_pem(cert.pem(), key.serialize_pem()).expect("id");
    let store = ClientIdentityStore::new(identity);
    assert!(store.has_certs());
    assert!(store.resolve(&[], &[]).is_some());

    assert_eq!(
        apply_hosts_entries("127.0.0.1 localhost\n", &[]),
        "127.0.0.1 localhost\n"
    );
    assert_eq!(
        remove_hosts_entries("127.0.0.1 releases.vsh.dev # edge-relay\n"),
        ""
    );
    restore_hosts_file(&ws.root.join("missing-hosts")).expect("missing hosts ok");
    assert!(matches!(
        install_hosts_file(&ws.root.join("missing-hosts"), &["a.test".to_owned()])
            .expect_err("missing hosts install"),
        SystemSetupError::Io {
            action: _,
            path: _,
            source: _,
        }
    ));
}
