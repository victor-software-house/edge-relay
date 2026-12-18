use std::path::Path;

use super::{TrustMode, install_ca, remove_ca, run_checked_command};
use crate::error::SystemSetupError;

#[tokio::test]
async fn trust_mode_noop_and_default_work() {
    let default_mode = TrustMode::default();
    assert!(matches!(
        default_mode,
        TrustMode::System { linux_ca_path: _ }
    ));
    install_ca(&TrustMode::Noop, Path::new("ca.crt"), "pem")
        .await
        .expect("noop install");
    remove_ca(&TrustMode::Noop, Path::new("ca.crt"), "abc")
        .await
        .expect("noop remove");
}

#[tokio::test]
async fn run_checked_command_handles_empty_and_missing_binary() {
    run_checked_command(&[]).await.expect("empty command");
    let err = run_checked_command(&["__edge_relay_missing_binary__"])
        .await
        .expect_err("missing binary must fail");
    assert!(matches!(
        err,
        SystemSetupError::Spawn { argv: _, source: _ }
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn run_checked_command_reports_success_and_exit_stderr() {
    run_checked_command(&["true"]).await.expect("true succeeds");

    let with_stderr = run_checked_command(&["sh", "-c", "echo boom >&2; exit 2"])
        .await
        .expect_err("failing command");
    assert!(matches!(
        with_stderr,
        SystemSetupError::CommandFailed {
            argv: _,
            status: _,
            ref stderr,
        } if stderr == "boom"
    ));

    let empty_stderr = run_checked_command(&["sh", "-c", "exit 3"])
        .await
        .expect_err("silent failure");
    assert!(matches!(
        empty_stderr,
        SystemSetupError::CommandFailed {
            argv: _,
            status: _,
            ref stderr,
        } if stderr == "no stderr"
    ));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_ca_install_and_remove_roundtrip_with_custom_command() {
    use std::{env, process};

    let path = env::temp_dir()
        .join(format!("edge-relay-trust-test-{}", process::id()))
        .join("ca.crt");
    super::install_linux_ca_with(&path, "pem-data", &["true"])
        .await
        .expect("install linux ca");
    assert!(path.exists(), "expected ca file to be written");
    super::remove_linux_ca_with(&path, &["true"])
        .await
        .expect("remove linux ca");
    assert!(!path.exists(), "expected ca file to be removed");
    super::remove_linux_ca_with(&path, &["true"])
        .await
        .expect("removing missing ca is idempotent");

    let dir_target = env::temp_dir().join(format!("edge-relay-trust-dir-{}", process::id()));
    let parent_dir = dir_target.parent().expect("parent");
    let write_err = super::install_linux_ca_with(parent_dir, "pem", &["true"])
        .await
        .expect_err("writing to directory must fail");
    assert!(matches!(
        write_err,
        SystemSetupError::Io {
            action: _,
            path: _,
            source: _,
        }
    ));
    let rm_err = super::remove_linux_ca_with(&env::temp_dir(), &["true"])
        .await
        .expect_err("removing directory must fail");
    assert!(matches!(
        rm_err,
        SystemSetupError::Io {
            action: _,
            path: _,
            source: _,
        }
    ));
}
