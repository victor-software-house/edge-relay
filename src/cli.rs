//! Command-line interface for `edge-relay`.

use std::path::PathBuf;

use clap::{ArgAction, Parser, Subcommand};

use crate::daemon::{StartOptions, StopOptions, default_hosts_path, default_state_dir};
use crate::system::trust::TrustMode;

/// Transparent local mTLS relay for GitHub Actions jobs talking to `edge`.
#[derive(Debug, Parser)]
#[command(name = "edge-relay", version, about)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands supported by `edge-relay`.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the local TLS 1.3 mTLS relay, update trust store and `/etc/hosts`.
    Start(StartArgs),
    /// Revoke the job's client certificate, stop the daemon, and restore host
    /// state.
    Stop(StopArgs),
    /// Internal detached daemon entrypoint launched by `start`.
    #[command(hide = true)]
    Daemon(DaemonArgs),
}

/// Arguments for `edge-relay start`.
#[derive(Debug, clap::Args)]
pub struct StartArgs {
    /// Base URL of the `edge` issuer (for example `https://releases.vsh.dev`).
    #[arg(long)]
    pub issuer: String,
    /// Hostnames intercepted and proxied to `edge`.
    #[arg(long = "host", required = true, action = ArgAction::Append, num_args = 1..)]
    pub hosts: Vec<String>,
    /// Directory storing ephemeral `0600` state files and local CA cert.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Local loopback TLS listen port.
    #[arg(long, default_value_t = 443)]
    pub listen_port: u16,
    /// Optional PID file path (defaults to `<state-dir>/edge-relay.pid`).
    #[arg(long)]
    pub pid_file: Option<PathBuf>,
    /// Optional `X-Job-Session` identifier sent to `/ci/certificate`.
    #[arg(long)]
    pub job_session: Option<String>,
    /// Run in the foreground instead of spawning a detached daemon.
    #[arg(long)]
    pub foreground: bool,
}

impl StartArgs {
    /// Converts parsed CLI arguments into [`StartOptions`].
    #[must_use]
    pub fn into_options(self) -> StartOptions {
        StartOptions {
            issuer: self.issuer,
            hosts: self.hosts,
            state_dir: self.state_dir.unwrap_or_else(default_state_dir),
            listen_port: self.listen_port,
            pid_file: self.pid_file,
            job_session: self.job_session,
            hosts_path: default_hosts_path(),
            trust_mode: TrustMode::default(),
            oidc_override: None,
            roots_override: None,
            upstreams_override: None,
            issuer_addrs_override: None,
            max_connections: 0,
        }
    }
}

/// Arguments for `edge-relay stop`.
#[derive(Debug, clap::Args)]
pub struct StopArgs {
    /// Directory storing ephemeral `0600` state files created by `start`.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
}

impl StopArgs {
    /// Converts parsed CLI arguments into [`StopOptions`].
    #[must_use]
    pub fn into_options(self) -> StopOptions {
        StopOptions {
            state_dir: self.state_dir.unwrap_or_else(default_state_dir),
            roots_override: None,
            trust_override: None,
        }
    }
}

/// Arguments for the internal `edge-relay daemon` subcommand.
#[derive(Debug, clap::Args)]
pub struct DaemonArgs {
    /// Directory storing ephemeral `0600` state files created by `start`.
    #[arg(long)]
    pub state_dir: PathBuf,
}
