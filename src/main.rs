//! CLI entry point for `edge-relay`.

use std::io;

use anyhow::Result;
use clap::Parser as _;
use edge_relay::cli::{Cli, Command};
use edge_relay::daemon::{run_daemon, start_daemonized, start_foreground, stop};
use rustls::crypto::aws_lc_rs;
use tokio::runtime::Builder;
use tokio::signal;
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .init();

    let _ = aws_lc_rs::default_provider().install_default();

    let cli = Cli::parse();
    let runtime = Builder::new_multi_thread().enable_all().build()?;

    runtime.block_on(async move {
        match cli.command {
            Command::Start(args) => {
                let foreground = args.foreground;
                let options = args.into_options();
                if foreground {
                    let (tx, rx) = watch::channel(false);
                    tokio::spawn(async move {
                        let _ = signal::ctrl_c().await;
                        let _ = tx.send(true);
                    });
                    let _ = start_foreground(options, rx).await?;
                } else {
                    let state = start_daemonized(options).await?;
                    let pid = state.pid.unwrap_or(0);
                    info!("started edge-relay daemon (pid {pid})");
                }
            }
            Command::Stop(args) => {
                stop(args.into_options()).await?;
                info!("stopped edge-relay and revoked client certificate");
            }
            Command::Daemon(args) => {
                run_daemon(&args.state_dir).await?;
            }
        }
        Ok(())
    })
}
