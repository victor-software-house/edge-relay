//! Start, stop, and background process code for `edge-relay`.

use std::env;
use std::path::PathBuf;

use crate::system::hosts::default_hosts_path as system_hosts_path;

mod process;
mod start;
pub mod state;
mod stop;

pub use process::{run_daemon, run_daemon_with};
pub use start::{StartOptions, start_daemonized, start_foreground};
pub use stop::{StopOptions, stop};

/// Returns the default state directory path (`$RUNNER_TEMP/edge-relay` or temp
/// dir).
#[must_use]
pub fn default_state_dir() -> PathBuf {
    env::var_os("RUNNER_TEMP").map_or_else(
        || env::temp_dir().join("edge-relay"),
        |dir| PathBuf::from(dir).join("edge-relay"),
    )
}

/// Returns the default hosts file path for this OS.
#[must_use]
pub fn default_hosts_path() -> PathBuf {
    system_hosts_path()
}
