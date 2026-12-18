//! Pure hosts file editor and OS hosts updater for `# edge-relay` entries.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::error::SystemSetupError;

/// Marker comment appended to every hosts line owned by `edge-relay`.
pub const HOSTS_MARKER: &str = "# edge-relay";

/// Default Unix hosts file path.
pub const UNIX_HOSTS_PATH: &str = "/etc/hosts";

/// Loopback IP families written into the hosts file for each intercepted host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoopbackFamily {
    /// Write only `127.0.0.1 <host>` entries (used when `[::1]` is
    /// unavailable).
    Ipv4Only,
    /// Write both `127.0.0.1 <host>` and `::1 <host>` entries.
    #[default]
    DualStack,
}

/// Returns the default hosts file path for this OS.
#[must_use]
pub fn default_hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        let root = env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        PathBuf::from(root)
            .join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    }
    #[cfg(not(windows))]
    {
        let _ = env::var_os("SystemRoot");
        PathBuf::from(UNIX_HOSTS_PATH)
    }
}

/// Returns updated hosts file text with `# edge-relay` entries for `hosts`
/// appended for both `127.0.0.1` and `::1`.
///
/// Preserves existing Windows or Unix line endings and strips old
/// `# edge-relay` lines first.
#[must_use]
pub fn apply_hosts_entries(existing: &str, hosts: &[String]) -> String {
    apply_hosts_entries_for(existing, hosts, LoopbackFamily::DualStack)
}

/// Returns updated hosts file text with `# edge-relay` entries for `hosts`
/// appended according to `family`.
///
/// Preserves existing Windows or Unix line endings and strips old
/// `# edge-relay` lines first.
#[must_use]
pub fn apply_hosts_entries_for(existing: &str, hosts: &[String], family: LoopbackFamily) -> String {
    let eol = detect_eol(existing);
    let mut cleaned = remove_hosts_entries(existing);
    let unique: BTreeSet<&str> = hosts
        .iter()
        .map(String::as_str)
        .filter(|host| !host.is_empty())
        .collect();
    if unique.is_empty() {
        return cleaned;
    }
    if !cleaned.is_empty() && !cleaned.ends_with('\n') {
        cleaned.push_str(eol);
    }
    for host in unique {
        cleaned.push_str("127.0.0.1 ");
        cleaned.push_str(host);
        cleaned.push(' ');
        cleaned.push_str(HOSTS_MARKER);
        cleaned.push_str(eol);
        if family == LoopbackFamily::DualStack {
            cleaned.push_str("::1 ");
            cleaned.push_str(host);
            cleaned.push(' ');
            cleaned.push_str(HOSTS_MARKER);
            cleaned.push_str(eol);
        }
    }
    cleaned
}

/// Removes every line tagged with `# edge-relay` while preserving other lines
/// and line endings.
#[must_use]
pub fn remove_hosts_entries(existing: &str) -> String {
    let eol = detect_eol(existing);
    let had_trailing_newline = existing.ends_with('\n');
    let kept: Vec<&str> = existing
        .lines()
        .filter(|line| !is_relay_line(line))
        .collect();
    if kept.is_empty() {
        return String::new();
    }
    let mut out = kept.join(eol);
    if had_trailing_newline {
        out.push_str(eol);
    }
    out
}

fn detect_eol(existing: &str) -> &'static str {
    if existing.contains("\r\n") || (cfg!(windows) && !existing.contains('\n')) {
        "\r\n"
    } else {
        "\n"
    }
}

fn is_relay_line(line: &str) -> bool {
    let trimmed = line.trim_end();
    trimmed == HOSTS_MARKER || trimmed.ends_with(HOSTS_MARKER)
}

/// Reads `path`, adds `# edge-relay` dual-stack mappings for `hosts`, and
/// writes the result back.
///
/// # Errors
///
/// Returns an error if reading, writing, or flushing the Windows DNS cache
/// fails.
pub fn install_hosts_file(path: &Path, hosts: &[String]) -> Result<(), SystemSetupError> {
    install_hosts_file_for(path, hosts, LoopbackFamily::DualStack)
}

/// Reads `path`, adds `# edge-relay` mappings for `hosts` using `family`, and
/// writes the result back.
///
/// # Errors
///
/// Returns an error if reading, writing, or flushing the Windows DNS cache
/// fails.
pub fn install_hosts_file_for(
    path: &Path,
    hosts: &[String],
    family: LoopbackFamily,
) -> Result<(), SystemSetupError> {
    let current = fs::read_to_string(path).map_err(|source| SystemSetupError::Io {
        action: "read hosts file",
        path: path.to_path_buf(),
        source,
    })?;
    let updated = apply_hosts_entries_for(&current, hosts, family);
    write_hosts_file(path, &updated)?;
    #[cfg(target_os = "windows")]
    flush_dns_cache()?;
    Ok(())
}

/// Reads `path`, strips all `# edge-relay` lines, and writes the restored file
/// back.
///
/// # Errors
///
/// Returns an error if reading, writing, or flushing the Windows DNS cache
/// fails.
pub fn restore_hosts_file(path: &Path) -> Result<(), SystemSetupError> {
    if !path.exists() {
        return Ok(());
    }
    let current = fs::read_to_string(path).map_err(|source| SystemSetupError::Io {
        action: "read hosts file",
        path: path.to_path_buf(),
        source,
    })?;
    let restored = remove_hosts_entries(&current);
    write_hosts_file(path, &restored)?;
    #[cfg(target_os = "windows")]
    flush_dns_cache()?;
    Ok(())
}

fn write_hosts_file(path: &Path, content: &str) -> Result<(), SystemSetupError> {
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .create(true)
        .open(path)
        .map_err(|source| SystemSetupError::Io {
            action: "open hosts file for write",
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(content.as_bytes())
        .map_err(|source| SystemSetupError::Io {
            action: "write hosts file",
            path: path.to_path_buf(),
            source,
        })?;
    file.sync_all().map_err(|source| SystemSetupError::Io {
        action: "sync hosts file",
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn flush_dns_cache() -> Result<(), SystemSetupError> {
    use std::process::{Command, Stdio};

    let argv = ["ipconfig", "/flushdns"];
    let output = Command::new(argv[0])
        .arg(argv[1])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|source| SystemSetupError::Spawn {
            argv: argv.join(" "),
            source,
        })?;
    if !output.status.success() {
        return Err(SystemSetupError::from_exit(
            &argv,
            output.status,
            &output.stderr,
        ));
    }
    Ok(())
}
