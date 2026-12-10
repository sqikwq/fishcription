//! Resolution of the configuration and state directories.
//!
//! Resolution order for the configuration directory:
//! `$FISH_CONFIG_DIR`, then `$XDG_CONFIG_HOME/fish`, then `~/.config/fish`.
//! The state directory follows the same pattern with `$FISH_STATE_DIR`,
//! `$XDG_STATE_HOME/fish` and `~/.local/state/fish`.

use std::env;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use directories::BaseDirs;

pub const CONFIG_FILE_NAME: &str = "config.toml";
pub const IDENTITY_SECRET_FILE_NAME: &str = "identity.sec.asc";
pub const IDENTITY_PUBLIC_FILE_NAME: &str = "identity.pub.asc";
pub const CONTACTS_FILE_NAME: &str = "contacts.toml";

pub const OUTBOX_FILE_NAME: &str = "outbox.json";
pub const INBOX_FILE_NAME: &str = "inbox.json";
pub const SEEN_FILE_NAME: &str = "seen.json";
pub const DISCORD_FILE_NAME: &str = "discord.json";

fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn home_dir() -> Result<PathBuf> {
    BaseDirs::new()
        .map(|dirs| dirs.home_dir().to_path_buf())
        .ok_or_else(|| anyhow!("cannot determine the home directory"))
}

/// Directory holding `config.toml`, the identity keys and `contacts.toml`.
pub fn config_dir() -> Result<PathBuf> {
    if let Some(dir) = env_path("FISH_CONFIG_DIR") {
        return Ok(dir);
    }
    if let Some(dir) = env_path("XDG_CONFIG_HOME") {
        return Ok(dir.join("fish"));
    }
    Ok(home_dir()?.join(".config").join("fish"))
}

/// Directory holding `outbox.json`, `inbox.json` and `seen.json`.
pub fn state_dir() -> Result<PathBuf> {
    if let Some(dir) = env_path("FISH_STATE_DIR") {
        return Ok(dir);
    }
    if let Some(dir) = env_path("XDG_STATE_HOME") {
        return Ok(dir.join("fish"));
    }
    Ok(home_dir()?.join(".local").join("state").join("fish"))
}

fn config_path(name: &str) -> Result<PathBuf> {
    Ok(config_dir()?.join(name))
}

fn state_path(name: &str) -> Result<PathBuf> {
    Ok(state_dir()?.join(name))
}

pub fn config_file() -> Result<PathBuf> {
    config_path(CONFIG_FILE_NAME)
}

pub fn identity_secret_file() -> Result<PathBuf> {
    config_path(IDENTITY_SECRET_FILE_NAME)
}

pub fn identity_public_file() -> Result<PathBuf> {
    config_path(IDENTITY_PUBLIC_FILE_NAME)
}

pub fn contacts_file() -> Result<PathBuf> {
    config_path(CONTACTS_FILE_NAME)
}

pub fn outbox_file() -> Result<PathBuf> {
    state_path(OUTBOX_FILE_NAME)
}

pub fn inbox_file() -> Result<PathBuf> {
    state_path(INBOX_FILE_NAME)
}

pub fn seen_file() -> Result<PathBuf> {
    state_path(SEEN_FILE_NAME)
}

pub fn discord_file() -> Result<PathBuf> {
    state_path(DISCORD_FILE_NAME)
}

/// Ensures a directory exists, creating it (and parents) when missing.
pub fn ensure_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)
        .with_context(|| format!("cannot create directory {}", path.display()))
}

/// Writes a file that must stay private to the current user (keys, contacts).
///
/// The data is written to a temporary file in the same directory and then
/// renamed into place, so readers never observe a partially written file. On
/// Unix the file is created with mode `0600` and an existing file keeps or gets
/// that mode.
pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir(parent)?;
        }
    }

    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no file name", path.display()))?;
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let unique = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temporary = directory.join(format!(
        ".{}.{}.{unique}.tmp",
        file_name.to_string_lossy(),
        std::process::id()
    ));

    if let Err(err) = write_private_file_direct(&temporary, contents) {
        let _ = std::fs::remove_file(&temporary);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(err).with_context(|| format!("cannot replace {}", path.display()));
    }

    Ok(())
}

/// Counter making temporary file names unique within a process.
static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn write_private_file_direct(path: &Path, contents: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        file.write_all(contents)
            .with_context(|| format!("cannot write {}", path.display()))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot set permissions on {}", path.display()))?;
    }

    #[cfg(not(unix))]
    {
        std::fs::write(path, contents)
            .with_context(|| format!("cannot write {}", path.display()))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn private_write_is_atomic_and_leaves_no_temp_files() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("state.json");

        write_private_file(&path, b"first").expect("write");
        write_private_file(&path, b"second").expect("rewrite");

        assert_eq!(std::fs::read(&path).expect("read"), b"second");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name())
            .filter(|name| name.to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn private_write_sets_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("state.json");
        write_private_file(&path, b"secret").expect("write");

        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}
