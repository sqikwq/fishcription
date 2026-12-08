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

/// Ensures a directory exists, creating it (and parents) when missing.
pub fn ensure_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)
        .with_context(|| format!("cannot create directory {}", path.display()))
}

/// Writes a file that must stay private to the current user (keys, contacts).
///
/// On Unix the file is created with mode `0600` and an existing file has its
/// permissions tightened as well, so a pre-existing world-readable file cannot
/// keep leaking its contents.
pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir(parent)?;
        }
    }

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
