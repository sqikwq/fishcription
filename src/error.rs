//! Error types shared across the CLI.

use anyhow::Error as AnyhowError;

/// Domain errors that need a stable identity (e.g. for exit codes).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unknown configuration key `{0}`")]
    UnknownConfigKey(String),

    #[error("`{0}` is a section, not a single value; specify a nested key")]
    ConfigKeyIsSection(String),

    #[error("invalid value for configuration key `{key}`: {reason}")]
    InvalidConfigValue { key: String, reason: String },

    #[error("cannot parse configuration file: {0}")]
    InvalidConfigFile(String),

    #[error("clipboard is not available: {0}")]
    ClipboardUnavailable(String),

    #[error("`{0}` is not implemented yet")]
    NotImplemented(&'static str),
}

/// Maps an error to the process exit code used by the binary.
///
/// Everything user-facing exits with `1`, except commands that are declared but
/// not implemented yet (phase 2/3), which exit with `2` so scripts can tell the
/// difference from a real failure.
pub fn exit_code(error: &AnyhowError) -> u8 {
    match error.downcast_ref::<Error>() {
        Some(Error::NotImplemented(_)) => 2,
        _ => 1,
    }
}
