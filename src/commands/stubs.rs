//! Stubs for commands that arrive in later phases.

use crate::error::Error;

/// Builds the error returned by every not-yet-implemented command.
pub fn not_implemented(command: &'static str) -> anyhow::Error {
    Error::NotImplemented(command).into()
}
