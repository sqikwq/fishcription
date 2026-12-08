//! Passphrase collection.
//!
//! The passphrase is read from `FISH_PASSPHRASE` when set (including an empty
//! value, which is useful for tests and non-interactive setups), otherwise it
//! is prompted on the terminal. Passphrases are never logged: the only value
//! that leaves this module is a [`Password`] whose `Debug` representation is
//! redacted by rPGP.

use std::env;

use anyhow::{Context, Result};
use pgp::types::Password;

use crate::error::Error;

/// Resolves the passphrase used to protect or unlock key material.
///
/// `prompt` is shown on the terminal; when `confirm` is true the user has to
/// type the passphrase twice and both entries must match. An empty passphrase
/// is accepted, with a warning, because it is still a valid choice for local
/// keys that are protected by file permissions.
pub fn resolve_passphrase(prompt: &str, confirm: bool) -> Result<Password> {
    if let Some(value) = env::var_os("FISH_PASSPHRASE") {
        return Ok(Password::from(value.to_string_lossy().into_owned()));
    }

    let first = rpassword::prompt_password(prompt)
        .with_context(|| format!("cannot read passphrase for prompt `{prompt}`"))?;

    if confirm {
        let second = rpassword::prompt_password("Confirm passphrase: ")
            .context("cannot read passphrase confirmation")?;
        if first != second {
            return Err(Error::PassphraseMismatch.into());
        }
    }

    if first.is_empty() {
        eprintln!(
            "warning: using an empty passphrase; anyone with read access to the key file can \
             decrypt your messages"
        );
    }

    Ok(Password::from(first))
}
