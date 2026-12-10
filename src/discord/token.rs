//! Bot token storage and validation.
//!
//! The token is read from `FISH_DISCORD_TOKEN` first and then from
//! `discord.token` inside the configuration directory (written with mode
//! `0600`). Error messages never include the token itself.

use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::error::Error;
use crate::paths;

/// Environment variable that overrides the stored token.
pub const TOKEN_ENV: &str = "FISH_DISCORD_TOKEN";
/// File holding the token inside the configuration directory.
pub const TOKEN_FILE_NAME: &str = "discord.token";

const MIN_TOKEN_LEN: usize = 50;

/// Path of the token file.
pub fn token_path() -> Result<PathBuf> {
    Ok(paths::config_dir()?.join(TOKEN_FILE_NAME))
}

/// Resolves the bot token: environment first, then the token file.
pub fn resolve_token() -> Result<String> {
    if let Ok(value) = std::env::var(TOKEN_ENV) {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            validate_token(trimmed)?;
            return Ok(trimmed.to_string());
        }
    }

    let path = token_path()?;
    match fs::read_to_string(&path) {
        Ok(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Err(Error::DiscordMissingToken.into());
            }
            validate_token(trimmed)?;
            Ok(trimmed.to_string())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err(Error::DiscordMissingToken.into())
        }
        Err(err) => {
            Err(err).with_context(|| format!("cannot read the Discord token {}", path.display()))
        }
    }
}

/// Validates and stores a token in the private token file.
pub fn store_token(token: &str) -> Result<()> {
    let trimmed = token.trim();
    validate_token(trimmed)?;
    let path = token_path()?;
    paths::write_private_file(&path, trimmed.as_bytes())
}

/// Removes the token file. Returns whether a file was actually removed.
///
/// The environment variable is intentionally left untouched.
pub fn clear_token() -> Result<bool> {
    let path = token_path()?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("cannot remove {}", path.display())),
    }
}

/// Checks the shape of a Discord bot token without revealing it.
///
/// A bot token has three segments separated by `.`; every segment is non-empty
/// base64url text and the whole token is at least 50 characters long.
pub fn validate_token(token: &str) -> Result<()> {
    let segments: Vec<&str> = token.split('.').collect();
    let valid = token.len() >= MIN_TOKEN_LEN
        && segments.len() == 3
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        });
    if valid {
        Ok(())
    } else {
        Err(Error::DiscordInvalidToken.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str =
        "MTAxMDEwMTAxMDEwMTAxMDEwMTAx.MTAxMDEw.MTAxMDEwMTAxMDEwMTAxMDEwMTAxMDEwMTAxMDE";

    #[test]
    fn accepts_three_base64url_segments() {
        validate_token(VALID).expect("valid token");
    }

    #[test]
    fn rejects_malformed_tokens() {
        for invalid in [
            "",
            "short.token.value",
            "onlyonesegmentwithoutdotsbutlongenoughforlengthcheck1234567890",
            "a.b.c.d",
            "..",
            "MTAxMDEwMTAxMDEwMTAxMDEwMTAx.MTAxMDEw.MTAxMDEwMTAxMDEwMTAxMDEwMTAxMDEwMTAx+",
            "MTAxMDEwMTAxMDEwMTAxMDEwMTAx..MTAxMDEwMTAxMDEwMTAxMDEwMTAxMDEwMTAxMDE",
        ] {
            let error = validate_token(invalid).expect_err("invalid token");
            assert!(matches!(
                error.downcast_ref::<Error>(),
                Some(Error::DiscordInvalidToken)
            ));
        }
    }

    #[test]
    fn invalid_token_error_does_not_echo_the_token() {
        let secret = "sensitive-value";
        let error = validate_token(secret).expect_err("invalid token");
        let message = error.to_string();
        assert!(!message.contains(secret));
    }
}
