//! `fish init` — create the local identity.

use std::env;

use anyhow::Result;

use crate::cli::InitArgs;
use crate::config::Config;
use crate::crypto::{resolve_passphrase, Identity};
use crate::error::Error;
use crate::paths;

pub fn run(args: InitArgs) -> Result<()> {
    if Identity::exists() && !args.force {
        return Err(Error::IdentityExists.into());
    }

    let mut config = Config::load()?;
    let name = resolve_name(args.name, &config);
    let passphrase = resolve_passphrase("Passphrase for the new key: ", true)?;

    let identity = Identity::generate(&name, &passphrase)?;
    identity.save()?;

    config.identity.name = name.clone();
    config.save()?;

    println!("Identity created for {name}");
    println!("Fingerprint: {}", identity.public_fingerprint());
    println!("Secret key:  {}", paths::identity_secret_file()?.display());
    println!("Public key:  {}", paths::identity_public_file()?.display());
    println!();
    println!("Keep the passphrase safe: it cannot be recovered if you forget it.");
    println!("Share the public key with `fish key export --public`.");

    Ok(())
}

fn resolve_name(cli_name: Option<String>, config: &Config) -> String {
    match cli_name {
        Some(name) if !name.trim().is_empty() => name,
        _ if !config.identity.name.trim().is_empty() => config.identity.name.clone(),
        _ => system_user_name().unwrap_or_else(|| "fish".to_string()),
    }
}

fn system_user_name() -> Option<String> {
    ["USER", "USERNAME"]
        .iter()
        .find_map(|key| env::var(key).ok().filter(|value| !value.trim().is_empty()))
}
