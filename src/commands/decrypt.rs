//! `fish decrypt` — decrypt a message and check its signature.

use anyhow::Result;

use crate::cli::DecryptArgs;
use crate::clipboard;
use crate::config::Config;
use crate::crypto::{decrypt, format_fingerprint, resolve_passphrase, Decrypted, Identity};
use crate::error::Error;

use super::common::{self, Deposit};

pub fn run(args: DecryptArgs) -> Result<()> {
    let input = common::read_ciphertext_input(args.text.clone())?;
    let scanned = common::scan_envelopes(&input);

    if scanned.singles.len() > 1 {
        return Err(Error::AmbiguousCiphertext.into());
    }

    let ciphertext = if let Some(ciphertext) = scanned.singles.first() {
        ciphertext.clone()
    } else if !scanned.parts.is_empty() {
        match common::deposit_parts(&scanned.parts)? {
            Deposit::Complete(ciphertext) => ciphertext,
            Deposit::Stored { index, have, total } => {
                eprintln!("stored part {index}/{total} (have {have}/{total})");
                return Ok(());
            }
        }
    } else {
        return Err(Error::NoCiphertext.into());
    };

    let config = Config::load()?;
    let identity = Identity::load()?;
    let passphrase = resolve_passphrase("Passphrase: ", false)?;
    let decrypted = decrypt(&ciphertext, &identity, &passphrase)?;

    if !args.no_verify {
        check_signature(&decrypted, &config, args.allow_unknown_signer)?;
    }

    deliver(&decrypted.text, &config, &args)
}

/// Enforces the signature policy configured for the local device.
fn check_signature(
    decrypted: &Decrypted,
    config: &Config,
    allow_unknown_signer: bool,
) -> Result<()> {
    match &decrypted.signer {
        None => {
            if config.security.require_known_signer {
                Err(Error::UnsignedMessageRejected.into())
            } else {
                eprintln!("warning: message is not signed");
                Ok(())
            }
        }
        Some(signer) if decrypted.verified => {
            if !signer.trusted {
                eprintln!(
                    "warning: message signed by untrusted contact '{}'",
                    signer.contact_name.as_deref().unwrap_or("unknown")
                );
            }
            Ok(())
        }
        Some(signer) => {
            let fingerprint = format_fingerprint(&signer.fingerprint);
            if allow_unknown_signer {
                eprintln!("warning: message signed by unknown key ({fingerprint})");
                Ok(())
            } else {
                Err(Error::UnknownSigner { fingerprint }.into())
            }
        }
    }
}

/// Prints the plaintext or copies it to the clipboard (with auto-clear).
fn deliver(text: &str, config: &Config, args: &DecryptArgs) -> Result<()> {
    let copy = !args.print && !args.no_copy && config.clipboard.copy_after_decrypt;
    if !copy || text.is_empty() {
        println!("{text}");
        return Ok(());
    }

    match clipboard::detect() {
        Ok(clipboard) => match clipboard.set(text) {
            Ok(()) => {
                eprintln!(
                    "Decrypted {} characters and copied to clipboard.",
                    text.chars().count()
                );
                let secs = config.clipboard.clear_after_secs;
                if secs > 0 {
                    match common::spawn_clear(&common::sha256_hex(text.as_bytes()), secs) {
                        Ok(()) => eprintln!("Clipboard will be cleared in {secs}s."),
                        Err(err) => {
                            eprintln!("warning: cannot schedule clipboard clearing: {err:#}")
                        }
                    }
                }
                Ok(())
            }
            Err(err) => {
                eprintln!("warning: cannot copy to the clipboard: {err:#}");
                println!("{text}");
                Ok(())
            }
        },
        Err(err) => {
            eprintln!("warning: clipboard is not available: {err:#}");
            println!("{text}");
            Ok(())
        }
    }
}
