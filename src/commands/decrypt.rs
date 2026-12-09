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

    // A pasted message must be unambiguous: several single messages, or a mix of
    // a single message and split parts, cannot be decrypted in one go.
    if scanned.singles.len() > 1 || (!scanned.singles.is_empty() && !scanned.parts.is_empty()) {
        return Err(Error::AmbiguousCiphertext.into());
    }

    let (ciphertext, from_inbox) = if let Some(ciphertext) = scanned.singles.first() {
        (ciphertext.clone(), false)
    } else if !scanned.parts.is_empty() {
        match common::deposit_parts(&scanned.parts)? {
            Deposit::Complete(ciphertext) => (ciphertext, true),
            Deposit::Stored { index, have, total } => {
                eprintln!("stored part {index}/{total} (have {have}/{total})");
                return Ok(());
            }
        }
    } else if input.trim().is_empty() {
        return Err(Error::NoCiphertext.into());
    } else {
        return Err(Error::NoEnvelope.into());
    };

    let config = Config::load()?;
    let identity = Identity::load()?;
    let passphrase = resolve_passphrase("Passphrase: ", false)?;

    let decrypted = match decrypt(&ciphertext, &identity, &passphrase) {
        Ok(decrypted) => decrypted,
        Err(err) => {
            if from_inbox {
                eprintln!("the collected parts are kept; fix the input and retry");
            }
            return Err(err);
        }
    };

    // Reassembly succeeded, so the pending inbox entry can be removed even if
    // the signature policy rejects the message afterwards.
    if from_inbox {
        common::clear_inbox()?;
    }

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
    // Tampering is never acceptable: `--allow-unknown-signer` only relaxes the
    // "key not in the contact list" case.
    if decrypted.signature_invalid {
        return Err(Error::InvalidSignature.into());
    }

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

/// Prints the plaintext and/or copies it to the clipboard (with auto-clear).
///
/// `--print` only forces stdout; it does not disable copying. When copying is
/// enabled and succeeds the plaintext does not have to appear on stdout, but it
/// still does when `--print` was given.
fn deliver(text: &str, config: &Config, args: &DecryptArgs) -> Result<()> {
    let copy = !args.no_copy && config.clipboard.copy_after_decrypt && !text.is_empty();
    let mut copied = false;

    if copy {
        match clipboard::detect() {
            Ok(clipboard) => match clipboard.set(text) {
                Ok(()) => {
                    copied = true;
                    eprintln!(
                        "Decrypted {} characters and copied to clipboard.",
                        text.chars().count()
                    );
                    let secs = config.clipboard.clear_after_secs;
                    if secs > 0 {
                        match common::spawn_clear(&common::sha256_hex(text.as_bytes()), secs) {
                            Ok(_) => eprintln!("Clipboard will be cleared in {secs}s."),
                            Err(err) => {
                                eprintln!("warning: cannot schedule clipboard clearing: {err:#}")
                            }
                        }
                    }
                }
                Err(err) => eprintln!("warning: cannot copy to the clipboard: {err:#}"),
            },
            Err(err) => eprintln!("warning: clipboard is not available: {err:#}"),
        }
    }

    if args.print || !copied {
        // Exact bytes: no added newline, so `fish decrypt --print TOKEN | cmp`
        // round-trips the original message.
        print!("{text}");
    }

    Ok(())
}
