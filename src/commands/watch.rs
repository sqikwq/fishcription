//! `fish watch` — poll the clipboard and decrypt incoming messages.
//!
//! The loop remembers the hash of the last processed clipboard content in
//! `seen.json`, so a message is decrypted once and our own plaintext output is
//! never fed back into the parser. Failed processing is remembered too, so a
//! broken copy is reported once instead of on every interval.

use std::process::Child;
use std::time::Duration;

use anyhow::Result;
use pgp::types::Password;

use crate::cli::WatchArgs;
use crate::clipboard::{self, Clipboard};
use crate::config::Config;
use crate::crypto::{
    decrypt as decrypt_message, format_fingerprint, resolve_passphrase, Decrypted, Identity,
};
use crate::error::Error;

use super::common::{self, Deposit, Scanned, Seen};

pub fn run(args: WatchArgs) -> Result<()> {
    let config = Config::load()?;
    let identity = Identity::load()?;
    let clipboard = clipboard::detect().map_err(|err| Error::NoClipboard(format!("{err:#}")))?;
    let passphrase = resolve_passphrase("Passphrase: ", false)?;
    let interval = Duration::from_millis(args.interval_ms.max(1));
    let mut seen = common::load_seen()?;
    let mut helpers: Vec<Child> = Vec::new();

    loop {
        reap_helpers(&mut helpers);

        if let Err(err) = poll_once(
            clipboard.as_ref(),
            &identity,
            &passphrase,
            &config,
            &mut seen,
            &mut helpers,
        ) {
            eprintln!("warning: {err:#}");
        }

        if args.once {
            return Ok(());
        }
        std::thread::sleep(interval);
    }
}

/// Drops clipboard-clear helpers that have already exited.
fn reap_helpers(helpers: &mut Vec<Child>) {
    helpers.retain_mut(|child| !matches!(child.try_wait(), Ok(Some(_))));
}

fn poll_once(
    clipboard: &dyn Clipboard,
    identity: &Identity,
    passphrase: &Password,
    config: &Config,
    seen: &mut Seen,
    helpers: &mut Vec<Child>,
) -> Result<()> {
    let text = clipboard.get()?;
    if text.is_empty() {
        return Ok(());
    }

    let hash = common::sha256_hex(text.as_bytes());
    if seen.last_hash == hash {
        return Ok(());
    }

    // Whether processing succeeds or fails, remember the clipboard content so
    // the same broken copy is not retried on every interval. Clipboard read
    // errors above intentionally do not update the hash.
    let processed = match process(&text, clipboard, identity, passphrase, config, helpers) {
        Ok(processed) => processed,
        Err(err) => {
            seen.last_hash = hash;
            let _ = common::save_seen(seen);
            return Err(err);
        }
    };

    seen.last_hash = processed;
    common::save_seen(seen)?;
    Ok(())
}

fn process(
    text: &str,
    clipboard: &dyn Clipboard,
    identity: &Identity,
    passphrase: &Password,
    config: &Config,
    helpers: &mut Vec<Child>,
) -> Result<String> {
    let Scanned { singles, parts } = common::scan_envelopes(text);
    let (ciphertext, from_inbox) = if let Some(single) = singles.into_iter().next() {
        (single, false)
    } else if !parts.is_empty() {
        match common::deposit_parts(&parts)? {
            Deposit::Complete(ciphertext) => (ciphertext, true),
            Deposit::Stored { index, have, total } => {
                eprintln!("stored part {index}/{total} (have {have}/{total})");
                return Ok(common::sha256_hex(text.as_bytes()));
            }
        }
    } else {
        return Ok(common::sha256_hex(text.as_bytes()));
    };

    let decrypted = decrypt_message(&ciphertext, identity, passphrase)?;

    if from_inbox {
        common::clear_inbox()?;
    }

    if decrypted.signature_invalid {
        // Never show or copy a message whose signature on a known key failed.
        eprintln!("warning: invalid signature: the message may have been modified");
        return Ok(common::sha256_hex(text.as_bytes()));
    }

    report_signature(&decrypted);
    print!("{}", decrypted.text);

    if config.clipboard.copy_after_decrypt && !decrypted.text.is_empty() {
        match clipboard.set(&decrypted.text) {
            Ok(()) => {
                let plaintext_hash = common::sha256_hex(decrypted.text.as_bytes());
                let secs = config.clipboard.clear_after_secs;
                if secs > 0 {
                    match common::spawn_clear(&plaintext_hash, secs) {
                        Ok(child) => helpers.push(child),
                        Err(err) => {
                            eprintln!("warning: cannot schedule clipboard clearing: {err:#}")
                        }
                    }
                }
                Ok(plaintext_hash)
            }
            Err(err) => {
                eprintln!("warning: cannot copy to the clipboard: {err:#}");
                Ok(common::sha256_hex(text.as_bytes()))
            }
        }
    } else {
        Ok(common::sha256_hex(text.as_bytes()))
    }
}

/// Reports signature findings without rejecting the message: `watch` has no
/// policy flags, so it informs and keeps going.
fn report_signature(decrypted: &Decrypted) {
    match &decrypted.signer {
        None => eprintln!("warning: message is not signed"),
        Some(signer) if !decrypted.verified => eprintln!(
            "warning: message signed by unknown key ({})",
            format_fingerprint(&signer.fingerprint)
        ),
        Some(signer) if !signer.trusted => eprintln!(
            "warning: message signed by untrusted contact '{}'",
            signer.contact_name.as_deref().unwrap_or("unknown")
        ),
        Some(_) => {}
    }
}
