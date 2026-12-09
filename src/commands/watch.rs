//! `fish watch` — poll the clipboard and decrypt incoming messages.
//!
//! The loop remembers the hash of the last processed clipboard content in
//! `seen.json`, so a message is decrypted once and our own plaintext output is
//! never fed back into the parser.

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

    loop {
        if let Err(err) = poll_once(
            clipboard.as_ref(),
            &identity,
            &passphrase,
            &config,
            &mut seen,
        ) {
            eprintln!("warning: {err:#}");
        }

        if args.once {
            return Ok(());
        }
        std::thread::sleep(interval);
    }
}

fn poll_once(
    clipboard: &dyn Clipboard,
    identity: &Identity,
    passphrase: &Password,
    config: &Config,
    seen: &mut Seen,
) -> Result<()> {
    let text = clipboard.get()?;
    if text.is_empty() {
        return Ok(());
    }

    let hash = common::sha256_hex(text.as_bytes());
    if seen.last_hash == hash {
        return Ok(());
    }

    let Scanned { singles, parts } = common::scan_envelopes(&text);
    let ciphertext = if let Some(single) = singles.into_iter().next() {
        Some(single)
    } else if !parts.is_empty() {
        match common::deposit_parts(&parts)? {
            Deposit::Complete(ciphertext) => Some(ciphertext),
            Deposit::Stored { index, have, total } => {
                eprintln!("stored part {index}/{total} (have {have}/{total})");
                None
            }
        }
    } else {
        None
    };

    let Some(ciphertext) = ciphertext else {
        // Nothing decryptable (plain text, a pending part or unrelated
        // content): remember the hash so the same clipboard is skipped.
        seen.last_hash = hash;
        common::save_seen(seen)?;
        return Ok(());
    };

    let decrypted = decrypt_message(&ciphertext, identity, passphrase)?;
    report_signature(&decrypted);
    println!("{}", decrypted.text);

    let processed_hash = if config.clipboard.copy_after_decrypt && !decrypted.text.is_empty() {
        match clipboard.set(&decrypted.text) {
            Ok(()) => {
                let plaintext_hash = common::sha256_hex(decrypted.text.as_bytes());
                let secs = config.clipboard.clear_after_secs;
                if secs > 0 {
                    if let Err(err) = common::spawn_clear(&plaintext_hash, secs) {
                        eprintln!("warning: cannot schedule clipboard clearing: {err:#}");
                    }
                }
                plaintext_hash
            }
            Err(err) => {
                eprintln!("warning: cannot copy to the clipboard: {err:#}");
                hash.clone()
            }
        }
    } else {
        hash.clone()
    };

    seen.last_hash = processed_hash;
    common::save_seen(seen)?;
    Ok(())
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
