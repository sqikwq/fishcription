//! `fish encrypt` — encrypt a message for a contact.

use anyhow::Result;

use crate::cli::EncryptArgs;
use crate::config::{Config, SplitMode};
use crate::crypto::{
    encrypt_auto, encrypt_raw, resolve_passphrase, Contacts, EncryptPolicy, Envelope, Identity,
};
use crate::error::Error;

use super::common::{self, Outbox};

pub fn run(args: EncryptArgs) -> Result<()> {
    let text = common::read_message_text(args.text.clone())?;
    if text.is_empty() {
        return Err(Error::EmptyMessage.into());
    }

    let config = Config::load()?;
    let identity = Identity::load()?;
    let contacts = Contacts::load()?;
    let contact = common::resolve_recipient(args.to.as_deref(), &contacts)?;
    let recipient = contact.parse_key()?;

    let sign = common::sign_requested(args.no_sign, args.sign, &config);
    let max_chars = common::resolve_max_chars(args.max, &config)?;
    let allow_split = config.split.mode != SplitMode::Never && !args.no_split;
    // An explicit `--no-split` wins over `split.mode = "always"`; the flag is
    // the more direct instruction.
    let force_split = config.split.mode == SplitMode::Always && !args.no_split;

    let passphrase = if sign {
        Some(resolve_passphrase("Passphrase: ", false)?)
    } else {
        None
    };
    let signer = passphrase
        .as_ref()
        .map(|passphrase| (identity.secret_key(), passphrase));

    let (envelope, signed) = if force_split {
        let ciphertext = encrypt_raw(&text, &recipient, signer)?;
        (Envelope::forced_split(&ciphertext, max_chars)?, sign)
    } else {
        let policy = EncryptPolicy {
            sign,
            max_chars,
            allow_split,
        };
        let outcome = encrypt_auto(&text, &recipient, signer, &policy)?;
        (outcome.envelope, outcome.signed)
    };

    let tokens: Vec<String> = envelope
        .tokens()
        .iter()
        .map(|token| token.to_string())
        .collect();
    for token in &tokens {
        println!("{token}");
    }

    print_summary(&text, &envelope, signed, sign, max_chars);

    if config.clipboard.copy_after_encrypt && !args.no_copy {
        if let Envelope::Multi { id, .. } = &envelope {
            // A new message replaces whatever was still queued: the queue only
            // ever tracks the latest multi-part output.
            common::save_outbox(&Outbox::new(id.clone(), tokens.clone()))?;
        }

        if let Some(first) = tokens.first() {
            let copied = common::copy_or_warn(first);
            if copied && envelope.is_split() {
                eprintln!(
                    "Part 1/{} copied to clipboard. Run `fish next` for the next part.",
                    tokens.len()
                );
            }
        }
    }

    Ok(())
}

fn print_summary(
    text: &str,
    envelope: &Envelope,
    signed: bool,
    sign_requested: bool,
    max_chars: usize,
) {
    let chars = text.chars().count();
    let status = if signed {
        "signed"
    } else if sign_requested {
        "unsigned; signature dropped to fit"
    } else {
        "unsigned"
    };

    if envelope.is_split() {
        eprintln!(
            "Encrypted {chars} characters -> {} parts, each <= {max_chars} ({status})",
            envelope.part_count()
        );
    } else {
        eprintln!("Encrypted {chars} characters -> 1 part ({status})");
    }
}
