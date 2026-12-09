//! `fish encrypt` — encrypt a message for a contact.

use anyhow::Result;

use crate::cli::EncryptArgs;
use crate::config::{Config, SplitMode};
use crate::crypto::{
    encrypt_auto, encrypt_forced, resolve_passphrase, Contacts, EncryptPolicy, Envelope, Identity,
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

    let policy = EncryptPolicy {
        sign,
        max_chars,
        allow_split,
    };
    let outcome = if force_split {
        encrypt_forced(&text, &recipient, signer, &policy)?
    } else {
        encrypt_auto(&text, &recipient, signer, &policy)?
    };

    let envelope = outcome.envelope;
    let tokens: Vec<String> = envelope
        .tokens()
        .iter()
        .map(|token| token.to_string())
        .collect();
    for token in &tokens {
        println!("{token}");
    }

    print_summary(&text, &envelope, outcome.signed, sign, max_chars);

    // A multi-part output always populates the queue, even with `--no-copy`:
    // the user may fetch the remaining parts with `fish next` later.
    if let Envelope::Multi { id, .. } = &envelope {
        common::save_outbox(&Outbox::new(id.clone(), tokens.clone()))?;
    }

    if config.clipboard.copy_after_encrypt && !args.no_copy {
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
