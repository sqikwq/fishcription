//! `fish encrypt` — encrypt a message for a contact.
//!
//! The encryption pipeline is shared with `fish send` through [`prepare`], so
//! both commands apply exactly the same signing and splitting policy.

use anyhow::Result;

use crate::cli::EncryptArgs;
use crate::config::{Config, SplitMode};
use crate::crypto::{
    encrypt_auto, encrypt_forced, resolve_passphrase, Contact, Contacts, EncryptPolicy, Envelope,
    Identity,
};
use crate::error::Error;

use super::common::{self, Outbox};

/// Everything needed to print, copy or transmit an encrypted message.
pub struct Prepared {
    pub contact: Contact,
    pub envelope: Envelope,
    pub tokens: Vec<String>,
    pub signed: bool,
    pub sign_requested: bool,
    pub max_chars: usize,
    pub chars: usize,
    pub config: Config,
}

pub fn run(args: EncryptArgs) -> Result<()> {
    let text = common::read_message_text(args.text.clone())?;
    if text.is_empty() {
        return Err(Error::EmptyMessage.into());
    }

    let prepared = prepare(&text, &args)?;

    for token in &prepared.tokens {
        println!("{token}");
    }

    print_summary(&prepared);

    // A multi-part output always populates the queue, even with `--no-copy`:
    // the user may fetch the remaining parts with `fish next` later.
    if let Envelope::Multi { id, .. } = &prepared.envelope {
        common::save_outbox(&Outbox::new(id.clone(), prepared.tokens.clone()))?;
    }

    if prepared.config.clipboard.copy_after_encrypt && !args.no_copy {
        if let Some(first) = prepared.tokens.first() {
            let copied = common::copy_or_warn(first);
            if copied && prepared.envelope.is_split() {
                eprintln!(
                    "Part 1/{} copied to clipboard. Run `fish next` for the next part.",
                    prepared.tokens.len()
                );
            }
        }
    }

    Ok(())
}

/// Encrypts `text` using the flags from `args` without printing anything.
pub fn prepare(text: &str, args: &EncryptArgs) -> Result<Prepared> {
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
        encrypt_forced(text, &recipient, signer, &policy)?
    } else {
        encrypt_auto(text, &recipient, signer, &policy)?
    };

    let envelope = outcome.envelope;
    let tokens: Vec<String> = envelope
        .tokens()
        .iter()
        .map(|token| token.to_string())
        .collect();

    Ok(Prepared {
        contact,
        envelope,
        tokens,
        signed: outcome.signed,
        sign_requested: sign,
        max_chars,
        chars: text.chars().count(),
        config,
    })
}

fn print_summary(prepared: &Prepared) {
    let status = if prepared.signed {
        "signed"
    } else if prepared.sign_requested {
        "unsigned; signature dropped to fit"
    } else {
        "unsigned"
    };
    let max_chars = prepared.max_chars;

    if prepared.envelope.is_split() {
        eprintln!(
            "Encrypted {} characters -> {} parts, each <= {max_chars} ({status})",
            prepared.chars,
            prepared.envelope.part_count()
        );
    } else {
        eprintln!(
            "Encrypted {} characters -> 1 part ({status})",
            prepared.chars
        );
    }
}
