//! `fish send` — encrypt a message and deliver it to a contact over Discord.
//!
//! Only the `fish1`/`fish1m` wire tokens ever reach Discord. When the bot cannot
//! open or use a DM channel the command falls back to the M0 flow (print the
//! tokens, copy the first part and queue the rest in the outbox) unless
//! `--strict` was given.

use std::time::Duration;

use anyhow::Result;

use crate::cli::{EncryptArgs, SendArgs};
use crate::config::Config;
use crate::crypto::{Contacts, Envelope};
use crate::discord::{self, DiscordApi, HttpDiscord};
use crate::error::Error;

use super::common::{self, Outbox};
use super::encrypt::{self, Prepared};

pub fn run(args: SendArgs) -> Result<()> {
    let name = args.recipient.strip_prefix('@').unwrap_or(&args.recipient);
    let contacts = Contacts::load()?;
    let contact = common::resolve_recipient(Some(name), &contacts)?;
    let Some(discord_id) = contact.discord_id.clone() else {
        return Err(Error::MissingDiscordId(contact.name).into());
    };

    let text = common::read_message_text(args.text.clone())?;
    if text.is_empty() {
        return Err(Error::EmptyMessage.into());
    }

    // Resolve the token before the expensive encryption so a missing token is
    // reported immediately.
    let config = Config::load()?;
    let token = discord::resolve_token()?;
    let api = HttpDiscord::from_config(token, &config);

    let encrypt_args = EncryptArgs {
        text: Some(text.clone()),
        to: Some(contact.name.clone()),
        no_sign: args.no_sign,
        sign: args.sign,
        no_copy: args.no_copy,
        no_split: args.no_split,
        max: args.max,
    };
    let prepared = encrypt::prepare(&text, &encrypt_args)?;

    let channel_id = match api.open_dm(&discord_id) {
        Ok(channel) => channel.id,
        Err(err) => return handle_failure(err, &prepared, 0, &args),
    };

    for (index, part) in prepared.tokens.iter().enumerate() {
        match api.send_message(&channel_id, part) {
            Ok(message) => println!(
                "part {}/{} message_id={} channel_id={}",
                index + 1,
                prepared.tokens.len(),
                message.id,
                channel_id
            ),
            Err(err) => return handle_failure(err, &prepared, index, &args),
        }

        if index + 1 < prepared.tokens.len() {
            std::thread::sleep(Duration::from_millis(prepared.config.discord.send_delay_ms));
        }
    }

    eprintln!(
        "sent {} part(s) to {}",
        prepared.tokens.len(),
        prepared.contact.name
    );
    Ok(())
}

/// Whether an API error means the bot cannot use this DM channel at all.
fn is_fallback_error(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<Error>(),
        Some(Error::DiscordApi {
            code: Some(50278 | 50007),
            ..
        })
    )
}

fn handle_failure(
    error: anyhow::Error,
    prepared: &Prepared,
    sent: usize,
    args: &SendArgs,
) -> Result<()> {
    if args.strict || !is_fallback_error(&error) {
        return Err(error);
    }

    eprintln!("warning: Discord refused the DM ({error:#}); falling back to the clipboard");
    fallback(prepared, sent, args.no_copy)?;
    Ok(())
}

/// M0 fallback: print the unsent tokens, copy the first one and queue the rest.
fn fallback(prepared: &Prepared, start: usize, no_copy: bool) -> Result<()> {
    let remaining = &prepared.tokens[start..];
    let Some(first) = remaining.first() else {
        return Ok(());
    };

    for token in remaining {
        println!("{token}");
    }

    if prepared.config.clipboard.copy_after_encrypt && !no_copy {
        common::copy_or_warn(first);
    }

    if let Envelope::Multi { id, .. } = &prepared.envelope {
        let next = start + 2;
        if next <= prepared.tokens.len() {
            common::save_outbox(&Outbox {
                id: id.clone(),
                total: prepared.tokens.len(),
                parts: prepared.tokens.clone(),
                next,
            })?;
        }
    }

    eprintln!(
        "message not sent over Discord; paste the tokens manually or run `fish next` for the remaining parts"
    );
    Ok(())
}
