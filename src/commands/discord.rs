//! `fish discord` — bot identity, token management and REST-based DM polling.

use std::cmp::Ordering;
use std::fs::File;
use std::io::{IsTerminal, Read};
use std::process::Child;
use std::time::Duration;

use anyhow::{Context, Result};
use fs2::FileExt;
use pgp::types::Password;

use crate::cli::{DiscordTokenSetArgs, DiscordWatchArgs};
use crate::clipboard;
use crate::config::Config;
use crate::crypto::{decrypt, format_fingerprint, resolve_passphrase, Decrypted, Identity};
use crate::discord::{self, DiscordApi, HttpDiscord, Message};
use crate::paths;

use super::common::{self, Collected, DiscordCursor};

pub fn whoami() -> Result<()> {
    let config = Config::load()?;
    let token = discord::resolve_token()?;
    let api = HttpDiscord::from_config(token, &config);
    let user = api.get_me()?;

    println!("id: {}", user.id);
    println!("username: {}", user.username);
    if let Some(global_name) = user.global_name.as_deref() {
        println!("global_name: {global_name}");
    }

    Ok(())
}

pub fn token_set(args: DiscordTokenSetArgs) -> Result<()> {
    let token = match args.token {
        Some(token) => token,
        None => read_token_from_stdin()?,
    };

    discord::store_token(&token)?;
    println!(
        "Stored the Discord bot token in {}",
        discord::token_path()?.display()
    );
    Ok(())
}

pub fn token_clear() -> Result<()> {
    if discord::clear_token()? {
        println!("Removed the stored Discord bot token.");
    } else {
        println!("No stored Discord bot token to remove.");
    }
    Ok(())
}

/// Reads the token from stdin, hiding the input before when it is a terminal.
fn read_token_from_stdin() -> Result<String> {
    if std::io::stdin().is_terminal() {
        rpassword::prompt_password("Discord bot token: ").context("cannot read the Discord token")
    } else {
        let mut buffer = String::new();
        std::io::stdin()
            .read_to_string(&mut buffer)
            .context("cannot read the Discord token from stdin")?;
        Ok(buffer)
    }
}

/// Polls DM channels for ciphertext and delivers decrypted messages.
pub fn watch(args: DiscordWatchArgs) -> Result<()> {
    let _lock = WatchLock::acquire()?;

    let config = Config::load()?;
    let identity = Identity::load()?;
    let token = discord::resolve_token()?;
    let api = HttpDiscord::from_config(token, &config);
    let me = api.get_me()?;
    let passphrase = resolve_passphrase("Passphrase: ", false)?;

    let interval = Duration::from_secs(
        args.interval
            .unwrap_or(config.discord.poll_interval_secs)
            .max(1),
    );

    let mut helpers: Vec<Child> = Vec::new();
    let mut watcher = Watcher {
        api: &api,
        bot_id: &me.id,
        identity: &identity,
        passphrase: &passphrase,
        config: &config,
        print: args.print,
        backfill: args.backfill,
        helpers: &mut helpers,
    };

    loop {
        watcher.reap_helpers();

        let mut cursor = common::load_discord_cursor()?;
        if let Err(err) = watcher.poll(&mut cursor) {
            eprintln!("warning: {err:#}");
        }

        if args.once {
            return Ok(());
        }
        std::thread::sleep(interval);
    }
}

struct Watcher<'a> {
    api: &'a dyn DiscordApi,
    bot_id: &'a str,
    identity: &'a Identity,
    passphrase: &'a Password,
    config: &'a Config,
    print: bool,
    backfill: bool,
    helpers: &'a mut Vec<Child>,
}

impl Watcher<'_> {
    fn reap_helpers(&mut self) {
        self.helpers
            .retain_mut(|child| !matches!(child.try_wait(), Ok(Some(_))));
    }

    fn poll(&mut self, cursor: &mut DiscordCursor) -> Result<()> {
        let channels = self.api.dm_channels()?;
        for channel in channels {
            self.poll_channel(&channel.id, cursor)?;
        }
        Ok(())
    }

    fn poll_channel(&mut self, channel_id: &str, cursor: &mut DiscordCursor) -> Result<()> {
        if cursor.last_seen(channel_id).is_none() && !self.backfill {
            // Seed the cursor with the newest message without processing it, so
            // old history does not land in the clipboard on the first run.
            let mut latest = self.api.messages_after(channel_id, None, 1)?;
            latest.sort_by(|left, right| snowflake_order(&left.id, &right.id));
            if let Some(message) = latest.last() {
                cursor.observe(channel_id, &message.id);
                common::save_discord_cursor(cursor)?;
                eprintln!(
                    "seeded {channel_id} at {} (use --backfill to process history)",
                    message.id
                );
            }
            return Ok(());
        }

        let mut after = cursor.last_seen(channel_id).map(str::to_string);

        loop {
            let mut batch = self.api.messages_after(channel_id, after.as_deref(), 50)?;
            if batch.is_empty() {
                return Ok(());
            }

            batch.sort_by(|left, right| snowflake_order(&left.id, &right.id));
            let count = batch.len();
            let newest = batch.last().map(|message| message.id.clone());

            let mut first_error: Option<anyhow::Error> = None;
            for message in &batch {
                let outcome = self.handle(message);
                // Advance even for bot messages, duplicates and broken input so
                // nothing is processed twice.
                cursor.observe(channel_id, &message.id);
                common::save_discord_cursor(cursor)?;
                if let Err(err) = outcome {
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }

            if let Some(err) = first_error {
                return Err(err);
            }

            let Some(newest) = newest else {
                return Ok(());
            };
            after = Some(newest);
            if count < 50 {
                return Ok(());
            }
        }
    }

    fn handle(&mut self, message: &Message) -> Result<()> {
        if message.author.id == self.bot_id {
            return Ok(());
        }

        let (ciphertext, from_inbox) = match common::collect_ciphertext(&message.content)? {
            Collected::None => return Ok(()),
            Collected::Stored { index, have, total } => {
                eprintln!("stored part {index}/{total} (have {have}/{total})");
                return Ok(());
            }
            Collected::Ciphertext { data, from_inbox } => (data, from_inbox),
        };

        let decrypted = decrypt(&ciphertext, self.identity, self.passphrase)?;
        if from_inbox {
            common::clear_inbox()?;
        }

        if !deliverable(&decrypted) {
            eprintln!(
                "warning: invalid signature in message {} from {}; plaintext discarded",
                message.id, message.author.username
            );
            return Ok(());
        }

        report_metadata(message, &decrypted);
        self.deliver(&decrypted.text)
    }

    fn deliver(&mut self, text: &str) -> Result<()> {
        if self.config.clipboard.copy_after_decrypt && !text.is_empty() {
            match clipboard::detect() {
                Ok(clip) => match clip.set(text) {
                    Ok(()) => {
                        eprintln!(
                            "decrypted {} characters and copied to clipboard",
                            text.chars().count()
                        );
                        let secs = self.config.clipboard.clear_after_secs;
                        if secs > 0 {
                            match common::spawn_clear(&common::sha256_hex(text.as_bytes()), secs) {
                                Ok(child) => self.helpers.push(child),
                                Err(err) => {
                                    eprintln!(
                                        "warning: cannot schedule clipboard clearing: {err:#}"
                                    )
                                }
                            }
                        }
                    }
                    Err(err) => eprintln!("warning: cannot copy to the clipboard: {err:#}"),
                },
                Err(err) => eprintln!("warning: clipboard is not available: {err:#}"),
            }
        }

        if self.print {
            print!("{text}");
        }

        Ok(())
    }
}

/// A message whose signature is invalid is never shown or copied.
fn deliverable(decrypted: &Decrypted) -> bool {
    !decrypted.signature_invalid
}

fn report_metadata(message: &Message, decrypted: &Decrypted) {
    let signature = match &decrypted.signer {
        None => "unsigned".to_string(),
        Some(signer) => format!(
            "signed by {} ({}, verified={}, trusted={})",
            signer.contact_name.as_deref().unwrap_or("unknown"),
            format_fingerprint(&signer.fingerprint),
            decrypted.verified,
            signer.trusted
        ),
    };
    eprintln!(
        "message {} from {} in channel {}: {}",
        message.id, message.author.username, message.channel_id, signature
    );
}

fn snowflake_order(left: &str, right: &str) -> Ordering {
    match (left.parse::<u64>(), right.parse::<u64>()) {
        (Ok(left), Ok(right)) => left.cmp(&right),
        _ => left.cmp(right),
    }
}

/// Advisory lock ensuring a single `fish discord watch` per state directory.
struct WatchLock {
    file: File,
}

impl WatchLock {
    fn acquire() -> Result<Self> {
        let dir = paths::state_dir()?;
        paths::ensure_dir(&dir)?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(dir.join(".discord-watch.lock"))
            .with_context(|| format!("cannot open the watch lock in {}", dir.display()))?;
        file.try_lock_exclusive()
            .context("another `fish discord watch` is already running")?;
        Ok(Self { file })
    }
}

impl Drop for WatchLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SignerInfo;

    fn decrypted(signature_invalid: bool) -> Decrypted {
        Decrypted {
            text: "secret".to_string(),
            signer: Some(SignerInfo {
                fingerprint: "abcd".to_string(),
                contact_name: Some("Alice".to_string()),
                trusted: true,
            }),
            verified: true,
            signature_invalid,
        }
    }

    #[test]
    fn invalid_signatures_are_never_delivered() {
        assert!(!deliverable(&decrypted(true)));
        assert!(deliverable(&decrypted(false)));
    }

    #[test]
    fn snowflake_order_is_numeric() {
        assert_eq!(snowflake_order("9", "10"), Ordering::Less);
        assert_eq!(snowflake_order("10", "9"), Ordering::Greater);
        assert_eq!(snowflake_order("10", "10"), Ordering::Equal);
    }
}
