//! Helpers shared by the message commands: input reading, recipient selection,
//! clipboard copying with auto-clear and the JSON state queues.
//!
//! State files live in the XDG state directory and are written with mode
//! `0600` because they contain message ciphertext. Malformed state is reported
//! as [`Error::InvalidStateFile`] instead of being silently discarded.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::clipboard;
use crate::config::Config;
use crate::crypto::{parse, reassemble, Contact, Contacts, Parsed, PREFIX_MULTI};
use crate::error::Error;
use crate::paths;

/// Smallest supported `max_chars`; below this a split message is unusable.
pub const MIN_MAX_CHARS: usize = 64;

/// Reads a message: the argument when present, otherwise stdin.
///
/// When the text comes from stdin exactly one trailing newline is removed, so
/// `echo hello | fish encrypt` encrypts `hello` rather than `hello\n`.
pub fn read_message_text(text: Option<String>) -> Result<String> {
    match text {
        Some(text) => Ok(text),
        None => {
            let mut buffer = String::new();
            std::io::stdin()
                .read_to_string(&mut buffer)
                .context("cannot read the message from stdin")?;
            if buffer.ends_with('\n') {
                buffer.pop();
            }
            Ok(buffer)
        }
    }
}

/// Reads ciphertext from the argument, the clipboard or stdin (non-interactive).
pub fn read_ciphertext_input(text: Option<String>) -> Result<String> {
    if let Some(text) = text {
        return Ok(text);
    }

    if let Ok(clipboard) = clipboard::detect() {
        if let Ok(text) = clipboard.get() {
            if !text.trim().is_empty() {
                return Ok(text);
            }
        }
    }

    if !std::io::stdin().is_terminal() {
        let mut buffer = String::new();
        std::io::stdin()
            .read_to_string(&mut buffer)
            .context("cannot read the ciphertext from stdin")?;
        return Ok(buffer);
    }

    Ok(String::new())
}

/// Picks the recipient contact: `-t NAME`, or the only known contact.
pub fn resolve_recipient(to: Option<&str>, contacts: &Contacts) -> Result<Contact> {
    if let Some(name) = to {
        return contacts.find(name).cloned().ok_or_else(|| {
            anyhow::Error::new(Error::UnknownContact(name.to_string()))
                .context("run `fish contacts list` to see known contacts")
        });
    }

    match contacts.contacts.as_slice() {
        [] => Err(Error::NoContacts.into()),
        [only] => Ok(only.clone()),
        _ => {
            let names = contacts
                .sorted()
                .iter()
                .map(|contact| contact.name.clone())
                .collect();
            Err(Error::MultipleContacts { names }.into())
        }
    }
}

/// Applies the signing precedence: `--no-sign`, then `--sign`, then config.
pub fn sign_requested(no_sign: bool, sign: bool, config: &Config) -> bool {
    if no_sign {
        false
    } else if sign {
        true
    } else {
        config.security.sign_by_default
    }
}

/// Resolves the wire size limit, rejecting values too small to split.
pub fn resolve_max_chars(override_value: Option<u64>, config: &Config) -> Result<usize> {
    let value =
        usize::try_from(override_value.unwrap_or(config.message.max_chars)).unwrap_or(usize::MAX);
    if value < MIN_MAX_CHARS {
        return Err(Error::MessageTooSmall {
            max_chars: value,
            minimum: MIN_MAX_CHARS,
        }
        .into());
    }
    Ok(value)
}

/// Copies `text` to the clipboard, warning (but not failing) when unavailable.
pub fn copy_or_warn(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    match clipboard::detect() {
        Ok(clipboard) => match clipboard.set(text) {
            Ok(()) => true,
            Err(err) => {
                eprintln!("warning: cannot copy to the clipboard: {err:#}");
                false
            }
        },
        Err(err) => {
            eprintln!("warning: clipboard is not available: {err:#}");
            false
        }
    }
}

/// Lowercase SHA-256 hex digest, used to compare clipboard contents.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Starts a detached `fish _clear-clipboard` helper for the given hash.
pub fn spawn_clear(hash: &str, secs: u64) -> Result<()> {
    let exe = std::env::current_exe().context("cannot locate the fish executable")?;
    Command::new(exe)
        .arg("_clear-clipboard")
        .arg("--hash")
        .arg(hash)
        .arg("--secs")
        .arg(secs.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("cannot start the clipboard-clear helper")?;
    Ok(())
}

/// Next queued part of a multi-part message produced by `fish encrypt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outbox {
    pub id: String,
    pub total: usize,
    pub parts: Vec<String>,
    /// 1-based index of the next part to hand out.
    pub next: usize,
}

impl Outbox {
    /// Creates a queue where `parts[0]` was already handed out by `encrypt`.
    pub fn new(id: String, parts: Vec<String>) -> Self {
        let total = parts.len();
        Self {
            id,
            total,
            parts,
            next: 2,
        }
    }

    /// Token for the next part, if the queue still has one.
    pub fn current(&self) -> Option<&str> {
        if self.next == 0 {
            return None;
        }
        self.parts.get(self.next - 1).map(String::as_str)
    }
}

/// Parts of one incoming split message waiting to be completed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inbox {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub total: usize,
    /// Full wire tokens keyed by their decimal index (`"1"`, `"2"`, ...).
    #[serde(default)]
    pub parts: BTreeMap<String, String>,
}

impl Inbox {
    /// Stores a part; a repeated index overwrites the older token.
    fn absorb(&mut self, id: &str, total: usize, index: usize, token: &str) {
        if self.id != id || self.total != total {
            self.id = id.to_string();
            self.total = total;
            self.parts.clear();
        }
        self.parts.insert(index.to_string(), token.to_string());
    }

    pub fn have(&self) -> usize {
        self.parts.len()
    }

    pub fn is_complete(&self) -> bool {
        self.total > 0
            && self.parts.len() == self.total
            && (1..=self.total).all(|index| self.parts.contains_key(&index.to_string()))
    }

    fn ordered_tokens(&self) -> Vec<String> {
        (1..=self.total)
            .filter_map(|index| self.parts.get(&index.to_string()).cloned())
            .collect()
    }
}

/// Result of adding incoming parts to the inbox.
#[derive(Debug)]
pub enum Deposit {
    /// The message is complete and can be decrypted.
    Complete(Vec<u8>),
    /// Still waiting for other parts.
    Stored {
        index: usize,
        have: usize,
        total: usize,
    },
}

/// Hash of the last clipboard content processed by `fish watch`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    #[serde(default)]
    pub last_hash: String,
}

/// Ciphertext candidates found in free-form text.
#[derive(Debug, Default)]
pub struct Scanned {
    pub singles: Vec<Vec<u8>>,
    pub parts: Vec<Parsed>,
}

/// Splits `text` on whitespace and keeps every token that parses as an envelope.
pub fn scan_envelopes(text: &str) -> Scanned {
    let mut scanned = Scanned::default();
    for token in text.split_whitespace() {
        match parse(token) {
            Ok(Parsed::Single { ciphertext }) => scanned.singles.push(ciphertext),
            Ok(part @ Parsed::Part { .. }) => scanned.parts.push(part),
            Err(_) => {}
        }
    }
    scanned
}

/// Adds parsed parts to the inbox, reassembling once every part is present.
pub fn deposit_parts(parts: &[Parsed]) -> Result<Deposit> {
    if parts.is_empty() {
        return Err(Error::InvalidEnvelope("no parts to store".into()).into());
    }

    let mut inbox = load_inbox()?.unwrap_or_default();
    let mut last_index = 0usize;
    let mut batch_id: Option<&str> = None;
    let mut batch_total: Option<usize> = None;

    for part in parts {
        let Parsed::Part {
            id,
            index,
            total,
            chunk,
        } = part
        else {
            return Err(Error::InvalidEnvelope("expected split message parts".into()).into());
        };

        match batch_id {
            Some(known) if known != id => {
                return Err(
                    Error::InvalidEnvelope("parts belong to different messages".into()).into(),
                );
            }
            _ => batch_id = Some(id.as_str()),
        }
        match batch_total {
            Some(known) if known != *total => {
                return Err(
                    Error::InvalidEnvelope("parts disagree on the total count".into()).into(),
                );
            }
            _ => batch_total = Some(*total),
        }

        let token = format!("{PREFIX_MULTI}{id}.{index}/{total}.{chunk}");
        inbox.absorb(id, *total, *index, &token);
        last_index = *index;
    }

    if inbox.is_complete() {
        let tokens = inbox.ordered_tokens();
        let parsed: Vec<Parsed> = tokens
            .iter()
            .map(|token| parse(token))
            .collect::<Result<Vec<_>>>()?;
        let ciphertext = reassemble(&parsed)?;
        clear_inbox()?;
        Ok(Deposit::Complete(ciphertext))
    } else {
        save_inbox(&inbox)?;
        Ok(Deposit::Stored {
            index: last_index,
            have: inbox.have(),
            total: inbox.total,
        })
    }
}

pub fn load_outbox() -> Result<Option<Outbox>> {
    read_state(&paths::outbox_file()?)
}

pub fn save_outbox(outbox: &Outbox) -> Result<()> {
    write_state(&paths::outbox_file()?, outbox)
}

pub fn clear_outbox() -> Result<()> {
    remove_state(&paths::outbox_file()?)
}

pub fn load_inbox() -> Result<Option<Inbox>> {
    read_state(&paths::inbox_file()?)
}

pub fn save_inbox(inbox: &Inbox) -> Result<()> {
    write_state(&paths::inbox_file()?, inbox)
}

pub fn clear_inbox() -> Result<()> {
    remove_state(&paths::inbox_file()?)
}

pub fn load_seen() -> Result<Seen> {
    Ok(read_state(&paths::seen_file()?)?.unwrap_or_default())
}

pub fn save_seen(seen: &Seen) -> Result<()> {
    write_state(&paths::seen_file()?, seen)
}

fn read_state<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|err| Error::InvalidStateFile(format!("{}: {err}", path.display())).into()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("cannot read state file {}", path.display())),
    }
}

fn write_state<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let text = serde_json::to_string_pretty(value).context("cannot serialize state")?;
    paths::write_private_file(path, text.as_bytes())
}

fn remove_state(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("cannot remove {}", path.display())),
    }
}
