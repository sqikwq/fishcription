//! Helpers shared by the message commands: input reading, recipient selection,
//! clipboard copying with auto-clear and the JSON state queues.
//!
//! State files live in the XDG state directory and are written atomically with
//! mode `0600` because they contain message ciphertext. Malformed state is
//! reported as [`Error::InvalidStateFile`] instead of being silently discarded.
//! Read-modify-write sequences on the queue files are serialised with an
//! advisory lock so two concurrent `fish` processes cannot hand out or overwrite
//! each other's parts.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result};
use fs2::FileExt;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::clipboard;
use crate::config::Config;
use crate::crypto::{
    format_fingerprint, parse, reassemble, validate_part_lengths, Contact, Contacts, Decrypted,
    Parsed, PREFIX_MULTI,
};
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

/// Whether a passphrase can be obtained without a terminal.
pub fn passphrase_available() -> bool {
    std::env::var_os("FISH_PASSPHRASE").is_some()
        || std::io::stdin().is_terminal()
        || std::io::stderr().is_terminal()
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

/// Enforces the signature policy configured for the local device.
///
/// `fish decrypt` turns a rejection into a hard error; the watch commands use
/// [`signature_allows_delivery`] to warn and keep running instead.
pub fn check_signature(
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

/// Watch-friendly signature policy: report why a message is rejected and say
/// whether the plaintext may be delivered. Rejections never stop the loop.
pub fn signature_allows_delivery(
    decrypted: &Decrypted,
    config: &Config,
    allow_unknown_signer: bool,
) -> bool {
    match check_signature(decrypted, config, allow_unknown_signer) {
        Ok(()) => true,
        Err(err) => {
            match err.downcast_ref::<Error>() {
                Some(Error::UnknownSigner { fingerprint }) => eprintln!(
                    "warning: message signed by unknown key ({fingerprint}); \
                     use --allow-unknown-signer to accept it"
                ),
                Some(Error::UnsignedMessageRejected) => eprintln!(
                    "warning: message is not signed; run `fish config set \
                     security.require_known_signer false` to accept it"
                ),
                Some(Error::InvalidSignature) => {
                    eprintln!("warning: invalid signature: the message may have been modified")
                }
                _ => eprintln!("warning: {err:#}"),
            }
            false
        }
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
///
/// The hash is passed over the child's stdin, never in the process arguments,
/// so it does not show up in `ps` output.
pub fn spawn_clear(hash: &str, secs: u64) -> Result<Child> {
    let exe = std::env::current_exe().context("cannot locate the fish executable")?;
    let mut child = Command::new(exe)
        .arg("_clear-clipboard")
        .arg("--hash")
        .arg("-")
        .arg("--secs")
        .arg(secs.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("cannot start the clipboard-clear helper")?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = stdin.write_all(hash.as_bytes()) {
            let _ = child.kill();
            return Err(err).context("cannot pass the clipboard hash to the helper");
        }
    }

    Ok(child)
}

/// Advisory lock serialising read-modify-write operations on the state files.
pub struct StateLock {
    file: Option<File>,
}

impl StateLock {
    pub fn acquire() -> Result<Self> {
        let dir = paths::state_dir()?;
        paths::ensure_dir(&dir)?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(dir.join(".lock"))
            .with_context(|| format!("cannot open the state lock in {}", dir.display()))?;
        file.lock_exclusive()
            .context("cannot lock the state directory")?;
        Ok(Self { file: Some(file) })
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        if let Some(file) = self.file.as_ref() {
            let _ = FileExt::unlock(file);
        }
    }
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
    /// Total number of parts in the message.
    #[serde(default)]
    pub count: usize,
    /// Length of the full base64 payload in characters.
    #[serde(default)]
    pub total_len: usize,
    /// Full wire tokens keyed by their decimal index (`"1"`, `"2"`, ...).
    #[serde(default)]
    pub parts: BTreeMap<String, String>,
}

impl Inbox {
    /// Stores a part after checking that it fits the message being collected.
    ///
    /// Parts of a different message start a new collection. A repeated index
    /// only replaces the stored token when the new one is consistent with the
    /// canonical chunk layout; a truncated or mismatched part is rejected
    /// instead of silently overwriting good data.
    fn absorb(&mut self, part: &Parsed) -> Result<()> {
        let Parsed::Part {
            id,
            index,
            count,
            total_len,
            chunk,
        } = part
        else {
            return Err(Error::InvalidEnvelope("expected split message parts".into()).into());
        };

        if self.id != *id {
            self.id = id.clone();
            self.count = *count;
            self.total_len = *total_len;
            self.parts.clear();
        } else if self.count != *count || self.total_len != *total_len {
            return Err(Error::CorruptedEnvelope(format!(
                "part {index}/{count} declares a different size than the stored parts"
            ))
            .into());
        }

        let token = format!("{PREFIX_MULTI}{id}.{index}/{count}.{total_len}.{chunk}");
        let mut candidate = self.parts.clone();
        candidate.insert(index.to_string(), token);
        let lengths = stored_lengths(&candidate)?;
        validate_part_lengths(&lengths, self.count, self.total_len)?;
        self.parts = candidate;
        Ok(())
    }

    pub fn have(&self) -> usize {
        self.parts.len()
    }

    pub fn is_complete(&self) -> bool {
        self.count > 0
            && self.parts.len() == self.count
            && (1..=self.count).all(|index| self.parts.contains_key(&index.to_string()))
    }

    fn ordered_tokens(&self) -> Vec<String> {
        (1..=self.count)
            .filter_map(|index| self.parts.get(&index.to_string()).cloned())
            .collect()
    }
}

fn stored_lengths(parts: &BTreeMap<String, String>) -> Result<BTreeMap<usize, usize>> {
    let mut lengths = BTreeMap::new();
    for (key, token) in parts {
        let index: usize = key
            .parse()
            .map_err(|_| Error::CorruptedEnvelope(format!("invalid stored part index `{key}`")))?;
        match parse(token) {
            Ok(Parsed::Part { chunk, .. }) => {
                lengths.insert(index, chunk.len());
            }
            _ => {
                return Err(Error::CorruptedEnvelope(format!(
                    "stored part {index} is not a split envelope"
                ))
                .into())
            }
        }
    }
    Ok(lengths)
}

/// Result of adding incoming parts to the inbox.
#[derive(Debug)]
pub enum Deposit {
    /// The message is complete and can be decrypted. The inbox entry is only
    /// removed after decryption succeeds (see [`clear_inbox`]).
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

/// Per-channel cursor for `fish discord watch`: the newest message id processed
/// in each DM channel. Persisted in `discord.json` inside the state directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordCursor {
    #[serde(default)]
    pub channels: BTreeMap<String, String>,
}

impl DiscordCursor {
    pub fn last_seen(&self, channel_id: &str) -> Option<&str> {
        self.channels.get(channel_id).map(String::as_str)
    }

    /// Moves the cursor forward, never backwards.
    pub fn observe(&mut self, channel_id: &str, message_id: &str) {
        let should_update = match self.channels.get(channel_id) {
            None => true,
            Some(current) => newer_snowflake(message_id, current),
        };
        if should_update {
            self.channels
                .insert(channel_id.to_string(), message_id.to_string());
        }
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        Ok(read_state(path)?.unwrap_or_default())
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        write_state(path, self)
    }
}

fn newer_snowflake(candidate: &str, current: &str) -> bool {
    // Snowflakes are numeric strings: compare numerically when both parse and
    // fall back to lexicographic order for malformed input. Either way the
    // cursor is only ever moved forward.
    let ordering = match (candidate.parse::<u64>(), current.parse::<u64>()) {
        (Ok(candidate), Ok(current)) => candidate.cmp(&current),
        _ => candidate.cmp(current),
    };
    ordering == std::cmp::Ordering::Greater
}

pub fn load_discord_cursor() -> Result<DiscordCursor> {
    DiscordCursor::load_from(&paths::discord_file()?)
}

pub fn save_discord_cursor(cursor: &DiscordCursor) -> Result<()> {
    cursor.save_to(&paths::discord_file()?)
}

/// What free-form text contained in terms of fish envelopes.
#[derive(Debug)]
pub enum Collected {
    /// No envelope at all.
    None,
    /// Some parts of a split message were stored, but it is not complete yet.
    Stored {
        index: usize,
        have: usize,
        total: usize,
    },
    /// A complete ciphertext, ready to decrypt.
    Ciphertext { data: Vec<u8>, from_inbox: bool },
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

/// Turns free-form text into ciphertext, storing split parts in the inbox.
pub fn collect_ciphertext(text: &str) -> Result<Collected> {
    let Scanned { singles, parts } = scan_envelopes(text);

    if let Some(single) = singles.into_iter().next() {
        return Ok(Collected::Ciphertext {
            data: single,
            from_inbox: false,
        });
    }

    if !parts.is_empty() {
        return match deposit_parts(&parts)? {
            Deposit::Complete(data) => Ok(Collected::Ciphertext {
                data,
                from_inbox: true,
            }),
            Deposit::Stored { index, have, total } => Ok(Collected::Stored { index, have, total }),
        };
    }

    Ok(Collected::None)
}

/// Adds parsed parts to the inbox, reassembling once every part is present.
///
/// The lock covers the whole read-modify-write so concurrent `fish` processes
/// cannot lose parts. The inbox entry is left in place when the message is
/// complete; callers clear it with [`clear_inbox`] after a successful decrypt.
pub fn deposit_parts(parts: &[Parsed]) -> Result<Deposit> {
    if parts.is_empty() {
        return Err(Error::InvalidEnvelope("no parts to store".into()).into());
    }

    let _lock = StateLock::acquire()?;
    let mut inbox = load_inbox()?.unwrap_or_default();
    let mut last_index = 0usize;

    for part in parts {
        let Parsed::Part { count, index, .. } = part else {
            return Err(Error::InvalidEnvelope("expected split message parts".into()).into());
        };
        inbox.absorb(part)?;
        last_index = *index;
        debug_assert!(inbox.count == *count);
    }

    if inbox.is_complete() {
        let tokens = inbox.ordered_tokens();
        let parsed: Vec<Parsed> = tokens
            .iter()
            .map(|token| parse(token))
            .collect::<Result<Vec<_>>>()?;
        let ciphertext = reassemble(&parsed)?;
        // Persist the complete set before returning it: if decryption fails the
        // parts stay on disk for inspection and retry. `decrypt`/`watch` clear
        // the entry after a successful decrypt.
        save_inbox(&inbox)?;
        Ok(Deposit::Complete(ciphertext))
    } else {
        save_inbox(&inbox)?;
        Ok(Deposit::Stored {
            index: last_index,
            have: inbox.have(),
            total: inbox.count,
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
    let _lock = StateLock::acquire()?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn discord_cursor_roundtrips_and_moves_forward_only() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("discord.json");
        let mut cursor = DiscordCursor::default();

        cursor.observe("100", "200");
        cursor.observe("100", "150");
        cursor.observe("101", "300");

        assert_eq!(cursor.last_seen("100"), Some("200"));
        assert_eq!(cursor.last_seen("101"), Some("300"));

        cursor.save_to(&path).expect("save");
        let loaded = DiscordCursor::load_from(&path).expect("load");
        assert_eq!(loaded, cursor);
    }

    #[test]
    fn discord_cursor_ignores_corrupted_state() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("discord.json");
        std::fs::write(&path, "{ not json").expect("write");

        let error = DiscordCursor::load_from(&path).expect_err("must reject");
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error::InvalidStateFile(_))
        ));
    }

    #[test]
    fn discord_cursor_compares_snowflakes_numerically() {
        let mut cursor = DiscordCursor::default();
        // Lexicographically "9..." would be "greater" than "10..." but these
        // are numeric snowflakes.
        cursor.observe("1", "9");
        cursor.observe("1", "10");
        assert_eq!(cursor.last_seen("1"), Some("10"));
    }
}
