//! Wire format used to send ciphertext through a chat channel.
//!
//! A single message is `fish1.<base64 ciphertext>`. Larger ciphertexts are
//! split into indexed parts shaped
//! `fish1m.<id>.<index>/<total>.<base64 chunk>`.
//!
//! The base64 alphabet is the standard one (not URL-safe) and padding is
//! preserved, so the payload survives copy/paste through chat clients. No
//! newline is ever inserted inside an envelope token.

use std::collections::BTreeMap;

use anyhow::{bail, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::error::Error;

pub const PREFIX_SINGLE: &str = "fish1.";
pub const PREFIX_MULTI: &str = "fish1m.";

/// Smallest useful chunk: below this a split message would need so many parts
/// that it becomes unusable.
const MIN_CHUNK_CHARS: usize = 32;

/// Identifier width in characters (hex digits) for split messages.
const ID_LEN: usize = 8;

/// A ready-to-send encrypted message, either one token or several indexed ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope {
    Single(String),
    Multi { id: String, parts: Vec<String> },
}

impl Envelope {
    /// Encodes `ciphertext`, splitting it when it does not fit in `max_chars`.
    ///
    /// The returned parts (there is exactly one for `Single`) are each at most
    /// `max_chars` characters long.
    pub fn single(ciphertext: &[u8], max_chars: usize) -> Result<Self> {
        let encoded = STANDARD.encode(ciphertext);

        if PREFIX_SINGLE.len() + encoded.len() <= max_chars {
            return Ok(Envelope::Single(format!("{PREFIX_SINGLE}{encoded}")));
        }
        if encoded.is_empty() {
            return Err(Error::MessageTooSmall {
                max_chars,
                minimum: PREFIX_SINGLE.len(),
            }
            .into());
        }

        let id = message_id(ciphertext);
        let total = stable_part_count(encoded.len(), &id, max_chars)?;
        let prefix_len = part_prefix_len(&id, total, total);
        let capacity = max_chars - prefix_len;
        debug_assert!(capacity >= MIN_CHUNK_CHARS);

        let mut parts = Vec::with_capacity(total);
        for (offset, chunk) in encoded.as_bytes().chunks(capacity).enumerate() {
            let index = offset + 1;
            let chunk = std::str::from_utf8(chunk)
                .map_err(|_| Error::InvalidEnvelope("internal base64 encoding error".into()))?;
            parts.push(format!("{PREFIX_MULTI}{id}.{index}/{total}.{chunk}"));
        }

        Ok(Envelope::Multi { id, parts })
    }

    /// Encodes `ciphertext` as a split message with at least two parts.
    ///
    /// This backs `split.mode = "always"`: the payload is divided into equally
    /// sized base64 chunks sharing one id, even when it would fit in a single
    /// token. Every part is at most `max_chars` characters long.
    pub fn forced_split(ciphertext: &[u8], max_chars: usize) -> Result<Self> {
        let encoded = STANDARD.encode(ciphertext);
        if encoded.is_empty() {
            return Err(
                Error::InvalidEnvelope("cannot split an empty payload into parts".into()).into(),
            );
        }

        let id = message_id(ciphertext);
        let total = stable_part_count(encoded.len(), &id, max_chars)?;
        let prefix = part_prefix_len(&id, total, total);
        let capacity = max_chars - prefix;
        debug_assert!(capacity >= MIN_CHUNK_CHARS);

        // Divide the base64 payload into exactly `total` equal chunks; using the
        // raw capacity would produce a single chunk for tiny payloads.
        let chunk_size = encoded.len().div_ceil(total);
        debug_assert!(chunk_size <= capacity);

        let mut parts = Vec::with_capacity(total);
        for (offset, chunk) in encoded.as_bytes().chunks(chunk_size).enumerate() {
            let index = offset + 1;
            let chunk = std::str::from_utf8(chunk)
                .map_err(|_| Error::InvalidEnvelope("internal base64 encoding error".into()))?;
            parts.push(format!("{PREFIX_MULTI}{id}.{index}/{total}.{chunk}"));
        }

        Ok(Envelope::Multi { id, parts })
    }

    /// Number of wire tokens to send.
    pub fn part_count(&self) -> usize {
        match self {
            Envelope::Single(_) => 1,
            Envelope::Multi { parts, .. } => parts.len(),
        }
    }

    /// Whether the message had to be split.
    pub fn is_split(&self) -> bool {
        matches!(self, Envelope::Multi { .. })
    }

    /// Text tokens to send, in order.
    pub fn tokens(&self) -> Vec<&str> {
        match self {
            Envelope::Single(text) => vec![text.as_str()],
            Envelope::Multi { parts, .. } => parts.iter().map(String::as_str).collect(),
        }
    }

    /// Total number of characters across every token, separators excluded.
    pub fn len(&self) -> usize {
        self.tokens().iter().map(|token| token.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.part_count() == 0
    }
}

/// A parsed envelope found in free-form text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Single {
        ciphertext: Vec<u8>,
    },
    Part {
        id: String,
        index: usize,
        total: usize,
        chunk: String,
    },
}

/// Parses the first envelope token found in `text`.
///
/// The token is located anywhere in the input (e.g. when a chat client pasted
/// surrounding prose) and is read until whitespace or a character that cannot
/// belong to the token.
pub fn parse(text: &str) -> Result<Parsed> {
    let start = match (text.find(PREFIX_SINGLE), text.find(PREFIX_MULTI)) {
        (Some(single), Some(multi)) => single.min(multi),
        (Some(single), None) => single,
        (None, Some(multi)) => multi,
        (None, None) => return Err(Error::InvalidEnvelope("no fish envelope found".into()).into()),
    };

    let token: String = text[start..]
        .chars()
        .take_while(|ch| is_token_char(*ch))
        .collect();

    if let Some(body) = token.strip_prefix(PREFIX_MULTI) {
        return parse_part(body);
    }

    if let Some(body) = token.strip_prefix(PREFIX_SINGLE) {
        if body.is_empty() {
            bail!(Error::InvalidEnvelope("empty payload".into()));
        }
        let ciphertext = STANDARD
            .decode(body)
            .map_err(|err| Error::InvalidEnvelope(format!("invalid base64 payload: {err}")))?;
        return Ok(Parsed::Single { ciphertext });
    }

    Err(Error::InvalidEnvelope("malformed token".into()).into())
}

fn parse_part(body: &str) -> Result<Parsed> {
    let mut fields = body.splitn(3, '.');
    let id = fields.next().unwrap_or_default();
    let range = fields.next().unwrap_or_default();
    let chunk = fields.next().unwrap_or_default();

    if id.len() != ID_LEN || !id.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(Error::InvalidEnvelope(format!("invalid message id `{id}`")).into());
    }
    let mut range = range.split('/');
    let index = range
        .next()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value >= 1)
        .ok_or_else(|| Error::InvalidEnvelope(format!("invalid part index in `{body}`")))?;
    let total = range
        .next()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value >= 1)
        .ok_or_else(|| Error::InvalidEnvelope(format!("invalid part total in `{body}`")))?;
    if range.next().is_some() || index > total {
        return Err(Error::InvalidEnvelope(format!("invalid part range in `{body}`")).into());
    }
    if chunk.is_empty() {
        return Err(Error::InvalidEnvelope("empty part payload".into()).into());
    }

    Ok(Parsed::Part {
        id: id.to_ascii_lowercase(),
        index,
        total,
        chunk: chunk.to_string(),
    })
}

/// Reassembles parsed parts into the original ciphertext.
///
/// Input order is irrelevant; duplicate, missing or mismatched parts are
/// rejected.
pub fn reassemble(parts: &[Parsed]) -> Result<Vec<u8>> {
    if parts.is_empty() {
        return Err(Error::InvalidEnvelope("no parts to reassemble".into()).into());
    }

    let mut id: Option<&str> = None;
    let mut total: Option<usize> = None;
    let mut chunks: BTreeMap<usize, &str> = BTreeMap::new();

    for part in parts {
        let Parsed::Part {
            id: part_id,
            index,
            total: part_total,
            chunk,
        } = part
        else {
            return Err(
                Error::InvalidEnvelope("cannot mix a single message with parts".into()).into(),
            );
        };

        match id {
            Some(known) if known != part_id => {
                return Err(Error::InvalidEnvelope(format!(
                    "parts belong to different messages (`{known}` and `{part_id}`)"
                ))
                .into());
            }
            _ => id = Some(part_id),
        }
        match total {
            Some(known) if known != *part_total => {
                return Err(Error::InvalidEnvelope(format!(
                    "parts disagree on the total count ({known} and {part_total})"
                ))
                .into());
            }
            _ => total = Some(*part_total),
        }

        if chunks.insert(*index, chunk).is_some() {
            return Err(Error::InvalidEnvelope(format!("duplicate part {index}")).into());
        }
    }

    let total = total.unwrap_or_default();
    if chunks.len() != total {
        return Err(Error::InvalidEnvelope(format!(
            "incomplete message: got {} of {total} parts",
            chunks.len()
        ))
        .into());
    }
    for index in 1..=total {
        if !chunks.contains_key(&index) {
            return Err(Error::InvalidEnvelope(format!("missing part {index}")).into());
        }
    }

    let mut encoded = String::new();
    for chunk in chunks.values() {
        encoded.push_str(chunk);
    }

    STANDARD
        .decode(encoded)
        .map_err(|err| Error::InvalidEnvelope(format!("invalid base64 payload: {err}")).into())
}

/// Total wire length of the given parsed parts (sum of token lengths).
pub fn envelope_len(parts: &[Parsed]) -> usize {
    parts
        .iter()
        .map(|part| match part {
            Parsed::Single { ciphertext } => {
                PREFIX_SINGLE.len() + STANDARD.encode(ciphertext).len()
            }
            Parsed::Part {
                id,
                index,
                total,
                chunk,
            } => {
                PREFIX_MULTI.len()
                    + id.len()
                    + 1
                    + digits(*index)
                    + 1
                    + digits(*total)
                    + 1
                    + chunk.len()
            }
        })
        .sum()
}

fn message_id(ciphertext: &[u8]) -> String {
    let digest = Sha256::digest(ciphertext);
    hex::encode(&digest[..ID_LEN / 2])
}

fn digits(mut value: usize) -> usize {
    let mut digits = 1;
    while value >= 10 {
        value /= 10;
        digits += 1;
    }
    digits
}

fn part_prefix_len(id: &str, index: usize, total: usize) -> usize {
    PREFIX_MULTI.len() + id.len() + 1 + digits(index) + 1 + digits(total) + 1
}

/// Finds the number of parts such that the part prefix (which depends on the
/// number of digits of `total`) and the resulting chunk size are consistent.
fn stable_part_count(encoded_len: usize, id: &str, max_chars: usize) -> Result<usize> {
    let mut total = 2usize;

    for _ in 0..32 {
        // Use the widest possible index (equal to `total`) for the prefix, so
        // every part fits regardless of its own index.
        let prefix = part_prefix_len(id, total, total);
        let capacity = match max_chars.checked_sub(prefix) {
            Some(capacity) if capacity >= MIN_CHUNK_CHARS => capacity,
            _ => {
                return Err(Error::MessageTooSmall {
                    max_chars,
                    minimum: prefix + MIN_CHUNK_CHARS,
                }
                .into());
            }
        };

        let needed = encoded_len.div_ceil(capacity).max(2);
        if needed == total {
            return Ok(total);
        }
        total = needed;
    }

    bail!(Error::InvalidEnvelope(
        "could not stabilise the part count".into()
    ))
}

fn is_token_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    #[test]
    fn small_payload_stays_single() {
        let data = payload(64);
        let envelope = Envelope::single(&data, 2000).expect("encode");

        let Envelope::Single(text) = &envelope else {
            panic!("expected a single envelope");
        };
        assert!(text.starts_with(PREFIX_SINGLE));
        assert!(text.len() <= 2000);
        assert!(!envelope.is_split());

        let parsed = parse(text).expect("parse");
        assert_eq!(parsed, Parsed::Single { ciphertext: data });
    }

    #[test]
    fn large_payload_is_split_and_roundtrips() {
        let data = payload(10 * 1024);
        let envelope = Envelope::single(&data, 2000).expect("encode");

        let Envelope::Multi { id, parts } = &envelope else {
            panic!("expected a split envelope");
        };
        assert_eq!(id.len(), ID_LEN);
        assert!(parts.len() > 1);
        for part in parts {
            assert!(part.len() <= 2000, "part length {}", part.len());
            assert!(part.starts_with(PREFIX_MULTI));
        }

        let parsed: Vec<Parsed> = parts
            .iter()
            .rev()
            .map(|part| parse(part).expect("parse"))
            .collect();
        assert_eq!(reassemble(&parsed).expect("reassemble"), data);
    }

    #[test]
    fn parse_ignores_surrounding_text() {
        let data = payload(120);
        let Envelope::Single(text) = Envelope::single(&data, 2000).expect("encode") else {
            panic!("expected a single envelope");
        };
        let pasted = format!("here you go: {text} -- thanks!");

        let parsed = parse(&pasted).expect("parse");
        assert_eq!(parsed, Parsed::Single { ciphertext: data });
    }

    #[test]
    fn parse_finds_split_part_inside_prose() {
        let data = payload(5000);
        let Envelope::Multi { parts, .. } = Envelope::single(&data, 2000).expect("encode") else {
            panic!("expected a split envelope");
        };

        let pasted = format!("part: {}\ndone", parts[0]);
        let parsed = parse(&pasted).expect("parse");
        assert!(matches!(parsed, Parsed::Part { index: 1, .. }));
    }

    #[test]
    fn rejects_missing_and_duplicate_parts() {
        let data = payload(9000);
        let Envelope::Multi { parts, .. } = Envelope::single(&data, 1000).expect("encode") else {
            panic!("expected a split envelope");
        };
        let mut parsed: Vec<Parsed> = parts
            .iter()
            .map(|part| parse(part).expect("parse"))
            .collect();

        let duplicated = {
            let mut copy = parsed.clone();
            copy.push(parsed[0].clone());
            copy
        };
        assert!(reassemble(&duplicated).is_err());

        parsed.pop();
        assert!(reassemble(&parsed).is_err());
    }

    #[test]
    fn rejects_bad_structure() {
        assert!(parse("no envelope here").is_err());
        assert!(parse("fish1.!!!!").is_err());
        assert!(parse("fish1m.short.1/2.abc").is_err());
        assert!(parse("fish1m.abcdef12.3/2.abc").is_err());
        assert!(parse("fish1m.abcdef12.1/2.").is_err());
        assert!(reassemble(&[]).is_err());
    }

    #[test]
    fn tiny_limit_is_rejected() {
        let error = Envelope::single(&payload(100), 8).expect_err("limit too small");
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error::MessageTooSmall { .. })
        ));
    }

    #[test]
    fn forced_split_always_produces_at_least_two_parts() {
        // A payload that comfortably fits in one token is still split.
        let data = payload(32);
        let envelope = Envelope::forced_split(&data, 2000).expect("forced split");

        let Envelope::Multi { id, parts } = &envelope else {
            panic!("expected a split envelope");
        };
        assert_eq!(id.len(), ID_LEN);
        assert!(parts.len() >= 2);
        for part in parts {
            assert!(part.len() <= 2000, "part length {}", part.len());
        }

        let parsed: Vec<Parsed> = parts
            .iter()
            .map(|part| parse(part).expect("parse"))
            .collect();
        assert_eq!(reassemble(&parsed).expect("reassemble"), data);
    }

    #[test]
    fn works_at_sixty_four_characters() {
        let data = payload(600);
        let envelope = Envelope::single(&data, 64).expect("encode");

        let Envelope::Multi { parts, .. } = &envelope else {
            panic!("expected a split envelope");
        };
        for part in parts {
            assert!(part.len() <= 64, "part length {}", part.len());
        }
        let parsed: Vec<Parsed> = parts
            .iter()
            .map(|part| parse(part).expect("parse"))
            .collect();
        assert_eq!(reassemble(&parsed).expect("reassemble"), data);
        assert_eq!(
            envelope_len(&parsed),
            parts.iter().map(String::len).sum::<usize>()
        );
    }

    #[test]
    fn empty_payload_is_single() {
        let envelope = Envelope::single(&[], 2000).expect("encode");
        assert_eq!(envelope.tokens(), vec![PREFIX_SINGLE]);
    }
}
