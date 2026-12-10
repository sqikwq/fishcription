//! Wire format used to send ciphertext through a chat channel.
//!
//! A single message is `fish1.<base64 ciphertext>`. Larger ciphertexts are
//! split into indexed parts shaped
//! `fish1m.<id>.<index>/<count>.<total>.<base64 chunk>`, where `<total>` is the
//! length of the full base64 payload in characters (it lets the receiver detect
//! truncated or corrupted parts).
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
        if encoded.is_empty() {
            return Err(Error::InvalidEnvelope("cannot encode an empty payload".into()).into());
        }

        if PREFIX_SINGLE.len() + encoded.len() <= max_chars {
            return Ok(Envelope::Single(format!("{PREFIX_SINGLE}{encoded}")));
        }

        let total_len = encoded.len();
        let id = message_id(ciphertext);
        let total = stable_part_count(total_len, &id, max_chars)?;
        let prefix_len = part_prefix_len(&id, total, total, total_len);
        let capacity = max_chars - prefix_len;
        debug_assert!(capacity >= MIN_CHUNK_CHARS);

        // Use the canonical equal-sized layout (`ceil(total_len / count)`), the
        // same one `forced_split` produces: it lets the receiver validate any
        // single part against `count` and `total_len` without seeing the rest.
        let chunk_size = total_len.div_ceil(total);
        debug_assert!(chunk_size <= capacity);

        let mut parts = Vec::with_capacity(total);
        for (offset, chunk) in encoded.as_bytes().chunks(chunk_size).enumerate() {
            let index = offset + 1;
            let chunk = std::str::from_utf8(chunk)
                .map_err(|_| Error::InvalidEnvelope("internal base64 encoding error".into()))?;
            parts.push(format!(
                "{PREFIX_MULTI}{id}.{index}/{total}.{total_len}.{chunk}"
            ));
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
        let total_len = encoded.len();
        let total = stable_part_count(total_len, &id, max_chars)?;
        let prefix = part_prefix_len(&id, total, total, total_len);
        let capacity = max_chars - prefix;
        debug_assert!(capacity >= MIN_CHUNK_CHARS);

        // Divide the base64 payload into exactly `total` equal chunks; using the
        // raw capacity would produce a single chunk for tiny payloads.
        let chunk_size = total_len.div_ceil(total);
        debug_assert!(chunk_size <= capacity);

        let mut parts = Vec::with_capacity(total);
        for (offset, chunk) in encoded.as_bytes().chunks(chunk_size).enumerate() {
            let index = offset + 1;
            let chunk = std::str::from_utf8(chunk)
                .map_err(|_| Error::InvalidEnvelope("internal base64 encoding error".into()))?;
            parts.push(format!(
                "{PREFIX_MULTI}{id}.{index}/{total}.{total_len}.{chunk}"
            ));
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
    pub fn wire_len(&self) -> usize {
        self.tokens().iter().map(|token| token.len()).sum()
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
        /// Total number of parts in the message.
        count: usize,
        /// Length of the full base64 payload in characters.
        total_len: usize,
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
    let mut fields = body.splitn(4, '.');
    let id = fields.next().unwrap_or_default();
    let range = fields.next().unwrap_or_default();
    let total_len = fields.next().unwrap_or_default();
    let chunk = fields.next().unwrap_or_default();

    if id.len() != ID_LEN || !id.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(Error::InvalidEnvelope(format!("invalid message id `{id}`")).into());
    }
    let mut range = range.split('/');
    let index = range
        .next()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value >= 1)
        .ok_or_else(|| {
            Error::InvalidEnvelope(format!("invalid part index in `{body}` (expected <i>/<n>)"))
        })?;
    let count = range
        .next()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value >= 1)
        .ok_or_else(|| {
            Error::InvalidEnvelope(format!("invalid part count in `{body}` (expected <i>/<n>)"))
        })?;
    if range.next().is_some() || index > count {
        return Err(Error::InvalidEnvelope(format!(
            "invalid part range {index}/{count} in `{body}`"
        ))
        .into());
    }
    let total_len = total_len
        .parse::<usize>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            Error::InvalidEnvelope(format!(
                "invalid total payload length in `{body}` (expected a positive integer)"
            ))
        })?;
    if chunk.is_empty() {
        return Err(
            Error::InvalidEnvelope(format!("part {index}/{count} has an empty payload")).into(),
        );
    }
    if !chunk.chars().all(is_base64_char) {
        return Err(Error::InvalidEnvelope(format!(
            "part {index}/{count} contains characters outside the base64 alphabet"
        ))
        .into());
    }

    Ok(Parsed::Part {
        id: id.to_ascii_lowercase(),
        index,
        count,
        total_len,
        chunk: chunk.to_string(),
    })
}

fn is_base64_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=')
}

/// Reassembles parsed parts into the original ciphertext.
///
/// Input order is irrelevant; duplicate, missing or mismatched parts are
/// rejected. The declared total base64 length is checked against the parts so a
/// truncated copy is reported as corruption instead of yielding garbage.
pub fn reassemble(parts: &[Parsed]) -> Result<Vec<u8>> {
    if parts.is_empty() {
        return Err(Error::IncompleteEnvelope("no parts to reassemble".into()).into());
    }

    let mut id: Option<&str> = None;
    let mut count: Option<usize> = None;
    let mut total_len: Option<usize> = None;
    let mut chunks: BTreeMap<usize, &str> = BTreeMap::new();

    for part in parts {
        let Parsed::Part {
            id: part_id,
            index,
            count: part_count,
            total_len: part_total_len,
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
        match count {
            Some(known) if known != *part_count => {
                return Err(Error::InvalidEnvelope(format!(
                    "parts disagree on the count ({known} and {part_count})"
                ))
                .into());
            }
            _ => count = Some(*part_count),
        }
        match total_len {
            Some(known) if known != *part_total_len => {
                return Err(Error::CorruptedEnvelope(format!(
                    "parts disagree on the total payload length ({known} and {part_total_len})"
                ))
                .into());
            }
            _ => total_len = Some(*part_total_len),
        }

        if chunks.insert(*index, chunk).is_some() {
            return Err(Error::InvalidEnvelope(format!("duplicate part {index}")).into());
        }
    }

    let count = count.unwrap_or_default();
    let total_len = total_len.unwrap_or_default();
    if chunks.len() != count {
        return Err(Error::IncompleteEnvelope(format!(
            "incomplete message: got {} of {count} parts",
            chunks.len()
        ))
        .into());
    }
    for index in 1..=count {
        if !chunks.contains_key(&index) {
            return Err(Error::IncompleteEnvelope(format!("missing part {index}")).into());
        }
    }

    if !total_len.is_multiple_of(4) {
        return Err(Error::CorruptedEnvelope(format!(
            "declared payload length {total_len} is not a multiple of 4"
        ))
        .into());
    }

    let lengths: BTreeMap<usize, usize> = chunks
        .iter()
        .map(|(index, chunk)| (*index, chunk.len()))
        .collect();
    validate_part_lengths(&lengths, count, total_len)?;

    let mut encoded = String::new();
    for chunk in chunks.values() {
        encoded.push_str(chunk);
    }
    if encoded.len() != total_len {
        return Err(Error::CorruptedEnvelope(format!(
            "the parts add up to {} characters, expected {total_len}",
            encoded.len()
        ))
        .into());
    }

    STANDARD
        .decode(encoded)
        .map_err(|err| Error::CorruptedEnvelope(format!("invalid base64 payload: {err}")).into())
}

/// Validates the canonical chunk layout derived from `count` and `total_len`:
/// `L = ceil(total_len / count)`, parts `1..count-1` have exactly `L` characters
/// and the last part has between `1` and `L` characters.
///
/// Any subset of parts may be supplied (that is what the inbox stores), so only
/// present parts are checked. Deriving the expected length from the token itself
/// means a lone truncated part can be rejected immediately, without waiting for
/// the remaining parts to arrive.
pub fn validate_part_lengths(
    lengths: &BTreeMap<usize, usize>,
    count: usize,
    total_len: usize,
) -> Result<()> {
    if lengths.is_empty() {
        return Ok(());
    }
    if count < 2 {
        return Err(
            Error::CorruptedEnvelope(format!("part count {count} must be at least 2")).into(),
        );
    }
    if !total_len.is_multiple_of(4) {
        return Err(Error::CorruptedEnvelope(format!(
            "declared payload length {total_len} is not a multiple of 4"
        ))
        .into());
    }

    let full = total_len.div_ceil(count);
    if full == 0 {
        return Err(Error::CorruptedEnvelope("a part has an empty payload".into()).into());
    }

    let head = full
        .checked_mul(count - 1)
        .ok_or_else(|| Error::CorruptedEnvelope("part count overflow".into()))?;
    let expected_last = total_len.checked_sub(head).ok_or_else(|| {
        Error::CorruptedEnvelope(format!(
            "the parts are longer than the declared payload length {total_len}"
        ))
    })?;
    if expected_last == 0 || expected_last > full {
        return Err(Error::CorruptedEnvelope(format!(
            "part sizes do not add up to the declared payload length {total_len}"
        ))
        .into());
    }

    for (index, actual) in lengths {
        if *index == 0 || *index > count {
            return Err(Error::CorruptedEnvelope(format!(
                "part index {index} is outside 1..={count}"
            ))
            .into());
        }
        let expected = if *index == count { expected_last } else { full };
        if *actual != expected {
            return Err(Error::CorruptedEnvelope(format!(
                "part {index}/{count} has {actual} characters, expected {expected}"
            ))
            .into());
        }
    }

    Ok(())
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
                count,
                total_len,
                chunk,
            } => {
                PREFIX_MULTI.len()
                    + id.len()
                    + 1
                    + digits(*index)
                    + 1
                    + digits(*count)
                    + 1
                    + digits(*total_len)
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

fn part_prefix_len(id: &str, index: usize, count: usize, total_len: usize) -> usize {
    PREFIX_MULTI.len()
        + id.len()
        + 1
        + digits(index)
        + 1
        + digits(count)
        + 1
        + digits(total_len)
        + 1
}

/// Finds the number of parts such that the part prefix (which depends on the
/// number of digits of `count` and of `total_len`) and the resulting chunk size
/// are consistent.
fn stable_part_count(encoded_len: usize, id: &str, max_chars: usize) -> Result<usize> {
    let mut count = 2usize;

    for _ in 0..32 {
        // Use the widest possible index (equal to `count`) for the prefix, so
        // every part fits regardless of its own index.
        let prefix = part_prefix_len(id, count, count, encoded_len);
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
        if needed == count {
            return Ok(count);
        }
        count = needed;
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
        // Missing or non-numeric total payload length.
        assert!(parse("fish1m.abcdef12.1/2.40").is_err());
        assert!(parse("fish1m.abcdef12.1/2.0.AAAA").is_err());
        // Characters outside the base64 alphabet (a dot can only appear after
        // the chunk in malformed input, not inside a valid payload).
        assert!(parse("fish1m.abcdef12.1/2.40.AA.A").is_err());
        assert!(reassemble(&[]).is_err());
    }

    #[test]
    fn truncated_parts_are_reported() {
        let data = payload(5000);
        let Envelope::Multi { parts, .. } = Envelope::single(&data, 1000).expect("encode") else {
            panic!("expected a split envelope");
        };

        // Drop one character from a middle part: parse still succeeds but the
        // declared total length no longer matches.
        let mut parsed: Vec<Parsed> = parts
            .iter()
            .map(|part| parse(part).expect("parse"))
            .collect();
        let trimmed = match &parsed[1] {
            Parsed::Part { chunk, .. } => {
                let mut shorter = chunk.clone();
                shorter.pop();
                shorter
            }
            other => panic!("expected a part, got {other:?}"),
        };
        let rewritten = match &parsed[1] {
            Parsed::Part {
                id,
                index,
                count,
                total_len,
                ..
            } => format!("{PREFIX_MULTI}{id}.{index}/{count}.{total_len}.{trimmed}"),
            other => panic!("expected a part, got {other:?}"),
        };
        parsed[1] = parse(&rewritten).expect("parse rewritten");

        let error = reassemble(&parsed).expect_err("truncated part must be rejected");
        let message = error.to_string();
        assert!(
            message.contains("part 2/") && message.contains("characters, expected"),
            "unexpected error: {message}"
        );
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error::CorruptedEnvelope(_))
        ));
    }

    #[test]
    fn inconsistent_total_length_is_rejected() {
        let data = payload(5000);
        let Envelope::Multi { parts, .. } = Envelope::single(&data, 1000).expect("encode") else {
            panic!("expected a split envelope");
        };
        let mut parsed: Vec<Parsed> = parts
            .iter()
            .map(|part| parse(part).expect("parse"))
            .collect();
        let rewritten = match &parsed[1] {
            Parsed::Part {
                id,
                index,
                count,
                total_len,
                chunk,
            } => format!(
                "{PREFIX_MULTI}{id}.{index}/{count}.{}.{chunk}",
                total_len + 4
            ),
            other => panic!("expected a part, got {other:?}"),
        };
        parsed[1] = parse(&rewritten).expect("parse rewritten");

        let error = reassemble(&parsed).expect_err("mismatched total length");
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error::CorruptedEnvelope(_))
        ));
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
    fn part_length_validation_uses_the_declared_layout() {
        // 7224 base64 characters in 4 parts gives L = 1806 for every part.
        let total_len = 7224usize;
        let full = total_len.div_ceil(4);
        assert_eq!(full, 1806);

        validate_part_lengths(&BTreeMap::from([(2usize, full)]), 4, total_len)
            .expect("a correct middle part");

        let error = validate_part_lengths(&BTreeMap::from([(2usize, full - 9)]), 4, total_len)
            .expect_err("a truncated middle part must be rejected");
        assert_eq!(
            error.to_string(),
            format!(
                "corrupted envelope: part 2/4 has {} characters, expected {full}",
                full - 9
            )
        );

        // The final part is allowed to be shorter, but not longer, than L.
        validate_part_lengths(&BTreeMap::from([(4usize, full)]), 4, total_len)
            .expect("a correct final part");
        assert!(
            validate_part_lengths(&BTreeMap::from([(4usize, full - 1)]), 4, total_len).is_err()
        );
        assert!(
            validate_part_lengths(&BTreeMap::from([(4usize, full + 1)]), 4, total_len).is_err()
        );

        // A declared length that cannot be base64 must be rejected.
        assert!(validate_part_lengths(&BTreeMap::from([(1usize, 1806)]), 4, 7225).is_err());
    }

    #[test]
    fn empty_payload_is_rejected() {
        let error = Envelope::single(&[], 2000).expect_err("empty payload");
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error::InvalidEnvelope(_))
        ));
        assert!(Envelope::forced_split(&[], 2000).is_err());
    }
}
