//! Cryptographic core: identity keys, contacts, envelopes and messages.

pub mod capacity;
pub mod contacts;
pub mod envelope;
pub mod identity;
pub mod message;
pub mod passphrase;

pub use capacity::measure_capacity;
pub use contacts::{AddOutcome, Contact, Contacts};
pub use envelope::{
    envelope_len, parse, reassemble, validate_part_lengths, Envelope, Parsed, PREFIX_MULTI,
    PREFIX_SINGLE,
};
pub use identity::Identity;
pub use message::{
    decrypt, encrypt_auto, encrypt_forced, encrypt_raw, Decrypted, EncryptOutcome, EncryptPolicy,
    SignerInfo,
};
pub use passphrase::resolve_passphrase;

/// Normalises a fingerprint for storage and comparison: lowercase hex without
/// spaces, dashes or other separators.
pub fn normalize_fingerprint(input: &str) -> String {
    input
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

/// Formats a fingerprint for humans: uppercase hex grouped in blocks of four.
pub fn format_fingerprint(input: &str) -> String {
    let normalized: Vec<char> = normalize_fingerprint(input)
        .to_ascii_uppercase()
        .chars()
        .collect();

    normalized
        .chunks(4)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_normalise_and_format() {
        let spaced = "0123 4567-89ab cdef 0123 4567 89ab cdef 0123 4567";
        let normalized = "0123456789abcdef0123456789abcdef01234567";

        assert_eq!(normalize_fingerprint(spaced), normalized);
        assert_eq!(
            format_fingerprint(normalized),
            "0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567"
        );
    }
}
