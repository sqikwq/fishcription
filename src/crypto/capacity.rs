//! Estimation of how much plaintext fits into one wire token.
//!
//! The estimate encrypts real messages, so it accounts for the exact key,
//! signature and compression overhead. Compression makes the relation between
//! plaintext length and ciphertext length non-monotonic in theory; this is a
//! documented approximation, not a guarantee.

use anyhow::Result;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pgp::composed::{SignedPublicKey, SignedSecretKey};
use pgp::types::Password;

use crate::crypto::encrypt_raw;
use crate::crypto::envelope::PREFIX_SINGLE;

/// Upper bound probed by the search; longer messages would need splitting.
pub const MAX_PROBE: usize = 8192;

/// Safety margin in characters. Public-key encryption adds a variable number
/// of MPI bytes (leading zero bytes are stripped), so the exact ciphertext
/// length can shift by a few characters between encryptions.
const CAPACITY_MARGIN: usize = 16;

/// Returns the largest plaintext length, in UTF-8 characters, whose encrypted
/// form still fits in a single `max_chars` envelope.
///
/// Returns `0` when even an empty message does not fit. The value is an
/// estimate: compression can make the boundary fuzzy, so callers should keep a
/// small safety margin.
pub fn measure_capacity(
    recipient: &SignedPublicKey,
    signer: Option<(&SignedSecretKey, &Password)>,
    sign: bool,
    max_chars: usize,
) -> Result<usize> {
    let signer = if sign { signer } else { None };

    let fits = |len: usize| -> Result<bool> {
        let plaintext = sample_text(len);
        let ciphertext = encrypt_raw(&plaintext, recipient, signer)?;
        let encoded = STANDARD.encode(&ciphertext);
        Ok(PREFIX_SINGLE.len() + encoded.len() <= max_chars)
    };

    if !fits(0)? {
        return Ok(0);
    }
    if fits(MAX_PROBE)? {
        return Ok(MAX_PROBE);
    }

    let mut low = 0usize;
    let mut high = MAX_PROBE;
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if fits(middle)? {
            low = middle;
        } else {
            high = middle;
        }
    }

    // Leave room for the variable-length MPI encoding of the session key.
    Ok(low.saturating_sub(CAPACITY_MARGIN))
}

/// A deterministic, deliberately low-compressibility sample of `len` ASCII
/// characters. Real chat text compresses less predictably, but a conservative
/// sample avoids overestimating the capacity of already compressed messages.
fn sample_text(len: usize) -> String {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut text = String::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let byte = b' ' + (state % 95) as u8;
        text.push(char::from(byte));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Identity;

    #[test]
    fn capacity_is_positive_and_boundary_holds() {
        let identity =
            Identity::generate("Alice", &Password::from("test".to_string())).expect("keygen");
        let passphrase = Password::from("test".to_string());

        let capacity = measure_capacity(
            identity.public_key(),
            Some((identity.secret_key(), &passphrase)),
            true,
            2000,
        )
        .expect("measure");

        assert!(capacity > 0);
        assert!(
            capacity < MAX_PROBE,
            "sample text should not be maximally compressible"
        );

        let fitting = sample_text(capacity);
        let ciphertext = encrypt_raw(
            &fitting,
            identity.public_key(),
            Some((identity.secret_key(), &passphrase)),
        )
        .expect("encrypt");
        assert!(PREFIX_SINGLE.len() + STANDARD.encode(&ciphertext).len() <= 2000);

        let too_long = sample_text(capacity + 200);
        let ciphertext = encrypt_raw(
            &too_long,
            identity.public_key(),
            Some((identity.secret_key(), &passphrase)),
        )
        .expect("encrypt");
        assert!(PREFIX_SINGLE.len() + STANDARD.encode(&ciphertext).len() > 2000);
    }
}
