//! Property-based checks for the wire-size guarantee of the envelope format.
//!
//! No cryptography is involved: random bytes stand in for ciphertext, so these
//! tests stay fast and focus on splitting, parsing and reassembly.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fishcryption::crypto::{parse, reassemble, Envelope, Parsed, PREFIX_SINGLE};
use fishcryption::error::Error;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn tokens_fit_the_limit_and_roundtrip(
        data in prop::collection::vec(any::<u8>(), 1..8000),
        max_chars in 120usize..=2000,
    ) {
        let envelope = Envelope::single(&data, max_chars).expect("encode");
        let tokens = envelope.tokens();

        for token in &tokens {
            prop_assert!(
                token.chars().count() <= max_chars,
                "token has {} chars, limit {}",
                token.chars().count(),
                max_chars
            );
        }

        let encoded_len = STANDARD.encode(&data).len();
        if PREFIX_SINGLE.len() + encoded_len > max_chars {
            prop_assert!(envelope.is_split());
            prop_assert!(tokens.len() > 1);
        } else {
            prop_assert!(!envelope.is_split());
            prop_assert_eq!(tokens.len(), 1);
        }

        let parsed: Vec<Parsed> = tokens
            .iter()
            .map(|token| parse(token).expect("parse token"))
            .collect();

        match &envelope {
            Envelope::Single(_) => {
                prop_assert_eq!(parsed.len(), 1);
                match &parsed[0] {
                    Parsed::Single { ciphertext } => prop_assert_eq!(ciphertext, &data),
                    other => prop_assert!(false, "unexpected parsed variant: {other:?}"),
                }
            }
            Envelope::Multi { .. } => {
                let restored = reassemble(&parsed).expect("reassemble");
                prop_assert_eq!(restored, data);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn limits_below_the_minimum_chunk_are_rejected(
        data in prop::collection::vec(any::<u8>(), 100..8000),
        max_chars in 1usize..=37,
    ) {
        let result = Envelope::single(&data, max_chars);
        match result {
            Ok(envelope) => prop_assert!(false, "expected MessageTooSmall, got {envelope:?}"),
            Err(err) => match err.downcast_ref::<Error>() {
                Some(Error::MessageTooSmall { .. }) => {}
                other => prop_assert!(false, "unexpected error: {other:?}"),
            },
        }
    }
}
