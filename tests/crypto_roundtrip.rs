//! End-to-end cryptographic roundtrips using the library directly.

use std::sync::Once;

use fishcryption::crypto::{
    decrypt, encrypt_auto, envelope::parse, EncryptPolicy, Envelope, Identity, Parsed,
};
use fishcryption::error::Error;
use pgp::types::Password;
use tempfile::TempDir;

/// `decrypt()` reads the contact list from the configuration directory, so the
/// test process points it at an isolated directory once.
fn isolated_config() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let dir = Box::leak(Box::new(TempDir::new().expect("temp dir")));
        std::env::set_var("FISH_CONFIG_DIR", dir.path());
        std::env::remove_var("XDG_CONFIG_HOME");
        std::env::remove_var("FISH_STATE_DIR");
    });
}

fn identity() -> Identity {
    Identity::generate("Alice", &Password::from("secret".to_string())).expect("keygen")
}

fn ciphertext_from(envelope: &Envelope) -> Vec<u8> {
    match envelope {
        Envelope::Single(token) => match parse(token).expect("parse single") {
            Parsed::Single { ciphertext } => ciphertext,
            other => panic!("expected single, got {other:?}"),
        },
        Envelope::Multi { parts, .. } => {
            let parsed: Vec<Parsed> = parts
                .iter()
                .map(|part| parse(part).expect("parse"))
                .collect();
            fishcryption::crypto::reassemble(&parsed).expect("reassemble")
        }
    }
}

#[test]
fn signed_roundtrip_keeps_text_and_verifies_signer() {
    isolated_config();
    let identity = identity();
    let passphrase = Password::from("secret".to_string());
    let policy = EncryptPolicy {
        sign: true,
        max_chars: 2000,
        allow_split: true,
    };
    let text = "Zażółć gęślą jaźń — emoji: 🐟🔐, symbols: !@#$%^&*()";

    let outcome = encrypt_auto(
        text,
        identity.public_key(),
        Some((identity.secret_key(), &passphrase)),
        &policy,
    )
    .expect("encrypt");
    assert!(outcome.signed);

    let ciphertext = ciphertext_from(&outcome.envelope);
    let decrypted = decrypt(
        &ciphertext,
        &identity,
        &Password::from("secret".to_string()),
    )
    .expect("decrypt");

    assert_eq!(decrypted.text, text);
    assert!(decrypted.verified);
    let signer = decrypted.signer.expect("signer");
    assert_eq!(signer.fingerprint, identity.public_fingerprint_normalized());
    assert!(signer.trusted);
}

#[test]
fn unsigned_roundtrip_has_no_signer() {
    isolated_config();
    let identity = identity();
    let policy = EncryptPolicy {
        sign: false,
        max_chars: 2000,
        allow_split: true,
    };

    let outcome =
        encrypt_auto("plain hello", identity.public_key(), None, &policy).expect("encrypt");
    assert!(!outcome.signed);

    let ciphertext = ciphertext_from(&outcome.envelope);
    let decrypted = decrypt(
        &ciphertext,
        &identity,
        &Password::from("secret".to_string()),
    )
    .expect("decrypt");

    assert_eq!(decrypted.text, "plain hello");
    assert!(decrypted.signer.is_none());
    assert!(!decrypted.verified);
}

#[test]
fn corrupted_ciphertext_is_rejected() {
    isolated_config();
    let identity = identity();

    let error = decrypt(
        b"this is not an OpenPGP message",
        &identity,
        &Password::empty(),
    )
    .expect_err("must fail");
    assert!(
        error.downcast_ref::<Error>().is_some(),
        "expected a domain error, got {error:#}"
    );
}

#[test]
fn wrong_passphrase_is_rejected() {
    isolated_config();
    let identity = identity();
    let policy = EncryptPolicy {
        sign: false,
        max_chars: 2000,
        allow_split: false,
    };

    let outcome = encrypt_auto("secret", identity.public_key(), None, &policy).expect("encrypt");
    let ciphertext = ciphertext_from(&outcome.envelope);

    let error = decrypt(&ciphertext, &identity, &Password::from("wrong".to_string()))
        .expect_err("must fail");
    assert!(matches!(
        error.downcast_ref::<Error>(),
        Some(Error::WrongPassphrase)
    ));
}
