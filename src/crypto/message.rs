//! Encryption, decryption and the signing policy.
//!
//! Messages are encrypted with AES-256 (SEIPD v1) and ZIP compression, and are
//! optionally signed with the identity's Ed25519 key. The literal data packet
//! uses binary mode on purpose: rPGP's UTF-8 mode requires CRLF line endings
//! and would therefore alter the plaintext. Binary mode preserves the exact
//! bytes, and decryption rejects payloads that are not valid UTF-8.

use std::io::Read;

use anyhow::{Context, Result};
use pgp::composed::{
    Message, MessageBuilder, SignedPublicKey, SignedPublicSubKey, SignedSecretKey,
    VerificationResult,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{CompressionAlgorithm, KeyDetails, Password, VerifyingKey};

use crate::crypto::{normalize_fingerprint, Contacts, Envelope, Identity};
use crate::error::Error;

/// How a message should be protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptPolicy {
    /// Whether signing is allowed at all.
    pub sign: bool,
    /// Maximum number of characters per wire token.
    pub max_chars: usize,
    /// Whether the message may be split across several tokens.
    pub allow_split: bool,
}

/// A protected message plus what the policy decided to do.
#[derive(Debug, Clone)]
pub struct EncryptOutcome {
    pub envelope: Envelope,
    pub signed: bool,
    pub split: bool,
    pub ciphertext_bytes: usize,
}

/// A signer discovered while decrypting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerInfo {
    /// Lowercase hex fingerprint, no separators.
    pub fingerprint: String,
    pub contact_name: Option<String>,
    pub trusted: bool,
}

/// Decrypted plaintext and its authenticity metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decrypted {
    pub text: String,
    pub signer: Option<SignerInfo>,
    /// True when the signature is cryptographically valid and the signing key
    /// is known (own identity or a contact).
    pub verified: bool,
    /// True when a signature claims to come from a known key but does not
    /// verify. This is tampering, not an unknown key, and must never be accepted
    /// through an "allow unknown signer" option.
    pub signature_invalid: bool,
}

/// Encrypts `plaintext` for `recipient`, optionally signing it.
///
/// Returns the binary OpenPGP message (not armored).
pub fn encrypt_raw(
    plaintext: &str,
    recipient: &SignedPublicKey,
    signer: Option<(&SignedSecretKey, &Password)>,
) -> Result<Vec<u8>> {
    let mut rng = rand::thread_rng();

    let mut builder = MessageBuilder::from_bytes("message", plaintext.as_bytes().to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    builder.compression(CompressionAlgorithm::ZIP);

    if let Some((key, passphrase)) = signer {
        let unlock = Password::from(passphrase.read().as_slice());
        builder.sign(&key.primary_key, unlock, HashAlgorithm::Sha256);
    }

    let encryption_subkey = encryption_subkey(recipient)?;
    builder.encrypt_to_key(&mut rng, encryption_subkey)?;

    builder
        .to_vec(&mut rng)
        .context("cannot encrypt the message")
}

/// Encrypts and turns the ciphertext into a wire envelope following `policy`.
///
/// Signing is tried first, but it is dropped automatically when the signed
/// variant would need more tokens than the unsigned one: the signed variant
/// wins only if it fits in a single message, or if both variants need the same
/// number of parts.
pub fn encrypt_auto(
    plaintext: &str,
    recipient: &SignedPublicKey,
    signer: Option<(&SignedSecretKey, &Password)>,
    policy: &EncryptPolicy,
) -> Result<EncryptOutcome> {
    encrypt_with(plaintext, recipient, signer, policy, false)
}

/// Like [`encrypt_auto`], but always produces a multi-part envelope with at
/// least two parts (`split.mode = "always"`).
pub fn encrypt_forced(
    plaintext: &str,
    recipient: &SignedPublicKey,
    signer: Option<(&SignedSecretKey, &Password)>,
    policy: &EncryptPolicy,
) -> Result<EncryptOutcome> {
    encrypt_with(plaintext, recipient, signer, policy, true)
}

fn encrypt_with(
    plaintext: &str,
    recipient: &SignedPublicKey,
    signer: Option<(&SignedSecretKey, &Password)>,
    policy: &EncryptPolicy,
    forced_split: bool,
) -> Result<EncryptOutcome> {
    let signed_cipher = match signer {
        Some(signer) if policy.sign => Some(encrypt_raw(plaintext, recipient, Some(signer))?),
        _ => None,
    };
    let unsigned_cipher = encrypt_raw(plaintext, recipient, None)?;

    let build = |ciphertext: &[u8]| {
        if forced_split {
            Envelope::forced_split(ciphertext, policy.max_chars)
        } else {
            Envelope::single(ciphertext, policy.max_chars)
        }
    };

    let signed_envelope = signed_cipher.as_deref().map(build).transpose()?;
    let unsigned_envelope = build(&unsigned_cipher)?;

    let (envelope, signed) = choose_envelope(signed_envelope, unsigned_envelope);

    if envelope.is_split() && !policy.allow_split {
        return Err(Error::MessageTooLarge {
            len: envelope.wire_len(),
            max_chars: policy.max_chars,
        }
        .into());
    }

    let ciphertext_bytes = if signed {
        signed_cipher.map(|cipher| cipher.len()).unwrap_or_default()
    } else {
        unsigned_cipher.len()
    };

    Ok(EncryptOutcome {
        split: envelope.is_split(),
        envelope,
        signed,
        ciphertext_bytes,
    })
}

/// Picks the signed variant when it needs no more parts than the unsigned one;
/// a tie keeps the signature.
fn choose_envelope(signed: Option<Envelope>, unsigned: Envelope) -> (Envelope, bool) {
    match signed {
        Some(signed) if signed.part_count() <= unsigned.part_count() => (signed, true),
        _ => (unsigned, false),
    }
}

/// Decrypts `ciphertext` with the local identity and checks signatures.
///
/// Signature policy is only reported, not enforced: the CLI layer decides
/// whether an unknown or untrusted signer is acceptable.
pub fn decrypt(ciphertext: &[u8], identity: &Identity, passphrase: &Password) -> Result<Decrypted> {
    let message = Message::from_bytes(ciphertext)
        .map_err(|err| Error::InvalidCiphertext(format!("cannot parse message: {err}")))?;

    // Messages produced by `fish` are always encrypted, but accepting a signed
    // (unencrypted) OpenPGP message lets the signature checks below report
    // tampering instead of failing with a misleading passphrase error.
    let mut message = if message.is_encrypted() {
        message
            .decrypt(passphrase, identity.secret_key())
            .map_err(|_| Error::WrongPassphrase)?
    } else {
        message
    };

    while message.is_compressed() {
        message = message
            .decompress()
            .map_err(|err| Error::InvalidCiphertext(format!("cannot decompress: {err}")))?;
    }

    let mut data = Vec::new();
    message
        .read_to_end(&mut data)
        .context("cannot read the decrypted message")?;

    let signatures = signature_fingerprints(&message);
    let candidates = signature_candidates(identity)?;
    let keys: Vec<&dyn VerifyingKey> = candidates.iter().map(|entry| entry.key.as_ref()).collect();

    let results = if message.is_signed() {
        message.verify_nested(&keys).map_err(|err| {
            Error::InvalidCiphertext(format!("cannot verify the signature: {err}"))
        })?
    } else {
        Vec::new()
    };

    let valid_fingerprints: Vec<String> = results
        .iter()
        .filter_map(|result| match result {
            VerificationResult::Valid(signature) => signature
                .issuer_fingerprint()
                .first()
                .map(|fingerprint| normalize_fingerprint(&fingerprint.to_string())),
            VerificationResult::Invalid => None,
        })
        .collect();

    let text = String::from_utf8(data)
        .map_err(|_| Error::InvalidCiphertext("the plaintext is not valid UTF-8".into()))?;

    // A signature that names a key we know but fails verification is tampering,
    // not an unknown signer. Report it explicitly so the CLI can never accept it
    // through `--allow-unknown-signer`.
    let signature_invalid = signatures.iter().any(|fingerprint| {
        candidates
            .iter()
            .any(|entry| entry.fingerprint == *fingerprint)
            && !valid_fingerprints.contains(fingerprint)
    });

    let fingerprint = valid_fingerprints
        .first()
        .cloned()
        .or_else(|| signatures.first().cloned());
    let Some(fingerprint) = fingerprint else {
        return Ok(Decrypted {
            text,
            signer: None,
            verified: false,
            signature_invalid,
        });
    };

    let known = candidates
        .iter()
        .find(|entry| entry.fingerprint == fingerprint);

    let verified = valid_fingerprints.contains(&fingerprint) && known.is_some();
    let signer = Some(SignerInfo {
        fingerprint: fingerprint.clone(),
        contact_name: known.and_then(|entry| entry.contact_name.clone()),
        // Only a verified signature may be trusted.
        trusted: verified && known.is_some_and(|entry| entry.trusted),
    });

    Ok(Decrypted {
        text,
        signer,
        verified,
        signature_invalid,
    })
}

struct Candidate {
    fingerprint: String,
    contact_name: Option<String>,
    trusted: bool,
    key: Box<dyn VerifyingKey>,
}

fn signature_candidates(identity: &Identity) -> Result<Vec<Candidate>> {
    let mut candidates = vec![Candidate {
        fingerprint: identity.public_fingerprint_normalized(),
        contact_name: None,
        trusted: true,
        key: Box::new(identity.public_key().clone()),
    }];

    let contacts = Contacts::load()?;
    for contact in contacts.sorted() {
        let Ok(key) = contact.parse_key() else {
            continue;
        };

        candidates.push(Candidate {
            fingerprint: normalize_fingerprint(&key.fingerprint().to_string()),
            contact_name: Some(contact.name.clone()),
            trusted: contact.trusted,
            key: Box::new(key.clone()),
        });

        // Signatures may be produced by signing subkeys; offer them as well so
        // the signer still maps to the contact that owns the primary key.
        for subkey in &key.public_subkeys {
            candidates.push(Candidate {
                fingerprint: normalize_fingerprint(&subkey.fingerprint().to_string()),
                contact_name: Some(contact.name.clone()),
                trusted: contact.trusted,
                key: Box::new(subkey.clone()),
            });
        }
    }

    Ok(candidates)
}

fn signature_fingerprints(message: &Message) -> Vec<String> {
    let Message::Signed { reader, .. } = message else {
        return Vec::new();
    };
    let Ok(Some(signatures)) = reader.signatures() else {
        return Vec::new();
    };

    signatures
        .iter()
        .filter_map(|packet| {
            packet
                .signature()
                .issuer_fingerprint()
                .first()
                .map(|fingerprint| normalize_fingerprint(&fingerprint.to_string()))
        })
        .collect()
}

fn encryption_subkey(recipient: &SignedPublicKey) -> Result<&SignedPublicSubKey> {
    recipient
        .public_subkeys
        .iter()
        .find(|subkey| subkey.algorithm().can_encrypt())
        .ok_or_else(|| Error::NoEncryptionSubkey.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::envelope::{parse, Parsed};

    fn identity() -> Identity {
        Identity::generate("Alice", &Password::from("secret".to_string())).expect("keygen")
    }

    fn single_ciphertext(envelope: &Envelope) -> Vec<u8> {
        let token = envelope.tokens().into_iter().next().expect("token");
        match parse(token).expect("parse") {
            Parsed::Single { ciphertext } => ciphertext,
            other => panic!("expected a single envelope, got {other:?}"),
        }
    }

    #[test]
    fn signed_roundtrip_is_verified() {
        let identity = identity();
        let passphrase = Password::from("secret".to_string());
        let policy = EncryptPolicy {
            sign: true,
            max_chars: 2000,
            allow_split: true,
        };

        let outcome = encrypt_auto(
            "Zażółć gęślą jaźń 🐟",
            identity.public_key(),
            Some((identity.secret_key(), &passphrase)),
            &policy,
        )
        .expect("encrypt");
        assert!(outcome.signed);

        let ciphertext = single_ciphertext(&outcome.envelope);
        let decrypted = decrypt(
            &ciphertext,
            &identity,
            &Password::from("secret".to_string()),
        )
        .expect("decrypt");
        assert_eq!(decrypted.text, "Zażółć gęślą jaźń 🐟");
        assert!(decrypted.verified);
        assert_eq!(
            decrypted.signer.as_ref().map(|s| s.fingerprint.as_str()),
            Some(identity.public_fingerprint_normalized().as_str())
        );
    }

    #[test]
    fn unsigned_roundtrip_has_no_signer() {
        let identity = identity();
        let policy = EncryptPolicy {
            sign: false,
            max_chars: 2000,
            allow_split: true,
        };

        let outcome = encrypt_auto("hello", identity.public_key(), None, &policy).expect("encrypt");
        assert!(!outcome.signed);

        let ciphertext = single_ciphertext(&outcome.envelope);
        let decrypted = decrypt(
            &ciphertext,
            &identity,
            &Password::from("secret".to_string()),
        )
        .expect("decrypt");
        assert_eq!(decrypted.text, "hello");
        assert!(decrypted.signer.is_none());
        assert!(!decrypted.verified);
    }

    #[test]
    fn wrong_passphrase_is_reported() {
        let identity = identity();
        let policy = EncryptPolicy {
            sign: false,
            max_chars: 2000,
            allow_split: false,
        };
        let outcome =
            encrypt_auto("secret", identity.public_key(), None, &policy).expect("encrypt");
        let ciphertext = single_ciphertext(&outcome.envelope);

        let error = decrypt(&ciphertext, &identity, &Password::from("wrong".to_string()))
            .expect_err("decryption must fail");
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error::WrongPassphrase)
        ));
    }

    #[test]
    fn corrupted_ciphertext_is_rejected() {
        let identity = identity();
        let error = decrypt(b"definitely not pgp", &identity, &Password::empty())
            .expect_err("parsing must fail");
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error::InvalidCiphertext(_))
        ));
    }

    /// Builds a signed but unencrypted OpenPGP message. Such a message can be
    /// tampered with at the literal-data level while keeping the signature
    /// packet, which is exactly the "known key but invalid signature" case.
    fn signed_message(identity: &Identity, text: &str) -> Vec<u8> {
        let mut rng = rand::thread_rng();
        let mut builder = MessageBuilder::from_bytes("message", text.as_bytes().to_vec());
        let unlock = Password::from("secret".to_string());
        builder.sign(
            &identity.secret_key().primary_key,
            unlock,
            HashAlgorithm::Sha256,
        );
        builder.to_vec(&mut rng).expect("build signed message")
    }

    #[test]
    fn tampered_signature_is_flagged_as_invalid() {
        let identity = identity();
        let text = "the quick brown fox jumps over the lazy dog";
        let mut message = signed_message(&identity, text);

        let needle = text.as_bytes();
        let position = message
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("literal data present");
        message[position] ^= 0x01;

        let decrypted = decrypt(&message, &identity, &Password::from("secret".to_string()))
            .expect("the message still decrypts");
        assert!(decrypted.signature_invalid, "tampering must be detected");
        assert!(!decrypted.verified);
        let signer = decrypted.signer.expect("issuer fingerprint is known");
        assert!(!signer.trusted, "an invalid signature is never trusted");
    }

    #[test]
    fn signed_message_is_not_flagged_as_invalid() {
        let identity = identity();
        let message = signed_message(&identity, "intact");
        let decrypted =
            decrypt(&message, &identity, &Password::from("secret".to_string())).expect("decrypt");
        assert!(!decrypted.signature_invalid);
        assert!(decrypted.verified);
    }

    #[test]
    fn forced_split_chooses_the_variant_with_fewer_parts() {
        // With max_chars = 100 the unsigned payload needs two parts while the
        // signed one (more bytes) needs three.
        let unsigned = Envelope::forced_split(&[0u8; 60], 100).expect("unsigned");
        let signed = Envelope::forced_split(&[0u8; 120], 100).expect("signed");
        assert!(signed.part_count() > unsigned.part_count());

        let (chosen, kept_signature) = choose_envelope(Some(signed), unsigned);
        assert!(!kept_signature);
        assert_eq!(chosen.part_count(), 2);

        // A tie keeps the signature.
        let unsigned = Envelope::forced_split(&[0u8; 120], 100).expect("unsigned");
        let signed = Envelope::forced_split(&[0u8; 130], 100).expect("signed");
        assert_eq!(signed.part_count(), unsigned.part_count());
        let expected_parts = signed.part_count();

        let (chosen, kept_signature) = choose_envelope(Some(signed), unsigned);
        assert!(kept_signature);
        assert_eq!(chosen.part_count(), expected_parts);
    }
}
