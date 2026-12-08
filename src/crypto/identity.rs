//! The local identity: an Ed25519 signing key with a Curve25519 encryption
//! subkey, stored as two armored files under the configuration directory.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use pgp::composed::{
    ArmorOptions, Deserializable, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey,
    SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{CompressionAlgorithm, KeyDetails, Password};
use smallvec::smallvec;

use crate::crypto::{format_fingerprint, normalize_fingerprint};
use crate::error::Error;
use crate::paths;

/// The key pair of this device.
#[derive(Debug, Clone)]
pub struct Identity {
    secret: SignedSecretKey,
    public: SignedPublicKey,
}

impl Identity {
    /// Generates a fresh identity.
    ///
    /// The primary key is `Ed25519Legacy` (certify + sign) and the encryption
    /// subkey is `ECDH Curve25519Legacy`; AES-256, SHA-256 and ZIP compression
    /// are advertised as preferences. An empty passphrase leaves the key
    /// unprotected (file mode `0600` still applies) instead of S2K-locking it
    /// with an empty secret.
    pub fn generate(name: &str, passphrase: &Password) -> Result<Self> {
        let secret_bytes = passphrase.read();
        let passphrase_value = String::from_utf8(secret_bytes.to_vec())
            .map_err(|_| Error::KeyGeneration("passphrase is not valid UTF-8".into()))?;
        let locking = if passphrase_value.is_empty() {
            None
        } else {
            Some(passphrase_value)
        };

        let subkey = SubkeyParamsBuilder::default()
            .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
            .can_sign(false)
            .can_encrypt(EncryptionCaps::All)
            .can_authenticate(false)
            .passphrase(locking.clone())
            .build()
            .map_err(|err| Error::KeyGeneration(err.to_string()))?;

        let user_id = format!("{name} <{name}@fish.local>");
        let params = SecretKeyParamsBuilder::default()
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .can_authenticate(false)
            .primary_user_id(user_id)
            .preferred_symmetric_algorithms(smallvec![SymmetricKeyAlgorithm::AES256])
            .preferred_hash_algorithms(smallvec![HashAlgorithm::Sha256])
            .preferred_compression_algorithms(smallvec![CompressionAlgorithm::ZIP])
            .passphrase(locking)
            .subkeys(vec![subkey])
            .build()
            .map_err(|err| Error::KeyGeneration(err.to_string()))?;

        let secret = params
            .generate(rand::thread_rng())
            .map_err(|err| Error::KeyGeneration(err.to_string()))?;
        let public = secret.to_public_key();

        Ok(Self { secret, public })
    }

    /// Loads the identity from the configuration directory.
    ///
    /// No passphrase is needed to read the files: the key material stays
    /// encrypted at rest and is only unlocked for cryptographic operations.
    pub fn load() -> Result<Self> {
        let secret_path = paths::identity_secret_file()?;
        if !secret_path.exists() {
            return Err(Error::NoIdentity.into());
        }

        let secret = read_secret_key(&secret_path)?;

        let public_path = paths::identity_public_file()?;
        let public = if public_path.exists() {
            read_public_key(&public_path)?
        } else {
            // The public key is derivable, so a missing file is recoverable.
            secret.to_public_key()
        };

        Ok(Self { secret, public })
    }

    /// Writes `identity.sec.asc` and `identity.pub.asc` with mode `0600`.
    pub fn save(&self) -> Result<()> {
        let secret_path = paths::identity_secret_file()?;
        let public_path = paths::identity_public_file()?;

        paths::write_private_file(&secret_path, self.secret_armored()?.as_bytes())?;
        paths::write_private_file(&public_path, self.public_armored()?.as_bytes())?;

        Ok(())
    }

    /// Whether a secret key file already exists on this device.
    pub fn exists() -> bool {
        paths::identity_secret_file()
            .map(|path| path.exists())
            .unwrap_or(false)
    }

    pub fn public_key(&self) -> &SignedPublicKey {
        &self.public
    }

    pub fn secret_key(&self) -> &SignedSecretKey {
        &self.secret
    }

    /// Uppercase fingerprint grouped in blocks of four characters.
    pub fn public_fingerprint(&self) -> String {
        format_fingerprint(&self.public_fingerprint_normalized())
    }

    /// Fingerprint as lowercase hex without separators.
    pub fn public_fingerprint_normalized(&self) -> String {
        normalize_fingerprint(&self.public.fingerprint().to_string())
    }

    /// Armored public key ready to be shared.
    pub fn public_armored(&self) -> Result<String> {
        self.public
            .to_armored_string(ArmorOptions::default())
            .context("cannot armor the public key")
    }

    /// Armored secret key, still protected by its passphrase.
    pub fn secret_armored(&self) -> Result<String> {
        self.secret
            .to_armored_string(ArmorOptions::default())
            .context("cannot armor the secret key")
    }
}

fn read_secret_key(path: &Path) -> Result<SignedSecretKey> {
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let (key, _headers) = SignedSecretKey::from_reader_single(&bytes[..])
        .map_err(|err| Error::InvalidKey(format!("{}: {err}", path.display())))?;
    Ok(key)
}

fn read_public_key(path: &Path) -> Result<SignedPublicKey> {
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let (key, _headers) = SignedPublicKey::from_reader_single(&bytes[..])
        .map_err(|err| Error::InvalidKey(format!("{}: {err}", path.display())))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> Identity {
        Identity::generate("Alice", &Password::from("test".to_string())).expect("keygen")
    }

    #[test]
    fn generated_key_has_expected_shape() {
        let identity = identity();
        let public = identity.public_key();

        assert_eq!(public.public_subkeys.len(), 1);
        assert!(public.public_subkeys[0].algorithm().can_encrypt());
        assert!(public.algorithm().can_sign());
        assert_eq!(identity.public_fingerprint_normalized().len(), 40);
        assert_eq!(
            identity.public_fingerprint().replace(' ', "").len(),
            40,
            "grouping must preserve every hex digit"
        );
        assert!(identity
            .public_armored()
            .expect("armor")
            .contains("BEGIN PGP PUBLIC KEY BLOCK"));
        assert!(identity
            .secret_armored()
            .expect("armor")
            .contains("BEGIN PGP PRIVATE KEY BLOCK"));
    }

    #[test]
    fn armored_keys_roundtrip() {
        let identity = identity();

        let public = SignedPublicKey::from_string(&identity.public_armored().expect("armor"))
            .expect("parse public")
            .0;
        assert_eq!(public.fingerprint(), identity.public_key().fingerprint());

        let secret = SignedSecretKey::from_string(&identity.secret_armored().expect("armor"))
            .expect("parse secret")
            .0;
        assert_eq!(secret.fingerprint(), identity.secret_key().fingerprint());
    }
}
