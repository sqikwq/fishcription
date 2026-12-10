//! The contact list: public keys of the people we exchange messages with.
//!
//! Contacts live in `contacts.toml` inside the configuration directory and are
//! written with mode `0600`. A contact is only trusted after an explicit
//! `fish contacts trust`; new or replaced keys start untrusted (TOFU).

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::Utc;
use pgp::composed::{ArmorOptions, Deserializable, SignedPublicKey};
use pgp::types::KeyDetails;
use serde::{Deserialize, Serialize};

use crate::crypto::normalize_fingerprint;
use crate::error::Error;
use crate::paths;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contact {
    pub name: String,
    /// Lowercase hex fingerprint, no separators.
    pub fingerprint: String,
    /// Armored public key.
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discord_id: Option<String>,
    #[serde(default)]
    pub trusted: bool,
    /// RFC 3339 timestamp of the last import.
    pub added_at: String,
}

impl Contact {
    /// Parses the stored armored public key.
    pub fn parse_key(&self) -> Result<SignedPublicKey> {
        let (key, _headers) = SignedPublicKey::from_string(&self.key).map_err(|err| {
            Error::InvalidKey(format!("stored key for `{}` is invalid: {err}", self.name))
        })?;
        Ok(key)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Contacts {
    pub contacts: Vec<Contact>,
}

/// Result of a successful `contacts add`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddOutcome {
    Added {
        name: String,
        fingerprint: String,
    },
    /// An existing entry for the same name was replaced.
    Replaced {
        name: String,
        fingerprint: String,
        fingerprint_changed: bool,
    },
    /// A bare fingerprint referenced an existing contact whose metadata changed.
    Updated {
        name: String,
        fingerprint: String,
    },
}

impl Contacts {
    /// Loads the contact list; a missing file means an empty list.
    pub fn load() -> Result<Self> {
        Self::load_from(&paths::contacts_file()?)
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|err| {
                Error::InvalidContactsFile(format!("{}: {err}", path.display())).into()
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => {
                Err(err).with_context(|| format!("cannot read contacts {}", path.display()))
            }
        }
    }

    /// Writes the contact list with mode `0600`.
    pub fn save(&self) -> Result<()> {
        let path = paths::contacts_file()?;
        let text = toml::to_string_pretty(self).context("cannot serialize contacts")?;
        paths::write_private_file(&path, text.as_bytes())
    }

    pub fn find(&self, name: &str) -> Option<&Contact> {
        self.contacts.iter().find(|contact| contact.name == name)
    }

    pub fn find_by_fingerprint(&self, fingerprint: &str) -> Option<&Contact> {
        let wanted = normalize_fingerprint(fingerprint);
        self.contacts
            .iter()
            .find(|contact| contact.fingerprint == wanted)
    }

    /// Contacts sorted by name for display.
    pub fn sorted(&self) -> Vec<&Contact> {
        let mut contacts: Vec<&Contact> = self.contacts.iter().collect();
        contacts.sort_by(|left, right| left.name.cmp(&right.name));
        contacts
    }

    /// Adds or replaces a contact.
    ///
    /// `key_input` may be an armored public key, a path to a file containing
    /// one, or the fingerprint of an already known contact (used to update its
    /// metadata and mark it trusted).
    pub fn add(
        &mut self,
        name: &str,
        key_input: &str,
        discord_id: Option<String>,
        force: bool,
    ) -> Result<AddOutcome> {
        if let Some(discord_id) = discord_id.as_deref() {
            validate_discord_id(discord_id)?;
        }
        match classify_input(key_input)? {
            KeySource::Fingerprint(fingerprint) => {
                self.update_by_fingerprint(&fingerprint, discord_id)
            }
            KeySource::Armored(armored) => self.add_armored(name, &armored, discord_id, force),
        }
    }

    fn update_by_fingerprint(
        &mut self,
        fingerprint: &str,
        discord_id: Option<String>,
    ) -> Result<AddOutcome> {
        let contact = self
            .contacts
            .iter_mut()
            .find(|contact| contact.fingerprint == fingerprint)
            .ok_or_else(|| {
                Error::UnknownContact(format!("fingerprint {fingerprint} (no such contact)"))
            })?;

        if let Some(discord_id) = discord_id {
            contact.discord_id = Some(discord_id);
        }
        contact.trusted = true;
        let outcome = AddOutcome::Updated {
            name: contact.name.clone(),
            fingerprint: contact.fingerprint.clone(),
        };
        self.save()?;
        Ok(outcome)
    }

    fn add_armored(
        &mut self,
        name: &str,
        armored: &str,
        discord_id: Option<String>,
        force: bool,
    ) -> Result<AddOutcome> {
        let (key, _headers) = SignedPublicKey::from_string(armored)
            .map_err(|err| Error::InvalidKey(format!("cannot parse public key: {err}")))?;
        key.verify_bindings()
            .map_err(|err| Error::InvalidKey(format!("key self-signatures are invalid: {err}")))?;

        if !key
            .public_subkeys
            .iter()
            .any(|subkey| subkey.algorithm().can_encrypt())
        {
            return Err(Error::NoEncryptionSubkey.into());
        }

        let fingerprint = normalize_fingerprint(&key.fingerprint().to_string());
        let canonical = key
            .to_armored_string(ArmorOptions::default())
            .context("cannot armor the imported public key")?;
        let added_at = Utc::now().to_rfc3339();

        if let Some(index) = self
            .contacts
            .iter()
            .position(|contact| contact.name == name)
        {
            if !force {
                return Err(Error::ContactExists(name.to_string()).into());
            }

            let existing = &self.contacts[index];
            let fingerprint_changed = existing.fingerprint != fingerprint;
            if fingerprint_changed {
                eprintln!(
                    "warning: replacing the key for `{name}`; the fingerprint changed from {} to {}",
                    existing.fingerprint, fingerprint
                );
            }
            let discord_id = discord_id.or_else(|| existing.discord_id.clone());
            let trusted = if fingerprint_changed {
                false
            } else {
                existing.trusted
            };

            self.contacts[index] = Contact {
                name: name.to_string(),
                fingerprint: fingerprint.clone(),
                key: canonical,
                discord_id,
                trusted,
                added_at,
            };
            self.save()?;

            return Ok(AddOutcome::Replaced {
                name: name.to_string(),
                fingerprint,
                fingerprint_changed,
            });
        }

        self.contacts.push(Contact {
            name: name.to_string(),
            fingerprint: fingerprint.clone(),
            key: canonical,
            discord_id,
            trusted: false,
            added_at,
        });
        self.save()?;

        Ok(AddOutcome::Added {
            name: name.to_string(),
            fingerprint,
        })
    }

    /// Removes a contact by name.
    pub fn remove(&mut self, name: &str) -> Result<()> {
        let index = self
            .contacts
            .iter()
            .position(|contact| contact.name == name)
            .ok_or_else(|| Error::UnknownContact(name.to_string()))?;
        self.contacts.remove(index);
        self.save()
    }

    /// Marks a contact as trusted, optionally pinning the expected fingerprint.
    pub fn trust(&mut self, name: &str, expected_fingerprint: Option<&str>) -> Result<()> {
        let contact = self
            .contacts
            .iter_mut()
            .find(|contact| contact.name == name)
            .ok_or_else(|| Error::UnknownContact(name.to_string()))?;

        if let Some(expected) = expected_fingerprint {
            let expected = normalize_fingerprint(expected);
            if expected != contact.fingerprint {
                return Err(Error::FingerprintMismatch {
                    expected,
                    actual: contact.fingerprint.clone(),
                }
                .into());
            }
        }

        contact.trusted = true;
        self.save()
    }

    /// Stores the Discord user id of a known contact after validating it.
    pub fn set_discord_id(&mut self, name: &str, discord_id: &str) -> Result<()> {
        validate_discord_id(discord_id)?;
        let contact = self
            .contacts
            .iter_mut()
            .find(|contact| contact.name == name)
            .ok_or_else(|| Error::UnknownContact(name.to_string()))?;
        contact.discord_id = Some(discord_id.to_string());
        self.save()
    }

    /// Discord user id of `name`, when one has been stored.
    pub fn discord_id(&self, name: &str) -> Option<&str> {
        self.find(name)
            .and_then(|contact| contact.discord_id.as_deref())
    }
}

/// A Discord snowflake is a 17-20 digit number without leading zeros.
pub fn validate_discord_id(discord_id: &str) -> Result<()> {
    let valid = (17..=20).contains(&discord_id.len())
        && !discord_id.starts_with('0')
        && discord_id.bytes().all(|byte| byte.is_ascii_digit());
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidDiscordId(discord_id.to_string()).into())
    }
}

#[derive(Debug)]
enum KeySource {
    Armored(String),
    Fingerprint(String),
}

fn classify_input(input: &str) -> Result<KeySource> {
    let trimmed = input.trim();

    if looks_like_private_key(trimmed) {
        return Err(Error::PrivateKeyRejected.into());
    }
    if trimmed.contains("BEGIN PGP PUBLIC KEY BLOCK") {
        return Ok(KeySource::Armored(trimmed.to_string()));
    }

    let path = Path::new(trimmed);
    if path.is_file() {
        let text = fs::read_to_string(path)
            .with_context(|| format!("cannot read key file {}", path.display()))?;
        if looks_like_private_key(&text) {
            return Err(Error::PrivateKeyRejected.into());
        }
        if text.contains("BEGIN PGP PUBLIC KEY BLOCK") {
            return Ok(KeySource::Armored(text));
        }
        return Err(Error::InvalidKey(format!(
            "{} does not contain an armored public key",
            path.display()
        ))
        .into());
    }

    if is_fingerprint(trimmed) {
        return Ok(KeySource::Fingerprint(normalize_fingerprint(trimmed)));
    }

    Err(Error::InvalidKey(
        "expected an armored public key, a path to a key file, or a 40 character fingerprint"
            .to_string(),
    )
    .into())
}

fn looks_like_private_key(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    upper.contains("BEGIN PGP PRIVATE KEY BLOCK") || upper.contains("BEGIN PGP SECRET KEY BLOCK")
}

fn is_fingerprint(input: &str) -> bool {
    let normalized = normalize_fingerprint(input);
    normalized.len() == 40 && normalized.chars().all(|ch| ch.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(name: &str, fingerprint: &str) -> Contact {
        Contact {
            name: name.to_string(),
            fingerprint: fingerprint.to_string(),
            key: String::new(),
            discord_id: None,
            trusted: false,
            added_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn fingerprint_normalisation_ignores_separators_and_case() {
        let fp = "0123456789ABCDEF0123456789ABCDEF01234567";
        let spaced = "0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567";

        assert_eq!(normalize_fingerprint(fp), fp.to_ascii_lowercase());
        assert_eq!(normalize_fingerprint(spaced), fp.to_ascii_lowercase());
        assert!(is_fingerprint(spaced));
        assert!(!is_fingerprint("too-short"));
    }

    #[test]
    fn private_key_blocks_are_rejected() {
        let armored = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n...";
        let error = classify_input(armored).expect_err("must reject private keys");
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error::PrivateKeyRejected)
        ));
    }

    #[test]
    fn find_and_sort() {
        let contacts = Contacts {
            contacts: vec![
                contact("Zoe", "aa"),
                contact("Alice", "bb"),
                contact("Bob", "cc"),
            ],
        };

        assert_eq!(
            contacts.find("Alice").map(|c| c.name.as_str()),
            Some("Alice")
        );
        assert!(contacts.find("Nobody").is_none());
        assert_eq!(
            contacts.find_by_fingerprint("BB").map(|c| c.name.as_str()),
            Some("Alice")
        );
        let names: Vec<&str> = contacts.sorted().iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["Alice", "Bob", "Zoe"]);
    }

    #[test]
    fn toml_roundtrip() {
        let contacts = Contacts {
            contacts: vec![contact("Alice", "abcd")],
        };
        let text = toml::to_string_pretty(&contacts).expect("serialize");
        assert!(text.contains("trusted = false"));
        let parsed: Contacts = toml::from_str(&text).expect("parse");
        assert_eq!(parsed, contacts);
    }

    #[test]
    fn discord_id_roundtrips_and_is_omitted_when_absent() {
        let with_id = Contacts {
            contacts: vec![Contact {
                discord_id: Some("123456789012345678".to_string()),
                ..contact("Alice", "abcd")
            }],
        };
        let text = toml::to_string_pretty(&with_id).expect("serialize");
        assert!(text.contains("discord_id = \"123456789012345678\""));
        let parsed: Contacts = toml::from_str(&text).expect("parse");
        assert_eq!(parsed, with_id);

        let without_id = Contacts {
            contacts: vec![contact("Bob", "ef01")],
        };
        let text = toml::to_string_pretty(&without_id).expect("serialize");
        assert!(!text.contains("discord_id"));
        let parsed: Contacts = toml::from_str(&text).expect("parse");
        assert_eq!(parsed, without_id);
    }

    #[test]
    fn discord_ids_are_validated_as_snowflakes() {
        for valid in [
            "12345678901234567",
            "123456789012345678",
            "12345678901234567890",
        ] {
            validate_discord_id(valid).expect("valid id");
        }

        for invalid in [
            "",
            "1234567890123456",
            "123456789012345678901",
            "012345678901234567",
            "12345678901234567a",
            "-12345678901234567",
            "12345 678901234567",
        ] {
            let error = validate_discord_id(invalid).expect_err("invalid id");
            assert!(matches!(
                error.downcast_ref::<Error>(),
                Some(Error::InvalidDiscordId(_))
            ));
        }
    }
}
