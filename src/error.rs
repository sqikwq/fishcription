//! Error types shared across the CLI.

use anyhow::Error as AnyhowError;

/// Domain errors that need a stable identity (e.g. for exit codes).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unknown configuration key `{0}`")]
    UnknownConfigKey(String),

    #[error("`{0}` is a section, not a single value; specify a nested key")]
    ConfigKeyIsSection(String),

    #[error("invalid value for configuration key `{key}`: {reason}")]
    InvalidConfigValue { key: String, reason: String },

    #[error("cannot parse configuration file: {0}")]
    InvalidConfigFile(String),

    #[error("cannot parse contacts file: {0}")]
    InvalidContactsFile(String),

    #[error("clipboard is not available: {0}")]
    ClipboardUnavailable(String),

    #[error("no identity found; run `fish init` to create one")]
    NoIdentity,

    #[error("an identity already exists; use `fish init --force` to replace it")]
    IdentityExists,

    #[error("cannot generate key material: {0}")]
    KeyGeneration(String),

    #[error("invalid key: {0}")]
    InvalidKey(String),

    #[error(
        "refusing to import a private key; contacts only accept public keys \
         (use `fish key export --public` to share a public key)"
    )]
    PrivateKeyRejected,

    #[error("the key has no encryption-capable subkey; it cannot be used as a recipient")]
    NoEncryptionSubkey,

    #[error("unknown contact `{0}`")]
    UnknownContact(String),

    #[error("contact `{0}` already exists; use --force to replace it")]
    ContactExists(String),

    #[error("fingerprint mismatch: expected {expected}, got {actual}")]
    FingerprintMismatch { expected: String, actual: String },

    #[error("invalid envelope: {0}")]
    InvalidEnvelope(String),

    #[error("incomplete envelope: {0}")]
    IncompleteEnvelope(String),

    #[error("corrupted envelope: {0}")]
    CorruptedEnvelope(String),

    #[error("no fish envelope found in the input")]
    NoEnvelope,

    #[error(
        "message limit of {max_chars} characters is too small to split messages; \
         use at least {minimum}"
    )]
    MessageTooSmall { max_chars: usize, minimum: usize },

    #[error(
        "encrypted message needs {len} characters but splitting is disabled \
         (limit is {max_chars})"
    )]
    MessageTooLarge { len: usize, max_chars: usize },

    #[error(
        "cannot decrypt message: wrong passphrase or the message is not encrypted to your key"
    )]
    WrongPassphrase,

    #[error("passphrases do not match")]
    PassphraseMismatch,

    #[error("invalid ciphertext: {0}")]
    InvalidCiphertext(String),

    #[error("the signature is invalid: the message may have been modified")]
    InvalidSignature,

    #[error(
        "measuring signed capacity requires the key passphrase; set FISH_PASSPHRASE, \
         run in a terminal, or use --no-sign"
    )]
    PassphraseRequired,

    #[error("the message is empty; pass it as an argument or through stdin")]
    EmptyMessage,

    #[error(
        "no ciphertext found; pass it as an argument, copy it to the clipboard, \
         or pipe it on stdin"
    )]
    NoCiphertext,

    #[error("more than one encrypted message found; decrypt one message at a time")]
    AmbiguousCiphertext,

    #[error(
        "the message is not signed but `security.require_known_signer` is enabled; \
         run `fish config set security.require_known_signer false` to accept it"
    )]
    UnsignedMessageRejected,

    #[error(
        "the message is signed by an unknown key ({fingerprint}); add it with \
         `fish contacts add NAME KEY_OR_FILE`"
    )]
    UnknownSigner { fingerprint: String },

    #[error("no contacts yet; add one with `fish contacts add NAME KEY_OR_FILE`")]
    NoContacts,

    #[error(
        "several contacts are known; choose one with `-t NAME` (available: {})",
        names.join(", ")
    )]
    MultipleContacts { names: Vec<String> },

    #[error(
        "clipboard is not available: {0}; set FISH_CLIPBOARD_FILE to a file path \
         or install xclip/wl-clipboard"
    )]
    NoClipboard(String),

    #[error("cannot read state file: {0}")]
    InvalidStateFile(String),

    #[error("no Discord bot token found; set FISH_DISCORD_TOKEN or run `fish discord token set`")]
    DiscordMissingToken,

    #[error("the Discord bot token has an invalid format")]
    DiscordInvalidToken,

    #[error(
        "Discord API error (HTTP {status}, code {}): {message}",
        code.map(|value| value.to_string()).unwrap_or_else(|| "unknown".to_string())
    )]
    DiscordApi {
        status: u16,
        code: Option<i64>,
        message: String,
    },

    #[error("cannot reach the Discord API: {0}")]
    DiscordNetwork(String),

    #[error("invalid Discord user id `{0}`; expected 17-20 digits without a leading zero")]
    InvalidDiscordId(String),

    #[error(
        "contact `{0}` has no Discord user id; run `fish contacts add {0} KEY_OR_FILE \
         --discord-id <id>` to add one"
    )]
    MissingDiscordId(String),
}

/// Maps an error to the process exit code used by the binary.
///
/// Every user-facing error exits with `1`.
pub fn exit_code(_error: &AnyhowError) -> u8 {
    1
}
