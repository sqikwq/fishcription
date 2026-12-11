//! Command line definition.
//!
//! Every command of the finished tool is declared here so `--help` output is
//! complete from day one.

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "fish",
    version,
    about = "Encrypt and decrypt PGP messages from the terminal",
    long_about = "fish talks to a Discord channel through ciphertext and keeps PGP keys on \
                  this device. Configuration lives in config.toml, runtime state in the \
                  XDG state directory.",
    propagate_version = true,
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Create the local identity (key pair and configuration)
    Init(InitArgs),
    /// Inspect and export your PGP key
    Key {
        #[command(subcommand)]
        command: KeyCommands,
    },
    /// Manage the people you exchange messages with
    Contacts {
        #[command(subcommand)]
        command: ContactsCommands,
    },
    /// Inspect the Discord bot account and manage its token
    Discord {
        #[command(subcommand)]
        command: DiscordCommands,
    },
    /// Encrypt a message for a contact
    Encrypt(EncryptArgs),
    /// Encrypt a message and send it to a contact over Discord
    Send(SendArgs),
    /// Decrypt a message from a contact
    Decrypt(DecryptArgs),
    /// Print and copy the next queued part of the current outgoing message
    Next,
    /// Show how many characters still fit in one message
    Capacity(CapacityArgs),
    /// Watch the inbox and print new messages
    Watch(WatchArgs),
    /// Check configuration, directories, clipboard and keys
    Doctor,
    /// Read and write configuration values
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
    /// Print version information
    Version,
    /// Internal helper used to clear the clipboard after a delay
    #[command(name = "_clear-clipboard", hide = true)]
    ClearClipboard(ClearClipboardArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Name stored in the configuration (defaults to the system user name)
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,

    /// Overwrite an existing identity
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Subcommand)]
pub enum KeyCommands {
    /// Print the key material
    Show(KeyShowArgs),
    /// Export the key in armored form
    Export(KeyExportArgs),
}

#[derive(Debug, Args)]
pub struct KeyShowArgs {
    /// Show the public key
    #[arg(long, conflicts_with = "secret")]
    pub public: bool,

    /// Show the secret key
    #[arg(long)]
    pub secret: bool,
}

#[derive(Debug, Args)]
pub struct KeyExportArgs {
    /// Export the public key instead of the secret key
    #[arg(long)]
    pub public: bool,
}

#[derive(Debug, Subcommand)]
pub enum ContactsCommands {
    /// Add a contact by name
    Add(ContactsAddArgs),
    /// List known contacts
    List,
    /// Remove a contact
    Remove(ContactsRemoveArgs),
    /// Mark a contact as trusted, optionally pinning a fingerprint
    Trust(ContactsTrustArgs),
}

#[derive(Debug, Args)]
pub struct ContactsAddArgs {
    /// Contact name
    pub name: String,

    /// Public key: armored text, file path or fingerprint
    #[arg(value_name = "KEY_OR_FILE", allow_hyphen_values = true)]
    pub key_or_file: String,

    /// Discord user id of the contact
    #[arg(long, value_name = "ID")]
    pub discord_id: Option<String>,

    /// Replace an existing contact without asking
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct ContactsRemoveArgs {
    /// Contact name
    pub name: String,
}

#[derive(Debug, Args)]
pub struct ContactsTrustArgs {
    /// Contact name
    pub name: String,

    /// Expected fingerprint; refuses to trust when it does not match
    #[arg(long, value_name = "FP")]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum DiscordCommands {
    /// Print the bot account the stored token belongs to
    Whoami,
    /// Watch Discord DMs for encrypted messages
    Watch(DiscordWatchArgs),
    /// Manage the stored bot token
    Token {
        #[command(subcommand)]
        command: DiscordTokenCommands,
    },
}

#[derive(Debug, Subcommand)]
pub enum DiscordTokenCommands {
    /// Read and store a bot token (stdin, or --token)
    Set(DiscordTokenSetArgs),
    /// Remove the stored bot token
    Clear,
}

#[derive(Debug, Args)]
pub struct DiscordTokenSetArgs {
    /// Bot token; read from stdin when omitted (recommended)
    #[arg(long, value_name = "TOKEN")]
    pub token: Option<String>,
}

#[derive(Debug, Args)]
pub struct DiscordWatchArgs {
    /// Poll interval in seconds (defaults to discord.poll_interval_secs)
    #[arg(long, value_name = "SECS")]
    pub interval: Option<u64>,

    /// Process pending messages once and exit
    #[arg(long)]
    pub once: bool,

    /// Print the plaintext to stdout (it is still copied to the clipboard)
    #[arg(long)]
    pub print: bool,

    /// Accept signatures from keys that are not in the contact list
    #[arg(long)]
    pub allow_unknown_signer: bool,

    /// Process existing DM history when a channel has no cursor yet
    #[arg(long)]
    pub backfill: bool,
}

#[derive(Debug, Args)]
pub struct SendArgs {
    /// Recipient contact name; a leading `@` is accepted
    pub recipient: String,

    /// Message text; read from stdin when omitted
    #[arg(allow_hyphen_values = true)]
    pub text: Option<String>,

    /// Do not sign the message
    #[arg(long, conflicts_with = "sign")]
    pub no_sign: bool,

    /// Sign the message (default); dropped automatically if it would exceed the
    /// character limit or require more parts
    #[arg(long)]
    pub sign: bool,

    /// Do not copy the ciphertext to the clipboard
    #[arg(long)]
    pub no_copy: bool,

    /// Never split the output, even when it exceeds the size limit
    #[arg(long)]
    pub no_split: bool,

    /// Override the maximum number of characters per message
    #[arg(long, value_name = "N")]
    pub max: Option<u64>,

    /// Fail instead of falling back to the clipboard when Discord rejects the DM
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Args)]
pub struct EncryptArgs {
    /// Message text; read from stdin when omitted
    #[arg(allow_hyphen_values = true)]
    pub text: Option<String>,

    /// Encrypt for this contact only
    #[arg(short = 't', long = "to", value_name = "NAME")]
    pub to: Option<String>,

    /// Do not sign the message
    #[arg(long, conflicts_with = "sign")]
    pub no_sign: bool,

    /// Sign the message (default); dropped automatically if it would exceed the
    /// character limit or require more parts
    #[arg(long)]
    pub sign: bool,

    /// Do not copy the ciphertext to the clipboard
    #[arg(long)]
    pub no_copy: bool,

    /// Never split the output, even when it exceeds the size limit
    #[arg(long)]
    pub no_split: bool,

    /// Override the maximum number of characters per message
    #[arg(long, value_name = "N")]
    pub max: Option<u64>,
}

#[derive(Debug, Args)]
pub struct DecryptArgs {
    /// Ciphertext; read from stdin when omitted
    pub text: Option<String>,

    /// Do not copy the plaintext to the clipboard
    #[arg(long)]
    pub no_copy: bool,

    /// Skip signature verification
    #[arg(long)]
    pub no_verify: bool,

    /// Accept signatures from keys that are not in the contact list
    #[arg(long)]
    pub allow_unknown_signer: bool,

    /// Print the plaintext even when it was copied to the clipboard
    #[arg(long)]
    pub print: bool,
}

#[derive(Debug, Args)]
pub struct CapacityArgs {
    /// Measure for this contact only
    #[arg(short = 't', long = "to", value_name = "NAME")]
    pub to: Option<String>,

    /// Estimate the capacity assuming a signed message
    #[arg(long, conflicts_with = "no_sign")]
    pub sign: bool,

    /// Estimate the capacity assuming an unsigned message
    #[arg(long)]
    pub no_sign: bool,
}

#[derive(Debug, Args)]
pub struct WatchArgs {
    /// Polling interval in milliseconds
    #[arg(long, value_name = "N", default_value_t = 1000)]
    pub interval_ms: u64,

    /// Process the current inbox once and exit
    #[arg(long)]
    pub once: bool,

    /// Do not print the plaintext; still copy it to the clipboard
    #[arg(long)]
    pub no_print: bool,

    /// Accept signatures from keys that are not in the contact list
    #[arg(long)]
    pub allow_unknown_signer: bool,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommands {
    /// Print a single value
    Get {
        /// Dot-separated key, e.g. security.sign_by_default
        key: String,
    },
    /// Write a single value
    Set {
        /// Dot-separated key, e.g. security.sign_by_default
        key: String,
        /// New value; parsed using the type of the current value
        value: String,
    },
    /// Print the whole configuration as TOML
    List,
}

#[derive(Debug, Args)]
pub struct ClearClipboardArgs {
    /// Hash of the clipboard content that should be cleared, or `-` to read it from stdin
    #[arg(long, value_name = "HASH", allow_hyphen_values = true)]
    pub hash: String,

    /// Delay in seconds
    #[arg(long, value_name = "SECS")]
    pub secs: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contacts_add_accepts_armored_key_as_a_single_argument() {
        let armored =
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----";
        let cli = Cli::try_parse_from(["fish", "contacts", "add", "bob", armored]).expect("parse");

        match cli.command {
            Commands::Contacts {
                command: ContactsCommands::Add(args),
            } => {
                assert_eq!(args.name, "bob");
                assert_eq!(args.key_or_file, armored);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn encrypt_text_may_start_with_a_hyphen_and_flags_still_parse() {
        let cli = Cli::try_parse_from(["fish", "encrypt", "-t", "bob", "-hello"])
            .expect("parse text starting with a hyphen");
        match cli.command {
            Commands::Encrypt(args) => {
                assert_eq!(args.text.as_deref(), Some("-hello"));
                assert_eq!(args.to.as_deref(), Some("bob"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["fish", "encrypt", "hello", "--no-sign"])
            .expect("parse a flag after the text");
        match cli.command {
            Commands::Encrypt(args) => {
                assert_eq!(args.text.as_deref(), Some("hello"));
                assert!(args.no_sign);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
