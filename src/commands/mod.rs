//! Command implementations.

pub mod capacity;
pub mod clear_clipboard;
pub mod common;
pub mod config;
pub mod contacts;
pub mod decrypt;
pub mod doctor;
pub mod encrypt;
pub mod init;
pub mod keys;
pub mod next;
pub mod watch;

use anyhow::Result;

use crate::cli::{Cli, Commands, ContactsCommands, KeyCommands};

/// Runs the parsed command line and returns the process exit code.
pub fn dispatch(cli: Cli) -> Result<u8> {
    match cli.command {
        Commands::Config { command } => {
            config::run(command)?;
            Ok(0)
        }
        Commands::Doctor => doctor::run(),
        Commands::Version => {
            println!("fish {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Commands::Init(args) => {
            init::run(args)?;
            Ok(0)
        }
        Commands::Key { command } => {
            match command {
                KeyCommands::Show(args) => keys::show(args)?,
                KeyCommands::Export(args) => keys::export(args)?,
            }
            Ok(0)
        }
        Commands::Contacts { command } => {
            match command {
                ContactsCommands::Add(args) => contacts::add(args)?,
                ContactsCommands::List => contacts::list()?,
                ContactsCommands::Remove(args) => contacts::remove(args)?,
                ContactsCommands::Trust(args) => contacts::trust(args)?,
            }
            Ok(0)
        }
        Commands::Encrypt(args) => {
            encrypt::run(args)?;
            Ok(0)
        }
        Commands::Decrypt(args) => {
            decrypt::run(args)?;
            Ok(0)
        }
        Commands::Next => {
            next::run()?;
            Ok(0)
        }
        Commands::Capacity(args) => {
            capacity::run(args)?;
            Ok(0)
        }
        Commands::Watch(args) => {
            watch::run(args)?;
            Ok(0)
        }
        Commands::ClearClipboard(args) => {
            clear_clipboard::run(args)?;
            Ok(0)
        }
    }
}
