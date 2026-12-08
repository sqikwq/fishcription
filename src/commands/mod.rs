//! Command implementations.

pub mod config;
pub mod contacts;
pub mod doctor;
pub mod init;
pub mod keys;
pub mod stubs;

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
        Commands::Encrypt { .. } => Err(stubs::not_implemented("encrypt")),
        Commands::Decrypt { .. } => Err(stubs::not_implemented("decrypt")),
        Commands::Next => Err(stubs::not_implemented("next")),
        Commands::Capacity { .. } => Err(stubs::not_implemented("capacity")),
        Commands::Watch { .. } => Err(stubs::not_implemented("watch")),
        Commands::ClearClipboard { .. } => Err(stubs::not_implemented("_clear-clipboard")),
    }
}
