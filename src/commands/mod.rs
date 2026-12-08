//! Command implementations.

pub mod config;
pub mod doctor;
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
        Commands::Init { .. } => Err(stubs::not_implemented("init")),
        Commands::Key { command } => Err(stubs::not_implemented(match command {
            KeyCommands::Show { .. } => "key show",
            KeyCommands::Export { .. } => "key export",
        })),
        Commands::Contacts { command } => Err(stubs::not_implemented(match command {
            ContactsCommands::Add { .. } => "contacts add",
            ContactsCommands::List => "contacts list",
            ContactsCommands::Remove { .. } => "contacts remove",
            ContactsCommands::Trust { .. } => "contacts trust",
        })),
        Commands::Encrypt { .. } => Err(stubs::not_implemented("encrypt")),
        Commands::Decrypt { .. } => Err(stubs::not_implemented("decrypt")),
        Commands::Next => Err(stubs::not_implemented("next")),
        Commands::Capacity { .. } => Err(stubs::not_implemented("capacity")),
        Commands::Watch { .. } => Err(stubs::not_implemented("watch")),
        Commands::ClearClipboard { .. } => Err(stubs::not_implemented("_clear-clipboard")),
    }
}
