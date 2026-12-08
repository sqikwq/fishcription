//! `fish config` implementation.

use anyhow::Result;

use crate::cli::ConfigCommands;
use crate::config::Config;

pub fn run(command: ConfigCommands) -> Result<()> {
    match command {
        ConfigCommands::Get { key } => {
            let config = Config::load()?;
            println!("{}", config.get(&key)?);
        }
        ConfigCommands::Set { key, value } => {
            let mut config = Config::load()?;
            config.set(&key, &value)?;
            config.save()?;
        }
        ConfigCommands::List => {
            let config = Config::load()?;
            let mut text = config.to_toml()?;
            if !text.ends_with('\n') {
                text.push('\n');
            }
            print!("{text}");
        }
    }

    Ok(())
}
