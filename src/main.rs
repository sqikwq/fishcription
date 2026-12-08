use std::process::ExitCode;

use clap::Parser;

use fishcryption::cli::Cli;
use fishcryption::commands;
use fishcryption::error::exit_code;

fn main() -> ExitCode {
    let cli = Cli::parse();

    match commands::dispatch(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(exit_code(&err))
        }
    }
}
