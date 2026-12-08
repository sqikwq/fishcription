//! `fish key show` and `fish key export`.

use anyhow::Result;

use crate::cli::{KeyExportArgs, KeyShowArgs};
use crate::crypto::{resolve_passphrase, Identity};

pub fn show(args: KeyShowArgs) -> Result<()> {
    let identity = Identity::load()?;

    if args.secret && !args.public {
        // The secret is printed exactly as stored (still passphrase-protected);
        // asking for the passphrase prevents accidental exposure in a shared
        // terminal.
        let _passphrase = resolve_passphrase("Passphrase: ", false)?;
        print_armored(&identity.secret_armored()?);
    } else {
        print_armored(&identity.public_armored()?);
    }

    Ok(())
}

pub fn export(args: KeyExportArgs) -> Result<()> {
    let identity = Identity::load()?;

    if args.public {
        print_armored(&identity.public_armored()?);
    } else {
        print_armored(&identity.secret_armored()?);
    }

    Ok(())
}

fn print_armored(text: &str) {
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
}
