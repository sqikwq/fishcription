//! `fish key show` and `fish key export`.

use anyhow::Result;

use crate::cli::{KeyExportArgs, KeyShowArgs};
use crate::crypto::Identity;

pub fn show(args: KeyShowArgs) -> Result<()> {
    let identity = Identity::load()?;

    if args.secret && !args.public {
        // The secret is printed exactly as stored (still passphrase-protected);
        // printing it does not require unlocking it, but we warn loudly because
        // it is the most sensitive file the tool manages.
        warn_secret_key();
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
        warn_secret_key();
        print_armored(&identity.secret_armored()?);
    }

    Ok(())
}

fn warn_secret_key() {
    eprintln!("warning: this is your passphrase-protected secret key; never share it");
}

fn print_armored(text: &str) {
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
}
