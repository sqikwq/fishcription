//! `fish capacity` — how much plaintext still fits in one message.

use anyhow::Result;

use crate::cli::CapacityArgs;
use crate::config::Config;
use crate::crypto::{
    capacity::MAX_PROBE, format_fingerprint, measure_capacity, resolve_passphrase, Contacts,
    Identity,
};
use crate::error::Error;

use super::common;

pub fn run(args: CapacityArgs) -> Result<()> {
    let config = Config::load()?;
    let identity = Identity::load()?;
    let contacts = Contacts::load()?;
    let contact = common::resolve_recipient(args.to.as_deref(), &contacts)?;
    let recipient = contact.parse_key()?;

    let sign = common::sign_requested(args.no_sign, args.sign, &config);
    if sign && !common::passphrase_available() {
        return Err(Error::PassphraseRequired.into());
    }
    let max_chars = common::resolve_max_chars(None, &config)?;
    let passphrase = if sign {
        Some(resolve_passphrase("Passphrase: ", false)?)
    } else {
        None
    };
    let signer = passphrase
        .as_ref()
        .map(|passphrase| (identity.secret_key(), passphrase));

    let measured = measure_capacity(&recipient, signer, sign, max_chars)?;

    println!(
        "Recipient: {} ({})",
        contact.name,
        format_fingerprint(&contact.fingerprint)
    );
    let status = if sign { "signed" } else { "unsigned" };
    if measured >= MAX_PROBE {
        println!("Max plaintext: at least {measured} characters ({status}, limit {max_chars})");
    } else {
        println!("Max plaintext: {measured} characters ({status}, limit {max_chars})");
    }

    Ok(())
}
