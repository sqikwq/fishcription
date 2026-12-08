//! `fish contacts add|list|remove|trust`.

use anyhow::Result;

use crate::cli::{ContactsAddArgs, ContactsRemoveArgs, ContactsTrustArgs};
use crate::crypto::{format_fingerprint, AddOutcome, Contacts};

pub fn add(args: ContactsAddArgs) -> Result<()> {
    let mut contacts = Contacts::load()?;
    let outcome = contacts.add(&args.name, &args.key_or_file, args.discord_id, args.force)?;

    match outcome {
        AddOutcome::Added { name, fingerprint } => {
            println!(
                "Added contact {name} ({})",
                format_fingerprint(&fingerprint)
            );
            println!("Run `fish contacts trust {name}` after verifying the fingerprint.");
        }
        AddOutcome::Replaced {
            name,
            fingerprint,
            fingerprint_changed,
        } => {
            if fingerprint_changed {
                println!(
                    "Replaced contact {name} with a new key ({})",
                    format_fingerprint(&fingerprint)
                );
                println!("The contact is untrusted until you run `fish contacts trust {name}`.");
            } else {
                println!(
                    "Updated contact {name} ({})",
                    format_fingerprint(&fingerprint)
                );
            }
        }
        AddOutcome::Updated { name, fingerprint } => {
            println!(
                "Updated contact {name} ({})",
                format_fingerprint(&fingerprint)
            );
            println!("The contact is marked as trusted.");
        }
    }

    Ok(())
}

pub fn list() -> Result<()> {
    let contacts = Contacts::load()?;

    if contacts.contacts.is_empty() {
        println!("No contacts yet. Add one with `fish contacts add NAME KEY_OR_FILE`.");
        return Ok(());
    }

    let rows: Vec<(&str, String, &str, &str)> = contacts
        .sorted()
        .into_iter()
        .map(|contact| {
            (
                contact.name.as_str(),
                format_fingerprint(&contact.fingerprint),
                if contact.trusted { "yes" } else { "no" },
                contact.discord_id.as_deref().unwrap_or("-"),
            )
        })
        .collect();

    let name_width = rows
        .iter()
        .map(|row| row.0.len())
        .max()
        .unwrap_or(0)
        .max("NAME".len());
    let fingerprint_width = rows
        .iter()
        .map(|row| row.1.len())
        .max()
        .unwrap_or(0)
        .max("FINGERPRINT".len());

    println!(
        "{:<name_width$}  {:<fingerprint_width$}  {:<7}  DISCORD ID",
        "NAME", "FINGERPRINT", "TRUSTED"
    );
    for (name, fingerprint, trusted, discord_id) in rows {
        println!(
            "{name:<name_width$}  {fingerprint:<fingerprint_width$}  {trusted:<7}  {discord_id}"
        );
    }

    Ok(())
}

pub fn remove(args: ContactsRemoveArgs) -> Result<()> {
    let mut contacts = Contacts::load()?;
    contacts.remove(&args.name)?;
    println!("Removed contact {}", args.name);
    Ok(())
}

pub fn trust(args: ContactsTrustArgs) -> Result<()> {
    let mut contacts = Contacts::load()?;
    contacts.trust(&args.name, args.fingerprint.as_deref())?;

    let fingerprint = contacts
        .find(&args.name)
        .map(|contact| format_fingerprint(&contact.fingerprint))
        .unwrap_or_default();
    println!("Trusted contact {} ({fingerprint})", args.name);
    Ok(())
}
