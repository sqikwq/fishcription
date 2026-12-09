//! `fish next` — hand out the next part of a queued multi-part message.

use anyhow::Result;

use super::common;

pub fn run() -> Result<()> {
    // Hold the lock across load-modify-save so two concurrent `next` calls can
    // never hand out the same part.
    let _lock = common::StateLock::acquire()?;

    let Some(mut outbox) = common::load_outbox()? else {
        eprintln!("no queued parts");
        return Ok(());
    };

    let Some(token) = outbox.current().map(str::to_string) else {
        common::clear_outbox()?;
        eprintln!("no queued parts");
        return Ok(());
    };

    println!("{token}");
    if common::copy_or_warn(&token) {
        eprintln!("Part {}/{} copied to clipboard.", outbox.next, outbox.total);
    }

    outbox.next += 1;
    if outbox.next > outbox.total {
        common::clear_outbox()?;
    } else {
        common::save_outbox(&outbox)?;
    }

    Ok(())
}
