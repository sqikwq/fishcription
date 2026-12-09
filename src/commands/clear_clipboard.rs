//! `fish _clear-clipboard` — delayed clipboard clearing helper.
//!
//! It runs detached after `fish decrypt` copied plaintext, so the secret does
//! not stay on the clipboard. The content is only cleared when it still matches
//! the hash captured at copy time: anything the user copied in the meantime is
//! left untouched. `--hash -` reads the hash over stdin so it never appears in
//! the process arguments.

use std::io::Read;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::cli::ClearClipboardArgs;
use crate::clipboard;

use super::common;

pub fn run(args: ClearClipboardArgs) -> Result<()> {
    let hash = if args.hash == "-" {
        let mut buffer = String::new();
        std::io::stdin()
            .read_to_string(&mut buffer)
            .context("cannot read the clipboard hash from stdin")?;
        buffer.trim().to_string()
    } else {
        args.hash.clone()
    };
    if hash.is_empty() {
        eprintln!("warning: no clipboard hash given; nothing to clear");
        return Ok(());
    }

    if args.secs > 0 {
        std::thread::sleep(Duration::from_secs(args.secs));
    }

    let clipboard = match clipboard::detect() {
        Ok(clipboard) => clipboard,
        Err(err) => {
            eprintln!("warning: clipboard is not available: {err:#}");
            return Ok(());
        }
    };

    let current = match clipboard.get() {
        Ok(text) => text,
        Err(err) => {
            eprintln!("warning: cannot read the clipboard: {err:#}");
            return Ok(());
        }
    };

    if current.is_empty() {
        return Ok(());
    }

    let current_hash = common::sha256_hex(current.as_bytes());
    if current_hash.eq_ignore_ascii_case(&hash) {
        if let Err(err) = clipboard.clear() {
            eprintln!("warning: cannot clear the clipboard: {err:#}");
        }
    }

    Ok(())
}
