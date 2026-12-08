//! System clipboard backend built on `arboard`.
//!
//! `arboard::Clipboard` is not `Sync`, so it is guarded by a mutex and the
//! wrapper is used from a single place at a time.

use std::sync::{Mutex, MutexGuard};

use anyhow::{anyhow, Result};

use super::Clipboard;
use crate::error::Error;

pub struct ArboardClipboard {
    inner: Mutex<arboard::Clipboard>,
}

impl ArboardClipboard {
    pub fn new() -> Result<Self> {
        let clipboard = arboard::Clipboard::new()
            .map_err(|err| Error::ClipboardUnavailable(err.to_string()))?;
        Ok(Self {
            inner: Mutex::new(clipboard),
        })
    }

    fn handle(&self) -> Result<MutexGuard<'_, arboard::Clipboard>> {
        self.inner
            .lock()
            .map_err(|_| anyhow!("clipboard lock is poisoned"))
    }
}

impl Clipboard for ArboardClipboard {
    fn get(&self) -> Result<String> {
        let mut clipboard = self.handle()?;
        clipboard
            .get_text()
            .map_err(|err| anyhow!("cannot read the clipboard: {err}"))
    }

    fn set(&self, text: &str) -> Result<()> {
        let mut clipboard = self.handle()?;
        clipboard
            .set_text(text.to_owned())
            .map_err(|err| anyhow!("cannot write the clipboard: {err}"))
    }

    fn clear(&self) -> Result<()> {
        let mut clipboard = self.handle()?;
        clipboard
            .clear()
            .map_err(|err| anyhow!("cannot clear the clipboard: {err}"))
    }
}
