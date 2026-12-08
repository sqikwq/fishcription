//! Clipboard abstraction.
//!
//! The rest of the program only talks to [`Clipboard`]. [`detect`] picks the
//! file backed implementation when `FISH_CLIPBOARD_FILE` is set (tests, headless
//! machines) and the system clipboard otherwise.

use anyhow::{anyhow, Result};

pub mod arboard_backend;
pub mod file;

/// Environment variable that redirects the clipboard to a plain file.
pub const FILE_ENV_VAR: &str = "FISH_CLIPBOARD_FILE";

pub trait Clipboard: Send + Sync {
    /// Returns the current clipboard text (`""` when empty).
    fn get(&self) -> Result<String>;
    /// Replaces the clipboard content.
    fn set(&self, text: &str) -> Result<()>;
    /// Empties the clipboard.
    fn clear(&self) -> Result<()>;
}

/// Selects the clipboard backend for this process.
pub fn detect() -> Result<Box<dyn Clipboard>> {
    if let Some(path) = std::env::var_os(FILE_ENV_VAR).filter(|value| !value.is_empty()) {
        return Ok(Box::new(file::FileClipboard::new(path)));
    }

    match arboard_backend::ArboardClipboard::new() {
        Ok(clipboard) => Ok(Box::new(clipboard)),
        Err(err) => Err(anyhow!(
            "{err}; set {FILE_ENV_VAR} to a file path or install xclip/wl-clipboard"
        )),
    }
}
