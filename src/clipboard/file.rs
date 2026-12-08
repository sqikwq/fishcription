//! File backed clipboard used by tests and headless environments.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::Clipboard;

/// Stores the clipboard content in a plain UTF-8 file.
#[derive(Debug, Clone)]
pub struct FileClipboard {
    path: PathBuf,
}

impl FileClipboard {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Clipboard for FileClipboard {
    fn get(&self) -> Result<String> {
        match fs::read_to_string(&self.path) {
            Ok(text) => Ok(text),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(String::new()),
            Err(err) => Err(err)
                .with_context(|| format!("cannot read clipboard file {}", self.path.display())),
        }
    }

    fn set(&self, text: &str) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("cannot create clipboard directory {}", parent.display())
                })?;
            }
        }
        fs::write(&self.path, text)
            .with_context(|| format!("cannot write clipboard file {}", self.path.display()))
    }

    fn clear(&self) -> Result<()> {
        self.set("")
    }
}
