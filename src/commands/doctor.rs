//! `fish doctor` — environment and configuration diagnostics.

use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use anyhow::Result;

use crate::clipboard;
use crate::config::Config;
use crate::paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Ok,
    Warn,
    Fail,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Status::Ok => "OK",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        }
    }
}

struct Row {
    status: Status,
    check: &'static str,
    detail: String,
}

impl Row {
    fn new(status: Status, check: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            check,
            detail: detail.into(),
        }
    }
}

/// Runs every check, prints the report and returns the exit code (0 or 1).
pub fn run() -> Result<u8> {
    let rows = vec![
        check_directory("config dir", paths::config_dir()),
        check_directory("state dir", paths::state_dir()),
        check_config_file(),
        check_clipboard(),
        check_identity_key("secret key", paths::identity_secret_file(), true),
        check_identity_key("public key", paths::identity_public_file(), false),
        Row::new(
            Status::Ok,
            "version",
            format!("fish {}", env!("CARGO_PKG_VERSION")),
        ),
    ];

    print_table(&rows);

    let failures = rows.iter().filter(|row| row.status == Status::Fail).count();
    let warnings = rows.iter().filter(|row| row.status == Status::Warn).count();
    let ok = rows.len() - failures - warnings;
    println!();
    println!("{ok} ok, {warnings} warning(s), {failures} failure(s)");

    Ok(if failures == 0 { 0 } else { 1 })
}

fn check_directory(label: &'static str, directory: Result<PathBuf>) -> Row {
    let directory = match directory {
        Ok(directory) => directory,
        Err(err) => return Row::new(Status::Fail, label, format!("cannot resolve: {err:#}")),
    };

    if let Err(err) = paths::ensure_dir(&directory) {
        return Row::new(Status::Fail, label, format!("{err:#}"));
    }

    let probe = directory.join(format!(".fish-doctor-{}", process::id()));
    match fs::write(&probe, b"ok") {
        Ok(()) => {
            let _ = fs::remove_file(&probe);
            Row::new(Status::Ok, label, directory.display().to_string())
        }
        Err(err) => Row::new(
            Status::Fail,
            label,
            format!("{} is not writable: {err}", directory.display()),
        ),
    }
}

fn check_config_file() -> Row {
    let path = match paths::config_file() {
        Ok(path) => path,
        Err(err) => {
            return Row::new(
                Status::Fail,
                "config file",
                format!("cannot resolve: {err:#}"),
            );
        }
    };

    if !path.exists() {
        return Row::new(
            Status::Warn,
            "config file",
            format!(
                "{} not found; defaults are used until `fish config set` writes it",
                path.display()
            ),
        );
    }

    match Config::load_from(&path) {
        Ok(_) => Row::new(
            Status::Ok,
            "config file",
            format!("{} parses", path.display()),
        ),
        Err(err) => Row::new(Status::Fail, "config file", format!("{err:#}")),
    }
}

fn check_clipboard() -> Row {
    let clipboard = match clipboard::detect() {
        Ok(clipboard) => clipboard,
        Err(err) => {
            return Row::new(Status::Warn, "clipboard", format!("{err:#}"));
        }
    };

    // Keep whatever the user had on the clipboard when it is plain text.
    let previous = clipboard.get().ok();
    let token = format!("fish-doctor-{}", process::id());

    if let Err(err) = clipboard.set(&token) {
        return Row::new(Status::Warn, "clipboard", format!("cannot write: {err:#}"));
    }

    let verified = match clipboard.get() {
        Ok(text) if text == token => Ok(()),
        Ok(_) => Err("content read back differs from what was written".to_string()),
        Err(err) => Err(format!("cannot read back: {err:#}")),
    };

    match previous {
        Some(text) => {
            let _ = clipboard.set(&text);
        }
        None => {
            let _ = clipboard.clear();
        }
    }

    match verified {
        Ok(()) => Row::new(Status::Ok, "clipboard", "round-trip works"),
        Err(detail) => Row::new(Status::Fail, "clipboard", detail),
    }
}

fn check_identity_key(label: &'static str, path: Result<PathBuf>, secret: bool) -> Row {
    let path = match path {
        Ok(path) => path,
        Err(err) => return Row::new(Status::Fail, label, format!("cannot resolve: {err:#}")),
    };

    if !path.exists() {
        return Row::new(
            Status::Warn,
            label,
            format!(
                "{} is missing; `fish init` is not implemented yet",
                path.display()
            ),
        );
    }

    match (secret, permissions(path.as_path())) {
        (true, Some(mode)) if mode & 0o077 != 0 => Row::new(
            Status::Warn,
            label,
            format!(
                "{} has mode {mode:04o}, expected 0600 (run `chmod 600`)",
                path.display()
            ),
        ),
        _ => Row::new(Status::Ok, label, path.display().to_string()),
    }
}

#[cfg(unix)]
fn permissions(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;

    fs::metadata(path)
        .ok()
        .map(|metadata| metadata.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn permissions(_path: &Path) -> Option<u32> {
    None
}

fn print_table(rows: &[Row]) {
    let check_width = rows
        .iter()
        .map(|row| row.check.len())
        .max()
        .unwrap_or(0)
        .max("CHECK".len());

    println!("{:<6}  {:<check_width$}  DETAIL", "STATUS", "CHECK");
    for row in rows {
        println!(
            "{:<6}  {:<check_width$}  {}",
            row.status.label(),
            row.check,
            row.detail
        );
    }
}
