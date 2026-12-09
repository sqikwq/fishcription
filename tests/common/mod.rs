//! Shared helpers for the CLI integration tests.
//!
//! Each [`User`] owns an isolated temp directory with its own configuration,
//! state and file-backed clipboard, so tests never touch the developer's real
//! environment and never need X11/Wayland.

#![allow(dead_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Output;

use assert_cmd::Command;
use tempfile::TempDir;

pub struct User {
    root: TempDir,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub clipboard_file: PathBuf,
}

impl User {
    pub fn new() -> Self {
        let root = TempDir::new().expect("temp dir");
        let config_dir = root.path().join("config");
        let state_dir = root.path().join("state");
        let clipboard_file = root.path().join("clipboard.txt");

        Self {
            root,
            config_dir,
            state_dir,
            clipboard_file,
        }
    }

    pub fn fish(&self) -> Command {
        let mut command = assert_cmd::cargo::cargo_bin_cmd!("fish");
        command
            .env("FISH_CONFIG_DIR", &self.config_dir)
            .env("FISH_STATE_DIR", &self.state_dir)
            .env("FISH_CLIPBOARD_FILE", &self.clipboard_file)
            .env("FISH_PASSPHRASE", "test-passphrase")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME");
        command
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.fish().args(args).output().expect("run fish")
    }

    /// A plain `std::process::Command` for tests that spawn concurrently.
    pub fn command(&self) -> std::process::Command {
        let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("fish"));
        command
            .env("FISH_CONFIG_DIR", &self.config_dir)
            .env("FISH_STATE_DIR", &self.state_dir)
            .env("FISH_CLIPBOARD_FILE", &self.clipboard_file)
            .env("FISH_PASSPHRASE", "test-passphrase")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME");
        command
    }

    /// Creates the identity and returns its formatted fingerprint.
    pub fn init(&self, name: &str) -> String {
        let output = self.run(&["init", "--name", name]);
        assert!(
            output.status.success(),
            "init {name} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("utf8")
            .lines()
            .find_map(|line| line.strip_prefix("Fingerprint: "))
            .map(str::trim)
            .unwrap_or_default()
            .to_string()
    }

    pub fn public_key(&self) -> String {
        let output = self.run(&["key", "export", "--public"]);
        assert!(
            output.status.success(),
            "key export failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf8")
    }

    /// Writes a file under this user's temp directory and returns its path.
    pub fn write_file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.root.path().join(name);
        fs::write(&path, contents).expect("write helper file");
        path
    }

    /// Adds `other`'s public key as a contact named `name`.
    pub fn add_contact(&self, name: &str, other: &User) {
        let path = self.write_file(&format!("{name}.asc"), &other.public_key());
        let output = self.run(&["contacts", "add", name, path.to_str().expect("utf8 path")]);
        assert!(
            output.status.success(),
            "contacts add {name} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    pub fn clipboard_text(&self) -> String {
        fs::read_to_string(&self.clipboard_file).unwrap_or_default()
    }

    pub fn state_file(&self, name: &str) -> PathBuf {
        self.state_dir.join(name)
    }

    pub fn config_set(&self, key: &str, value: &str) {
        let output = self.run(&["config", "set", key, value]);
        assert!(
            output.status.success(),
            "config set {key}={value} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
