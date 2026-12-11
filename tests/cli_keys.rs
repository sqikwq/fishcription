//! CLI tests for `fish init`, `fish key` and `fish contacts`.

use std::fs;
use std::path::PathBuf;

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

struct TestEnv {
    root: TempDir,
    config_dir: PathBuf,
    state_dir: PathBuf,
    clipboard_file: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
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

    fn fish(&self) -> Command {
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

    fn init(&self) -> String {
        let output = self
            .fish()
            .args(["init", "--name", "Alice"])
            .output()
            .expect("run init");
        assert!(
            output.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let stdout = String::from_utf8(output.stdout).expect("utf8");
        stdout
            .lines()
            .find_map(|line| line.strip_prefix("Fingerprint: "))
            .map(str::trim)
            .expect("fingerprint line")
            .to_string()
    }

    fn public_key(&self) -> String {
        let output = self
            .fish()
            .args(["key", "export", "--public"])
            .output()
            .expect("run export");
        assert!(output.status.success(), "export failed");
        String::from_utf8(output.stdout).expect("utf8")
    }

    fn write_file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.root.path().join(name);
        fs::write(&path, contents).expect("write key file");
        path
    }
}

#[test]
fn init_creates_keys_and_config() {
    let env = TestEnv::new();
    let fingerprint = env.init();

    assert_eq!(
        fingerprint.replace(' ', "").len(),
        40,
        "fingerprint should have 40 hex digits: {fingerprint}"
    );
    for path in ["identity.sec.asc", "identity.pub.asc", "config.toml"] {
        assert!(env.config_dir.join(path).exists(), "{path} was not created");
    }

    let config = fs::read_to_string(env.config_dir.join("config.toml")).expect("config");
    assert!(config.contains("name = \"Alice\""));
}

#[cfg(unix)]
#[test]
fn identity_files_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new();
    env.init();

    for path in ["identity.sec.asc", "identity.pub.asc", "contacts.toml"] {
        let full = env.config_dir.join(path);
        if !full.exists() {
            continue;
        }
        let mode = fs::metadata(&full).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{path} has mode {mode:04o}");
    }

    // contacts.toml appears after the first contact is added.
    let key_file = env.write_file("bob.asc", &env.public_key());
    env.fish()
        .args(["contacts", "add", "Bob", key_file.to_str().expect("path")])
        .assert()
        .success();
    let mode = fs::metadata(env.config_dir.join("contacts.toml"))
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "contacts.toml has mode {mode:04o}");
}

#[test]
fn second_init_requires_force() {
    let env = TestEnv::new();
    env.init();

    env.fish()
        .args(["init", "--name", "Alice"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("already exists"));

    env.fish()
        .args(["init", "--name", "Alice", "--force"])
        .assert()
        .success();
}

#[test]
fn key_export_prints_armored_blocks() {
    let env = TestEnv::new();
    env.init();

    let public = env.public_key();
    assert!(public.contains("BEGIN PGP PUBLIC KEY BLOCK"));
    assert!(!public.contains("PRIVATE KEY"));

    let output = env
        .fish()
        .args(["key", "export"])
        .output()
        .expect("run export");
    assert!(output.status.success());
    let secret = String::from_utf8(output.stdout).expect("utf8");
    assert!(secret.contains("BEGIN PGP PRIVATE KEY BLOCK"));
}

#[test]
fn contacts_add_list_remove_and_trust() {
    let env = TestEnv::new();
    let fingerprint = env.init();
    let key_file = env.write_file("bob.asc", &env.public_key());

    env.fish()
        .args(["contacts", "add", "Bob", key_file.to_str().expect("path")])
        .assert()
        .success()
        .stdout(predicate::str::contains("Added contact Bob"));

    let listing = env
        .fish()
        .args(["contacts", "list"])
        .output()
        .expect("list");
    assert!(listing.status.success());
    let listing = String::from_utf8(listing.stdout).expect("utf8");
    assert!(listing.contains("Bob"));
    assert!(
        listing.contains("no"),
        "new contacts are untrusted: {listing}"
    );

    // Trusting with a wrong fingerprint must fail.
    let wrong = "0".repeat(40);
    env.fish()
        .args(["contacts", "trust", "Bob", "--fingerprint", &wrong])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("fingerprint mismatch"));

    // A failed pinning attempt must not change the trust state.
    let listing = env
        .fish()
        .args(["contacts", "list"])
        .output()
        .expect("list");
    let listing = String::from_utf8(listing.stdout).expect("utf8");
    let bob_line = listing
        .lines()
        .find(|line| line.starts_with("Bob"))
        .expect("Bob row");
    assert!(
        bob_line.contains("no"),
        "failed fingerprint pinning changed trust: {listing}"
    );

    // Trusting with the real fingerprint works, spaces and case are ignored.
    let lower = fingerprint.to_ascii_lowercase();
    env.fish()
        .args(["contacts", "trust", "Bob", "--fingerprint", &lower])
        .assert()
        .success();

    let listing = env
        .fish()
        .args(["contacts", "list"])
        .output()
        .expect("list");
    let listing = String::from_utf8(listing.stdout).expect("utf8");
    assert!(
        listing.contains("yes"),
        "contact should be trusted: {listing}"
    );

    env.fish()
        .args(["contacts", "remove", "Bob"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Removed contact Bob"));

    env.fish()
        .args(["contacts", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("No contacts yet"));
}

#[test]
fn contacts_reject_private_keys() {
    let env = TestEnv::new();
    env.init();

    let private =
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----";
    let key_file = env.write_file("mallory.asc", private);
    env.fish()
        .args([
            "contacts",
            "add",
            "Mallory",
            key_file.to_str().expect("path"),
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("private key"));

    assert!(!env.config_dir.join("contacts.toml").exists());
}

#[test]
fn encrypt_requires_an_identity() {
    let env = TestEnv::new();

    env.fish()
        .args(["encrypt", "hello"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("no identity"));
}

#[test]
fn secret_key_output_warns_and_does_not_prompt() {
    let env = TestEnv::new();
    env.init();

    // No passphrase is needed just to print the protected secret key, and both
    // commands warn about sharing it.
    env.fish()
        .args(["key", "export"])
        .assert()
        .success()
        .stderr(predicate::str::contains("never share it"));

    env.fish()
        .args(["key", "show", "--secret"])
        .assert()
        .success()
        .stderr(predicate::str::contains("never share it"));
}

#[test]
fn contacts_add_accepts_armored_key_as_an_argument() {
    let env = TestEnv::new();
    env.init();
    let armored = env.public_key();

    env.fish()
        .args(["contacts", "add", "bob2", &armored])
        .assert()
        .success()
        .stdout(predicate::str::contains("Added contact bob2"));

    env.fish()
        .args(["contacts", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("bob2"));
}

#[test]
fn contacts_add_still_accepts_a_key_file() {
    let env = TestEnv::new();
    env.init();
    let key_file = env.write_file("bob3.asc", &env.public_key());

    env.fish()
        .args([
            "contacts",
            "add",
            "bob3",
            key_file.to_str().expect("utf8 path"),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Added contact bob3"));
}
