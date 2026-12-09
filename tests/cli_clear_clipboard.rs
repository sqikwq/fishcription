//! CLI tests for the internal `fish _clear-clipboard` helper.

mod common;

use std::fs;

use common::User;
use sha2::{Digest, Sha256};

fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

#[test]
fn clears_the_clipboard_only_when_the_hash_matches() {
    let user = User::new();

    fs::write(&user.clipboard_file, "secret").expect("seed clipboard");
    let hash = sha256_hex("secret");
    user.fish()
        .args(["_clear-clipboard", "--hash", &hash, "--secs", "0"])
        .assert()
        .success();
    assert_eq!(user.clipboard_text(), "", "clipboard should be empty");

    fs::write(&user.clipboard_file, "secret").expect("seed clipboard");
    let wrong = "0".repeat(64);
    user.fish()
        .args(["_clear-clipboard", "--hash", &wrong, "--secs", "0"])
        .assert()
        .success();
    assert_eq!(
        user.clipboard_text(),
        "secret",
        "a different hash must leave the clipboard untouched"
    );
}

#[test]
fn reads_the_hash_from_stdin() {
    let user = User::new();
    fs::write(&user.clipboard_file, "secret").expect("seed clipboard");

    user.fish()
        .args(["_clear-clipboard", "--hash", "-", "--secs", "0"])
        .write_stdin(sha256_hex("secret"))
        .assert()
        .success();
    assert_eq!(user.clipboard_text(), "");
}
