//! CLI tests for `fish capacity`.

mod common;

use std::process::Output;

use common::User;
use predicates::prelude::*;

fn run_capacity(user: &User, args: &[&str]) -> (Output, usize) {
    let output = user.run(args);
    assert!(
        output.status.success(),
        "capacity failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout.clone()).expect("utf8");
    let value = stdout
        .lines()
        .find_map(|line| line.strip_prefix("Max plaintext: "))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("no capacity value in: {stdout}"));
    (output, value)
}

#[test]
fn capacity_measures_known_contact_and_signing_costs_space() {
    let alice = User::new();
    let bob = User::new();
    alice.init("alice");
    bob.init("bob");
    alice.add_contact("bob", &bob);

    let (output, signed) = run_capacity(&alice, &["capacity", "-t", "bob"]);
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    assert!(stdout.contains("Recipient: bob"), "unexpected: {stdout}");
    assert!(stdout.contains("limit 2000"), "unexpected: {stdout}");
    assert!(signed > 0, "capacity should be positive");
    assert!(signed < 2000, "capacity should stay under the limit");

    let (_, unsigned) = run_capacity(&alice, &["capacity", "-t", "bob", "--no-sign"]);
    assert!(
        unsigned >= signed,
        "signing should not increase capacity: unsigned {unsigned}, signed {signed}"
    );
}

#[test]
fn capacity_reports_at_least_when_the_probe_is_saturated() {
    let alice = User::new();
    let bob = User::new();
    alice.init("alice");
    bob.init("bob");
    alice.add_contact("bob", &bob);
    alice.config_set("message.max_chars", "100000");

    let output = alice.run(&["capacity", "-t", "bob"]);
    assert!(
        output.status.success(),
        "capacity failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    assert!(
        stdout.contains("Max plaintext: at least 8192 characters"),
        "unexpected: {stdout}"
    );
}

#[test]
fn signed_capacity_without_a_terminal_or_passphrase_is_an_error() {
    let alice = User::new();
    let bob = User::new();
    alice.init("alice");
    bob.init("bob");
    alice.add_contact("bob", &bob);

    alice
        .fish()
        .env_remove("FISH_PASSPHRASE")
        .args(["capacity", "-t", "bob"])
        .write_stdin("")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("requires the key passphrase"));
}
