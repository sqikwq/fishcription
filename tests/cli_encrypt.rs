//! CLI tests for `fish encrypt`, `fish decrypt` and `fish next`.

mod common;

use std::fs;

use common::User;
use predicates::prelude::*;

fn setup() -> (User, User) {
    let alice = User::new();
    let bob = User::new();
    alice.init("alice");
    bob.init("bob");
    alice.add_contact("bob", &bob);
    bob.add_contact("alice", &alice);
    (alice, bob)
}

/// A deterministic, low-compressibility ASCII text, so ZIP cannot shrink it
/// into a single token by accident.
fn pseudo_text(len: usize) -> String {
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    let mut text = String::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        text.push(char::from(b' ' + (state % 95) as u8));
    }
    text
}

fn encrypt(user: &User, args: &[&str]) -> Vec<String> {
    let output = user.run(args);
    assert!(
        output.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("utf8 stdout")
        .lines()
        .map(str::to_string)
        .collect()
}

fn decrypted(user: &User, token: &str) -> String {
    let output = user.run(&["decrypt", "--print", token]);
    assert!(
        output.status.success(),
        "decrypt failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("utf8 stdout")
}

#[test]
fn encrypt_single_copies_token_and_bob_decrypts() {
    let (alice, bob) = setup();

    let output = alice.run(&["encrypt", "-t", "bob", "hello world"]);
    assert!(
        output.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stderr.contains("(signed)"), "unexpected summary: {stderr}");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "expected one token, got {stdout:?}");
    let token = lines[0];
    assert!(token.starts_with("fish1."));
    assert!(token.len() <= 2000);
    assert_eq!(alice.clipboard_text(), token);

    assert_eq!(decrypted(&bob, token), "hello world\n");
}

#[test]
fn unicode_and_emoji_roundtrip() {
    let (alice, bob) = setup();
    let text = "Zażółć gęślą jaźń — emoji: 🐟🔐, symbols: !@#$%^&*()";

    let lines = encrypt(&alice, &["encrypt", "-t", "bob", text]);
    assert_eq!(lines.len(), 1);

    assert_eq!(decrypted(&bob, &lines[0]), format!("{text}\n"));
}

#[test]
fn encrypt_reads_stdin_and_strips_one_newline() {
    let (alice, bob) = setup();

    let output = alice
        .fish()
        .args(["encrypt", "-t", "bob"])
        .write_stdin("hello from stdin\n")
        .output()
        .expect("run encrypt");
    assert!(
        output.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let token = stdout.lines().next().expect("token").to_string();

    assert_eq!(decrypted(&bob, &token), "hello from stdin\n");
}

#[test]
fn empty_message_is_rejected() {
    let (alice, _bob) = setup();

    alice
        .fish()
        .args(["encrypt", "-t", "bob"])
        .write_stdin("")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("empty"));
}

#[test]
fn unsigned_messages_need_policy_relaxation() {
    let (alice, bob) = setup();

    let lines = encrypt(
        &alice,
        &["encrypt", "--no-sign", "-t", "bob", "unsigned hello"],
    );
    assert_eq!(lines.len(), 1);
    let token = &lines[0];

    // The default policy requires a known signer, so unsigned is rejected.
    bob.fish()
        .args(["decrypt", "--print", token])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("not signed"));

    bob.config_set("security.require_known_signer", "false");

    bob.fish()
        .args(["decrypt", "--print", token])
        .assert()
        .success()
        .stdout("unsigned hello\n")
        .stderr(predicate::str::contains("warning"));
}

#[test]
fn no_split_rejects_messages_over_the_limit() {
    let (alice, _bob) = setup();
    let text = pseudo_text(300);

    alice
        .fish()
        .args(["encrypt", "-t", "bob", "--no-split", "--max", "64", &text])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("splitting is disabled"));
}

#[test]
fn multi_part_encrypt_next_and_reverse_reassembly() {
    let (alice, bob) = setup();
    // A long message may drop its signature to save a part; accept unsigned
    // messages so the test checks reassembly, not the signing policy.
    bob.config_set("security.require_known_signer", "false");
    let text = pseudo_text(5000);

    let lines = encrypt(&alice, &["encrypt", "-t", "bob", &text]);
    assert!(
        lines.len() > 1,
        "expected a split message, got {} part(s)",
        lines.len()
    );
    for line in &lines {
        assert!(line.starts_with("fish1m."));
        assert!(line.len() <= 2000, "part is {} characters", line.len());
    }
    assert_eq!(alice.clipboard_text(), lines[0]);

    let outbox = alice.state_file("outbox.json");
    assert!(outbox.exists(), "outbox.json was not written");
    let state = fs::read_to_string(&outbox).expect("read outbox");
    assert!(state.contains("\"next\": 2"), "unexpected outbox: {state}");

    // `next` hands out the second part and advances the queue.
    let output = alice.run(&["next"]);
    assert!(
        output.status.success(),
        "next failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let next_token = String::from_utf8(output.stdout).expect("utf8");
    assert_eq!(next_token.trim(), lines[1]);
    assert_eq!(alice.clipboard_text(), lines[1]);

    // Feed the parts in reverse order; the last one completes the message.
    for part in lines.iter().skip(1).rev() {
        bob.fish()
            .args(["decrypt", part])
            .assert()
            .success()
            .stderr(predicate::str::contains("stored part"));
    }

    let output = bob.run(&["decrypt", "--print", &lines[0]]);
    assert!(
        output.status.success(),
        "final decrypt failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8"),
        format!("{text}\n")
    );
    assert!(
        !bob.state_file("inbox.json").exists(),
        "inbox.json should be removed after reassembly"
    );
}

#[test]
fn unknown_signer_requires_an_explicit_override() {
    let (alice, _bob) = setup();
    let carol = User::new();
    carol.init("carol");
    // Carol encrypts to Alice, but Alice does not know Carol's key.
    carol.add_contact("alice", &alice);

    let lines = encrypt(&carol, &["encrypt", "-t", "alice", "from carol"]);
    assert_eq!(lines.len(), 1);
    let token = &lines[0];

    alice
        .fish()
        .args(["decrypt", "--print", token])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("unknown key"));

    alice
        .fish()
        .args(["decrypt", "--print", "--allow-unknown-signer", token])
        .assert()
        .success()
        .stdout("from carol\n");
}

#[test]
fn next_without_a_queue_is_not_an_error() {
    let alice = User::new();

    alice
        .fish()
        .args(["next"])
        .assert()
        .success()
        .stderr(predicate::str::contains("no queued parts"));
}
