//! CLI tests for `fish encrypt`, `fish decrypt`, `fish next` and `fish watch`.

mod common;

use std::fs;
use std::process::Output;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::User;
use pgp::composed::{Deserializable, MessageBuilder, SignedSecretKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::Password;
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

fn decrypt(user: &User, args: &[&str]) -> Output {
    user.run(args)
}

fn expect_stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "command failed: {}",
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

    assert_eq!(
        expect_stdout(decrypt(&bob, &["decrypt", "--print", token])),
        "hello world"
    );
}

#[test]
fn unicode_and_emoji_roundtrip() {
    let (alice, bob) = setup();
    let text = "Zażółć gęślą jaźń — emoji: 🐟🔐, symbols: !@#$%^&*()";

    let lines = encrypt(&alice, &["encrypt", "-t", "bob", text]);
    assert_eq!(lines.len(), 1);

    assert_eq!(
        expect_stdout(decrypt(&bob, &["decrypt", "--print", &lines[0]])),
        text
    );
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

    assert_eq!(
        expect_stdout(decrypt(&bob, &["decrypt", "--print", &token])),
        "hello from stdin"
    );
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
        .stdout("unsigned hello")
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
fn split_mode_never_from_config_rejects_long_messages() {
    let (alice, _bob) = setup();
    alice.config_set("split.mode", "never");
    let text = pseudo_text(5000);

    alice
        .fish()
        .args(["encrypt", "-t", "bob", &text])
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

    assert_eq!(
        expect_stdout(decrypt(&bob, &["decrypt", "--print", &lines[0]])),
        text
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
        .stdout("from carol");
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

#[test]
fn print_is_byte_exact_and_still_copies() {
    let (alice, bob) = setup();
    let text = "line one\nline two\n";
    let lines = encrypt(&alice, &["encrypt", "-t", "bob", text]);

    let stdout = expect_stdout(decrypt(&bob, &["decrypt", "--print", &lines[0]]));
    assert_eq!(stdout, text, "stdout must be byte-for-byte identical");
    assert_eq!(bob.clipboard_text(), text, "--print must still copy");
}

#[test]
fn decrypt_no_copy_leaves_the_clipboard_untouched() {
    let (alice, bob) = setup();
    fs::write(&bob.clipboard_file, "keep me").expect("seed clipboard");
    let lines = encrypt(&alice, &["encrypt", "-t", "bob", "no copy please"]);

    let stdout = expect_stdout(decrypt(
        &bob,
        &["decrypt", "--print", "--no-copy", &lines[0]],
    ));
    assert_eq!(stdout, "no copy please");
    assert_eq!(bob.clipboard_text(), "keep me");
}

/// Builds a signed (unencrypted) OpenPGP message and corrupts one plaintext
/// byte, so the signature is invalid even though the packet parses.
fn tampered_token(user: &User, text: &str) -> String {
    let armored =
        fs::read_to_string(user.config_dir.join("identity.sec.asc")).expect("read secret key");
    let (key, _headers) = SignedSecretKey::from_string(&armored).expect("parse secret key");

    let mut rng = rand::thread_rng();
    let mut builder = MessageBuilder::from_bytes("message", text.as_bytes().to_vec());
    builder.sign(
        &key.primary_key,
        Password::from("test-passphrase"),
        HashAlgorithm::Sha256,
    );
    let mut bytes = builder.to_vec(&mut rng).expect("build signed message");

    let position = bytes
        .windows(text.len())
        .position(|window| window == text.as_bytes())
        .expect("literal payload present");
    bytes[position] ^= 0x01;

    format!("fish1.{}", STANDARD.encode(bytes))
}

#[test]
fn tampered_signature_is_rejected_and_cannot_be_allowed() {
    let bob = User::new();
    bob.init("bob");
    let text = "transfer 10 coins";
    let token = tampered_token(&bob, text);

    bob.fish()
        .args(["decrypt", "--print", &token])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("signature is invalid"));

    // `--allow-unknown-signer` must not bypass a broken signature.
    bob.fish()
        .args(["decrypt", "--print", "--allow-unknown-signer", &token])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("signature is invalid"));

    // `--no-verify` still exposes the (tampered) plaintext, as documented.
    let mut tampered = text.as_bytes().to_vec();
    tampered[0] ^= 0x01;
    let expected = String::from_utf8(tampered).expect("utf8");
    bob.fish()
        .args(["decrypt", "--print", "--no-verify", &token])
        .assert()
        .success()
        .stdout(expected);
}

#[test]
fn multi_encrypt_without_copy_still_queues_parts() {
    let (alice, _bob) = setup();
    let text = pseudo_text(5000);

    let lines = encrypt(&alice, &["encrypt", "-t", "bob", "--no-copy", &text]);
    assert!(lines.len() > 1);
    assert_eq!(alice.clipboard_text(), "", "clipboard must stay empty");
    assert!(
        alice.state_file("outbox.json").exists(),
        "a split message must populate outbox.json even with --no-copy"
    );
}

#[test]
fn new_multi_encrypt_replaces_the_outbox() {
    let (alice, _bob) = setup();
    let first = encrypt(&alice, &["encrypt", "-t", "bob", &pseudo_text(5000)]);
    assert!(first.len() > 1);
    let first_state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(alice.state_file("outbox.json")).expect("read"))
            .expect("json");
    let first_id = first_state["id"].as_str().expect("id").to_string();
    assert_eq!(first_state["next"], 2);

    let second = encrypt(&alice, &["encrypt", "-t", "bob", &pseudo_text(5001)]);
    assert!(second.len() > 1);
    let second_state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(alice.state_file("outbox.json")).expect("read"))
            .expect("json");
    assert_ne!(first_id, second_state["id"].as_str().expect("id"));
    assert_eq!(second_state["next"], 2);
    assert_eq!(
        second_state["parts"].as_array().expect("parts").len(),
        second.len()
    );
}

#[test]
fn corrupted_inbox_state_is_reported() {
    let (alice, bob) = setup();
    let lines = encrypt(&alice, &["encrypt", "-t", "bob", &pseudo_text(5000)]);
    assert!(lines.len() > 1);
    fs::create_dir_all(&bob.state_dir).expect("create state dir");
    fs::write(bob.state_file("inbox.json"), "this is not json").expect("corrupt inbox");

    bob.fish()
        .args(["decrypt", &lines[0]])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("state file"));
}

#[test]
fn failed_decrypt_keeps_collected_parts() {
    let bob = User::new();
    bob.init("bob");

    // A well-formed envelope around bytes that are not an OpenPGP message:
    // reassembly succeeds, decryption fails.
    let envelope =
        fishcryption::crypto::Envelope::forced_split(&[0u8; 128], 1000).expect("envelope");
    let tokens = envelope.tokens().join(" ");

    bob.fish()
        .args(["decrypt", &tokens])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("the collected parts are kept"));
    assert!(
        bob.state_file("inbox.json").exists(),
        "complete parts must be kept after a failed decrypt"
    );
}

#[test]
fn truncated_part_is_detected_not_stored() {
    let (alice, bob) = setup();
    let lines = encrypt(&alice, &["encrypt", "-t", "bob", &pseudo_text(5000)]);
    assert!(lines.len() > 2);

    let mut truncated = lines.clone();
    let last = truncated.last_mut().expect("last part");
    last.pop();
    let pasted = truncated.join(" ");

    bob.fish()
        .args(["decrypt", &pasted])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("characters, expected"))
        .stderr(predicate::str::contains("stored part").not());
}

#[test]
fn watch_once_reassembles_parts_pasted_together() {
    let (alice, bob) = setup();
    let text = pseudo_text(5000);
    let lines = encrypt(&alice, &["encrypt", "-t", "bob", &text]);
    assert!(lines.len() > 1);
    // A long message may drop its signature to save a part; accept that here so
    // the test stays about reassembly rather than signature policy.
    bob.config_set("security.require_known_signer", "false");

    fs::write(&bob.clipboard_file, lines.join(" ")).expect("seed clipboard");
    let output = bob.run(&["watch", "--once"]);
    assert_eq!(expect_stdout(output), text);
    assert!(!bob.state_file("inbox.json").exists());
}

#[test]
fn watch_does_not_repeat_failed_content() {
    let bob = User::new();
    bob.init("bob");
    // Parses as a single envelope but is not a valid OpenPGP message.
    fs::write(&bob.clipboard_file, "fish1.AAAA").expect("seed clipboard");

    let first = bob.run(&["watch", "--once"]);
    assert!(first.status.success());
    assert!(
        String::from_utf8_lossy(&first.stderr).contains("warning"),
        "first pass should warn"
    );

    let second = bob.run(&["watch", "--once"]);
    assert!(second.status.success());
    assert!(second.stdout.is_empty(), "second pass must not print");
    assert!(
        second.stderr.is_empty(),
        "second pass must not repeat the error: {}",
        String::from_utf8_lossy(&second.stderr)
    );
}

#[test]
fn watch_rejects_unsigned_messages_by_default() {
    let (alice, bob) = setup();
    let lines = encrypt(
        &alice,
        &["encrypt", "--no-sign", "-t", "bob", "unsigned watch"],
    );
    fs::write(&bob.clipboard_file, &lines[0]).expect("seed clipboard");

    let output = bob.run(&["watch", "--once"]);
    assert!(output.status.success());
    assert!(output.stdout.is_empty(), "rejected plaintext was printed");
    assert!(String::from_utf8_lossy(&output.stderr).contains("not signed"));
    assert_eq!(
        bob.clipboard_text(),
        lines[0],
        "rejected plaintext was copied"
    );
}

#[test]
fn watch_rejects_unknown_signers_unless_allowed() {
    let alice = User::new();
    alice.init("alice");
    let carol = User::new();
    carol.init("carol");
    carol.add_contact("alice", &alice);
    let lines = encrypt(&carol, &["encrypt", "-t", "alice", "from carol"]);
    fs::write(&alice.clipboard_file, &lines[0]).expect("seed clipboard");

    let output = alice.run(&["watch", "--once"]);
    assert!(output.status.success());
    assert!(output.stdout.is_empty(), "unknown signer was delivered");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown key"));
    assert!(stderr.contains("--allow-unknown-signer"));
    assert_eq!(alice.clipboard_text(), lines[0]);

    fs::remove_file(alice.state_file("seen.json")).expect("reset seen");
    let output = alice.run(&["watch", "--once", "--allow-unknown-signer"]);
    assert_eq!(expect_stdout(output), "from carol");
}

#[test]
fn watch_no_print_still_copies() {
    let (alice, bob) = setup();
    let lines = encrypt(&alice, &["encrypt", "-t", "bob", "silent copy"]);
    fs::write(&bob.clipboard_file, &lines[0]).expect("seed clipboard");

    let output = bob.run(&["watch", "--once", "--no-print"]);
    assert!(output.status.success());
    assert!(output.stdout.is_empty(), "--no-print wrote to stdout");
    assert_eq!(bob.clipboard_text(), "silent copy");
}

#[test]
fn concurrent_next_hands_out_distinct_parts() {
    let (alice, _bob) = setup();
    let lines = encrypt(&alice, &["encrypt", "-t", "bob", &pseudo_text(5000)]);
    assert!(lines.len() >= 3);

    let mut first = alice.command();
    first.args(["next"]);
    first.stdout(std::process::Stdio::piped());
    first.stderr(std::process::Stdio::piped());
    let mut second = alice.command();
    second.args(["next"]);
    second.stdout(std::process::Stdio::piped());
    second.stderr(std::process::Stdio::piped());

    let first = first.spawn().expect("spawn first next");
    let second = second.spawn().expect("spawn second next");
    let first = first.wait_with_output().expect("first output");
    let second = second.wait_with_output().expect("second output");

    assert!(first.status.success());
    assert!(second.status.success());
    let mut tokens = vec![
        String::from_utf8(first.stdout)
            .expect("utf8")
            .trim()
            .to_string(),
        String::from_utf8(second.stdout)
            .expect("utf8")
            .trim()
            .to_string(),
    ];
    tokens.sort();
    let mut expected = vec![lines[1].clone(), lines[2].clone()];
    expected.sort();
    assert_eq!(tokens, expected, "concurrent next calls repeated a part");
}

#[test]
fn state_files_are_private_and_contain_no_plaintext() {
    let (alice, bob) = setup();
    let secret = "top secret plaintext payload";
    let lines = encrypt(&alice, &["encrypt", "-t", "bob", &pseudo_text(5000)]);
    bob.fish().args(["decrypt", &lines[0]]).assert().success();
    fs::write(&bob.clipboard_file, "not an envelope").expect("seed clipboard");
    bob.fish().args(["watch", "--once"]).assert().success();

    for (user, names) in [
        (&alice, ["outbox.json"].as_slice()),
        (&bob, ["inbox.json", "seen.json"].as_slice()),
    ] {
        for name in names {
            let path = user.state_file(name);
            if !path.exists() {
                continue;
            }
            let text = fs::read_to_string(&path).expect("read state");
            assert!(!text.contains(secret), "{name} leaked plaintext");
            assert!(
                !text.contains("test-passphrase"),
                "{name} leaked a passphrase"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{name} has mode {mode:04o}");
            }
        }
    }
}

#[test]
fn contacts_add_by_fingerprint_updates_an_existing_entry() {
    let alice = User::new();
    let bob = User::new();
    alice.init("alice");
    let fingerprint = bob.init("bob");
    alice.add_contact("bob", &bob);

    alice
        .fish()
        .args(["contacts", "add", "bob", &fingerprint])
        .assert()
        .success()
        .stdout(predicate::str::contains("Updated contact bob"))
        .stdout(predicate::str::contains("trusted"));

    alice
        .fish()
        .args(["contacts", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("yes"));
}

#[test]
fn replaced_contact_key_is_verified_but_untrusted() {
    let bob = User::new();
    bob.init("bob");
    let old_alice = User::new();
    old_alice.init("alice");
    bob.add_contact("alice", &old_alice);
    bob.fish()
        .args(["contacts", "trust", "alice"])
        .assert()
        .success();

    // Alice rotated her key; Bob replaces the pinned contact key.
    let new_alice = User::new();
    new_alice.init("alice");
    new_alice.add_contact("bob", &bob);
    let key_file = bob.write_file("alice-new.asc", &new_alice.public_key());
    bob.fish()
        .args([
            "contacts",
            "add",
            "alice",
            key_file.to_str().expect("utf8 path"),
            "--force",
        ])
        .assert()
        .success();

    bob.fish()
        .args(["contacts", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("alice"))
        .stdout(predicate::str::contains("no"));

    let lines = encrypt(
        &new_alice,
        &["encrypt", "-t", "bob", "after rotation", "--no-copy"],
    );
    bob.fish()
        .args(["decrypt", "--print", &lines[0]])
        .assert()
        .success()
        .stdout("after rotation")
        .stderr(predicate::str::contains("untrusted contact"));
}

#[test]
fn plain_text_input_reports_a_missing_envelope() {
    let bob = User::new();
    bob.init("bob");

    bob.fish()
        .args(["decrypt", "--print", "just some text"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "no fish envelope found in the input",
        ));
}

#[test]
fn mixed_single_and_split_input_is_ambiguous() {
    let (alice, bob) = setup();
    let single = encrypt(&alice, &["encrypt", "-t", "bob", "single message"]);
    let split = encrypt(&alice, &["encrypt", "-t", "bob", &pseudo_text(5000)]);
    assert!(split.len() > 1);

    let pasted = format!("{} {}", single[0], split[0]);
    bob.fish()
        .args(["decrypt", &pasted])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("more than one encrypted message"));

    let two_singles = format!("{} {}", single[0], single[0]);
    bob.fish()
        .args(["decrypt", &two_singles])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("more than one encrypted message"));
}

#[test]
fn truncated_middle_part_is_rejected_immediately() {
    let (alice, bob) = setup();
    let lines = encrypt(&alice, &["encrypt", "-t", "bob", &pseudo_text(9000)]);
    assert!(
        lines.len() >= 3,
        "expected several parts, got {}",
        lines.len()
    );

    let middle = lines[1].clone();
    let truncated = middle[..middle.len() - 9].to_string();
    let part_count = lines.len();

    bob.fish()
        .args(["decrypt", &truncated])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(format!("part 2/{part_count}")))
        .stderr(predicate::str::contains("characters, expected"));
    assert!(
        !bob.state_file("inbox.json").exists(),
        "a rejected part must not be stored"
    );

    // The correct part is accepted and reported as stored.
    bob.fish()
        .args(["decrypt", &middle])
        .assert()
        .success()
        .stderr(predicate::str::contains("stored part 2/"));
    let inbox = fs::read_to_string(bob.state_file("inbox.json")).expect("read inbox");
    assert!(inbox.contains(&middle), "the good part must be stored");

    // A truncated retry of the same index must not overwrite the good copy.
    bob.fish()
        .args(["decrypt", &truncated])
        .assert()
        .failure()
        .code(1);
    let inbox_after = fs::read_to_string(bob.state_file("inbox.json")).expect("read inbox");
    assert!(
        inbox_after.contains(&middle),
        "the stored part was overwritten by a truncated copy"
    );
}
