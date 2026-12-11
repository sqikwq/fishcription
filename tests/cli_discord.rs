//! CLI tests for the Discord transport foundation: `fish discord` and
//! `fish contacts add --discord-id`.
//!
//! No test requires network access; `whoami` is only exercised without a token.

mod common;

use std::fs;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{MockDiscord, MockResponse, User};
use pgp::composed::{Deserializable, MessageBuilder, SignedSecretKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::Password;
use predicates::prelude::*;
use serde_json::Value;

const VALID_TOKEN: &str =
    "MTAxMDEwMTAxMDEwMTAxMDEwMTAx.MTAxMDEw.MTAxMDEwMTAxMDEwMTAxMDEwMTAxMDEwMTAxMDE";
const DISCORD_ID: &str = "123456789012345678";

fn add_contact_with_discord_id(user: &User, name: &str, discord_id: Option<&str>) {
    let key_file = user.write_file(&format!("{name}.asc"), &user.public_key());
    let key_path = key_file.to_str().expect("utf8 path").to_string();
    let mut args = vec!["contacts", "add", name, &key_path];
    if let Some(discord_id) = discord_id {
        args.push("--discord-id");
        args.push(discord_id);
    }
    let output = user.run(&args);
    assert!(
        output.status.success(),
        "contacts add {name} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn enable_discord(user: &mut User, mock: &MockDiscord) {
    user.use_discord(mock.base_url());
    user.fish()
        .args(["discord", "token", "set", "--token", VALID_TOKEN])
        .assert()
        .success();
}

/// Poorly compressible text, so multi-part messages stay multi-part.
fn noisy_text(len: usize) -> String {
    let mut state = 123_456_789u64;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            char::from(b'a' + ((state >> 33) % 26) as u8)
        })
        .collect()
}

/// Signed message whose plaintext was corrupted after signing, so the signature
/// is invalid while the packet still parses.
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
fn whoami_without_token_fails_cleanly() {
    let user = User::new();

    let output = user.run(&["discord", "whoami"]);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains("no Discord bot token"),
        "unexpected stderr: {stderr}"
    );
    assert!(!stderr.contains("panicked"), "whoami panicked: {stderr}");
}

#[test]
fn token_set_from_stdin_and_clear_roundtrip() {
    let user = User::new();

    user.fish()
        .args(["discord", "token", "set"])
        .write_stdin(VALID_TOKEN)
        .assert()
        .success()
        .stdout(predicate::str::contains("Stored the Discord bot token"));

    assert_eq!(
        std::fs::read_to_string(user.token_file()).expect("token file"),
        VALID_TOKEN
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = std::fs::metadata(user.token_file())
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "token file has mode {mode:04o}");
    }

    user.fish()
        .args(["discord", "token", "clear"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Removed the stored Discord bot token",
        ));
    assert!(!user.token_file().exists(), "token file still exists");

    // Clearing again is not an error.
    user.fish()
        .args(["discord", "token", "clear"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "No stored Discord bot token to remove",
        ));
}

#[test]
fn token_set_accepts_an_argument() {
    let user = User::new();

    user.fish()
        .args(["discord", "token", "set", "--token", VALID_TOKEN])
        .assert()
        .success();

    assert_eq!(
        std::fs::read_to_string(user.token_file()).expect("token file"),
        VALID_TOKEN
    );
}

#[test]
fn token_set_rejects_malformed_tokens() {
    let user = User::new();

    user.fish()
        .args(["discord", "token", "set"])
        .write_stdin("not-a-token\n")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("invalid format"));

    assert!(!user.token_file().exists(), "rejected token was stored");
}

#[test]
fn contacts_add_stores_a_discord_id() {
    let user = User::new();
    user.init("Alice");
    let key_file = user.write_file("bob.asc", &user.public_key());
    let discord_id = "123456789012345678";

    user.fish()
        .args([
            "contacts",
            "add",
            "Bob",
            key_file.to_str().expect("utf8 path"),
            "--discord-id",
            discord_id,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Added contact Bob"));

    let contacts =
        std::fs::read_to_string(user.config_dir.join("contacts.toml")).expect("contacts file");
    assert!(
        contacts.contains(&format!("discord_id = \"{discord_id}\"")),
        "unexpected contacts:\n{contacts}"
    );

    user.fish()
        .args(["contacts", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains(discord_id));
}

#[test]
fn contacts_add_rejects_an_invalid_discord_id() {
    let user = User::new();
    user.init("Alice");
    let key_file = user.write_file("bob.asc", &user.public_key());

    user.fish()
        .args([
            "contacts",
            "add",
            "Bob",
            key_file.to_str().expect("utf8 path"),
            "--discord-id",
            "123",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("invalid Discord user id"));

    assert!(
        !user.config_dir.join("contacts.toml").exists(),
        "invalid contact was saved"
    );
}

fn send_mock() -> MockDiscord {
    MockDiscord::start(
        |request| match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/users/@me/channels") => MockResponse::ok(r#"{"id":"dm-chan","type":1}"#),
            ("POST", path) if path.starts_with("/channels/dm-chan/messages") => {
                let body: Value = serde_json::from_str(&request.body).unwrap_or_default();
                let content = body
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let message = serde_json::json!({
                    "id": "m-1",
                    "channel_id": "dm-chan",
                    "author": {"id": "bot-1", "username": "fishbot"},
                    "content": content,
                    "timestamp": "2026-12-10T00:00:00Z"
                });
                MockResponse::ok(message.to_string())
            }
            _ => MockResponse::status(404, r#"{"code":0,"message":"unexpected request"}"#),
        },
    )
}

#[test]
fn send_delivers_every_part_to_the_dm_channel() {
    let mut user = User::new();
    user.init("Alice");
    user.config_set("discord.send_delay_ms", "0");
    add_contact_with_discord_id(&user, "Bob", Some(DISCORD_ID));
    let mock = send_mock();
    enable_discord(&mut user, &mock);

    let text = noisy_text(1500);
    let output = user.run(&["send", "@Bob", &text, "--max", "200", "--no-sign"]);
    assert!(
        output.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines.len() >= 2, "expected a split message: {stdout}");
    for line in &lines {
        assert!(line.starts_with("part "), "unexpected line: {line}");
        assert!(
            line.contains("channel_id=dm-chan"),
            "unexpected line: {line}"
        );
    }

    let requests = mock.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.method == "POST" && request.path == "/users/@me/channels"),
        "open_dm was not called"
    );
    let posted: Vec<_> = requests
        .iter()
        .filter(|request| {
            request.method == "POST" && request.path.starts_with("/channels/dm-chan/messages")
        })
        .collect();
    assert_eq!(posted.len(), lines.len(), "not every part was sent");

    for request in posted {
        assert!(
            request.authorization.starts_with("Bot "),
            "missing bot authorization"
        );
        let body: Value = serde_json::from_str(&request.body).expect("json body");
        let content = body["content"].as_str().expect("content");
        assert!(
            content.starts_with("fish1"),
            "plaintext or unexpected payload sent: {content}"
        );
        assert!(!content.contains("abcabc"), "plaintext leaked to Discord");
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("part(s) to Bob"),
        "missing send summary: {stderr}"
    );
}

#[test]
fn send_without_discord_id_fails_with_a_hint() {
    let user = User::new();
    user.init("Alice");
    add_contact_with_discord_id(&user, "Bob", None);

    let output = user.run(&["send", "Bob", "hello"]);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains("has no Discord user id"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        stderr.contains("--discord-id"),
        "missing hint in stderr: {stderr}"
    );
}

fn failing_dm_mock() -> MockDiscord {
    MockDiscord::start(|_| {
        MockResponse::status(
            403,
            r#"{"code":50278,"message":"Cannot send messages to this user"}"#,
        )
    })
}

#[test]
fn send_falls_back_to_clipboard_and_outbox_when_dm_is_refused() {
    let mut user = User::new();
    user.init("Alice");
    add_contact_with_discord_id(&user, "Bob", Some(DISCORD_ID));
    let mock = failing_dm_mock();
    enable_discord(&mut user, &mock);

    let text = noisy_text(1500);
    let output = user.run(&["send", "Bob", &text, "--max", "200", "--no-sign"]);
    assert!(
        output.status.success(),
        "fallback must exit 0: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let tokens: Vec<&str> = stdout.lines().collect();
    assert!(tokens.len() >= 2, "expected fallback to print all parts");
    assert!(tokens.iter().all(|token| token.starts_with("fish1")));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("falling back"),
        "missing fallback warning: {stderr}"
    );

    let clipboard = std::fs::read_to_string(&user.clipboard_file).expect("clipboard");
    assert_eq!(clipboard, tokens[0], "first part was not copied");

    let outbox_path = user.state_file("outbox.json");
    let outbox: Value =
        serde_json::from_str(&std::fs::read_to_string(&outbox_path).expect("outbox"))
            .expect("outbox json");
    assert_eq!(outbox["next"], 2);
    assert_eq!(
        outbox["parts"].as_array().expect("parts").len(),
        tokens.len()
    );
}

#[test]
fn send_strict_fails_instead_of_falling_back() {
    let mut user = User::new();
    user.init("Alice");
    add_contact_with_discord_id(&user, "Bob", Some(DISCORD_ID));
    let mock = failing_dm_mock();
    enable_discord(&mut user, &mock);

    let text = noisy_text(1500);
    let output = user.run(&[
        "send",
        "Bob",
        &text,
        "--max",
        "200",
        "--no-sign",
        "--strict",
    ]);

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "strict send printed tokens");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("50278"), "unexpected stderr: {stderr}");
    assert!(
        !user.state_file("outbox.json").exists(),
        "strict send queued a fallback"
    );
}

fn watch_mock(token: String, author_id: &'static str, author_name: &'static str) -> MockDiscord {
    MockDiscord::start(move |request| {
        if request.method == "GET" && request.path == "/users/@me" {
            return MockResponse::ok(r#"{"id":"bot-1","username":"fishbot"}"#);
        }
        if request.method == "GET" && request.path == "/users/@me/channels" {
            return MockResponse::ok(
                r#"[{"id":"dm-1","type":1,"recipients":[{"id":"user-1","username":"Alice"}]}]"#,
            );
        }
        if request.method == "GET" && request.path.starts_with("/channels/dm-1/messages") {
            if request.path.contains("after=") {
                return MockResponse::ok("[]");
            }
            let message = serde_json::json!({
                "id": "100",
                "channel_id": "dm-1",
                "author": {"id": author_id, "username": author_name},
                "content": token,
                "timestamp": "2026-12-10T00:00:00Z"
            });
            return MockResponse::ok(format!("[{message}]"));
        }
        MockResponse::status(404, r#"{"code":0,"message":"unexpected request"}"#)
    })
}

#[test]
fn discord_watch_decrypts_once_into_the_clipboard() {
    let mut receiver = User::new();
    receiver.init("Bob");
    let sender = User::new();
    sender.init("Alice");
    sender.add_contact("Bob", &receiver);
    receiver.add_contact("Alice", &sender);

    let encrypted = sender.run(&["encrypt", "-t", "Bob", "hello from discord", "--no-copy"]);
    assert!(
        encrypted.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&encrypted.stderr)
    );
    let token = String::from_utf8(encrypted.stdout)
        .expect("utf8")
        .lines()
        .next()
        .expect("token")
        .to_string();

    let mock = watch_mock(token, "user-1", "Alice");
    enable_discord(&mut receiver, &mock);

    let output = receiver.run(&["discord", "watch", "--once", "--backfill"]);
    assert!(
        output.status.success(),
        "watch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "plaintext must not be printed without --print"
    );
    assert_eq!(
        std::fs::read_to_string(&receiver.clipboard_file).expect("clipboard"),
        "hello from discord"
    );

    let cursor_path = receiver.state_file("discord.json");
    let cursor: Value =
        serde_json::from_str(&std::fs::read_to_string(&cursor_path).expect("cursor"))
            .expect("cursor json");
    assert_eq!(cursor["channels"]["dm-1"], "100");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("verified=true"),
        "missing metadata: {stderr}"
    );

    // A second run must not process the same message again.
    std::fs::write(&receiver.clipboard_file, "").expect("reset clipboard");
    let output = receiver.run(&["discord", "watch", "--once"]);
    assert!(output.status.success(), "second watch failed");
    assert_eq!(
        std::fs::read_to_string(&receiver.clipboard_file).expect("clipboard"),
        "",
        "message was processed twice"
    );

    let second_poll = mock
        .requests()
        .into_iter()
        .rfind(|request| request.path.starts_with("/channels/dm-1/messages"))
        .expect("second poll request");
    assert!(
        second_poll.path.contains("after=100"),
        "cursor was not used: {}",
        second_poll.path
    );
}

#[test]
fn discord_watch_first_run_seeds_the_cursor_without_delivering_history() {
    let mut receiver = User::new();
    receiver.init("Bob");
    let mock = watch_mock("fish1.ignored".to_string(), "user-1", "Alice");
    enable_discord(&mut receiver, &mock);

    let output = receiver.run(&["discord", "watch", "--once"]);
    assert!(
        output.status.success(),
        "watch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty(), "seeding must not print plaintext");
    assert_eq!(
        std::fs::read_to_string(&receiver.clipboard_file).unwrap_or_default(),
        "",
        "seeding must not copy history to the clipboard"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("seeded dm-1 at 100 (use --backfill to process history)"),
        "missing seed notice: {stderr}"
    );

    let cursor_path = receiver.state_file("discord.json");
    let cursor: Value =
        serde_json::from_str(&std::fs::read_to_string(&cursor_path).expect("cursor"))
            .expect("cursor json");
    assert_eq!(cursor["channels"]["dm-1"], "100");

    let polls: Vec<_> = mock
        .requests()
        .into_iter()
        .filter(|request| request.path.starts_with("/channels/dm-1/messages"))
        .collect();
    assert_eq!(polls.len(), 1, "seeding must not fetch more messages");
    assert!(
        polls[0].path.contains("limit=1"),
        "seeding should request only the newest message: {}",
        polls[0].path
    );
    assert!(
        !polls[0].path.contains("after="),
        "seeding must not paginate history: {}",
        polls[0].path
    );
}

#[test]
fn discord_watch_backfill_processes_history() {
    let mut receiver = User::new();
    receiver.init("Bob");
    let sender = User::new();
    sender.init("Alice");
    sender.add_contact("Bob", &receiver);
    receiver.add_contact("Alice", &sender);

    let encrypted = sender.run(&["encrypt", "-t", "Bob", "history message", "--no-copy"]);
    assert!(encrypted.status.success(), "encrypt failed");
    let token = String::from_utf8(encrypted.stdout)
        .expect("utf8")
        .lines()
        .next()
        .expect("token")
        .to_string();

    let mock = watch_mock(token, "user-1", "Alice");
    enable_discord(&mut receiver, &mock);

    let output = receiver.run(&["discord", "watch", "--once", "--backfill"]);
    assert!(
        output.status.success(),
        "watch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&receiver.clipboard_file).expect("clipboard"),
        "history message"
    );

    let cursor_path = receiver.state_file("discord.json");
    let cursor: Value =
        serde_json::from_str(&std::fs::read_to_string(&cursor_path).expect("cursor"))
            .expect("cursor json");
    assert_eq!(cursor["channels"]["dm-1"], "100");

    let first_poll = mock
        .requests()
        .into_iter()
        .find(|request| request.path.starts_with("/channels/dm-1/messages"))
        .expect("history poll request");
    assert!(
        first_poll.path.contains("limit=50"),
        "--backfill should request a history window: {}",
        first_poll.path
    );
}

#[test]
fn discord_watch_seeded_cursor_prevents_reprocessing() {
    let mut receiver = User::new();
    receiver.init("Bob");
    let mock = watch_mock("fish1.ignored".to_string(), "user-1", "Alice");
    enable_discord(&mut receiver, &mock);

    let seeded = receiver.run(&["discord", "watch", "--once"]);
    assert!(
        seeded.status.success(),
        "seed run failed: {}",
        String::from_utf8_lossy(&seeded.stderr)
    );
    assert!(String::from_utf8_lossy(&seeded.stderr).contains("seeded dm-1 at 100"));
    std::fs::write(&receiver.clipboard_file, "").expect("reset clipboard");

    let output = receiver.run(&["discord", "watch", "--once"]);
    assert!(
        output.status.success(),
        "second watch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&receiver.clipboard_file).expect("clipboard"),
        "",
        "seeded message was processed again"
    );

    let cursor_path = receiver.state_file("discord.json");
    let cursor: Value =
        serde_json::from_str(&std::fs::read_to_string(&cursor_path).expect("cursor"))
            .expect("cursor json");
    assert_eq!(cursor["channels"]["dm-1"], "100");

    let second_poll = mock
        .requests()
        .into_iter()
        .rfind(|request| request.path.starts_with("/channels/dm-1/messages"))
        .expect("second poll request");
    assert!(
        second_poll.path.contains("after=100"),
        "second run did not use the seeded cursor: {}",
        second_poll.path
    );
}

#[test]
fn discord_watch_ignores_messages_from_the_bot() {
    let mut receiver = User::new();
    receiver.init("Bob");
    let mock = watch_mock("fish1.ignored".to_string(), "bot-1", "fishbot");
    enable_discord(&mut receiver, &mock);

    let output = receiver.run(&["discord", "watch", "--once", "--backfill"]);
    assert!(
        output.status.success(),
        "watch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&receiver.clipboard_file).unwrap_or_default(),
        "",
        "bot message was delivered"
    );

    let cursor_path = receiver.state_file("discord.json");
    let cursor: Value =
        serde_json::from_str(&std::fs::read_to_string(&cursor_path).expect("cursor"))
            .expect("cursor json");
    assert_eq!(cursor["channels"]["dm-1"], "100");
}

#[test]
fn discord_watch_can_print_the_plaintext() {
    let mut receiver = User::new();
    receiver.init("Bob");
    let sender = User::new();
    sender.init("Alice");
    sender.add_contact("Bob", &receiver);
    receiver.add_contact("Alice", &sender);

    let encrypted = sender.run(&["encrypt", "-t", "Bob", "printed text", "--no-copy"]);
    let token = String::from_utf8(encrypted.stdout)
        .expect("utf8")
        .lines()
        .next()
        .expect("token")
        .to_string();

    let mock = watch_mock(token, "user-1", "Alice");
    enable_discord(&mut receiver, &mock);

    receiver
        .fish()
        .args(["discord", "watch", "--once", "--print", "--backfill"])
        .assert()
        .success()
        .stdout("printed text");
}

#[test]
fn discord_watch_rejects_unknown_signers_unless_allowed() {
    let mut receiver = User::new();
    receiver.init("Bob");
    let sender = User::new();
    sender.init("Carol");
    sender.add_contact("Bob", &receiver);

    let encrypted = sender.run(&["encrypt", "-t", "Bob", "from carol", "--no-copy"]);
    assert!(encrypted.status.success(), "encrypt failed");
    let token = String::from_utf8(encrypted.stdout)
        .expect("utf8")
        .lines()
        .next()
        .expect("token")
        .to_string();

    let mock = watch_mock(token, "user-1", "Carol");
    enable_discord(&mut receiver, &mock);

    let output = receiver.run(&["discord", "watch", "--once", "--backfill"]);
    assert!(
        output.status.success(),
        "watch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&receiver.clipboard_file).unwrap_or_default(),
        "",
        "unknown signer was delivered"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown key"), "missing warning: {stderr}");
    assert!(
        stderr.contains("--allow-unknown-signer"),
        "missing flag hint: {stderr}"
    );

    let cursor: Value = serde_json::from_str(
        &std::fs::read_to_string(receiver.state_file("discord.json")).expect("cursor"),
    )
    .expect("cursor json");
    assert_eq!(
        cursor["channels"]["dm-1"], "100",
        "rejection must still advance the cursor"
    );

    // Reset the cursor and retry with the explicit override.
    fs::remove_file(receiver.state_file("discord.json")).expect("reset cursor");
    let output = receiver.run(&[
        "discord",
        "watch",
        "--once",
        "--backfill",
        "--allow-unknown-signer",
    ]);
    assert!(
        output.status.success(),
        "watch with override failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&receiver.clipboard_file).expect("clipboard"),
        "from carol"
    );
}

#[test]
fn discord_watch_never_delivers_invalid_signatures() {
    let mut receiver = User::new();
    receiver.init("Bob");
    let token = tampered_token(&receiver, "transfer 10 coins");
    let mock = watch_mock(token, "user-1", "Alice");
    enable_discord(&mut receiver, &mock);

    receiver
        .fish()
        .args(["discord", "watch", "--once", "--print", "--backfill"])
        .assert()
        .success()
        .stdout("")
        .stderr(predicate::str::contains("invalid signature"));

    assert_eq!(
        std::fs::read_to_string(&receiver.clipboard_file).unwrap_or_default(),
        "",
        "invalid signed message was copied"
    );
}
