//! End-to-end tests for the `fish` binary.
//!
//! Every invocation runs with isolated `FISH_CONFIG_DIR`, `FISH_STATE_DIR` and
//! `FISH_CLIPBOARD_FILE` values so the developer's real configuration is never
//! touched.

use std::fs;
use std::path::PathBuf;

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

struct TestEnv {
    _root: TempDir,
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
            _root: root,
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
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME");
        command
    }

    fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }
}

#[test]
fn clipboard_clear_after_secs_roundtrip() {
    let env = TestEnv::new();

    env.fish()
        .args(["config", "set", "clipboard.clear_after_secs", "30"])
        .assert()
        .success();

    env.fish()
        .args(["config", "get", "clipboard.clear_after_secs"])
        .assert()
        .success()
        .stdout("30\n");

    let written = fs::read_to_string(env.config_file()).expect("config written");
    assert!(
        written.contains("clear_after_secs = 30"),
        "unexpected config:\n{written}"
    );
}

#[test]
fn security_sign_by_default_roundtrip() {
    let env = TestEnv::new();

    env.fish()
        .args(["config", "set", "security.sign_by_default", "false"])
        .assert()
        .success();

    env.fish()
        .args(["config", "get", "security.sign_by_default"])
        .assert()
        .success()
        .stdout("false\n");

    env.fish()
        .args(["config", "get", "security.require_known_signer"])
        .assert()
        .success()
        .stdout("true\n");
}

#[test]
fn config_get_works_without_file() {
    let env = TestEnv::new();

    env.fish()
        .args(["config", "get", "message.max_chars"])
        .assert()
        .success()
        .stdout("2000\n");

    assert!(
        !env.config_file().exists(),
        "reading must not create the config file"
    );
}

#[test]
fn config_list_prints_full_toml() {
    let env = TestEnv::new();

    env.fish()
        .arg("config")
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("[clipboard]"))
        .stdout(predicate::str::contains("clear_after_secs = 0"))
        .stdout(predicate::str::contains("mode = \"auto\""));
}

#[test]
fn unknown_config_key_is_reported() {
    let env = TestEnv::new();

    env.fish()
        .args(["config", "get", "nope.nope"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown configuration key"));

    env.fish()
        .args(["config", "set", "nope.nope", "1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown configuration key"));

    assert!(!env.config_file().exists(), "rejected keys are not saved");
}

#[test]
fn invalid_value_is_rejected() {
    let env = TestEnv::new();

    env.fish()
        .args(["config", "set", "security.sign_by_default", "maybe"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("expected a boolean"));
}

#[test]
fn doctor_runs_without_panicking() {
    let env = TestEnv::new();

    let output = env.fish().arg("doctor").output().expect("run doctor");

    let code = output.status.code().expect("exit code");
    assert!(code == 0 || code == 1, "unexpected exit code {code}");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("panicked"), "doctor panicked: {stderr}");
}

#[test]
fn doctor_reports_ok_when_directories_and_clipboard_work() {
    let env = TestEnv::new();

    env.fish()
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains("config dir"))
        .stdout(predicate::str::contains("state dir"))
        .stdout(predicate::str::contains("clipboard"));
}

#[test]
fn encrypt_without_identity_fails() {
    let env = TestEnv::new();

    env.fish()
        .args(["encrypt", "hello"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("no identity"));
}

#[test]
fn help_lists_the_commands() {
    let env = TestEnv::new();

    env.fish()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("encrypt"))
        .stdout(predicate::str::contains("doctor"));

    env.fish()
        .args(["key", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("show"));
}

#[test]
fn version_is_available() {
    let env = TestEnv::new();

    env.fish()
        .arg("version")
        .assert()
        .success()
        .stdout(predicate::str::starts_with("fish "));

    env.fish()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
}
