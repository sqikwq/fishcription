//! Application configuration persisted as TOML.
//!
//! The configuration is addressed with dot-separated keys (`security.sign_by_default`).
//! `config set` parses the new value using the type of the current value, so a
//! boolean stays boolean, an integer stays integer and a string stays string.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::paths;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub identity: IdentityConfig,
    pub security: SecurityConfig,
    pub clipboard: ClipboardConfig,
    pub message: MessageConfig,
    pub split: SplitConfig,
    pub discord: DiscordConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityConfig {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    pub sign_by_default: bool,
    pub require_known_signer: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            sign_by_default: true,
            require_known_signer: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClipboardConfig {
    pub copy_after_encrypt: bool,
    pub copy_after_decrypt: bool,
    /// Seconds after which the clipboard is cleared; `0` means never.
    pub clear_after_secs: u64,
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self {
            copy_after_encrypt: true,
            copy_after_decrypt: true,
            clear_after_secs: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MessageConfig {
    pub max_chars: u64,
}

impl Default for MessageConfig {
    fn default() -> Self {
        Self { max_chars: 2000 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SplitConfig {
    pub mode: SplitMode,
}

impl Default for SplitConfig {
    fn default() -> Self {
        Self {
            mode: SplitMode::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SplitMode {
    #[default]
    Auto,
    Never,
    Always,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiscordConfig {
    /// Base URL of the Discord REST API.
    pub api_base: String,
    /// How often `fish discord watch` polls for new messages.
    pub poll_interval_secs: u64,
    /// Per-request HTTP timeout.
    pub request_timeout_secs: u64,
    /// Number of retries after a rate limit response.
    pub max_retries: u32,
    /// Delay between consecutive message parts sent to Discord.
    pub send_delay_ms: u64,
}

impl Default for DiscordConfig {
    fn default() -> Self {
        Self {
            api_base: "https://discord.com/api/v10".to_string(),
            poll_interval_secs: 5,
            request_timeout_secs: 15,
            max_retries: 3,
            send_delay_ms: 350,
        }
    }
}

impl Config {
    /// Loads the configuration, falling back to defaults when the file is absent.
    pub fn load() -> Result<Self> {
        Self::load_from(&paths::config_file()?)
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => {
                Err(err).with_context(|| format!("cannot read configuration {}", path.display()))
            }
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|err| Error::InvalidConfigFile(err.to_string()).into())
    }

    /// Writes the configuration to `config.toml`, creating the directory if needed.
    pub fn save(&self) -> Result<()> {
        self.save_to(&paths::config_file()?)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                paths::ensure_dir(parent)?;
            }
        }
        let text = self.to_toml()?;
        paths::write_private_file(path, text.as_bytes())
    }

    /// Discord API base URL, with `FISH_DISCORD_API_BASE` taking precedence.
    pub fn discord_api_base(&self) -> String {
        resolve_api_base_with(
            &self.discord.api_base,
            std::env::var("FISH_DISCORD_API_BASE").ok().as_deref(),
        )
    }

    /// Renders the full configuration as pretty TOML (used by `config list`).
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).context("cannot serialize configuration")
    }

    fn to_table(&self) -> Result<toml::Table> {
        toml::from_str(&self.to_toml()?).context("cannot convert configuration to a TOML table")
    }

    /// Returns the value at `key` rendered for the terminal.
    pub fn get(&self, key: &str) -> Result<String> {
        let table = self.to_table()?;
        let value = lookup(&table, key).ok_or_else(|| unknown_key(key))?;
        if value.is_table() {
            return Err(Error::ConfigKeyIsSection(key.to_string()).into());
        }
        Ok(render(value))
    }

    /// Sets the value at `key`, parsing `raw` according to the current type.
    pub fn set(&mut self, key: &str, raw: &str) -> Result<()> {
        let mut table = self.to_table()?;
        let current = lookup(&table, key)
            .cloned()
            .ok_or_else(|| unknown_key(key))?;
        let value = parse_value(&current, raw).map_err(|reason| Error::InvalidConfigValue {
            key: key.to_string(),
            reason,
        })?;
        set_path(&mut table, key, value)?;

        let text = toml::to_string_pretty(&table).context("cannot serialize configuration")?;
        let parsed: Self = toml::from_str(&text).map_err(|err| Error::InvalidConfigValue {
            key: key.to_string(),
            reason: err.to_string(),
        })?;
        *self = parsed;
        Ok(())
    }
}

fn unknown_key(key: &str) -> Error {
    Error::UnknownConfigKey(key.to_string())
}

fn resolve_api_base_with(configured: &str, env_value: Option<&str>) -> String {
    env_value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| configured.to_string())
}

fn lookup<'a>(table: &'a toml::Table, key: &str) -> Option<&'a toml::Value> {
    let mut parts = key.split('.');
    let first = parts.next()?;
    let mut value = table.get(first)?;
    for part in parts {
        value = value.as_table()?.get(part)?;
    }
    Some(value)
}

fn set_path(table: &mut toml::Table, key: &str, value: toml::Value) -> Result<()> {
    let parts: Vec<&str> = key.split('.').collect();
    let (last, parents) = parts.split_last().expect("key is never empty");

    let mut current = table;
    for part in parents {
        current = current
            .get_mut(*part)
            .and_then(toml::Value::as_table_mut)
            .ok_or_else(|| unknown_key(key))?;
    }
    current.insert((*last).to_string(), value);
    Ok(())
}

fn render(value: &toml::Value) -> String {
    match value {
        toml::Value::String(text) => text.clone(),
        toml::Value::Integer(number) => number.to_string(),
        toml::Value::Float(number) => number.to_string(),
        toml::Value::Boolean(flag) => flag.to_string(),
        toml::Value::Datetime(datetime) => datetime.to_string(),
        other => other.to_string(),
    }
}

fn parse_value(current: &toml::Value, raw: &str) -> Result<toml::Value, String> {
    match current {
        toml::Value::Boolean(_) => {
            let normalised = raw.trim().to_ascii_lowercase();
            match normalised.as_str() {
                "true" => Ok(toml::Value::Boolean(true)),
                "false" => Ok(toml::Value::Boolean(false)),
                _ => Err(format!(
                    "expected a boolean (`true` or `false`), got `{raw}`"
                )),
            }
        }
        toml::Value::Integer(_) => raw
            .trim()
            .parse::<i64>()
            .map(toml::Value::Integer)
            .map_err(|_| format!("expected an integer, got `{raw}`")),
        toml::Value::Float(_) => raw
            .trim()
            .parse::<f64>()
            .map(toml::Value::Float)
            .map_err(|_| format!("expected a number, got `{raw}`")),
        toml::Value::String(_) => Ok(toml::Value::String(raw.to_string())),
        other => Err(format!("cannot set a value of type `{}`", other.type_str())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn defaults_match_specification() {
        let config = Config::default();

        assert_eq!(config.identity.name, "");
        assert!(config.security.sign_by_default);
        assert!(config.security.require_known_signer);
        assert!(config.clipboard.copy_after_encrypt);
        assert!(config.clipboard.copy_after_decrypt);
        assert_eq!(config.clipboard.clear_after_secs, 0);
        assert_eq!(config.message.max_chars, 2000);
        assert_eq!(config.split.mode, SplitMode::Auto);
        assert_eq!(config.discord.api_base, "https://discord.com/api/v10");
        assert_eq!(config.discord.poll_interval_secs, 5);
        assert_eq!(config.discord.request_timeout_secs, 15);
        assert_eq!(config.discord.max_retries, 3);
        assert_eq!(config.discord.send_delay_ms, 350);
    }

    #[test]
    fn missing_file_returns_defaults() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("absent.toml");

        let config = Config::load_from(&path).expect("defaults");

        assert_eq!(config, Config::default());
        assert!(!path.exists());
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("nested").join("config.toml");
        let mut config = Config::default();
        config.identity.name = "Alice".to_string();
        config.clipboard.clear_after_secs = 45;

        config.save_to(&path).expect("save");
        let loaded = Config::load_from(&path).expect("load");

        assert_eq!(loaded, config);
        assert!(path.exists());
    }

    #[test]
    fn toml_output_contains_sections() {
        let text = Config::default().to_toml().expect("serialize");

        for section in [
            "[identity]",
            "[security]",
            "[clipboard]",
            "[message]",
            "[split]",
            "[discord]",
        ] {
            assert!(text.contains(section), "missing {section} in:\n{text}");
        }
        assert!(text.contains("mode = \"auto\""));
        assert!(text.contains("clear_after_secs = 0"));
        assert!(text.contains("api_base = \"https://discord.com/api/v10\""));
    }

    #[test]
    fn discord_keys_roundtrip_through_set_and_get() {
        let mut config = Config::default();

        config
            .set("discord.api_base", "http://127.0.0.1:9/api/v10")
            .expect("string");
        config.set("discord.poll_interval_secs", "1").expect("int");
        config
            .set("discord.request_timeout_secs", "7")
            .expect("int");
        config.set("discord.max_retries", "0").expect("int");
        config.set("discord.send_delay_ms", "10").expect("int");

        assert_eq!(
            config.get("discord.api_base").expect("get"),
            "http://127.0.0.1:9/api/v10"
        );
        assert_eq!(config.discord.poll_interval_secs, 1);
        assert_eq!(config.discord.request_timeout_secs, 7);
        assert_eq!(config.discord.max_retries, 0);
        assert_eq!(config.discord.send_delay_ms, 10);
    }

    #[test]
    fn api_base_env_override_wins_when_set_and_non_empty() {
        assert_eq!(
            resolve_api_base_with("https://example.test", Some("http://localhost:9")),
            "http://localhost:9"
        );
        assert_eq!(
            resolve_api_base_with("https://example.test", Some("   ")),
            "https://example.test"
        );
        assert_eq!(
            resolve_api_base_with("https://example.test", None),
            "https://example.test"
        );
    }

    #[test]
    fn set_bool_int_and_string() {
        let mut config = Config::default();

        config
            .set("security.sign_by_default", "false")
            .expect("bool");
        config.set("clipboard.clear_after_secs", "30").expect("int");
        config.set("identity.name", "Alice").expect("string");
        config.set("split.mode", "never").expect("enum");

        assert!(!config.security.sign_by_default);
        assert_eq!(config.clipboard.clear_after_secs, 30);
        assert_eq!(config.identity.name, "Alice");
        assert_eq!(config.split.mode, SplitMode::Never);
    }

    #[test]
    fn get_renders_plain_values() {
        let config = Config::default();

        assert_eq!(config.get("message.max_chars").expect("int"), "2000");
        assert_eq!(
            config.get("security.sign_by_default").expect("bool"),
            "true"
        );
        assert_eq!(config.get("identity.name").expect("string"), "");
        assert_eq!(config.get("split.mode").expect("enum"), "auto");
    }

    #[test]
    fn unknown_key_is_an_error() {
        let mut config = Config::default();

        let get_error = config.get("nope.nope").expect_err("get must fail");
        assert!(matches!(
            get_error.downcast_ref::<Error>(),
            Some(Error::UnknownConfigKey(_))
        ));
        let section_error = config
            .get("identity")
            .expect_err("sections are not readable");
        assert!(matches!(
            section_error.downcast_ref::<Error>(),
            Some(Error::ConfigKeyIsSection(_))
        ));

        let set_error = config.set("nope.nope", "1").expect_err("set must fail");
        assert!(matches!(
            set_error.downcast_ref::<Error>(),
            Some(Error::UnknownConfigKey(_))
        ));
        assert_eq!(config, Config::default(), "failed set must not mutate");
    }

    #[test]
    fn invalid_values_are_rejected() {
        let mut config = Config::default();

        assert!(config.set("security.sign_by_default", "maybe").is_err());
        assert!(config.set("clipboard.clear_after_secs", "many").is_err());
        assert!(config.set("split.mode", "sometimes").is_err());
        assert_eq!(config, Config::default(), "failed set must not mutate");
    }

    #[test]
    fn written_file_is_valid_toml() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("config.toml");
        let mut config = Config::default();
        config.set("message.max_chars", "4096").expect("set");
        config.save_to(&path).expect("save");

        let text = fs::read_to_string(&path).expect("read");
        let reparsed: Config = toml::from_str(&text).expect("reparse");
        assert_eq!(reparsed.message.max_chars, 4096);
    }
}
