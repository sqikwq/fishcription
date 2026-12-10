//! Blocking Discord REST client built on `ureq`.
//!
//! The client only understands the small subset of the API needed for the
//! transport: who the bot is, opening a DM, sending a message and reading a
//! channel's messages. Every request uses the `Bot` authorization scheme and a
//! descriptive `User-Agent`. Rate limit responses (HTTP 429) are retried with
//! the server-provided `retry_after` delay, capped to a sane maximum.

use std::time::Duration;

use anyhow::Result;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;

use crate::config::Config;
use crate::error::Error;

/// Longest delay we are willing to sleep for a single rate limit retry.
const MAX_RETRY_SLEEP_SECS: f64 = 30.0;

/// The bot account the token belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BotUser {
    pub id: String,
    pub username: String,
    #[serde(default)]
    pub global_name: Option<String>,
}

/// A Discord channel. DMs are type `1`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Channel {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: u8,
    #[serde(default)]
    pub recipients: Option<Vec<BotUser>>,
}

/// A message in a channel.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Message {
    pub id: String,
    pub channel_id: String,
    pub author: BotUser,
    pub content: String,
    pub timestamp: String,
}

/// The JSON body Discord returns for a failed request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DiscordErrorBody {
    pub code: i64,
    pub message: String,
}

/// JSON body of a rate limit response.
#[derive(Debug, Clone, Deserialize)]
struct RateLimitBody {
    #[serde(default)]
    retry_after: f64,
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

/// Operations needed by the transport. Implemented by [`HttpDiscord`] and by
/// test doubles.
pub trait DiscordApi: Send + Sync {
    fn get_me(&self) -> Result<BotUser>;
    fn open_dm(&self, user_id: &str) -> Result<Channel>;
    fn send_message(&self, channel_id: &str, content: &str) -> Result<Message>;
    fn dm_channels(&self) -> Result<Vec<Channel>>;
    fn messages_after(
        &self,
        channel_id: &str,
        after: Option<&str>,
        limit: u8,
    ) -> Result<Vec<Message>>;
}

/// Blocking HTTP implementation of [`DiscordApi`].
pub struct HttpDiscord {
    token: String,
    base_url: String,
    timeout: Duration,
    max_retries: u32,
}

impl HttpDiscord {
    pub fn new(
        token: impl Into<String>,
        base_url: impl Into<String>,
        timeout: Duration,
        max_retries: u32,
    ) -> Self {
        Self {
            token: token.into(),
            base_url: base_url.into(),
            timeout,
            max_retries,
        }
    }

    /// Builds a client from the `[discord]` configuration section and a token.
    pub fn from_config(token: impl Into<String>, config: &Config) -> Self {
        Self::new(
            token,
            config.discord_api_base(),
            Duration::from_secs(config.discord.request_timeout_secs.max(1)),
            config.discord.max_retries,
        )
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url.trim_end_matches('/'), path)
    }

    fn agent(&self) -> ureq::Agent {
        ureq::AgentBuilder::new().timeout(self.timeout).build()
    }

    /// Sends one request, retrying rate limited responses up to `max_retries`.
    fn execute(&self, method: &str, path: &str, body: Option<&Value>) -> Result<ureq::Response> {
        let url = self.url(path);
        let authorization = format!("Bot {}", self.token);
        let user_agent = format!(
            "fish/{} (https://github.com/sqikwq/fishcription)",
            env!("CARGO_PKG_VERSION")
        );
        let mut attempt = 0u32;

        loop {
            let request = self
                .agent()
                .request(method, &url)
                .set("Authorization", &authorization)
                .set("User-Agent", &user_agent)
                .set("Accept", "application/json");

            let result = match body {
                Some(value) => request.send_json(value.clone()),
                None => request.call(),
            };

            match result {
                Ok(response) => return Ok(response),
                Err(ureq::Error::Status(429, response)) => {
                    let text = response.into_string().unwrap_or_default();
                    let rate_limit = serde_json::from_str::<RateLimitBody>(&text).ok();
                    if attempt >= self.max_retries {
                        let error = match rate_limit.as_ref() {
                            Some(body) => Error::DiscordApi {
                                status: 429,
                                code: Some(body.code),
                                message: body.message.clone(),
                            },
                            None => api_error(429, Some(&text)),
                        };
                        return Err(error.into());
                    }
                    let delay = rate_limit
                        .as_ref()
                        .map(|body| body.retry_after)
                        .unwrap_or(1.0);
                    std::thread::sleep(Duration::from_secs_f64(retry_delay(delay)));
                    attempt += 1;
                }
                Err(ureq::Error::Status(status, response)) => {
                    let text = response.into_string().ok();
                    return Err(api_error(status, text.as_deref()).into());
                }
                Err(ureq::Error::Transport(transport)) => {
                    return Err(Error::DiscordNetwork(transport.to_string()).into());
                }
            }
        }
    }

    fn request<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T> {
        let response = self.execute(method, path, body)?;
        response.into_json::<T>().map_err(|err| {
            Error::DiscordNetwork(format!("invalid response from Discord: {err}")).into()
        })
    }
}

impl DiscordApi for HttpDiscord {
    fn get_me(&self) -> Result<BotUser> {
        self.request("GET", "/users/@me", None)
    }

    fn open_dm(&self, user_id: &str) -> Result<Channel> {
        let body = serde_json::json!({ "recipient_id": user_id });
        self.request("POST", "/users/@me/channels", Some(&body))
    }

    fn send_message(&self, channel_id: &str, content: &str) -> Result<Message> {
        let body = serde_json::json!({ "content": content });
        self.request(
            "POST",
            &format!("/channels/{channel_id}/messages"),
            Some(&body),
        )
    }

    fn dm_channels(&self) -> Result<Vec<Channel>> {
        self.request("GET", "/users/@me/channels", None)
    }

    fn messages_after(
        &self,
        channel_id: &str,
        after: Option<&str>,
        limit: u8,
    ) -> Result<Vec<Message>> {
        let limit = limit.clamp(1, 100);
        let mut path = format!("/channels/{channel_id}/messages?limit={limit}");
        if let Some(after) = after {
            path.push_str("&after=");
            path.push_str(after);
        }
        self.request("GET", &path, None)
    }
}

/// Turns a failed HTTP response into a domain error.
fn api_error(status: u16, body: Option<&str>) -> Error {
    match body.and_then(|text| serde_json::from_str::<DiscordErrorBody>(text).ok()) {
        Some(parsed) => Error::DiscordApi {
            status,
            code: Some(parsed.code),
            message: parsed.message,
        },
        None => Error::DiscordApi {
            status,
            code: None,
            message: body.unwrap_or_default().trim().to_string(),
        },
    }
}

/// Keeps a server-provided retry delay finite and within bounds.
fn retry_delay(seconds: f64) -> f64 {
    if seconds.is_finite() {
        seconds.clamp(0.0, MAX_RETRY_SLEEP_SECS)
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bot_user_parses_with_and_without_global_name() {
        let with = r#"{"id":"123","username":"fishbot","global_name":"Fish Bot"}"#;
        let user: BotUser = serde_json::from_str(with).expect("parse");
        assert_eq!(user.id, "123");
        assert_eq!(user.username, "fishbot");
        assert_eq!(user.global_name.as_deref(), Some("Fish Bot"));

        let without = r#"{"id":"456","username":"plain"}"#;
        let user: BotUser = serde_json::from_str(without).expect("parse");
        assert_eq!(user.global_name, None);
    }

    #[test]
    fn channel_parses_type_and_recipients() {
        let json = r#"{
            "id": "999",
            "type": 1,
            "recipients": [
                {"id": "1", "username": "alice", "global_name": null}
            ]
        }"#;
        let channel: Channel = serde_json::from_str(json).expect("parse");
        assert_eq!(channel.id, "999");
        assert_eq!(channel.kind, 1);
        let recipients = channel.recipients.expect("recipients");
        assert_eq!(recipients.len(), 1);
        assert_eq!(recipients[0].username, "alice");
    }

    #[test]
    fn channel_without_recipients_parses() {
        let json = r#"{"id": "1", "type": 0}"#;
        let channel: Channel = serde_json::from_str(json).expect("parse");
        assert_eq!(channel.kind, 0);
        assert_eq!(channel.recipients, None);
    }

    #[test]
    fn message_parses_author_and_timestamp() {
        let json = r#"{
            "id": "10",
            "channel_id": "20",
            "author": {"id": "30", "username": "bob"},
            "content": "fish1.payload",
            "timestamp": "2026-12-10T12:00:00.000000+00:00"
        }"#;
        let message: Message = serde_json::from_str(json).expect("parse");
        assert_eq!(message.id, "10");
        assert_eq!(message.channel_id, "20");
        assert_eq!(message.author.id, "30");
        assert_eq!(message.content, "fish1.payload");
        assert_eq!(message.timestamp, "2026-12-10T12:00:00.000000+00:00");
    }

    #[test]
    fn messages_parse_as_an_array() {
        let json = r#"[
            {"id":"1","channel_id":"2","author":{"id":"3","username":"a"},"content":"x","timestamp":"t"},
            {"id":"4","channel_id":"2","author":{"id":"3","username":"a"},"content":"y","timestamp":"t"}
        ]"#;
        let messages: Vec<Message> = serde_json::from_str(json).expect("parse");
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[1].content, "y");
    }

    #[test]
    fn api_error_body_maps_to_discord_api_error() {
        let error = api_error(403, Some(r#"{"code":50001,"message":"Missing Access"}"#));
        match error {
            Error::DiscordApi {
                status,
                code,
                message,
            } => {
                assert_eq!(status, 403);
                assert_eq!(code, Some(50001));
                assert_eq!(message, "Missing Access");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn non_json_error_body_keeps_status_and_text() {
        let error = api_error(502, Some("bad gateway"));
        match error {
            Error::DiscordApi {
                status,
                code,
                message,
            } => {
                assert_eq!(status, 502);
                assert_eq!(code, None);
                assert_eq!(message, "bad gateway");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn rate_limit_body_exposes_retry_after() {
        let json = r#"{
            "message": "You are being rate limited.",
            "retry_after": 0.75,
            "global": false,
            "code": 0
        }"#;
        let body: RateLimitBody = serde_json::from_str(json).expect("parse");
        assert!((body.retry_after - 0.75).abs() < f64::EPSILON);
        assert_eq!(body.code, 0);
        assert_eq!(body.message, "You are being rate limited.");

        let error = api_error(429, Some(json));
        match error {
            Error::DiscordApi {
                status,
                code,
                message,
            } => {
                assert_eq!(status, 429);
                assert_eq!(code, Some(0));
                assert_eq!(message, "You are being rate limited.");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn retry_delay_is_bounded_and_finite() {
        assert_eq!(retry_delay(0.5), 0.5);
        assert_eq!(retry_delay(-1.0), 0.0);
        assert_eq!(retry_delay(120.0), MAX_RETRY_SLEEP_SECS);
        assert_eq!(retry_delay(f64::NAN), 0.0);
    }
}
