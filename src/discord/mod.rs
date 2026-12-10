//! Discord transport foundation.
//!
//! This module contains the blocking REST client (`api`) and bot token storage
//! (`token`). Higher level commands such as `fish send` and `fish discord watch`
//! build on top of these primitives.

pub mod api;
pub mod token;

pub use api::{BotUser, Channel, DiscordApi, HttpDiscord, Message};
pub use token::{clear_token, resolve_token, store_token, token_path, validate_token};
