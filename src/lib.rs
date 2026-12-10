//! `fishcryption` library: configuration, clipboard and command plumbing for
//! the `fish` binary.
//!
//! The binary in `src/main.rs` is a thin wrapper so integration tests can use
//! the modules directly.

pub mod cli;
pub mod clipboard;
pub mod commands;
pub mod config;
pub mod crypto;
pub mod discord;
pub mod error;
pub mod paths;
