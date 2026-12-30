//! Shared protocol types and helpers for jumar.
//!
//! Kept in one crate so the server and client binaries can never disagree
//! about message or model shapes. Role-specific configuration lives in
//! the owning crates (server/src/config.rs, client/src/config.rs); this
//! crate keeps the shared model ([`model`]), the wire protocol
//! ([`control`]) and the shared helpers.

pub mod build_info;
pub mod config;
pub mod control;
pub mod fsutil;
#[cfg(test)]
mod fuzz;
pub mod headers;
pub mod logging;
mod model;
pub mod pipe;
pub mod prefixed;
pub mod self_update;
pub mod startup;
pub mod timing;

pub use model::*;

/// A typed error cause carried alongside a Display-stable message.
/// Variants that flatten a cause into text keep the original message
/// for Display and store the cause here, so callers can match on the
/// cause (e.g. `io::ErrorKind`) instead of re-parsing strings.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The workspace version (bumped in the root Cargo.toml before tagging a
/// release). Used by --version and the self-update check.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
