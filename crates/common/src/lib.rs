//! Shared protocol types and helpers for jumar (#240).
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
pub mod headers;
pub mod logging;
mod model;
pub mod pipe;
pub mod prefixed;
pub mod self_update;
pub mod startup;
pub mod timing;

pub use model::*;

/// The workspace version (bumped in the root Cargo.toml before tagging a
/// release). Used by --version and the self-update check (#37, #38).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
