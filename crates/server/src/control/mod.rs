//! The v4 control channel (PROTOCOL.md §3): the HTTP Upgrade handshake
//! ([`handshake`]) and the per-connection driver ([`driver`]).

pub mod driver;
pub mod handshake;
