//! Wire protocol v4 control channel (PROTOCOL.md §3).
//!
//! - [`proto`]: protobuf messages (hand-written prost structs; the
//!   `.proto` reference lives in `crates/common/proto/`).
//! - [`channel`]: the shared frame reader task and bounded frame write
//!   used by both adapters (#246).
//! - [`frame`]: wire framing — the 10-byte control header and the minimal
//!   data-frame prefix, plus the raw-bytes protobuf walker used for
//!   unknown-identity-content detection.
//! - [`machine`]: the sans-I/O per-connection state machine
//!   (`handle(Event) -> Vec<Action>`).
//!
//! The server-side duplicate-owner coordinator (probe-first takeover,
//! serialized per owner key) lives in the server crate
//! (server/src/arbitration.rs) since #240 — only the server uses it.

pub mod channel;
pub mod frame;
pub mod machine;
pub mod proto;

/// Why a control connection's drive loop ended: one enum with `Display`
/// instead of ad-hoc string literals in each adapter, so the reasons can
/// be matched, counted and tested. Only the reasons BOTH roles share live
/// here; each role's own reasons live in its crate (`ServerTeardown`,
/// `ClientTeardown`) and wrap this enum. The Display text matches the
/// historical log lines.
#[derive(Debug)]
pub enum Teardown {
    /// The machine emitted a Close action.
    MachineClosed,
    /// The control stream ended (EOF).
    ControlStreamClosed,
    /// A frame-level error ended the connection.
    FrameError(String),
    /// The yamux connection errored.
    ConnectionError(String),
    /// The yamux connection closed by the peer.
    ConnectionClosedByPeer,
}

impl std::fmt::Display for Teardown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Teardown::MachineClosed => write!(f, "machine closed the connection"),
            Teardown::ControlStreamClosed => write!(f, "control stream closed"),
            Teardown::FrameError(e) => write!(f, "frame error: {e}"),
            Teardown::ConnectionError(e) => write!(f, "connection error: {e}"),
            Teardown::ConnectionClosedByPeer => write!(f, "connection closed by peer"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Teardown;

    #[test]
    fn teardown_display_matches_historical_log_lines() {
        assert_eq!(
            Teardown::MachineClosed.to_string(),
            "machine closed the connection"
        );
        assert_eq!(
            Teardown::ControlStreamClosed.to_string(),
            "control stream closed"
        );
        assert_eq!(
            Teardown::FrameError("bad version".to_string()).to_string(),
            "frame error: bad version"
        );
        assert_eq!(
            Teardown::ConnectionError("reset".to_string()).to_string(),
            "connection error: reset"
        );
        assert_eq!(
            Teardown::ConnectionClosedByPeer.to_string(),
            "connection closed by peer"
        );
    }
}
