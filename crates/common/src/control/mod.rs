//! Wire protocol v4 control channel (PROTOCOL.md §3).
//!
//! - [`proto`]: protobuf messages (hand-written prost structs; the
//!   `.proto` reference lives in `crates/common/proto/`).
//! - [`channel`]: the shared frame reader task and bounded frame write
//!   used by both adapters.
//! - [`arrivals`]: the read-time Pong arrival record the enforcers
//!   reconcile before expiring a ping or probe.
//! - [`frame`]: wire framing — the 10-byte control header and the minimal
//!   data-frame prefix, plus the raw-bytes protobuf walker used for
//!   unknown-identity-content detection.
//! - [`machine`]: the sans-I/O per-connection state machine
//!   (`handle(Event) -> Vec<Action>`).
//!
//! The server-side duplicate-owner coordinator (probe-first takeover,
//! serialized per owner key) lives in the server crate
//! (server/src/arbitration.rs) since — only the server uses it.

pub mod arrivals;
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
    /// The control stream ended (EOF). `source` keeps the typed io
    /// cause for abnormal ends (reset, truncated frame) and is None
    /// for a clean close between frames; the Display text stays
    /// context-only and log sites render the chain via
    /// `logging::error_chain`.
    ControlStreamClosed { source: Option<crate::BoxError> },
    /// A frame-level error ended the connection. The reader reports
    /// protocol errors as diagnostic text already (bad version,
    /// oversized frame) — there is no typed cause upstream to keep.
    FrameError(String),
    /// The yamux connection errored. `source` keeps the typed cause
    /// (the mux error) alongside the Display-stable message.
    ConnectionError {
        message: String,
        source: Option<crate::BoxError>,
    },
    /// The yamux connection closed by the peer.
    ConnectionClosedByPeer,
}

impl std::fmt::Display for Teardown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Teardown::MachineClosed => write!(f, "machine closed the connection"),
            Teardown::ControlStreamClosed { .. } => write!(f, "control stream closed"),
            Teardown::FrameError(e) => write!(f, "frame error: {e}"),
            Teardown::ConnectionError { message, .. } => write!(f, "connection error: {message}"),
            Teardown::ConnectionClosedByPeer => write!(f, "connection closed by peer"),
        }
    }
}

impl Teardown {
    /// A connection failure with a context-only message; the typed
    /// cause travels in `source` and the logs render the chain via
    /// `logging::error_chain`.
    pub fn connection_error(
        context: String,
        cause: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::ConnectionError {
            message: context,
            source: Some(Box::new(cause)),
        }
    }
}

impl std::error::Error for Teardown {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Teardown::ConnectionError { source, .. } => {
                source.as_deref().map(|e| e as &dyn std::error::Error)
            }
            Teardown::ControlStreamClosed { source } => {
                source.as_deref().map(|e| e as &dyn std::error::Error)
            }
            _ => None,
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
            Teardown::ControlStreamClosed { source: None }.to_string(),
            "control stream closed"
        );
        assert_eq!(
            Teardown::FrameError("bad version".to_string()).to_string(),
            "frame error: bad version"
        );
        assert_eq!(
            Teardown::ConnectionError {
                message: "reset".to_string(),
                source: None,
            }
            .to_string(),
            "connection error: reset"
        );
        assert_eq!(
            Teardown::ConnectionClosedByPeer.to_string(),
            "connection closed by peer"
        );
    }

    #[test]
    fn control_stream_closed_keeps_the_typed_cause_in_source() {
        // Display stays context-only; the io cause travels in `source`
        // and the operator log line renders the whole chain.
        let e = Teardown::ControlStreamClosed {
            source: Some(Box::new(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "reset by peer",
            ))),
        };
        assert_eq!(e.to_string(), "control stream closed");
        let chain = crate::logging::error_chain(&e);
        assert!(
            chain.contains("reset by peer"),
            "cause must render in the chain, got {chain}"
        );
    }
}
