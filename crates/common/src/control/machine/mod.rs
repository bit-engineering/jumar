//! The sans-I/O wire v4 control-channel state machines (PROTOCOL.md §3/§4).
//!
//! `handle(Event) -> Vec<Action>` — pure and deterministic: the machines
//! never read a clock (all times arrive with events) and never do I/O.
//! The tokio/yamux adapters in the server and client crates are thin:
//! read frames → events, drain actions → write/close/apply.
//!
//! Since the protocol machine is split by role:
//!
//! - [`client`]: [`ClientMachine`] — the Hello/HelloAck choreography, the
//!   arbitration wait, snapshot push and SnapshotAck correlation.
//! - [`server`]: [`ServerMachine`] — the Hello decision flow, snapshot
//!   validation correlation, the deferred/arbitration flow and probes.
//! - [`core`]: the shared [`ChannelCore`] — seq enforcement, the ping
//!   schedule, the liveness deadline and the bounded send path.
//!
//! Each role has its own Event/Action enums, so neither adapter carries
//! unreachable arms for the other role's variants. Domain decisions that
//! need server state (grants, caps, arbitration) are emitted as actions
//! ([`ServerAction::HelloReceived`], [`ServerAction::SnapshotReceived`])
//! and fed back as events ([`ServerEvent::HelloDecision`],
//! [`ServerEvent::SnapshotDecision`]). Transmission is fed back the
//! same way ([`ClientEvent::Sent`], [`ServerEvent::Sent`]): the
//! adapter confirms each successful write immediately, before any
//! frame read afterwards is processed, and the machines arm their
//! deadlines (ping liveness, the HelloAck wait) from the confirmed
//! transmission time — decision time is not transmission time.
//! The machines own protocol mechanics only: framing-level seq
//! enforcement, message ordering, ping/pong liveness, seq exhaustion,
//! and the hello/snapshot choreography.

pub mod client;
mod core;
pub mod server;

#[cfg(test)]
pub(crate) mod testutil;

pub use client::{ClientAction, ClientEvent, ClientMachine, NO_WAIT_CAP};
pub use server::{ArbitrationOutcome, HelloDecision, ServerAction, ServerEvent, ServerMachine};

use std::time::Duration;

use crate::control::frame;
use crate::RouteKey;

/// Injected constants: tests lower these and drive a manual clock
/// (all times arrive with events — the machines never call `Instant::now`).
#[derive(Clone, Debug)]
pub struct Config {
    /// No Pong within this timeout → peer dead. Ping interval = timeout/3.
    /// Also the post-transmission arbitration response deadline; the
    /// HelloAck wait hint is 4× this value.
    pub liveness_timeout: Duration,
    /// Max frame payload accepted (oversize → protocol-error close).
    pub max_frame_payload: u32,
    /// Soft cap on routes per RouteSnapshot: the server
    /// adapter injects `limits.max_routes_per_snapshot`; beyond it
    /// routes are rejected per-route as `too_many_routes` (register.rs).
    /// The receiver additionally enforces a hard cap of 4× this
    /// (min 256) on the RAW bytes before decoding, closing the
    /// connection on abuse. Since this hard cap also covers
    /// SnapshotAck (accepted+rejected counted collectively, both
    /// roles); the client self-tunes this value from the snapshots it
    /// sends (on_push_snapshot) so legit acks always fit.
    pub max_snapshot_routes: u32,
    /// When the next seq would exceed this, the sender says farewell with
    /// Result{SEQ_EXHAUSTED} (using that next seq) and closes gracefully.
    /// Default 2^32 − 8; tests lower it to ~100.
    pub seq_close_threshold: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            liveness_timeout: crate::timing::DEFAULT_LIVENESS_TIMEOUT,
            max_frame_payload: frame::MAX_FRAME_PAYLOAD,
            max_snapshot_routes: 64,
            seq_close_threshold: u32::MAX - 7, // 2^32 − 8
        }
    }
}

impl Config {
    pub fn ping_interval(&self) -> Duration {
        self.liveness_timeout / 3
    }
}

/// The action variants both roles share: emitted by the
/// [`ChannelCore`](core::ChannelCore) and converted into the role action
/// enums via `From`. Adapters match on [`ClientAction`]/[`ServerAction`],
/// never on this enum directly.
#[derive(Clone, Debug, PartialEq)]
pub enum CoreAction {
    /// Write this message as one frame with the given seq.
    Send {
        seq: u32,
        msg: crate::control::proto::Message,
    },
    /// Tear the connection down; the adapter logs the reason.
    Close(CloseReason),
    /// A Result arrived. `code` is the raw wire value.
    ResultReceived {
        code: i32,
        detail: String,
        in_reply_to: u32,
    },
    /// A Pong matched an outstanding ping — liveness proof. `at` is the
    /// FRAME-ARRIVAL time carried from the reader, not the processing
    /// time — under queue backlog the two differ.
    PongMatched { nonce: u64, at: std::time::Instant },
    /// Unknown message type skipped via its length prefix (counted/logged
    /// by the adapter).
    UnknownTypeSkipped { msg_type: u8, seq: u32, len: usize },
}

#[derive(Clone, Debug, PartialEq)]
pub enum CloseReason {
    ProtocolError(String),
    /// Our own seq exhaustion farewell was sent.
    SeqExhausted,
    /// A Result with this code was sent; close after it.
    Rejected {
        code: crate::control::proto::ErrorCode,
        detail: String,
    },
    PeerDead,
    WaitExpired,
    /// The HelloAck never arrived within the liveness timeout,
    /// measured from the Hello (client side — a server that answers
    /// pings but withholds the HelloAck cannot park the client
    /// unregistered; liveness only fires on unanswered pings).
    HelloAckTimeout,
    Superseded,
}

impl std::fmt::Display for CloseReason {
    /// Role-neutral text: both drivers log `warn!("{prefix}: {reason}")`
    /// with their own connection prefix, so the wording lives in ONE
    /// place. The peer-controlled Rejected detail is sanitized here (no
    /// log forging via control chars, no oversized fields).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CloseReason::ProtocolError(e) => write!(f, "protocol error: {e}"),
            CloseReason::SeqExhausted => write!(f, "seq exhausted — closing"),
            CloseReason::Rejected { code, detail } => write!(
                f,
                "rejected ({code:?}): {}",
                crate::logging::sanitize_log_field(detail, 256)
            ),
            CloseReason::PeerDead => write!(f, "peer dead (liveness timeout)"),
            CloseReason::WaitExpired => write!(f, "arbitration wait expired"),
            CloseReason::HelloAckTimeout => {
                write!(f, "no HelloAck within the liveness timeout")
            }
            CloseReason::Superseded => write!(f, "superseded by a live connection"),
        }
    }
}

/// One rejected route inside a SnapshotAck.
#[derive(Clone, Debug, PartialEq)]
pub struct RejectedRoute {
    pub key: RouteKey,
    /// Parsed code — None when the peer sent a code this binary does not
    /// know (never substitute Ok for an unknown code).
    pub code: Option<crate::control::proto::ErrorCode>,
    /// Raw wire code, preserved so unknown codes round-trip unchanged.
    pub raw_code: i32,
    /// Precise reason ("not_authorized", "no_listener", …).
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::CloseReason;

    #[test]
    fn close_reason_display_is_role_neutral_and_sanitized() {
        // Display texts are pinned — operator log lines must not
        // change accidentally; both drivers render "{prefix}: {reason}".
        assert_eq!(
            CloseReason::ProtocolError("bad frame".to_string()).to_string(),
            "protocol error: bad frame"
        );
        assert_eq!(
            CloseReason::SeqExhausted.to_string(),
            "seq exhausted — closing"
        );
        assert_eq!(
            CloseReason::PeerDead.to_string(),
            "peer dead (liveness timeout)"
        );
        assert_eq!(
            CloseReason::WaitExpired.to_string(),
            "arbitration wait expired"
        );
        assert_eq!(
            CloseReason::HelloAckTimeout.to_string(),
            "no HelloAck within the liveness timeout"
        );
        assert_eq!(
            CloseReason::Superseded.to_string(),
            "superseded by a live connection"
        );
        // the peer-controlled detail is sanitized (control chars and
        // oversized fields never reach the log raw).
        let evil = format!("bad\u{2028}detail{}", "x".repeat(300));
        let rendered = CloseReason::Rejected {
            code: crate::control::proto::ErrorCode::OwnerConflict,
            detail: evil,
        }
        .to_string();
        assert!(
            rendered.starts_with("rejected (OwnerConflict): "),
            "got {rendered}"
        );
        assert!(!rendered.contains('\u{2028}'), "got {rendered}");
        assert!(rendered.len() < 400, "got {rendered}");
    }
}
