//! The sans-I/O wire v4 control-channel state machines (#91/#100/#244).
//!
//! `handle(Event) -> Vec<Action>` — pure and deterministic: the machines
//! never read a clock (all times arrive with events) and never do I/O.
//! The tokio/yamux adapters in the server and client crates are thin:
//! read frames → events, drain actions → write/close/apply.
//!
//! Since #244 the protocol machine is split by role:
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
//! [`ServerEvent::SnapshotDecision`]) — the machines own protocol
//! mechanics only: framing-level seq enforcement, message ordering,
//! ping/pong liveness, seq exhaustion, and the hello/snapshot
//! choreography.

pub mod client;
mod core;
pub mod server;

#[cfg(test)]
pub(crate) mod testutil;

pub use client::{ClientAction, ClientEvent, ClientMachine};
pub use server::{ArbitrationOutcome, HelloDecision, ServerAction, ServerEvent, ServerMachine};

use std::time::Duration;

use crate::control::frame;
use crate::RouteKey;

/// Injected constants (#100): tests lower these and drive a manual clock
/// (all times arrive with events — the machines never call `Instant::now`).
#[derive(Clone, Debug)]
pub struct Config {
    /// No Pong within this timeout → peer dead. Ping interval = timeout/3.
    /// Also the post-transmission arbitration response deadline; the
    /// HelloAck wait hint is 4× this value (#181).
    pub liveness_timeout: Duration,
    /// Max frame payload accepted (oversize → protocol-error close).
    pub max_frame_payload: u32,
    /// Soft cap on routes per RouteSnapshot (#104/#70): the server
    /// adapter injects `limits.max_routes_per_snapshot`; beyond it
    /// routes are rejected per-route as `too_many_routes` (register.rs).
    /// The receiver additionally enforces a hard cap of 4× this
    /// (min 256) on the RAW bytes before decoding, closing the
    /// connection on abuse. Since #164 this hard cap also covers
    /// SnapshotAck (accepted+rejected counted collectively, both
    /// roles); the client self-tunes this value from the snapshots it
    /// sends (on_push_snapshot) so legit acks always fit.
    pub max_snapshot_routes: u32,
    /// When the next seq would exceed this, the sender says farewell with
    /// Result{SEQ_EXHAUSTED} (using that next seq) and closes gracefully.
    /// Default 2^32 − 8; tests lower it to ~100.
    pub seq_close_threshold: u32,
    /// Additional absolute cap on the client arbitration wait. The
    /// effective cap is min(hint, max_wait_secs, 4× liveness_timeout),
    /// so it scales with timing config and live reloads (#181).
    pub max_wait_secs: u32,
    /// #129: server — no Hello within this timeout after the control
    /// stream opens (armed by the adapter via arm_hello_deadline) →
    /// protocol-error close. Pre-Hello connections answer pings and
    /// would otherwise hold their permits indefinitely. Injected by the
    /// server adapter (limits.handshake_timeout, #176 step 4).
    pub hello_timeout: Duration,
    /// Capability bits this side honors (Hello/HelloAck intersection).
    /// No bits are defined yet (SERVER_EVENTS is #98).
    pub local_capabilities: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            liveness_timeout: Duration::from_secs(15),
            max_frame_payload: frame::MAX_FRAME_PAYLOAD,
            max_snapshot_routes: 64,
            seq_close_threshold: u32::MAX - 7, // 2^32 − 8
            // #181: no separate absolute cap by default; the effective
            // cap below is 4× liveness_timeout (60 s at the default 15 s).
            max_wait_secs: u32::MAX,
            hello_timeout: Duration::from_secs(10),
            local_capabilities: 0,
        }
    }
}

impl Config {
    pub fn ping_interval(&self) -> Duration {
        self.liveness_timeout / 3
    }

    /// #181: bound a server wait hint by both the additional absolute cap
    /// and 4× the LOCAL liveness timeout. The latter covers queue + bounded
    /// write + response + margin and automatically follows live timing
    /// reloads; a malicious server cannot extend the wait beyond it.
    pub fn arbitration_wait_cap(&self, hint_secs: u32) -> u32 {
        let local_cap = self
            .liveness_timeout
            .as_secs()
            .saturating_mul(4)
            .clamp(1, u32::MAX as u64) as u32;
        hint_secs.min(self.max_wait_secs).min(local_cap)
    }
}

/// The action variants both roles share (#244): emitted by the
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
    /// FRAME-ARRIVAL time carried from the reader (#110 race 2).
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
    Superseded,
}

/// One rejected route inside a SnapshotAck.
#[derive(Clone, Debug, PartialEq)]
pub struct RejectedRoute {
    pub key: RouteKey,
    /// Parsed code — None when the peer sent a code this binary does not
    /// know (#232: never substitute Ok for an unknown code).
    pub code: Option<crate::control::proto::ErrorCode>,
    /// Raw wire code, preserved so unknown codes round-trip unchanged.
    pub raw_code: i32,
    /// Precise reason ("not_authorized", "no_listener", …).
    pub detail: String,
}
