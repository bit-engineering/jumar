//! Shared server state and routing-table types.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, Mutex, Notify, Semaphore};

use jumar_common::{AuthRule, LimitsConfig};

use crate::limits::{ConnLimiter, FailureTracker, RateLimiter};

/// One registered route. `owner: None` marks the internal control route —
/// external clients always own routes under `Some(label)`, so the control
/// route can never match an external owner — conflict-matched, or cleaned
/// up by a client.
pub struct RouteEntry {
    pub owner: Option<String>,
    pub dest: Dest,
}

/// Where a registered hostname's traffic goes.
pub enum Dest {
    /// The built-in control channel (the reserved control hostname).
    Control,
    /// A client's yamux connection: open a stream per incoming request.
    Client(ClientDest),
}

/// A client connection as a routing destination. `v2` records which stream
/// frame version the connection negotiated; `streams` bounds the number of
/// concurrent request streams (issue #13).
#[derive(Clone)]
pub struct ClientDest {
    pub open: mpsc::Sender<OpenRequest>,
    pub streams: Arc<Semaphore>,
    pub v2: bool,
}

/// Request to open a new stream on a client's connection; the driver task
/// answers through the oneshot once the stream is established.
pub type OpenRequest = oneshot::Sender<std::io::Result<yamux::Stream>>;

/// A live control connection (one per authenticated client_id; last wins).
pub struct ConnHandle {
    pub shutdown: Arc<Notify>,
    /// Request-stream budget of this connection — the same semaphore its
    /// ClientDest clones hand to edge tasks. Used to detect when the
    /// connection's in-flight streams have drained after eviction (#6).
    pub streams: Arc<Semaphore>,
}

pub struct Shared {
    /// hostname → destination. Pre-seeded with the control hostname.
    pub routes: Mutex<HashMap<String, RouteEntry>>,
    /// auth rules from config.
    pub auth: Vec<AuthRule>,
    /// client_id → live control connection (last connection wins per owner).
    pub conns: Mutex<HashMap<String, ConnHandle>>,
    /// Edge hardening limits and their per-IP trackers.
    pub limits: LimitsConfig,
    pub conn_limiter: Arc<ConnLimiter>,
    pub conn_rate: RateLimiter,
    pub control_rate: RateLimiter,
    pub auth_failures: FailureTracker,
}
