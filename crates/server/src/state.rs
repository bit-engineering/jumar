//! Shared server state and routing-table types.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, Mutex, Notify, Semaphore};

use jumar_common::{ControlVersion, LimitsConfig};

use crate::limits::{ConnLimiter, FailureTracker, RateLimiter};

/// Route owner (#58): the authenticated principal plus the client-chosen
/// label. Ownership is the PAIR — a different principal using the same
/// label is a different owner (conflict, never eviction).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Owner {
    pub principal: String,
    pub label: String,
}

/// One registered route. `owner: None` marks the internal control route —
/// external clients always own routes under `Some(Owner)`, so the control
/// route can never match an external owner — conflict-matched, or cleaned
/// up by a client.
pub struct RouteEntry {
    pub owner: Option<Owner>,
    pub dest: Dest,
}

/// Where a registered hostname's traffic goes.
pub enum Dest {
    /// The built-in control channel (the reserved control hostname).
    Control,
    /// A client's yamux connection: open a stream per incoming request.
    Client(ClientDest),
}

/// A client connection as a routing destination. `version` records which
/// stream-open frame version the connection negotiated; `streams` bounds
/// the number of concurrent request streams (issue #13).
#[derive(Clone)]
pub struct ClientDest {
    pub open: mpsc::Sender<OpenRequest>,
    pub streams: Arc<Semaphore>,
    pub version: ControlVersion,
}

/// Request to open a new stream on a client's connection; the driver task
/// answers through the oneshot once the stream is established.
pub type OpenRequest = oneshot::Sender<std::io::Result<yamux::Stream>>;

/// A live control connection (one per owner; last wins within the owner).
pub struct ConnHandle {
    pub shutdown: Arc<Notify>,
    /// Request-stream budget of this connection — the same semaphore its
    /// ClientDest clones hand to edge tasks. Used to detect when the
    /// connection's in-flight streams have drained after eviction (#6).
    pub streams: Arc<Semaphore>,
}

/// One authenticated principal (#58): a stable id plus the hostnames its
/// tokens may register. Built from the [[auth]] rules at startup.
pub struct Principal {
    pub id: String,
    pub allowed_hostnames: Vec<String>,
}

pub struct Shared {
    /// hostname → destination. Pre-seeded with the control hostname.
    /// Raw-TCP passthrough routes live in the same table under synthetic
    /// `"tcp:<port>"` keys (#61) — hostnames can never contain ':', so
    /// the two keyspaces cannot collide (see `tcp_route_key` in common).
    pub routes: Mutex<HashMap<String, RouteEntry>>,
    /// token_key → principal, built from config at startup (#58). Raw
    /// tokens are not stored here — only their SHA-256 keys.
    pub principals: HashMap<String, Principal>,
    /// owner → live control connection (last connection wins per owner).
    pub conns: Mutex<HashMap<Owner, ConnHandle>>,
    /// Edge hardening limits and their per-IP trackers.
    pub limits: LimitsConfig,
    pub conn_limiter: Arc<ConnLimiter>,
    pub conn_rate: RateLimiter,
    pub control_rate: RateLimiter,
    pub auth_failures: FailureTracker,
}
