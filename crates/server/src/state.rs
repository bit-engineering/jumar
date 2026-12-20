//! Shared server state and routing-table types.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, Mutex, Notify, Semaphore};

use jumar_common::{ControlVersion, LimitsConfig, ListenerMode, RouteKey};

use crate::limits::{ConnLimiter, FailureTracker, RateLimiter};

/// Route owner (#58): the authenticated principal plus the client-chosen
/// label. Ownership is the PAIR — a different principal using the same
/// label is a different owner (conflict, never eviction).
///
/// One `Owner` is created per control connection and shared via `Arc`
/// (#70): every route entry of that connection points at the same
/// allocation instead of cloning the strings per route. Equality stays
/// value-based (Arc delegates PartialEq/Eq/Hash to the inner Owner), so
/// a reconnect with the same principal + label is still the same owner
/// even though it allocates a fresh Arc.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Owner {
    pub principal: String,
    pub label: String,
}

/// One registered route. `owner: None` marks the internal control route —
/// external clients always own routes under `Some(Arc<Owner>)`, so the
/// control route can never match an external owner — conflict-matched,
/// or cleaned up by a client.
pub struct RouteEntry {
    pub owner: Option<Arc<Owner>>,
    pub dest: Dest,
}

/// Where a registered route's traffic goes.
#[derive(Clone)]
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

/// One authenticated principal (#58): a stable id plus the hostnames and
/// TCP ports its tokens may register. Built from the [[auth]] rules at
/// startup.
pub struct Principal {
    pub id: String,
    pub allowed_hostnames: Vec<String>,
    /// Raw-TCP ports this principal may register (#62, strict allowlist).
    pub allowed_tcp_ports: Vec<u16>,
}

pub struct Shared {
    /// (port, optional hostname) → destination (#66). Pre-seeded with the
    /// control route. Host routes and port-only passthrough routes live in
    /// the same table under the same key type — ownership, conflict,
    /// eviction and cleanup semantics are identical for both.
    pub routes: Mutex<HashMap<RouteKey, RouteEntry>>,
    /// token_key → principal, built from config at startup (#58). Raw
    /// tokens are not stored here — only their SHA-256 keys.
    pub principals: HashMap<String, Principal>,
    /// port → configured listener mode, from [[listeners]] (#62). Used at
    /// registration time to enforce the strict TCP-port allowlist.
    pub listener_modes: HashMap<u16, ListenerMode>,
    /// owner → live control connection (last connection wins per owner).
    /// Keyed by the same Arc<Owner> the route entries share (#70).
    pub conns: Mutex<HashMap<Arc<Owner>, ConnHandle>>,
    /// Global backstop on live control connections (#70): one permit per
    /// in-flight control handshake/connection, across all principals.
    pub control_semaphore: Arc<Semaphore>,
    /// Edge hardening limits and their per-IP trackers.
    pub limits: LimitsConfig,
    pub conn_limiter: Arc<ConnLimiter>,
    pub conn_rate: RateLimiter,
    pub control_rate: RateLimiter,
    pub auth_failures: FailureTracker,
}
