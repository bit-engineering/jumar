//! Shared server state and routing-table types.

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify, Semaphore};

use crate::arbitration::{ConnId, OwnerKey};
use crate::config::{LimitsConfig, ListenerMode};
use jumar_common::control::machine::ServerEvent as MachineEvent;
use jumar_common::RouteKey;

use crate::arbiter::Arbiter;
use crate::edge_log::EdgeLog;
use crate::limits::{ConnLimiter, FailureTracker, RateLimiter};

/// Messages from the control-stream READER task to its driver (#243):
/// one channel-specific type, so an arbitration message on the reader
/// channel is unrepresentable instead of a defensive wildcard arm.
pub enum ReaderMsg {
    /// A decoded frame turned into a machine event.
    Event(MachineEvent),
    /// The control stream reached EOF or a read error.
    ControlStreamEof,
    /// A frame-level protocol error detected by the reader (bad version,
    /// oversized frame, truncated header) — protocol-error close.
    ProtocolError(String),
}

/// Messages on a driver's ARBITRATION channel (#243): from the arbiter
/// actor (remote routing and caller-targeted replies). Channel-specific,
/// so a reader lifecycle notice here is unrepresentable.
pub enum ArbMsg {
    /// A machine event routed from another driver or the actor.
    Event(MachineEvent),
    /// #110 race 3: this connection WON an arbitration — purge the loser
    /// (conn id) and claim the owner key atomically under one lock hold,
    /// then accept.
    ArbitrationWon { incumbent: ConnId },
}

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

impl Owner {
    pub fn key(&self) -> OwnerKey {
        OwnerKey {
            principal: self.principal.clone(),
            client_id: self.label.clone(),
        }
    }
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

/// A client connection as a routing destination. `streams` bounds the
/// number of concurrent request streams (issue #13).
#[derive(Clone)]
pub struct ClientDest {
    pub open: mpsc::Sender<OpenRequest>,
    pub streams: Arc<Semaphore>,
    /// #201: per-visitor-IP stream budget within this client connection
    /// — one source cannot fill the shared per-client stream pool and
    /// starve the client's other routes.
    pub ip_streams: Arc<crate::limits::IpStreamBudget>,
    /// #187: terminal watch value set during this control connection's
    /// cleanup. Visitor pipes select on it so idle-timeout=0 cannot leave
    /// tasks/permits parked after the owning client disappears. Unlike
    /// Notify::notify_waiters, late subscribers also observe the value.
    pub visitor_shutdown: watch::Sender<bool>,
}

/// Request to open a new stream on a client's connection; the driver task
/// answers through the oneshot once the stream is established.
pub type OpenRequest = oneshot::Sender<std::io::Result<yamux::Stream>>;

/// A live control connection's handle: the shutdown signal used to tear
/// the connection down remotely (arbitration purge, #91 §5).
pub struct ConnHandle {
    pub shutdown: Arc<Notify>,
}

/// A control connection registered for an owner key (v4: registration
/// happens at Hello-accept, routes arrive via RouteSnapshot).
pub struct ConnEntry {
    pub handle: ConnHandle,
    /// Globally unique, never reused — the stale-message guard: applies
    /// check the current entry's conn id, so a purged connection's late
    /// messages are inert (#91 §5 generation counter).
    pub conn_id: ConnId,
    /// Per-owner-key generation, incremented on each registration
    /// (#91 §5); kept for log correlation ("applied seq 42 on gen 7").
    pub generation: u64,
}

/// One authenticated principal (#58): a stable id plus the hostnames and
/// TCP ports its tokens may register. Built from the [[auth]] rules at
/// startup.
#[derive(Clone)]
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
    /// owner → live control connection (one per owner key; duplicates go
    /// through probe-first arbitration, #91 §5).
    pub conns: Mutex<HashMap<Arc<Owner>, ConnEntry>>,
    /// Per-owner-key generation counter (#91 §5). Retained across
    /// unregisters so generations never repeat while a connection or
    /// arbitration can still reference the key; pruned once the owner
    /// key is fully idle (#109 — bounds label-cycling growth; repeats
    /// after a prune are safe because all staleness guards are
    /// conn_id-based and conn ids are never reused).
    pub generations: Mutex<HashMap<Arc<Owner>, u64>>,
    /// Duplicate-owner arbitration coordinator (#91 §5), shared across
    /// all control connections. #177 step 1: a handle to the arbiter
    /// ACTOR task that solely owns the `Arbitrator` — no more shared
    /// `Mutex<Arbitrator>` (design decisions in issue #177, D1–D4).
    pub arbiter: Arbiter,
    /// Globally unique connection ids (never reused).
    pub next_conn_id: AtomicU64,
    /// #174: ports whose admission is control_only — routes on them can
    /// never serve visitors (dispatch closes them as misconfiguration,
    /// #149), so snapshot validation rejects them as port_not_routable.
    pub control_only_ports: std::collections::HashSet<u16>,
    /// Global backstop on live control connections (#70): one permit per
    /// in-flight control handshake/connection, across all principals.
    /// Size derived: 8× expected_clients.
    pub control_semaphore: Arc<Semaphore>,
    /// Global backstop on live VISITOR connections (#125, #176 step 3):
    /// one permit per dispatched visitor connection, held for the
    /// connection task's lifetime — bounds task/socket accumulation
    /// across many source IPs. Acquired at visitor dispatch (post-SNI),
    /// never by control connections. Size derived: 16×C×V.
    pub data_semaphore: Arc<Semaphore>,
    /// #169/#176 step 3/4: global backstop on PRE-DISPATCH handshakes
    /// across all listeners — acquired at accept, released at the
    /// dispatch swap (visitor) or the post-auth swap (control).
    /// Unauthenticated peers hold only handshake-phase slots, never
    /// authenticated control slots (control_semaphore) or data slots
    /// (data_semaphore). Size derived: 256× expected_clients.
    pub handshake_semaphore: Arc<Semaphore>,
    /// #129: principal id → live control connections (pre-registration
    /// connections count too), capped per principal so one token cannot
    /// park the global control slots with pre-Hello connections. std
    /// Mutex in an Arc: the critical section never awaits and the RAII
    /// guard must decrement synchronously on drop.
    pub principal_conns: std::sync::Arc<std::sync::Mutex<HashMap<String, usize>>>,
    /// #183: bounded, fixed-reason aggregation for high-volume edge rejects.
    pub edge_log: Arc<EdgeLog>,
    /// Edge hardening limits and their per-IP trackers.
    pub limits: LimitsConfig,
    pub conn_limiter: Arc<ConnLimiter>,
    /// #176 step 4: per-IP cap on the pre-dispatch handshake phase,
    /// derived (2× expected_clients) — ONE shared limiter for all
    /// listeners (the former per-listener knob is gone). Covers
    /// same-IP boot bursts (the docker-host case).
    pub handshake_limiter: Arc<ConnLimiter>,
    pub conn_rate: RateLimiter,
    pub control_rate: RateLimiter,
    pub auth_failures: FailureTracker,
}

impl Shared {
    pub fn next_conn_id(&self) -> ConnId {
        self.next_conn_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// #129: count one more live control connection for this principal
    /// (pre-registration connections count too, so one token cannot park
    /// the global slots with connections that never send a Hello).
    /// Returns None when the per-principal cap is reached; the cap is
    /// the derived limits.max_control_connections_per_principal() (2×C).
    pub fn try_acquire_principal_conn(
        self: &Arc<Self>,
        principal: &str,
        cap: usize,
    ) -> Option<PrincipalConnGuard> {
        let mut counts = self
            .principal_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let c = counts.entry(principal.to_string()).or_insert(0);
        if *c >= cap {
            return None;
        }
        *c += 1;
        Some(PrincipalConnGuard {
            principal: principal.to_string(),
            counts: Arc::clone(&self.principal_conns),
        })
    }
}

/// #129: RAII guard for one live control connection of a principal.
/// Decrements the count on drop (connection end, any reason).
pub struct PrincipalConnGuard {
    principal: String,
    counts: std::sync::Arc<std::sync::Mutex<HashMap<String, usize>>>,
}

impl Drop for PrincipalConnGuard {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = counts.get_mut(&self.principal) {
            *c -= 1;
            if *c == 0 {
                counts.remove(&self.principal);
            }
        }
    }
}
