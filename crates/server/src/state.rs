//! Shared server state and routing-table types.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch, Mutex, Semaphore};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};
use tokio_util::sync::CancellationToken;

use crate::arbitration::{AskEvent, ConnId, OwnerKey};
use crate::config::{LimitsConfig, ListenerMode};
use jumar_common::control::channel;
use jumar_common::control::machine::ServerEvent as MachineEvent;
use jumar_common::logging::{info, sanitize_log_field};
use jumar_common::RouteKey;

use crate::arbiter::Arbiter;
use crate::edge_log::EdgeLog;
use crate::limits::{ConnLimiter, FailureTracker, RateLimiter};
use crate::register::{ClaimError, RoutePolicy};
use jumar_common::control::machine::RejectedRoute;

/// Messages from the control-stream READER task to its driver: the
/// shared [`channel::ReaderMsg`] instantiated with the server's machine
/// event, so an arbitration message on the reader channel is
/// unrepresentable instead of a defensive wildcard arm.
pub type ReaderMsg = channel::ReaderMsg<MachineEvent>;

/// Messages on a driver's ARBITRATION channel: from the arbiter
/// actor (remote routing and caller-targeted replies). Channel-specific,
/// so a reader lifecycle notice here is unrepresentable.
pub enum ArbMsg {
    /// A machine event routed from another driver or the actor.
    Event(MachineEvent),
    /// This connection WON an arbitration — purge the loser (conn id)
    /// and claim the owner key atomically under one lock hold, then
    /// accept.
    ArbitrationWon { incumbent: ConnId },
}

/// Route owner: the authenticated principal plus the client-chosen
/// label. Ownership is the PAIR — a different principal using the same
/// label is a different owner (conflict, never eviction).
///
/// One `Owner` is created per control connection and shared via `Arc`
/// every route entry of that connection points at the same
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

/// One registered route: either the internal control route or a
/// client-owned route. The owner lives inside the `Client` variant —
/// owner-less client routes and client-owned control routes are
/// unrepresentable, so consumers never re-derive the invariant.
#[derive(Clone)]
pub enum RouteEntry {
    /// The built-in control channel (the reserved control hostname) —
    /// never owned by an external client, so it can never match an
    /// external owner in conflict checks or cleanup.
    Control,
    /// A client's route: the owner key plus the yamux destination
    /// (open a stream per incoming request).
    Client { owner: Arc<Owner>, dest: ClientDest },
}

impl RouteEntry {
    /// The owning client, when the route is client-owned (None for the
    /// internal control route).
    pub fn owned_by(&self) -> Option<&Arc<Owner>> {
        match self {
            RouteEntry::Control => None,
            RouteEntry::Client { owner, .. } => Some(owner),
        }
    }
}

/// A client connection as a routing destination. `streams` bounds the
/// number of concurrent request streams.
#[derive(Clone)]
pub struct ClientDest {
    pub open: mpsc::Sender<OpenRequest>,
    pub streams: Arc<Semaphore>,
    /// per-visitor-IP stream budget within this client connection
    /// — one source cannot fill the shared per-client stream pool and
    /// starve the client's other routes.
    pub ip_streams: Arc<crate::limits::IpStreamBudget>,
    /// terminal shutdown signal set during this control connection's
    /// cleanup. Visitor pipes select on it so idle-timeout=0 cannot leave
    /// tasks/permits parked after the owning client disappears.
    pub visitor_shutdown: VisitorShutdown,
    /// Log budget for visitor-pipe events of this control connection,
    /// shared by all its visitor tasks — the server counterpart of the
    /// client's proxy_log_budget. An idle-timeout flood at low idle
    /// settings must not produce one log line per pipe.
    pub visitor_log_budget: Arc<jumar_common::logging::LogTokens>,
    /// Drop reports for yamux stream handles handed out on this
    /// connection, counted by the edge when it drops a handle. The
    /// outbound opener's cap estimate reads this (upstream-yamux
    /// workaround — see pipe::DataPauseGate for the removal condition).
    pub stream_drops: Arc<AtomicUsize>,
    /// Connection-wide data-write pause gate for the open guard
    /// (upstream-yamux workaround — see pipe::DataPauseGate).
    pub data_pause: jumar_common::pipe::DataPauseGate,
}

/// Terminal shutdown signal for a client connection's visitor pipes.
/// The watch value is MONOTONIC: close() writes true and nothing can
/// write false, so late subscribers always observe the shutdown — the
/// invariant is enforced by the type, not by comments. Receivers get
/// subscribe() only; send capability stays private. (Unlike
/// Notify::notify_waiters, late subscribers also observe the value.)
#[derive(Clone)]
pub struct VisitorShutdown {
    tx: watch::Sender<bool>,
}

impl VisitorShutdown {
    pub fn new() -> Self {
        Self {
            tx: watch::channel(false).0,
        }
    }

    /// Mark the owning control connection closed. Terminal: the value
    /// stays true for late subscribers holding a cloned destination.
    pub fn close(&self) {
        self.tx.send_replace(true);
    }

    /// Subscribe to the shutdown signal (receivers only).
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }
}

impl Default for VisitorShutdown {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientDest {
    /// A client destination's per-connection budgets, derived from the
    /// shared limits. `open` is the driver's stream-open request queue.
    /// One construction point for the drive loop and the fixtures.
    pub fn new(shared: &Shared, open: mpsc::Sender<OpenRequest>) -> Self {
        Self {
            open,
            streams: Arc::new(Semaphore::new(shared.limits.max_streams_per_client())),
            ip_streams: Arc::new(crate::limits::IpStreamBudget::new(
                shared.limits.max_streams_per_ip_per_client(),
            )),
            visitor_shutdown: VisitorShutdown::new(),
            visitor_log_budget: Arc::new(jumar_common::logging::LogTokens::new(8)),
            stream_drops: Arc::new(AtomicUsize::new(0)),
            data_pause: jumar_common::pipe::DataPauseGate::default(),
        }
    }
}

/// Why a stream open failed, transported to the edge so it can map the
/// rejection reason honestly (a bare Option forced every failure into
/// the same bucket).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenFailure {
    /// The owning connection is gone, or the bounded open queue evicted
    /// the waiter.
    Gone,
    /// The transport stream cap is estimated to be reached (open guard,
    /// upstream-yamux workaround — see pipe::DataPauseGate); the visitor
    /// may retry later.
    AtCapacity,
}

/// Request to open a new stream on a client's connection; the driver task
/// answers through the oneshot once the stream is established. `Err`
/// carries the failure kind so the edge maps the rejection reason.
pub type OpenRequest = oneshot::Sender<Result<CountedStream, OpenFailure>>;

/// A yamux stream handle that reports its own drop to the connection's
/// open-guard counter exactly once, wherever the handle dies.
///
/// WORKAROUND (upstream yamux 0.14.1, tracked in rust-yamux#242): the
/// open guard's estimate counts opened minus confirmed drops, so EVERY
/// drop must be reported — a missed report inflates the estimate
/// permanently (a sticky pause/Reject cycle until reconnect). Manual
/// report sites missed drops in narrow races (a failed oneshot send, a
/// receiver dropped after a successful send, a report issued before the
/// handle actually died); RAII makes the report inseparable from the
/// handle's death: sender failure, receiver cancellation, timeout,
/// purge and every early return are covered structurally, and the
/// report fires at the actual drop, not before it. REMOVAL CONDITION:
/// same as the open guard — remove once a yamux release reclaims
/// dropped handles without the pending-write-frame gate.
#[derive(Debug)]
pub struct CountedStream {
    inner: Compat<yamux::Stream>,
    // Declared AFTER inner: struct fields drop in declaration order,
    // so the yamux handle (and its drop command) is destroyed BEFORE
    // the report fires — the counter never publishes a drop whose
    // handle is still alive (a Drop impl on CountedStream itself would
    // run before field destruction and publish too early). Underscore
    // prefix: the field exists only for its Drop side effect.
    _report: DropReport,
}

#[derive(Debug)]
struct DropReport(Arc<AtomicUsize>);

impl Drop for DropReport {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl CountedStream {
    pub fn new(stream: yamux::Stream, drops: Arc<AtomicUsize>) -> Self {
        CountedStream {
            inner: stream.compat(),
            _report: DropReport(drops),
        }
    }
}

impl AsyncRead for CountedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CountedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A live control connection's handle: the shutdown signal used to tear
/// the connection down remotely (arbitration purge, PROTOCOL.md §4.3).
pub struct ConnHandle {
    /// Purge signal (arbitration loss), fired by the winner during
    /// purge/claim. A CancellationToken (not a Notify) so the loser's
    /// driver can select it against in-flight control writes and domain
    /// waits — a backpressured write must not delay purge observation.
    pub shutdown: CancellationToken,
    /// This connection's visitor-pipe shutdown, closed synchronously
    /// during purge/claim so old-owner pipes and their permits do not
    /// outlive the route transfer, independent of driver progress.
    pub visitor_shutdown: VisitorShutdown,
}

/// A control connection registered for an owner key (v4: registration
/// happens at Hello-accept, routes arrive via RouteSnapshot).
pub struct ConnEntry {
    pub handle: ConnHandle,
    /// Globally unique, never reused — the stale-message guard: applies
    /// check the current entry's conn id, so a purged connection's late
    /// messages are inert (PROTOCOL.md §4.5 generation counter).
    pub conn_id: ConnId,
    /// Per-owner-key generation, incremented on each registration
    /// (PROTOCOL.md §4.5); kept for log correlation ("applied seq 42 on gen 7").
    pub generation: u64,
}

/// One authenticated principal: a stable id plus the hostnames and
/// TCP ports its tokens may register. Built from the [[auth]] rules at
/// startup.
#[derive(Clone)]
pub struct Principal {
    pub id: String,
    pub allowed_hostnames: Vec<String>,
    /// Raw-TCP ports this principal may register (strict allowlist).
    pub allowed_tcp_ports: Vec<u16>,
}

/// The mutable registry state under the Registry's single lock.
/// The register.rs pure functions operate on this type; the
/// Registry methods below are the only way production code touches
/// the maps, so the single-lock contract is enforced by construction
/// instead of by comments.
#[derive(Default)]
pub struct RegistryState {
    /// owner → live control connection (one per owner key; duplicates go
    /// through probe-first arbitration, PROTOCOL.md §4.3).
    pub conns: HashMap<Arc<Owner>, ConnEntry>,
    /// (port, optional hostname) → destination. Ownership,
    /// conflict, eviction and cleanup semantics are identical for host
    /// routes and port-only passthrough routes.
    pub routes: HashMap<RouteKey, RouteEntry>,
    /// Per-owner-key generation counter (PROTOCOL.md §4.5). Retained across
    /// unregisters so generations never repeat while a connection or
    /// arbitration can still reference the key; pruned once the owner
    /// key is fully idle (— repeats after a prune are safe because
    /// all staleness guards are conn_id-based and conn ids are never
    /// reused).
    pub generations: HashMap<Arc<Owner>, u64>,
}

/// The routing registry: ONE lock over all mutable registry
/// state. Pre-seeded with the control route; host routes and port-only
/// passthrough routes live in the same table under the same key type.
pub struct Registry {
    state: Mutex<RegistryState>,
}

/// The inputs of the Hello domain decision ([`Registry::hello`]).
pub struct HelloRequest<'a> {
    pub owner: &'a Arc<Owner>,
    pub conn_id: ConnId,
    pub handle: ConnHandle,
    pub hello_seq: u32,
    pub now: Instant,
    /// Connection peer string, for the duplicate-Hello log line.
    pub peer: &'a str,
}

/// The inputs of a snapshot validate+apply ([`Registry::apply_snapshot`]).
pub struct SnapshotRequest<'a> {
    pub policy: &'a RoutePolicy<'a>,
    pub owner: &'a Arc<Owner>,
    pub requested: &'a [RouteKey],
    pub malformed: Vec<RejectedRoute>,
    pub conn_id: ConnId,
    pub generation: u64,
    pub dest: ClientDest,
}

/// The Hello domain decision's outcome ([`Registry::hello`]).
pub enum HelloOutcome {
    /// Duplicate owner key: probe-first arbitration was started; the
    /// driver processes these caller-targeted messages after the lock
    /// has been released.
    Arbitration { msgs: Vec<ArbMsg> },
    /// Rejected: an arbitration or claim is in progress for the key.
    Rejected,
    /// Registered with this generation.
    Registered(u64),
}

/// The snapshot validate+apply outcome ([`Registry::apply_snapshot`]).
/// An enum, so "stale" and "applied with results" cannot disagree —
/// the old `applied: bool` next to the vectors allowed a stale outcome
/// carrying nonempty (discarded) lists.
pub enum SnapshotOutcome {
    /// Stale update from a purged connection — inert (PROTOCOL.md §4.5).
    Stale,
    Applied {
        accepted: Vec<RouteKey>,
        rejected: Vec<RejectedRoute>,
    },
}

impl Registry {
    pub fn new(state: RegistryState) -> Self {
        Registry {
            state: Mutex::new(state),
        }
    }

    /// The edge hot path: look up a route entry.
    pub async fn lookup(&self, key: &RouteKey) -> Option<RouteEntry> {
        self.state.lock().await.routes.get(key).cloned()
    }

    /// The Hello domain decision: duplicate owner key →
    /// probe-first arbitration against the live incumbent; free key →
    /// registration (after the arbiter's in_progress check).
    ///
    /// The lock is held across the arbiter round-trips: the arbiter is
    /// an actor task that never takes this lock, its processing is
    /// synchronous, and the reply does not depend on any other driver
    /// processing routed messages — so the hold cannot deadlock. It
    /// serializes third-Hello registration against arbitration insertion
    /// (dropping the lock here let a third connection register before the
    /// arbitration existed, leaving the driver with a stale incumbent
    /// id). Visitor route lookups (`lookup`) wait behind these
    /// round-trips; Hellos are rate-limited, which bounds that wait.
    pub async fn hello(&self, arbiter: &Arbiter, req: HelloRequest<'_>) -> HelloOutcome {
        let HelloRequest {
            owner,
            conn_id,
            handle,
            hello_seq,
            now,
            peer,
        } = req;
        let mut state = self.state.lock().await;
        if let Some(existing) = state.conns.get(owner) {
            let incumbent = existing.conn_id;
            info!(
                "control {peer}: duplicate Hello for owner {}/{} — arbitration vs conn {incumbent}",
                owner.principal,
                sanitize_log_field(&owner.label, 128)
            );
            let msgs = arbiter
                .handle(
                    AskEvent::DuplicateHello {
                        key: owner.key(),
                        incumbent,
                        contender: conn_id,
                        hello_seq,
                        now,
                    },
                    conn_id,
                )
                .await;
            return HelloOutcome::Arbitration { msgs };
        }
        // no conns entry does NOT necessarily mean the key is
        // free — cleanup may have unregistered the incumbent while a
        // contender's claim is still pending. Check while holding the
        // lock so a new arbitration cannot be inserted between this
        // check and registration.
        // registration is allowed exactly when no arbitration is in
        // progress (one query, not two inverse APIs); actor-gone fails
        // closed (in_progress = true → reject).
        if arbiter.in_progress(&owner.key()).await {
            return HelloOutcome::Rejected;
        }
        let g = crate::register::register_conn(&mut state, owner, conn_id, handle);
        HelloOutcome::Registered(g)
    }

    /// Arbitration win: purge the loser and claim the owner key
    /// atomically under ONE lock hold, so no third Hello can register
    /// the freed key between purge and claim.
    pub async fn claim(
        &self,
        owner: &Arc<Owner>,
        conn_id: ConnId,
        incumbent: ConnId,
        handle: ConnHandle,
    ) -> (Option<ConnEntry>, Result<u64, ClaimError>) {
        let mut state = self.state.lock().await;
        let purged = crate::register::purge_conn(&mut state, owner, incumbent);
        let result = crate::register::claim_after_arbitration(&mut state, owner, conn_id, handle);
        (purged, result)
    }

    /// Snapshot: validate against the policy and apply under one lock
    /// hold.
    pub async fn apply_snapshot(&self, req: SnapshotRequest<'_>) -> SnapshotOutcome {
        let SnapshotRequest {
            policy,
            owner,
            requested,
            malformed,
            conn_id,
            generation,
            dest,
        } = req;
        let mut state = self.state.lock().await;
        // Staleness FIRST: a purged connection's late snapshot is inert,
        // so validation (whose result would be discarded) is skipped.
        if !crate::register::is_current(&state, owner, conn_id, generation) {
            return SnapshotOutcome::Stale;
        }
        let (accepted, mut rejected) =
            crate::register::validate_snapshot(policy, owner, requested, &state.routes);
        rejected.extend(malformed);
        crate::register::apply_snapshot(&mut state, owner, conn_id, generation, &accepted, dest);
        SnapshotOutcome::Applied { accepted, rejected }
    }

    /// Teardown: remove the connection's routes when it still holds
    /// the owner key (conn_id-guarded).
    pub async fn unregister_if_current(&self, owner: &Arc<Owner>, conn_id: ConnId) -> bool {
        crate::register::unregister_if_current(&mut *self.state.lock().await, owner, conn_id)
    }

    /// Teardown: prune the generation entry when no live connection
    /// and no arbitration/claim can reference the owner key.
    pub async fn prune_generation_if_idle(
        &self,
        owner: &Arc<Owner>,
        arbitration_in_progress: bool,
    ) -> bool {
        crate::register::prune_generation_if_idle(
            &mut *self.state.lock().await,
            owner,
            arbitration_in_progress,
        )
    }

    /// Test access to the state under the lock.
    #[cfg(test)]
    pub async fn with_state<R>(&self, f: impl FnOnce(&mut RegistryState) -> R) -> R {
        f(&mut *self.state.lock().await)
    }
}

pub struct Shared {
    /// The routing registry: one lock over all mutable registry
    /// state — the single-lock contract is enforced by construction.
    /// Pre-seeded with the control route.
    pub registry: Registry,
    /// token_key → principal, built from config at startup. Raw
    /// tokens are not stored here — only their SHA-256 keys.
    pub principals: HashMap<String, Principal>,
    /// port → configured listener mode, from [[listeners]]. Used at
    /// registration time to enforce the strict TCP-port allowlist.
    pub listener_modes: HashMap<u16, ListenerMode>,
    /// Duplicate-owner arbitration coordinator (PROTOCOL.md §4.3), shared across
    /// all control connections: a handle to the arbiter actor task that
    /// solely owns the `Arbitrator`.
    pub arbiter: Arbiter,
    /// Globally unique connection ids (never reused).
    pub next_conn_id: AtomicU64,
    /// ports whose admission is control_only — routes on them can
    /// never serve visitors (dispatch closes them as misconfiguration,
    ///), so snapshot validation rejects them as port_not_routable.
    pub control_only_ports: std::collections::HashSet<u16>,
    /// Global backstop on live control connections: one permit per
    /// in-flight control handshake/connection, across all principals.
    /// Size derived: 8× expected_clients.
    pub control_semaphore: Arc<Semaphore>,
    /// Global backstop on live VISITOR connections:
    /// one permit per dispatched visitor connection, held for the
    /// connection task's lifetime — bounds task/socket accumulation
    /// across many source IPs. Acquired at visitor dispatch (post-SNI),
    /// never by control connections. Size derived: 16×C×V.
    pub data_semaphore: Arc<Semaphore>,
    /// global backstop on PRE-DISPATCH handshakes
    /// across all listeners — acquired at accept, released at the
    /// dispatch swap (visitor) or the post-auth swap (control).
    /// Unauthenticated peers hold only handshake-phase slots, never
    /// authenticated control slots (control_semaphore) or data slots
    /// (data_semaphore). Size derived: 256× expected_clients.
    pub handshake_semaphore: Arc<Semaphore>,
    /// Per-principal cap on live control connections (pre-registration
    /// connections count too, so one token cannot park the global
    /// control slots with pre-Hello connections). The limiter lives in
    /// admission.rs — ONE home for every permit/guard.
    pub principal_limiter: Arc<crate::admission::PrincipalConnLimiter>,
    /// bounded, fixed-reason aggregation for high-volume edge rejects.
    pub edge_log: Arc<EdgeLog>,
    /// Edge hardening limits and their per-IP trackers.
    pub limits: LimitsConfig,
    pub conn_limiter: Arc<ConnLimiter>,
    /// per-IP cap on the pre-dispatch handshake phase,
    /// derived (2× expected_clients) — ONE shared limiter for all
    /// listeners (the former per-listener knob is gone). Covers
    /// same-IP boot bursts (the docker-host case).
    pub handshake_limiter: Arc<ConnLimiter>,
    pub conn_rate: RateLimiter,
    pub control_rate: RateLimiter,
    pub auth_failures: FailureTracker,
}

impl Shared {
    /// Build the shared server state. Every cap and tracker derives
    /// from `limits`; `routes` must already contain the preseeded
    /// control route. One construction point for production and tests.
    pub fn new(
        limits: LimitsConfig,
        routes: HashMap<RouteKey, RouteEntry>,
        principals: HashMap<String, Principal>,
        listener_modes: HashMap<u16, ListenerMode>,
        control_only_ports: std::collections::HashSet<u16>,
    ) -> Self {
        let arbiter_cfg = limits.machine_config();
        Self {
            registry: Registry::new(RegistryState {
                conns: HashMap::new(),
                routes,
                generations: HashMap::new(),
            }),
            principals,
            listener_modes,
            control_only_ports,
            arbiter: Arbiter::spawn(&arbiter_cfg),
            next_conn_id: AtomicU64::new(1),
            control_semaphore: Arc::new(Semaphore::new(limits.max_control_connections())),
            data_semaphore: Arc::new(Semaphore::new(limits.max_data_connections())),
            handshake_semaphore: Arc::new(Semaphore::new(limits.max_control_handshakes())),
            principal_limiter: Arc::new(crate::admission::PrincipalConnLimiter::new(
                limits.max_control_connections_per_principal(),
            )),
            edge_log: Arc::new(EdgeLog::default()),
            conn_limiter: Arc::new(ConnLimiter::new(limits.max_connections_per_ip())),
            handshake_limiter: Arc::new(ConnLimiter::new(limits.max_handshakes_per_ip())),
            conn_rate: RateLimiter::new(limits.conn_rate_per_sec as f64),
            control_rate: RateLimiter::new(limits.control_rate_per_min as f64 / 60.0),
            auth_failures: FailureTracker::new(
                crate::config::AUTH_FAIL_THRESHOLD,
                std::time::Duration::from_secs(crate::config::AUTH_FAIL_WINDOW_SECS),
            ),
            limits,
        }
    }

    pub fn next_conn_id(&self) -> ConnId {
        self.next_conn_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_util::compat::TokioAsyncReadCompatExt;

    /// A real yamux stream over an in-memory duplex: the SYN rides on
    /// the first data frame, so poll_new_outbound returns the handle
    /// without any I/O.
    async fn real_stream() -> yamux::Stream {
        let (a_io, _b_io) = tokio::io::duplex(1024);
        let mut conn =
            yamux::Connection::new(a_io.compat(), yamux::Config::default(), yamux::Mode::Server);
        futures::future::poll_fn(|cx| conn.poll_new_outbound(cx))
            .await
            .expect("yamux outbound stream")
    }

    #[tokio::test]
    async fn counted_stream_reports_its_drop_exactly_once() {
        let drops = Arc::new(AtomicUsize::new(0));
        let s = CountedStream::new(real_stream().await, drops.clone());
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        drop(s);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn failed_send_returns_the_stream_and_reports_the_drop() {
        // Window: the receiver closes between the opener's is_closed
        // check and the send — the failed send returns the stream in
        // the Err, and dropping it must report the drop (previously
        // ignored, inflating the guard's estimate permanently).
        let drops = Arc::new(AtomicUsize::new(0));
        let counted = CountedStream::new(real_stream().await, drops.clone());
        let (tx, rx) = oneshot::channel::<Result<CountedStream, OpenFailure>>();
        drop(rx);
        let returned = match tx.send(Ok(counted)) {
            Err(Ok(s)) => s,
            _ => panic!("the send must fail and return the stream"),
        };
        drop(returned);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn receiver_dropped_after_send_reports_the_drop() {
        // Window: the edge's receiver is dropped after a successful
        // send but before polling (timeout/cancellation) — the oneshot
        // drops the completed value, and the CountedStream inside must
        // report the drop (previously uncounted).
        let drops = Arc::new(AtomicUsize::new(0));
        let counted = CountedStream::new(real_stream().await, drops.clone());
        let (tx, rx) = oneshot::channel::<Result<CountedStream, OpenFailure>>();
        tx.send(Ok(counted)).expect("the receiver is alive");
        drop(rx);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }
}
