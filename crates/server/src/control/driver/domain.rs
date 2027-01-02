//! The control driver's domain state: the teardown vocabulary, the
//! registration lifecycle, the control-stream state and the sans-I/O
//! machine adapter (drain, Hello, snapshot, claim, arbitration
//! feedback). The select loop and teardown live in [`super::run`], the
//! bounded stream-open queue in [`super::outbound`].

use jumar_common::logging::{error_chain, info, sanitize_log_field, warn};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::arbitration::{AskEvent, ConnId, TellEvent};
use crate::state::{ArbMsg, ClientDest, ConnHandle, Owner, Principal, ReaderMsg, Shared};
use jumar_common::control::proto::{ErrorCode, Message};
use jumar_common::control::{channel, machine, Teardown};
use jumar_common::{format_edge, RouteKey};

/// The outcome of one deadline-bounded wait that also rides the
/// purge token — the ONE shape for every arbiter/registry round-trip,
/// so the drop-safety, cancellation and absolute-deadline logic cannot
/// drift between call sites. The purge token is raced at EVERY site
/// (uniform policy); the expiry policy is the deliberate split
/// documented on [`bounded`].
enum Bounded<T> {
    /// The wait completed with its value.
    Done(T),
    /// The purge token fired first — the connection is being torn
    /// down anyway; the caller stops. Drop-safe at every call site:
    /// an unsent ask mutates nothing, a sent ask's late reply dies
    /// with the dropped oneshot, hello mutates nothing before its
    /// final register step, and the claim's only await is the
    /// registry lock acquire, before any mutation.
    Purged,
    /// The carried deadline expired first. The caller applies the
    /// deliberate expiry split documented on [`bounded`]: fed Tick
    /// (machine-authoritative) at the ordering-safe sites, inline
    /// teardown via [`ControlDriver::expire_inline`] at the
    /// arbitration-delivery site.
    Expired,
}

/// Wait for `fut`, bounded by the carried pre-auth deadline (`None`
/// once the HelloDecision disarms it), racing the purge token
/// (biased first). The future is dropped on Purged/Expired.
///
/// Deliberate policy split (maintainer decision after independent
/// review):
/// - PURGE is uniform: the token is raced at all four sites. Dropping
///   the future on Purged is safe everywhere — since the claim
///   restructuring, the claim's only await is the registry lock
///   acquire, before any mutation, and its ClaimFinished tell is
///   fire-and-forget.
/// - EXPIRY is machine-authoritative where that is ordering-safe:
///   the Pong-ask, Pong-feedback and registration sites feed a Tick
///   ([`ControlDriver::close_at_deadline`]) so the machine applies
///   its stamp-based timeliness to already-queued decisions (a timely
///   HelloDecision::Accept is honored even when processed past the
///   wall). Those sites cannot queue a disarming HelloDecision::Wait
///   ahead of the Tick: the Pong path requires the domain to be
///   Registered, and Wait is only queued on the non-registered
///   arbitration path. The arbitration-delivery site instead tears
///   down INLINE ([`ControlDriver::expire_inline`]) — a fed Tick
///   there can land behind a queued Wait, transition the machine to
///   Deferred (no Hello deadline) and never close.
async fn bounded<T>(
    fut: impl std::future::Future<Output = T>,
    deadline: Option<tokio::time::Instant>,
    purge: &CancellationToken,
) -> Bounded<T> {
    tokio::pin!(fut);
    let wait = async {
        match deadline {
            Some(d) => tokio::time::timeout_at(d, &mut fut).await.ok(),
            None => Some(fut.await),
        }
    };
    tokio::pin!(wait);
    let purged = purge.cancelled();
    tokio::pin!(purged);
    tokio::select! {
        biased;
        _ = &mut purged => Bounded::Purged,
        outcome = &mut wait => match outcome {
            Some(v) => Bounded::Done(v),
            None => Bounded::Expired,
        },
    }
}

/// What an extracted drain handler decided. Replaces the bool that
/// carried three meanings (teardown / continue / continue-with-queued-
/// Tick): the queued-Tick case is explicit at the call site —
/// `close_at_deadline()` followed by `Flow::Continue`.
enum Flow {
    Continue,
    Stop,
}

/// Why this server's drive loop ended: the shared reasons ([`Teardown`],
/// wrapped as `Common`) plus the server-only ones. Role-specific reasons
/// live in the role's crate so neither side carries the other's
/// unreachable variants. The Display texts match the historical log lines.
#[derive(Debug)]
pub(super) enum ServerTeardown {
    Common(Teardown),
    /// Purged by arbitration or liveness.
    PurgedByArbitration,
    /// The client never opened its control stream before the deadline.
    ControlStreamTimeout,
    /// An arbitration win could not be completed.
    ArbitrationClaimFailed,
    ArbitrationChannelClosed,
    DriverChannelClosed,
    EdgeChannelClosed,
    /// A second client-opened stream arrived on the control connection.
    SecondClientStream,
    /// The carried pre-auth deadline expired during the
    /// arbitration-delivery wait; the domain tears down inline (the
    /// deliberate expiry exception, see bounded()). The field names
    /// the wait.
    PreAuthDeadlineExpired(&'static str),
}

impl std::error::Error for ServerTeardown {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ServerTeardown::Common(t) => t.source(),
            _ => None,
        }
    }
}

impl From<Teardown> for ServerTeardown {
    fn from(t: Teardown) -> Self {
        ServerTeardown::Common(t)
    }
}

impl std::fmt::Display for ServerTeardown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerTeardown::Common(t) => t.fmt(f),
            ServerTeardown::PurgedByArbitration => {
                write!(f, "purged by arbitration or liveness")
            }
            ServerTeardown::ControlStreamTimeout => {
                write!(f, "client never opened the control stream")
            }
            ServerTeardown::ArbitrationClaimFailed => {
                write!(f, "arbitration win: purge+claim failed")
            }
            ServerTeardown::ArbitrationChannelClosed => {
                write!(f, "arbitration channel closed")
            }
            ServerTeardown::DriverChannelClosed => write!(f, "driver channel closed"),
            ServerTeardown::EdgeChannelClosed => write!(f, "edge channel closed"),
            ServerTeardown::SecondClientStream => write!(f, "second client-opened stream"),
            ServerTeardown::PreAuthDeadlineExpired(context) => {
                write!(f, "pre-auth deadline expired during {context}")
            }
        }
    }
}

/// Registration state: the owner-key lifecycle of this connection.
/// Invalid combinations are unrepresentable, so cleanup matches on the
/// variant instead of inferring state from Option patterns.
pub(super) enum Registration {
    /// No Hello received yet.
    None,
    /// Hello received: the owner key is known but not
    /// claimed — a deferred arbitration contender or a rejected Hello.
    /// Cleanup must still report the death to the arbitrator.
    HelloReceived { owner: Arc<Owner> },
    /// Registered: the owner key is claimed with this generation.
    Registered { owner: Arc<Owner>, generation: u64 },
}

impl Registration {
    /// The Hello owner key in every state that has seen a Hello
    /// (a deferred contender knows its key before it is
    /// registered, and cleanup must report its death even when it never
    /// registered).
    pub(super) fn hello_owner(&self) -> Option<&Arc<Owner>> {
        match self {
            Registration::None => None,
            Registration::HelloReceived { owner } | Registration::Registered { owner, .. } => {
                Some(owner)
            }
        }
    }

    /// The registered owner and generation, when the key is claimed.
    pub(super) fn registered(&self) -> Option<(&Arc<Owner>, u64)> {
        match self {
            Registration::Registered { owner, generation } => Some((owner, *generation)),
            _ => None,
        }
    }
}

/// Control-stream state. "Stream open" is one enum, so the write half,
/// the reader handle and the select! guards cannot disagree.
pub(super) enum ControlStream {
    /// The client has not opened its control stream yet. Holds the reader
    /// sender until the stream opens (the sender lives HERE, not in
    /// the drive loop — a retained clone would keep the channel open after
    /// a reader panic and mask the reader's death from `recv()`).
    Awaiting(mpsc::Sender<ReaderMsg>),
    /// Stream open: write half + reader task.
    Open {
        w: tokio::io::WriteHalf<tokio_util::compat::Compat<yamux::Stream>>,
        reader: tokio::task::JoinHandle<()>,
    },
    /// Transient placeholder for the sender move at stream open
    /// (mem::replace) — never observed outside that move.
    Closed,
}

/// The v4 control-connection driver: thin adapter around the sans-I/O
/// machine. Owns the machine, the control-stream write half and
/// the domain state; the reader task turns control-stream bytes into
/// machine events.
pub(super) struct ControlDriver {
    pub(super) shared: Arc<Shared>,
    pub(super) principal: Principal,
    pub(super) peer: String,
    pub(super) conn_id: ConnId,
    pub(super) machine: machine::ServerMachine,
    /// Control-stream state.
    pub(super) stream: ControlStream,
    /// Self-targeted feedback events (domain decisions, arbitration
    /// resolutions) — processed at the top of the driver loop.
    pub(super) pending: VecDeque<machine::ServerEvent>,
    /// Registration state: one enum instead of the
    /// owner/hello_owner/generation field combination.
    pub(super) registration: Registration,
    pub(super) dest: ClientDest,
    pub(super) shutdown: CancellationToken,
    /// Set by a bounded-wait site that decides an inline teardown on
    /// pre-auth deadline expiry; the drive loop prefers this specific
    /// reason over the generic MachineClosed when the drain reports
    /// failure, so the teardown log names the expired wait.
    pub(super) teardown_reason: Option<ServerTeardown>,
    /// PROTOCOL.md §3.3: unknown message types are logged first, then
    /// every 64th with the running total; Result details are logged
    /// first-then-suppressed. Both budgets live in the shared
    /// PeerReport so the two roles cannot drift apart.
    pub(super) report: jumar_common::logging::PeerReport,
}

impl ControlDriver {
    /// Construct the driver around its control-stream state (Awaiting
    /// before the stream opens, Open after). The machine config derives
    /// from the shared limits — one construction point for the drive
    /// loop and the test fixture.
    pub(super) fn new(
        shared: Arc<Shared>,
        principal: Principal,
        peer: String,
        conn_id: ConnId,
        stream: ControlStream,
        dest: ClientDest,
    ) -> Self {
        let cfg = shared.limits.machine_config();
        Self {
            // no capability bits are defined yet (SERVER_EVENTS is
            // reserved) — server-only policy, a constructor knob
            machine: machine::ServerMachine::new(cfg, Instant::now(), 0),
            shared,
            principal,
            peer,
            conn_id,
            stream,
            pending: VecDeque::new(),
            registration: Registration::None,
            dest,
            shutdown: CancellationToken::new(),
            teardown_reason: None,
            report: jumar_common::logging::PeerReport::new(),
        }
    }

    /// Process every queued self-targeted feedback event, like the
    /// drive loop's pending drain. Returns false on teardown.
    pub(super) async fn drain_pending(&mut self) -> bool {
        while let Some(ev) = self.pending.pop_front() {
            if !self.process(ev).await {
                return false;
            }
        }
        true
    }

    /// Feed one event to the machine and drain the resulting actions.
    /// Returns false when the connection must be torn down.
    pub(super) async fn process(&mut self, event: machine::ServerEvent) -> bool {
        // No adapter-side tick reconciliation: the drive loop attaches
        // the read-time Pong arrival snapshot to every tick and the
        // machine reconciles queued-but-timely Pongs itself — no
        // machine tick logic is ever dropped here.
        let actions = self.machine.handle(event);
        self.drain(actions).await
    }

    /// Write one Send action: the arbitration-probe round-trip around
    /// the shared bounded write. Returns false when the connection must
    /// be torn down. The frame cap is enforced inside
    /// [`channel::write_frame`] — a cap violation fails the write after
    /// any probe round-trip, and teardown reports the death to the
    /// arbiter exactly like any other write failure, so no probe state
    /// can strand.
    /// Queue transmission feedback for a successfully written frame
    /// (same contract as the client driver's feed_sent: queued at the
    /// back of `pending`, so any frame read after this write is
    /// processed after the feedback).
    fn feed_sent(&mut self, seq: u32) {
        self.pending.push_back(machine::ServerEvent::Sent {
            seq,
            at: Instant::now(),
        });
    }

    async fn send_frame(&mut self, seq: u32, msg: Message) -> bool {
        let payload = msg.encode();
        // top-bit nonces are arbitration probes. Capture
        // the owner key before borrowing the write half; regular
        // machine pings keep their existing schedule timestamps.
        let probe = match &msg {
            Message::Ping(l) if l.nonce >> 63 == 1 => {
                let Some((owner, _)) = self.registration.registered() else {
                    warn!(
                        "control {}: arbitration probe without a registered owner — closing (internal error)",
                        self.peer
                    );
                    return false;
                };
                Some((l.nonce, owner.key()))
            }
            _ => None,
        };
        if let Some((nonce, key)) = &probe {
            // Round-trip (this arm can emit
            // ProbeDeliveryTimeout); self-targeted parts come
            // back pre-mapped as DriverMsg, remote parts are
            // already routed by the actor.
            let msgs = tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => return false,
                m = self.shared.arbiter.handle(
                    AskEvent::ProbeSending {
                        key: key.clone(),
                        conn: self.conn_id,
                        nonce: *nonce,
                    },
                    self.conn_id,
                ) => m,
            };
            // A delayed write can fail the queue deadline here,
            // even when no Tick ran while the driver was stalled.
            if self.deliver_arb(msgs).await.is_some() {
                return false;
            }
        }
        let ControlStream::Open { w, .. } = &mut self.stream else {
            warn!("control {}: send before control stream open", self.peer);
            return false;
        };
        // shared bounded write (cap backstop + stall bound), raced
        // against the purge token so a backpressured write cannot delay
        // purge observation (mirrors the client's write_send). The drive
        // loop maps the cancelled token back to PurgedByArbitration at
        // its drain check.
        //
        // Pre-auth writes share the carried pre-auth deadline: bound the
        // write by the REMAINING pre-auth budget (never more than the
        // liveness timeout), so a backpressured peer cannot hold the
        // connection past the pre-auth budget while the driver sits in
        // a write. Once the HelloDecision is applied the deadline
        // disarms and writes use the full liveness timeout again.
        let write_timeout = match self.machine.hello_deadline() {
            Some(deadline) => self
                .machine
                .config()
                .liveness_timeout
                .min(deadline.saturating_duration_since(Instant::now())),
            None => self.machine.config().liveness_timeout,
        };
        let write = channel::write_frame(
            w,
            msg.type_id(),
            seq,
            &payload,
            self.machine.config().max_frame_payload,
            write_timeout,
        );
        tokio::pin!(write);
        let result = tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => return false,
            r = &mut write => r,
        };
        if let Err(e) = result {
            warn!("control {}: {} — closing", self.peer, error_chain(&e));
            return false;
        }
        if let Some((nonce, key)) = probe {
            // only a successful write arms the arbitration
            // deadline and starts the machine's response window.
            // If the arbitration aborted before/during the write,
            // these events are no-ops; the already-sequenced Ping
            // remains a valid ordinary liveness ping, so no seq
            // gap is introduced.
            let sent_at = Instant::now();
            // The ProbeSent arm never emits
            // actions (deadline arming is actor-state only) —
            // fire-and-forget. Mailbox FIFO orders this
            // before any later Tick, so the armed deadline
            // cannot be expired unseen.
            self.shared
                .arbiter
                .tell(TellEvent::ProbeSent {
                    key,
                    conn: self.conn_id,
                    nonce,
                    now: sent_at,
                })
                .await;
            self.pending
                .push_back(machine::ServerEvent::ProbeSent { nonce, at: sent_at });
        }
        true
    }

    /// Drain machine actions: write sends, apply domain actions, push
    /// self-targeted feedback into `pending`, report closes.
    pub(super) async fn drain(&mut self, actions: Vec<machine::ServerAction>) -> bool {
        for action in actions {
            match action {
                machine::ServerAction::Send { seq, msg } => {
                    if !self.send_frame(seq, msg).await {
                        return false;
                    }
                    self.feed_sent(seq);
                }
                machine::ServerAction::Close(reason) => {
                    warn!("control {}: {reason}", self.peer);
                    return false;
                }
                machine::ServerAction::HelloReceived {
                    seq,
                    client_id,
                    capabilities: _,
                } => {
                    if !self.on_hello(seq, client_id).await {
                        return false;
                    }
                    if self.machine.is_closed() {
                        return false;
                    }
                }
                machine::ServerAction::SnapshotReceived {
                    seq,
                    routes,
                    malformed,
                } => {
                    self.on_snapshot(seq, routes, malformed).await;
                    if self.machine.is_closed() {
                        return false;
                    }
                }
                machine::ServerAction::PongMatched { nonce, at } => {
                    if let Flow::Stop = self.on_pong_matched(nonce, at).await {
                        return false;
                    }
                }
                machine::ServerAction::ResultReceived {
                    code,
                    detail,
                    in_reply_to,
                } => {
                    // peer-controlled detail — sanitized and rate-limited
                    // per connection in the shared PeerReport (no
                    // journald flooding).
                    self.report.log_result(
                        format_args!("control {}", self.peer),
                        code,
                        &detail,
                        in_reply_to,
                    );
                }
                machine::ServerAction::UnknownTypeSkipped { msg_type, seq, len } => {
                    self.report.log_unknown(
                        format_args!("control {}", self.peer),
                        msg_type,
                        seq,
                        len,
                    );
                }
            }
        }
        true
    }

    /// Machine-authoritative expiry at the ordering-safe sites (Pong
    /// ask, Pong feedback, registration): feed a Tick with the real
    /// now — the timeout just fired because now reached the carried
    /// deadline. The Tick trips the carried-deadline check on the
    /// next pending drain IF the deadline is still carried when it is
    /// processed: feeding (not inline teardown) lets the machine
    /// apply its stamp-based timeliness to decisions already queued
    /// ahead of the Tick — a timely HelloDecision::Accept is honored
    /// even when processed past the wall, disarms the deadline, and
    /// the Tick then no-ops. Safe at these sites because none of
    /// them can queue a disarming HelloDecision::Wait ahead of the
    /// Tick (see bounded()).
    fn close_at_deadline(&mut self, context: &str) {
        warn!(
            "control {}: pre-auth deadline expired during {context} — enforcing via the machine",
            self.peer
        );
        self.pending.push_back(machine::ServerEvent::Tick {
            now: Instant::now(),
            pong_arrivals: std::collections::HashMap::new(),
        });
    }

    /// Inline expiry at the arbitration-delivery site, where a fed
    /// Tick is unsafe: it can land behind a HelloDecision::Wait
    /// queued by deliver_arb — Wait transitions the machine to
    /// Deferred, which carries no Hello deadline, so the Tick would
    /// never close and the connection would hold its permits past the
    /// pre-auth budget. Stashes the reason so the drive loop's
    /// teardown log names the expired wait instead of the generic
    /// machine close.
    fn expire_inline(&mut self, context: &'static str) {
        warn!(
            "control {}: pre-auth deadline expired during {context} — closing",
            self.peer
        );
        self.teardown_reason = Some(ServerTeardown::PreAuthDeadlineExpired(context));
    }

    /// The PongMatched action, extracted from the drain loop: report
    /// the Pong's ARRIVAL time (carried from the reader's frame
    /// timestamp) to the arbitrator — it compares arrival, not
    /// processing, time against the deadline, so queue backlog cannot
    /// purge a live incumbent. Both round-trips are bounded by the
    /// SAME pre-auth deadline the machine carries while the Hello
    /// phase is open (armed until the HelloDecision is applied): drain
    /// blocks the drive loop's select, so an unbounded wait here would
    /// stall tick-based deadline enforcement past the pre-auth budget.
    /// Returns Flow::Stop when the connection must be torn down.
    async fn on_pong_matched(&mut self, nonce: u64, at: Instant) -> Flow {
        let Some((owner, _)) = self.registration.registered() else {
            return Flow::Continue;
        };
        let deadline = self
            .machine
            .hello_deadline()
            .map(tokio::time::Instant::from_std);
        let shutdown = self.shutdown.clone();
        let msgs = {
            // Drop-safe: an unsent ask mutates nothing; a sent ask's
            // late reply dies with the dropped oneshot, and teardown
            // deregisters the connection.
            let ask = self.shared.arbiter.handle(
                AskEvent::Pong {
                    key: owner.key(),
                    conn: self.conn_id,
                    nonce,
                    now: at,
                },
                self.conn_id,
            );
            match bounded(ask, deadline, &shutdown).await {
                Bounded::Done(m) => m,
                Bounded::Purged => return Flow::Stop,
                Bounded::Expired => {
                    self.close_at_deadline("Pong delivery");
                    return Flow::Continue;
                }
            }
        };
        // Post-ask feedback delivery bounded by the same deadline,
        // mirroring the registration path's post-registration bound.
        // Purge raced (uniform); expiry machine-authoritative — see
        // bounded().
        let delivered = bounded(self.deliver_arb(msgs), deadline, &shutdown).await;
        match delivered {
            Bounded::Done(Some(reason)) => {
                warn!("control {}: {reason}", self.peer);
                Flow::Stop
            }
            Bounded::Done(None) => Flow::Continue,
            Bounded::Purged => Flow::Stop,
            Bounded::Expired => {
                self.close_at_deadline("Pong feedback delivery");
                Flow::Continue
            }
        }
    }

    /// Domain decision for a received Hello: claim the owner key, or start
    /// probe-first arbitration against the live incumbent (PROTOCOL.md §4.3).
    /// Returns false when the connection must be torn down (a failed
    /// arbitration claim or a pre-auth deadline expiry during the
    /// post-registration delivery).
    /// The paired shutdown handle for this connection, constructed in
    /// ONE place so the two construction sites cannot drift: the pair
    /// represents this connection's purge signal and visitor shutdown
    /// together.
    fn conn_handle(&self) -> ConnHandle {
        ConnHandle {
            shutdown: self.shutdown.clone(),
            visitor_shutdown: self.dest.visitor_shutdown.clone(),
        }
    }

    pub(super) async fn on_hello(&mut self, seq: u32, client_id: String) -> bool {
        let owner = Arc::new(Owner {
            principal: self.principal.id.clone(),
            label: client_id,
        });
        // remember the owner key in BOTH Hello paths — a
        // deferred contender must be registerable on arbitration win and
        // must report its death to the arbitrator on teardown.
        self.registration = Registration::HelloReceived {
            owner: owner.clone(),
        };
        // The Hello domain decision lives in the Registry: one
        // lock over conns/routes/generations, held across the arbiter
        // round-trips under the same single lock (see
        // Registry::hello for the safety argument).
        let handle = self.conn_handle();
        // The registration wait is bounded by the SAME pre-auth
        // deadline the machine carries (hello_deadline): an arbiter
        // mailbox backlogged by a Pong flood must not hold the
        // registry lock — and this connection's permits — past the
        // pre-auth budget. Drop-safe exactly like the purge cancel
        // below: hello mutates nothing before its final register
        // step, and teardown deregisters a late entry.
        let deadline = self
            .machine
            .hello_deadline()
            .map(tokio::time::Instant::from_std);
        // Scoped so the in-flight futures (and their borrows of self)
        // drop before the outcome is applied below.
        let outcome = {
            let registration = self.shared.registry.hello(
                &self.shared.arbiter,
                crate::state::HelloRequest {
                    owner: &owner,
                    conn_id: self.conn_id,
                    handle,
                    hello_seq: seq,
                    now: Instant::now(),
                    peer: &self.peer,
                },
            );
            // A purge during the Hello wait interrupts it: the
            // connection is being torn down anyway, and dropping the
            // wait releases the registry lock for the winner's claim.
            // Drop-safe: hello mutates nothing before its final
            // register step, and teardown deregisters a late entry.
            let shutdown = self.shutdown.clone();
            match bounded(registration, deadline, &shutdown).await {
                Bounded::Done(outcome) => outcome,
                Bounded::Purged => return false,
                Bounded::Expired => {
                    // The pre-auth deadline expired while the registry
                    // decision was in flight; machine-authoritative
                    // expiry (see bounded()): the fed Tick trips the
                    // carried-deadline check on the next drain.
                    self.close_at_deadline("registration");
                    return true;
                }
            }
        };
        match outcome {
            crate::state::HelloOutcome::Arbitration { msgs } => {
                // Post-registration delivery runs OUTSIDE the
                // registration wait's bound: bound it by the same
                // pre-auth deadline. An immediate caller-targeted
                // ArbitrationWon runs its claim inside deliver_arb.
                // The claim's only await is the registry lock acquire
                // (before any mutation) and its ClaimFinished tell is
                // fire-and-forget, so dropping this wait is safe at
                // any point. Purge raced (uniform); expiry INLINE
                // here — this site is the deliberate exception, see
                // bounded() for why a fed Tick is unsafe here.
                let shutdown = self.shutdown.clone();
                let delivered = bounded(self.deliver_arb(msgs), deadline, &shutdown).await;
                match delivered {
                    Bounded::Done(None) => {}
                    Bounded::Done(Some(reason)) => {
                        // A caller-targeted ArbitrationWon can fail
                        // its claim; that must tear the connection
                        // down (the client reconnects and
                        // re-arbitrates), not be logged and ignored.
                        warn!("control {}: {reason}", self.peer);
                        return false;
                    }
                    Bounded::Purged => return false,
                    Bounded::Expired => {
                        // Inline teardown is what makes the deliberate
                        // split safe HERE: a fed Tick could land
                        // behind a HelloDecision::Wait queued by
                        // deliver_arb — Wait transitions the machine
                        // to Deferred, which carries no Hello deadline,
                        // so the Tick would never close and the
                        // connection would hold its permits past the
                        // pre-auth budget.
                        self.expire_inline("arbitration delivery");
                        return false;
                    }
                }
            }
            crate::state::HelloOutcome::Rejected => {
                self.pending.push_back(machine::ServerEvent::HelloDecision {
                    seq,
                    at: Instant::now(),
                    decision: machine::HelloDecision::Reject {
                        code: ErrorCode::OwnerConflict,
                        detail: "arbitration or claim already in progress for this owner".into(),
                    },
                });
            }
            crate::state::HelloOutcome::Registered(g) => {
                self.registration = Registration::Registered {
                    owner: owner.clone(),
                    generation: g,
                };
                info!(
                    "control {}: principal {} label {:?} registered (conn {}, gen {})",
                    self.peer, owner.principal, owner.label, self.conn_id, g
                );
                self.pending.push_back(machine::ServerEvent::HelloDecision {
                    seq,
                    at: Instant::now(),
                    decision: machine::HelloDecision::Accept,
                });
            }
        }
        true
    }

    /// The winner purges the arbitration loser and claims the owner
    /// key atomically under ONE lock hold (the Registry
    /// lock), so no third Hello can register the freed key
    /// between purge and claim. Runs in the winner's own driver BEFORE
    /// the machine sends the final HelloAck (otherwise the first
    /// snapshots hit the "snapshot before registration" drop).
    /// Returns false when the claim failed; the connection closes and
    /// the client reconnects and re-arbitrates.
    pub(super) async fn claim_after_arbitration_win(&mut self, incumbent: ConnId) -> bool {
        let Some(owner) = self.registration.hello_owner().cloned() else {
            warn!(
                "control {}: arbitration win without a Hello owner key",
                self.peer
            );
            return false;
        };
        // Purge + claim atomically under the Registry's one lock
        // conn_id-guarded: a no-op when the incumbent is
        // already gone or a third connection holds the key (the claim
        // below fails then).
        let handle = self.conn_handle();
        // The claim wait is NOT independently raced against the purge
        // token inside this function: a third-party purge needs the
        // same registry lock, so it serializes behind this claim
        // anyway. The OUTER delivery wait (bounded() at the call
        // sites) does race the token — uniformly since the policy
        // unification — but it can only drop this future while parked
        // at the lock acquire, before any mutation (the remote wait
        // is additionally bounded by one liveness timeout, see
        // run.rs); purge+claim run synchronously under the lock.
        let (purged, result) = self
            .shared
            .registry
            .claim(&owner, self.conn_id, incumbent, handle)
            .await;
        if let Some(entry) = purged {
            warn!(
                "control {}: purged conn {incumbent} (owner {}/{}, gen {}) — arbitration loss",
                self.peer, owner.principal, owner.label, entry.generation
            );
            // cancel() is sticky like notify_one's stored permit, so
            // the signal cannot be lost; the visitor pipes close
            // synchronously HERE, independent of the loser driver's
            // progress through its in-flight writes.
            entry.handle.shutdown.cancel();
            entry.handle.visitor_shutdown.close();
        }
        let claimed = match result {
            Ok(g) => {
                self.registration = Registration::Registered {
                    owner: owner.clone(),
                    generation: g,
                };
                info!(
                    "control {}: principal {} label {:?} registered after arbitration (conn {}, gen {})",
                    self.peer, owner.principal, owner.label, self.conn_id, g
                );
                true
            }
            Err(crate::register::ClaimError::KeyClaimedElsewhere) => {
                warn!(
                    "control {}: arbitration won but the owner key was claimed by another connection meanwhile — closing to re-arbitrate",
                    self.peer
                );
                false
            }
        };
        if claimed {
            // Queue the Accept BEFORE any further step: after the claim
            // mutation no interruptible wait may follow, so a bounded
            // delivery wait (or a purge) can never drop this future
            // between the mutation and the machine event that acts on
            // it.
            self.pending
                .push_back(machine::ServerEvent::ArbitrationResolved {
                    outcome: machine::ArbitrationOutcome::Accept,
                });
        }
        // conns/routes/generations are already released. Only now may
        // a no-incumbent Hello pass the registration gate. The
        // ClaimFinished tell is fire-and-forget on the bounded
        // mailbox: a concurrent Hello whose registration query
        // overtakes it still sees the reservation and is rejected with
        // OwnerConflict (retry path) — the reservation closes the race.
        // On loss (mailbox full) the AwaitingClaim backstop releases
        // the reservation log-only.
        self.shared.arbiter.try_tell(TellEvent::ClaimFinished {
            key: owner.key(),
            conn: self.conn_id,
        });
        claimed
    }

    /// Validate + apply a received snapshot (WYSIWYG desired-state
    /// replace, PROTOCOL.md §4.2), guarded against stale updates from
    /// purged connections (PROTOCOL.md §4.5).
    pub(super) async fn on_snapshot(
        &mut self,
        seq: u32,
        routes: Vec<RouteKey>,
        malformed: Vec<machine::RejectedRoute>,
    ) {
        let Some((owner, generation)) = self.registration.registered().map(|(o, g)| (o.clone(), g))
        else {
            // The machine only emits SnapshotReceived after HelloAccept —
            // defensive. drop the correlation entry either way.
            warn!("control {}: snapshot before registration", self.peer);
            self.pending
                .push_back(machine::ServerEvent::SnapshotDropped { seq });
            return;
        };
        // borrowed policy — no per-snapshot deep clones of the
        // grants or the listener table.
        let policy = crate::register::RoutePolicy {
            allowed_hostnames: &self.principal.allowed_hostnames,
            allowed_tcp_ports: &self.principal.allowed_tcp_ports,
            listener_modes: &self.shared.listener_modes,
            control_only_ports: &self.shared.control_only_ports,
            max_routes: self.shared.limits.max_routes_per_snapshot(),
        };
        // Validate + apply under the Registry's one lock.
        let outcome = self
            .shared
            .registry
            .apply_snapshot(crate::state::SnapshotRequest {
                policy: &policy,
                owner: &owner,
                requested: &routes,
                malformed,
                conn_id: self.conn_id,
                generation,
                dest: self.dest.clone(),
            })
            .await;
        let (accepted, rejected) = match outcome {
            crate::state::SnapshotOutcome::Stale => {
                // Stale update from a purged connection — inert (PROTOCOL.md §4.5).
                // The purge path tears this connection down; drop the update and
                // its correlation entry.
                warn!(
                    "control {}: stale snapshot seq {seq} from conn {} — inert",
                    self.peer, self.conn_id
                );
                self.pending
                    .push_back(machine::ServerEvent::SnapshotDropped { seq });
                return;
            }
            crate::state::SnapshotOutcome::Applied { accepted, rejected } => (accepted, rejected),
        };
        // cap + sanitize the echoed rejected list — the keys and
        // details are peer-controlled and were logged unbounded (up to
        // ~1 MiB per snapshot line, no rate limit). Mirrors the client's
        // 512-byte cap; the count stays in the message.
        let rejected_log = sanitize_log_field(
            &rejected
                .iter()
                .map(|r| format!("{}:{}", format_edge(&r.key), r.detail))
                .collect::<Vec<_>>()
                .join(", "),
            512,
        );
        info!(
            "control {}: principal {} label {:?}: applied snapshot seq {seq} (gen {}): {} accepted, {} rejected: {}",
            self.peer,
            owner.principal,
            owner.label,
            generation,
            accepted.len(),
            rejected.len(),
            rejected_log
        );
        self.pending
            .push_back(machine::ServerEvent::SnapshotDecision {
                seq,
                accepted,
                rejected,
            });
    }

    /// Process one arbitration-channel message — from the actor's
    /// registry routing (arb_rx) or a handle() reply (self-targeted
    /// parts). Returns Some(reason) when the
    /// connection must be torn down.
    /// Deliver arbitration messages to the machine, logging and
    /// returning the first teardown reason (if any). Callers decide
    /// what a reason means for them: propagate (false), break the
    /// drive loop, or — for on_hello, whose caller continues — log
    /// only. One helper so the warn/return behavior lands once.
    pub(super) async fn deliver_arb(
        &mut self,
        msgs: impl IntoIterator<Item = ArbMsg>,
    ) -> Option<ServerTeardown> {
        for m in msgs {
            if let Some(reason) = self.on_arb_msg(m).await {
                warn!("control {}: {reason}", self.peer);
                return Some(reason);
            }
        }
        None
    }

    pub(super) async fn on_arb_msg(&mut self, msg: ArbMsg) -> Option<ServerTeardown> {
        match msg {
            ArbMsg::Event(ev) => {
                self.pending.push_back(ev);
                None
            }
            ArbMsg::ArbitrationWon { incumbent } => {
                // Purge the loser and claim the owner key atomically
                // under one lock hold, BEFORE the machine sends the
                // final HelloAck. The Accept event is queued inside
                // claim_after_arbitration_win, ahead of its
                // fire-and-forget ClaimFinished tell.
                if !self.claim_after_arbitration_win(incumbent).await {
                    return Some(ServerTeardown::ArbitrationClaimFailed);
                }
                None
            }
        }
    }
}
