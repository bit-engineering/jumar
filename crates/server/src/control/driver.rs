//! The per-connection v4 control driver: the sans-I/O machine adapter,
//! the frame reader task and the drive loop (#100/#176).

//! jumar server — edge component.
//!
//! Terminates TLS on the configured sni-mode listeners (one or more
//! wildcard certificates, selected by SNI; unmatched SNI names are refused
//! at the handshake, #73/#83). Listeners route exclusively by the SNI name
//! under the (port, optional hostname) key (#66) — the edge never parses
//! visitor HTTP (#83). The reserved `control` address dispatches to the
//! v4 control channel (HTTP Upgrade with Bearer auth + version negotiation
//! only; identity and routes move into the protobuf control stream, #91)
//! on its configured port; passthrough listeners pipe raw TCP end-to-end.

use jumar_common::logging::{info, sanitize_log_field, warn, LogBudget, LogDecision};
use std::collections::VecDeque;
use std::sync::Arc;
use std::task::Poll;
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Notify, Semaphore};

use crate::arbitration::{AskEvent, ConnId, TellEvent};
use crate::state::{
    ArbMsg, ClientDest, ConnHandle, OpenRequest, Owner, Principal, ReaderMsg, Shared,
};
use jumar_common::control::proto::{msg_type, ErrorCode, Liveness, Message};
use jumar_common::control::{channel, machine, Teardown};
use jumar_common::prefixed::PrefixedStream;
use jumar_common::{format_edge, RouteKey};
use prost::Message as _;
use tokio_util::compat::FuturesAsyncReadCompatExt;

/// Why this server's drive loop ended: the shared reasons ([`Teardown`],
/// wrapped as `Common`) plus the server-only ones. Role-specific reasons
/// live in the role's crate so neither side carries the other's
/// unreachable variants. The Display texts match the historical log lines.
#[derive(Debug)]
pub enum ServerTeardown {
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
        }
    }
}

/// Registration state (#243): the owner-key lifecycle was encoded in
/// `owner`/`hello_owner` Options plus a generation field, where invalid
/// combinations were representable and cleanup had to infer state from
/// Option patterns — exactly where the #102/#103/#186 bugs lived.
enum Registration {
    /// No Hello received yet.
    None,
    /// Hello received: the owner key is known (#102/#103) but not
    /// claimed — a deferred arbitration contender or a rejected Hello.
    /// Cleanup must still report the death to the arbitrator.
    HelloReceived { owner: Arc<Owner> },
    /// Registered: the owner key is claimed with this generation.
    Registered { owner: Arc<Owner>, generation: u64 },
}

impl Registration {
    /// The Hello owner key in every state that has seen a Hello
    /// (#102/#103: a deferred contender knows its key before it is
    /// registered, and cleanup must report its death even when it never
    /// registered).
    fn hello_owner(&self) -> Option<&Arc<Owner>> {
        match self {
            Registration::None => None,
            Registration::HelloReceived { owner } | Registration::Registered { owner, .. } => {
                Some(owner)
            }
        }
    }

    /// The registered owner and generation, when the key is claimed.
    fn registered(&self) -> Option<(&Arc<Owner>, u64)> {
        match self {
            Registration::Registered { owner, generation } => Some((owner, *generation)),
            _ => None,
        }
    }
}

/// Control-stream state (#243): "stream open" was encoded three times —
/// the `control_w` Option, the reader-handle Option and the select!
/// guards — so invalid combinations were representable.
enum ControlStream {
    /// The client has not opened its control stream yet. Holds the reader
    /// sender until the stream opens (#257: the sender lives HERE, not in
    /// the drive loop — a retained clone would keep the channel open after
    /// a reader panic and mask the reader's death from `recv()`).
    Awaiting { tx: Option<mpsc::Sender<ReaderMsg>> },
    /// Stream open: write half + reader task.
    Open {
        w: tokio::io::WriteHalf<tokio_util::compat::Compat<yamux::Stream>>,
        reader: tokio::task::JoinHandle<()>,
    },
}

/// The v4 control-connection driver: thin adapter around the sans-I/O
/// machine (#100). Owns the machine, the control-stream write half and
/// the domain state; the reader task turns control-stream bytes into
/// machine events.
struct ControlDriver {
    shared: Arc<Shared>,
    principal: Principal,
    peer: String,
    conn_id: ConnId,
    cfg: machine::Config,
    machine: machine::ServerMachine,
    /// Control-stream state (#243).
    stream: ControlStream,
    /// Self-targeted feedback events (domain decisions, arbitration
    /// resolutions) — processed at the top of the driver loop.
    pending: VecDeque<machine::ServerEvent>,
    /// Registration state (#243): one enum instead of the
    /// owner/hello_owner/generation field combination.
    registration: Registration,
    dest: ClientDest,
    shutdown: Arc<Notify>,
    /// #187: set during cleanup to cancel every visitor pipe using dest.
    visitor_shutdown: watch::Sender<bool>,
    /// #91 amendment §12: unknown message types are logged first, then
    /// every 64th with the running total.
    unknown_logs: LogBudget,
    /// #115: per-connection cap on logged peer-controlled Result details
    /// (flooding protection — see the ResultReceived arm).
    result_logs: LogBudget,
}

impl ControlDriver {
    /// Feed one event to the machine and drain the resulting actions.
    /// Returns false when the connection must be torn down.
    async fn process(&mut self, event: machine::ServerEvent) -> bool {
        let actions = self.machine.handle(event);
        self.drain(actions).await
    }

    /// Drain machine actions: write sends, apply domain actions, push
    /// self-targeted feedback into `pending`, report closes.
    async fn drain(&mut self, actions: Vec<machine::ServerAction>) -> bool {
        for action in actions {
            match action {
                machine::ServerAction::Send { seq, msg } => {
                    let payload = msg.encode();
                    // #104: never emit a frame beyond the protocol cap —
                    // the peer would protocol-error us anyway. This is an
                    // internal-bug guard; acks are bounded by the snapshot
                    // hard cap.
                    if payload.len() > self.cfg.max_frame_payload as usize {
                        warn!(
                            "control {}: outbound {} B frame exceeds the cap — closing (internal error)",
                            self.peer,
                            payload.len()
                        );
                        return false;
                    }
                    // #181: top-bit nonces are arbitration probes. Capture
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
                        // #177 step 4: round-trip (this arm can emit
                        // ProbeDeliveryTimeout); self-targeted parts come
                        // back pre-mapped as DriverMsg, remote parts are
                        // already routed by the actor.
                        let msgs = self
                            .shared
                            .arbiter
                            .handle(
                                AskEvent::ProbeSending {
                                    key: key.clone(),
                                    conn: self.conn_id,
                                    nonce: *nonce,
                                    now: Instant::now(),
                                },
                                self.conn_id,
                            )
                            .await;
                        // A delayed write can fail the queue deadline here,
                        // even when no Tick ran while the driver was stalled.
                        for m in msgs {
                            if let Some(reason) = self.on_arb_msg(m).await {
                                warn!("control {}: {reason}", self.peer);
                                return false;
                            }
                        }
                    }
                    let ControlStream::Open { w, .. } = &mut self.stream else {
                        warn!("control {}: send before control stream open", self.peer);
                        return false;
                    };
                    // #246: shared bounded write (cap backstop + #106
                    // stall bound); the log text stays role-specific.
                    if let Err(e) = channel::write_frame(
                        w,
                        msg.type_id(),
                        seq,
                        &payload,
                        self.cfg.max_frame_payload,
                        self.cfg.liveness_timeout,
                    )
                    .await
                    {
                        match e {
                            channel::WriteError::CapExceeded(len) => warn!(
                                "control {}: outbound {} B frame exceeds the cap — closing (internal error)",
                                self.peer, len
                            ),
                            channel::WriteError::Io(e) => {
                                warn!("control {}: control stream write failed: {e}", self.peer)
                            }
                            channel::WriteError::Stalled => warn!(
                                "control {}: control stream write stalled for {:?} (peer not reading) — closing (#106)",
                                self.peer, self.cfg.liveness_timeout
                            ),
                        }
                        return false;
                    }
                    if let Some((nonce, key)) = probe {
                        // #181: only a successful write arms the arbitration
                        // deadline and starts the machine's response window.
                        // If the arbitration aborted before/during the write,
                        // these events are no-ops; the already-sequenced Ping
                        // remains a valid ordinary liveness ping, so no seq
                        // gap is introduced.
                        let sent_at = Instant::now();
                        // #177 step 3: the ProbeSent arm never emits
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
                            .push_back(machine::ServerEvent::ProbeSent { nonce });
                    }
                }
                machine::ServerAction::Close(reason) => {
                    match &reason {
                        machine::CloseReason::ProtocolError(e) => {
                            warn!("control {}: protocol error: {e}", self.peer)
                        }
                        machine::CloseReason::SeqExhausted => {
                            warn!(
                                "control {}: seq exhausted — farewell sent, closing",
                                self.peer
                            )
                        }
                        machine::CloseReason::Rejected { code, detail } => {
                            warn!(
                                "control {}: rejected ({code:?}): {}",
                                self.peer,
                                sanitize_log_field(detail, 256)
                            )
                        }
                        machine::CloseReason::PeerDead => {
                            warn!("control {}: peer dead (liveness timeout)", self.peer)
                        }
                        machine::CloseReason::WaitExpired => {
                            warn!("control {}: arbitration wait expired", self.peer)
                        }
                        machine::CloseReason::Superseded => {
                            warn!("control {}: superseded by a live connection", self.peer)
                        }
                    }
                    return false;
                }
                machine::ServerAction::HelloReceived {
                    seq,
                    client_id,
                    capabilities: _,
                } => {
                    self.on_hello(seq, client_id).await;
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
                    if let Some((owner, _)) = self.registration.registered() {
                        // #110 race 2: the arbitrator compares the Pong's
                        // ARRIVAL time (carried from the reader's frame
                        // timestamp) against the deadline — not the
                        // processing time, which under queue backlog
                        // could purge a live incumbent.
                        let msgs = self
                            .shared
                            .arbiter
                            .handle(
                                AskEvent::Pong {
                                    key: owner.key(),
                                    conn: self.conn_id,
                                    nonce,
                                    now: at,
                                },
                                self.conn_id,
                            )
                            .await;
                        for m in msgs {
                            if let Some(reason) = self.on_arb_msg(m).await {
                                warn!("control {}: {reason}", self.peer);
                                return false;
                            }
                        }
                    }
                }
                machine::ServerAction::ResultReceived {
                    code,
                    detail,
                    in_reply_to,
                } => {
                    // #115: peer-controlled detail — sanitized (no log
                    // forging via control chars, no oversized fields) and
                    // rate-limited per connection (no journald flooding).
                    match self.result_logs.check() {
                        LogDecision::Log { .. } => {
                            warn!(
                                "control {}: Result from client (code {code}, in_reply_to {in_reply_to}): {}",
                                self.peer,
                                sanitize_log_field(&detail, 256)
                            );
                        }
                        LogDecision::Suppress => {
                            warn!(
                                "control {}: further Result details from this client are not logged (#115)",
                                self.peer
                            );
                        }
                        LogDecision::Silent => {}
                    }
                }
                machine::ServerAction::UnknownTypeSkipped { msg_type, seq, len } => {
                    // Rate-limited warn log (#91 amendment §12: metrics
                    // remain a non-goal).
                    if let LogDecision::Log { count } = self.unknown_logs.check() {
                        warn!(
                            "control {}: skipped unknown message type {msg_type:#04x} (seq {seq}, {len} B){}",
                            self.peer,
                            if count > 1 {
                                format!(" — {count} total")
                            } else {
                                String::new()
                            }
                        );
                    }
                }
            }
        }
        true
    }

    /// Domain decision for a received Hello: claim the owner key, or start
    /// probe-first arbitration against the live incumbent (#91 §5).
    async fn on_hello(&mut self, seq: u32, client_id: String) {
        let owner = Arc::new(Owner {
            principal: self.principal.id.clone(),
            label: client_id,
        });
        // #102/#103: remember the owner key in BOTH Hello paths — a
        // deferred contender must be registerable on arbitration win and
        // must report its death to the arbitrator on teardown.
        self.registration = Registration::HelloReceived {
            owner: owner.clone(),
        };
        // Domain-write lock order: conns → routes → generations. The
        // arbiter is an actor task (#177), not a lock: it never takes
        // conns, so holding conns across an arbiter round-trip is safe.
        let mut conns = self.shared.conns.lock().await;
        if let Some(existing) = conns.get(&owner) {
            let incumbent = existing.conn_id;
            info!(
                "control {}: duplicate Hello for owner {}/{} — arbitration vs conn {incumbent}",
                self.peer,
                owner.principal,
                sanitize_log_field(&owner.label, 128)
            );
            let now = Instant::now();
            // #186: keep conns held through DuplicateHello insertion. Dropping
            // it here let a third connection register before the arbitration
            // existed, leaving this driver with a stale incumbent id.
            let msgs = self
                .shared
                .arbiter
                .handle(
                    AskEvent::DuplicateHello {
                        key: owner.key(),
                        incumbent,
                        contender: self.conn_id,
                        hello_seq: seq,
                        now,
                    },
                    self.conn_id,
                )
                .await;
            drop(conns);
            for m in msgs {
                // on_hello cannot tear down (its caller continues); the
                // only teardown-requesting message (ArbitrationWon) is
                // never caller-targeted — defensive log only.
                if let Some(reason) = self.on_arb_msg(m).await {
                    warn!("control {}: {reason}", self.peer);
                }
            }
            return;
        }
        // #186: no conns entry does NOT necessarily mean the key is free —
        // cleanup may have unregistered the incumbent while a contender's
        // claim is still pending. Check while holding conns so a new
        // arbitration cannot be inserted between this check and registration.
        if !self.shared.arbiter.registration_allowed(&owner.key()).await {
            drop(conns);
            self.pending.push_back(machine::ServerEvent::HelloDecision {
                seq,
                decision: machine::HelloDecision::Reject {
                    code: ErrorCode::OwnerConflict,
                    detail: "arbitration or claim already in progress for this owner".into(),
                },
            });
            return;
        }
        let mut generations = self.shared.generations.lock().await;
        let handle = ConnHandle {
            shutdown: self.shutdown.clone(),
        };
        // #252: registration is infallible since the unreachable owner cap
        // was removed (decision 1) — the per-principal connection cap
        // already bounds live owners.
        let g = crate::register::register_conn(
            &mut conns,
            &mut generations,
            &owner,
            self.conn_id,
            handle,
        );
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
            decision: machine::HelloDecision::Accept,
        });
    }

    /// #110 race 3: the winner purges the arbitration loser and claims
    /// the owner key atomically under ONE lock hold (conns → routes →
    /// generations), so no third Hello can register the freed key
    /// between purge and claim. Runs in the winner's own driver BEFORE
    /// the machine sends the final HelloAck (otherwise the first
    /// snapshots hit the "snapshot before registration" drop).
    /// Returns false when the claim failed; the connection closes and
    /// the client reconnects and re-arbitrates.
    async fn claim_after_arbitration_win(&mut self, incumbent: ConnId) -> bool {
        let Some(owner) = self.registration.hello_owner().cloned() else {
            warn!(
                "control {}: arbitration win without a Hello owner key",
                self.peer
            );
            return false;
        };
        let mut conns = self.shared.conns.lock().await;
        let mut routes_map = self.shared.routes.lock().await;
        let mut generations = self.shared.generations.lock().await;
        // conn_id-guarded: a no-op when the incumbent is already gone or
        // a third connection holds the key (the claim below fails then).
        let purged = crate::register::purge_conn(&mut conns, &mut routes_map, &owner, incumbent);
        let handle = ConnHandle {
            shutdown: self.shutdown.clone(),
        };
        let result = crate::register::claim_after_arbitration(
            &mut conns,
            &mut generations,
            &owner,
            self.conn_id,
            handle,
        );
        drop(generations);
        drop(routes_map);
        drop(conns);
        if let Some(entry) = purged {
            warn!(
                "control {}: purged conn {incumbent} (owner {}/{}, gen {}) — arbitration loss",
                self.peer, owner.principal, owner.label, entry.generation
            );
            // #23: notify_one stores a permit when no one is waiting, so
            // the signal cannot be lost.
            entry.handle.shutdown.notify_one();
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
        // #186: conns/routes/generations are already released. Only now may
        // a no-incumbent Hello pass the registration gate.
        // #177 step 3: the ClaimFinished arm never emits actions —
        // fire-and-forget. A concurrent Hello whose registration query
        // overtakes this tell still sees the reservation and is rejected
        // with OwnerConflict (retry path) — same race as the old mutex.
        self.shared
            .arbiter
            .tell(TellEvent::ClaimFinished {
                key: owner.key(),
                conn: self.conn_id,
            })
            .await;
        claimed
    }

    /// Validate + apply a received snapshot (WYSIWYG desired-state
    /// replace, #91 amendment §5), guarded against stale updates from
    /// purged connections (#91 §5).
    async fn on_snapshot(
        &mut self,
        seq: u32,
        routes: Vec<RouteKey>,
        malformed: Vec<machine::RejectedRoute>,
    ) {
        let Some((owner, generation)) = self.registration.registered().map(|(o, g)| (o.clone(), g))
        else {
            // The machine only emits SnapshotReceived after HelloAccept —
            // defensive. #231: drop the correlation entry either way.
            warn!("control {}: snapshot before registration", self.peer);
            self.pending
                .push_back(machine::ServerEvent::SnapshotDropped { seq });
            return;
        };
        // #247: borrowed policy — no per-snapshot deep clones of the
        // grants or the listener table.
        let policy = crate::register::RoutePolicy {
            allowed_hostnames: &self.principal.allowed_hostnames,
            allowed_tcp_ports: &self.principal.allowed_tcp_ports,
            listener_modes: &self.shared.listener_modes,
            control_only_ports: &self.shared.control_only_ports,
            max_routes: self.shared.limits.max_routes_per_snapshot(),
        };
        // Lock order: conns → routes (register.rs contract).
        let conns = self.shared.conns.lock().await;
        let mut routes_map = self.shared.routes.lock().await;
        let (accepted, mut rejected) =
            crate::register::validate_snapshot(&policy, &owner, &routes, &routes_map);
        rejected.extend(malformed);
        let applied = crate::register::apply_snapshot(
            &conns,
            &mut routes_map,
            &owner,
            self.conn_id,
            generation,
            &accepted,
            self.dest.clone(),
        );
        drop(routes_map);
        drop(conns);
        if !applied {
            // Stale update from a purged connection — inert (#91 §5). The
            // purge path tears this connection down; drop the update and
            // its correlation entry (#231).
            warn!(
                "control {}: stale snapshot seq {seq} from conn {} — inert",
                self.peer, self.conn_id
            );
            self.pending
                .push_back(machine::ServerEvent::SnapshotDropped { seq });
            return;
        }
        // #133: cap + sanitize the echoed rejected list — the keys and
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
    /// parts, #177 step 4 / D5). Returns Some(reason) when the
    /// connection must be torn down.
    async fn on_arb_msg(&mut self, msg: ArbMsg) -> Option<ServerTeardown> {
        match msg {
            ArbMsg::Event(ev) => {
                self.pending.push_back(ev);
                None
            }
            ArbMsg::ArbitrationWon { incumbent } => {
                // #110 race 3: purge the loser and claim the owner key
                // atomically under one lock hold, BEFORE the machine
                // sends the final HelloAck.
                if !self.claim_after_arbitration_win(incumbent).await {
                    return Some(ServerTeardown::ArbitrationClaimFailed);
                }
                self.pending
                    .push_back(machine::ServerEvent::ArbitrationResolved {
                        outcome: machine::ArbitrationOutcome::Accept,
                    });
                None
            }
        }
    }
}

/// Read control-stream frames and turn them into machine events. Frame-
/// level errors (bad version, oversized frame) become protocol-error
/// closes; EOF/error ends the connection.
/// Server reader sink (#246): maps the shared reader's outcomes to
/// `ReaderMsg` and records Pong arrivals at READ time (#163).
struct ServerFrameSink {
    tx: mpsc::Sender<ReaderMsg>,
    shared: Arc<Shared>,
    conn_id: ConnId,
}

impl channel::FrameSink for ServerFrameSink {
    async fn on_frame(&mut self, frame: channel::InboundFrame) -> bool {
        // #105: bounded channel — a flooding peer backs up here (TCP
        // backpressure) instead of growing the queue without bound.
        self.tx
            .send(ReaderMsg::Event(machine::ServerEvent::Frame {
                now: frame.at,
                msg_type: frame.msg_type,
                seq: frame.seq,
                payload: frame.payload,
            }))
            .await
            .is_ok()
    }

    async fn on_read_hook(&mut self, msg_type: u8, payload: &[u8], at: Instant) {
        // #163: record Pong arrivals at the arbitrator at READ time
        // (before the frame queues in the driver channel). Decode
        // failure → skip the record; the machine still validates the
        // frame and protocol-errors on malformed payloads.
        // #177 step 2: fire-and-forget `tell` — no round-trip await on
        // the read path; mailbox FIFO orders this record before the
        // driver-processed Pong that depends on it (#163/#180).
        // #256: the timestamp is the reader's read-completion stamp
        // (passed in), not a fresh now() — a post-hook stamp could
        // post-date a probe start and defeat the #181 guard.
        if msg_type == msg_type::PONG {
            if let Ok(l) = Liveness::decode(payload) {
                self.shared
                    .arbiter
                    .tell(TellEvent::PongArrived {
                        conn: self.conn_id,
                        nonce: l.nonce,
                        at,
                    })
                    .await;
            }
        }
    }

    async fn on_eof(&mut self) {
        let _ = self.tx.send(ReaderMsg::ControlStreamEof).await;
    }

    async fn on_protocol_error(&mut self, err: String) {
        let _ = self.tx.send(ReaderMsg::ProtocolError(err)).await;
    }
}

fn spawn_control_reader(
    rd: tokio::io::ReadHalf<tokio_util::compat::Compat<yamux::Stream>>,
    tx: mpsc::Sender<ReaderMsg>,
    max_frame_payload: u32,
    // #163: the reader records Pong arrivals at the arbitrator at READ
    // time, so a timely Pong cannot lose to a cross-driver tick while
    // still queued in the incumbent's driver channel.
    shared: Arc<Shared>,
    conn_id: ConnId,
) -> tokio::task::JoinHandle<()> {
    channel::spawn_reader(
        rd,
        max_frame_payload,
        ServerFrameSink {
            tx,
            shared,
            conn_id,
        },
    )
}

/// Drive one v4 control connection until it ends, then clean up
/// registration, routes and arbitration state.
pub(crate) async fn drive_control_v4(
    mut conn: yamux::Connection<
        tokio_util::compat::Compat<PrefixedStream<tokio_rustls::server::TlsStream<TcpStream>>>,
    >,
    shared: Arc<Shared>,
    principal: Principal,
    peer: String,
) {
    let conn_id = shared.next_conn_id();
    let cfg = machine::Config {
        liveness_timeout: shared.limits.liveness_timeout(),
        max_snapshot_routes: u32::try_from(shared.limits.max_routes_per_snapshot())
            .expect("derived max_routes_per_snapshot is validated to fit u32 (#184)"),
        // #129: a control stream that never receives a Hello is closed
        // after this deadline (pre-Hello connections must not hold their
        // permits indefinitely).
        hello_timeout: shared.limits.handshake_timeout(),
        ..machine::Config::default()
    };
    let (out_tx, mut out_rx) = mpsc::channel::<OpenRequest>(64);
    // #13: bounds concurrent request streams on this connection.
    let streams = Arc::new(Semaphore::new(shared.limits.max_streams_per_client()));
    // #201: per-source stream budget within this connection — a few
    // addresses holding idle streams cannot starve the client's other
    // routes (round-5 M1).
    let ip_streams = Arc::new(crate::limits::IpStreamBudget::new(
        shared.limits.max_streams_per_ip_per_client(),
    ));
    // #105: reader events (floodable, payload-bearing) go through a BOUNDED
    // channel — a flooding peer backs up against TCP instead of growing
    // memory without bound. Arbitration feedback (tiny, and since #163
    // rate-limited by the arbitrator's per-owner-key probe cooldown:
    // ≤1 probe per owner key per liveness timeout) goes through the
    // unbounded arbitration channel, so it is never dropped or blocked
    // behind a flood — dropping a probe could unfairly purge a live
    // incumbent, and a blocked cross-driver send could deadlock two
    // flooded drivers. (Before #163 the cooldown did not exist and this
    // channel WAS floodable via contender churn — see #163.)
    // #177 step 4 (D5): the channel is registered with the arbiter ACTOR,
    // which owns the routing registry — no drivers map lock. Registration
    // happens before this driver can become an arbitration target
    // (mailbox FIFO orders it before any later event naming conn_id).
    let (driver_tx, mut driver_rx) = mpsc::channel::<ReaderMsg>(32);
    let (arb_tx, mut arb_rx) = mpsc::unbounded_channel::<ArbMsg>();
    shared.arbiter.register_conn(conn_id, arb_tx).await;
    // #187: watch (not Notify) retains the terminal value for visitor tasks
    // that subscribed just before cleanup or inherit a cloned route dest.
    let (visitor_shutdown, _) = watch::channel(false);

    let mut driver = ControlDriver {
        shared: shared.clone(),
        principal,
        peer: peer.clone(),
        conn_id,
        cfg: cfg.clone(),
        machine: machine::ServerMachine::new(cfg.clone(), Instant::now()),
        stream: ControlStream::Awaiting {
            tx: Some(driver_tx),
        },
        pending: VecDeque::new(),
        registration: Registration::None,
        dest: ClientDest {
            open: out_tx,
            streams: streams.clone(),
            ip_streams: ip_streams.clone(),
            visitor_shutdown: visitor_shutdown.clone(),
        },
        shutdown: Arc::new(Notify::new()),
        visitor_shutdown,
        unknown_logs: LogBudget::every_k(64),
        result_logs: LogBudget::first_then_suppress(8),
    };

    // #150: bounded queue for stream-open requests. Timed-out visitors
    // leave their OpenRequest behind (the oneshot receiver is dropped),
    // so without a cap a slow driver plus visitor churn accumulates
    // entries without bound. The cap equals the per-client stream limit:
    // every queued request corresponds to a visitor holding a stream
    // permit, so legitimate load never reaches it.
    let max_pending_out = shared.limits.max_streams_per_client();
    let mut pending_out: VecDeque<OpenRequest> = VecDeque::new();
    // A connected client that never opens its control stream must not
    // hold the connection (and its semaphore permit) forever.
    let control_deadline = tokio::time::sleep(shared.limits.handshake_timeout());
    tokio::pin!(control_deadline);
    let mut tick = tokio::time::interval(jumar_common::timing::DRIVER_TICK);

    let reason: ServerTeardown = 'drive: loop {
        // Process self-targeted feedback first.
        while let Some(ev) = driver.pending.pop_front() {
            // #110: an ArbitrationResolved::Accept event only enters
            // pending AFTER the winner's purge+claim succeeded (arb_rx
            // arm), so the claim-before-HelloAck invariant holds here.
            if !driver.process(ev).await {
                break 'drive Teardown::MachineClosed.into();
            }
        }
        tokio::select! {
            biased;
            _ = driver.shutdown.notified() => {
                break 'drive ServerTeardown::PurgedByArbitration;
            }
            _ = &mut control_deadline, if matches!(driver.stream, ControlStream::Awaiting { .. }) => {
                break 'drive ServerTeardown::ControlStreamTimeout;
            }
            // #110 race 2: channel messages are drained BEFORE the tick
            // fires (biased select) — a Pong that already arrived must be
            // processed before the tick can expire the arbitration it
            // answers. Deadline expiry only matters for dead incumbents,
            // whose drivers are not flooded and keep ticking.
            msg = arb_rx.recv() => {
                // #105: arbitration feedback channel — tiny, rate-limited
                // messages that must not queue behind a reader flood.
                match msg {
                    Some(m) => {
                        if let Some(reason) = driver.on_arb_msg(m).await {
                            break 'drive reason;
                        }
                    }
                    None => break 'drive ServerTeardown::ArbitrationChannelClosed,
                }
            }
            msg = driver_rx.recv() => {
                match msg {
                    Some(ReaderMsg::Event(ev)) => driver.pending.push_back(ev),
                    Some(ReaderMsg::ControlStreamEof) => {
                        break 'drive Teardown::ControlStreamClosed.into();
                    }
                    Some(ReaderMsg::ProtocolError(e)) => {
                        warn!("control {peer}: frame error: {e}");
                        break 'drive Teardown::FrameError(e.to_string()).into();
                    }
                    None => break 'drive ServerTeardown::DriverChannelClosed,
                }
            }
            _ = tick.tick(), if matches!(driver.stream, ControlStream::Open { .. }) => {
                // #177 step 4 (D3): the machine tick stays per-driver;
                // the ARBITRATION clock moved into the arbiter actor
                // (500 ms interval, MissedTickBehavior::Skip) — drivers
                // no longer send ArbEvent::Tick.
                let now = Instant::now();
                driver.pending.push_back(machine::ServerEvent::Tick { now });
            }
            req = out_rx.recv() => {
                match req {
                    Some(r) => {
                        // #150: at the cap, fail the OLDEST waiter
                        // promptly (the send fails silently if that
                        // visitor already timed out and left) and take
                        // the new request — the queue stays bounded.
                        if pending_out.len() >= max_pending_out {
                            if let Some(stale) = pending_out.pop_front() {
                                let _ = stale.send(Err(std::io::Error::other(
                                    "stream open queue full (#150)",
                                )));
                            }
                        }
                        pending_out.push_back(r);
                    }
                    None => break 'drive ServerTeardown::EdgeChannelClosed,
                }
            }
            item = futures::future::poll_fn(|cx| {
                if !pending_out.is_empty() {
                    match conn.poll_new_outbound(cx) {
                        Poll::Ready(Ok(s)) => {
                            let r = pending_out.pop_front().expect("non-empty");
                            let _ = r.send(Ok(s));
                        }
                        Poll::Ready(Err(e)) => {
                            let r = pending_out.pop_front().expect("non-empty");
                            let _ = r.send(Err(std::io::Error::other(e)));
                        }
                        Poll::Pending => {}
                    }
                }
                conn.poll_next_inbound(cx)
            }) => {
                match item {
                    Some(Ok(stream)) => {
                        if matches!(driver.stream, ControlStream::Open { .. }) {
                            // v4 invariant: exactly ONE client-opened
                            // stream (the control stream), #91 amendment §3.
                            warn!("control {peer}: client opened a second stream — protocol error");
                            break 'drive ServerTeardown::SecondClientStream;
                        }
                        let (rd, wr) = tokio::io::split(stream.compat());
                        // #129: the Hello deadline starts when the control
                        // stream opens — until then the client may still
                        // be setting up, and the accept-time deadline
                        // covered that phase.
                        driver.machine.arm_hello_deadline(Instant::now());
                        // #257: MOVE the reader sender out of the Awaiting
                        // state into the reader task — no clone remains in
                        // the drive loop, so a reader panic drops the last
                        // sender and `recv()` returns None (reader death
                        // becomes visible as DriverChannelClosed).
                        let tx = match &mut driver.stream {
                            ControlStream::Awaiting { tx } => tx
                                .take()
                                .expect("awaiting control stream holds the reader sender"),
                            ControlStream::Open { .. } => {
                                unreachable!("second client stream rejected above")
                            }
                        };
                        driver.stream = ControlStream::Open {
                            w: wr,
                            reader: spawn_control_reader(
                                rd,
                                tx,
                                cfg.max_frame_payload,
                                shared.clone(),
                                conn_id,
                            ),
                        };
                        info!("control {peer}: control stream open (conn {conn_id})");
                    }
                    Some(Err(e)) => break 'drive Teardown::ConnectionError(e.to_string()).into(),
                    None => break 'drive Teardown::ConnectionClosedByPeer.into(),
                }
            }
        }
    };

    // #187: cancel visitor pipes BEFORE the graceful control close. Their
    // accept tasks then return and release stream/data permits even when
    // stream_idle_timeout_secs=0. The watch value remains true for late
    // subscribers holding a cloned destination.
    driver.visitor_shutdown.send_replace(true);

    // Flush + graceful close: frames written just before the close
    // (e.g. a SUPERSEDED Result) must reach the socket before the
    // connection is dropped — otherwise the peer sees only an abrupt
    // TCP/TLS close and never learns why. poll_close then performs the
    // yamux closing handshake and the TLS close_notify.
    let flush = async {
        while let Some(Ok(_)) = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await {}
    };
    let _ = tokio::time::timeout(jumar_common::timing::CLOSE_DRAIN_TIMEOUT, flush).await;
    let _ = tokio::time::timeout(
        jumar_common::timing::CLOSE_TIMEOUT,
        futures::future::poll_fn(|cx| conn.poll_close(cx)),
    )
    .await;

    // ── cleanup ────────────────────────────────────────────────────────
    shared.arbiter.deregister_conn(conn_id).await;
    if let ControlStream::Open { reader, .. } = &driver.stream {
        reader.abort();
    }
    let registered = driver
        .registration
        .registered()
        .map(|(o, g)| (o.clone(), g));
    if let Some((owner, _generation)) = registered {
        // Lock order: conns → routes (register.rs contract).
        let mut conns = shared.conns.lock().await;
        let mut routes_map = shared.routes.lock().await;
        let removed =
            crate::register::unregister_if_current(&mut conns, &mut routes_map, &owner, conn_id);
        drop(routes_map);
        drop(conns);
        warn!(
            "control {peer}: principal {} label {:?} disconnected ({reason}), routes removed: {removed}",
            owner.principal, owner.label
        );
    } else {
        warn!("control {peer}: connection ended before registration ({reason})");
    }
    // #103: report the death to the arbitrator whenever this connection
    // ever sent a Hello — a deferred contender's death must ABORT the
    // arbitration (incumbent keeps everything), not leave it running to
    // the deadline, where it would purge a possibly-live incumbent.
    if let Some(owner) = driver.registration.hello_owner().cloned() {
        // #235: specialized cleanup notification — the caller is dead and
        // has no reply channel; nothing is routed back into the
        // tearing-down driver (remote Aborted/ContenderWon still route).
        shared.arbiter.closed(owner.key(), conn_id).await;
    }

    // #109/#186: bound the generations map — prune the entry when no live
    // connection and no arbitration/claim can reference the owner key. Use
    // hello_owner (set on BOTH Hello paths), so a deferred winner that dies
    // before registration also prunes after releasing its claim reservation.
    if let Some(owner) = driver.registration.hello_owner().cloned() {
        let arbitration_in_progress = shared.arbiter.in_progress(&owner.key()).await;
        let conns = shared.conns.lock().await;
        let mut generations = shared.generations.lock().await;
        if crate::register::prune_generation_if_idle(
            &conns,
            &mut generations,
            &owner,
            arbitration_in_progress,
        ) {
            info!(
                "control {peer}: pruned idle generation entry for {}/{} (#109)",
                owner.principal, owner.label
            );
        }
    }
}

#[cfg(test)]
mod tests {
    //! Adapter tests for the v4 control driver (#248). The fixture builds
    //! a REAL `ControlDriver` — constructed field-for-field like
    //! `drive_control_v4` — whose `ControlStream::Open` write half is one
    //! half of a REAL yamux stream over an in-memory `tokio::io::duplex`,
    //! backed by a minimal `Shared` (mirroring main.rs construction,
    //! including a real `Arbiter::spawn` actor) and the real
    //! `spawn_control_reader` task on the read half. The test plays the
    //! client: it reads the driver's frames off the wire (decoded with
    //! `frame::decode_header` + `proto::decode_message`) and writes client
    //! frames into the reader task.
    //!
    //! What remains e2e-only (docker): the `drive_control_v4` select!
    //! loop itself (arb_rx/driver_rx/tick/out_rx/conn-poll wiring, the
    //! control-stream deadline, the flush+close handshake and the cleanup
    //! path) — these tests drive the driver's methods directly instead —
    //! plus the TLS/HTTP-Upgrade handshake and visitor dispatch (edge.rs).
    //!
    //! Determinism: no real sleeps. All machine times arrive with events;
    //! the only timeouts are hang guards on in-memory reads that are
    //! expected to complete immediately.

    use super::*;
    use crate::arbiter::Arbiter;
    use crate::arbitration::OwnerKey;
    use crate::config::{LimitsConfig, ListenerMode, AUTH_FAIL_THRESHOLD, AUTH_FAIL_WINDOW_SECS};
    use crate::edge_log::EdgeLog;
    use crate::limits::{ConnLimiter, FailureTracker, IpStreamBudget, RateLimiter};
    use crate::state::{Dest, RouteEntry};
    use jumar_common::control::channel::FrameSink;
    use jumar_common::control::frame;
    use jumar_common::control::proto;

    #[test]
    fn server_teardown_display_matches_historical_log_lines() {
        assert_eq!(
            ServerTeardown::PurgedByArbitration.to_string(),
            "purged by arbitration or liveness"
        );
        assert_eq!(
            ServerTeardown::ControlStreamTimeout.to_string(),
            "client never opened the control stream"
        );
        assert_eq!(
            ServerTeardown::ArbitrationClaimFailed.to_string(),
            "arbitration win: purge+claim failed"
        );
        assert_eq!(
            ServerTeardown::ArbitrationChannelClosed.to_string(),
            "arbitration channel closed"
        );
        assert_eq!(
            ServerTeardown::DriverChannelClosed.to_string(),
            "driver channel closed"
        );
        assert_eq!(
            ServerTeardown::EdgeChannelClosed.to_string(),
            "edge channel closed"
        );
        assert_eq!(
            ServerTeardown::SecondClientStream.to_string(),
            "second client-opened stream"
        );
        // Shared reasons delegate to the common Display.
        assert_eq!(
            ServerTeardown::from(Teardown::ConnectionClosedByPeer).to_string(),
            "connection closed by peer"
        );
    }
    use std::collections::HashMap;
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::sync::{oneshot, Mutex};
    use tokio_util::compat::TokioAsyncReadCompatExt;

    /// Hang guard for wire/channel reads — not a sleep: every awaited
    /// item is expected immediately on the in-memory transport.
    const TIMEOUT: Duration = Duration::from_secs(10);

    fn principal() -> Principal {
        Principal {
            id: "p1".into(),
            allowed_hostnames: vec!["*.example.com".into()],
            allowed_tcp_ports: vec![25],
        }
    }

    fn owner(label: &str) -> Arc<Owner> {
        Arc::new(Owner {
            principal: "p1".into(),
            label: label.into(),
        })
    }

    fn route_key(host: &str, port: u16) -> RouteKey {
        RouteKey {
            port,
            hostname: if host.is_empty() {
                None
            } else {
                Some(host.into())
            },
        }
    }

    fn hello_payload(label: &str) -> Vec<u8> {
        proto::Hello {
            capabilities: 0,
            client_id: label.into(),
        }
        .encode_to_vec()
    }

    fn frame_event(msg_type: u8, seq: u32, payload: Vec<u8>) -> machine::ServerEvent {
        machine::ServerEvent::Frame {
            now: Instant::now(),
            msg_type,
            seq,
            payload,
        }
    }

    /// A minimal Shared mirroring main.rs construction (#248): one
    /// principal, the listener table, the preseeded control route and a
    /// REAL Arbiter::spawn actor handle.
    fn test_shared() -> Arc<Shared> {
        let limits = LimitsConfig::default();
        let control_cfg = machine::Config {
            liveness_timeout: limits.liveness_timeout(),
            ..machine::Config::default()
        };
        let mut principals = HashMap::new();
        principals.insert("test-token-key".to_string(), principal());
        let listener_modes =
            HashMap::from([(443, ListenerMode::Sni), (25, ListenerMode::Passthrough)]);
        // #66: the control route is preseeded exactly like main.rs.
        let mut routes = HashMap::new();
        routes.insert(
            route_key("control.example.com", 443),
            RouteEntry {
                owner: None,
                dest: Dest::Control,
            },
        );
        Arc::new(Shared {
            routes: Mutex::new(routes),
            principals,
            listener_modes,
            control_only_ports: std::collections::HashSet::new(),
            conns: Mutex::new(HashMap::new()),
            generations: Mutex::new(HashMap::new()),
            arbiter: Arbiter::spawn(&control_cfg),
            next_conn_id: AtomicU64::new(1),
            control_semaphore: Arc::new(Semaphore::new(limits.max_control_connections())),
            data_semaphore: Arc::new(Semaphore::new(limits.max_data_connections())),
            handshake_semaphore: Arc::new(Semaphore::new(limits.max_control_handshakes())),
            principal_conns: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
            edge_log: Arc::new(EdgeLog::default()),
            limits: limits.clone(),
            conn_limiter: Arc::new(ConnLimiter::new(limits.max_connections_per_ip())),
            handshake_limiter: Arc::new(ConnLimiter::new(limits.max_handshakes_per_ip())),
            conn_rate: RateLimiter::new(limits.conn_rate_per_sec as f64),
            control_rate: RateLimiter::new(limits.control_rate_per_min as f64 / 60.0),
            auth_failures: FailureTracker::new(
                AUTH_FAIL_THRESHOLD,
                Duration::from_secs(AUTH_FAIL_WINDOW_SECS),
            ),
        })
    }

    /// The adapter fixture: a real ControlDriver over a real yamux
    /// control stream, plus the client-side halves the test uses to read
    /// the driver's frames and write client frames.
    struct Fixture {
        shared: Arc<Shared>,
        driver: ControlDriver,
        /// Client side of the control stream (the test plays the client).
        client_rd: tokio::io::ReadHalf<tokio_util::compat::Compat<yamux::Stream>>,
        client_wr: tokio::io::WriteHalf<tokio_util::compat::Compat<yamux::Stream>>,
        /// Messages from the real spawned control reader task.
        driver_rx: mpsc::Receiver<ReaderMsg>,
        /// This driver's registered arbitration channel — production
        /// registers it at driver start; remote arbitration parts land
        /// here.
        arb_rx: mpsc::UnboundedReceiver<ArbMsg>,
        /// The OpenRequest queue the driver's ClientDest sends into
        /// (held by the drive loop in production).
        out_rx: mpsc::Receiver<OpenRequest>,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    }

    impl Fixture {
        /// Build the fixture: Shared + a real yamux client/server pair
        /// over duplex + a ControlDriver constructed exactly like
        /// drive_control_v4 builds it, with ControlStream::Open over the
        /// accepted server-side stream and the real reader task on the
        /// read half.
        async fn new() -> Self {
            let shared = test_shared();
            let conn_id = shared.next_conn_id();
            let cfg = machine::Config {
                liveness_timeout: shared.limits.liveness_timeout(),
                max_snapshot_routes: u32::try_from(shared.limits.max_routes_per_snapshot())
                    .expect("derived cap fits u32 (#184)"),
                hello_timeout: shared.limits.handshake_timeout(),
                ..machine::Config::default()
            };
            // Production registers the driver's arbitration channel at
            // start (drive_control_v4); remote parts route here.
            let (arb_tx, arb_rx) = mpsc::unbounded_channel();
            shared.arbiter.register_conn(conn_id, arb_tx).await;

            // Real yamux client+server connection pair over an in-memory
            // duplex (the same compat wrapping connect.rs uses over TLS).
            let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
            let mut client_conn = yamux::Connection::new(
                client_io.compat(),
                yamux::Config::default(),
                yamux::Mode::Client,
            );
            let mut server_conn = yamux::Connection::new(
                server_io.compat(),
                yamux::Config::default(),
                yamux::Mode::Server,
            );
            // The client opens the one control stream (#91 amendment §3).
            let client_stream = tokio::time::timeout(TIMEOUT, {
                futures::future::poll_fn(|cx| client_conn.poll_new_outbound(cx))
            })
            .await
            .expect("outbound stream open timeout")
            .expect("yamux outbound stream");
            // Both connections must be polled continuously to move frames.
            let client_task = tokio::spawn(async move {
                // No server-opened streams are expected on the client side.
                while let Some(Ok(_)) =
                    futures::future::poll_fn(|cx| client_conn.poll_next_inbound(cx)).await
                {
                }
            });
            let (inbound_tx, mut inbound_rx) = mpsc::channel(4);
            let server_task = tokio::spawn(async move {
                while let Some(Ok(s)) =
                    futures::future::poll_fn(|cx| server_conn.poll_next_inbound(cx)).await
                {
                    if inbound_tx.send(s).await.is_err() {
                        break;
                    }
                }
            });
            // yamux carries the SYN on the stream's first data frame; a
            // zero-length write opens the stream without putting any
            // bytes on the control channel (in production the client's
            // first frame — the Hello — carries the SYN).
            let (client_rd, mut client_wr) = tokio::io::split(client_stream.compat());
            let _ = tokio::time::timeout(TIMEOUT, {
                futures::future::poll_fn(|cx| {
                    std::pin::Pin::new(&mut client_wr).poll_write(cx, &[])
                })
            })
            .await
            .expect("control stream open timeout")
            .expect("control stream open");
            // The server accepts the client-opened control stream.
            let server_stream = tokio::time::timeout(TIMEOUT, inbound_rx.recv())
                .await
                .expect("inbound stream accept timeout")
                .expect("yamux inbound stream");
            let (server_rd, server_wr) = tokio::io::split(server_stream.compat());

            // The real reader task on the server-side read half.
            let (driver_tx, driver_rx) = mpsc::channel(32);
            let reader = spawn_control_reader(
                server_rd,
                driver_tx,
                cfg.max_frame_payload,
                shared.clone(),
                conn_id,
            );

            // The driver, constructed field-for-field like drive_control_v4.
            let (out_tx, out_rx) = mpsc::channel::<OpenRequest>(64);
            let streams = Arc::new(Semaphore::new(shared.limits.max_streams_per_client()));
            let ip_streams = Arc::new(IpStreamBudget::new(
                shared.limits.max_streams_per_ip_per_client(),
            ));
            let (visitor_shutdown, _) = watch::channel(false);
            let mut driver = ControlDriver {
                shared: shared.clone(),
                principal: principal(),
                peer: "test-peer".into(),
                conn_id,
                cfg: cfg.clone(),
                machine: machine::ServerMachine::new(cfg, Instant::now()),
                stream: ControlStream::Open {
                    w: server_wr,
                    reader,
                },
                pending: VecDeque::new(),
                registration: Registration::None,
                dest: ClientDest {
                    open: out_tx,
                    streams,
                    ip_streams,
                    visitor_shutdown: visitor_shutdown.clone(),
                },
                shutdown: Arc::new(Notify::new()),
                visitor_shutdown,
                unknown_logs: LogBudget::every_k(64),
                result_logs: LogBudget::first_then_suppress(8),
            };
            // #129: production arms the Hello deadline when the control
            // stream opens.
            driver.machine.arm_hello_deadline(Instant::now());

            Self {
                shared,
                driver,
                client_rd,
                client_wr,
                driver_rx,
                arb_rx,
                out_rx,
                tasks: vec![client_task, server_task],
            }
        }

        /// Feed one machine event through the driver (process + drain).
        async fn process(&mut self, ev: machine::ServerEvent) -> bool {
            self.driver.process(ev).await
        }

        /// Process every queued self-targeted feedback event, like the
        /// drive loop's pending drain. Returns false on teardown.
        async fn drain_pending(&mut self) -> bool {
            while let Some(ev) = self.driver.pending.pop_front() {
                if !self.driver.process(ev).await {
                    return false;
                }
            }
            true
        }

        /// Read and decode one frame the driver wrote to the control
        /// stream (header + protobuf message).
        async fn read_message(&mut self) -> (u8, u32, Message) {
            let mut hdr = [0u8; frame::HEADER_LEN];
            let _ = tokio::time::timeout(TIMEOUT, self.client_rd.read_exact(&mut hdr))
                .await
                .expect("frame header timeout")
                .expect("frame header read");
            let h = frame::decode_header(&hdr, frame::MAX_FRAME_PAYLOAD).expect("valid header");
            let mut payload = vec![0u8; h.payload_len as usize];
            let _ = tokio::time::timeout(TIMEOUT, self.client_rd.read_exact(&mut payload))
                .await
                .expect("frame payload timeout")
                .expect("frame payload read");
            let msg = proto::decode_message(h.msg_type, &payload)
                .expect("decodable payload")
                .expect("known message type");
            (h.msg_type, h.seq, msg)
        }

        /// Write one client frame to the control stream.
        async fn send_message(&mut self, msg: &Message, seq: u32) {
            let mut buf = Vec::new();
            frame::encode_frame(msg.type_id(), seq, &msg.encode(), &mut buf);
            self.client_wr.write_all(&buf).await.expect("write frame");
        }

        /// The next message from the real reader task.
        async fn next_reader_msg(&mut self) -> ReaderMsg {
            tokio::time::timeout(TIMEOUT, self.driver_rx.recv())
                .await
                .expect("reader message timeout")
                .expect("reader channel open")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            for t in &self.tasks {
                t.abort();
            }
            if let ControlStream::Open { reader, .. } = &self.driver.stream {
                reader.abort();
            }
        }
    }

    /// Registers `label` through the Hello flow (direct event feed) and
    /// consumes the resulting HelloAck frame. Returns the owner key.
    async fn register_hello(fx: &mut Fixture, label: &str) -> Arc<Owner> {
        assert!(
            fx.process(frame_event(msg_type::HELLO, 1, hello_payload(label)))
                .await,
            "hello process must not tear down"
        );
        assert!(fx.drain_pending().await, "hello decision must not close");
        let (t, seq, msg) = fx.read_message().await;
        assert_eq!((t, seq), (msg_type::HELLO_ACK, 1));
        match msg {
            Message::HelloAck(ack) => assert_eq!(ack.wait_hint_secs, 0),
            _ => panic!("expected HelloAck, got {msg:?}"),
        }
        owner(label)
    }

    #[test]
    fn registration_states_expose_owner_key_consistently() {
        // #243: the owner-key lifecycle encoded in ONE enum — every state
        // that saw a Hello knows its key (cleanup reports the death), and
        // only the claimed state exposes a generation.
        let o = owner("stack-a");
        let none = Registration::None;
        assert!(none.hello_owner().is_none());
        assert!(none.registered().is_none());

        let hello = Registration::HelloReceived { owner: o.clone() };
        assert_eq!(hello.hello_owner().map(|o| o.as_ref()), Some(o.as_ref()));
        assert!(
            hello.registered().is_none(),
            "a deferred contender is not registered"
        );

        let reg = Registration::Registered {
            owner: o.clone(),
            generation: 3,
        };
        assert_eq!(reg.hello_owner().map(|o| o.as_ref()), Some(o.as_ref()));
        let (ro, g) = reg.registered().expect("registered state exposes both");
        assert_eq!(ro.as_ref(), o.as_ref());
        assert_eq!(g, 3);
    }

    #[tokio::test]
    async fn drain_send_writes_a_wellformed_frame() {
        // A Ping (answered in every machine state) makes the machine emit
        // a Send; drain must write a well-formed frame to the real yamux
        // stream: correct type, seq and payload, decodable on the wire.
        let mut fx = Fixture::new().await;
        assert!(
            fx.process(frame_event(
                msg_type::PING,
                1,
                Liveness { nonce: 42 }.encode_to_vec()
            ))
            .await
        );
        let (t, seq, msg) = fx.read_message().await;
        assert_eq!((t, seq), (msg_type::PONG, 1));
        match msg {
            Message::Pong(l) => assert_eq!(l.nonce, 42),
            _ => panic!("expected Pong, got {msg:?}"),
        }
    }

    #[tokio::test]
    async fn drain_close_action_requests_teardown() {
        // A seq gap is a protocol error: the machine emits Close and
        // drain must report teardown (false) with the machine closed.
        let mut fx = Fixture::new().await;
        assert!(
            !fx.process(frame_event(
                msg_type::PING,
                99,
                Liveness { nonce: 1 }.encode_to_vec()
            ))
            .await,
            "seq mismatch must tear the connection down"
        );
        assert!(fx.driver.machine.is_closed());
        assert!(fx.driver.registration.registered().is_none());
    }

    #[tokio::test]
    async fn hello_with_invalid_label_gets_result_frame_then_close() {
        // #91 amendment: label validation moved post-upgrade into Hello.
        // The machine rejects with Result{LABEL_INVALID} correlated to the
        // Hello seq; drain writes the frame, then the Close action tears
        // down — and the domain path (on_hello) never runs.
        let mut fx = Fixture::new().await;
        assert!(
            !fx.process(frame_event(
                msg_type::HELLO,
                1,
                hello_payload("bad\r\nlabel")
            ))
            .await,
            "invalid label must close the connection"
        );
        let (t, seq, msg) = fx.read_message().await;
        assert_eq!((t, seq), (msg_type::RESULT, 1));
        match msg {
            Message::Result(r) => {
                assert_eq!(r.code, ErrorCode::LabelInvalid as i32);
                assert_eq!(r.in_reply_to, 1);
                assert_eq!(r.detail, "invalid client_id");
            }
            _ => panic!("expected Result, got {msg:?}"),
        }
        assert!(fx.driver.machine.is_closed());
        assert!(matches!(fx.driver.registration, Registration::None));
        assert!(fx.shared.conns.lock().await.is_empty());
    }

    #[tokio::test]
    async fn hello_for_new_owner_registers_and_acks() {
        // The full registration seam: Hello frame → machine HelloReceived
        // → driver on_hello claims the owner key in Shared (real arbiter
        // gate, real register_conn) → HelloDecision::Accept feedback →
        // machine HelloAck written to the wire.
        let mut fx = Fixture::new().await;
        let o = register_hello(&mut fx, "stack-a").await;

        // Domain state: the owner key is claimed by THIS connection.
        {
            let conns = fx.shared.conns.lock().await;
            let entry = conns.get(&o).expect("owner registered in conns");
            assert_eq!(entry.conn_id, fx.driver.conn_id);
            assert_eq!(entry.generation, 1);
        }
        {
            let gens = fx.shared.generations.lock().await;
            assert_eq!(gens.get(&o), Some(&1));
        }
        match &fx.driver.registration {
            Registration::Registered {
                owner: ro,
                generation,
            } => {
                assert_eq!(ro.as_ref(), o.as_ref());
                assert_eq!(*generation, 1);
            }
            _ => panic!("driver must be in the Registered state"),
        }
    }

    #[tokio::test]
    async fn duplicate_hello_defers_with_wait_hint_and_probes_incumbent() {
        // A Hello for an owner key a live connection holds goes to
        // probe-first arbitration (#91 §5): the driver stays unregistered
        // (HelloReceived), the machine gets a Wait decision, the incumbent
        // receives the probe, and the wire HelloAck carries the hint.
        let mut fx = Fixture::new().await;
        let o = owner("stack-a");
        let incumbent_id = 999;
        let (inc_tx, mut inc_rx) = mpsc::unbounded_channel();
        fx.shared.arbiter.register_conn(incumbent_id, inc_tx).await;
        {
            let mut conns = fx.shared.conns.lock().await;
            let mut gens = fx.shared.generations.lock().await;
            crate::register::register_conn(
                &mut conns,
                &mut gens,
                &o,
                incumbent_id,
                ConnHandle {
                    shutdown: Arc::new(Notify::new()),
                },
            );
        }

        assert!(
            fx.process(frame_event(msg_type::HELLO, 1, hello_payload("stack-a")))
                .await
        );

        // Deferred contender: key known, not claimed; incumbent keeps conns.
        assert!(matches!(
            fx.driver.registration,
            Registration::HelloReceived { .. }
        ));
        assert_eq!(
            fx.shared
                .conns
                .lock()
                .await
                .get(&o)
                .expect("incumbent still holds the key")
                .conn_id,
            incumbent_id
        );
        // The Wait decision is queued for the machine (#181: hint = 4×
        // the 15 s liveness timeout).
        assert!(matches!(
            fx.driver.pending.front(),
            Some(machine::ServerEvent::HelloDecision {
                seq: 1,
                decision: machine::HelloDecision::Wait { hint_secs: 60 }
            })
        ));
        // The probe was routed to the incumbent's arbitration channel,
        // with the top-bit nonce (#181).
        let nonce = match inc_rx.try_recv().expect("probe routed to incumbent") {
            ArbMsg::Event(machine::ServerEvent::Probe { nonce }) => nonce,
            _ => panic!("expected Probe on the incumbent channel"),
        };
        assert_eq!(nonce >> 63, 1, "arbitration probe nonce has the top bit");

        // The machine answers HelloAck carrying the wait hint.
        assert!(fx.drain_pending().await);
        let (t, seq, msg) = fx.read_message().await;
        assert_eq!((t, seq), (msg_type::HELLO_ACK, 1));
        match msg {
            Message::HelloAck(ack) => assert_eq!(ack.wait_hint_secs, 60),
            _ => panic!("expected HelloAck, got {msg:?}"),
        }
    }

    #[tokio::test]
    async fn arbitration_loss_supersedes_deferred_contender() {
        // The deferred flow resolves against the contender: the incumbent
        // proves liveness, the arbitrator routes Superseded into THIS
        // driver's registered arbitration channel, and the driver writes
        // Result{SUPERSEDED} correlated to the Hello seq before teardown.
        let mut fx = Fixture::new().await;
        let o = owner("stack-a");
        let incumbent_id = 999;
        let (inc_tx, mut inc_rx) = mpsc::unbounded_channel();
        fx.shared.arbiter.register_conn(incumbent_id, inc_tx).await;
        {
            let mut conns = fx.shared.conns.lock().await;
            let mut gens = fx.shared.generations.lock().await;
            crate::register::register_conn(
                &mut conns,
                &mut gens,
                &o,
                incumbent_id,
                ConnHandle {
                    shutdown: Arc::new(Notify::new()),
                },
            );
        }
        assert!(
            fx.process(frame_event(msg_type::HELLO, 1, hello_payload("stack-a")))
                .await
        );
        let nonce = match inc_rx.try_recv().expect("probe routed to incumbent") {
            ArbMsg::Event(machine::ServerEvent::Probe { nonce }) => nonce,
            _ => panic!("expected Probe on the incumbent channel"),
        };
        assert!(fx.drain_pending().await); // HelloAck(wait hint)
        let (t, _, _) = fx.read_message().await;
        assert_eq!(t, msg_type::HELLO_ACK);

        // The incumbent proves liveness (playing its driver's drain):
        // probe write starts, then a timely Pong resolves the arbitration.
        let t0 = Instant::now();
        let key = o.key();
        let _ = fx
            .shared
            .arbiter
            .handle(
                AskEvent::ProbeSending {
                    key: key.clone(),
                    conn: incumbent_id,
                    nonce,
                    now: t0,
                },
                incumbent_id,
            )
            .await;
        fx.shared
            .arbiter
            .tell(TellEvent::ProbeSent {
                key: key.clone(),
                conn: incumbent_id,
                nonce,
                now: t0,
            })
            .await;
        let reply = fx
            .shared
            .arbiter
            .handle(
                AskEvent::Pong {
                    key: key.clone(),
                    conn: incumbent_id,
                    nonce,
                    now: t0,
                },
                incumbent_id,
            )
            .await;
        assert!(reply.is_empty(), "SupersedeContender targets the contender");

        // The resolution arrives on THIS driver's registered channel.
        let msg = tokio::time::timeout(TIMEOUT, fx.arb_rx.recv())
            .await
            .expect("arbitration message timeout")
            .expect("arbitration channel open");
        assert!(
            fx.driver.on_arb_msg(msg).await.is_none(),
            "an Event never requests teardown directly"
        );
        assert!(matches!(
            fx.driver.pending.front(),
            Some(machine::ServerEvent::ArbitrationResolved {
                outcome: machine::ArbitrationOutcome::Superseded
            })
        ));

        // The machine emits Result{SUPERSEDED} + Close; drain writes the
        // frame, then reports teardown.
        assert!(!fx.drain_pending().await, "superseded must tear down");
        let (t, seq, msg) = fx.read_message().await;
        assert_eq!((t, seq), (msg_type::RESULT, 2));
        match msg {
            Message::Result(r) => {
                assert_eq!(r.code, ErrorCode::Superseded as i32);
                assert_eq!(r.in_reply_to, 1, "correlated to the Hello seq");
            }
            _ => panic!("expected Result, got {msg:?}"),
        }
        assert!(fx.driver.machine.is_closed());
        // The incumbent keeps the key; the contender never registered.
        assert_eq!(
            fx.shared
                .conns
                .lock()
                .await
                .get(&o)
                .expect("incumbent keeps the key")
                .conn_id,
            incumbent_id
        );
        assert!(fx.driver.registration.registered().is_none());
        assert!(!fx.shared.arbiter.in_progress(&key).await);
    }

    #[tokio::test]
    async fn snapshot_from_registered_owner_applies_routes_and_acks() {
        // The snapshot seam: a RouteSnapshot from the registered owner is
        // validated against the principal's grants + listener table,
        // applied WYSIWYG to Shared.routes, and acked on the wire with
        // the accepted/rejected split.
        let mut fx = Fixture::new().await;
        let o = register_hello(&mut fx, "stack-a").await;

        let good = route_key("a.example.com", 443); // granted host, sni port
        let bad = route_key("evil.other.com", 443); // not in *.example.com
        let snap = proto::RouteSnapshot {
            routes: vec![proto::Route::from_key(&good), proto::Route::from_key(&bad)],
        };
        assert!(
            fx.process(frame_event(
                msg_type::ROUTE_SNAPSHOT,
                2,
                snap.encode_to_vec()
            ))
            .await
        );

        // Applied to the shared routing table under this owner, pointing
        // at this driver's ClientDest; the rejected key is absent and the
        // preseeded control route is untouched.
        let dest_open = {
            let routes = fx.shared.routes.lock().await;
            let entry = routes.get(&good).expect("accepted route applied");
            assert_eq!(entry.owner.as_deref(), Some(o.as_ref()));
            let Dest::Client(d) = &entry.dest else {
                panic!("expected a client destination")
            };
            assert!(!routes.contains_key(&bad), "rejected route not applied");
            let control = routes
                .get(&route_key("control.example.com", 443))
                .expect("control route still preseeded");
            assert!(control.owner.is_none());
            d.open.clone()
        };
        // The applied route's destination is THIS driver's open channel.
        let (req_tx, req_rx) = oneshot::channel();
        dest_open.send(req_tx).await.expect("dest channel live");
        drop(fx.out_rx.recv().await.expect("open request routed"));
        assert!(req_rx.await.is_err(), "dropped unanswered");

        // The decision is queued; the machine acks it on the wire.
        assert!(matches!(
            fx.driver.pending.front(),
            Some(machine::ServerEvent::SnapshotDecision { seq: 2, .. })
        ));
        assert!(fx.drain_pending().await);
        let (t, seq, msg) = fx.read_message().await;
        assert_eq!((t, seq), (msg_type::SNAPSHOT_ACK, 2));
        match msg {
            Message::SnapshotAck(ack) => {
                assert_eq!(ack.accepted.len(), 1);
                let id = ack.accepted[0].identity.as_ref().expect("identity echoed");
                assert_eq!(id.listen_match, "a.example.com");
                assert_eq!(id.listen_port, 443);
                assert_eq!(ack.rejected.len(), 1);
                assert_eq!(ack.rejected[0].code, ErrorCode::GrantMissing as i32);
                assert_eq!(ack.rejected[0].detail, "not_authorized");
            }
            _ => panic!("expected SnapshotAck, got {msg:?}"),
        }
    }

    #[tokio::test]
    async fn snapshot_from_purged_connection_is_inert() {
        // #91 §5 stale-update guard through the driver: after the owner
        // key was purged and re-claimed by another connection, this
        // driver's late snapshot is dropped (SnapshotDropped) — no routes
        // applied, no ack written (the next frame on the wire is the Pong
        // answering a fresh Ping, proving nothing was written for the
        // dropped snapshot).
        let mut fx = Fixture::new().await;
        let o = register_hello(&mut fx, "stack-a").await;

        // Simulate the arbitration purge + re-registration by another
        // connection (lock order conns → routes → generations).
        let purged = {
            let mut conns = fx.shared.conns.lock().await;
            let mut routes = fx.shared.routes.lock().await;
            let mut gens = fx.shared.generations.lock().await;
            let purged =
                crate::register::purge_conn(&mut conns, &mut routes, &o, fx.driver.conn_id);
            crate::register::register_conn(
                &mut conns,
                &mut gens,
                &o,
                4242,
                ConnHandle {
                    shutdown: Arc::new(Notify::new()),
                },
            );
            purged
        };
        assert!(purged.is_some(), "the incumbent entry was purged");

        let good = route_key("a.example.com", 443);
        let snap = proto::RouteSnapshot {
            routes: vec![proto::Route::from_key(&good)],
        };
        assert!(
            fx.process(frame_event(
                msg_type::ROUTE_SNAPSHOT,
                2,
                snap.encode_to_vec()
            ))
            .await
        );
        assert!(matches!(
            fx.driver.pending.front(),
            Some(machine::ServerEvent::SnapshotDropped { seq: 2 })
        ));
        assert!(
            !fx.shared.routes.lock().await.contains_key(&good),
            "stale snapshot applied nothing"
        );
        assert!(fx.drain_pending().await, "SnapshotDropped emits no actions");

        // Nothing was written for the dropped snapshot: the next frame on
        // the wire is the Pong answering this Ping (fed directly, like
        // the snapshot above — a wrongly written SnapshotAck would have
        // been flushed before it).
        assert!(
            fx.process(frame_event(
                msg_type::PING,
                3,
                Liveness { nonce: 7 }.encode_to_vec()
            ))
            .await
        );
        let (t, _, msg) = fx.read_message().await;
        assert_eq!(t, msg_type::PONG);
        match msg {
            Message::Pong(l) => assert_eq!(l.nonce, 7),
            _ => panic!("expected Pong, got {msg:?}"),
        }
    }

    #[tokio::test]
    async fn snapshot_before_registration_is_dropped_defensively() {
        // The machine only emits SnapshotReceived after HelloAccept, but
        // the adapter rejects uniformly anyway (#231): an unregistered
        // driver drops the snapshot and its correlation entry.
        let mut fx = Fixture::new().await;
        let good = route_key("a.example.com", 443);
        fx.driver.on_snapshot(7, vec![good.clone()], vec![]).await;
        assert!(matches!(
            fx.driver.pending.front(),
            Some(machine::ServerEvent::SnapshotDropped { seq: 7 })
        ));
        assert!(!fx.shared.routes.lock().await.contains_key(&good));
    }

    #[tokio::test]
    async fn reader_task_turns_wire_bytes_into_driver_events() {
        // The full adapter loop over the real transport: client bytes →
        // yamux → the real reader task → ReaderMsg::Event → driver
        // process → domain registration → machine → drain → wire bytes.
        let mut fx = Fixture::new().await;
        fx.send_message(
            &Message::Hello(proto::Hello {
                capabilities: 0,
                client_id: "stack-a".into(),
            }),
            1,
        )
        .await;

        let ev = match fx.next_reader_msg().await {
            ReaderMsg::Event(ev) => ev,
            _ => panic!("expected a frame event from the reader"),
        };
        match &ev {
            machine::ServerEvent::Frame {
                msg_type: t,
                seq,
                payload,
                ..
            } => {
                assert_eq!(*t, msg_type::HELLO);
                assert_eq!(*seq, 1);
                let hello = proto::Hello::decode(&payload[..]).expect("hello payload decodes");
                assert_eq!(hello.client_id, "stack-a");
            }
            _ => panic!("expected a Frame event"),
        }

        assert!(fx.process(ev).await);
        assert!(fx.drain_pending().await);
        let (t, seq, msg) = fx.read_message().await;
        assert_eq!((t, seq), (msg_type::HELLO_ACK, 1));
        match msg {
            Message::HelloAck(ack) => assert_eq!(ack.wait_hint_secs, 0),
            _ => panic!("expected HelloAck, got {msg:?}"),
        }
        assert!(
            fx.shared.conns.lock().await.contains_key(&owner("stack-a")),
            "the wire Hello registered the owner"
        );
    }

    #[tokio::test]
    async fn frame_sink_maps_reader_outcomes_to_driver_messages() {
        // #243: the reader sink maps each outcome to exactly one channel
        // message type — a frame becomes Event(Frame) with the read
        // timestamp, EOF and protocol errors their own variants, and a
        // gone receiver stops the reader (on_frame false, #105).
        let shared = test_shared();
        let (tx, mut rx) = mpsc::channel(8);
        let mut sink = ServerFrameSink {
            tx,
            shared,
            conn_id: 77,
        };
        let at = Instant::now();
        assert!(
            sink.on_frame(channel::InboundFrame {
                msg_type: msg_type::HELLO,
                seq: 3,
                payload: b"abc".to_vec(),
                at,
            })
            .await
        );
        match rx.recv().await.expect("event delivered") {
            ReaderMsg::Event(machine::ServerEvent::Frame {
                now,
                msg_type: t,
                seq,
                payload,
            }) => {
                assert_eq!(now, at, "the read timestamp is carried through");
                assert_eq!(t, msg_type::HELLO);
                assert_eq!(seq, 3);
                assert_eq!(payload, b"abc");
            }
            _ => panic!("expected a Frame event"),
        }
        sink.on_eof().await;
        assert!(matches!(
            rx.recv().await.expect("eof delivered"),
            ReaderMsg::ControlStreamEof
        ));
        sink.on_protocol_error("bad frame".to_string()).await;
        match rx.recv().await.expect("error delivered") {
            ReaderMsg::ProtocolError(e) => assert_eq!(e, "bad frame"),
            _ => panic!("expected a protocol error message"),
        }
        // A gone receiver stops the reader task (#105 backpressure).
        drop(rx);
        assert!(
            !sink
                .on_frame(channel::InboundFrame {
                    msg_type: msg_type::PING,
                    seq: 4,
                    payload: Vec::new(),
                    at,
                })
                .await
        );
    }

    #[tokio::test]
    async fn read_hook_stamps_pong_arrival_at_the_arbiter() {
        // #163 through the real sink: on_read_hook decodes a Pong payload
        // and records its ARRIVAL at the arbiter at read time — so a Pong
        // that arrived before the deadline wins even when the
        // driver-processed Pong event is handled long after it.
        let shared = test_shared();
        let arbiter = shared.arbiter.clone();
        let key = OwnerKey {
            principal: "p1".into(),
            client_id: "stack-a".into(),
        };
        let (inc_tx, mut inc_rx) = mpsc::unbounded_channel();
        arbiter.register_conn(1, inc_tx).await;
        let (con_tx, mut con_rx) = mpsc::unbounded_channel();
        arbiter.register_conn(2, con_tx).await;

        let t0 = Instant::now();
        let reply = arbiter
            .handle(
                AskEvent::DuplicateHello {
                    key: key.clone(),
                    incumbent: 1,
                    contender: 2,
                    hello_seq: 1,
                    now: t0,
                },
                2,
            )
            .await;
        assert_eq!(reply.len(), 1, "WaitHint to the caller");
        let nonce = match inc_rx.try_recv().expect("probe routed") {
            ArbMsg::Event(machine::ServerEvent::Probe { nonce }) => nonce,
            _ => panic!("expected Probe on the incumbent channel"),
        };
        // Probe transmission starts now (playing the incumbent's drain).
        let _ = arbiter
            .handle(
                AskEvent::ProbeSending {
                    key: key.clone(),
                    conn: 1,
                    nonce,
                    now: t0,
                },
                1,
            )
            .await;
        arbiter
            .tell(TellEvent::ProbeSent {
                key: key.clone(),
                conn: 1,
                nonce,
                now: t0,
            })
            .await;

        // The reader's read-time hook records the Pong arrival (#163);
        // #256: the timestamp is the reader's read-completion stamp —
        // t0 here, a timely arrival within the probe deadline.
        let (tx, _rx) = mpsc::channel(8);
        let mut sink = ServerFrameSink {
            tx,
            shared,
            conn_id: 1,
        };
        sink.on_read_hook(msg_type::PONG, &Liveness { nonce }.encode_to_vec(), t0)
            .await;

        // The driver-processed Pong is handled far past the deadline; the
        // arrival record must still win.
        let reply = arbiter
            .handle(
                AskEvent::Pong {
                    key: key.clone(),
                    conn: 1,
                    nonce,
                    now: t0 + Duration::from_secs(100),
                },
                1,
            )
            .await;
        assert!(reply.is_empty(), "SupersedeContender targets the contender");
        let msg = con_rx.try_recv().expect("superseded routed to contender");
        assert!(matches!(
            msg,
            ArbMsg::Event(machine::ServerEvent::ArbitrationResolved {
                outcome: machine::ArbitrationOutcome::Superseded
            })
        ));
        assert!(!arbiter.in_progress(&key).await);
    }
}
