//! The control driver's domain state: the teardown vocabulary, the
//! registration lifecycle, the control-stream state and the sans-I/O
//! machine adapter (drain, Hello, snapshot, claim, arbitration
//! feedback). The select loop and teardown live in [`super::run`], the
//! bounded stream-open queue in [`super::outbound`].

use jumar_common::logging::{info, sanitize_log_field, warn, LogBudget, LogDecision};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, Notify};

use crate::arbitration::{AskEvent, ConnId, TellEvent};
use crate::state::{ArbMsg, ClientDest, ConnHandle, Owner, Principal, ReaderMsg, Shared};
use jumar_common::control::proto::{ErrorCode, Message};
use jumar_common::control::{channel, machine, Teardown};
use jumar_common::{format_edge, RouteKey};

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
pub(super) enum Registration {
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

/// Control-stream state (#243): "stream open" was encoded three times —
/// the `control_w` Option, the reader-handle Option and the select!
/// guards — so invalid combinations were representable.
pub(super) enum ControlStream {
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
pub(super) struct ControlDriver {
    pub(super) shared: Arc<Shared>,
    pub(super) principal: Principal,
    pub(super) peer: String,
    pub(super) conn_id: ConnId,
    pub(super) cfg: machine::Config,
    pub(super) machine: machine::ServerMachine,
    /// Control-stream state (#243).
    pub(super) stream: ControlStream,
    /// Self-targeted feedback events (domain decisions, arbitration
    /// resolutions) — processed at the top of the driver loop.
    pub(super) pending: VecDeque<machine::ServerEvent>,
    /// Registration state (#243): one enum instead of the
    /// owner/hello_owner/generation field combination.
    pub(super) registration: Registration,
    pub(super) dest: ClientDest,
    pub(super) shutdown: Arc<Notify>,
    /// #91 amendment §12: unknown message types are logged first, then
    /// every 64th with the running total.
    pub(super) unknown_logs: LogBudget,
    /// #115: per-connection cap on logged peer-controlled Result details
    /// (flooding protection — see the ResultReceived arm).
    pub(super) result_logs: LogBudget,
}

impl ControlDriver {
    /// Feed one event to the machine and drain the resulting actions.
    /// Returns false when the connection must be torn down.
    pub(super) async fn process(&mut self, event: machine::ServerEvent) -> bool {
        let actions = self.machine.handle(event);
        self.drain(actions).await
    }

    /// Drain machine actions: write sends, apply domain actions, push
    /// self-targeted feedback into `pending`, report closes.
    pub(super) async fn drain(&mut self, actions: Vec<machine::ServerAction>) -> bool {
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
    pub(super) async fn on_hello(&mut self, seq: u32, client_id: String) {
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
    pub(super) async fn claim_after_arbitration_win(&mut self, incumbent: ConnId) -> bool {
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
    pub(super) async fn on_snapshot(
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
    pub(super) async fn on_arb_msg(&mut self, msg: ArbMsg) -> Option<ServerTeardown> {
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
