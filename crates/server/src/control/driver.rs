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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Notify, Semaphore};

use crate::state::{
    ArbMsg, ClientDest, ConnHandle, OpenRequest, Owner, Principal, ReaderMsg, Shared,
};
use jumar_common::control::arbitration::{AskEvent, ConnId, TellEvent};
use jumar_common::control::proto::{msg_type, ErrorCode, Liveness, Message};
use jumar_common::control::{frame, machine, Teardown};
use jumar_common::prefixed::PrefixedStream;
use jumar_common::{format_edge, RouteKey};
use prost::Message as _;
use tokio_util::compat::FuturesAsyncReadCompatExt;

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
    /// The client has not opened its control stream yet.
    Awaiting,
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
    machine: machine::Machine,
    /// Control-stream state (#243).
    stream: ControlStream,
    /// Self-targeted feedback events (domain decisions, arbitration
    /// resolutions) — processed at the top of the driver loop.
    pending: VecDeque<machine::Event>,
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
    async fn process(&mut self, event: machine::Event) -> bool {
        let actions = self.machine.handle(event);
        self.drain(actions).await
    }

    /// Drain machine actions: write sends, apply domain actions, push
    /// self-targeted feedback into `pending`, report closes.
    async fn drain(&mut self, actions: Vec<machine::Action>) -> bool {
        for action in actions {
            match action {
                machine::Action::Send { seq, msg } => {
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
                    let mut buf = Vec::with_capacity(frame::HEADER_LEN + payload.len());
                    frame::encode_frame(msg.type_id(), seq, &payload, &mut buf);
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
                    // #106: a peer that stops reading exhausts the yamux
                    // send window; poll_write then pends on a waker that
                    // only the connection poll — this same task — can
                    // fire: a permanent deadlock that also stops liveness
                    // ticks and strands the semaphore permit. Bound the
                    // stall by a full liveness timeout, then tear down.
                    match tokio::time::timeout(self.cfg.liveness_timeout, w.write_all(&buf)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            warn!("control {}: control stream write failed: {e}", self.peer);
                            return false;
                        }
                        Err(_) => {
                            warn!(
                                "control {}: control stream write stalled for {:?} (peer not reading) — closing (#106)",
                                self.peer,
                                self.cfg.liveness_timeout
                            );
                            return false;
                        }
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
                        self.pending.push_back(machine::Event::ProbeSent { nonce });
                    }
                }
                machine::Action::Close(reason) => {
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
                machine::Action::HelloReceived {
                    seq,
                    client_id,
                    capabilities: _,
                } => {
                    self.on_hello(seq, client_id).await;
                    if self.machine.is_closed() {
                        return false;
                    }
                }
                machine::Action::SnapshotReceived {
                    seq,
                    routes,
                    malformed,
                } => {
                    self.on_snapshot(seq, routes, malformed).await;
                    if self.machine.is_closed() {
                        return false;
                    }
                }
                machine::Action::PongMatched { nonce, at } => {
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
                machine::Action::ResultReceived {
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
                machine::Action::UnknownTypeSkipped { msg_type, seq, len } => {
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
                // Client-only actions — unreachable on a server machine.
                machine::Action::ReadyForSnapshot | machine::Action::SnapshotApplied { .. } => {
                    warn!("control {}: unexpected client-side action", self.peer);
                    return false;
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
            self.pending.push_back(machine::Event::HelloDecision {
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
        self.pending.push_back(machine::Event::HelloDecision {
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
                .push_back(machine::Event::SnapshotDropped { seq });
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
                .push_back(machine::Event::SnapshotDropped { seq });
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
        self.pending.push_back(machine::Event::SnapshotDecision {
            seq,
            accepted,
            rejected,
        });
    }

    /// Process one arbitration-channel message — from the actor's
    /// registry routing (arb_rx) or a handle() reply (self-targeted
    /// parts, #177 step 4 / D5). Returns Some(reason) when the
    /// connection must be torn down.
    async fn on_arb_msg(&mut self, msg: ArbMsg) -> Option<Teardown> {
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
                    return Some(Teardown::ArbitrationClaimFailed);
                }
                self.pending.push_back(machine::Event::ArbitrationResolved {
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
fn spawn_control_reader(
    mut rd: tokio::io::ReadHalf<tokio_util::compat::Compat<yamux::Stream>>,
    tx: mpsc::Sender<ReaderMsg>,
    max_frame_payload: u32,
    // #163: the reader records Pong arrivals at the arbitrator at READ
    // time, so a timely Pong cannot lose to a cross-driver tick while
    // still queued in the incumbent's driver channel.
    shared: Arc<Shared>,
    conn_id: ConnId,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // #148/#153: one token bucket over ALL incoming control-channel
        // frames (flat cost 1, burst 64, refill 10/s) — a flooding peer
        // is closed as a protocol error instead of starving the driver's
        // tick/out_rx branches or driving unthrottled snapshot work.
        let mut rate = frame::FrameRateLimit::new();
        loop {
            let mut hdr = [0u8; frame::HEADER_LEN];
            if rd.read_exact(&mut hdr).await.is_err() {
                let _ = tx.send(ReaderMsg::ControlStreamEof).await;
                return;
            }
            let h = match frame::decode_header(&hdr, max_frame_payload) {
                Ok(h) => h,
                Err(e) => {
                    let _ = tx.send(ReaderMsg::ProtocolError(e.to_string())).await;
                    return;
                }
            };
            if !rate.charge() {
                let _ = tx
                    .send(ReaderMsg::ProtocolError(
                        "control frame rate limit exceeded (#148/#153)".to_string(),
                    ))
                    .await;
                return;
            }
            let mut payload = vec![0u8; h.payload_len as usize];
            if rd.read_exact(&mut payload).await.is_err() {
                let _ = tx.send(ReaderMsg::ControlStreamEof).await;
                return;
            }
            // #163: record Pong arrivals at the arbitrator at read time
            // (before the frame queues in the driver channel). Decode
            // failure → skip the record; the machine still validates the
            // frame and protocol-errors on malformed payloads.
            // #177 step 2: fire-and-forget `tell` — no round-trip await
            // on the read path; the arrival timestamp is stamped here and
            // mailbox FIFO orders this record before the driver-processed
            // Pong that depends on it (#163/#180).
            if h.msg_type == msg_type::PONG {
                if let Ok(l) = Liveness::decode(payload.as_slice()) {
                    let at = Instant::now();
                    shared
                        .arbiter
                        .tell(TellEvent::PongArrived {
                            conn: conn_id,
                            nonce: l.nonce,
                            at,
                        })
                        .await;
                }
            }
            // #105: bounded channel — a flooding peer backs up here (TCP
            // backpressure) instead of growing the queue without bound.
            if tx
                .send(ReaderMsg::Event(machine::Event::Frame {
                    now: Instant::now(),
                    msg_type: h.msg_type,
                    seq: h.seq,
                    payload,
                }))
                .await
                .is_err()
            {
                return;
            }
        }
    })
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
        machine: machine::Machine::new_server(cfg.clone(), Instant::now()),
        stream: ControlStream::Awaiting,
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

    let reason: Teardown = 'drive: loop {
        // Process self-targeted feedback first.
        while let Some(ev) = driver.pending.pop_front() {
            // #110: an ArbitrationResolved::Accept event only enters
            // pending AFTER the winner's purge+claim succeeded (arb_rx
            // arm), so the claim-before-HelloAck invariant holds here.
            if !driver.process(ev).await {
                break 'drive Teardown::MachineClosed;
            }
        }
        tokio::select! {
            biased;
            _ = driver.shutdown.notified() => {
                break 'drive Teardown::PurgedByArbitration;
            }
            _ = &mut control_deadline, if matches!(driver.stream, ControlStream::Awaiting) => {
                break 'drive Teardown::ControlStreamTimeout;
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
                    None => break 'drive Teardown::ArbitrationChannelClosed,
                }
            }
            msg = driver_rx.recv() => {
                match msg {
                    Some(ReaderMsg::Event(ev)) => driver.pending.push_back(ev),
                    Some(ReaderMsg::ControlStreamEof) => {
                        break 'drive Teardown::ControlStreamClosed;
                    }
                    Some(ReaderMsg::ProtocolError(e)) => {
                        warn!("control {peer}: frame error: {e}");
                        break 'drive Teardown::FrameError(e.to_string());
                    }
                    None => break 'drive Teardown::DriverChannelClosed,
                }
            }
            _ = tick.tick(), if matches!(driver.stream, ControlStream::Open { .. }) => {
                // #177 step 4 (D3): the machine tick stays per-driver;
                // the ARBITRATION clock moved into the arbiter actor
                // (500 ms interval, MissedTickBehavior::Skip) — drivers
                // no longer send ArbEvent::Tick.
                let now = Instant::now();
                driver.pending.push_back(machine::Event::Tick { now });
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
                    None => break 'drive Teardown::EdgeChannelClosed,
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
                            break 'drive Teardown::SecondClientStream;
                        }
                        let (rd, wr) = tokio::io::split(stream.compat());
                        // #129: the Hello deadline starts when the control
                        // stream opens — until then the client may still
                        // be setting up, and the accept-time deadline
                        // covered that phase.
                        driver.machine.arm_hello_deadline(Instant::now());
                        driver.stream = ControlStream::Open {
                            w: wr,
                            reader: spawn_control_reader(
                                rd,
                                driver_tx.clone(),
                                cfg.max_frame_payload,
                                shared.clone(),
                                conn_id,
                            ),
                        };
                        info!("control {peer}: control stream open (conn {conn_id})");
                    }
                    Some(Err(e)) => break 'drive Teardown::ConnectionError(e.to_string()),
                    None => break 'drive Teardown::ConnectionClosedByPeer,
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
