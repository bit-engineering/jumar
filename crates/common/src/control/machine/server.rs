//! The server-role protocol machine: the Hello choreography with
//! the adapter's domain decisions, snapshot validation correlation, the
//! deferred/arbitration flow and the probe mechanics. Sans-I/O like the
//! client machine: `handle(Event) -> Vec<Action>`, all times arrive with
//! events, no I/O, no clock reads.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

use crate::control::frame;
use crate::control::proto::{
    self, ErrorCode, HelloAck, Liveness, Message, Rejected, ResultMsg, Route, SnapshotAck,
};
use crate::{is_valid_client_label, RouteKey};

use super::core::{postdates, ChannelCore, PingMatch, Prelude};
use super::{CloseReason, Config, CoreAction, RejectedRoute};

/// The server adapter's decision for a received Hello.
#[derive(Clone, Debug, PartialEq)]
pub enum HelloDecision {
    /// Registered: answer HelloAck{wait_hint_secs: 0}.
    Accept,
    /// Duplicate owner key, arbitration running: answer HelloAck with the
    /// hint; the connection is deferred (unregistered) until resolved.
    Wait { hint_secs: u32 },
    /// Answer Result{code} correlated to the Hello's seq, then close.
    Reject { code: ErrorCode, detail: String },
}

/// How an arbitration resolved for this (deferred) connection.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ArbitrationOutcome {
    /// Incumbent lost: final HelloAck{wait_hint_secs: 0}, snapshot may flow.
    Accept,
    /// Incumbent proved live: Result{SUPERSEDED}, then close.
    Superseded,
}

/// Server-role events: the events the server adapter can send.
#[derive(Clone, Debug)]
pub enum ServerEvent {
    /// One complete frame arrived (header already validated by the adapter
    /// against `Config::max_frame_payload`). `now` is the adapter's clock.
    Frame {
        now: Instant,
        msg_type: u8,
        seq: u32,
        payload: Vec<u8>,
    },
    /// Adapter timer tick — drives the ping schedule, the liveness deadline
    /// and the Hello deadline. `pong_arrivals` is the read-time Pong
    /// arrival snapshot the adapter attaches: the machine reconciles
    /// queued-but-timely Pongs itself and never has its tick logic
    /// dropped adapter-side.
    Tick {
        now: Instant,
        pong_arrivals: HashMap<u64, Instant>,
    },
    /// Adapter feedback: the write of the frame with this seq completed
    /// at `at` (write-completion time). Queued immediately after the
    /// write, before any frame read afterwards is processed. Arms the
    /// liveness deadline of the matching ordinary ping (probe pings
    /// are confirmed through ProbeSent instead).
    Sent { seq: u32, at: Instant },
    /// Server adapter: decision for a received Hello. `at` is the
    /// DECISION time (registration completion for adapter-direct
    /// decisions, arbiter handling time for routed ones) — the machine
    /// checks it against the carried pre-auth deadline before applying
    /// anything, mirroring the Hello-arrival check.
    HelloDecision {
        seq: u32,
        at: Instant,
        decision: HelloDecision,
    },
    /// Server adapter: validated + applied snapshot result.
    SnapshotDecision {
        seq: u32,
        accepted: Vec<RouteKey>,
        rejected: Vec<RejectedRoute>,
    },
    /// Server adapter: a received snapshot was deliberately dropped without
    /// a decision (stale update, defensive pre-registration path) — remove
    /// its correlation entry.
    SnapshotDropped { seq: u32 },
    /// Server adapter: arbitration resolved for this deferred connection.
    ArbitrationResolved { outcome: ArbitrationOutcome },
    /// Server adapter: arbitration asks this connection to prove liveness
    /// with this exact nonce (top bit set by the arbitrator). No timestamp
    /// is attached: queueing time is not transmission time.
    Probe { nonce: u64 },
    /// Server adapter: the probe Ping was written successfully at `at`
    /// (write-completion time). The arbitrator arms its response
    /// window; the machine enables Pong correlation for this nonce and
    /// validates postdating against `at` (the same rule as ordinary
    /// pings).
    ProbeSent { nonce: u64, at: Instant },
    /// Server adapter: the arbitration aborted or its queue timeout fired.
    /// Retire this nonce and remove its pending/sent matching state so a
    /// stale event cannot recreate it.
    ProbeAborted { nonce: u64 },
}

/// Server-role actions: no client-only variants, so the server
/// adapter needs no unreachable arms.
#[derive(Clone, Debug, PartialEq)]
pub enum ServerAction {
    /// Write this message as one frame with the given seq.
    Send { seq: u32, msg: Message },
    /// Tear the connection down; the adapter logs the reason.
    Close(CloseReason),
    /// Hello arrived — the adapter must decide (feeds
    /// `ServerEvent::HelloDecision`).
    HelloReceived {
        seq: u32,
        client_id: String,
        capabilities: u64,
    },
    /// RouteSnapshot arrived — the adapter must validate + apply (feeds
    /// `ServerEvent::SnapshotDecision`). `malformed` carries identity-level
    /// rejections already determined here (unknown content, bad port).
    SnapshotReceived {
        seq: u32,
        routes: Vec<RouteKey>,
        malformed: Vec<RejectedRoute>,
    },
    /// A Result arrived. `code` is the raw wire value.
    ResultReceived {
        code: i32,
        detail: String,
        in_reply_to: u32,
    },
    /// A Pong matched an outstanding ping or probe — liveness proof (the
    /// server adapter routes it to the arbitrator). `at` is the
    /// FRAME-ARRIVAL time carried from the reader, not the processing
    /// time — under queue backlog the two differ, and the arbitrator
    /// must compare arrival against the deadline.
    PongMatched { nonce: u64, at: Instant },
    /// Unknown message type skipped via its length prefix (counted/logged
    /// by the adapter).
    UnknownTypeSkipped { msg_type: u8, seq: u32, len: usize },
}

impl From<CoreAction> for ServerAction {
    fn from(a: CoreAction) -> Self {
        match a {
            CoreAction::Send { seq, msg } => Self::Send { seq, msg },
            CoreAction::Close(r) => Self::Close(r),
            CoreAction::ResultReceived {
                code,
                detail,
                in_reply_to,
            } => Self::ResultReceived {
                code,
                detail,
                in_reply_to,
            },
            CoreAction::PongMatched { nonce, at } => Self::PongMatched { nonce, at },
            CoreAction::UnknownTypeSkipped { msg_type, seq, len } => {
                Self::UnknownTypeSkipped { msg_type, seq, len }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ServerState {
    /// Waiting for the client's Hello; no deadline yet — the adapter
    /// arms it when the control stream opens (AwaitHelloArmed).
    AwaitHello,
    /// Hello deadline armed by the adapter.
    AwaitHelloArmed { deadline: Instant },
    /// Hello received, HelloReceived emitted — waiting for the adapter's
    /// HelloDecision. The client's capabilities live here (for the
    /// HelloAck intersection); a repeated Hello is a protocol error.
    /// The armed pre-auth deadline travels on until the decision is
    /// applied: registration shares the same pre-auth budget
    /// (LIMITS.md), so the deadline still binds while the adapter
    /// decides. `None` when the Hello arrived unarmed.
    AwaitHelloDecision {
        peer_capabilities: u64,
        deadline: Option<Instant>,
    },
    /// Registered, awaiting the first snapshot; the seqs of received
    /// snapshots awaiting the adapter's SnapshotDecision live here.
    AwaitSnapshot { awaiting_decision: VecDeque<u32> },
    /// Deferred by arbitration; the Hello seq for the final Result and
    /// the peer capabilities for the final HelloAck live in the state.
    Deferred {
        hello_seq: u32,
        peer_capabilities: u64,
    },
    /// Established; snapshot correlation continues here.
    Established { awaiting_decision: VecDeque<u32> },
}

/// The server-role machine. Owns the shared [`ChannelCore`] plus the
/// A probe ping whose write is confirmed: Pong correlation is
/// enabled and `sent` anchors the postdating validation (the same
/// rule as ordinary pings). The arbitrator owns the actual response
/// deadline; the machine never expires a probe itself.
struct OutstandingProbe {
    nonce: u64,
    sent: Instant,
}

/// server-only state; `Closed` is the core's flag, not a state.
pub struct ServerMachine {
    core: ChannelCore,
    state: ServerState,
    /// Capability bits this side honors (Hello/HelloAck intersection) —
    /// server-only policy, a constructor knob rather than part of the
    /// shared Config. No bits are defined yet (SERVER_EVENTS is reserved).
    local_capabilities: u64,
    /// arbitration probes are matched here but NEVER participate in
    /// the generic PeerDead check. Only the arbitrator can resolve their
    /// response deadline, so stale Probe/Sent/Abort orderings cannot purge
    /// an incumbent through the machine's ordinary liveness path.
    outstanding_probes: VecDeque<OutstandingProbe>,
    /// Arbitration probes whose Ping action exists but whose write
    /// feedback has not arrived.
    probes_awaiting_send: HashSet<u64>,
    /// Highest aborted probe nonce. Arbitrator nonces increase, so this
    /// constant-memory floor also rejects a stale Probe that overtakes its
    /// cancellation in the adapter.
    probe_nonce_floor: u64,
}

impl ServerMachine {
    /// Construction waits for the client's Hello.
    pub fn new(cfg: Config, now: Instant, local_capabilities: u64) -> Self {
        Self {
            core: ChannelCore::new(cfg, now),
            state: ServerState::AwaitHello,
            local_capabilities,
            outstanding_probes: VecDeque::new(),
            probes_awaiting_send: HashSet::new(),
            probe_nonce_floor: 0,
        }
    }

    pub fn is_closed(&self) -> bool {
        self.core.is_closed()
    }

    /// Arm the Hello deadline (AwaitHello state) with the ABSOLUTE
    /// accept-time deadline — called by the adapter when the control
    /// stream opens. ONE total pre-auth budget covers TLS + headers +
    /// control-stream open + Hello wait (LIMITS.md), so a slowloris
    /// drip cannot restart the clock per phase. A connection that
    /// never sends a Hello must not hold its permits indefinitely.
    pub fn arm_hello_deadline(&mut self, deadline: Instant) {
        if matches!(
            self.state,
            ServerState::AwaitHello | ServerState::AwaitHelloArmed { .. }
        ) {
            self.state = ServerState::AwaitHelloArmed { deadline };
        }
    }

    /// The live machine configuration — the single source of truth
    /// (the driver reads it here instead of keeping its own copy).
    pub fn config(&self) -> &Config {
        self.core.config()
    }

    /// The armed pre-auth deadline while the Hello phase is still
    /// open: in AwaitHelloArmed, or carried in AwaitHelloDecision
    /// until the adapter applies its HelloDecision. The adapter
    /// bounds its registration wait by this same deadline.
    pub fn hello_deadline(&self) -> Option<Instant> {
        match &self.state {
            ServerState::AwaitHelloArmed { deadline } => Some(*deadline),
            ServerState::AwaitHelloDecision {
                deadline: Some(d), ..
            } => Some(*d),
            _ => None,
        }
    }

    pub fn handle(&mut self, event: ServerEvent) -> Vec<ServerAction> {
        let mut actions = Vec::new();
        match event {
            ServerEvent::Frame {
                now,
                msg_type,
                seq,
                payload,
            } => self.on_frame(now, msg_type, seq, &payload, &mut actions),
            ServerEvent::Tick { now, pong_arrivals } => {
                self.on_tick(now, &pong_arrivals, &mut actions)
            }
            ServerEvent::HelloDecision { seq, at, decision } => {
                self.on_hello_decision(seq, at, decision, &mut actions)
            }
            ServerEvent::SnapshotDecision {
                seq,
                accepted,
                rejected,
            } => self.on_snapshot_decision(seq, accepted, rejected, &mut actions),
            ServerEvent::SnapshotDropped { seq } => self.on_snapshot_dropped(seq),
            ServerEvent::ArbitrationResolved { outcome } => {
                self.on_arbitration_resolved(outcome, &mut actions)
            }
            ServerEvent::Sent { seq, at } => self.core.on_sent(seq, at),
            ServerEvent::Probe { nonce } => self.on_probe(nonce, &mut actions),
            ServerEvent::ProbeSent { nonce, at } => self.on_probe_sent(nonce, at),
            ServerEvent::ProbeAborted { nonce } => self.on_probe_aborted(nonce),
        }
        actions
    }

    fn on_frame(
        &mut self,
        now: Instant,
        msg_type: u8,
        seq: u32,
        payload: &[u8],
        actions: &mut Vec<ServerAction>,
    ) {
        // wrong-direction types rejected by header before decode.
        const FORBIDDEN: &[u8] = &[proto::msg_type::HELLO_ACK, proto::msg_type::SNAPSHOT_ACK];
        let msg = match self
            .core
            .frame_prelude(msg_type, seq, payload, FORBIDDEN, actions)
        {
            Prelude::Decoded(m) => m,
            Prelude::Handled | Prelude::Closed => return,
        };

        // Ping is answered in the shared prelude; Pong/Result are
        // handled in every state here.
        match &msg {
            Message::Pong(l) => {
                match self.core.match_ping_at(l.nonce, now, actions) {
                    PingMatch::Matched => {}
                    // a late Pong already pushed the PeerDead close.
                    PingMatch::Late => return,
                    PingMatch::Unmatched => {
                        if !self.match_probe(l.nonce, now) {
                            // Unmatched/late Pong: ignored, never answered.
                            return;
                        }
                    }
                }
                // carry the frame-arrival time (on_frame's `now`,
                // stamped by the reader at TCP read) through to the adapter.
                // Probe Pongs go to the arbitrator; ordinary Pongs simply
                // find no matching arbitration nonce there.
                actions.push(ServerAction::PongMatched {
                    nonce: l.nonce,
                    at: now,
                });
                return;
            }
            Message::Result(r) => {
                self.on_result(r, actions);
                return;
            }
            _ => {}
        }

        // Hello: only valid while still awaiting it.
        if let Message::Hello(h) = &msg {
            if matches!(
                self.state,
                ServerState::AwaitHello | ServerState::AwaitHelloArmed { .. }
            ) {
                // Enforcement at frame-arrival time, not only on the
                // tick grid: reader events are processed before ticks,
                // so without this check a Hello arriving at or past
                // the armed deadline would transition the state and
                // the deadline would never fire.
                if let ServerState::AwaitHelloArmed { deadline } = &self.state {
                    if now >= *deadline {
                        self.core
                            .protocol_error(actions, "no Hello within the hello deadline".into());
                        return;
                    }
                }
                if !is_valid_client_label(&h.client_id) {
                    let detail = "invalid client_id".to_string();
                    self.core
                        .send_result(ErrorCode::LabelInvalid, detail.clone(), seq, actions);
                    // Seq exhaustion inside send_result already emitted
                    // the farewell and the terminal Close — appending
                    // another Close would violate single-termination.
                    if self.core.is_closed() {
                        return;
                    }
                    actions.push(ServerAction::Close(CloseReason::Rejected {
                        code: ErrorCode::LabelInvalid,
                        detail,
                    }));
                    self.core.close();
                    return;
                }
                let peer_capabilities = h.capabilities;
                // The armed deadline travels into AwaitHelloDecision:
                // registration shares the pre-auth budget, so it still
                // binds until the adapter applies its HelloDecision.
                let deadline = match &self.state {
                    ServerState::AwaitHelloArmed { deadline } => Some(*deadline),
                    _ => None,
                };
                self.state = ServerState::AwaitHelloDecision {
                    peer_capabilities,
                    deadline,
                };
                actions.push(ServerAction::HelloReceived {
                    seq,
                    client_id: h.client_id.clone(),
                    capabilities: h.capabilities,
                });
                return;
            }
        }

        // RouteSnapshot: only valid once registered; the correlation
        // queue lives in the state variant.
        if let Message::RouteSnapshot(snapshot) = &msg {
            if let ServerState::AwaitSnapshot { awaiting_decision }
            | ServerState::Established { awaiting_decision } = &mut self.state
            {
                match Self::parse_snapshot(snapshot, payload) {
                    Some((routes, malformed)) => {
                        // track the seq so the adapter's
                        // SnapshotDecision can be correlated.
                        awaiting_decision.push_back(seq);
                        actions.push(ServerAction::SnapshotReceived {
                            seq,
                            routes,
                            malformed,
                        })
                    }
                    None => self
                        .core
                        .protocol_error(actions, "malformed RouteSnapshot wire format".to_string()),
                }
                return;
            }
        }

        // Everything else violates the choreography → protocol error.
        self.core.protocol_error(
            actions,
            format!(
                "unexpected message type {msg_type:#04x} in state {:?}",
                self.state
            ),
        );
    }

    /// Remove a matching arbitration probe; true when one matched.
    fn match_probe(&mut self, nonce: u64, arrived_at: Instant) -> bool {
        let Some(pos) = self
            .outstanding_probes
            .iter()
            .position(|p| p.nonce == nonce)
        else {
            return false;
        };
        // The same postdating rule as ordinary pings: a Pong that
        // arrived before the probe's confirmed transmission is a
        // guessed-nonce spray, not an answer. The probe stays
        // matchable — the real Pong may still arrive.
        if !postdates(arrived_at, self.outstanding_probes[pos].sent) {
            return false;
        }
        self.outstanding_probes.remove(pos);
        true
    }

    fn on_result(&mut self, r: &ResultMsg, actions: &mut Vec<ServerAction>) {
        let code = ErrorCode::from_raw(r.code);
        actions.push(ServerAction::ResultReceived {
            code: r.code,
            detail: r.detail.clone(),
            in_reply_to: r.in_reply_to,
        });
        // The peer's seq-exhaustion farewell: log and reconnect. No other
        // Result is terminal for the server role.
        if code == Some(ErrorCode::SeqExhausted) {
            actions.push(ServerAction::Close(CloseReason::SeqExhausted));
            self.core.close();
        }
    }

    /// Parse a RouteSnapshot into route keys + identity-level
    /// rejections. Unknown content inside an Identity is detected on the RAW
    /// bytes (prost discards unknown fields) and rejects just that route
    /// with IDENTITY_UNSUPPORTED (PROTOCOL.md §4.6 identity rule). None = malformed
    /// wire format → protocol-error close (the caller constructs the single
    /// fixed message).
    ///
    /// takes the ALREADY-DECODED snapshot alongside the raw payload: the
    /// raw routes correspond index-by-index to `snapshot.routes` (prost
    /// decodes repeated fields in order), so adversarial nested bytes are
    /// never prost-decoded a second time. Duplicate identity occurrences
    /// and groups are capped at the prelude before any decode on the wire
    /// path; the capped walk here is defense in depth.
    fn parse_snapshot(
        snapshot: &proto::RouteSnapshot,
        payload: &[u8],
    ) -> Option<(Vec<RouteKey>, Vec<RejectedRoute>)> {
        if !frame::wire_clean(payload) {
            return None;
        }
        let mut routes = Vec::new();
        let mut malformed = Vec::new();
        // RouteSnapshot.routes is field 1 (repeated Route); Route.identity
        // is field 1. The outer walk is fail-closed — wire_clean
        // above already gates it, this is defense in depth.
        let raw_routes = frame::length_delimited_fields(payload, 1)?;
        if raw_routes.len() != snapshot.routes.len() {
            // prost decodes one entry per occurrence — a mismatch means
            // the raw walk and the decode disagree (defense in depth).
            return None;
        }
        for (raw_route, decoded_route) in raw_routes.iter().zip(snapshot.routes.iter()) {
            let echo_key = |identity: Option<&proto::Identity>| RouteKey {
                // never truncate an out-of-range port into a wrong
                // echo value — echo 0 (clearly invalid) when it does not
                // fit u16. Accepted routes echo the validated RouteKey.
                port: identity
                    .and_then(|i| u16::try_from(i.listen_port).ok())
                    .unwrap_or(0),
                hostname: identity.and_then(|i| {
                    if i.listen_match.is_empty() {
                        None
                    } else {
                        Some(i.listen_match.clone())
                    }
                }),
            };
            let decoded_identity = decoded_route.identity.as_ref();
            let key = echo_key(decoded_identity);
            let reject = |detail: &str, malformed: &mut Vec<RejectedRoute>| {
                malformed.push(RejectedRoute {
                    key,
                    code: Some(ErrorCode::IdentityUnsupported),
                    raw_code: ErrorCode::IdentityUnsupported as i32,
                    detail: detail.to_string(),
                });
            };
            // the nested walk is fail-closed too — a group or
            // malformed field inside the Route bytes must not yield
            // partial Identity results that prost then decodes past.
            // CAPPED: bails on a second identity occurrence instead of
            // collecting them all (defense in depth; the prelude caps
            // this before any decode on the wire path).
            let identity_raw = match frame::length_delimited_capped(raw_route, 1, 1) {
                frame::CappedOccurrences::Clean(v) => v,
                frame::CappedOccurrences::Exceeded => {
                    // prost merges duplicate occurrences, so checking
                    // only the first could miss content hidden in a
                    // later one (defeats the identity evolution
                    // boundary, PROTOCOL.md §4.6).
                    reject("duplicate_identity", &mut malformed);
                    continue;
                }
                frame::CappedOccurrences::Malformed => {
                    reject("malformed_route", &mut malformed);
                    continue;
                }
            };
            let Some(identity) = decoded_identity else {
                reject("missing_identity", &mut malformed);
                continue;
            };
            if identity_raw.is_empty() {
                // a decoded identity without a raw occurrence cannot
                // happen (same bytes) — defense in depth.
                reject("missing_identity", &mut malformed);
                continue;
            }
            // Unknown-content check (PROTOCOL.md §4.6) on the raw identity
            // bytes, against the ALREADY-DECODED identity — no second
            // decode of the nested bytes.
            if let Some(raw) = identity_raw.first() {
                if frame::reencode_len_differs(identity, raw) {
                    reject("unknown_identity_content", &mut malformed);
                    continue;
                }
            }
            match identity.to_key() {
                Ok(k) => routes.push(k),
                Err(detail) => reject(detail, &mut malformed),
            }
        }
        Some((routes, malformed))
    }

    fn on_tick(
        &mut self,
        now: Instant,
        pong_arrivals: &HashMap<u64, Instant>,
        actions: &mut Vec<ServerAction>,
    ) {
        // Enforcement pass first (check-then-act): the Hello deadline
        // is evaluated before any emit — adapters process Send before
        // Close, so emitting a Ping first would delay the Close
        // behind a bounded write. core.on_tick runs the same pass
        // for liveness before its ping schedule.
        // Hello deadline — a pre-Hello connection answers pings and
        // would otherwise hold its permits (control semaphore, drivers
        // entry, data permit) forever.
        // The armed deadline binds through the whole Hello phase: in
        // AwaitHelloArmed (no Hello yet) and in AwaitHelloDecision
        // (Hello received, registration still pending — the adapter
        // bounds its registry wait by the same deadline and feeds a
        // Tick when it expires, so this check stays the enforcement
        // point).
        let hello_deadline = match &self.state {
            ServerState::AwaitHelloArmed { deadline } => {
                Some((*deadline, "no Hello within the hello deadline"))
            }
            ServerState::AwaitHelloDecision {
                deadline: Some(d), ..
            } => Some((*d, "pre-auth deadline expired during registration")),
            _ => None,
        };
        if let Some((deadline, detail)) = hello_deadline {
            if now >= deadline {
                self.core.protocol_error(actions, detail.into());
                return;
            }
        }
        self.core.on_tick(now, pong_arrivals, actions);
    }

    // ------------------------------------------------------------------
    // adapter-driven events
    // ------------------------------------------------------------------

    /// Send the HelloAck: the build sites differed only in
    /// `wait_hint_secs` and the peer capabilities (which live in the
    /// state variant) — one helper so they cannot drift apart.
    fn send_hello_ack(
        &mut self,
        wait_hint_secs: u32,
        peer_capabilities: u64,
        actions: &mut Vec<ServerAction>,
    ) {
        self.core.send(
            Message::HelloAck(HelloAck {
                capabilities: peer_capabilities & self.local_capabilities,
                wait_hint_secs,
            }),
            actions,
        );
    }

    fn on_hello_decision(
        &mut self,
        seq: u32,
        at: Instant,
        decision: HelloDecision,
        actions: &mut Vec<ServerAction>,
    ) {
        let ServerState::AwaitHelloDecision {
            peer_capabilities,
            deadline,
        } = &self.state
        else {
            return;
        };
        let (peer_capabilities, deadline) = (*peer_capabilities, *deadline);
        // Check-then-act, mirroring the Hello-arrival check: a decision
        // made at/past the carried pre-auth deadline must not be
        // applied — registration shares the pre-auth budget, so a late
        // Accept would register past it and disarm the deadline. The
        // tick enforces the same deadline, but a decision applied
        // between ticks would otherwise slip through unchecked.
        if let Some(d) = deadline {
            if at >= d {
                self.core
                    .protocol_error(actions, "Hello decision past the pre-auth deadline".into());
                return;
            }
        }
        match decision {
            HelloDecision::Accept => {
                self.send_hello_ack(0, peer_capabilities, actions);
                if !self.core.is_closed() {
                    self.state = ServerState::AwaitSnapshot {
                        awaiting_decision: VecDeque::new(),
                    };
                }
            }
            HelloDecision::Wait { hint_secs } => {
                self.send_hello_ack(hint_secs, peer_capabilities, actions);
                if !self.core.is_closed() {
                    self.state = ServerState::Deferred {
                        hello_seq: seq,
                        peer_capabilities,
                    };
                }
            }
            HelloDecision::Reject { code, detail } => {
                self.core.send_result(code, detail.clone(), seq, actions);
                // Seq exhaustion inside send_result already emitted the
                // farewell and the terminal Close — no second Close.
                if self.core.is_closed() {
                    return;
                }
                actions.push(ServerAction::Close(CloseReason::Rejected { code, detail }));
                self.core.close();
            }
        }
    }

    /// the adapter deliberately dropped a received snapshot without a
    /// decision — remove its seq from the correlation queue so entries
    /// cannot leak until connection close.
    fn on_snapshot_dropped(&mut self, seq: u32) {
        if let ServerState::AwaitSnapshot { awaiting_decision }
        | ServerState::Established { awaiting_decision } = &mut self.state
        {
            awaiting_decision.retain(|&s| s != seq);
        }
    }

    fn on_snapshot_decision(
        &mut self,
        seq: u32,
        accepted: Vec<RouteKey>,
        rejected: Vec<RejectedRoute>,
        actions: &mut Vec<ServerAction>,
    ) {
        let first = matches!(self.state, ServerState::AwaitSnapshot { .. });
        // the decision must correlate to a snapshot we actually
        // received (membership, not strict FIFO). Deliberate adapter drops
        // remove their entry via Event::SnapshotDropped, so an
        // uncorrelated decision is always a protocol error.
        // (Scoped so the state borrow ends before the transition below.)
        {
            let (ServerState::AwaitSnapshot { awaiting_decision }
            | ServerState::Established { awaiting_decision }) = &mut self.state
            else {
                return;
            };
            if !awaiting_decision.contains(&seq) {
                self.core.protocol_error(
                    actions,
                    format!("snapshot decision for uncorrelated seq {seq}"),
                );
                return;
            }
            awaiting_decision.retain(|&s| s != seq);
        }
        let ack = SnapshotAck {
            accepted: accepted.iter().map(Route::from_key).collect(),
            rejected: rejected
                .iter()
                .map(|r| Rejected {
                    identity: Some(Route::from_key(&r.key)),
                    code: r.raw_code,
                    detail: r.detail.clone(),
                })
                .collect(),
        };
        self.core.send(Message::SnapshotAck(ack), actions);
        if first && !self.core.is_closed() {
            // AwaitSnapshot → Established, carrying the correlation
            // queue over into the new variant.
            if let ServerState::AwaitSnapshot { awaiting_decision } = &mut self.state {
                let awaiting_decision = std::mem::take(awaiting_decision);
                self.state = ServerState::Established { awaiting_decision };
            }
        }
    }

    fn on_arbitration_resolved(
        &mut self,
        outcome: ArbitrationOutcome,
        actions: &mut Vec<ServerAction>,
    ) {
        let ServerState::Deferred {
            hello_seq,
            peer_capabilities,
        } = &self.state
        else {
            return;
        };
        let (hello_seq, peer_capabilities) = (*hello_seq, *peer_capabilities);
        match outcome {
            ArbitrationOutcome::Accept => {
                self.send_hello_ack(0, peer_capabilities, actions);
                if !self.core.is_closed() {
                    self.state = ServerState::AwaitSnapshot {
                        awaiting_decision: VecDeque::new(),
                    };
                }
            }
            ArbitrationOutcome::Superseded => {
                let detail = "a live connection holds this owner key".to_string();
                self.core
                    .send_result(ErrorCode::Superseded, detail.clone(), hello_seq, actions);
                // Seq exhaustion inside send_result already emitted the
                // farewell and the terminal Close — no second Close.
                if self.core.is_closed() {
                    return;
                }
                actions.push(ServerAction::Close(CloseReason::Superseded));
                self.core.close();
            }
        }
    }

    fn on_probe(&mut self, nonce: u64, actions: &mut Vec<ServerAction>) {
        // a stale Probe that overtakes its cancellation is inert.
        // Arbitrator nonces increase, so the floor needs no growing
        // tombstone set. Even without this check, probes never enter the
        // generic PeerDead path and the arbitrator has no active deadline.
        if self.core.is_closed() || nonce <= self.probe_nonce_floor {
            return;
        }
        // Queueing does not start the response window. ProbeSent enables
        // matching separately from ordinary pings; the arbitrator owns the
        // actual transmission timestamp and response deadline.
        self.probes_awaiting_send.insert(nonce);
        self.core.send(Message::Ping(Liveness { nonce }), actions);
        if self.core.is_closed() {
            self.probes_awaiting_send.remove(&nonce);
        }
    }

    fn on_probe_sent(&mut self, nonce: u64, at: Instant) {
        if self.core.is_closed() || nonce <= self.probe_nonce_floor {
            return;
        }
        // If the arbitration aborted before this feedback, the wire Ping
        // may already exist, but it must not become probe matching state.
        if !self.probes_awaiting_send.remove(&nonce) {
            return;
        }
        // bound probe matching state independently of ordinary
        // pings. Evicting a probe can NEVER evict an ordinary liveness
        // deadline or cause PeerDead; only the arbitrator owns probe expiry.
        const MAX_OUTSTANDING_PROBES: usize = 64;
        if self.outstanding_probes.len() >= MAX_OUTSTANDING_PROBES {
            self.outstanding_probes.pop_front();
        }
        self.outstanding_probes
            .push_back(OutstandingProbe { nonce, sent: at });
    }

    fn on_probe_aborted(&mut self, nonce: u64) {
        // retire the nonce against stale future Probe/Sent events and
        // remove both pending and sent matching state. No ordinary ping is
        // touched, and probe expiry itself belongs only to the arbitrator.
        self.probe_nonce_floor = self.probe_nonce_floor.max(nonce);
        self.probes_awaiting_send.remove(&nonce);
        self.outstanding_probes.retain(|p| p.nonce != nonce);
    }
}

#[cfg(test)]
mod tests;
