//! The server-role protocol machine (#244): the Hello choreography with
//! the adapter's domain decisions, snapshot validation correlation, the
//! deferred/arbitration flow and the probe mechanics. Sans-I/O like the
//! client machine: `handle(Event) -> Vec<Action>`, all times arrive with
//! events, no I/O, no clock reads.

use std::collections::{HashSet, VecDeque};
use std::time::Instant;

use prost::Message as _;

use crate::control::frame;
use crate::control::proto::{
    self, ErrorCode, HelloAck, Liveness, Message, Rejected, ResultMsg, Route, SnapshotAck,
};
use crate::{is_valid_client_label, RouteKey};

use super::core::{ChannelCore, Prelude};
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

/// Server-role events (#244): the subset of the old shared `Event` the
/// server adapter can send.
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
    /// and the Hello deadline.
    Tick { now: Instant },
    /// Server adapter: decision for a received Hello.
    HelloDecision { seq: u32, decision: HelloDecision },
    /// Server adapter: validated + applied snapshot result.
    SnapshotDecision {
        seq: u32,
        accepted: Vec<RouteKey>,
        rejected: Vec<RejectedRoute>,
    },
    /// Server adapter: a received snapshot was deliberately dropped without
    /// a decision (stale update, defensive pre-registration path) — remove
    /// its correlation entry (#231).
    SnapshotDropped { seq: u32 },
    /// Server adapter: arbitration resolved for this deferred connection.
    ArbitrationResolved { outcome: ArbitrationOutcome },
    /// Server adapter: arbitration asks this connection to prove liveness
    /// with this exact nonce (top bit set by the arbitrator). No timestamp
    /// is attached: queueing time is not transmission time (#181).
    Probe { nonce: u64 },
    /// Server adapter: the probe Ping was written successfully. The
    /// arbitrator arms its response window; the machine only enables Pong
    /// correlation for this nonce (#181).
    ProbeSent { nonce: u64 },
    /// Server adapter: the arbitration aborted or its queue timeout fired.
    /// Retire this nonce and remove its pending/sent matching state so a
    /// stale event cannot recreate it (#181).
    ProbeAborted { nonce: u64 },
}

/// Server-role actions (#244): no client-only variants, so the server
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
    /// time (#110 race 2: under queue backlog the two differ, and the
    /// arbitrator must compare arrival against the deadline).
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServerState {
    /// Waiting for the client's Hello; the #129 deadline lives in the
    /// state (#244) — None until the adapter arms it.
    AwaitHello {
        hello_deadline: Option<Instant>,
    },
    /// Hello received, HelloReceived emitted — waiting for the adapter's
    /// HelloDecision. A repeated Hello here is a protocol error.
    AwaitHelloDecision,
    AwaitSnapshot,
    /// Deferred by arbitration; the Hello seq for the final Result lives
    /// in the state (#244).
    Deferred {
        hello_seq: u32,
    },
    Established,
}

/// The server-role machine. Owns the shared [`ChannelCore`] plus the
/// server-only state; `Closed` is the core's flag, not a state.
pub struct ServerMachine {
    core: ChannelCore,
    state: ServerState,
    /// Seqs of received snapshots awaiting the adapter's
    /// SnapshotDecision (#113 correlation; membership-checked, not
    /// strictly FIFO — the adapter may deliberately drop a stale
    /// update without a decision).
    awaiting_decision: VecDeque<u32>,
    /// The client's capabilities from Hello (for the intersection).
    peer_capabilities: u64,
    /// #181: arbitration probes are matched here but NEVER participate in
    /// the generic PeerDead check. Only the arbitrator can resolve their
    /// response deadline, so stale Probe/Sent/Abort orderings cannot purge
    /// an incumbent through the machine's ordinary liveness path.
    outstanding_probes: VecDeque<u64>,
    /// Arbitration probes whose Ping action exists but whose write
    /// feedback has not arrived.
    probes_awaiting_send: HashSet<u64>,
    /// Highest aborted probe nonce. Arbitrator nonces increase, so this
    /// constant-memory floor also rejects a stale Probe that overtakes its
    /// cancellation in the adapter (#181).
    probe_nonce_floor: u64,
}

impl ServerMachine {
    /// Construction waits for the client's Hello.
    pub fn new(cfg: Config, now: Instant) -> Self {
        Self {
            core: ChannelCore::new(cfg, now),
            state: ServerState::AwaitHello {
                hello_deadline: None,
            },
            awaiting_decision: VecDeque::new(),
            peer_capabilities: 0,
            outstanding_probes: VecDeque::new(),
            probes_awaiting_send: HashSet::new(),
            probe_nonce_floor: 0,
        }
    }

    pub fn is_closed(&self) -> bool {
        self.core.is_closed()
    }

    /// #129: arm the Hello deadline (AwaitHello state) — called by the
    /// adapter when the control stream opens. A connection that never
    /// sends a Hello must not hold its permits indefinitely.
    pub fn arm_hello_deadline(&mut self, now: Instant) {
        if let ServerState::AwaitHello { hello_deadline } = &mut self.state {
            *hello_deadline = Some(now + self.core.cfg.hello_timeout);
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
            ServerEvent::Tick { now } => self.on_tick(now, &mut actions),
            ServerEvent::HelloDecision { seq, decision } => {
                self.on_hello_decision(seq, decision, &mut actions)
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
            ServerEvent::Probe { nonce } => self.on_probe(nonce, &mut actions),
            ServerEvent::ProbeSent { nonce } => self.on_probe_sent(nonce),
            ServerEvent::ProbeAborted { nonce } => self.on_probe_aborted(nonce),
        }
        actions
    }

    fn capabilities_intersection(&self) -> u64 {
        self.peer_capabilities & self.core.cfg.local_capabilities
    }

    fn on_frame(
        &mut self,
        now: Instant,
        msg_type: u8,
        seq: u32,
        payload: &[u8],
        actions: &mut Vec<ServerAction>,
    ) {
        // #164: wrong-direction types rejected by header before decode.
        const FORBIDDEN: &[u8] = &[proto::msg_type::HELLO_ACK, proto::msg_type::SNAPSHOT_ACK];
        let msg = match self
            .core
            .frame_prelude(msg_type, seq, payload, FORBIDDEN, actions)
        {
            Prelude::Decoded(m) => m,
            Prelude::Handled | Prelude::Closed => return,
        };

        // Ping/Pong/Result are handled in every state.
        match &msg {
            Message::Ping(l) => {
                // Pong carries the same nonce; Pong is never answered.
                self.core.answer_ping(l, actions);
                return;
            }
            Message::Pong(l) => {
                let regular = self.core.match_ping(l.nonce);
                let probe = !regular && self.match_probe(l.nonce);
                if !regular && !probe {
                    // Unmatched/late Pong: ignored, never answered.
                    return;
                }
                // #110: carry the frame-arrival time (on_frame's `now`,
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

        match (self.state, &msg) {
            (ServerState::AwaitHello { .. }, Message::Hello(h)) => {
                if !is_valid_client_label(&h.client_id) {
                    let detail = "invalid client_id".to_string();
                    self.core
                        .send_result(ErrorCode::LabelInvalid, detail.clone(), seq, actions);
                    actions.push(ServerAction::Close(CloseReason::Rejected {
                        code: ErrorCode::LabelInvalid,
                        detail,
                    }));
                    self.core.close();
                    return;
                }
                self.peer_capabilities = h.capabilities;
                self.state = ServerState::AwaitHelloDecision;
                actions.push(ServerAction::HelloReceived {
                    seq,
                    client_id: h.client_id.clone(),
                    capabilities: h.capabilities,
                });
            }
            (ServerState::AwaitSnapshot | ServerState::Established, Message::RouteSnapshot(_)) => {
                match self.parse_snapshot(payload) {
                    Ok((routes, malformed)) => {
                        // #113: track the seq so the adapter's
                        // SnapshotDecision can be correlated.
                        self.awaiting_decision.push_back(seq);
                        actions.push(ServerAction::SnapshotReceived {
                            seq,
                            routes,
                            malformed,
                        })
                    }
                    Err(detail) => self.core.protocol_error(actions, detail),
                }
            }
            // Everything else violates the choreography → protocol error.
            (state, _) => self.core.protocol_error(
                actions,
                format!("unexpected message type {msg_type:#04x} in state {state:?}"),
            ),
        }
    }

    /// Remove a matching arbitration probe; true when one matched.
    fn match_probe(&mut self, nonce: u64) -> bool {
        if let Some(pos) = self.outstanding_probes.iter().position(|n| *n == nonce) {
            self.outstanding_probes.remove(pos);
            true
        } else {
            false
        }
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

    /// Parse a RouteSnapshot payload into route keys + identity-level
    /// rejections. Unknown content inside an Identity is detected on the RAW
    /// bytes (prost discards unknown fields) and rejects just that route
    /// with IDENTITY_UNSUPPORTED (#91 §6 identity rule). Err = malformed
    /// wire format → protocol-error close.
    fn parse_snapshot(
        &self,
        payload: &[u8],
    ) -> Result<(Vec<RouteKey>, Vec<RejectedRoute>), String> {
        if !frame::wire_clean(payload) {
            return Err("malformed RouteSnapshot wire format".into());
        }
        let mut routes = Vec::new();
        let mut malformed = Vec::new();
        // RouteSnapshot.routes is field 1 (repeated Route); Route.identity
        // is field 1. The outer walk is fail-closed (#204) — wire_clean
        // above already gates it, this is defense in depth.
        let Some(raw_routes) = frame::length_delimited_fields(payload, 1) else {
            return Err("malformed RouteSnapshot wire format".into());
        };
        for raw_route in raw_routes {
            let echo_key = |identity: Option<&proto::Identity>| RouteKey {
                // #123: never truncate an out-of-range port into a wrong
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
            let decoded = proto::Route::decode(raw_route);
            let identity = decoded.as_ref().ok().and_then(|r| r.identity.as_ref());
            let key = echo_key(identity);
            let reject = |detail: &str, malformed: &mut Vec<RejectedRoute>| {
                malformed.push(RejectedRoute {
                    key,
                    code: Some(ErrorCode::IdentityUnsupported),
                    raw_code: ErrorCode::IdentityUnsupported as i32,
                    detail: detail.to_string(),
                });
            };
            // #204: the nested walk is fail-closed too — a group or
            // malformed field inside the Route bytes must not yield
            // partial Identity results that prost then decodes past.
            let Some(identity_raw) = frame::length_delimited_fields(raw_route, 1) else {
                reject("malformed_route", &mut malformed);
                continue;
            };
            let Ok(route) = decoded else {
                reject("malformed_route", &mut malformed);
                continue;
            };
            let Some(identity) = route.identity else {
                reject("missing_identity", &mut malformed);
                continue;
            };
            // #108: reject duplicate Identity occurrences outright —
            // prost merges them, so checking only the first occurrence
            // could miss content hidden in a later one (defeats the
            // identity evolution boundary, #91 §6).
            if identity_raw.len() > 1 {
                reject("duplicate_identity", &mut malformed);
                continue;
            }
            // Unknown-content check (#91 §6) on the raw identity bytes.
            // #241: decode-once — the Identity was already decoded with the
            // Route above (exactly one occurrence, checked before), so the
            // check re-encodes THAT value instead of decoding the raw bytes
            // again. (The old decode-based check's Err arm was unreachable
            // here: a nested Identity that failed to decode would have
            // failed the Route decode already.)
            if let Some(raw) = identity_raw.first() {
                if frame::reencode_len_differs(&identity, raw) {
                    reject("unknown_identity_content", &mut malformed);
                    continue;
                }
            }
            match identity.to_key() {
                Ok(k) => routes.push(k),
                Err(detail) => reject(detail, &mut malformed),
            }
        }
        Ok((routes, malformed))
    }

    fn on_tick(&mut self, now: Instant, actions: &mut Vec<ServerAction>) {
        if !self.core.on_tick(now, actions) {
            return;
        }
        // #129: Hello deadline — a pre-Hello connection answers pings and
        // would otherwise hold its permits (control semaphore, drivers
        // entry, data permit) forever.
        if let ServerState::AwaitHello {
            hello_deadline: Some(d),
        } = &self.state
        {
            if now >= *d {
                self.core
                    .protocol_error(actions, "no Hello within the hello deadline (#129)".into());
            }
        }
    }

    // ------------------------------------------------------------------
    // adapter-driven events
    // ------------------------------------------------------------------

    fn on_hello_decision(
        &mut self,
        seq: u32,
        decision: HelloDecision,
        actions: &mut Vec<ServerAction>,
    ) {
        if self.state != ServerState::AwaitHelloDecision {
            return;
        }
        match decision {
            HelloDecision::Accept => {
                self.core.send(
                    Message::HelloAck(HelloAck {
                        capabilities: self.capabilities_intersection(),
                        wait_hint_secs: 0,
                    }),
                    actions,
                );
                if !self.core.is_closed() {
                    self.state = ServerState::AwaitSnapshot;
                }
            }
            HelloDecision::Wait { hint_secs } => {
                self.core.send(
                    Message::HelloAck(HelloAck {
                        capabilities: self.capabilities_intersection(),
                        wait_hint_secs: hint_secs,
                    }),
                    actions,
                );
                if !self.core.is_closed() {
                    self.state = ServerState::Deferred { hello_seq: seq };
                }
            }
            HelloDecision::Reject { code, detail } => {
                self.core.send_result(code, detail.clone(), seq, actions);
                actions.push(ServerAction::Close(CloseReason::Rejected { code, detail }));
                self.core.close();
            }
        }
    }

    /// #231: the adapter deliberately dropped a received snapshot without a
    /// decision — remove its seq from the correlation queue so entries
    /// cannot leak until connection close.
    fn on_snapshot_dropped(&mut self, seq: u32) {
        self.awaiting_decision.retain(|&s| s != seq);
    }

    fn on_snapshot_decision(
        &mut self,
        seq: u32,
        accepted: Vec<RouteKey>,
        rejected: Vec<RejectedRoute>,
        actions: &mut Vec<ServerAction>,
    ) {
        if self.state != ServerState::AwaitSnapshot && self.state != ServerState::Established {
            return;
        }
        // #113: the decision must correlate to a snapshot we actually
        // received (membership, not strict FIFO). Deliberate adapter drops
        // remove their entry via Event::SnapshotDropped (#231), so an
        // uncorrelated decision is always a protocol error.
        if !self.awaiting_decision.contains(&seq) {
            self.core.protocol_error(
                actions,
                format!("snapshot decision for uncorrelated seq {seq}"),
            );
            return;
        }
        self.awaiting_decision.retain(|&s| s != seq);
        let first = self.state == ServerState::AwaitSnapshot;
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
            self.state = ServerState::Established;
        }
    }

    fn on_arbitration_resolved(
        &mut self,
        outcome: ArbitrationOutcome,
        actions: &mut Vec<ServerAction>,
    ) {
        let ServerState::Deferred { hello_seq } = self.state else {
            return;
        };
        match outcome {
            ArbitrationOutcome::Accept => {
                self.core.send(
                    Message::HelloAck(HelloAck {
                        capabilities: self.capabilities_intersection(),
                        wait_hint_secs: 0,
                    }),
                    actions,
                );
                if !self.core.is_closed() {
                    self.state = ServerState::AwaitSnapshot;
                }
            }
            ArbitrationOutcome::Superseded => {
                let detail = "a live connection holds this owner key".to_string();
                self.core
                    .send_result(ErrorCode::Superseded, detail.clone(), hello_seq, actions);
                actions.push(ServerAction::Close(CloseReason::Superseded));
                self.core.close();
            }
        }
    }

    fn on_probe(&mut self, nonce: u64, actions: &mut Vec<ServerAction>) {
        // #181: a stale Probe that overtakes its cancellation is inert.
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

    fn on_probe_sent(&mut self, nonce: u64) {
        if self.core.is_closed() || nonce <= self.probe_nonce_floor {
            return;
        }
        // If the arbitration aborted before this feedback, the wire Ping
        // may already exist, but it must not become probe matching state.
        if !self.probes_awaiting_send.remove(&nonce) {
            return;
        }
        // #163/#181: bound probe matching state independently of ordinary
        // pings. Evicting a probe can NEVER evict an ordinary liveness
        // deadline or cause PeerDead; only the arbitrator owns probe expiry.
        const MAX_OUTSTANDING_PROBES: usize = 64;
        if self.outstanding_probes.len() >= MAX_OUTSTANDING_PROBES {
            self.outstanding_probes.pop_front();
        }
        self.outstanding_probes.push_back(nonce);
    }

    fn on_probe_aborted(&mut self, nonce: u64) {
        // #181: retire the nonce against stale future Probe/Sent events and
        // remove both pending and sent matching state. No ordinary ping is
        // touched, and probe expiry itself belongs only to the arbitrator.
        self.probe_nonce_floor = self.probe_nonce_floor.max(nonce);
        self.probes_awaiting_send.remove(&nonce);
        self.outstanding_probes.retain(|n| *n != nonce);
    }
}

#[cfg(test)]
mod tests;
