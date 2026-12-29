//! The sans-I/O wire v4 control-channel state machine (#91/#100).
//!
//! `handle(Event) -> Vec<Action>` — pure and deterministic: the machine
//! never reads a clock (all times arrive with events) and never does I/O.
//! The tokio/yamux adapters in the server and client crates are thin:
//! read frames → events, drain actions → write/close/apply.
//!
//! One machine per control connection, role-parameterized ([`Role`]).
//! Domain decisions that need server state (grants, caps, arbitration) are
//! emitted as actions ([`Action::HelloReceived`], [`Action::SnapshotReceived`])
//! and fed back as events ([`Event::HelloDecision`],
//! [`Event::SnapshotDecision`]) — the machine owns protocol mechanics only:
//! framing-level seq enforcement, message ordering, ping/pong liveness,
//! seq exhaustion, and the hello/snapshot choreography.

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use prost::Message as _;

use crate::{is_valid_client_label, RouteKey};

use super::frame;
use super::proto::{
    self, ErrorCode, Hello, HelloAck, Liveness, Message, Rejected, ResultMsg, Route, RouteSnapshot,
    SnapshotAck,
};

/// Injected constants (#100): tests lower these and drive a manual clock
/// (all times arrive with events — the machine never calls `Instant::now`).
#[derive(Clone, Debug)]
pub struct Config {
    /// No Pong within this timeout → peer dead. Ping interval = timeout/3.
    /// Also the post-transmission arbitration response deadline; the
    /// HelloAck wait hint is 4× this value (#181).
    pub liveness_timeout: Duration,
    /// Max frame payload accepted (oversize → protocol-error close).
    pub max_frame_payload: u32,
    /// Soft cap on routes per RouteSnapshot (#104/#70): the server
    /// adapter injects `limits.max_routes_per_snapshot`; beyond it
    /// routes are rejected per-route as `too_many_routes` (register.rs).
    /// The receiver additionally enforces a hard cap of 4× this
    /// (min 256) on the RAW bytes before decoding, closing the
    /// connection on abuse. Since #164 this hard cap also covers
    /// SnapshotAck (accepted+rejected counted collectively, both
    /// roles); the client self-tunes this value from the snapshots it
    /// sends (on_push_snapshot) so legit acks always fit.
    pub max_snapshot_routes: u32,
    /// When the next seq would exceed this, the sender says farewell with
    /// Result{SEQ_EXHAUSTED} (using that next seq) and closes gracefully.
    /// Default 2^32 − 8; tests lower it to ~100.
    pub seq_close_threshold: u32,
    /// Additional absolute cap on the client arbitration wait. The
    /// effective cap is min(hint, max_wait_secs, 4× liveness_timeout),
    /// so it scales with timing config and live reloads (#181).
    pub max_wait_secs: u32,
    /// #129: server — no Hello within this timeout after the control
    /// stream opens (armed by the adapter via arm_hello_deadline) →
    /// protocol-error close. Pre-Hello connections answer pings and
    /// would otherwise hold their permits indefinitely. Injected by the
    /// server adapter (limits.handshake_timeout, #176 step 4).
    pub hello_timeout: Duration,
    /// Capability bits this side honors (Hello/HelloAck intersection).
    /// No bits are defined yet (SERVER_EVENTS is #98).
    pub local_capabilities: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            liveness_timeout: Duration::from_secs(15),
            max_frame_payload: frame::MAX_FRAME_PAYLOAD,
            max_snapshot_routes: 64,
            seq_close_threshold: u32::MAX - 7, // 2^32 − 8
            // #181: no separate absolute cap by default; the effective
            // cap below is 4× liveness_timeout (60 s at the default 15 s).
            max_wait_secs: u32::MAX,
            hello_timeout: Duration::from_secs(10),
            local_capabilities: 0,
        }
    }
}

impl Config {
    pub fn ping_interval(&self) -> Duration {
        self.liveness_timeout / 3
    }

    /// #181: bound a server wait hint by both the additional absolute cap
    /// and 4× the LOCAL liveness timeout. The latter covers queue + bounded
    /// write + response + margin and automatically follows live timing
    /// reloads; a malicious server cannot extend the wait beyond it.
    pub fn arbitration_wait_cap(&self, hint_secs: u32) -> u32 {
        let local_cap = self
            .liveness_timeout
            .as_secs()
            .saturating_mul(4)
            .clamp(1, u32::MAX as u64) as u32;
        hint_secs.min(self.max_wait_secs).min(local_cap)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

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

/// One rejected route inside a SnapshotAck.
#[derive(Clone, Debug, PartialEq)]
pub struct RejectedRoute {
    pub key: RouteKey,
    /// Parsed code — None when the peer sent a code this binary does not
    /// know (#232: never substitute Ok for an unknown code).
    pub code: Option<ErrorCode>,
    /// Raw wire code, preserved so unknown codes round-trip unchanged.
    pub raw_code: i32,
    /// Precise reason ("not_authorized", "no_listener", …).
    pub detail: String,
}

#[derive(Clone, Debug)]
pub enum Event {
    /// One complete frame arrived (header already validated by the adapter
    /// against `Config::max_frame_payload`). `now` is the adapter's clock.
    Frame {
        now: Instant,
        msg_type: u8,
        seq: u32,
        payload: Vec<u8>,
    },
    /// Adapter timer tick — drives the ping schedule, the liveness deadline
    /// and the client's arbitration wait cap.
    Tick { now: Instant },
    /// Client adapter: local desired state changed → push a snapshot.
    /// DROPPED unless the connection is Established (not "held", #229) —
    /// the client adapter re-sends the current routes when it receives
    /// ReadyForSnapshot at establishment, so the latest desired state
    /// always wins and nothing is lost.
    PushSnapshot { routes: Vec<RouteKey> },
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

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// Write this message as one frame with the given seq.
    Send { seq: u32, msg: Message },
    /// Tear the connection down; the adapter logs the reason.
    Close(CloseReason),
    /// Server: Hello arrived — the adapter must decide (feeds
    /// Event::HelloDecision).
    HelloReceived {
        seq: u32,
        client_id: String,
        capabilities: u64,
    },
    /// Server: RouteSnapshot arrived — the adapter must validate + apply
    /// (feeds Event::SnapshotDecision). `malformed` carries identity-level
    /// rejections already determined here (unknown content, bad port).
    SnapshotReceived {
        seq: u32,
        routes: Vec<RouteKey>,
        malformed: Vec<RejectedRoute>,
    },
    /// Client: registered — the first snapshot may be sent now.
    ReadyForSnapshot,
    /// Client: SnapshotAck arrived for the oldest outstanding snapshot
    /// (FIFO correlation — the channel is ordered).
    SnapshotApplied {
        accepted: Vec<RouteKey>,
        rejected: Vec<RejectedRoute>,
    },
    /// A Result arrived (either role). `code` is the raw wire value.
    ResultReceived {
        code: i32,
        detail: String,
        in_reply_to: u32,
    },
    /// A Pong matched an outstanding ping — liveness proof (the server
    /// adapter routes it to the arbitrator). `at` is the FRAME-ARRIVAL
    /// time carried from the reader, not the processing time (#110
    /// race 2: under queue backlog the two differ, and the arbitrator
    /// must compare arrival against the deadline).
    PongMatched { nonce: u64, at: Instant },
    /// Unknown message type skipped via its length prefix (counted/logged
    /// by the adapter).
    UnknownTypeSkipped { msg_type: u8, seq: u32, len: usize },
}

#[derive(Clone, Debug, PartialEq)]
pub enum CloseReason {
    ProtocolError(String),
    /// Our own seq exhaustion farewell was sent.
    SeqExhausted,
    /// A Result with this code was sent; close after it.
    Rejected {
        code: ErrorCode,
        detail: String,
    },
    PeerDead,
    WaitExpired,
    Superseded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    // client role
    AwaitHelloAck,
    AwaitFinalAck,
    // server role
    AwaitHello,
    /// Hello received, HelloReceived emitted — waiting for the adapter's
    /// HelloDecision. A repeated Hello here is a protocol error.
    AwaitHelloDecision,
    AwaitSnapshot,
    Deferred,
    // both roles
    Established,
    Closed,
}

/// Client arbitration wait (#243): the deadline, original start and
/// server hint were three independent fields meaningful only in the
/// AwaitFinalAck state — one struct makes the combination explicit and
/// unrepresentable elsewhere.
#[derive(Clone, Copy, Debug)]
struct ClientWait {
    /// Original wait start — the deadline recomputes from HERE when the
    /// local cap changes (#181), not from a frozen HelloAck-time deadline.
    started_at: Instant,
    /// The server's wait hint (bounded by the local cap).
    hint_secs: u32,
    deadline: Instant,
}

pub struct Machine {
    role: Role,
    cfg: Config,
    state: State,
    /// Next seq to assign (senders start at 1).
    seq_send: u32,
    /// Next seq expected from the peer (strict +1 per frame).
    seq_recv: u32,
    outstanding_pings: VecDeque<(u64, Instant)>,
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
    next_ping_at: Instant,
    nonce_counter: u64,
    /// Client arbitration wait — Some only in AwaitFinalAck (#243).
    wait: Option<ClientWait>,
    /// Client: seqs of snapshots awaiting their SnapshotAck (FIFO).
    outstanding_snapshots: VecDeque<u32>,
    /// Client: seq of our Hello, for Result correlation (#113).
    hello_seq: u32,
    /// Server: seqs of received snapshots awaiting the adapter's
    /// SnapshotDecision (#113 correlation; membership-checked, not
    /// strictly FIFO — the adapter may deliberately drop a stale
    /// update without a decision).
    awaiting_decision: VecDeque<u32>,
    /// Server: the deferred connection's Hello seq (for the final Result).
    deferred_hello_seq: u32,
    /// Server: the client's capabilities from Hello (for the intersection).
    peer_capabilities: u64,
    /// #129: Hello deadline (server, armed when the control stream opens).
    hello_deadline: Option<Instant>,
}

impl Machine {
    /// Client machine. Construction emits the Hello send action (seq 1).
    pub fn new_client(
        cfg: Config,
        now: Instant,
        client_id: String,
        capabilities: u64,
    ) -> (Self, Vec<Action>) {
        let mut m = Self::new(Role::Client, cfg, now);
        let mut actions = Vec::new();
        m.send(
            Message::Hello(Hello {
                capabilities,
                client_id,
            }),
            &mut actions,
        );
        // #113: remember the Hello's seq so a terminal Result can be
        // correlated against it (in_reply_to).
        if let Some(Action::Send { seq, .. }) = actions.last() {
            m.hello_seq = *seq;
        }
        (m, actions)
    }

    /// Server machine: waits for the client's Hello.
    pub fn new_server(cfg: Config, now: Instant) -> Self {
        Self::new(Role::Server, cfg, now)
    }

    fn new(role: Role, cfg: Config, now: Instant) -> Self {
        let ping_interval = cfg.ping_interval();
        Self {
            state: match role {
                Role::Client => State::AwaitHelloAck,
                Role::Server => State::AwaitHello,
            },
            role,
            cfg,
            seq_send: 1,
            seq_recv: 1,
            outstanding_pings: VecDeque::new(),
            outstanding_probes: VecDeque::new(),
            probes_awaiting_send: HashSet::new(),
            probe_nonce_floor: 0,
            next_ping_at: now + ping_interval,
            nonce_counter: 0,
            wait: None,
            outstanding_snapshots: VecDeque::new(),
            hello_seq: 0,
            awaiting_decision: VecDeque::new(),
            deferred_hello_seq: 0,
            peer_capabilities: 0,
            hello_deadline: None,
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// #121/#166: update the liveness timeout on a LIVE machine (adapter
    /// command channel on config reload). Outstanding pings keep their
    /// send timestamps; the new value applies to subsequent deadline
    /// checks immediately. #166: the ping SCHEDULE is rescheduled too —
    /// previously next_ping_at stayed on the old interval, so a lowered
    /// timeout was silently inactive until the old schedule fired
    /// (dead-peer detection delayed by up to the old interval). When no
    /// ping is outstanding, a probe is armed at once so the new timeout
    /// is enforced from now.
    pub fn set_liveness_timeout(&mut self, timeout: Duration, now: Instant) {
        self.cfg.liveness_timeout = timeout;
        // #181: an existing deferred client wait uses the NEW local cap
        // from its ORIGINAL start, not a deadline frozen at HelloAck time.
        if let Some(wait) = &mut self.wait {
            let cap = self.cfg.arbitration_wait_cap(wait.hint_secs);
            wait.deadline = wait.started_at + Duration::from_secs(u64::from(cap));
        }
        let interval = self.cfg.ping_interval();
        self.next_ping_at = self.next_ping_at.min(now + interval);
        if self.outstanding_pings.is_empty() {
            self.next_ping_at = now;
        }
    }

    /// #129: arm the Hello deadline (server role, AwaitHello state) —
    /// called by the adapter when the control stream opens. A connection
    /// that never sends a Hello must not hold its permits indefinitely.
    pub fn arm_hello_deadline(&mut self, now: Instant) {
        if self.role == Role::Server && self.state == State::AwaitHello {
            self.hello_deadline = Some(now + self.cfg.hello_timeout);
        }
    }

    pub fn handle(&mut self, event: Event) -> Vec<Action> {
        let mut actions = Vec::new();
        match event {
            Event::Frame {
                now,
                msg_type,
                seq,
                payload,
            } => self.on_frame(now, msg_type, seq, &payload, &mut actions),
            Event::Tick { now } => self.on_tick(now, &mut actions),
            Event::PushSnapshot { routes } => self.on_push_snapshot(routes, &mut actions),
            Event::HelloDecision { seq, decision } => {
                self.on_hello_decision(seq, decision, &mut actions)
            }
            Event::SnapshotDecision {
                seq,
                accepted,
                rejected,
            } => self.on_snapshot_decision(seq, accepted, rejected, &mut actions),
            Event::SnapshotDropped { seq } => self.on_snapshot_dropped(seq),
            Event::ArbitrationResolved { outcome } => {
                self.on_arbitration_resolved(outcome, &mut actions)
            }
            Event::Probe { nonce } => self.on_probe(nonce, &mut actions),
            Event::ProbeSent { nonce } => self.on_probe_sent(nonce),
            Event::ProbeAborted { nonce } => self.on_probe_aborted(nonce),
        }
        actions
    }

    // ------------------------------------------------------------------
    // sending
    // ------------------------------------------------------------------

    /// Enqueue a message send, assigning the next seq. When the next seq
    /// would exceed the threshold, send the SEQ_EXHAUSTED farewell instead
    /// (with that next seq) and close gracefully (#91 §5).
    fn send(&mut self, msg: Message, actions: &mut Vec<Action>) {
        if self.state == State::Closed {
            return;
        }
        if self.seq_send > self.cfg.seq_close_threshold {
            let seq = self.seq_send;
            self.seq_send = self.seq_send.wrapping_add(1);
            actions.push(Action::Send {
                seq,
                msg: Message::Result(ResultMsg {
                    in_reply_to: 0,
                    code: ErrorCode::SeqExhausted as i32,
                    detail: "sequence space exhausted — reconnect".into(),
                }),
            });
            actions.push(Action::Close(CloseReason::SeqExhausted));
            self.state = State::Closed;
            return;
        }
        let seq = self.seq_send;
        self.seq_send += 1;
        actions.push(Action::Send { seq, msg });
    }

    fn send_result(
        &mut self,
        code: ErrorCode,
        detail: String,
        in_reply_to: u32,
        actions: &mut Vec<Action>,
    ) {
        self.send(
            Message::Result(ResultMsg {
                in_reply_to,
                code: code as i32,
                detail,
            }),
            actions,
        );
    }

    fn protocol_error(&mut self, actions: &mut Vec<Action>, msg: String) {
        actions.push(Action::Close(CloseReason::ProtocolError(msg)));
        self.state = State::Closed;
    }

    fn fresh_nonce(&mut self) -> u64 {
        self.nonce_counter += 1;
        self.nonce_counter
    }

    fn capabilities_intersection(&self) -> u64 {
        self.peer_capabilities & self.cfg.local_capabilities
    }

    // ------------------------------------------------------------------
    // receiving
    // ------------------------------------------------------------------

    fn on_frame(
        &mut self,
        now: Instant,
        msg_type: u8,
        seq: u32,
        payload: &[u8],
        actions: &mut Vec<Action>,
    ) {
        if self.state == State::Closed {
            return;
        }
        // Strict +1 per frame (known or unknown type). A gap, a replay, or
        // a wrap without prior SEQ_EXHAUSTED notice → protocol-error close.
        if seq != self.seq_recv {
            self.protocol_error(
                actions,
                format!("seq mismatch: expected {}, got {seq}", self.seq_recv),
            );
            return;
        }
        self.seq_recv = self.seq_recv.wrapping_add(1);

        // #112: receiver-side seq-exhaustion enforcement, symmetric with
        // the sender (#91 §5): beyond the close threshold the only
        // acceptable frame is the SEQ_EXHAUSTED farewell (unsolicited
        // Result, in_reply_to == 0). Anything else — including a wrapped
        // seq — is a protocol error. With this check seq_recv can never
        // advance past the threshold, so the wrap case is unreachable by
        // construction (previously only the sender enforced the threshold
        // while PROTOCOL.md claimed the receiver does too).
        if seq > self.cfg.seq_close_threshold {
            let is_farewell = msg_type == proto::msg_type::RESULT
                && proto::ResultMsg::decode(payload)
                    .map(|r| r.code == ErrorCode::SeqExhausted as i32 && r.in_reply_to == 0)
                    .unwrap_or(false);
            if !is_farewell {
                self.protocol_error(
                    actions,
                    format!(
                        "seq {seq} beyond the exhaustion threshold without a SEQ_EXHAUSTED farewell"
                    ),
                );
                return;
            }
        }

        // #104/#164: bound the work an adversarial snapshot message can
        // force BEFORE decoding — count repeated elements on the raw
        // bytes with an early bail, for BOTH snapshot types and BOTH
        // roles. The original #104 cap covered only server-role
        // RouteSnapshot; SnapshotAck (both roles) and client-role
        // RouteSnapshot decoded unbounded Vecs before the role/state
        // match rejected them — ~33-70x allocation amplification per
        // 1 MiB frame (#164). Hard cap: 4× the soft cap, min 256;
        // SnapshotAck counts accepted (tag 1) + rejected (tag 2)
        // COLLECTIVELY (a legit ack's total equals its snapshot's route
        // count; the client self-tunes cfg.max_snapshot_routes from its
        // sent snapshots in on_push_snapshot).
        let hard = (self.cfg.max_snapshot_routes as usize)
            .saturating_mul(4)
            .max(256);
        match msg_type {
            proto::msg_type::ROUTE_SNAPSHOT => {
                if frame::count_fields_capped(payload, 1, hard).is_none() {
                    self.protocol_error(
                        actions,
                        format!("snapshot exceeds the hard route cap ({hard})"),
                    );
                    return;
                }
            }
            proto::msg_type::SNAPSHOT_ACK => {
                let Some(accepted) = frame::count_fields_capped(payload, 1, hard) else {
                    self.protocol_error(
                        actions,
                        format!("snapshot ack exceeds the hard route cap ({hard})"),
                    );
                    return;
                };
                if frame::count_fields_capped(payload, 2, hard.saturating_sub(accepted)).is_none() {
                    self.protocol_error(
                        actions,
                        format!("snapshot ack exceeds the hard route cap ({hard})"),
                    );
                    return;
                }
            }
            _ => {}
        }

        // #164: reject known wrong-direction message types by header
        // BEFORE payload decode — same external behavior as the
        // role/state match (protocol-error close) without the
        // allocation. Ping/Pong/Result are bidirectional; unknown types
        // still take the skip path below.
        let wrong_direction = match self.role {
            Role::Server => {
                matches!(
                    msg_type,
                    proto::msg_type::HELLO_ACK | proto::msg_type::SNAPSHOT_ACK
                )
            }
            Role::Client => {
                matches!(
                    msg_type,
                    proto::msg_type::HELLO | proto::msg_type::ROUTE_SNAPSHOT
                )
            }
        };
        if wrong_direction {
            self.protocol_error(
                actions,
                format!("wrong-direction message type {msg_type:#04x}"),
            );
            return;
        }

        let msg = match proto::decode_message(msg_type, payload) {
            Ok(Some(m)) => m,
            Ok(None) => {
                actions.push(Action::UnknownTypeSkipped {
                    msg_type,
                    seq,
                    len: payload.len(),
                });
                return;
            }
            Err(_) => {
                self.protocol_error(actions, format!("malformed message type {msg_type:#04x}"));
                return;
            }
        };

        // Ping/Pong/Result are handled in every state, both roles.
        match &msg {
            Message::Ping(l) => {
                // Pong carries the same nonce; Pong is never answered.
                self.send(Message::Pong(l.clone()), actions);
                return;
            }
            Message::Pong(l) => {
                let regular = self
                    .outstanding_pings
                    .iter()
                    .position(|(n, _)| *n == l.nonce);
                let probe = self.outstanding_probes.iter().position(|n| *n == l.nonce);
                if let Some(pos) = regular {
                    self.outstanding_pings.remove(pos);
                } else if let Some(pos) = probe {
                    self.outstanding_probes.remove(pos);
                } else {
                    // Unmatched/late Pong: ignored, never answered.
                    return;
                }
                // #110: carry the frame-arrival time (on_frame's `now`,
                // stamped by the reader at TCP read) through to the adapter.
                // Probe Pongs go to the arbitrator; ordinary Pongs simply
                // find no matching arbitration nonce there.
                actions.push(Action::PongMatched {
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

        match (self.role, self.state, &msg) {
            // ── client role ────────────────────────────────────────────
            (Role::Client, State::AwaitHelloAck, Message::HelloAck(ack)) => {
                if ack.wait_hint_secs == 0 {
                    self.state = State::Established;
                    actions.push(Action::ReadyForSnapshot);
                } else {
                    self.state = State::AwaitFinalAck;
                    let cap_secs = self.cfg.arbitration_wait_cap(ack.wait_hint_secs);
                    self.wait = Some(ClientWait {
                        started_at: now,
                        hint_secs: ack.wait_hint_secs,
                        deadline: now + Duration::from_secs(u64::from(cap_secs)),
                    });
                }
            }
            (Role::Client, State::AwaitFinalAck, Message::HelloAck(ack)) => {
                if ack.wait_hint_secs == 0 {
                    self.state = State::Established;
                    self.wait = None;
                    actions.push(Action::ReadyForSnapshot);
                } else {
                    self.protocol_error(actions, "repeated wait-HelloAck".into());
                }
            }
            (Role::Client, State::Established, Message::SnapshotAck(ack)) => {
                // #113: SnapshotAck carries no in_reply_to — correlation
                // is FIFO over the ordered control stream (one ack per
                // snapshot, in order). This assumption is documented in
                // PROTOCOL.md; the popped seq is discarded by design.
                if self.outstanding_snapshots.pop_front().is_none() {
                    self.protocol_error(actions, "SnapshotAck without outstanding snapshot".into());
                    return;
                }
                actions.push(Action::SnapshotApplied {
                    accepted: ack.accepted.iter().filter_map(route_key).collect(),
                    rejected: ack.rejected.iter().map(rejected_route).collect(),
                });
            }
            // ── server role ────────────────────────────────────────────
            (Role::Server, State::AwaitHello, Message::Hello(h)) => {
                if !is_valid_client_label(&h.client_id) {
                    let detail = "invalid client_id".to_string();
                    self.send_result(ErrorCode::LabelInvalid, detail.clone(), seq, actions);
                    actions.push(Action::Close(CloseReason::Rejected {
                        code: ErrorCode::LabelInvalid,
                        detail,
                    }));
                    self.state = State::Closed;
                    return;
                }
                self.peer_capabilities = h.capabilities;
                self.state = State::AwaitHelloDecision;
                actions.push(Action::HelloReceived {
                    seq,
                    client_id: h.client_id.clone(),
                    capabilities: h.capabilities,
                });
            }
            (Role::Server, State::AwaitSnapshot, Message::RouteSnapshot(_))
            | (Role::Server, State::Established, Message::RouteSnapshot(_)) => {
                match self.parse_snapshot(payload) {
                    Ok((routes, malformed)) => {
                        // #113: track the seq so the adapter's
                        // SnapshotDecision can be correlated.
                        self.awaiting_decision.push_back(seq);
                        actions.push(Action::SnapshotReceived {
                            seq,
                            routes,
                            malformed,
                        })
                    }
                    Err(detail) => self.protocol_error(actions, detail),
                }
            }
            // Everything else violates the choreography → protocol error.
            _ => self.protocol_error(
                actions,
                format!(
                    "unexpected message type {msg_type:#04x} in state {:?}",
                    self.state
                ),
            ),
        }
    }

    fn on_result(&mut self, r: &ResultMsg, actions: &mut Vec<Action>) {
        let code = ErrorCode::from_raw(r.code);
        actions.push(Action::ResultReceived {
            code: r.code,
            detail: r.detail.clone(),
            in_reply_to: r.in_reply_to,
        });
        let terminal = match (self.role, self.state, code) {
            // The peer's seq-exhaustion farewell: log and reconnect.
            (_, _, Some(ErrorCode::SeqExhausted)) => Some(CloseReason::SeqExhausted),
            // A rejected Hello is terminal for the client — but only
            // when the Result actually answers OUR Hello (#113:
            // correlation via in_reply_to). An uncorrelated Result is
            // surfaced via ResultReceived but must not terminate the
            // negotiation. (The unsolicited SEQ_EXHAUSTED farewell,
            // in_reply_to == 0, is handled by the arm above.)
            (Role::Client, State::AwaitHelloAck | State::AwaitFinalAck, Some(c)) => {
                if r.in_reply_to == self.hello_seq {
                    Some(CloseReason::Rejected {
                        code: c,
                        detail: r.detail.clone(),
                    })
                } else {
                    None
                }
            }
            (Role::Client, State::Established, Some(ErrorCode::Superseded)) => {
                Some(CloseReason::Superseded)
            }
            _ => None,
        };
        if let Some(reason) = terminal {
            actions.push(Action::Close(reason));
            self.state = State::Closed;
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
            // Unknown-content check on the raw identity bytes.
            if let Some(raw) = identity_raw.first() {
                match frame::has_unknown_content::<proto::Identity>(raw) {
                    Ok(true) => {
                        reject("unknown_identity_content", &mut malformed);
                        continue;
                    }
                    Ok(false) => {}
                    Err(_) => {
                        reject("malformed_identity", &mut malformed);
                        continue;
                    }
                }
            }
            match identity.to_key() {
                Ok(k) => routes.push(k),
                Err(detail) => reject(detail, &mut malformed),
            }
        }
        Ok((routes, malformed))
    }

    // ------------------------------------------------------------------
    // timers
    // ------------------------------------------------------------------

    fn on_tick(&mut self, now: Instant, actions: &mut Vec<Action>) {
        if self.state == State::Closed {
            return;
        }
        // Ping schedule: interval = liveness_timeout/3, both directions.
        if now >= self.next_ping_at {
            self.next_ping_at = now + self.cfg.ping_interval();
            let nonce = self.fresh_nonce();
            self.outstanding_pings.push_back((nonce, now));
            self.send(Message::Ping(Liveness { nonce }), actions);
            if self.state == State::Closed {
                return; // the seq-exhaustion farewell closed us
            }
        }
        // Liveness: the oldest unanswered ping older than the timeout → dead.
        // #230: ONE termination action — Close carries the reason; the old
        // duplicate PeerDead action made adapters return before the Close
        // was ever processed (two sources of truth, dead logging arms).
        if let Some((_, sent)) = self.outstanding_pings.front() {
            if now.saturating_duration_since(*sent) > self.cfg.liveness_timeout {
                actions.push(Action::Close(CloseReason::PeerDead));
                self.state = State::Closed;
                return;
            }
        }
        // #129: Hello deadline — a pre-Hello connection answers pings and
        // would otherwise hold its permits (control semaphore, drivers
        // entry, data permit) forever.
        if self.role == Role::Server && self.state == State::AwaitHello {
            if let Some(d) = self.hello_deadline {
                if now >= d {
                    self.protocol_error(
                        actions,
                        "no Hello within the hello deadline (#129)".into(),
                    );
                    return;
                }
            }
        }
        // Client arbitration wait cap: min(hint, absolute cap, 4× local timeout).
        if self.state == State::AwaitFinalAck {
            if let Some(wait) = &self.wait {
                if now >= wait.deadline {
                    actions.push(Action::Close(CloseReason::WaitExpired));
                    self.state = State::Closed;
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // adapter-driven events
    // ------------------------------------------------------------------

    fn on_push_snapshot(&mut self, routes: Vec<RouteKey>, actions: &mut Vec<Action>) {
        // #229: dropped unless Established — the adapter re-sends the
        // current routes on ReadyForSnapshot, so a deferred contender's
        // newer desired state is picked up at establishment.
        if self.role != Role::Client || self.state != State::Established {
            return;
        }
        // #164: self-tune the inbound SnapshotAck hard cap from the
        // snapshots we actually send — a legit ack's element total equals
        // its snapshot's route count, so the cap (4× this, min 256)
        // always accommodates legit acks with 4x margin while bounding
        // adversarial allocation.
        self.cfg.max_snapshot_routes = self.cfg.max_snapshot_routes.max(routes.len() as u32);
        let seq = self.seq_send;
        let snapshot = RouteSnapshot {
            routes: routes.iter().map(Route::from_key).collect(),
        };
        self.send(Message::RouteSnapshot(snapshot), actions);
        if self.state != State::Closed {
            self.outstanding_snapshots.push_back(seq);
        }
    }

    fn on_hello_decision(&mut self, seq: u32, decision: HelloDecision, actions: &mut Vec<Action>) {
        if self.role != Role::Server || self.state != State::AwaitHelloDecision {
            return;
        }
        match decision {
            HelloDecision::Accept => {
                self.send(
                    Message::HelloAck(HelloAck {
                        capabilities: self.capabilities_intersection(),
                        wait_hint_secs: 0,
                    }),
                    actions,
                );
                if self.state != State::Closed {
                    self.state = State::AwaitSnapshot;
                }
            }
            HelloDecision::Wait { hint_secs } => {
                self.send(
                    Message::HelloAck(HelloAck {
                        capabilities: self.capabilities_intersection(),
                        wait_hint_secs: hint_secs,
                    }),
                    actions,
                );
                if self.state != State::Closed {
                    self.state = State::Deferred;
                    self.deferred_hello_seq = seq;
                }
            }
            HelloDecision::Reject { code, detail } => {
                self.send_result(code, detail.clone(), seq, actions);
                actions.push(Action::Close(CloseReason::Rejected { code, detail }));
                self.state = State::Closed;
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
        actions: &mut Vec<Action>,
    ) {
        if self.role != Role::Server {
            return;
        }
        if self.state != State::AwaitSnapshot && self.state != State::Established {
            return;
        }
        // #113: the decision must correlate to a snapshot we actually
        // received (membership, not strict FIFO). Deliberate adapter drops
        // remove their entry via Event::SnapshotDropped (#231), so an
        // uncorrelated decision is always a protocol error.
        if !self.awaiting_decision.contains(&seq) {
            self.protocol_error(
                actions,
                format!("snapshot decision for uncorrelated seq {seq}"),
            );
            return;
        }
        self.awaiting_decision.retain(|&s| s != seq);
        let first = self.state == State::AwaitSnapshot;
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
        self.send(Message::SnapshotAck(ack), actions);
        if first && self.state != State::Closed {
            self.state = State::Established;
        }
    }

    fn on_arbitration_resolved(&mut self, outcome: ArbitrationOutcome, actions: &mut Vec<Action>) {
        if self.role != Role::Server || self.state != State::Deferred {
            return;
        }
        match outcome {
            ArbitrationOutcome::Accept => {
                self.send(
                    Message::HelloAck(HelloAck {
                        capabilities: self.capabilities_intersection(),
                        wait_hint_secs: 0,
                    }),
                    actions,
                );
                if self.state != State::Closed {
                    self.state = State::AwaitSnapshot;
                }
            }
            ArbitrationOutcome::Superseded => {
                let detail = "a live connection holds this owner key".to_string();
                self.send_result(
                    ErrorCode::Superseded,
                    detail.clone(),
                    self.deferred_hello_seq,
                    actions,
                );
                actions.push(Action::Close(CloseReason::Superseded));
                self.state = State::Closed;
            }
        }
    }

    fn on_probe(&mut self, nonce: u64, actions: &mut Vec<Action>) {
        // #181: a stale Probe that overtakes its cancellation is inert.
        // Arbitrator nonces increase, so the floor needs no growing
        // tombstone set. Even without this check, probes never enter the
        // generic PeerDead path and the arbitrator has no active deadline.
        if self.state == State::Closed || nonce <= self.probe_nonce_floor {
            return;
        }
        // Queueing does not start the response window. ProbeSent enables
        // matching separately from ordinary pings; the arbitrator owns the
        // actual transmission timestamp and response deadline.
        self.probes_awaiting_send.insert(nonce);
        self.send(Message::Ping(Liveness { nonce }), actions);
        if self.state == State::Closed {
            self.probes_awaiting_send.remove(&nonce);
        }
    }

    fn on_probe_sent(&mut self, nonce: u64) {
        if self.state == State::Closed || nonce <= self.probe_nonce_floor {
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

/// Extract a RouteKey from a received Route (client-side ack processing).
/// Routes that cannot name a key are dropped here — the server echoes back
/// only what it accepted, so this is defensive.
fn route_key(route: &Route) -> Option<RouteKey> {
    route.identity.as_ref()?.to_key().ok()
}

fn rejected_route(r: &Rejected) -> RejectedRoute {
    RejectedRoute {
        key: r.identity.as_ref().and_then(route_key).unwrap_or(RouteKey {
            port: 0,
            hostname: None,
        }),
        // #232: unknown codes stay unknown (None) with the raw value
        // preserved — never misreported as Ok.
        code: ErrorCode::from_raw(r.code),
        raw_code: r.code,
        detail: r.detail.clone(),
    }
}

#[cfg(test)]
mod tests;
