//! The client-role protocol machine: the Hello/HelloAck
//! choreography, the arbitration wait, snapshot push and SnapshotAck
//! correlation. Sans-I/O like the server machine: `handle(Event) ->
//! Vec<Action>`, all times arrive with events, no I/O, no clock reads.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::control::proto::{self, ErrorCode, Hello, Message, ResultMsg, Route, RouteSnapshot};
use crate::RouteKey;

use super::core::{ChannelCore, PingMatch, Prelude};
use super::{CloseReason, Config, CoreAction, RejectedRoute};

/// Client-role events: the events the client adapter can send.
#[derive(Clone, Debug)]
pub enum ClientEvent {
    /// One complete frame arrived (header already validated by the adapter
    /// against `Config::max_frame_payload`). `now` is the adapter's clock.
    Frame {
        now: Instant,
        msg_type: u8,
        seq: u32,
        payload: Vec<u8>,
    },
    /// Adapter timer tick — drives the ping schedule, the liveness deadline
    /// and the arbitration wait cap. `pong_arrivals` is the read-time
    /// Pong arrival snapshot the adapter attaches: the machine
    /// reconciles queued-but-timely Pongs itself and never has its
    /// tick logic dropped adapter-side.
    Tick {
        now: Instant,
        pong_arrivals: HashMap<u64, Instant>,
    },
    /// Adapter feedback: the write of the frame with this seq completed
    /// at `at` (write-completion time). Queued immediately after the
    /// write, before any frame read afterwards is processed. Arms the
    /// liveness deadline of the matching ping and the HelloAck
    /// deadline of the Hello.
    Sent { seq: u32, at: Instant },
    /// Local desired state changed → push a snapshot.
    /// DROPPED unless the connection is Established (not "held") —
    /// the client adapter re-sends the current routes when it receives
    /// ReadyForSnapshot at establishment, so the latest desired state
    /// always wins and nothing is lost.
    PushSnapshot { routes: Vec<RouteKey> },
}

/// Client-role actions: no server-only variants, so the client
/// adapter needs no unreachable arms.
#[derive(Clone, Debug, PartialEq)]
pub enum ClientAction {
    /// Write this message as one frame with the given seq.
    Send { seq: u32, msg: Message },
    /// Tear the connection down; the adapter logs the reason.
    Close(CloseReason),
    /// Registered — the first snapshot may be sent now.
    ReadyForSnapshot,
    /// SnapshotAck arrived for the oldest outstanding snapshot (FIFO
    /// correlation — the channel is ordered).
    SnapshotApplied {
        accepted: Vec<RouteKey>,
        rejected: Vec<RejectedRoute>,
    },
    /// A Result arrived. `code` is the raw wire value.
    ResultReceived {
        code: i32,
        detail: String,
        in_reply_to: u32,
    },
    /// A Pong matched an outstanding ping — liveness proof. `at` is the
    /// FRAME-ARRIVAL time carried from the reader, not the processing
    /// time — under queue backlog the two differ.
    PongMatched { nonce: u64, at: Instant },
    /// Unknown message type skipped via its length prefix (counted/logged
    /// by the adapter).
    UnknownTypeSkipped { msg_type: u8, seq: u32, len: usize },
}

impl From<CoreAction> for ClientAction {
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

/// Client arbitration wait: the deadline, original start and
/// server hint were three independent fields meaningful only in the
/// AwaitFinalAck state — one struct makes the combination explicit and
/// unrepresentable elsewhere. Since the wait lives INSIDE the
/// state (`ClientState::AwaitFinalAck { wait }`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClientWait {
    /// Original wait start — the deadline recomputes from HERE when the
    /// local cap changes, not from a frozen HelloAck-time deadline.
    started_at: Instant,
    /// The server's wait hint (bounded by the local cap).
    hint_secs: u32,
    deadline: Instant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClientState {
    /// Waiting for the HelloAck; `hello_seq` correlates a terminal
    /// Result (in_reply_to) against our Hello. `started_at` arms the
    /// HelloAck deadline (the liveness timeout, measured from the
    /// Hello's CONFIRMED transmission — adapter Sent feedback): a
    /// server that answers pings but withholds the HelloAck would
    /// otherwise park the client connected-but-unregistered
    /// indefinitely — liveness only fires on UNANSWERED pings. None
    /// until the Hello write is confirmed; the deadline check waits
    /// for it (a stalled Hello write is bounded by the write stall
    /// timeout, which tears the connection down on failure).
    AwaitHelloAck {
        hello_seq: u32,
        started_at: Option<Instant>,
    },
    /// Deferred by arbitration; the wait data and the Hello seq live
    /// in the state.
    AwaitFinalAck { wait: ClientWait, hello_seq: u32 },
    /// Registered. Every snapshot is FULL desired state, so at most
    /// one is outstanding: a push while one awaits its ack parks the
    /// newer routes (replacing any older parked value — nothing is
    /// lost) and they are sent when the ack arrives. A server that
    /// never acks therefore cannot grow client state without bound.
    Established {
        /// The one sent-but-unacked snapshot and any routes parked
        /// behind it; None means idle (no snapshot outstanding), so
        /// the type cannot represent parked routes without an ack
        /// owner.
        in_flight: Option<SnapshotInFlight>,
    },
}

/// A snapshot sent but not yet acked, plus the newer desired state
/// parked while it is outstanding. The outstanding seq is deliberately
/// not stored: SnapshotAck correlation is FIFO over the ordered control
/// stream (PROTOCOL.md), so the Option's presence IS the correlation
/// and the seq value would be dead weight.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SnapshotInFlight {
    /// Latest desired routes parked while the snapshot is
    /// outstanding — sent on the next SnapshotAck.
    pending_routes: Option<Vec<RouteKey>>,
}

/// Client-only policy: no additional absolute cap on the arbitration
/// wait — the effective cap is then min(hint, 4× liveness timeout).
/// Production passes this; tests lower it.
pub const NO_WAIT_CAP: u32 = u32::MAX;

/// The client-role machine. Owns the shared [`ChannelCore`] plus the
/// client-only state; `Closed` is the core's flag, not a state.
pub struct ClientMachine {
    core: ChannelCore,
    state: ClientState,
    /// Additional absolute cap on the arbitration wait (client-only
    /// policy — the shared Config carries only what both roles read).
    max_wait_secs: u32,
}

impl ClientMachine {
    /// Construction emits the Hello send action (seq 1).
    pub fn new(
        cfg: Config,
        now: Instant,
        client_id: String,
        capabilities: u64,
        // client-only policy: the additional absolute cap on the
        // arbitration wait (NO_WAIT_CAP disables it).
        max_wait_secs: u32,
    ) -> (Self, Vec<ClientAction>) {
        let mut core = ChannelCore::new(cfg, now);
        let mut actions = Vec::new();
        // The Hello's seq correlates a terminal Result (in_reply_to).
        // A fresh core always sends — the farewell path needs
        // seq_send > seq_close_threshold, unreachable at seq 1.
        let hello_seq = core.send(
            Message::Hello(Hello {
                capabilities,
                client_id,
            }),
            &mut actions,
        );
        let m = Self {
            core,
            state: ClientState::AwaitHelloAck {
                hello_seq,
                started_at: None,
            },
            max_wait_secs,
        };
        (m, actions)
    }

    /// Bound a server wait hint by both the additional absolute cap
    /// and 4× the LOCAL liveness timeout. The latter covers queue +
    /// bounded write + response + margin and automatically follows live
    /// timing reloads; a malicious server cannot extend the wait beyond
    /// it. (Client-only policy — moved off the shared Config.)
    fn arbitration_wait_cap(&self, hint_secs: u32) -> u32 {
        let local_cap = self
            .core
            .cfg
            .liveness_timeout
            .as_secs()
            .saturating_mul(4)
            .clamp(1, u32::MAX as u64) as u32;
        hint_secs.min(self.max_wait_secs).min(local_cap)
    }

    pub fn is_closed(&self) -> bool {
        self.core.is_closed()
    }

    /// The live machine configuration — the single source of truth
    /// (the driver reads it here instead of keeping its own copy).
    pub fn config(&self) -> &Config {
        self.core.config()
    }

    /// update the liveness timeout on a LIVE machine (adapter
    /// command channel on config reload). an existing deferred
    /// client wait uses the NEW local cap from its ORIGINAL start, not a
    /// deadline frozen at HelloAck time.
    pub fn set_liveness_timeout(&mut self, timeout: Duration, now: Instant) {
        self.core.set_liveness_timeout(timeout, now);
        // copy the hint out first: the &self cap computation below
        // would conflict with a live &mut state borrow
        let hint = match &self.state {
            ClientState::AwaitFinalAck { wait, .. } => wait.hint_secs,
            _ => return,
        };
        let cap = self.arbitration_wait_cap(hint);
        if let ClientState::AwaitFinalAck { wait, .. } = &mut self.state {
            wait.deadline = wait.started_at + Duration::from_secs(u64::from(cap));
        }
    }

    pub fn handle(&mut self, event: ClientEvent) -> Vec<ClientAction> {
        let mut actions = Vec::new();
        match event {
            ClientEvent::Frame {
                now,
                msg_type,
                seq,
                payload,
            } => self.on_frame(now, msg_type, seq, &payload, &mut actions),
            ClientEvent::Tick { now, pong_arrivals } => {
                self.on_tick(now, &pong_arrivals, &mut actions)
            }
            ClientEvent::Sent { seq, at } => self.on_sent(seq, at),
            ClientEvent::PushSnapshot { routes } => self.on_push_snapshot(routes, &mut actions),
        }
        actions
    }

    /// Transmission feedback (see [`ClientEvent::Sent`]). Arms the
    /// core ping deadline and, for the Hello, the HelloAck deadline —
    /// both measured from the confirmed write, not from the decision.
    fn on_sent(&mut self, seq: u32, at: Instant) {
        self.core.on_sent(seq, at);
        if let ClientState::AwaitHelloAck {
            hello_seq,
            started_at,
        } = &mut self.state
        {
            if *hello_seq == seq {
                *started_at = Some(at);
            }
        }
    }

    fn on_frame(
        &mut self,
        now: Instant,
        msg_type: u8,
        seq: u32,
        payload: &[u8],
        actions: &mut Vec<ClientAction>,
    ) {
        // wrong-direction types rejected by header before decode.
        const FORBIDDEN: &[u8] = &[proto::msg_type::HELLO, proto::msg_type::ROUTE_SNAPSHOT];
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
                    // Unmatched Pong: ignored, never answered.
                    PingMatch::Unmatched => return,
                }
                // carry the frame-arrival time (on_frame's `now`,
                // stamped by the reader at TCP read) through to the adapter.
                actions.push(ClientAction::PongMatched {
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

        // HelloAck answers our Hello (AwaitHelloAck) or ends the
        // arbitration wait (AwaitFinalAck).
        if let Message::HelloAck(ack) = &msg {
            match &self.state {
                ClientState::AwaitHelloAck { hello_seq, .. } => {
                    let hello_seq = *hello_seq;
                    if ack.wait_hint_secs == 0 {
                        self.mark_established(actions);
                    } else {
                        let cap_secs = self.arbitration_wait_cap(ack.wait_hint_secs);
                        self.state = ClientState::AwaitFinalAck {
                            wait: ClientWait {
                                started_at: now,
                                hint_secs: ack.wait_hint_secs,
                                deadline: now + Duration::from_secs(u64::from(cap_secs)),
                            },
                            hello_seq,
                        };
                    }
                }
                ClientState::AwaitFinalAck { .. } => {
                    if ack.wait_hint_secs == 0 {
                        self.mark_established(actions);
                    } else {
                        self.core
                            .protocol_error(actions, "repeated wait-HelloAck".into());
                    }
                }
                _ => self.core.protocol_error(
                    actions,
                    format!(
                        "unexpected message type {msg_type:#04x} in state {:?}",
                        self.state
                    ),
                ),
            }
            return;
        }

        // SnapshotAck correlates FIFO over the ordered control stream.
        if let Message::SnapshotAck(ack) = &msg {
            // Guard first: the error message reads the state, which
            // the mutable borrow below would conflict with.
            if !matches!(self.state, ClientState::Established { .. }) {
                self.core.protocol_error(
                    actions,
                    format!(
                        "unexpected message type {msg_type:#04x} in state {:?}",
                        self.state
                    ),
                );
                return;
            }
            let ClientState::Established { in_flight } = &mut self.state else {
                // guarded above
                return;
            };
            // SnapshotAck carries no in_reply_to — correlation
            // is FIFO over the ordered control stream (one ack per
            // snapshot, in order). With at most one snapshot
            // outstanding the correlation is the Option itself.
            // This assumption is documented in PROTOCOL.md.
            let Some(flight) = in_flight.take() else {
                self.core
                    .protocol_error(actions, "SnapshotAck without outstanding snapshot".into());
                return;
            };
            let pending = flight.pending_routes;
            actions.push(ClientAction::SnapshotApplied {
                accepted: ack.accepted.iter().filter_map(route_key).collect(),
                rejected: ack.rejected.iter().map(rejected_route).collect(),
            });
            // a parked newer desired state goes out now that the
            // previous snapshot was acked.
            if let Some(routes) = pending {
                self.on_push_snapshot(routes, actions);
            }
            return;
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

    fn on_result(&mut self, r: &ResultMsg, actions: &mut Vec<ClientAction>) {
        let code = ErrorCode::from_raw(r.code);
        actions.push(ClientAction::ResultReceived {
            code: r.code,
            detail: r.detail.clone(),
            in_reply_to: r.in_reply_to,
        });
        let terminal = match (&self.state, code) {
            // The peer's seq-exhaustion farewell: log and reconnect.
            (_, Some(ErrorCode::SeqExhausted)) => Some(CloseReason::SeqExhausted),
            // A rejected Hello is terminal for the client — but only
            // when the Result actually answers OUR Hello (
            // correlation via in_reply_to). An uncorrelated Result is
            // surfaced via ResultReceived but must not terminate the
            // negotiation. (The unsolicited SEQ_EXHAUSTED farewell,
            // in_reply_to == 0, is handled by the arm above.)
            (
                ClientState::AwaitHelloAck { hello_seq, .. }
                | ClientState::AwaitFinalAck { hello_seq, .. },
                Some(c),
            ) => {
                if r.in_reply_to == *hello_seq {
                    Some(CloseReason::Rejected {
                        code: c,
                        detail: r.detail.clone(),
                    })
                } else {
                    None
                }
            }
            (ClientState::Established { .. }, Some(ErrorCode::Superseded)) => {
                Some(CloseReason::Superseded)
            }
            _ => None,
        };
        if let Some(reason) = terminal {
            actions.push(ClientAction::Close(reason));
            self.core.close();
        }
    }

    fn on_tick(
        &mut self,
        now: Instant,
        pong_arrivals: &HashMap<u64, Instant>,
        actions: &mut Vec<ClientAction>,
    ) {
        // Enforcement pass first (check-then-act): every deadline is
        // evaluated before any emit — adapters process Send before
        // Close, so emitting a Ping first would delay a Close behind
        // a bounded write. core.on_tick runs the same pass for
        // liveness before its ping schedule.
        // HelloAck deadline: the liveness timeout measured from the
        // Hello's confirmed transmission. Derived at tick time from
        // the CURRENT timeout, so a live timing reload moves it like
        // the arbitration wait cap. Not armed before the Sent
        // feedback — an unconfirmed Hello write cannot expire here.
        if let ClientState::AwaitHelloAck {
            started_at: Some(started),
            ..
        } = &self.state
        {
            if now >= *started + self.core.cfg.liveness_timeout {
                actions.push(ClientAction::Close(CloseReason::HelloAckTimeout));
                self.core.close();
                return;
            }
        }
        // Client arbitration wait cap: min(hint, absolute cap, 4× local timeout).
        if let ClientState::AwaitFinalAck { wait, .. } = &self.state {
            if now >= wait.deadline {
                actions.push(ClientAction::Close(CloseReason::WaitExpired));
                self.core.close();
                return;
            }
        }
        self.core.on_tick(now, pong_arrivals, actions);
    }

    /// Enter Established: idle, no snapshot outstanding. Emits
    /// ReadyForSnapshot so the adapter pushes the current routes.
    fn mark_established(&mut self, actions: &mut Vec<ClientAction>) {
        self.state = ClientState::Established { in_flight: None };
        actions.push(ClientAction::ReadyForSnapshot);
    }

    fn on_push_snapshot(&mut self, routes: Vec<RouteKey>, actions: &mut Vec<ClientAction>) {
        // dropped unless Established — the adapter re-sends the
        // current routes on ReadyForSnapshot, so a deferred contender's
        // newer desired state is picked up at establishment.
        let ClientState::Established { in_flight } = &mut self.state else {
            return;
        };
        if let Some(flight) = in_flight {
            // one snapshot already awaits its ack: park the newer
            // desired state (every snapshot is full state, so this
            // replaces any older parked value — nothing is lost) and
            // send it when the ack arrives.
            flight.pending_routes = Some(routes);
            return;
        }
        // self-tune the inbound SnapshotAck hard cap from the
        // snapshots we actually send — a legit ack's element total equals
        // its snapshot's route count, so the cap (4× this, min 256)
        // always accommodates legit acks with 4x margin while bounding
        // adversarial allocation.
        let tuned = self.core.cfg.max_snapshot_routes.max(routes.len() as u32);
        self.core.cfg.max_snapshot_routes = tuned;
        let snapshot = RouteSnapshot {
            routes: routes.iter().map(Route::from_key).collect(),
        };
        self.core.send(Message::RouteSnapshot(snapshot), actions);
        if !self.core.is_closed() {
            *in_flight = Some(SnapshotInFlight {
                pending_routes: None,
            });
        }
    }
}

/// Extract a RouteKey from a received Route (client-side ack processing).
/// Routes that cannot name a key are dropped here — the server echoes back
/// only what it accepted, so this is defensive.
fn route_key(route: &Route) -> Option<RouteKey> {
    route.identity.as_ref()?.to_key().ok()
}

fn rejected_route(r: &proto::Rejected) -> RejectedRoute {
    RejectedRoute {
        key: r.identity.as_ref().and_then(route_key).unwrap_or(RouteKey {
            port: 0,
            hostname: None,
        }),
        // unknown codes stay unknown (None) with the raw value
        // preserved — never misreported as Ok.
        code: ErrorCode::from_raw(r.code),
        raw_code: r.code,
        detail: r.detail.clone(),
    }
}

#[cfg(test)]
mod tests;
