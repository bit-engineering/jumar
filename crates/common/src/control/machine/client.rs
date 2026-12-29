//! The client-role protocol machine (#244): the Hello/HelloAck
//! choreography, the arbitration wait, snapshot push and SnapshotAck
//! correlation. Sans-I/O like the server machine: `handle(Event) ->
//! Vec<Action>`, all times arrive with events, no I/O, no clock reads.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::control::proto::{self, ErrorCode, Hello, Message, ResultMsg, Route, RouteSnapshot};
use crate::RouteKey;

use super::core::{ChannelCore, Prelude};
use super::{CloseReason, Config, CoreAction, RejectedRoute};

/// Client-role events (#244): the subset of the old shared `Event` the
/// client adapter can send.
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
    /// and the arbitration wait cap.
    Tick { now: Instant },
    /// Local desired state changed → push a snapshot.
    /// DROPPED unless the connection is Established (not "held", #229) —
    /// the client adapter re-sends the current routes when it receives
    /// ReadyForSnapshot at establishment, so the latest desired state
    /// always wins and nothing is lost.
    PushSnapshot { routes: Vec<RouteKey> },
}

/// Client-role actions (#244): no server-only variants, so the client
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
    /// time (#110 race 2).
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

/// Client arbitration wait (#243): the deadline, original start and
/// server hint were three independent fields meaningful only in the
/// AwaitFinalAck state — one struct makes the combination explicit and
/// unrepresentable elsewhere. Since #244 the wait lives INSIDE the
/// state (`ClientState::AwaitFinalAck { wait }`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClientWait {
    /// Original wait start — the deadline recomputes from HERE when the
    /// local cap changes (#181), not from a frozen HelloAck-time deadline.
    started_at: Instant,
    /// The server's wait hint (bounded by the local cap).
    hint_secs: u32,
    deadline: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientState {
    AwaitHelloAck,
    /// Deferred by arbitration; the wait data lives in the state (#244).
    AwaitFinalAck {
        wait: ClientWait,
    },
    Established,
}

/// The client-role machine. Owns the shared [`ChannelCore`] plus the
/// client-only state; `Closed` is the core's flag, not a state.
pub struct ClientMachine {
    core: ChannelCore,
    state: ClientState,
    /// Seqs of snapshots awaiting their SnapshotAck (FIFO).
    outstanding_snapshots: VecDeque<u32>,
    /// Seq of our Hello, for Result correlation (#113).
    hello_seq: u32,
}

impl ClientMachine {
    /// Construction emits the Hello send action (seq 1).
    pub fn new(
        cfg: Config,
        now: Instant,
        client_id: String,
        capabilities: u64,
    ) -> (Self, Vec<ClientAction>) {
        let mut m = Self {
            core: ChannelCore::new(cfg, now),
            state: ClientState::AwaitHelloAck,
            outstanding_snapshots: VecDeque::new(),
            hello_seq: 0,
        };
        let mut actions = Vec::new();
        m.core.send(
            Message::Hello(Hello {
                capabilities,
                client_id,
            }),
            &mut actions,
        );
        // #113: remember the Hello's seq so a terminal Result can be
        // correlated against it (in_reply_to).
        if let Some(ClientAction::Send { seq, .. }) = actions.last() {
            m.hello_seq = *seq;
        }
        (m, actions)
    }

    pub fn is_closed(&self) -> bool {
        self.core.is_closed()
    }

    /// #121/#166: update the liveness timeout on a LIVE machine (adapter
    /// command channel on config reload). #181: an existing deferred
    /// client wait uses the NEW local cap from its ORIGINAL start, not a
    /// deadline frozen at HelloAck time.
    pub fn set_liveness_timeout(&mut self, timeout: Duration, now: Instant) {
        self.core.set_liveness_timeout(timeout, now);
        if let ClientState::AwaitFinalAck { wait } = &mut self.state {
            let cap = self.core.cfg.arbitration_wait_cap(wait.hint_secs);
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
            ClientEvent::Tick { now } => self.on_tick(now, &mut actions),
            ClientEvent::PushSnapshot { routes } => self.on_push_snapshot(routes, &mut actions),
        }
        actions
    }

    fn on_frame(
        &mut self,
        now: Instant,
        msg_type: u8,
        seq: u32,
        payload: &[u8],
        actions: &mut Vec<ClientAction>,
    ) {
        // #164: wrong-direction types rejected by header before decode.
        const FORBIDDEN: &[u8] = &[proto::msg_type::HELLO, proto::msg_type::ROUTE_SNAPSHOT];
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
                // Unmatched/late Pong: ignored, never answered.
                if !self.core.match_ping(l.nonce) {
                    return;
                }
                // #110: carry the frame-arrival time (on_frame's `now`,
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

        match (self.state, &msg) {
            (ClientState::AwaitHelloAck, Message::HelloAck(ack)) => {
                if ack.wait_hint_secs == 0 {
                    self.state = ClientState::Established;
                    actions.push(ClientAction::ReadyForSnapshot);
                } else {
                    let cap_secs = self.core.cfg.arbitration_wait_cap(ack.wait_hint_secs);
                    self.state = ClientState::AwaitFinalAck {
                        wait: ClientWait {
                            started_at: now,
                            hint_secs: ack.wait_hint_secs,
                            deadline: now + Duration::from_secs(u64::from(cap_secs)),
                        },
                    };
                }
            }
            (ClientState::AwaitFinalAck { .. }, Message::HelloAck(ack)) => {
                if ack.wait_hint_secs == 0 {
                    self.state = ClientState::Established;
                    actions.push(ClientAction::ReadyForSnapshot);
                } else {
                    self.core
                        .protocol_error(actions, "repeated wait-HelloAck".into());
                }
            }
            (ClientState::Established, Message::SnapshotAck(ack)) => {
                // #113: SnapshotAck carries no in_reply_to — correlation
                // is FIFO over the ordered control stream (one ack per
                // snapshot, in order). This assumption is documented in
                // PROTOCOL.md; the popped seq is discarded by design.
                if self.outstanding_snapshots.pop_front().is_none() {
                    self.core
                        .protocol_error(actions, "SnapshotAck without outstanding snapshot".into());
                    return;
                }
                actions.push(ClientAction::SnapshotApplied {
                    accepted: ack.accepted.iter().filter_map(route_key).collect(),
                    rejected: ack.rejected.iter().map(rejected_route).collect(),
                });
            }
            // Everything else violates the choreography → protocol error.
            (state, _) => self.core.protocol_error(
                actions,
                format!("unexpected message type {msg_type:#04x} in state {state:?}"),
            ),
        }
    }

    fn on_result(&mut self, r: &ResultMsg, actions: &mut Vec<ClientAction>) {
        let code = ErrorCode::from_raw(r.code);
        actions.push(ClientAction::ResultReceived {
            code: r.code,
            detail: r.detail.clone(),
            in_reply_to: r.in_reply_to,
        });
        let terminal = match (self.state, code) {
            // The peer's seq-exhaustion farewell: log and reconnect.
            (_, Some(ErrorCode::SeqExhausted)) => Some(CloseReason::SeqExhausted),
            // A rejected Hello is terminal for the client — but only
            // when the Result actually answers OUR Hello (#113:
            // correlation via in_reply_to). An uncorrelated Result is
            // surfaced via ResultReceived but must not terminate the
            // negotiation. (The unsolicited SEQ_EXHAUSTED farewell,
            // in_reply_to == 0, is handled by the arm above.)
            (ClientState::AwaitHelloAck | ClientState::AwaitFinalAck { .. }, Some(c)) => {
                if r.in_reply_to == self.hello_seq {
                    Some(CloseReason::Rejected {
                        code: c,
                        detail: r.detail.clone(),
                    })
                } else {
                    None
                }
            }
            (ClientState::Established, Some(ErrorCode::Superseded)) => {
                Some(CloseReason::Superseded)
            }
            _ => None,
        };
        if let Some(reason) = terminal {
            actions.push(ClientAction::Close(reason));
            self.core.close();
        }
    }

    fn on_tick(&mut self, now: Instant, actions: &mut Vec<ClientAction>) {
        if !self.core.on_tick(now, actions) {
            return;
        }
        // Client arbitration wait cap: min(hint, absolute cap, 4× local timeout).
        if let ClientState::AwaitFinalAck { wait } = &self.state {
            if now >= wait.deadline {
                actions.push(ClientAction::Close(CloseReason::WaitExpired));
                self.core.close();
            }
        }
    }

    fn on_push_snapshot(&mut self, routes: Vec<RouteKey>, actions: &mut Vec<ClientAction>) {
        // #229: dropped unless Established — the adapter re-sends the
        // current routes on ReadyForSnapshot, so a deferred contender's
        // newer desired state is picked up at establishment.
        if self.state != ClientState::Established {
            return;
        }
        // #164: self-tune the inbound SnapshotAck hard cap from the
        // snapshots we actually send — a legit ack's element total equals
        // its snapshot's route count, so the cap (4× this, min 256)
        // always accommodates legit acks with 4x margin while bounding
        // adversarial allocation.
        let tuned = self.core.cfg.max_snapshot_routes.max(routes.len() as u32);
        self.core.cfg.max_snapshot_routes = tuned;
        let seq = self.core.seq_send;
        let snapshot = RouteSnapshot {
            routes: routes.iter().map(Route::from_key).collect(),
        };
        self.core.send(Message::RouteSnapshot(snapshot), actions);
        if !self.core.is_closed() {
            self.outstanding_snapshots.push_back(seq);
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
        // #232: unknown codes stay unknown (None) with the raw value
        // preserved — never misreported as Ok.
        code: ErrorCode::from_raw(r.code),
        raw_code: r.code,
        detail: r.detail.clone(),
    }
}

#[cfg(test)]
mod tests;
