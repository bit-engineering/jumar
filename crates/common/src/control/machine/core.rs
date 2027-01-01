//! The role-independent channel mechanics: seq enforcement, the
//! ping schedule, the liveness deadline and the bounded send path. Both
//! role machines own one `ChannelCore`; everything role-specific lives
//! in the machines themselves ([`super::client`], [`super::server`]).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use prost::Message as _;

use crate::control::frame;
use crate::control::proto::{self, ErrorCode, Liveness, Message, ResultMsg};

use super::{CloseReason, Config, CoreAction};

/// The outcome of the shared frame prelude.
pub(crate) enum Prelude {
    /// A decoded message for the role machine to dispatch.
    Decoded(Message),
    /// Already handled (unknown type skipped) — the caller returns.
    Handled,
    /// Protocol error, connection closed — the caller returns.
    Closed,
}

/// The unified temporal validation for Pong matching — ordinary
/// pings and arbitration probes alike: an answer must POSTDATE the
/// confirmed transmission of what it answers. An arrival before
/// that is a nonce spray (ping nonces are sequential, hence
/// guessable), not an answer, and never counts — even though the
/// saturated duration would look timely.
pub(crate) fn postdates(arrived_at: Instant, sent: Instant) -> bool {
    arrived_at >= sent
}

/// One ordinary ping awaiting its Pong. `sent` is the CONFIRMED
/// transmission time: None until the adapter's Sent feedback arrives
/// (the write is still in flight; a failed write tears the connection
/// down, so an unconfirmed ping is bounded by the write stall
/// timeout). Confirmations arrive in send order, so the confirmed
/// entries form a prefix of the queue.
pub(crate) struct OutstandingPing {
    pub(crate) nonce: u64,
    pub(crate) seq: u32,
    pub(crate) sent: Option<Instant>,
}

/// Seq numbers, ordinary pings and the liveness schedule — the state
/// both roles share. Fields are pub(crate) so the role machines' unit
/// tests can assert on them.
pub(crate) struct ChannelCore {
    pub(crate) cfg: Config,
    /// Next seq to assign (senders start at 1).
    pub(crate) seq_send: u32,
    /// Next seq expected from the peer (strict +1 per frame).
    pub(crate) seq_recv: u32,
    pub(crate) outstanding_pings: VecDeque<OutstandingPing>,
    pub(crate) next_ping_at: Instant,
    nonce_counter: u64,
    closed: bool,
}

/// Outcome of matching an ordinary Pong against the outstanding pings.
pub(crate) enum PingMatch {
    /// No outstanding ping carries this nonce — ignored by the caller,
    /// never answered.
    Unmatched,
    /// Matched and removed; the Pong arrived within the liveness timeout.
    Matched,
    /// Matched, but the Pong arrived AFTER sent + liveness_timeout — the
    /// peer was already dead by its deadline. The close action is already
    /// pushed; the caller stops processing.
    Late,
}

impl ChannelCore {
    pub(crate) fn new(cfg: Config, now: Instant) -> Self {
        let ping_interval = cfg.ping_interval();
        Self {
            cfg,
            seq_send: 1,
            seq_recv: 1,
            outstanding_pings: VecDeque::new(),
            next_ping_at: now + ping_interval,
            nonce_counter: 0,
            closed: false,
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }

    /// The live machine configuration — the single source of truth.
    /// Drivers read it here instead of keeping their own copy, so a
    /// reload cannot drift two copies apart.
    pub(crate) fn config(&self) -> &Config {
        &self.cfg
    }

    pub(crate) fn close(&mut self) {
        self.closed = true;
    }

    /// Enqueue a message send, assigning the next seq; returns the seq
    /// assigned. When the next seq would exceed the threshold, the
    /// SEQ_EXHAUSTED farewell is sent instead (with that next seq) and
    /// the machine closes gracefully (PROTOCOL.md §4.5) — the returned
    /// seq is the farewell's then. When the machine was already closed
    /// nothing is sent and the current seq_send is returned unchanged.
    /// In both non-send cases the machine is closed, so callers guard
    /// on `is_closed()` before using the returned seq.
    pub(crate) fn send<A: From<CoreAction>>(&mut self, msg: Message, actions: &mut Vec<A>) -> u32 {
        if self.closed {
            return self.seq_send;
        }
        if self.seq_send > self.cfg.seq_close_threshold {
            let seq = self.seq_send;
            self.seq_send = self.seq_send.wrapping_add(1);
            actions.push(
                CoreAction::Send {
                    seq,
                    msg: Message::Result(ResultMsg {
                        in_reply_to: 0,
                        code: ErrorCode::SeqExhausted as i32,
                        detail: "sequence space exhausted — reconnect".into(),
                    }),
                }
                .into(),
            );
            actions.push(CoreAction::Close(CloseReason::SeqExhausted).into());
            self.closed = true;
            return seq;
        }
        let seq = self.seq_send;
        self.seq_send += 1;
        actions.push(CoreAction::Send { seq, msg }.into());
        seq
    }

    pub(crate) fn send_result<A: From<CoreAction>>(
        &mut self,
        code: ErrorCode,
        detail: String,
        in_reply_to: u32,
        actions: &mut Vec<A>,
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

    pub(crate) fn protocol_error<A: From<CoreAction>>(
        &mut self,
        actions: &mut Vec<A>,
        msg: String,
    ) {
        actions.push(CoreAction::Close(CloseReason::ProtocolError(msg)).into());
        self.closed = true;
    }

    pub(crate) fn fresh_nonce(&mut self) -> u64 {
        self.nonce_counter += 1;
        self.nonce_counter
    }

    /// The shared frame prelude: the closed check, strict +1 seq
    /// enforcement, the receiver-side seq-exhaustion rule, the raw
    /// snapshot hard cap BEFORE decoding, the role's
    /// wrong-direction rejection by header and the decode itself.
    /// `forbidden_types` is the role's wrong-direction list.
    pub(crate) fn frame_prelude<A: From<CoreAction>>(
        &mut self,
        msg_type: u8,
        seq: u32,
        payload: &[u8],
        forbidden_types: &[u8],
        actions: &mut Vec<A>,
    ) -> Prelude {
        if self.closed {
            return Prelude::Closed;
        }
        // Strict +1 per frame (known or unknown type). A gap, a replay, or
        // a wrap without prior SEQ_EXHAUSTED notice → protocol-error close.
        if seq != self.seq_recv {
            self.protocol_error(
                actions,
                format!("seq mismatch: expected {}, got {seq}", self.seq_recv),
            );
            return Prelude::Closed;
        }
        self.seq_recv = self.seq_recv.wrapping_add(1);

        // receiver-side seq-exhaustion enforcement, symmetric with
        // the sender (PROTOCOL.md §4.5): beyond the close threshold the only
        // acceptable frame is the SEQ_EXHAUSTED farewell (unsolicited
        // Result, in_reply_to == 0). Anything else — including a wrapped
        // seq — is a protocol error. With this check seq_recv can never
        // advance past the threshold, so the wrap case is unreachable by
        // construction.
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
                return Prelude::Closed;
            }
        }

        // bound the work an adversarial snapshot message can
        // force BEFORE decoding — count repeated elements on the raw
        // bytes with an early bail, for BOTH snapshot types and BOTH
        // roles. Hard cap: 4× the soft cap, min 256; SnapshotAck counts
        // accepted (tag 1) + rejected (tag 2) COLLECTIVELY.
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
                    return Prelude::Closed;
                }
            }
            proto::msg_type::SNAPSHOT_ACK => {
                let Some(accepted) = frame::count_fields_capped(payload, 1, hard) else {
                    self.protocol_error(
                        actions,
                        format!("snapshot ack exceeds the hard route cap ({hard})"),
                    );
                    return Prelude::Closed;
                };
                if frame::count_fields_capped(payload, 2, hard.saturating_sub(accepted)).is_none() {
                    self.protocol_error(
                        actions,
                        format!("snapshot ack exceeds the hard route cap ({hard})"),
                    );
                    return Prelude::Closed;
                }
            }
            _ => {}
        }

        // nested raw caps BEFORE any prost decode: at most one
        // identity occurrence per Route (and per Rejected wrapper
        // route) — an adversarial message must not force O(n) merge
        // work or collection before rejection. Raw-wire abuse closes
        // the connection, exactly like the outer cap.
        if frame::snapshot_nested_caps(payload, msg_type).is_none() {
            self.protocol_error(
                actions,
                "snapshot exceeds the nested identity occurrence cap".to_string(),
            );
            return Prelude::Closed;
        }

        // reject known wrong-direction message types by header
        // BEFORE payload decode — same external behavior as the
        // role/state match (protocol-error close) without the
        // allocation.
        if forbidden_types.contains(&msg_type) {
            self.protocol_error(
                actions,
                format!("wrong-direction message type {msg_type:#04x}"),
            );
            return Prelude::Closed;
        }

        match proto::decode_message(msg_type, payload) {
            // Ping is answered in every state, both roles — the
            // dispatch lives here once instead of duplicated in each role
            // machine (Pong carries the same nonce; Pong is never answered).
            Ok(Some(Message::Ping(l))) => {
                self.answer_ping(&l, actions);
                Prelude::Handled
            }
            Ok(Some(m)) => Prelude::Decoded(m),
            Ok(None) => {
                actions.push(
                    CoreAction::UnknownTypeSkipped {
                        msg_type,
                        seq,
                        len: payload.len(),
                    }
                    .into(),
                );
                Prelude::Handled
            }
            Err(e) => {
                // keep the decode reason (invalid wire type vs
                // truncated vs bad enum) — prost error strings are
                // static, not peer-controlled text, so log-forging
                // risk is unchanged.
                self.protocol_error(
                    actions,
                    format!("malformed message type {msg_type:#04x}: {e}"),
                );
                Prelude::Closed
            }
        }
    }

    /// Answer a Ping with a Pong carrying the same nonce (every state,
    /// both roles). Pong is never answered.
    pub(crate) fn answer_ping<A: From<CoreAction>>(&mut self, l: &Liveness, actions: &mut Vec<A>) {
        self.send(Message::Pong(l.clone()), actions);
    }

    /// Match an ordinary Pong against the outstanding pings, honoring
    /// the frame's ARRIVAL time (stamped by the reader at TCP read): a
    /// Pong that arrives after sent + liveness_timeout must not erase
    /// the deadline — the peer was already dead, so the connection
    /// closes instead of the ping being removed. A timely Pong removes
    /// the ping.
    pub(crate) fn match_ping_at<A: From<CoreAction>>(
        &mut self,
        nonce: u64,
        arrived_at: Instant,
        actions: &mut Vec<A>,
    ) -> PingMatch {
        let Some(pos) = self.outstanding_pings.iter().position(|p| p.nonce == nonce) else {
            return PingMatch::Unmatched;
        };
        let Some(sent) = self.outstanding_pings[pos].sent else {
            // Defensive: the adapter queues Sent feedback immediately
            // after the write completes, before any frame read
            // afterwards is processed, so a Pong is always processed
            // after its ping's confirmation. Never count an
            // unconfirmed ping as liveness.
            return PingMatch::Unmatched;
        };
        if !postdates(arrived_at, sent) {
            // Pre-transmission arrival: a guessed-nonce spray, not an
            // answer — never count it (see postdates).
            return PingMatch::Unmatched;
        }
        if arrived_at.saturating_duration_since(sent) > self.cfg.liveness_timeout {
            actions.push(CoreAction::Close(CloseReason::PeerDead).into());
            self.closed = true;
            return PingMatch::Late;
        }
        self.outstanding_pings.remove(pos);
        PingMatch::Matched
    }

    /// Machine-side tick reconciliation: a Pong that ARRIVED in time
    /// but is still queued behind earlier pending events must not lose
    /// to this tick. Remove every outstanding ping whose confirmed
    /// transmission has a read-time arrival that postdates it and
    /// lands within the liveness timeout — the ping is answered; the
    /// frame event, processed later, finds no outstanding ping and is
    /// ignored as a duplicate. An arrival predating the transmission
    /// is a nonce spray, not an answer (ping nonces are sequential,
    /// hence guessable), so it never counts. Unconfirmed pings (write
    /// still in flight) cannot be validated and are left alone.
    pub(crate) fn reconcile_pong_arrivals(
        &mut self,
        arrivals: &std::collections::HashMap<u64, Instant>,
    ) {
        let timeout = self.cfg.liveness_timeout;
        self.outstanding_pings.retain(|p| {
            let Some(sent) = p.sent else {
                return true;
            };
            !arrivals.get(&p.nonce).is_some_and(|at| {
                postdates(*at, sent) && at.saturating_duration_since(sent) <= timeout
            })
        });
    }

    /// Transmission feedback: the adapter confirms that the write of
    /// the frame with this seq completed at `at`. Arms the liveness
    /// deadline of the matching outstanding ping (ordinary pings
    /// only — probe pings are matched through the server machine's
    /// probe state and never enter this list). Feedback for any other
    /// seq is a no-op. Contract: the adapter queues this feedback
    /// immediately after the write completes, before any frame read
    /// afterwards is processed.
    pub(crate) fn on_sent(&mut self, seq: u32, at: Instant) {
        if self.closed {
            return;
        }
        if let Some(ping) = self.outstanding_pings.iter_mut().find(|p| p.seq == seq) {
            ping.sent = Some(at);
        }
    }

    /// The shared tick mechanics: reconciliation of read-time Pong
    /// arrivals, the liveness deadline and the ping schedule. The
    /// adapter always delivers the tick WITH the arrivals snapshot
    /// attached — it never drops or defers machine logic. Returns
    /// false when the connection closed — the caller stops processing
    /// the tick.
    pub(crate) fn on_tick<A: From<CoreAction>>(
        &mut self,
        now: Instant,
        pong_arrivals: &std::collections::HashMap<u64, Instant>,
        actions: &mut Vec<A>,
    ) -> bool {
        if self.closed {
            return false;
        }
        // Reconcile first: a Pong that arrived in time but is still
        // queued must not lose to this tick's expiry check.
        self.reconcile_pong_arrivals(pong_arrivals);
        // Enforcement pass first (check-then-act): an expired liveness
        // deadline closes immediately, BEFORE any new emit — adapters
        // process Send before Close, so emitting a Ping first would
        // delay the Close behind a bounded write. Liveness: any
        // CONFIRMED unanswered ping older than the timeout → dead. An
        // unconfirmed ping (write still in flight) cannot expire here
        // — a stalled write is bounded by the write stall timeout,
        // which tears the connection down on failure. ONE termination
        // action — Close carries the reason.
        if self.outstanding_pings.iter().any(|p| {
            p.sent
                .is_some_and(|sent| now.saturating_duration_since(sent) > self.cfg.liveness_timeout)
        }) {
            actions.push(CoreAction::Close(CloseReason::PeerDead).into());
            self.closed = true;
            return false;
        }
        // Ping schedule: interval = liveness_timeout/3, both directions.
        if now >= self.next_ping_at {
            self.next_ping_at = now + self.cfg.ping_interval();
            let nonce = self.fresh_nonce();
            let seq = self.send(Message::Ping(Liveness { nonce }), actions);
            if self.closed {
                return false; // the seq-exhaustion farewell closed us
            }
            // The deadline is armed by the adapter's Sent feedback
            // (on_sent), not here: decision time is not transmission
            // time — a stalled write must not eat the liveness budget.
            self.outstanding_pings.push_back(OutstandingPing {
                nonce,
                seq,
                sent: None,
            });
        }
        true
    }

    /// Update the liveness timeout on a LIVE machine. Outstanding
    /// pings keep their confirmed transmission timestamps; the new
    /// value applies to subsequent deadline checks immediately. The
    /// ping SCHEDULE is rescheduled as well, so a lowered timeout
    /// takes effect immediately instead of waiting for the previous
    /// schedule to fire. When no ping is outstanding, a ping is
    /// armed at once so the new timeout is enforced from now. Role
    /// machines wrap this with their own deadline recomputation
    /// (the client's arbitration wait).
    pub(crate) fn set_liveness_timeout(&mut self, timeout: Duration, now: Instant) {
        self.cfg.liveness_timeout = timeout;
        let interval = self.cfg.ping_interval();
        self.next_ping_at = self.next_ping_at.min(now + interval);
        if self.outstanding_pings.is_empty() {
            self.next_ping_at = now;
        }
    }
}
