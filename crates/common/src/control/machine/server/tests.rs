//! Tests for the server-role sans-I/O machine (required tests:
//! unknown types/fields, malformed frames, arbitration-adjacent flows,
//! stale seq, snapshot identity rule, seq exhaustion), rewritten from the
//! pre-split shared suite against the ServerMachine/ServerEvent/
//! ServerAction API. Same scenarios, same assertions. All times
//! are manual — the machine never reads a clock.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use prost::Message as _;

use super::super::testutil::*;
use super::super::CloseReason;
use super::{ArbitrationOutcome, HelloDecision, ServerAction, ServerEvent, ServerMachine};
use crate::control::proto::{
    self, msg_type, ErrorCode, Hello, HelloAck, Liveness, Message, ResultMsg, Route, RouteSnapshot,
};

/// Build a tick event without arrivals (the common case; tests that
/// exercise reconciliation attach a snapshot explicitly).
fn tick(now: Instant) -> ServerEvent {
    ServerEvent::Tick {
        now,
        pong_arrivals: HashMap::new(),
    }
}

/// Build a Frame event from a message.
fn frame(now: Instant, seq: u32, msg: &Message) -> ServerEvent {
    ServerEvent::Frame {
        now,
        msg_type: msg.type_id(),
        seq,
        payload: msg.encode(),
    }
}

fn sends(actions: &[ServerAction]) -> Vec<(u32, Message)> {
    actions
        .iter()
        .filter_map(|a| match a {
            ServerAction::Send { seq, msg } => Some((*seq, msg.clone())),
            _ => None,
        })
        .collect()
}

fn closes(actions: &[ServerAction]) -> Vec<CloseReason> {
    actions
        .iter()
        .filter_map(|a| match a {
            ServerAction::Close(r) => Some(r.clone()),
            _ => None,
        })
        .collect()
}

/// Feed Sent feedback for every Send action in `actions` at `at` —
/// simulating an adapter whose writes complete at `at`. Models the
/// adapter contract: a frame's transmission is confirmed before any
/// later-read frame is processed.
fn confirm_sends(m: &mut ServerMachine, actions: &[ServerAction], at: Instant) {
    for a in actions {
        if let ServerAction::Send { seq, .. } = a {
            let feedback = m.handle(ServerEvent::Sent { seq: *seq, at });
            debug_assert!(feedback.is_empty(), "Sent feedback emits no actions");
        }
    }
}

/// Handle an event, then confirm transmission of every Send action it
/// emitted at `at` (an instantly-completing adapter write). Returns
/// the original actions. With `at` equal to the event's own timestamp
/// this reproduces the pre-feedback semantics (deadline stamped at
/// decision time) while exercising the Sent feedback path.
fn handle_confirmed(m: &mut ServerMachine, event: ServerEvent, at: Instant) -> Vec<ServerAction> {
    let actions = m.handle(event);
    confirm_sends(m, &actions, at);
    actions
}

/// Answer every Ping send in `actions` with a Pong frame (client frame
/// seqs increment from `next_seq`), keeping ordinary liveness green while
/// a test drives ticks. Returns the answered nonces.
fn answer_pings(
    m: &mut ServerMachine,
    now: Instant,
    actions: &[ServerAction],
    next_seq: &mut u32,
) -> Vec<u64> {
    let mut nonces = Vec::new();
    for a in actions {
        if let ServerAction::Send {
            msg: Message::Ping(l),
            ..
        } = a
        {
            nonces.push(l.nonce);
            let _ = m.handle(frame(
                now,
                *next_seq,
                &Message::Pong(Liveness { nonce: l.nonce }),
            ));
            *next_seq += 1;
        }
    }
    nonces
}

fn server_ready() -> (ServerMachine, Instant) {
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    m.handle(frame(now, 1, &hello("stack-a")));
    m.handle(ServerEvent::HelloDecision {
        seq: 1,
        at: now,
        decision: HelloDecision::Accept,
    });
    (m, now)
}

// ---------------------------------------------------------------------------
// handshake choreography
// ---------------------------------------------------------------------------

#[test]
fn server_handshake_flow() {
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);

    // Client Hello (seq 1) → HelloReceived; state awaits the decision.
    let actions = m.handle(frame(now, 1, &hello("stack-a")));
    assert!(actions.contains(&ServerAction::HelloReceived {
        seq: 1,
        client_id: "stack-a".into(),
        capabilities: 0
    }));

    // A repeated Hello before the decision is a protocol error.
    let mut m_dup = ServerMachine::new(cfg(), now, 0);
    m_dup.handle(frame(now, 1, &hello("stack-a")));
    let actions = m_dup.handle(frame(now, 2, &hello("stack-a")));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));

    // Accept → HelloAck{wait:0} (server's seq 1).
    let actions = m.handle(ServerEvent::HelloDecision {
        seq: 1,
        at: now,
        decision: HelloDecision::Accept,
    });
    assert_eq!(sends(&actions), vec![(1, hello_ack(0))]);

    // First snapshot (client's seq 2) → SnapshotReceived.
    let snap = Message::RouteSnapshot(RouteSnapshot {
        routes: vec![Route::from_key(&key("a.example.com", 443))],
    });
    let actions = m.handle(frame(now, 2, &snap));
    match actions.as_slice() {
        [ServerAction::SnapshotReceived {
            seq: 2,
            routes,
            malformed,
        }] => {
            assert_eq!(routes, &vec![key("a.example.com", 443)]);
            assert!(malformed.is_empty());
        }
        other => panic!("expected SnapshotReceived, got {other:?}"),
    }

    // Decision → SnapshotAck (server's seq 2), connection Established.
    let actions = m.handle(ServerEvent::SnapshotDecision {
        seq: 2,
        accepted: vec![key("a.example.com", 443)],
        rejected: vec![],
    });
    assert!(matches!(
        sends(&actions).as_slice(),
        [(2, Message::SnapshotAck(_))]
    ));

    // Further snapshots flow in Established (pipelining allowed).
    let actions = m.handle(frame(now, 3, &snap));
    assert!(matches!(
        actions.as_slice(),
        [ServerAction::SnapshotReceived { seq: 3, .. }]
    ));
}

#[test]
fn server_rejects_invalid_label() {
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    let actions = m.handle(frame(now, 1, &hello("")));
    let sent = sends(&actions);
    assert!(matches!(
        sent.as_slice(),
        [(1, Message::Result(ResultMsg {
            in_reply_to: 1,
            code,
            ..
        }))] if *code == ErrorCode::LabelInvalid as i32
    ));
    assert!(closes(&actions).contains(&CloseReason::Rejected {
        code: ErrorCode::LabelInvalid,
        detail: "invalid client_id".into()
    }));
}

#[test]
fn server_hello_decision_reject() {
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    m.handle(frame(now, 1, &hello("stack-a")));
    let actions = m.handle(ServerEvent::HelloDecision {
        seq: 1,
        at: now,
        decision: HelloDecision::Reject {
            code: ErrorCode::OwnerCapExceeded,
            detail: "owner cap".into(),
        },
    });
    assert!(matches!(
        sends(&actions).as_slice(),
        [(1, Message::Result(ResultMsg {
            in_reply_to: 1,
            code,
            ..
        }))] if *code == ErrorCode::OwnerCapExceeded as i32
    ));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::Rejected {
            code: ErrorCode::OwnerCapExceeded,
            ..
        }]
    ));
}

#[test]
fn server_deferred_flow() {
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    m.handle(frame(now, 1, &hello("stack-a")));
    let actions = m.handle(ServerEvent::HelloDecision {
        seq: 1,
        at: now,
        decision: HelloDecision::Wait { hint_secs: 15 },
    });
    assert_eq!(
        sends(&actions),
        vec![(
            1,
            Message::HelloAck(HelloAck {
                capabilities: 0,
                wait_hint_secs: 15
            })
        )]
    );

    // A snapshot while deferred violates the hold → protocol error.
    let mut m2 = ServerMachine::new(cfg(), now, 0);
    m2.handle(frame(now, 1, &hello("stack-a")));
    m2.handle(ServerEvent::HelloDecision {
        seq: 1,
        at: now,
        decision: HelloDecision::Wait { hint_secs: 15 },
    });
    let snap = Message::RouteSnapshot(RouteSnapshot {
        routes: vec![Route::from_key(&key("a.example.com", 443))],
    });
    let actions = m2.handle(frame(now, 2, &snap));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));

    // Incumbent lost → final HelloAck{wait:0} (server's seq 2).
    let actions = m.handle(ServerEvent::ArbitrationResolved {
        outcome: ArbitrationOutcome::Accept,
    });
    assert_eq!(sends(&actions), vec![(2, hello_ack(0))]);

    // Incumbent won → Result{SUPERSEDED} correlated to the Hello's seq.
    let mut m3 = ServerMachine::new(cfg(), now, 0);
    m3.handle(frame(now, 1, &hello("stack-a")));
    m3.handle(ServerEvent::HelloDecision {
        seq: 1,
        at: now,
        decision: HelloDecision::Wait { hint_secs: 15 },
    });
    let actions = m3.handle(ServerEvent::ArbitrationResolved {
        outcome: ArbitrationOutcome::Superseded,
    });
    assert!(matches!(
        sends(&actions).as_slice(),
        [(2, Message::Result(ResultMsg {
            in_reply_to: 1,
            code,
            ..
        }))] if *code == ErrorCode::Superseded as i32
    ));
    assert!(closes(&actions).contains(&CloseReason::Superseded));
}

#[test]
fn capabilities_intersection() {
    let now = t0();
    // local capability bits are a server-constructor knob (server-only
    // policy), not part of the shared machine Config.
    let mut m = ServerMachine::new(cfg(), now, 0b101);
    let actions = m.handle(frame(
        now,
        1,
        &Message::Hello(Hello {
            capabilities: 0b111,
            client_id: "stack-a".into(),
        }),
    ));
    assert!(matches!(
        actions.as_slice(),
        [ServerAction::HelloReceived {
            capabilities: 0b111,
            ..
        }]
    ));
    let actions = m.handle(ServerEvent::HelloDecision {
        seq: 1,
        at: now,
        decision: HelloDecision::Accept,
    });
    assert_eq!(
        sends(&actions),
        vec![(
            1,
            Message::HelloAck(HelloAck {
                capabilities: 0b101,
                wait_hint_secs: 0
            })
        )],
        "HelloAck carries the intersection"
    );
}

#[test]
fn unexpected_message_in_state_is_a_protocol_error() {
    // Server-role test: the server receives HelloAck
    // (a server→client message).
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    let actions = m.handle(frame(now, 1, &hello_ack(0)));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));
}

// ---------------------------------------------------------------------------
// ping/pong liveness + arbitration probes
// ---------------------------------------------------------------------------

/// Extract the nonce of the single Ping send in `actions`.
fn ping_nonce(actions: &[ServerAction]) -> u64 {
    match sends(actions).as_slice() {
        [(_, Message::Ping(l))] => l.nonce,
        other => panic!("expected exactly one Ping send, got {other:?}"),
    }
}

#[test]
fn late_pong_does_not_erase_the_liveness_deadline() {
    // direction (b): a Pong that ARRIVES after sent + liveness_timeout
    // must close as PeerDead instead of removing the ping — the peer
    // was already dead by its deadline, and a late Pong must not buy
    // the connection more time.
    let (mut m, now) = server_ready();
    // default config: liveness 15 s, ping interval 5 s.
    let tick_at = now + Duration::from_secs(5);
    let actions = handle_confirmed(&mut m, tick(tick_at), tick_at);
    let nonce = ping_nonce(&actions);

    // arrival at sent + 16 s — one second past the deadline.
    let actions = m.handle(frame(
        tick_at + Duration::from_secs(16),
        2,
        &Message::Pong(Liveness { nonce }),
    ));
    assert!(
        matches!(closes(&actions).as_slice(), [CloseReason::PeerDead]),
        "a late Pong must close as PeerDead: {actions:?}"
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, ServerAction::PongMatched { .. })),
        "a late Pong is not a match: {actions:?}"
    );
}

#[test]
fn liveness_deadline_measures_from_transmission_not_decision() {
    // Regression: a ping whose WRITE stalls must not be judged by its
    // decision time. The ping is decided at +5 s, the write completes
    // at +19.9 s and the Pong arrives at +20.1 s — within the 15 s
    // timeout measured from transmission, though past the deadline
    // measured from the decision. (Pre-feedback code stamped the
    // decision time and closed as PeerDead on the timely Pong.)
    let (mut m, now) = server_ready();
    let tick_at = now + Duration::from_secs(5);
    let actions = m.handle(tick(tick_at));
    let nonce = ping_nonce(&actions);
    let seq = sends(&actions)[0].0;

    // The write completes after a 14.9 s stall.
    m.handle(ServerEvent::Sent {
        seq,
        at: now + Duration::from_millis(19_900),
    });
    // The Pong arrives 0.2 s after transmission.
    let actions = m.handle(frame(
        now + Duration::from_millis(20_100),
        2,
        &Message::Pong(Liveness { nonce }),
    ));
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, ServerAction::PongMatched { .. })),
        "a Pong within the transmission window matches: {actions:?}"
    );
    assert!(closes(&actions).is_empty());

    // A later tick finds liveness green.
    let at = now + Duration::from_secs(21);
    let actions = m.handle(tick(at));
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
}

#[test]
fn expiry_tick_emits_close_without_a_preceding_ping_send() {
    // Regression (check-then-act): an expiry tick must not emit
    // a scheduled Ping before the Close — adapters process Send
    // before Close, so the write would delay the teardown by up to
    // one stall timeout while the connection retains its permits.
    let (mut m, now) = server_ready();
    let tick_at = now + Duration::from_secs(5);
    let actions = handle_confirmed(&mut m, tick(tick_at), tick_at);
    assert_eq!(sends(&actions).len(), 1, "the tick emits its ping");

    // Past the confirmed ping's deadline AND past the next ping
    // schedule: only the Close may be emitted.
    let at = tick_at + Duration::from_secs(16);
    let actions = m.handle(tick(at));
    assert!(
        matches!(
            actions.as_slice(),
            [ServerAction::Close(CloseReason::PeerDead)]
        ),
        "an expiry tick emits ONLY the Close, no preceding send: {actions:?}"
    );
}

#[test]
fn hello_deadline_tick_emits_close_without_a_preceding_ping_send() {
    // Regression, server Hello-deadline path: same check-then-act
    // rule for the pre-Hello deadline.
    let mut m = ServerMachine::new(cfg(), t0(), 0);
    let start = t0();
    m.arm_hello_deadline(start + Duration::from_secs(10));
    // Past the deadline AND past the first ping schedule (+5 s):
    // only the Close may be emitted.
    let at = start + Duration::from_secs(11);
    let actions = m.handle(tick(at));
    assert!(
        matches!(
            actions.as_slice(),
            [ServerAction::Close(CloseReason::ProtocolError(_))]
        ),
        "a hello-deadline tick emits ONLY the Close: {actions:?}"
    );
}

#[test]
fn unconfirmed_ping_cannot_expire_but_a_confirmed_one_does() {
    // Contract pin: an unconfirmed ping (write still in flight) never
    // expires — a stalled write is bounded by the write stall timeout,
    // which tears the connection down on failure. Once the Sent
    // feedback confirms the transmission, the deadline applies from
    // THAT time.
    let (mut m, now) = server_ready();
    let tick_at = now + Duration::from_secs(5);
    let actions = m.handle(tick(tick_at));
    let seq = sends(&actions)[0].0;

    // Well past the decision-time deadline, still unconfirmed: no
    // expiry. (Pre-feedback code fired PeerDead here.)
    let at = now + Duration::from_secs(21);
    let actions = m.handle(tick(at));
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));

    // Confirmed at +20.9 s: the deadline runs from transmission, so
    // a tick at +36 s (15.1 s after confirmation) declares the peer
    // dead.
    m.handle(ServerEvent::Sent {
        seq,
        at: now + Duration::from_millis(20_900),
    });
    let at = now + Duration::from_secs(36);
    let actions = m.handle(tick(at));
    assert!(
        closes(&actions).contains(&CloseReason::PeerDead),
        "a confirmed ping past its transmission-anchored deadline expires: {actions:?}"
    );
}

#[test]
fn timely_pong_matches_and_honors_its_arrival_time() {
    // the timely counterpart plus the direction-(a) contract: the
    // driver queues already-read reader events ahead of a pending
    // tick, so a Pong that ARRIVED within the timeout is processed
    // before the tick — even when the tick's own clock has already
    // passed the deadline. The machine honors the arrival stamp.
    let (mut m, now) = server_ready();
    let tick_at = now + Duration::from_secs(5);
    let actions = handle_confirmed(&mut m, tick(tick_at), tick_at);
    let nonce = ping_nonce(&actions);

    // arrival at sent + 14 s — within the 15 s timeout.
    let actions = m.handle(frame(
        tick_at + Duration::from_secs(14),
        2,
        &Message::Pong(Liveness { nonce }),
    ));
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, ServerAction::PongMatched { .. })),
        "a timely Pong matches: {actions:?}"
    );
    assert!(closes(&actions).is_empty());

    // a later tick whose clock is past the original deadline finds no
    // outstanding ping — the timely arrival was honored.
    let actions = handle_confirmed(
        &mut m,
        tick(tick_at + Duration::from_secs(20)),
        tick_at + Duration::from_secs(20),
    );
    assert!(
        !closes(&actions).contains(&CloseReason::PeerDead),
        "the honored arrival keeps liveness green: {actions:?}"
    );
}

#[test]
fn pre_transmission_pong_is_a_spray_not_an_answer() {
    // Regression: match_ping_at accepted a Pong whose arrival stamp
    // predates the ping's confirmed transmission — the saturated
    // duration looked timely. Ping nonces are sequential, hence
    // guessable: such a Pong is a spray and must never count, and it
    // must not erase the liveness deadline.
    let (mut m, now) = server_ready();
    let tick_at = now + Duration::from_secs(5);
    let actions = m.handle(tick(tick_at)); // ping decided, not yet confirmed
    let nonce = ping_nonce(&actions);
    let seq = sends(&actions)[0].0;

    // The write completes at +10 s; a sprayed Pong for the guessed
    // nonce arrived at +7 s (before transmission) and was queued.
    m.handle(ServerEvent::Sent {
        seq,
        at: now + Duration::from_secs(10),
    });
    let actions = m.handle(frame(
        now + Duration::from_secs(7),
        2,
        &Message::Pong(Liveness { nonce }),
    ));
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, ServerAction::PongMatched { .. })),
        "a pre-transmission Pong must not match: {actions:?}"
    );
    assert!(closes(&actions).is_empty());

    // The spray did not erase the deadline: the ping is still
    // outstanding and expires measured from its transmission (+10 s).
    let at = now + Duration::from_secs(26);
    let actions = m.handle(tick(at));
    assert!(
        closes(&actions).contains(&CloseReason::PeerDead),
        "the sprayed Pong must not buy the connection more time: {actions:?}"
    );
}

#[test]
fn pre_transmission_probe_pong_is_a_spray_not_an_answer() {
    // The same postdating rule for arbitration probes: a Pong that
    // arrived before the probe's confirmed transmission never
    // matches, and the probe stays matchable for the real Pong.
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    let nonce = (1u64 << 63) | 7;
    m.handle(ServerEvent::Probe { nonce });
    // The probe write completes at +10 s.
    m.handle(ServerEvent::ProbeSent {
        nonce,
        at: now + Duration::from_secs(10),
    });
    // A sprayed Pong arrived at +7 s (before transmission).
    let actions = m.handle(frame(
        now + Duration::from_secs(7),
        1,
        &Message::Pong(Liveness { nonce }),
    ));
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, ServerAction::PongMatched { .. })),
        "a pre-transmission probe Pong must not match: {actions:?}"
    );
    // The real Pong, arrived after transmission, still matches.
    let actions = m.handle(frame(
        now + Duration::from_secs(12),
        2,
        &Message::Pong(Liveness { nonce }),
    ));
    assert_eq!(
        actions,
        vec![ServerAction::PongMatched {
            nonce,
            at: now + Duration::from_secs(12),
        }]
    );
}

#[test]
fn probe_event_sends_ping_with_the_given_nonce() {
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    let probe_nonce = (1u64 << 63) | 7;
    let actions = m.handle(ServerEvent::Probe { nonce: probe_nonce });
    assert_eq!(
        sends(&actions),
        vec![(1, Message::Ping(Liveness { nonce: probe_nonce }))]
    );
    m.handle(ServerEvent::ProbeSent {
        nonce: probe_nonce,
        at: now,
    });
    // The Pong for it is surfaced as PongMatched (adapter → arbitrator),
    // carrying the frame-arrival time.
    let actions = m.handle(frame(
        now,
        1,
        &Message::Pong(Liveness { nonce: probe_nonce }),
    ));
    assert_eq!(
        actions,
        vec![ServerAction::PongMatched {
            nonce: probe_nonce,
            at: now,
        }]
    );
}

#[test]
fn probe_sent_enables_matching_without_generic_peer_dead() {
    // queueing does not age a probe. ProbeSent enables Pong matching,
    // but ONLY the arbitrator owns the transmission deadline and expiry.
    // Asserted observably — Send/PongMatched actions and closes, never the
    // internal probe/ping lists.
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    let nonce = (1u64 << 63) | 7;
    let mut seq = 1u32; // client frame seq

    // Queueing the probe emits the wire Ping with the probe nonce.
    let actions = m.handle(ServerEvent::Probe { nonce });
    assert_eq!(
        sends(&actions),
        vec![(1, Message::Ping(Liveness { nonce }))]
    );

    // A tick past the liveness timeout: the queued probe has not aged into
    // PeerDead (had its Ping entered the ordinary aging list at queue
    // time, the tick would declare the peer dead). The tick's ordinary
    // ping is answered so liveness itself stays green.
    let t20 = now + Duration::from_secs(20);
    let actions = handle_confirmed(&mut m, tick(t20), t20);
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
    answer_pings(&mut m, t20, &actions, &mut seq);

    // ProbeSent enables matching: a Pong for the probe nonce is surfaced
    // as PongMatched (adapter → arbitrator), carrying the frame-arrival
    // time.
    m.handle(ServerEvent::ProbeSent { nonce, at: t20 });
    let actions = m.handle(frame(t20, seq, &Message::Pong(Liveness { nonce })));
    seq += 1;
    assert_eq!(actions, vec![ServerAction::PongMatched { nonce, at: t20 }]);

    // 16 s after the send feedback (past the 15 s timeout): still no
    // PeerDead — probe expiry belongs only to the arbitrator.
    let t36 = t20 + Duration::from_secs(16);
    let actions = handle_confirmed(&mut m, tick(t36), t36);
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
    answer_pings(&mut m, t36, &actions, &mut seq);
}

#[test]
fn abort_before_send_feedback_retracts_the_queued_probe() {
    // an abort before the send feedback retracts the queued probe;
    // a late ProbeSent must not recreate matching state. Asserted
    // observably: the retracted nonce no longer matches and never ages
    // into PeerDead.
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    let nonce = (1u64 << 63) | 7;
    let mut seq = 1u32; // client frame seq

    m.handle(ServerEvent::Probe { nonce });
    m.handle(ServerEvent::ProbeAborted { nonce });
    m.handle(ServerEvent::ProbeSent { nonce, at: now }); // stale feedback
                                                         // The retracted probe must not match: a Pong for its nonce is ignored
                                                         // entirely (no PongMatched) — observably, no matching state remains.
    let actions = m.handle(frame(now, seq, &Message::Pong(Liveness { nonce })));
    seq += 1;
    assert!(
        actions.is_empty(),
        "aborted probe must not match, got {actions:?}"
    );
    // PRIVATE-FIELD ASSERTION (justified): the abort's retraction of the
    // nonce from `probes_awaiting_send` is genuinely unobservable through
    // actions — the abort also raises the nonce floor, which makes every
    // later Probe/ProbeSent for this nonce inert before the pending list
    // is ever consulted. The read pins the memory-hygiene invariant (without
    // the retraction, pending entries of aborted nonces would accumulate
    // unboundedly, since the floor blocks their ProbeSent from removing
    // them).
    assert!(m.probes_awaiting_send.is_empty());
    // And the retracted probe never ages into PeerDead.
    let t16 = now + Duration::from_secs(16);
    let actions = handle_confirmed(&mut m, tick(t16), t16);
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
    answer_pings(&mut m, t16, &actions, &mut seq);
}

#[test]
fn abort_after_send_feedback_removes_the_outstanding_probe() {
    // an abort after the send feedback removes the outstanding
    // probe's matching state. Asserted observably with an A/B on the same
    // nonce: while outstanding it matches (PongMatched); after the abort
    // the same Pong is ignored.
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    let nonce = (1u64 << 63) | 7;
    let mut seq = 1u32; // client frame seq

    // A sent probe matches — the observable presence of the outstanding
    // probe (the match consumes it).
    m.handle(ServerEvent::Probe { nonce });
    m.handle(ServerEvent::ProbeSent { nonce, at: now });
    let actions = m.handle(frame(now, seq, &Message::Pong(Liveness { nonce })));
    seq += 1;
    assert_eq!(actions, vec![ServerAction::PongMatched { nonce, at: now }]);

    // Re-queue the same nonce, then abort after the send feedback: the
    // outstanding probe is removed — its Pong no longer matches.
    m.handle(ServerEvent::Probe { nonce });
    m.handle(ServerEvent::ProbeSent { nonce, at: now });
    m.handle(ServerEvent::ProbeAborted { nonce });
    let actions = m.handle(frame(now, seq, &Message::Pong(Liveness { nonce })));
    seq += 1;
    assert!(
        actions.is_empty(),
        "aborted probe must not match, got {actions:?}"
    );

    // The retracted probe never ages into PeerDead.
    let t16 = now + Duration::from_secs(16);
    let actions = handle_confirmed(&mut m, tick(t16), t16);
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
    answer_pings(&mut m, t16, &actions, &mut seq);
}

#[test]
fn abort_then_stale_probe_and_sent_is_inert() {
    // adapter cross-driver ordering can deliver Abort before the
    // stale Probe. The nonce floor rejects both later events in constant
    // memory; even without it, no generic PeerDead or arbitrator deadline
    // could result. Asserted observably: the stale Probe emits no Ping
    // (which also proves no pending-send entry was created — the floor
    // check returns before the insert), no matching state exists (a Pong
    // for the nonce is ignored), and nothing ages into PeerDead.
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    let nonce = (1u64 << 63) | 7;
    let mut seq = 1u32; // client frame seq

    m.handle(ServerEvent::ProbeAborted { nonce });
    let actions = m.handle(ServerEvent::Probe { nonce });
    assert!(
        sends(&actions).is_empty(),
        "stale Probe emits no Ping (floor check precedes the pending insert)"
    );
    m.handle(ServerEvent::ProbeSent { nonce, at: now });
    // No matching state was recreated: a Pong for the nonce is ignored.
    let actions = m.handle(frame(now, seq, &Message::Pong(Liveness { nonce })));
    seq += 1;
    assert!(
        actions.is_empty(),
        "stale probe must not match, got {actions:?}"
    );
    // And nothing ages into PeerDead.
    let t100 = now + Duration::from_secs(100);
    let actions = handle_confirmed(&mut m, tick(t100), t100);
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
    answer_pings(&mut m, t100, &actions, &mut seq);
}

#[test]
fn outstanding_probes_cap_holds_without_evicting_ordinary_pings() {
    // probe matching state is capped independently. A probe
    // flood can neither grow it without bound nor evict ordinary liveness.
    // Asserted observably: after 70 probes (cap 64), a Pong for an early
    // (evicted) nonce yields no PongMatched while a Pong for a recent
    // nonce does, and the ordinary ping still matches (no PeerDead close).
    //
    // Probes are server-only events (ServerEvent), so this test drives a
    // ServerMachine. The scenario (one ordinary outstanding
    // ping + a 70-probe flood) and every assertion are unchanged.
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    let mut seq = 1u32; // client frame seq

    // One ordinary outstanding ping, created by a tick at the first
    // schedule slot (interval = 15/3 = 5 s) — observed via its Send action.
    let t5 = now + Duration::from_secs(5);
    let actions = handle_confirmed(&mut m, tick(t5), t5);
    let ordinary: Vec<u64> = sends(&actions)
        .iter()
        .filter_map(|(_, msg)| match msg {
            Message::Ping(l) => Some(l.nonce),
            _ => None,
        })
        .collect();
    assert_eq!(ordinary.len(), 1, "the tick emits one ordinary ping");

    // Flood 70 probes (the matching cap is 64), each queued + sent.
    for i in 0..70u64 {
        let nonce = (1 << 63) | i; // probe nonces carry the top bit
        m.handle(ServerEvent::Probe { nonce });
        m.handle(ServerEvent::ProbeSent { nonce, at: t5 });
    }

    // The cap evicted the early probes: a Pong for an early nonce no
    // longer matches…
    let actions = m.handle(frame(t5, seq, &Message::Pong(Liveness { nonce: 1 << 63 })));
    seq += 1;
    assert!(
        actions.is_empty(),
        "evicted probe nonce must not match, got {actions:?}"
    );
    // …while a Pong for a recent nonce still does.
    let recent = (1 << 63) | 69;
    let actions = m.handle(frame(t5, seq, &Message::Pong(Liveness { nonce: recent })));
    seq += 1;
    assert_eq!(
        actions,
        vec![ServerAction::PongMatched {
            nonce: recent,
            at: t5
        }]
    );

    // Ordinary pings are untouched by the flood: the outstanding ordinary
    // ping still matches…
    let actions = m.handle(frame(
        t5,
        seq,
        &Message::Pong(Liveness { nonce: ordinary[0] }),
    ));
    seq += 1;
    assert_eq!(
        actions,
        vec![ServerAction::PongMatched {
            nonce: ordinary[0],
            at: t5
        }]
    );
    // …and no PeerDead close occurs.
    let t16 = now + Duration::from_secs(16);
    let actions = handle_confirmed(&mut m, tick(t16), t16);
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
    assert!(!m.is_closed(), "probe flood must not close the machine");
    answer_pings(&mut m, t16, &actions, &mut seq);
}

// ---------------------------------------------------------------------------
// snapshot identity rule (unknown fields / identity content)
// ---------------------------------------------------------------------------

#[test]
fn snapshot_dropped_removes_correlation_entry() {
    // a deliberately dropped snapshot must not leave its seq in
    // awaiting_decision — a later decision for it is uncorrelated.
    let (mut m, now) = server_ready();
    let snap = Message::RouteSnapshot(RouteSnapshot {
        routes: vec![Route::from_key(&key("a.example.com", 443))],
    });
    let actions = m.handle(frame(now, 2, &snap));
    assert!(actions
        .iter()
        .any(|a| matches!(a, ServerAction::SnapshotReceived { seq: 2, .. })));
    m.handle(ServerEvent::SnapshotDropped { seq: 2 });
    let actions = m.handle(ServerEvent::SnapshotDecision {
        seq: 2,
        accepted: vec![],
        rejected: vec![],
    });
    assert!(actions.iter().any(|a| matches!(
        a,
        ServerAction::Close(CloseReason::ProtocolError(e)) if e.contains("uncorrelated")
    )));
}

#[test]
fn snapshot_identity_rule() {
    let (mut m, now) = server_ready();

    let good_identity = proto::Identity {
        listen_match: "a.example.com".into(),
        listen_port: 443,
    }
    .encode_to_vec();
    // Unknown field 15 (varint) appended inside the identity.
    let mut unknown_identity = good_identity.clone();
    unknown_identity.extend_from_slice(&varint(15 << 3));
    unknown_identity.push(1);
    let bad_port_identity = proto::Identity {
        listen_match: "b.example.com".into(),
        listen_port: 0,
    }
    .encode_to_vec();

    let payload = snapshot_payload(vec![
        ld_field(1, &good_identity),     // valid route
        ld_field(1, &unknown_identity),  // unknown identity content
        ld_field(1, &bad_port_identity), // invalid port
        Vec::new(),                      // route without identity
    ]);
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    match actions.as_slice() {
        [ServerAction::SnapshotReceived {
            routes, malformed, ..
        }] => {
            assert_eq!(routes, &vec![key("a.example.com", 443)]);
            assert_eq!(malformed.len(), 3);
            assert_eq!(malformed[0].detail, "unknown_identity_content");
            assert_eq!(malformed[0].code, Some(ErrorCode::IdentityUnsupported));
            assert_eq!(malformed[0].key, key("a.example.com", 443));
            assert_eq!(malformed[1].detail, "invalid_port");
            assert_eq!(malformed[2].detail, "missing_identity");
        }
        other => panic!("expected SnapshotReceived, got {other:?}"),
    }
}

#[test]
fn snapshot_malformed_wire_is_a_protocol_error() {
    let (mut m, now) = server_ready();
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload: vec![0xFF],
    });
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));
}

#[test]
fn unknown_fields_in_hello_are_ignored() {
    // Tier-1 additive: a newer client's Hello with an extra field still
    // works against this binary.
    let now = t0();
    let mut m = ServerMachine::new(cfg(), now, 0);
    let mut payload = Hello {
        capabilities: 0,
        client_id: "stack-a".into(),
    }
    .encode_to_vec();
    payload.extend_from_slice(&varint(99 << 3)); // unknown field 99, varint
    payload.push(1);
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::HELLO,
        seq: 1,
        payload,
    });
    assert!(actions.iter().any(|a| matches!(
        a,
        ServerAction::HelloReceived { client_id, .. } if client_id == "stack-a"
    )));
}

#[test]
fn snapshot_hard_cap_closes_on_abuse_before_decoding() {
    // beyond the hard cap (4× the soft cap, min 256) the connection
    // closes on the raw byte count — bounded work for an adversarial
    // snapshot, no 300-route decode.
    let (mut m, now) = server_ready();
    let payload = snapshot_payload(vec![ld_field(1, &[]); 300]);
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    assert!(m.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        ServerAction::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn snapshot_between_soft_and_hard_cap_is_processed_normally() {
    // between the soft cap (64) and the hard cap (256) the normal
    // per-route rejection path applies — no connection close.
    let (mut m, now) = server_ready();
    let payload = snapshot_payload(vec![ld_field(1, &[]); 100]);
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    assert!(!m.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        ServerAction::SnapshotReceived { malformed, .. } if malformed.len() == 100
    )));
}

#[test]
fn snapshot_ack_over_hard_cap_is_rejected_before_decoding() {
    // SnapshotAck's repeated fields are unbounded in prost — the
    // raw element cap must fire BEFORE decode on both roles. Server
    // receives a wrong-direction SnapshotAck with 300 empty Rejected
    // elements (each `0x12 0x00`): closed on the raw count, no
    // 300-struct allocation.
    let (mut m, now) = server_ready();
    let payload = [0x12, 0x00].repeat(300);
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::SNAPSHOT_ACK,
        seq: 2,
        payload,
    });
    assert!(m.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        ServerAction::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn snapshot_ack_cap_counts_accepted_and_rejected_collectively() {
    // 200 accepted + 100 rejected are each under the 256 hard cap
    // but 300 together — the collective count must close the connection.
    let (mut m, now) = server_ready();
    let mut payload = [0x0a, 0x00].repeat(200); // tag 1 (accepted)
    payload.extend([0x12, 0x00].repeat(100)); // tag 2 (rejected)
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::SNAPSHOT_ACK,
        seq: 2,
        payload,
    });
    assert!(m.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        ServerAction::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn snapshot_group_prefix_cannot_bypass_hard_cap() {
    // the raw walk fails closed at this unknown empty group, so the 300
    // following routes are still counted against the hard cap.
    let (mut m, now) = server_ready();
    let mut payload = vec![0x7b, 0x7c]; // field 15, empty group
    payload.extend([0x0a, 0x00].repeat(300));
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    assert!(m.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        ServerAction::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn wrong_direction_types_are_rejected_by_header_before_decode() {
    // Server-role test: known wrong-direction types close on the
    // header alone — same external behavior as the
    // role/state match, no allocation.
    let (mut m, now) = server_ready();
    let actions = m.handle(frame(now, 2, &hello_ack(0)));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(e)] if e.contains("wrong-direction")
    ));
}

// ---------------------------------------------------------------------------
// correlation validation
// ---------------------------------------------------------------------------

#[test]
fn server_snapshot_decision_must_correlate() {
    let (mut m, now) = server_ready();
    let identity = proto::Identity {
        listen_match: "a.example.com".into(),
        listen_port: 443,
    }
    .encode_to_vec();
    let payload = snapshot_payload(vec![ld_field(1, &identity)]);
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    assert!(actions
        .iter()
        .any(|a| matches!(a, ServerAction::SnapshotReceived { seq: 2, .. })));
    // A decision for a seq we never received a snapshot for → protocol error.
    let actions = m.handle(ServerEvent::SnapshotDecision {
        seq: 99,
        accepted: vec![],
        rejected: vec![],
    });
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(e)] if e.contains("uncorrelated seq")
    ));
}

#[test]
fn server_snapshot_decision_correlated_sends_ack() {
    let (mut m, now) = server_ready();
    let identity = proto::Identity {
        listen_match: "a.example.com".into(),
        listen_port: 443,
    }
    .encode_to_vec();
    let payload = snapshot_payload(vec![ld_field(1, &identity)]);
    m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    let actions = m.handle(ServerEvent::SnapshotDecision {
        seq: 2,
        accepted: vec![key("a.example.com", 443)],
        rejected: vec![],
    });
    assert!(!m.is_closed());
    assert!(sends(&actions)
        .iter()
        .any(|(_, msg)| matches!(msg, Message::SnapshotAck(_))));
}

// ---------------------------------------------------------------------------
// duplicate Identity occurrences are rejected outright
// ---------------------------------------------------------------------------

#[test]
fn duplicate_identity_occurrences_close_the_connection() {
    // raw-wire abuse is capped BEFORE any prost decode: a Route with
    // two Identity occurrences is a protocol-error close, not a
    // per-route rejection (the per-route duplicate check remains in
    // parse_snapshot as defense in depth). prost would merge the
    // occurrences — the second one here carries unknown content that
    // must never be decoded past.
    let (mut m, now) = server_ready();
    let first = proto::Identity {
        listen_match: "a.example.com".into(),
        listen_port: 443,
    }
    .encode_to_vec();
    // Second occurrence carries unknown content (field 15) — prost would
    // merge it into the decoded identity; the first occurrence alone
    // looks canonical.
    let mut second = proto::Identity {
        listen_match: String::new(),
        listen_port: 0,
    }
    .encode_to_vec();
    second.extend_from_slice(&varint(15 << 3));
    second.push(1);
    // One Route with TWO field-1 Identity occurrences.
    let mut route = ld_field(1, &first);
    route.extend_from_slice(&ld_field(1, &second));
    let payload = snapshot_payload(vec![route]);
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    assert!(
        matches!(closes(&actions).as_slice(), [CloseReason::ProtocolError(_)]),
        "duplicate identity occurrences are raw-wire abuse: {actions:?}"
    );
}

// ---------------------------------------------------------------------------
// nested groups must not bypass the identity checks
// ---------------------------------------------------------------------------

#[test]
fn nested_groups_close_the_connection_at_the_raw_cap() {
    // A group inside the Route bytes breaks the pre-decode raw walk
    // fail-closed: group-carrying wire is a protocol-error close
    // (previously a per-route malformed_route rejection — the nested
    // cap moved before any prost decode, so the duplicate/
    // unknown-content checks always run on what prost decodes).
    let good = proto::Identity {
        listen_match: "a.example.com".into(),
        listen_port: 443,
    }
    .encode_to_vec();

    // Route 1: empty group (field 2, wire 3+4) BEFORE the identity.
    let mut r1 = vec![0x13, 0x14];
    r1.extend_from_slice(&ld_field(1, &good));
    // Route 2: identity, then a group, then a second identity carrying
    // unknown content — the group cannot hide the duplicate (fail-closed walk).
    let mut sneaky = proto::Identity {
        listen_match: String::new(),
        listen_port: 0,
    }
    .encode_to_vec();
    sneaky.extend_from_slice(&varint(15 << 3));
    sneaky.push(1);
    let mut r2 = ld_field(1, &good);
    r2.extend_from_slice(&[0x13, 0x14]);
    r2.extend_from_slice(&ld_field(1, &sneaky));

    for route in [r1, r2] {
        // fresh machine per route — the first close ends the connection.
        let (mut m, now) = server_ready();
        let payload = snapshot_payload(vec![route]);
        let actions = m.handle(ServerEvent::Frame {
            now,
            msg_type: msg_type::ROUTE_SNAPSHOT,
            seq: 2,
            payload,
        });
        assert!(
            matches!(closes(&actions).as_slice(), [CloseReason::ProtocolError(_)]),
            "group-carrying wire is raw-wire abuse: {actions:?}"
        );
    }
}

#[test]
fn nested_identity_flood_is_capped_before_any_decode() {
    // regression: one Route carrying hundreds of thousands of empty
    // Identity occurrences (0a 00) within the frame cap used to force
    // O(n) prost merge work plus an O(n) raw collection before the
    // duplicate rejection. The pre-decode nested cap bails on the
    // second occurrence — the connection closes immediately.
    let (mut m, now) = server_ready();
    let mut route = Vec::new();
    for _ in 0..200_000 {
        route.extend_from_slice(&[0x0a, 0x00]);
    }
    let payload = snapshot_payload(vec![route]);
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    assert!(
        matches!(closes(&actions).as_slice(), [CloseReason::ProtocolError(_)]),
        "a nested identity flood is raw-wire abuse: {actions:?}"
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, ServerAction::SnapshotReceived { .. })),
        "the flood must never reach snapshot processing: {actions:?}"
    );
}

// ---------------------------------------------------------------------------
// invalid-port echo must not truncate into a wrong port
// ---------------------------------------------------------------------------

#[test]
fn invalid_port_echo_does_not_truncate() {
    let (mut m, now) = server_ready();
    // Port 65537 does not fit u16; the port is rejected instead of truncating.
    let identity = proto::Identity {
        listen_match: "a.example.com".into(),
        listen_port: 65537,
    }
    .encode_to_vec();
    let payload = snapshot_payload(vec![ld_field(1, &identity)]);
    let actions = m.handle(ServerEvent::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    match actions.as_slice() {
        [ServerAction::SnapshotReceived {
            routes, malformed, ..
        }] => {
            assert!(routes.is_empty());
            assert_eq!(malformed.len(), 1);
            assert_eq!(malformed[0].detail, "invalid_port");
            assert_eq!(
                malformed[0].key.port, 0,
                "out-of-range port must echo as 0 (clearly invalid), not a truncated value"
            );
            assert_eq!(malformed[0].key.hostname, Some("a.example.com".into()));
        }
        other => panic!("expected SnapshotReceived, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// machine-side tick reconciliation
// ---------------------------------------------------------------------------

#[test]
fn tick_reconciliation_removes_only_timely_answered_pings() {
    // A Pong that arrived in time but is still queued behind earlier
    // pending events must not lose to a tick: the machine removes the
    // answered ping when the tick carries the read-time arrivals
    // snapshot. Probed behaviorally — a tick past the deadline closes
    // as PeerDead exactly when the ping was NOT reconciled.
    let timeout = cfg().liveness_timeout;
    let peer_dead_despite = |offset_secs: Option<i64>, wrong_nonce: bool| {
        let mut m = ServerMachine::new(cfg(), t0(), 0);
        let start = t0();
        let tick_at = start + Duration::from_secs(6);
        let mut nonce = None;
        for a in handle_confirmed(&mut m, tick(tick_at), tick_at) {
            if let ServerAction::Send {
                msg: Message::Ping(l),
                ..
            } = a
            {
                nonce = Some(l.nonce);
            }
        }
        let nonce = nonce.expect("the tick emits the initial ping");
        let mut map = HashMap::new();
        if let Some(off) = offset_secs {
            let arrived = if off >= 0 {
                tick_at + Duration::from_secs(off as u64)
            } else {
                tick_at - Duration::from_secs((-off) as u64)
            };
            map.insert(if wrong_nonce { nonce + 1000 } else { nonce }, arrived);
        }
        let at = tick_at + timeout + Duration::from_secs(1);
        let actions = m.handle(ServerEvent::Tick {
            now: at,
            pong_arrivals: map,
        });
        closes(&actions).contains(&CloseReason::PeerDead)
    };

    let t = timeout.as_secs() as i64;
    assert!(
        peer_dead_despite(None, false),
        "no arrival → the ping expires"
    );
    assert!(
        !peer_dead_despite(Some(t / 2), false),
        "timely arrival reconciles the ping"
    );
    assert!(
        !peer_dead_despite(Some(t), false),
        "exactly at the deadline still counts (<=)"
    );
    assert!(
        peer_dead_despite(Some(t + 1), false),
        "a late arrival does not reconcile"
    );
    assert!(
        peer_dead_despite(Some(-1), false),
        "a pre-transmission spray is not an answer (nonces are sequential, hence guessable)"
    );
    assert!(
        peer_dead_despite(Some(1), true),
        "an arrival for a different nonce does not reconcile"
    );
}

#[test]
fn timely_pong_arrival_does_not_skip_the_hello_deadline() {
    // Regression: adapter-side tick dropping used to skip ALL tick
    // logic — including the pre-Hello deadline — whenever a timely
    // Pong arrival was recorded. The machine now reconciles the ping
    // itself and still evaluates every other deadline.
    let mut m = ServerMachine::new(cfg(), t0(), 0);
    let start = t0();
    m.arm_hello_deadline(start + Duration::from_secs(10));
    // A ping, confirmed at +6 s.
    let tick_at = start + Duration::from_secs(6);
    let actions = handle_confirmed(&mut m, tick(tick_at), tick_at);
    let nonce = ping_nonce(&actions);
    // The Pong arrived at +8 s (timely) but is still queued; the tick
    // at +11 s carries the arrival snapshot — past the Hello deadline
    // (+10 s). The deadline still fires.
    let mut map = HashMap::new();
    map.insert(nonce, start + Duration::from_secs(8));
    let at = start + Duration::from_secs(11);
    let actions = m.handle(ServerEvent::Tick {
        now: at,
        pong_arrivals: map,
    });
    assert!(
        matches!(
            actions.as_slice(),
            [ServerAction::Close(CloseReason::ProtocolError(_))]
        ),
        "the Hello deadline still fires despite the timely arrival: {actions:?}"
    );
}

// ---------------------------------------------------------------------------
// the pre-Hello deadline
// ---------------------------------------------------------------------------

#[test]
fn hello_deadline_closes_pre_hello_connection() {
    // a server connection whose control stream opened but never
    // received a Hello must be closed at the deadline — even though it
    // answers every ping (pre-Hello connections must not hold permits
    // indefinitely).
    let mut m = ServerMachine::new(cfg(), t0(), 0);
    let start = t0();
    // the adapter arms the ABSOLUTE accept-time deadline; the machine
    // no longer owns the duration (one total pre-auth budget).
    m.arm_hello_deadline(start + Duration::from_secs(10));
    // Before the deadline: ticks (with answered pings) keep it alive.
    let mut now = start;
    for _ in 0..5 {
        now += Duration::from_secs(1);
        let actions = m.handle(tick(now));
        // Answer every ping so liveness never fires.
        for a in actions {
            if let ServerAction::Send {
                seq,
                msg: Message::Ping(l),
            } = a
            {
                let _ = m.handle(frame(now, seq, &Message::Pong(l)));
            }
        }
        assert!(!m.is_closed(), "alive before the hello deadline");
    }
    // Past the deadline: protocol-error close.
    now = start + Duration::from_secs(11);
    let actions = m.handle(tick(now));
    assert!(m.is_closed());
    assert!(actions
        .iter()
        .any(|a| matches!(a, ServerAction::Close(CloseReason::ProtocolError(_)))));
}

#[test]
fn hello_arriving_at_or_past_the_deadline_is_refused() {
    // enforcement at frame-arrival time: reader events are processed
    // before ticks, so a late Hello must not transition the state and
    // dodge the deadline — it is refused with the same protocol error
    // the tick would emit.
    let mut m = ServerMachine::new(cfg(), t0(), 0);
    let start = t0();
    let deadline = start + Duration::from_secs(10);
    m.arm_hello_deadline(deadline);
    // exactly at the deadline: refused (now >= deadline).
    let actions = m.handle(frame(deadline, 1, &hello("stack-a")));
    assert!(m.is_closed());
    assert!(!actions
        .iter()
        .any(|a| matches!(a, ServerAction::HelloReceived { .. })));
    assert!(actions
        .iter()
        .any(|a| matches!(a, ServerAction::Close(CloseReason::ProtocolError(_)))));
}

#[test]
fn hello_deadline_stays_armed_until_the_decision_is_applied() {
    // the deadline travels with the state into AwaitHelloDecision:
    // registration shares the pre-auth budget, so a tick past the
    // deadline while the adapter still owes the HelloDecision closes
    // the connection (protocol error).
    let mut m = ServerMachine::new(cfg(), t0(), 0);
    let start = t0();
    m.arm_hello_deadline(start + Duration::from_secs(10));
    let actions = m.handle(frame(start, 1, &hello("stack-a")));
    assert!(actions
        .iter()
        .any(|a| matches!(a, ServerAction::HelloReceived { .. })));
    // past the deadline, still undecided: protocol-error close.
    let later = start + Duration::from_secs(11);
    let actions = m.handle(tick(later));
    assert!(m.is_closed());
    assert!(actions
        .iter()
        .any(|a| matches!(a, ServerAction::Close(CloseReason::ProtocolError(_)))));
}

#[test]
fn late_hello_decision_is_refused_before_any_send() {
    // Check-then-act: a decision made at/past the carried pre-auth
    // deadline is refused with the same protocol error the tick would
    // emit — BEFORE any HelloAck/Result send or state change, so a
    // late application cannot disarm the deadline.
    let mut m = ServerMachine::new(cfg(), t0(), 0);
    let start = t0();
    let deadline = start + Duration::from_secs(10);
    m.arm_hello_deadline(deadline);
    let actions = m.handle(frame(start, 1, &hello("stack-a")));
    assert!(actions
        .iter()
        .any(|a| matches!(a, ServerAction::HelloReceived { .. })));
    // exactly at the deadline: refused (at >= deadline).
    let actions = m.handle(ServerEvent::HelloDecision {
        seq: 1,
        at: deadline,
        decision: HelloDecision::Accept,
    });
    assert!(m.is_closed());
    assert!(sends(&actions).is_empty(), "no HelloAck may be sent");
    assert!(actions
        .iter()
        .any(|a| matches!(a, ServerAction::Close(CloseReason::ProtocolError(_)))));
    // the state did not leave AwaitHelloDecision: the deadline is
    // still reported (the close is the core's, not a transition).
    assert_eq!(m.hello_deadline(), Some(deadline));
}

#[test]
fn hello_deadline_disarms_once_the_decision_is_applied() {
    // once the adapter applies its HelloDecision the connection
    // leaves the pre-auth phase and the deadline no longer applies.
    let mut m = ServerMachine::new(cfg(), t0(), 0);
    let start = t0();
    m.arm_hello_deadline(start + Duration::from_secs(10));
    let actions = m.handle(frame(start, 1, &hello("stack-a")));
    assert!(actions
        .iter()
        .any(|a| matches!(a, ServerAction::HelloReceived { .. })));
    // the adapter decides before the deadline.
    let decided = start + Duration::from_secs(5);
    let _actions = handle_confirmed(
        &mut m,
        ServerEvent::HelloDecision {
            seq: 1,
            at: decided,
            decision: HelloDecision::Accept,
        },
        decided,
    );
    assert!(!m.is_closed());
    // well past the deadline: no close from the hello deadline.
    let later = start + Duration::from_secs(3600);
    let actions = handle_confirmed(&mut m, tick(later), later);
    assert!(!m.is_closed());
    assert!(!actions
        .iter()
        .any(|a| matches!(a, ServerAction::Close(CloseReason::ProtocolError(_)))));
}

#[test]
fn seq_exhaustion_in_rejection_paths_emits_exactly_one_close() {
    // Regression: when send_result crosses the seq threshold it emits
    // the SEQ_EXHAUSTED farewell AND the terminal Close itself — the
    // rejection paths then appended their own Close, producing two
    // terminal actions. Each path must emit exactly one Close.
    //
    // Threshold 2 with the default 15 s liveness (5 s ping interval):
    // two tick-driven pings take send seqs 1 and 2, leaving seq_send
    // at 3 > 2 so the NEXT send exhausts. Incoming frames stay within
    // the threshold (the receive side enforces it symmetrically), and
    // unanswered pings stay inside the liveness window throughout.
    let cfg = super::super::Config {
        seq_close_threshold: 2,
        ..cfg()
    };
    let ping = Duration::from_secs(5); // liveness_timeout / 3

    // Path 1: invalid-label Hello — ticks first drive seq_send past
    // the threshold, then the rejection's send_result exhausts.
    let mut m = ServerMachine::new(cfg.clone(), t0(), 0);
    m.handle(tick(t0() + ping));
    m.handle(tick(t0() + 2 * ping));
    let actions = m.handle(frame(t0() + 2 * ping, 1, &hello("")));
    assert_eq!(
        closes(&actions).as_slice(),
        &[CloseReason::SeqExhausted],
        "invalid-label path must emit exactly one Close"
    );

    // Path 2: HelloDecision::Reject — Hello first, ticks drive
    // seq_send past the threshold, then the decision's send_result
    // exhausts.
    let mut m = ServerMachine::new(cfg.clone(), t0(), 0);
    m.handle(frame(t0(), 1, &hello("stack-a")));
    m.handle(tick(t0() + ping));
    m.handle(tick(t0() + 2 * ping));
    let actions = m.handle(ServerEvent::HelloDecision {
        seq: 1,
        at: t0() + 2 * ping,
        decision: HelloDecision::Reject {
            code: ErrorCode::OwnerConflict,
            detail: "conflict".into(),
        },
    });
    assert_eq!(
        closes(&actions).as_slice(),
        &[CloseReason::SeqExhausted],
        "HelloDecision::Reject path must emit exactly one Close"
    );

    // Path 3: Superseded — the Wait HelloAck takes send seq 1, one
    // tick-driven ping takes seq 2, and the Superseded send_result
    // exhausts.
    let mut m = ServerMachine::new(cfg, t0(), 0);
    m.handle(frame(t0(), 1, &hello("stack-a")));
    m.handle(ServerEvent::HelloDecision {
        seq: 1,
        at: t0(),
        decision: HelloDecision::Wait { hint_secs: 15 },
    });
    m.handle(tick(t0() + ping));
    let actions = m.handle(ServerEvent::ArbitrationResolved {
        outcome: ArbitrationOutcome::Superseded,
    });
    assert_eq!(
        closes(&actions).as_slice(),
        &[CloseReason::SeqExhausted],
        "Superseded path must emit exactly one Close"
    );
}
