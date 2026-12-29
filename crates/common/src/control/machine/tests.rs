//! Tests for the sans-I/O machine (#100 required tests: unknown types/fields,
//! malformed frames, arbitration-adjacent flows, stale seq, snapshot
//! identity rule, seq exhaustion). All times are manual — the machine never
//! reads a clock.

use super::*;
use crate::control::proto::msg_type;
use crate::control::proto::{Hello, HelloAck, Liveness, RouteSnapshot, SnapshotAck};

fn t0() -> Instant {
    Instant::now()
}

fn cfg() -> Config {
    Config::default()
}

/// Build a Frame event from a message.
fn frame(now: Instant, seq: u32, msg: &Message) -> Event {
    Event::Frame {
        now,
        msg_type: msg.type_id(),
        seq,
        payload: msg.encode(),
    }
}

fn hello(client_id: &str) -> Message {
    Message::Hello(Hello {
        capabilities: 0,
        client_id: client_id.into(),
    })
}

fn hello_ack(wait_hint_secs: u32) -> Message {
    Message::HelloAck(HelloAck {
        capabilities: 0,
        wait_hint_secs,
    })
}

fn key(host: &str, port: u16) -> RouteKey {
    RouteKey {
        port,
        hostname: if host.is_empty() {
            None
        } else {
            Some(host.into())
        },
    }
}

fn sends(actions: &[Action]) -> Vec<(u32, Message)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send { seq, msg } => Some((*seq, msg.clone())),
            _ => None,
        })
        .collect()
}

fn closes(actions: &[Action]) -> Vec<CloseReason> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Close(r) => Some(r.clone()),
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// handshake choreography
// ---------------------------------------------------------------------------

#[test]
fn client_handshake_flow() {
    let now = t0();
    let (mut m, actions) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    // Construction emits Hello with seq 1.
    assert_eq!(
        sends(&actions),
        vec![(1, hello("stack-a"))],
        "client opens with Hello seq 1"
    );

    // HelloAck{wait:0} (server's seq 1) → registered.
    let actions = m.handle(frame(now, 1, &hello_ack(0)));
    assert!(actions.contains(&Action::ReadyForSnapshot));
    assert!(closes(&actions).is_empty());

    // The adapter pushes the desired state.
    let actions = m.handle(Event::PushSnapshot {
        routes: vec![key("a.example.com", 443)],
    });
    let sent = sends(&actions);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, 2, "snapshot is the client's seq 2");
    assert!(matches!(sent[0].1, Message::RouteSnapshot(_)));

    // SnapshotAck (server's seq 2) → applied, FIFO-correlated.
    let ack = Message::SnapshotAck(SnapshotAck {
        accepted: vec![Route::from_key(&key("a.example.com", 443))],
        rejected: vec![],
    });
    let actions = m.handle(frame(now, 2, &ack));
    match actions.as_slice() {
        [Action::SnapshotApplied { accepted, rejected }] => {
            assert_eq!(accepted, &vec![key("a.example.com", 443)]);
            assert!(rejected.is_empty());
        }
        other => panic!("expected SnapshotApplied, got {other:?}"),
    }
}

#[test]
fn push_snapshot_contract_drop_until_established_then_latest_wins() {
    // #229: PushSnapshot is DROPPED unless Established (the old comment
    // claimed "held"). The client adapter re-sends the current routes on
    // ReadyForSnapshot at establishment, so the latest desired state wins.
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);

    // Before any HelloAck: dropped.
    let actions = m.handle(Event::PushSnapshot {
        routes: vec![key("early.example.com", 443)],
    });
    assert!(sends(&actions).is_empty(), "dropped pre-Established");

    // Establishment emits ReadyForSnapshot → the adapter re-sends the
    // CURRENT routes (here: the latest desired state, not the dropped one).
    let actions = m.handle(frame(now, 1, &hello_ack(0)));
    assert!(actions.contains(&Action::ReadyForSnapshot));
    let actions = m.handle(Event::PushSnapshot {
        routes: vec![key("latest.example.com", 443)],
    });
    let sent = sends(&actions);
    assert_eq!(sent.len(), 1);
    assert!(
        matches!(&sent[0].1, Message::RouteSnapshot(s) if s.routes.len() == 1),
        "the re-sent snapshot carries the latest routes"
    );
}

#[test]
fn snapshot_ack_unknown_reject_code_is_preserved_not_mapped_to_ok() {
    // #232: a rejection code this binary does not know must stay unknown
    // (code: None) with the raw value preserved — never misreported as Ok.
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    m.handle(Event::PushSnapshot {
        routes: vec![key("a.example.com", 443)],
    });
    // Server's SnapshotAck (seq 2) rejecting with unknown code 99.
    let ack = Message::SnapshotAck(SnapshotAck {
        accepted: vec![],
        rejected: vec![Rejected {
            identity: Some(Route::from_key(&key("a.example.com", 443))),
            code: 99,
            detail: "future_reason".into(),
        }],
    });
    let actions = m.handle(frame(now, 2, &ack));
    match actions.as_slice() {
        [Action::SnapshotApplied { rejected, .. }] => {
            assert_eq!(rejected.len(), 1);
            assert_eq!(rejected[0].code, None, "unknown code stays unknown");
            assert_eq!(rejected[0].raw_code, 99, "raw code preserved");
            assert_eq!(rejected[0].detail, "future_reason");
        }
        other => panic!("expected SnapshotApplied, got {other:?}"),
    }
}

#[test]
fn snapshot_dropped_removes_correlation_entry() {
    // #231: a deliberately dropped snapshot must not leave its seq in
    // awaiting_decision — a later decision for it is uncorrelated.
    let (mut m, now) = server_ready();
    let snap = Message::RouteSnapshot(RouteSnapshot {
        routes: vec![Route::from_key(&key("a.example.com", 443))],
    });
    let actions = m.handle(frame(now, 2, &snap));
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::SnapshotReceived { seq: 2, .. })));
    m.handle(Event::SnapshotDropped { seq: 2 });
    let actions = m.handle(Event::SnapshotDecision {
        seq: 2,
        accepted: vec![],
        rejected: vec![],
    });
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Close(CloseReason::ProtocolError(e)) if e.contains("uncorrelated")
    )));
}

#[test]
fn arbitration_wait_cap_scales_with_liveness_and_keeps_absolute_cap() {
    // #181: default 15 s → 60 s; non-default 30 s → 120 s. The separate
    // absolute cap still wins when lower, and huge server hints cannot
    // extend either bound.
    let mut cfg = cfg();
    assert_eq!(cfg.arbitration_wait_cap(120), 60);
    cfg.liveness_timeout = Duration::from_secs(30);
    assert_eq!(cfg.arbitration_wait_cap(u32::MAX), 120);
    cfg.max_wait_secs = 30;
    assert_eq!(cfg.arbitration_wait_cap(u32::MAX), 30);
}

#[test]
fn live_timing_reload_rescales_an_existing_arbitration_wait() {
    // #181: the deadline is not frozen when HelloAck arrives. Raising and
    // lowering the local timeout recomputes it from the ORIGINAL start.
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(120)));
    assert_eq!(
        m.wait.map(|w| w.deadline),
        Some(now + Duration::from_secs(60))
    );

    m.set_liveness_timeout(Duration::from_secs(30), now + Duration::from_secs(10));
    assert_eq!(
        m.wait.map(|w| w.deadline),
        Some(now + Duration::from_secs(120))
    );
    m.set_liveness_timeout(Duration::from_secs(5), now + Duration::from_secs(20));
    assert_eq!(
        m.wait.map(|w| w.deadline),
        Some(now + Duration::from_secs(20))
    );
}

#[test]
fn client_deferred_flow_and_wait_cap() {
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);

    // HelloAck{wait:15} → deferred; snapshot pushes are held.
    let actions = m.handle(frame(now, 1, &hello_ack(15)));
    assert!(sends(&actions).is_empty());
    let actions = m.handle(Event::PushSnapshot {
        routes: vec![key("a.example.com", 443)],
    });
    assert!(
        sends(&actions).is_empty(),
        "dropped while deferred — the adapter re-sends on ReadyForSnapshot (#229)"
    );

    // Wait cap: hint 15 < max 60 → deadline at +15 s.
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(14),
    });
    assert!(!closes(&actions).contains(&CloseReason::WaitExpired));
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(16),
    });
    assert!(closes(&actions).contains(&CloseReason::WaitExpired));

    // Hint above the effective 4× local-timeout cap is clamped to 60 s.
    let (mut m2, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m2.handle(frame(now, 1, &hello_ack(120)));
    let actions = m2.handle(Event::Tick {
        now: now + Duration::from_secs(59),
    });
    assert!(!closes(&actions).contains(&CloseReason::WaitExpired));
    let actions = m2.handle(Event::Tick {
        now: now + Duration::from_secs(61),
    });
    assert!(closes(&actions).contains(&CloseReason::WaitExpired));
}

#[test]
fn client_deferred_then_final_accept() {
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(15)));
    // Final HelloAck{wait:0} (server's seq 2) → registered.
    let actions = m.handle(frame(now, 2, &hello_ack(0)));
    assert!(actions.contains(&Action::ReadyForSnapshot));
    // A repeated wait-HelloAck is a protocol error.
    let (mut m2, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m2.handle(frame(now, 1, &hello_ack(15)));
    let actions = m2.handle(frame(now, 2, &hello_ack(15)));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));
}

#[test]
fn client_result_rejects_the_hello() {
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    let result = Message::Result(ResultMsg {
        in_reply_to: 1,
        code: ErrorCode::OwnerCapExceeded as i32,
        detail: "too many live owners".into(),
    });
    let actions = m.handle(frame(now, 1, &result));
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::ResultReceived {
            code,
            in_reply_to: 1,
            ..
        } if *code == ErrorCode::OwnerCapExceeded as i32
    )));
    assert!(closes(&actions).contains(&CloseReason::Rejected {
        code: ErrorCode::OwnerCapExceeded,
        detail: "too many live owners".into()
    }));
    assert!(m.is_closed());
}

#[test]
fn server_handshake_flow() {
    let now = t0();
    let mut m = Machine::new_server(cfg(), now);

    // Client Hello (seq 1) → HelloReceived; state awaits the decision.
    let actions = m.handle(frame(now, 1, &hello("stack-a")));
    assert!(actions.contains(&Action::HelloReceived {
        seq: 1,
        client_id: "stack-a".into(),
        capabilities: 0
    }));

    // A repeated Hello before the decision is a protocol error.
    let mut m_dup = Machine::new_server(cfg(), now);
    m_dup.handle(frame(now, 1, &hello("stack-a")));
    let actions = m_dup.handle(frame(now, 2, &hello("stack-a")));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));

    // Accept → HelloAck{wait:0} (server's seq 1).
    let actions = m.handle(Event::HelloDecision {
        seq: 1,
        decision: HelloDecision::Accept,
    });
    assert_eq!(sends(&actions), vec![(1, hello_ack(0))]);

    // First snapshot (client's seq 2) → SnapshotReceived.
    let snap = Message::RouteSnapshot(RouteSnapshot {
        routes: vec![Route::from_key(&key("a.example.com", 443))],
    });
    let actions = m.handle(frame(now, 2, &snap));
    match actions.as_slice() {
        [Action::SnapshotReceived {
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
    let actions = m.handle(Event::SnapshotDecision {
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
        [Action::SnapshotReceived { seq: 3, .. }]
    ));
}

#[test]
fn server_rejects_invalid_label() {
    let now = t0();
    let mut m = Machine::new_server(cfg(), now);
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
    let mut m = Machine::new_server(cfg(), now);
    m.handle(frame(now, 1, &hello("stack-a")));
    let actions = m.handle(Event::HelloDecision {
        seq: 1,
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
    let mut m = Machine::new_server(cfg(), now);
    m.handle(frame(now, 1, &hello("stack-a")));
    let actions = m.handle(Event::HelloDecision {
        seq: 1,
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
    let mut m2 = Machine::new_server(cfg(), now);
    m2.handle(frame(now, 1, &hello("stack-a")));
    m2.handle(Event::HelloDecision {
        seq: 1,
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
    let actions = m.handle(Event::ArbitrationResolved {
        outcome: ArbitrationOutcome::Accept,
    });
    assert_eq!(sends(&actions), vec![(2, hello_ack(0))]);

    // Incumbent won → Result{SUPERSEDED} correlated to the Hello's seq.
    let mut m3 = Machine::new_server(cfg(), now);
    m3.handle(frame(now, 1, &hello("stack-a")));
    m3.handle(Event::HelloDecision {
        seq: 1,
        decision: HelloDecision::Wait { hint_secs: 15 },
    });
    let actions = m3.handle(Event::ArbitrationResolved {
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
    let cfg = Config {
        local_capabilities: 0b101,
        ..cfg()
    };
    let mut m = Machine::new_server(cfg, now);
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
        [Action::HelloReceived {
            capabilities: 0b111,
            ..
        }]
    ));
    let actions = m.handle(Event::HelloDecision {
        seq: 1,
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

// ---------------------------------------------------------------------------
// seq enforcement (#100: stale/replayed/wrapped seq)
// ---------------------------------------------------------------------------

#[test]
fn seq_mismatch_replay_gap_and_wrap_are_protocol_errors() {
    let now = t0();
    // Gap: first frame with seq 2.
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    let actions = m.handle(frame(now, 2, &hello_ack(0)));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));

    // Replay: seq 1 twice.
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    let actions = m.handle(frame(now, 1, &hello_ack(0)));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));

    // Wrap without prior SEQ_EXHAUSTED notice: after seq 2, a frame with
    // seq 1 again (a wrapped sender) → mismatch → close.
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    m.handle(Event::PushSnapshot {
        routes: vec![key("a.example.com", 443)],
    });
    let actions = m.handle(frame(now, 1, &hello_ack(0)));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));
}

#[test]
fn unknown_type_is_skipped_and_consumes_seq() {
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    // Unknown type 0x99 with seq 1: skipped, counted, seq consumed.
    let actions = m.handle(Event::Frame {
        now,
        msg_type: 0x99,
        seq: 1,
        payload: vec![1, 2, 3],
    });
    assert_eq!(
        actions,
        vec![Action::UnknownTypeSkipped {
            msg_type: 0x99,
            seq: 1,
            len: 3
        }]
    );
    // The next frame must be seq 2 — the skip consumed seq 1.
    let actions = m.handle(frame(now, 2, &hello_ack(0)));
    assert!(actions.contains(&Action::ReadyForSnapshot));
}

#[test]
fn malformed_known_type_is_a_protocol_error() {
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::HELLO_ACK,
        seq: 1,
        payload: vec![0xFF], // invalid protobuf
    });
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));
}

#[test]
fn unexpected_message_in_state_is_a_protocol_error() {
    let now = t0();
    // Server receives HelloAck (a client-only message).
    let mut m = Machine::new_server(cfg(), now);
    let actions = m.handle(frame(now, 1, &hello_ack(0)));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));
    // Client receives a RouteSnapshot (a server-only... client→server msg).
    let (mut c, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    let snap = Message::RouteSnapshot(RouteSnapshot { routes: vec![] });
    let actions = c.handle(frame(now, 1, &snap));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));
}

// ---------------------------------------------------------------------------
// ping/pong liveness (#100: arbitration timing variants use the same path)
// ---------------------------------------------------------------------------

#[test]
fn ping_schedule_and_pong_matching() {
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    // Ping interval = 15/3 = 5 s.
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(4),
    });
    assert!(sends(&actions).is_empty(), "no ping before the interval");
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(5),
    });
    let sent = sends(&actions);
    assert_eq!(sent.len(), 1);
    let nonce = match &sent[0].1 {
        Message::Ping(Liveness { nonce }) => *nonce,
        other => panic!("expected Ping, got {other:?}"),
    };

    // A Ping from the peer is answered with a Pong carrying the same nonce.
    let actions = m.handle(frame(
        now + Duration::from_secs(5),
        1,
        &Message::Ping(Liveness { nonce: 77 }),
    ));
    assert_eq!(
        sends(&actions),
        vec![(3, Message::Pong(Liveness { nonce: 77 }))]
    );

    // A Pong matching the outstanding ping → PongMatched (carrying the
    // frame-arrival time, #110), and NOT answered.
    let actions = m.handle(frame(
        now + Duration::from_secs(6),
        2,
        &Message::Pong(Liveness { nonce }),
    ));
    assert_eq!(
        actions,
        vec![Action::PongMatched {
            nonce,
            at: now + Duration::from_secs(6),
        }]
    );

    // An unmatched Pong is ignored entirely.
    let actions = m.handle(frame(
        now + Duration::from_secs(7),
        3,
        &Message::Pong(Liveness { nonce: 999 }),
    ));
    assert!(actions.is_empty());
}

#[test]
fn liveness_deadline_declares_the_peer_dead() {
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    // Pings at +5, +10, +15 … none answered. The oldest unanswered ping
    // (sent at +5) exceeds the 15 s timeout at +21.
    for secs in [5, 10, 15, 20] {
        m.handle(Event::Tick {
            now: now + Duration::from_secs(secs),
        });
    }
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(21),
    });
    assert!(closes(&actions).contains(&CloseReason::PeerDead));
    assert!(m.is_closed());
}

#[test]
fn pongs_keep_the_connection_alive() {
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    // Ping at +5 (nonce 1); answer it at +6.
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(5),
    });
    let nonce = match sends(&actions)[0].1 {
        Message::Ping(Liveness { nonce }) => nonce,
        _ => panic!(),
    };
    m.handle(frame(
        now + Duration::from_secs(6),
        1,
        &Message::Pong(Liveness { nonce }),
    ));
    // Ping at +10 (nonce 2); answer at +11.
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(10),
    });
    let nonce2 = match sends(&actions)[0].1 {
        Message::Ping(Liveness { nonce }) => nonce,
        _ => panic!(),
    };
    m.handle(frame(
        now + Duration::from_secs(11),
        2,
        &Message::Pong(Liveness { nonce: nonce2 }),
    ));
    // At +21 the oldest outstanding ping is from +10 → age 11 < 15: alive.
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(21),
    });
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
}

#[test]
fn probe_event_sends_ping_with_the_given_nonce() {
    let now = t0();
    let mut m = Machine::new_server(cfg(), now);
    let probe_nonce = (1u64 << 63) | 7;
    let actions = m.handle(Event::Probe { nonce: probe_nonce });
    assert_eq!(
        sends(&actions),
        vec![(1, Message::Ping(Liveness { nonce: probe_nonce }))]
    );
    m.handle(Event::ProbeSent { nonce: probe_nonce });
    // The Pong for it is surfaced as PongMatched (adapter → arbitrator),
    // carrying the frame-arrival time (#110).
    let actions = m.handle(frame(
        now,
        1,
        &Message::Pong(Liveness { nonce: probe_nonce }),
    ));
    assert_eq!(
        actions,
        vec![Action::PongMatched {
            nonce: probe_nonce,
            at: now,
        }]
    );
}

#[test]
fn probe_sent_enables_matching_without_generic_peer_dead() {
    // #181: queueing does not age a probe. ProbeSent enables Pong matching,
    // but ONLY the arbitrator owns the transmission deadline and expiry.
    let now = t0();
    let mut m = Machine::new_server(cfg(), now);
    m.next_ping_at = now + Duration::from_secs(3600);
    let nonce = (1u64 << 63) | 7;
    m.handle(Event::Probe { nonce });
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(20),
    });
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));

    let sent_at = now + Duration::from_secs(20);
    m.handle(Event::ProbeSent { nonce });
    assert_eq!(m.outstanding_probes.front(), Some(&nonce));
    assert!(m.outstanding_pings.is_empty());
    let actions = m.handle(Event::Tick {
        now: sent_at + Duration::from_secs(16),
    });
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
}

#[test]
fn abort_before_send_feedback_retracts_the_queued_probe() {
    let now = t0();
    let mut m = Machine::new_server(cfg(), now);
    m.next_ping_at = now + Duration::from_secs(3600);
    let nonce = (1u64 << 63) | 7;
    m.handle(Event::Probe { nonce });
    m.handle(Event::ProbeAborted { nonce });
    m.handle(Event::ProbeSent { nonce });
    assert!(m.probes_awaiting_send.is_empty());
    assert!(m.outstanding_probes.is_empty());
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(16),
    });
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
}

#[test]
fn abort_after_send_feedback_removes_the_outstanding_probe() {
    let now = t0();
    let mut m = Machine::new_server(cfg(), now);
    m.next_ping_at = now + Duration::from_secs(3600);
    let nonce = (1u64 << 63) | 7;
    m.handle(Event::Probe { nonce });
    m.handle(Event::ProbeSent { nonce });
    assert_eq!(m.outstanding_probes.len(), 1);

    m.handle(Event::ProbeAborted { nonce });
    assert!(m.outstanding_probes.is_empty());
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(16),
    });
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
}

#[test]
fn abort_then_stale_probe_and_sent_is_inert() {
    // #181: adapter cross-driver ordering can deliver Abort before the
    // stale Probe. The nonce floor rejects both later events in constant
    // memory; even without it, no generic PeerDead or arbitrator deadline
    // could result.
    let now = t0();
    let mut m = Machine::new_server(cfg(), now);
    m.next_ping_at = now + Duration::from_secs(3600);
    let nonce = (1u64 << 63) | 7;
    m.handle(Event::ProbeAborted { nonce });
    let actions = m.handle(Event::Probe { nonce });
    assert!(sends(&actions).is_empty());
    m.handle(Event::ProbeSent { nonce });
    assert!(m.probes_awaiting_send.is_empty());
    assert!(m.outstanding_probes.is_empty());
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(100),
    });
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
}

// ---------------------------------------------------------------------------
// seq exhaustion (#100: graceful disconnect with lowered threshold)
// ---------------------------------------------------------------------------

#[test]
fn seq_exhaustion_sends_farewell_and_closes() {
    let now = t0();
    let cfg = Config {
        seq_close_threshold: 3,
        ..cfg()
    };
    let (mut m, actions) = Machine::new_client(cfg, now, "stack-a".into(), 0);
    assert_eq!(sends(&actions)[0].0, 1, "Hello seq 1");
    m.handle(frame(now, 1, &hello_ack(0)));
    // Snapshots take seqs 2 and 3 (threshold inclusive).
    let actions = m.handle(Event::PushSnapshot { routes: vec![] });
    assert_eq!(sends(&actions)[0].0, 2);
    let actions = m.handle(Event::PushSnapshot { routes: vec![] });
    assert_eq!(sends(&actions)[0].0, 3);
    // The next send would exceed the threshold → farewell + graceful close.
    let actions = m.handle(Event::PushSnapshot { routes: vec![] });
    let sent = sends(&actions);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, 4, "the farewell uses the next seq");
    assert!(matches!(
        &sent[0].1,
        Message::Result(ResultMsg { code, in_reply_to: 0, .. })
            if *code == ErrorCode::SeqExhausted as i32
    ));
    assert!(closes(&actions).contains(&CloseReason::SeqExhausted));
    assert!(m.is_closed());
    // Nothing further is sent.
    let actions = m.handle(Event::PushSnapshot { routes: vec![] });
    assert!(sends(&actions).is_empty());
}

#[test]
fn seq_exhausted_farewell_from_the_peer_closes_us() {
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    let farewell = Message::Result(ResultMsg {
        in_reply_to: 0,
        code: ErrorCode::SeqExhausted as i32,
        detail: "sequence space exhausted — reconnect".into(),
    });
    let actions = m.handle(frame(now, 1, &farewell));
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::ResultReceived { .. })));
    assert!(closes(&actions).contains(&CloseReason::SeqExhausted));
    assert!(m.is_closed());
}

// ---------------------------------------------------------------------------
// snapshot identity rule (#100: unknown fields / identity content)
// ---------------------------------------------------------------------------

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
    out
}

fn ld_field(field: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = varint(((field as u64) << 3) | 2);
    out.extend_from_slice(&varint(bytes.len() as u64));
    out.extend_from_slice(bytes);
    out
}

fn snapshot_payload(routes: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    for r in routes {
        out.extend_from_slice(&ld_field(1, &r));
    }
    out
}

fn server_ready() -> (Machine, Instant) {
    let now = t0();
    let mut m = Machine::new_server(cfg(), now);
    m.handle(frame(now, 1, &hello("stack-a")));
    m.handle(Event::HelloDecision {
        seq: 1,
        decision: HelloDecision::Accept,
    });
    (m, now)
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
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    match actions.as_slice() {
        [Action::SnapshotReceived {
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
    let actions = m.handle(Event::Frame {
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
fn snapshot_ack_without_outstanding_is_a_protocol_error() {
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    // No snapshot was sent, but an ack arrives.
    let ack = Message::SnapshotAck(SnapshotAck {
        accepted: vec![],
        rejected: vec![],
    });
    let actions = m.handle(frame(now, 2, &ack));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));
}

#[test]
fn push_snapshot_is_dropped_until_established() {
    // #229: dropped, not "held" — the adapter re-sends on ReadyForSnapshot.
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    // Before the HelloAck: dropped.
    let actions = m.handle(Event::PushSnapshot {
        routes: vec![key("a.example.com", 443)],
    });
    assert!(sends(&actions).is_empty());
    // After: sent.
    m.handle(frame(now, 1, &hello_ack(0)));
    let actions = m.handle(Event::PushSnapshot {
        routes: vec![key("a.example.com", 443)],
    });
    assert_eq!(sends(&actions).len(), 1);
}

#[test]
fn unknown_fields_in_hello_are_ignored() {
    // Tier-1 additive: a newer client's Hello with an extra field still
    // works against this binary.
    let now = t0();
    let mut m = Machine::new_server(cfg(), now);
    let mut payload = Hello {
        capabilities: 0,
        client_id: "stack-a".into(),
    }
    .encode_to_vec();
    payload.extend_from_slice(&varint(99 << 3)); // unknown field 99, varint
    payload.push(1);
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::HELLO,
        seq: 1,
        payload,
    });
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::HelloReceived { client_id, .. } if client_id == "stack-a"
    )));
}

#[test]
fn snapshot_hard_cap_closes_on_abuse_before_decoding() {
    // #104: beyond the hard cap (4× the soft cap, min 256) the connection
    // closes on the raw byte count — bounded work for an adversarial
    // snapshot, no 300-route decode.
    let (mut m, now) = server_ready();
    let payload = snapshot_payload(vec![ld_field(1, &[]); 300]);
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    assert!(m.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn snapshot_between_soft_and_hard_cap_is_processed_normally() {
    // #104: between the soft cap (64) and the hard cap (256) the normal
    // per-route rejection path applies — no connection close.
    let (mut m, now) = server_ready();
    let payload = snapshot_payload(vec![ld_field(1, &[]); 100]);
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    assert!(!m.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::SnapshotReceived { malformed, .. } if malformed.len() == 100
    )));
}

#[test]
fn snapshot_ack_over_hard_cap_is_rejected_before_decoding() {
    // #164: SnapshotAck's repeated fields are unbounded in prost — the
    // raw element cap must fire BEFORE decode on both roles. Server
    // receives a wrong-direction SnapshotAck with 300 empty Rejected
    // elements (each `0x12 0x00`): closed on the raw count, no
    // 300-struct allocation.
    let (mut m, now) = server_ready();
    let payload = [0x12, 0x00].repeat(300);
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::SNAPSHOT_ACK,
        seq: 2,
        payload,
    });
    assert!(m.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn snapshot_ack_cap_counts_accepted_and_rejected_collectively() {
    // #164: 200 accepted + 100 rejected are each under the 256 hard cap
    // but 300 together — the collective count must close the connection.
    let (mut m, now) = server_ready();
    let mut payload = [0x0a, 0x00].repeat(200); // tag 1 (accepted)
    payload.extend([0x12, 0x00].repeat(100)); // tag 2 (rejected)
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::SNAPSHOT_ACK,
        seq: 2,
        payload,
    });
    assert!(m.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn snapshot_group_prefix_cannot_bypass_hard_cap() {
    // #179: the raw walker used to stop at this unknown empty group and
    // return Some(0); prost skipped it and decoded all 300 following routes.
    let (mut m, now) = server_ready();
    let mut payload = vec![0x7b, 0x7c]; // field 15, empty group
    payload.extend([0x0a, 0x00].repeat(300));
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    assert!(m.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn snapshot_ack_group_prefix_cannot_bypass_hard_cap() {
    // #179: same bypass on the client's valid-direction SnapshotAck path.
    let now = t0();
    let (mut c, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    c.handle(frame(now, 1, &hello_ack(0))); // → Established
    let mut payload = vec![0x7b, 0x7c]; // field 15, empty group
    payload.extend([0x12, 0x00].repeat(300)); // rejected routes, tag 2
    let actions = c.handle(Event::Frame {
        now,
        msg_type: msg_type::SNAPSHOT_ACK,
        seq: 2,
        payload,
    });
    assert!(c.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn wrong_direction_types_are_rejected_by_header_before_decode() {
    // #164: known wrong-direction types close on the header alone —
    // same external behavior as the role/state match, no allocation.
    let (mut m, now) = server_ready();
    let actions = m.handle(frame(now, 2, &hello_ack(0)));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(e)] if e.contains("wrong-direction")
    ));

    let now = t0();
    let (mut c, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    let actions = c.handle(frame(now, 1, &hello("evil")));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(e)] if e.contains("wrong-direction")
    ));
}

#[test]
fn client_route_snapshot_over_cap_is_rejected() {
    // #164: the client role previously decoded RouteSnapshot unbounded
    // (the #104 cap was server-role-only). Now capped on both roles.
    let now = t0();
    let (mut c, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    let payload = snapshot_payload(vec![ld_field(1, &[]); 300]);
    let actions = c.handle(Event::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 1,
        payload,
    });
    assert!(c.is_closed());
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::Close(CloseReason::ProtocolError(_)))));
}

#[test]
fn push_snapshot_self_tunes_the_ack_cap() {
    // #164: the client raises cfg.max_snapshot_routes from the snapshots
    // it sends, so legit acks for large route lists always fit the 4x
    // hard cap.
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0))); // → Established
    let routes: Vec<RouteKey> = (0..100)
        .map(|i| key(&format!("h{i}.example.com"), 443))
        .collect();
    m.handle(Event::PushSnapshot { routes });
    assert_eq!(m.cfg.max_snapshot_routes, 100);
}

#[test]
fn legit_large_snapshot_ack_within_self_tuned_cap_is_applied() {
    // #164: end-to-end — client sends a 100-route snapshot, receives the
    // matching 100-element ack: applied, not closed (the self-tuned cap
    // accommodates it with 4x margin).
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0))); // → Established
    let routes: Vec<RouteKey> = (0..100)
        .map(|i| key(&format!("h{i}.example.com"), 443))
        .collect();
    m.handle(Event::PushSnapshot {
        routes: routes.clone(),
    }); // client sends snapshot as its seq 2
    let ack = Message::SnapshotAck(SnapshotAck {
        accepted: routes.iter().map(Route::from_key).collect(),
        rejected: vec![],
    });
    let actions = m.handle(frame(now, 2, &ack)); // server's seq 2
    assert!(!m.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::SnapshotApplied { accepted, .. } if accepted.len() == 100
    )));
}

#[test]
fn outstanding_probes_cap_holds_without_evicting_ordinary_pings() {
    // #163/#181: probe matching state is capped independently. A probe
    // flood can neither grow it without bound nor evict ordinary liveness.
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0))); // → Established
    m.next_ping_at = now;
    m.handle(Event::Tick { now }); // one ordinary outstanding ping
    assert_eq!(m.outstanding_pings.len(), 1);
    for i in 0..70u64 {
        let nonce = (1 << 63) | i; // probe nonces carry the top bit
        m.handle(Event::Probe { nonce });
        m.handle(Event::ProbeSent { nonce });
    }
    assert!(
        m.outstanding_probes.len() <= 64,
        "cap must hold, got {}",
        m.outstanding_probes.len()
    );
    assert_eq!(m.outstanding_pings.len(), 1);
    assert!(!m.is_closed(), "probe flood must not close the machine");
}

#[test]
fn liveness_timeout_update_reschedules_the_ping_schedule() {
    // #166: lowering the timeout on reload must take effect immediately —
    // previously next_ping_at stayed on the old schedule, delaying
    // dead-peer detection by up to the old interval.
    let now = t0();
    let cfg = Config {
        liveness_timeout: Duration::from_secs(3600),
        ..cfg()
    };
    let (mut m, _) = Machine::new_client(cfg, now, "stack-a".into(), 0);
    // Old schedule: ping interval 3600/3 = 1200 s.
    assert_eq!(m.next_ping_at, now + Duration::from_secs(1200));
    // Operator lowers the timeout to 3 s (interval 1 s) at now+10.
    let later = now + Duration::from_secs(10);
    m.set_liveness_timeout(Duration::from_secs(3), later);
    // No ping outstanding → a probe is armed immediately.
    assert_eq!(m.next_ping_at, later);
    // The next tick sends the ping right away.
    let actions = m.handle(Event::Tick { now: later });
    assert!(sends(&actions)
        .iter()
        .any(|(_, msg)| matches!(msg, Message::Ping(_))));
}

#[test]
fn liveness_timeout_update_with_outstanding_ping_enforces_new_deadline() {
    // #166: with a ping outstanding, the new (smaller) timeout applies to
    // the deadline check at the next tick, and the schedule is pulled in
    // to at most the new interval.
    let now = t0();
    let cfg = Config {
        liveness_timeout: Duration::from_secs(3600),
        ..cfg()
    };
    let (mut m, _) = Machine::new_client(cfg, now, "stack-a".into(), 0);
    // Force an outstanding ping at the old schedule time.
    let ping_time = now + Duration::from_secs(1200);
    m.handle(Event::Tick { now: ping_time });
    assert_eq!(m.outstanding_pings.len(), 1);
    // Lower the timeout to 3 s one second after the ping was sent.
    let later = ping_time + Duration::from_secs(1);
    m.set_liveness_timeout(Duration::from_secs(3), later);
    // Schedule pulled in to at most the new interval (1 s), not 1200 s.
    assert!(m.next_ping_at <= later + Duration::from_secs(1));
    // Tick at sent+4 (> the new 3 s timeout) → peer declared dead.
    let actions = m.handle(Event::Tick {
        now: ping_time + Duration::from_secs(4),
    });
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::PeerDead]
    ));
}

// ---------------------------------------------------------------------------
// #112: receiver-side seq-exhaustion enforcement
// ---------------------------------------------------------------------------

#[test]
fn receiver_rejects_beyond_threshold_without_farewell() {
    let now = t0();
    let cfg = Config {
        seq_close_threshold: 3,
        ..cfg()
    };
    let (mut m, _) = Machine::new_client(cfg, now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    // Advance seq_recv to 4 with in-threshold frames.
    m.handle(frame(now, 2, &Message::Ping(Liveness { nonce: 1 })));
    m.handle(frame(now, 3, &Message::Ping(Liveness { nonce: 2 })));
    // seq 4 is beyond the threshold and is NOT the farewell → protocol error.
    let actions = m.handle(frame(now, 4, &Message::Ping(Liveness { nonce: 3 })));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(e)] if e.contains("exhaustion threshold")
    ));
    assert!(m.is_closed());
}

#[test]
fn receiver_accepts_the_farewell_beyond_threshold() {
    let now = t0();
    let cfg = Config {
        seq_close_threshold: 3,
        ..cfg()
    };
    let (mut m, _) = Machine::new_client(cfg, now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    m.handle(frame(now, 2, &Message::Ping(Liveness { nonce: 1 })));
    m.handle(frame(now, 3, &Message::Ping(Liveness { nonce: 2 })));
    // The farewell itself (unsolicited Result, in_reply_to == 0) at seq 4.
    let farewell = Message::Result(ResultMsg {
        in_reply_to: 0,
        code: ErrorCode::SeqExhausted as i32,
        detail: "sequence space exhausted — reconnect".into(),
    });
    let actions = m.handle(frame(now, 4, &farewell));
    assert!(closes(&actions).contains(&CloseReason::SeqExhausted));
    assert!(m.is_closed());
}

#[test]
fn receiver_rejects_farewell_shaped_impostor_beyond_threshold() {
    // Beyond the threshold, a Result with a different code (or a
    // correlated in_reply_to) is not the farewell → protocol error.
    let now = t0();
    let cfg = Config {
        seq_close_threshold: 3,
        ..cfg()
    };
    let (mut m, _) = Machine::new_client(cfg, now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    m.handle(frame(now, 2, &Message::Ping(Liveness { nonce: 1 })));
    m.handle(frame(now, 3, &Message::Ping(Liveness { nonce: 2 })));
    let impostor = Message::Result(ResultMsg {
        in_reply_to: 0,
        code: ErrorCode::GrantMissing as i32,
        detail: "not the farewell".into(),
    });
    let actions = m.handle(frame(now, 4, &impostor));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(e)] if e.contains("exhaustion threshold")
    ));
}

// ---------------------------------------------------------------------------
// #113: correlation validation
// ---------------------------------------------------------------------------

#[test]
fn uncorrelated_result_does_not_terminate_hello_negotiation() {
    let now = t0();
    let (mut m, actions) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    let hello_seq = sends(&actions)[0].0;
    // A Result answering some OTHER seq must not close the negotiation.
    let stray = Message::Result(ResultMsg {
        in_reply_to: hello_seq + 100,
        code: ErrorCode::LabelInvalid as i32,
        detail: "uncorrelated".into(),
    });
    let actions = m.handle(frame(now, 1, &stray));
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::ResultReceived { .. })));
    assert!(!m.is_closed(), "uncorrelated Result must not terminate");
    // The correlated rejection (in_reply_to == our Hello seq) still does.
    let rejected = Message::Result(ResultMsg {
        in_reply_to: hello_seq,
        code: ErrorCode::LabelInvalid as i32,
        detail: "bad label".into(),
    });
    let actions = m.handle(frame(now, 2, &rejected));
    assert!(closes(&actions).iter().any(|c| matches!(
        c,
        CloseReason::Rejected {
            code: ErrorCode::LabelInvalid,
            ..
        }
    )));
    assert!(m.is_closed());
}

#[test]
fn server_snapshot_decision_must_correlate() {
    let (mut m, now) = server_ready();
    let identity = proto::Identity {
        listen_match: "a.example.com".into(),
        listen_port: 443,
    }
    .encode_to_vec();
    let payload = snapshot_payload(vec![ld_field(1, &identity)]);
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::SnapshotReceived { seq: 2, .. })));
    // A decision for a seq we never received a snapshot for → protocol error.
    let actions = m.handle(Event::SnapshotDecision {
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
    m.handle(Event::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    let actions = m.handle(Event::SnapshotDecision {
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
// #108: duplicate Identity occurrences are rejected outright
// ---------------------------------------------------------------------------

#[test]
fn duplicate_identity_occurrences_are_rejected() {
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
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    match actions.as_slice() {
        [Action::SnapshotReceived {
            routes, malformed, ..
        }] => {
            assert!(routes.is_empty(), "duplicate identity must not be accepted");
            assert_eq!(malformed.len(), 1);
            assert_eq!(malformed[0].detail, "duplicate_identity");
            assert_eq!(malformed[0].code, Some(ErrorCode::IdentityUnsupported));
        }
        other => panic!("expected SnapshotReceived, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// #204: nested groups must not bypass the identity checks
// ---------------------------------------------------------------------------

#[test]
fn nested_groups_cannot_bypass_identity_checks() {
    // A group inside the Route bytes used to break the raw walk early
    // (partial results), so prost decoded past it and the
    // duplicate/unknown-content checks never ran. The walk is now
    // fail-closed: group-carrying routes are rejected as malformed_route.
    let (mut m, now) = server_ready();
    let good = proto::Identity {
        listen_match: "a.example.com".into(),
        listen_port: 443,
    }
    .encode_to_vec();
    // Unknown content (field 15) hidden in a second identity occurrence.
    let mut sneaky = proto::Identity {
        listen_match: String::new(),
        listen_port: 0,
    }
    .encode_to_vec();
    sneaky.extend_from_slice(&varint(15 << 3));
    sneaky.push(1);

    // Route 1: empty group (field 2, wire 3+4) BEFORE the identity.
    let mut r1 = vec![0x13, 0x14];
    r1.extend_from_slice(&ld_field(1, &good));
    // Route 2: identity, then a group, then a second identity carrying
    // unknown content — the group used to hide the duplicate.
    let mut r2 = ld_field(1, &good);
    r2.extend_from_slice(&[0x13, 0x14]);
    r2.extend_from_slice(&ld_field(1, &sneaky));
    // Route 3: clean, must still be accepted (per-route rejection).
    let r3 = ld_field(1, &good);

    let payload = snapshot_payload(vec![r1, r2, r3]);
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    match actions.as_slice() {
        [Action::SnapshotReceived {
            routes, malformed, ..
        }] => {
            assert_eq!(
                routes,
                &vec![key("a.example.com", 443)],
                "only the clean route is accepted"
            );
            assert_eq!(malformed.len(), 2);
            assert!(
                malformed.iter().all(|r| r.detail == "malformed_route"),
                "group-carrying routes are rejected as malformed: {malformed:?}"
            );
            assert!(
                malformed
                    .iter()
                    .all(|r| r.code == Some(ErrorCode::IdentityUnsupported)),
                "{malformed:?}"
            );
        }
        other => panic!("expected SnapshotReceived, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// #123: invalid-port echo must not truncate into a wrong port
// ---------------------------------------------------------------------------

#[test]
fn invalid_port_echo_does_not_truncate() {
    let (mut m, now) = server_ready();
    // Port 65537 does not fit u16; the old `as u16` cast echoed port 1.
    let identity = proto::Identity {
        listen_match: "a.example.com".into(),
        listen_port: 65537,
    }
    .encode_to_vec();
    let payload = snapshot_payload(vec![ld_field(1, &identity)]);
    let actions = m.handle(Event::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 2,
        payload,
    });
    match actions.as_slice() {
        [Action::SnapshotReceived {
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

#[test]
fn liveness_timeout_retunes_on_a_live_machine() {
    // #121: the adapter can retune liveness via the command channel
    // without reconnecting. Outstanding pings keep their send
    // timestamps; the new timeout applies to deadline checks.
    let now = t0();
    let (mut m, _) = Machine::new_client(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    // Ping sent at +5 (interval = 15/3), left unanswered.
    m.handle(Event::Tick {
        now: now + Duration::from_secs(5),
    });
    // Still alive at +12 under the default 15 s timeout (ping age 7 s).
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(12),
    });
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
    // Lower the timeout to 6 s on the live machine: the same ping
    // (age 7 s at +12) now exceeds it → dead on the next tick.
    m.set_liveness_timeout(Duration::from_secs(6), now + Duration::from_secs(12));
    let actions = m.handle(Event::Tick {
        now: now + Duration::from_secs(13),
    });
    assert!(closes(&actions).contains(&CloseReason::PeerDead));
}

#[test]
fn hello_deadline_closes_pre_hello_connection() {
    // #129: a server connection whose control stream opened but never
    // received a Hello must be closed at the deadline — even though it
    // answers every ping (pre-Hello connections must not hold permits
    // indefinitely).
    let mut m = Machine::new_server(cfg(), t0());
    let start = t0();
    m.arm_hello_deadline(start);
    // Before the deadline: ticks (with answered pings) keep it alive.
    let mut now = start;
    for _ in 0..5 {
        now += Duration::from_secs(1);
        let actions = m.handle(Event::Tick { now });
        // Answer every ping so liveness never fires.
        for a in actions {
            if let Action::Send {
                seq,
                msg: Message::Ping(l),
            } = a
            {
                let _ = m.handle(frame(now, seq, &Message::Pong(l)));
            }
        }
        assert!(!m.is_closed(), "alive before the hello deadline");
    }
    // Past the deadline (default hello_timeout = 10 s): protocol-error close.
    now = start + Duration::from_secs(11);
    let actions = m.handle(Event::Tick { now });
    assert!(m.is_closed());
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::Close(CloseReason::ProtocolError(_)))));
}

#[test]
fn hello_deadline_disarms_once_hello_arrives() {
    // #129: once the Hello is received the deadline no longer applies —
    // the connection moves to AwaitHelloDecision/AwaitSnapshot.
    let mut m = Machine::new_server(cfg(), t0());
    let start = t0();
    m.arm_hello_deadline(start);
    let actions = m.handle(frame(start, 1, &hello("stack-a")));
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::HelloReceived { .. })));
    // Well past the deadline: no close from the hello deadline.
    let later = start + Duration::from_secs(3600);
    let actions = m.handle(Event::Tick { now: later });
    assert!(!m.is_closed());
    assert!(!actions
        .iter()
        .any(|a| matches!(a, Action::Close(CloseReason::ProtocolError(_)))));
}
