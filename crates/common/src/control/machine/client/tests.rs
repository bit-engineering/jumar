//! Tests for the client-role sans-I/O machine (#100 required tests:
//! unknown types/fields, malformed frames, arbitration-adjacent flows,
//! stale seq, snapshot identity rule, seq exhaustion), rewritten from the
//! pre-split shared suite against the ClientMachine/ClientEvent/
//! ClientAction API (#244). Same scenarios, same assertions. All times
//! are manual — the machine never reads a clock.

use std::time::{Duration, Instant};

use super::super::testutil::*;
use super::super::{CloseReason, Config};
use super::{ClientAction, ClientEvent, ClientMachine};
use crate::control::proto::{
    msg_type, ErrorCode, Liveness, Message, Rejected, ResultMsg, Route, RouteSnapshot, SnapshotAck,
};
use crate::RouteKey;

/// Build a Frame event from a message.
fn frame(now: Instant, seq: u32, msg: &Message) -> ClientEvent {
    ClientEvent::Frame {
        now,
        msg_type: msg.type_id(),
        seq,
        payload: msg.encode(),
    }
}

fn sends(actions: &[ClientAction]) -> Vec<(u32, Message)> {
    actions
        .iter()
        .filter_map(|a| match a {
            ClientAction::Send { seq, msg } => Some((*seq, msg.clone())),
            _ => None,
        })
        .collect()
}

fn closes(actions: &[ClientAction]) -> Vec<CloseReason> {
    actions
        .iter()
        .filter_map(|a| match a {
            ClientAction::Close(r) => Some(r.clone()),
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
    let (mut m, actions) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    // Construction emits Hello with seq 1.
    assert_eq!(
        sends(&actions),
        vec![(1, hello("stack-a"))],
        "client opens with Hello seq 1"
    );

    // HelloAck{wait:0} (server's seq 1) → registered.
    let actions = m.handle(frame(now, 1, &hello_ack(0)));
    assert!(actions.contains(&ClientAction::ReadyForSnapshot));
    assert!(closes(&actions).is_empty());

    // The adapter pushes the desired state.
    let actions = m.handle(ClientEvent::PushSnapshot {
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
        [ClientAction::SnapshotApplied { accepted, rejected }] => {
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
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);

    // Before any HelloAck: dropped.
    let actions = m.handle(ClientEvent::PushSnapshot {
        routes: vec![key("early.example.com", 443)],
    });
    assert!(sends(&actions).is_empty(), "dropped pre-Established");

    // Establishment emits ReadyForSnapshot → the adapter re-sends the
    // CURRENT routes (here: the latest desired state, not the dropped one).
    let actions = m.handle(frame(now, 1, &hello_ack(0)));
    assert!(actions.contains(&ClientAction::ReadyForSnapshot));
    let actions = m.handle(ClientEvent::PushSnapshot {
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
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    m.handle(ClientEvent::PushSnapshot {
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
        [ClientAction::SnapshotApplied { rejected, .. }] => {
            assert_eq!(rejected.len(), 1);
            assert_eq!(rejected[0].code, None, "unknown code stays unknown");
            assert_eq!(rejected[0].raw_code, 99, "raw code preserved");
            assert_eq!(rejected[0].detail, "future_reason");
        }
        other => panic!("expected SnapshotApplied, got {other:?}"),
    }
}

#[test]
fn arbitration_wait_cap_scales_with_liveness_and_keeps_absolute_cap() {
    // #181: default 15 s → 60 s; non-default 30 s → 120 s. The separate
    // absolute cap still wins when lower, and huge server hints cannot
    // extend either bound. (Config-only test — the wait cap is enforced
    // by the client machine, so it lives on the client side since #244.)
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
    // Asserted observably — the stored deadline is never read: a Tick at
    // or after the (recomputed) deadline closes with WaitExpired, a Tick
    // just before does not. Each checkpoint drives its own machine
    // because the deadline-firing Tick closes the connection.
    let now = t0();

    // Initial wait: default 15 s timeout → cap 60 s from the HelloAck.
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(120)));
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(59),
    });
    assert!(!closes(&actions).contains(&CloseReason::WaitExpired));
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(60),
    });
    assert!(closes(&actions).contains(&CloseReason::WaitExpired));

    // Raising the timeout to 30 s at +10 s recomputes the deadline from
    // the ORIGINAL start: cap 120 s → deadline at +120 (not +10+120).
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(120)));
    m.set_liveness_timeout(Duration::from_secs(30), now + Duration::from_secs(10));
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(119),
    });
    assert!(!closes(&actions).contains(&CloseReason::WaitExpired));
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(120),
    });
    assert!(closes(&actions).contains(&CloseReason::WaitExpired));

    // Lowering the timeout to 5 s at +20 s (after the raise) recomputes
    // again from the original start: cap 20 s → deadline at +20.
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(120)));
    m.set_liveness_timeout(Duration::from_secs(30), now + Duration::from_secs(10));
    m.set_liveness_timeout(Duration::from_secs(5), now + Duration::from_secs(20));
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(19),
    });
    assert!(!closes(&actions).contains(&CloseReason::WaitExpired));
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(20),
    });
    assert!(closes(&actions).contains(&CloseReason::WaitExpired));
}

#[test]
fn client_deferred_flow_and_wait_cap() {
    let now = t0();
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);

    // HelloAck{wait:15} → deferred; snapshot pushes are held.
    let actions = m.handle(frame(now, 1, &hello_ack(15)));
    assert!(sends(&actions).is_empty());
    let actions = m.handle(ClientEvent::PushSnapshot {
        routes: vec![key("a.example.com", 443)],
    });
    assert!(
        sends(&actions).is_empty(),
        "dropped while deferred — the adapter re-sends on ReadyForSnapshot (#229)"
    );

    // Wait cap: hint 15 < max 60 → deadline at +15 s.
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(14),
    });
    assert!(!closes(&actions).contains(&CloseReason::WaitExpired));
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(16),
    });
    assert!(closes(&actions).contains(&CloseReason::WaitExpired));

    // Hint above the effective 4× local-timeout cap is clamped to 60 s.
    let (mut m2, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    m2.handle(frame(now, 1, &hello_ack(120)));
    let actions = m2.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(59),
    });
    assert!(!closes(&actions).contains(&CloseReason::WaitExpired));
    let actions = m2.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(61),
    });
    assert!(closes(&actions).contains(&CloseReason::WaitExpired));
}

#[test]
fn client_deferred_then_final_accept() {
    let now = t0();
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(15)));
    // Final HelloAck{wait:0} (server's seq 2) → registered.
    let actions = m.handle(frame(now, 2, &hello_ack(0)));
    assert!(actions.contains(&ClientAction::ReadyForSnapshot));
    // A repeated wait-HelloAck is a protocol error.
    let (mut m2, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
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
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    let result = Message::Result(ResultMsg {
        in_reply_to: 1,
        code: ErrorCode::OwnerCapExceeded as i32,
        detail: "too many live owners".into(),
    });
    let actions = m.handle(frame(now, 1, &result));
    assert!(actions.iter().any(|a| matches!(
        a,
        ClientAction::ResultReceived {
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

// ---------------------------------------------------------------------------
// seq enforcement (#100: stale/replayed/wrapped seq)
// ---------------------------------------------------------------------------

#[test]
fn seq_mismatch_replay_gap_and_wrap_are_protocol_errors() {
    let now = t0();
    // Gap: first frame with seq 2.
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    let actions = m.handle(frame(now, 2, &hello_ack(0)));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));

    // Replay: seq 1 twice.
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    let actions = m.handle(frame(now, 1, &hello_ack(0)));
    assert!(matches!(
        closes(&actions).as_slice(),
        [CloseReason::ProtocolError(_)]
    ));

    // Wrap without prior SEQ_EXHAUSTED notice: after seq 2, a frame with
    // seq 1 again (a wrapped sender) → mismatch → close.
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    m.handle(ClientEvent::PushSnapshot {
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
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    // Unknown type 0x99 with seq 1: skipped, counted, seq consumed.
    let actions = m.handle(ClientEvent::Frame {
        now,
        msg_type: 0x99,
        seq: 1,
        payload: vec![1, 2, 3],
    });
    assert_eq!(
        actions,
        vec![ClientAction::UnknownTypeSkipped {
            msg_type: 0x99,
            seq: 1,
            len: 3
        }]
    );
    // The next frame must be seq 2 — the skip consumed seq 1.
    let actions = m.handle(frame(now, 2, &hello_ack(0)));
    assert!(actions.contains(&ClientAction::ReadyForSnapshot));
}

#[test]
fn malformed_known_type_is_a_protocol_error() {
    let now = t0();
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    let actions = m.handle(ClientEvent::Frame {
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
    // Client half of the old shared test: the client receives a
    // RouteSnapshot (a client→server message).
    let now = t0();
    let (mut c, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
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
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    // Ping interval = 15/3 = 5 s.
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(4),
    });
    assert!(sends(&actions).is_empty(), "no ping before the interval");
    let actions = m.handle(ClientEvent::Tick {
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
        vec![ClientAction::PongMatched {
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
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    // Pings at +5, +10, +15 … none answered. The oldest unanswered ping
    // (sent at +5) exceeds the 15 s timeout at +21.
    for secs in [5, 10, 15, 20] {
        m.handle(ClientEvent::Tick {
            now: now + Duration::from_secs(secs),
        });
    }
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(21),
    });
    assert!(closes(&actions).contains(&CloseReason::PeerDead));
    assert!(m.is_closed());
}

#[test]
fn pongs_keep_the_connection_alive() {
    let now = t0();
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    // Ping at +5 (nonce 1); answer it at +6.
    let actions = m.handle(ClientEvent::Tick {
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
    let actions = m.handle(ClientEvent::Tick {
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
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(21),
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
    let (mut m, actions) = ClientMachine::new(cfg, now, "stack-a".into(), 0);
    assert_eq!(sends(&actions)[0].0, 1, "Hello seq 1");
    m.handle(frame(now, 1, &hello_ack(0)));
    // Snapshots take seqs 2 and 3 (threshold inclusive).
    let actions = m.handle(ClientEvent::PushSnapshot { routes: vec![] });
    assert_eq!(sends(&actions)[0].0, 2);
    let actions = m.handle(ClientEvent::PushSnapshot { routes: vec![] });
    assert_eq!(sends(&actions)[0].0, 3);
    // The next send would exceed the threshold → farewell + graceful close.
    let actions = m.handle(ClientEvent::PushSnapshot { routes: vec![] });
    let sent = sends(&actions);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, 4, "the farewell uses the next seq");
    assert!(matches!(
        &sent[0].1,
        Message::Result(ResultMsg {
            code,
            in_reply_to: 0,
            ..
        }) if *code == ErrorCode::SeqExhausted as i32
    ));
    assert!(closes(&actions).contains(&CloseReason::SeqExhausted));
    assert!(m.is_closed());
    // Nothing further is sent.
    let actions = m.handle(ClientEvent::PushSnapshot { routes: vec![] });
    assert!(sends(&actions).is_empty());
}

#[test]
fn seq_exhausted_farewell_from_the_peer_closes_us() {
    let now = t0();
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    let farewell = Message::Result(ResultMsg {
        in_reply_to: 0,
        code: ErrorCode::SeqExhausted as i32,
        detail: "sequence space exhausted — reconnect".into(),
    });
    let actions = m.handle(frame(now, 1, &farewell));
    assert!(actions
        .iter()
        .any(|a| matches!(a, ClientAction::ResultReceived { .. })));
    assert!(closes(&actions).contains(&CloseReason::SeqExhausted));
    assert!(m.is_closed());
}

// ---------------------------------------------------------------------------
// snapshot identity rule (#100: unknown fields / identity content)
// ---------------------------------------------------------------------------

#[test]
fn snapshot_ack_without_outstanding_is_a_protocol_error() {
    let now = t0();
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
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
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    // Before the HelloAck: dropped.
    let actions = m.handle(ClientEvent::PushSnapshot {
        routes: vec![key("a.example.com", 443)],
    });
    assert!(sends(&actions).is_empty());
    // After: sent.
    m.handle(frame(now, 1, &hello_ack(0)));
    let actions = m.handle(ClientEvent::PushSnapshot {
        routes: vec![key("a.example.com", 443)],
    });
    assert_eq!(sends(&actions).len(), 1);
}

#[test]
fn snapshot_ack_group_prefix_cannot_bypass_hard_cap() {
    // #179: same bypass on the client's valid-direction SnapshotAck path.
    let now = t0();
    let (mut c, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    c.handle(frame(now, 1, &hello_ack(0))); // → Established
    let mut payload = vec![0x7b, 0x7c]; // field 15, empty group
    payload.extend([0x12, 0x00].repeat(300)); // rejected routes, tag 2
    let actions = c.handle(ClientEvent::Frame {
        now,
        msg_type: msg_type::SNAPSHOT_ACK,
        seq: 2,
        payload,
    });
    assert!(c.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        ClientAction::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn wrong_direction_types_are_rejected_by_header_before_decode() {
    // Client half of the old shared test (#164): known wrong-direction
    // types close on the header alone — same external behavior as the
    // role/state match, no allocation.
    let now = t0();
    let (mut c, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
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
    let (mut c, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    let payload = snapshot_payload(vec![ld_field(1, &[]); 300]);
    let actions = c.handle(ClientEvent::Frame {
        now,
        msg_type: msg_type::ROUTE_SNAPSHOT,
        seq: 1,
        payload,
    });
    assert!(c.is_closed());
    assert!(actions
        .iter()
        .any(|a| matches!(a, ClientAction::Close(CloseReason::ProtocolError(_)))));
}

#[test]
fn push_snapshot_self_tunes_the_ack_cap() {
    // #164: the client raises cfg.max_snapshot_routes from the snapshots
    // it sends, so legit acks for large route lists always fit the 4x
    // hard cap. Asserted observably (the cfg value is never read): with
    // the default soft cap 64 the hard cap is 4×64 = 256, so a 300-route
    // ack fits ONLY after the self-tune from a 300-route push.
    let now = t0();
    let routes: Vec<RouteKey> = (0..300)
        .map(|i| key(&format!("h{i}.example.com"), 443))
        .collect();
    let ack = Message::SnapshotAck(SnapshotAck {
        accepted: routes.iter().map(Route::from_key).collect(),
        rejected: vec![],
    });

    // Self-tuned machine: push the large snapshot, then its matching ack.
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0))); // → Established
    m.handle(ClientEvent::PushSnapshot {
        routes: routes.clone(),
    }); // client sends snapshot as its seq 2
    let actions = m.handle(frame(now, 2, &ack)); // server's seq 2
    assert!(!m.is_closed(), "self-tuned cap accommodates the legit ack");
    assert!(actions.iter().any(|a| matches!(
        a,
        ClientAction::SnapshotApplied { accepted, .. } if accepted.len() == 300
    )));

    // Control: the same ack without the self-tune (only a 1-route
    // snapshot was pushed, so the cap stays at the default 64 → hard
    // 256) is a protocol-error close on the raw element count.
    let (mut c, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    c.handle(frame(now, 1, &hello_ack(0)));
    c.handle(ClientEvent::PushSnapshot {
        routes: vec![key("a.example.com", 443)],
    });
    let actions = c.handle(frame(now, 2, &ack));
    assert!(c.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        ClientAction::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn legit_large_snapshot_ack_within_self_tuned_cap_is_applied() {
    // #164: end-to-end — client sends a 300-route snapshot, receives the
    // matching 300-element ack: applied, not closed (the self-tuned cap
    // accommodates it with 4x margin). 300 routes exceed the default
    // hard cap (4×64 = 256), so without the self-tune the same ack would
    // be a protocol-error close — pinned by the control machine below.
    let now = t0();
    let routes: Vec<RouteKey> = (0..300)
        .map(|i| key(&format!("h{i}.example.com"), 443))
        .collect();
    let ack = Message::SnapshotAck(SnapshotAck {
        accepted: routes.iter().map(Route::from_key).collect(),
        rejected: vec![],
    });

    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0))); // → Established
    m.handle(ClientEvent::PushSnapshot {
        routes: routes.clone(),
    }); // client sends snapshot as its seq 2
    let actions = m.handle(frame(now, 2, &ack)); // server's seq 2
    assert!(!m.is_closed());
    match actions.as_slice() {
        [ClientAction::SnapshotApplied { accepted, rejected }] => {
            assert_eq!(
                accepted, &routes,
                "the ack applies exactly the pushed routes"
            );
            assert!(rejected.is_empty());
        }
        other => panic!("expected SnapshotApplied, got {other:?}"),
    }

    // Control: without the self-tune (default cap) the same ack closes.
    let (mut c, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    c.handle(frame(now, 1, &hello_ack(0)));
    c.handle(ClientEvent::PushSnapshot {
        routes: vec![key("a.example.com", 443)],
    });
    let actions = c.handle(frame(now, 2, &ack));
    assert!(c.is_closed());
    assert!(actions.iter().any(|a| matches!(
        a,
        ClientAction::Close(CloseReason::ProtocolError(e)) if e.contains("hard route cap")
    )));
}

#[test]
fn liveness_timeout_update_reschedules_the_ping_schedule() {
    // #166: lowering the timeout on reload must take effect immediately —
    // previously next_ping_at stayed on the old schedule, delaying
    // dead-peer detection by up to the old interval. Asserted observably:
    // the pings ticks emit at injected times, never the stored schedule.
    let now = t0();
    let cfg = Config {
        liveness_timeout: Duration::from_secs(3600),
        ..cfg()
    };
    // The old schedule fires at now+1200 (interval 3600/3 = 1200 s): a
    // tick just before sends nothing, the tick at it sends the first ping.
    let (mut old, _) = ClientMachine::new(cfg.clone(), now, "stack-a".into(), 0);
    let actions = old.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(1199),
    });
    assert!(
        sends(&actions).is_empty(),
        "no ping before the old interval"
    );
    let actions = old.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(1200),
    });
    assert!(sends(&actions)
        .iter()
        .any(|(_, msg)| matches!(msg, Message::Ping(_))));
    // Operator lowers the timeout to 3 s (interval 1 s) at now+10 on a
    // machine with no outstanding ping.
    let (mut m, _) = ClientMachine::new(cfg, now, "stack-a".into(), 0);
    let later = now + Duration::from_secs(10);
    m.set_liveness_timeout(Duration::from_secs(3), later);
    // No ping outstanding → a probe is armed immediately: the tick at the
    // reload time itself already sends the ping — the old schedule would
    // not fire until now+1200.
    let actions = m.handle(ClientEvent::Tick { now: later });
    assert!(sends(&actions)
        .iter()
        .any(|(_, msg)| matches!(msg, Message::Ping(_))));
}

#[test]
fn liveness_timeout_update_with_outstanding_ping_enforces_new_deadline() {
    // #166: with a ping outstanding, the new (smaller) timeout applies to
    // the deadline check at the next tick, and the schedule is pulled in
    // to at most the new interval. Asserted observably: the pings the
    // ticks emit and the closes they produce.
    let now = t0();
    let cfg = Config {
        liveness_timeout: Duration::from_secs(3600),
        ..cfg()
    };
    let (mut m, _) = ClientMachine::new(cfg, now, "stack-a".into(), 0);
    // An outstanding ping at the old schedule time — observed via the
    // Send action, not the internal outstanding list.
    let ping_time = now + Duration::from_secs(1200);
    let actions = m.handle(ClientEvent::Tick { now: ping_time });
    let sent = sends(&actions);
    assert_eq!(sent.len(), 1, "the tick emits exactly one ping");
    assert!(matches!(sent[0].1, Message::Ping(_)));
    // Lower the timeout to 3 s one second after the ping was sent.
    let later = ping_time + Duration::from_secs(1);
    m.set_liveness_timeout(Duration::from_secs(3), later);
    // The schedule is pulled in to at most the new interval (1 s): a tick
    // one second after the reload already emits the next ping — under the
    // old schedule it would not fire for another ~1200 s. (The
    // outstanding ping is 2 s old here, still within the new 3 s timeout.)
    let actions = m.handle(ClientEvent::Tick {
        now: later + Duration::from_secs(1),
    });
    assert!(sends(&actions)
        .iter()
        .any(|(_, msg)| matches!(msg, Message::Ping(_))));
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
    // Tick at sent+4 (> the new 3 s timeout) → peer declared dead.
    let actions = m.handle(ClientEvent::Tick {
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
    let (mut m, _) = ClientMachine::new(cfg, now, "stack-a".into(), 0);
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
    let (mut m, _) = ClientMachine::new(cfg, now, "stack-a".into(), 0);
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
    let (mut m, _) = ClientMachine::new(cfg, now, "stack-a".into(), 0);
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
    let (mut m, actions) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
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
        .any(|a| matches!(a, ClientAction::ResultReceived { .. })));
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
fn liveness_timeout_retunes_on_a_live_machine() {
    // #121: the adapter can retune liveness via the command channel
    // without reconnecting. Outstanding pings keep their send
    // timestamps; the new timeout applies to deadline checks.
    let now = t0();
    let (mut m, _) = ClientMachine::new(cfg(), now, "stack-a".into(), 0);
    m.handle(frame(now, 1, &hello_ack(0)));
    // Ping sent at +5 (interval = 15/3), left unanswered.
    m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(5),
    });
    // Still alive at +12 under the default 15 s timeout (ping age 7 s).
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(12),
    });
    assert!(!closes(&actions).contains(&CloseReason::PeerDead));
    // Lower the timeout to 6 s on the live machine: the same ping
    // (age 7 s at +12) now exceeds it → dead on the next tick.
    m.set_liveness_timeout(Duration::from_secs(6), now + Duration::from_secs(12));
    let actions = m.handle(ClientEvent::Tick {
        now: now + Duration::from_secs(13),
    });
    assert!(closes(&actions).contains(&CloseReason::PeerDead));
}
