//! Tests for the duplicate-owner arbitrator (#91 baseline spec §5,
//! #109/#110/#163/#180/#181/#182/#186/#243), moved out of the inline
//! `#[cfg(test)] mod tests` in `arbitration.rs` into this module (#248).
//! `use super::*` resolves exactly as before: this file is still the
//! `tests` child module of `arbitration`.
//!
//! Assertion policy: tests assert observable behavior — the actions
//! emitted and the public API answers (`registration_allowed`,
//! `in_progress`). Private-field reads are the documented exception,
//! used only where the field IS the behavior: memory hygiene. The
//! `active_probes` index must not accumulate entries for resolved
//! arbitrations (#182); that bounding is not observable through
//! actions, so those `is_empty()` reads stay.

use super::*;

fn cfg() -> Config {
    Config {
        liveness_timeout: Duration::from_secs(15),
        ..Config::default()
    }
}

fn key() -> OwnerKey {
    OwnerKey {
        principal: "p1".into(),
        client_id: "stack-a".into(),
    }
}

fn t0() -> Instant {
    Instant::now()
}

#[test]
fn duplicate_hello_emits_a_probe_with_a_top_bit_nonce() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    assert_eq!(actions.len(), 2);
    match &actions[0] {
        ArbAction::Probe {
            key: k,
            incumbent,
            nonce,
        } => {
            assert_eq!(*k, key());
            assert_eq!(*incumbent, 1);
            assert_eq!(nonce >> 63, 1, "probe nonces carry the top bit");
        }
        other => panic!("expected Probe, got {other:?}"),
    }
}

#[test]
fn duplicate_hello_emits_a_wait_hint_of_four_liveness_timeouts() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    assert_eq!(actions.len(), 2);
    assert_eq!(
        actions[1],
        ArbAction::WaitHint {
            contender: 2,
            hint_secs: 60,
            seq: 1
        }
    );
}

#[test]
fn pong_in_time_supersedes_the_contender() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = match actions[0] {
        ArbAction::Probe { nonce, .. } => nonce,
        _ => panic!(),
    };
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    // Pong from the incumbent with the probe nonce, within the deadline.
    let actions = a.handle(ArbEvent::Ask(AskEvent::Pong {
        key: key(),
        conn: 1,
        nonce,
        now: now + Duration::from_secs(10),
    }));
    assert_eq!(
        actions,
        vec![ArbAction::SupersedeContender { contender: 2 }]
    );
    assert!(a.active_probes.is_empty());
}

#[test]
fn resolved_arbitration_ignores_further_events() {
    // Arbitration is over once the incumbent proved live: further events
    // are no-ops.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    let actions = a.handle(ArbEvent::Ask(AskEvent::Pong {
        key: key(),
        conn: 1,
        nonce,
        now: now + Duration::from_secs(10),
    }));
    assert_eq!(
        actions,
        vec![ArbAction::SupersedeContender { contender: 2 }]
    );
    assert!(a
        .handle(ArbEvent::Tick {
            now: now + Duration::from_secs(100)
        })
        .is_empty());
}

#[test]
fn late_pong_loses() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = match actions[0] {
        ArbAction::Probe { nonce, .. } => nonce,
        _ => panic!(),
    };
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    let actions = a.handle(ArbEvent::Ask(AskEvent::Pong {
        key: key(),
        conn: 1,
        nonce,
        now: now + Duration::from_secs(16), // past the 15 s deadline
    }));
    assert_eq!(
        actions,
        vec![ArbAction::ContenderWon {
            key: key(),
            incumbent: 1,
            contender: 2,
        }]
    );
}

#[test]
fn driver_pong_uses_reader_arrival_not_later_processing_time() {
    // #180: t1 is before the deadline, t2 after it. The driver-processed
    // Pong must not discard the reader's timely arrival proof.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 1,
        nonce,
        at: now + Duration::from_secs(5), // t1 < deadline (15 s)
    }));

    let actions = a.handle(ArbEvent::Ask(AskEvent::Pong {
        key: key(),
        conn: 1,
        nonce,
        now: now + Duration::from_secs(20), // t2 > deadline
    }));
    assert_eq!(
        actions,
        vec![ArbAction::SupersedeContender { contender: 2 }]
    );
}

#[test]
fn silence_past_deadline_purges_the_incumbent() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    // Before the deadline: nothing.
    assert!(a
        .handle(ArbEvent::Tick {
            now: now + Duration::from_secs(14)
        })
        .is_empty());
    // Past it: the contender wins (purge+claim is delegated to the
    // winner's driver as one atomic action, #110).
    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(16),
    });
    assert_eq!(
        actions,
        vec![ArbAction::ContenderWon {
            key: key(),
            incumbent: 1,
            contender: 2,
        }]
    );
    assert!(a.active_probes.is_empty());
}

#[test]
fn pong_from_the_wrong_connection_is_ignored() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    assert!(a
        .handle(ArbEvent::Ask(AskEvent::Pong {
            key: key(),
            conn: 2,
            nonce,
            now: now + Duration::from_secs(1),
        }))
        .is_empty());
}

#[test]
fn pong_with_a_wrong_nonce_is_ignored() {
    // A regular ping's nonce (top bit clear) is not the probe nonce.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    assert!(a
        .handle(ArbEvent::Ask(AskEvent::Pong {
            key: key(),
            conn: 1,
            nonce: nonce & !(1 << 63),
            now: now + Duration::from_secs(1),
        }))
        .is_empty());
}

#[test]
fn pong_for_an_unknown_owner_key_is_ignored() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    assert!(a
        .handle(ArbEvent::Ask(AskEvent::Pong {
            key: OwnerKey {
                principal: "px".into(),
                client_id: "y".into()
            },
            conn: 1,
            nonce,
            now: now + Duration::from_secs(1),
        }))
        .is_empty());
}

#[test]
fn contender_death_aborts_incumbent_keeps() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let initial = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&initial);
    let actions = a.handle(ArbEvent::Ask(AskEvent::Closed {
        key: key(),
        conn: 2,
    }));
    assert_eq!(
        actions,
        vec![ArbAction::Aborted {
            key: key(),
            incumbent: 1,
            nonce,
        }]
    );
    assert!(a.active_probes.is_empty());
}

#[test]
fn aborted_arbitration_no_longer_fires_its_deadline() {
    // No purge, no accept — and the deadline no longer fires.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let initial = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&initial);
    let actions = a.handle(ArbEvent::Ask(AskEvent::Closed {
        key: key(),
        conn: 2,
    }));
    assert_eq!(
        actions,
        vec![ArbAction::Aborted {
            key: key(),
            incumbent: 1,
            nonce,
        }]
    );
    assert!(a
        .handle(ArbEvent::Tick {
            now: now + Duration::from_secs(100)
        })
        .is_empty());
}

#[test]
fn incumbent_death_accepts_the_contender_immediately() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let actions = a.handle(ArbEvent::Ask(AskEvent::Closed {
        key: key(),
        conn: 1,
    }));
    assert_eq!(
        actions,
        vec![ArbAction::ContenderWon {
            key: key(),
            incumbent: 1,
            contender: 2,
        }]
    );
    assert!(a.active_probes.is_empty());
}

#[test]
fn incumbent_death_reserves_the_key_until_the_winner_claims() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    // Incumbent closes first: the contender-wins action reserves the key
    // until the winner claims it (#186).
    let first = a.handle(ArbEvent::Ask(AskEvent::Closed {
        key: key(),
        conn: 1,
    }));
    assert_eq!(first.len(), 1);
    assert!(!a.registration_allowed(&key()));
}

#[test]
fn winner_death_before_claiming_releases_the_key() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    // Incumbent closes first: the contender-wins action reserves the key
    // until the winner claims it (#186).
    let first = a.handle(ArbEvent::Ask(AskEvent::Closed {
        key: key(),
        conn: 1,
    }));
    assert_eq!(first.len(), 1);
    assert!(!a.registration_allowed(&key()));
    // The contender then closes before claiming: its death releases the
    // reservation without another action, leaving the key free.
    assert!(a
        .handle(ArbEvent::Ask(AskEvent::Closed {
            key: key(),
            conn: 2,
        }))
        .is_empty());
    assert!(a.registration_allowed(&key()));
}

#[test]
fn pending_winner_claim_blocks_registration_and_late_ticks() {
    // #186: incumbent 1 dies, contender 2 wins — between ContenderWon and
    // the winner's atomic claim the owner key stays reserved, and expiry
    // and late events are inert while the claim is pending.
    let (mut a, now) = awaiting_claim();
    assert!(!a.registration_allowed(&key()));
    assert!(a.in_progress(&key()));
    assert!(a.active_probes.is_empty());
    assert!(a
        .handle(ArbEvent::Tick {
            now: now + Duration::from_secs(20),
        })
        .is_empty());
}

#[test]
fn third_connection_during_a_pending_claim_is_rejected() {
    // #186: third connection 3 arrives after unregistration but before
    // 2's atomic claim — refused (serialized per key).
    let (mut a, now) = awaiting_claim();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 3,
        hello_seq: 1,
        now: now + Duration::from_secs(20),
    }));
    assert!(matches!(
        actions.as_slice(),
        [ArbAction::RejectThird { contender: 3, .. }]
    ));
}

#[test]
fn only_the_winner_may_finish_its_own_claim() {
    let (mut a, _) = awaiting_claim();
    // Only conn 2 may finish its own claim.
    assert!(a
        .handle(ArbEvent::Tell(TellEvent::ClaimFinished {
            key: key(),
            conn: 3,
        }))
        .is_empty());
    assert!(!a.registration_allowed(&key()));
    assert!(a
        .handle(ArbEvent::Tell(TellEvent::ClaimFinished {
            key: key(),
            conn: 2,
        }))
        .is_empty());
    assert!(a.registration_allowed(&key()));
    assert!(!a.in_progress(&key()));
}

#[test]
fn third_connection_mid_arbitration_is_rejected() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let initial = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&initial);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 3,
        hello_seq: 1,
        now: now + Duration::from_secs(1),
    }));
    assert_eq!(
        actions,
        vec![ArbAction::RejectThird {
            contender: 3,
            seq: 1,
            code: ErrorCode::OwnerConflict,
            detail: "arbitration already in progress for this owner".into(),
        }]
    );
}

#[test]
fn a_rejected_third_leaves_the_original_arbitration_running() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let initial = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&initial);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 3,
        hello_seq: 1,
        now: now + Duration::from_secs(1),
    }));
    assert!(matches!(
        actions.as_slice(),
        [ArbAction::RejectThird { contender: 3, .. }]
    ));
    // The original arbitration is untouched.
    let nonce_actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(16),
    });
    assert_eq!(nonce_actions.len(), 1, "original arbitration still runs");
}

#[test]
fn independent_keys_arbitrate_independently() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let other = OwnerKey {
        principal: "p1".into(),
        client_id: "stack-b".into(),
    };
    let initial = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: other.clone(),
        incumbent: 5,
        contender: 6,
        hello_seq: 1,
        now,
    }));
    assert_eq!(
        actions.len(),
        2,
        "a different key is not a third connection"
    );
    mark_probe_sent(&mut a, key(), 1, probe_nonce(&initial), now);
    // Stagger the transmissions so the two deadlines differ: key()'s
    // window ends at now+15, other's at now+25.
    mark_probe_sent(
        &mut a,
        other.clone(),
        5,
        probe_nonce(&actions),
        now + Duration::from_secs(10),
    );
    // The first deadline expires only key()'s arbitration.
    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(16),
    });
    assert_eq!(
        actions,
        vec![ArbAction::ContenderWon {
            key: key(),
            incumbent: 1,
            contender: 2
        }]
    );
    // The other key is untouched until its own deadline.
    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(26),
    });
    assert_eq!(
        actions,
        vec![ArbAction::ContenderWon {
            key: other,
            incumbent: 5,
            contender: 6
        }]
    );
}

fn probe_nonce(actions: &[ArbAction]) -> u64 {
    match actions[0] {
        ArbAction::Probe { nonce, .. } => nonce,
        ref other => panic!("expected Probe, got {other:?}"),
    }
}

fn probe_sending(a: &mut Arbitrator, key: OwnerKey, conn: ConnId, nonce: u64, now: Instant) {
    a.handle(ArbEvent::Ask(AskEvent::ProbeSending {
        key,
        conn,
        nonce,
        now,
    }));
}

fn probe_sent(a: &mut Arbitrator, key: OwnerKey, conn: ConnId, nonce: u64, now: Instant) {
    a.handle(ArbEvent::Tell(TellEvent::ProbeSent {
        key,
        conn,
        nonce,
        now,
    }));
}

fn mark_probe_sent(a: &mut Arbitrator, key: OwnerKey, conn: ConnId, nonce: u64, now: Instant) {
    probe_sending(a, key.clone(), conn, nonce, now);
    probe_sent(a, key, conn, nonce, now);
}

/// Drive a fresh arbitrator into the AwaitingClaim phase: duplicate
/// Hello, probe sent, incumbent silent past the deadline → ContenderWon
/// emitted and the owner key reserved for the winner (#186).
fn awaiting_claim() -> (Arbitrator, Instant) {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let initial = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&initial);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(16),
    });
    assert!(matches!(
        actions.as_slice(),
        [ArbAction::ContenderWon { contender: 2, .. }]
    ));
    (a, now)
}

#[test]
fn probe_cooldown_rejects_contender_churn_within_window() {
    // #163: contender close aborts the arbitration, but an immediate
    // re-Hello must NOT start a new probe — the cooldown bounds the
    // probe rate that could drain the incumbent's frame bucket.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    assert_eq!(actions.len(), 2, "first Hello starts a probe");
    let nonce = probe_nonce(&actions);
    // Contender dies mid-arbitration → aborted.
    let actions = a.handle(ArbEvent::Ask(AskEvent::Closed {
        key: key(),
        conn: 2,
    }));
    assert_eq!(
        actions,
        vec![ArbAction::Aborted {
            key: key(),
            incumbent: 1,
            nonce,
        }]
    );
    // Immediate re-Hello from a new contender → cooldown rejection.
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 3,
        hello_seq: 1,
        now: now + Duration::from_secs(1),
    }));
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        actions[0],
        ArbAction::RejectThird {
            contender: 3,
            code: ErrorCode::OwnerConflict,
            ..
        }
    ));
    match &actions[0] {
        ArbAction::RejectThird { detail, .. } => {
            assert!(detail.contains("cooldown"), "got {detail}")
        }
        _ => unreachable!(),
    }
}

#[test]
fn probe_cooldown_expires_after_one_liveness_timeout() {
    // #163: after the cooldown window a new contender may probe again.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    a.handle(ArbEvent::Ask(AskEvent::Closed {
        key: key(),
        conn: 2,
    }));
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 3,
        hello_seq: 1,
        now: now + Duration::from_secs(16),
    }));
    assert_eq!(actions.len(), 2, "cooldown expired — probe allowed");
    assert!(matches!(actions[0], ArbAction::Probe { incumbent: 1, .. }));
    assert_eq!(
        actions[1],
        ArbAction::WaitHint {
            contender: 3,
            hint_secs: 60,
            seq: 1
        }
    );
}

#[test]
fn unsent_probe_times_out_without_takeover() {
    // #181: if the probe never starts writing, the incumbent keeps the
    // key and the deferred contender is rejected instead of winning by
    // default or leaving the key locked forever.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let initial = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&initial);

    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(16),
    });
    assert_eq!(
        actions,
        vec![ArbAction::ProbeDeliveryTimeout {
            contender: 2,
            incumbent: 1,
            nonce,
        }]
    );
    assert!(!a.in_progress(&key()));
    assert!(a.active_probes.is_empty());
}

#[test]
fn delayed_probe_gets_a_full_window_from_transmission() {
    // #181: the write starts at t+10 (inside the queue bound), so the
    // response window ends at t+25 — beyond the original Hello+15 deadline.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    let sent_at = now + Duration::from_secs(10);
    probe_sending(&mut a, key(), 1, nonce, sent_at);
    probe_sent(&mut a, key(), 1, nonce, sent_at);
    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 1,
        nonce,
        at: now + Duration::from_secs(20),
    }));

    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(24),
    });
    assert!(actions.is_empty(), "new deadline is t+25, not t+15");
    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(26),
    });
    assert_eq!(
        actions,
        vec![ArbAction::SupersedeContender { contender: 2 }]
    );
}

#[test]
fn pre_transmission_pong_is_not_liveness_proof() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 1,
        nonce,
        at: now + Duration::from_secs(5),
    }));
    probe_sending(&mut a, key(), 1, nonce, now + Duration::from_secs(10));
    probe_sent(&mut a, key(), 1, nonce, now + Duration::from_secs(10));

    // Observable: a Pong processed after the deadline loses — the
    // pre-transmission arrival must not have been recorded (a poisoned
    // record would predate the transmission start and make this Pong
    // inert, so the assertion would see no action at all).
    let actions = a.handle(ArbEvent::Ask(AskEvent::Pong {
        key: key(),
        conn: 1,
        nonce,
        now: now + Duration::from_secs(26),
    }));
    assert_eq!(
        actions,
        vec![ArbAction::ContenderWon {
            key: key(),
            incumbent: 1,
            contender: 2
        }]
    );
}

#[test]
fn duplicate_pong_cannot_overwrite_the_earliest_valid_arrival() {
    // #180/#181: a timely Pong followed by a duplicate nonce spray after
    // the deadline must still prove liveness. Overwriting the first
    // arrival with the later duplicate would purge a live incumbent.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    let timely = now + Duration::from_secs(14);
    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 1,
        nonce,
        at: timely,
    }));
    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 1,
        nonce,
        at: now + Duration::from_secs(16),
    }));

    // Observable: the Pong processed at +17 still wins — the record
    // kept the EARLIEST arrival (+14, inside the window). Overwriting
    // it with the +16 duplicate would make this Pong late and hand the
    // key to the contender.
    let actions = a.handle(ArbEvent::Ask(AskEvent::Pong {
        key: key(),
        conn: 1,
        nonce,
        now: now + Duration::from_secs(17),
    }));
    assert_eq!(
        actions,
        vec![ArbAction::SupersedeContender { contender: 2 }]
    );
}

#[test]
fn late_probe_send_is_rejected_even_without_a_prior_tick() {
    // #181: a stalled driver can drain Probe before its next Tick. The
    // transmission event itself must enforce the queue deadline.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    let late = now + Duration::from_secs(20);
    let actions = a.handle(ArbEvent::Ask(AskEvent::ProbeSending {
        key: key(),
        conn: 1,
        nonce,
        now: late,
    }));
    assert_eq!(
        actions,
        vec![ArbAction::ProbeDeliveryTimeout {
            contender: 2,
            incumbent: 1,
            nonce,
        }]
    );

    assert!(a
        .handle(ArbEvent::Tell(TellEvent::ProbeSent {
            key: key(),
            conn: 1,
            nonce,
            now: late,
        }))
        .is_empty());
    assert!(a
        .handle(ArbEvent::Tick {
            now: now + Duration::from_secs(40),
        })
        .is_empty());
    assert!(a.active_probes.is_empty());
}

#[test]
fn send_feedback_after_abort_has_no_arbitration_effect() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    let actions = a.handle(ArbEvent::Ask(AskEvent::Closed {
        key: key(),
        conn: 2,
    }));
    assert_eq!(
        actions,
        vec![ArbAction::Aborted {
            key: key(),
            incumbent: 1,
            nonce,
        }]
    );

    // An already-sequenced Ping may still be written, but late feedback
    // must not resurrect the arbitration or its liveness deadline.
    probe_sending(&mut a, key(), 1, nonce, now + Duration::from_secs(20));
    probe_sent(&mut a, key(), 1, nonce, now + Duration::from_secs(20));
    assert!(a
        .handle(ArbEvent::Tick {
            now: now + Duration::from_secs(40),
        })
        .is_empty());
    assert!(a.active_probes.is_empty());
}

#[test]
fn pre_probe_pong_arrival_is_ignored() {
    // #182: the next probe nonce is predictable, but a record made
    // BEFORE the arbitration exists must not prove liveness for it.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let nonce = (1u64 << 63) | 1; // first fresh_probe_nonce()
    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 1,
        nonce,
        at: now + Duration::from_secs(5),
    }));
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    assert_eq!(probe_nonce(&actions), nonce);
    mark_probe_sent(&mut a, key(), 1, nonce, now);

    // Observable: the deadline expires and the contender wins — the
    // pre-arbitration arrival was not recorded (a recorded +5 arrival
    // would be inside the window and supersede the contender here).
    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(20),
    });
    assert_eq!(
        actions,
        vec![ArbAction::ContenderWon {
            key: key(),
            incumbent: 1,
            contender: 2
        }]
    );
}

#[test]
fn unmatched_pong_arrivals_are_not_recorded() {
    // #182: arrivals for the wrong connection or the wrong nonce must
    // not populate the active arbitration's arrival record.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);

    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 2, // wrong connection
        nonce,
        at: now + Duration::from_secs(5),
    }));
    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 1,
        nonce: nonce + 1, // wrong nonce
        at: now + Duration::from_secs(5),
    }));

    // Observable: a Pong processed after the deadline loses — nothing
    // was recorded (a recorded +5 arrival would be timely and
    // supersede the contender).
    let actions = a.handle(ArbEvent::Ask(AskEvent::Pong {
        key: key(),
        conn: 1,
        nonce,
        now: now + Duration::from_secs(20),
    }));
    assert_eq!(
        actions,
        vec![ArbAction::ContenderWon {
            key: key(),
            incumbent: 1,
            contender: 2
        }]
    );
}

#[test]
fn a_valid_pong_arrival_is_recorded() {
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);

    let at = now + Duration::from_secs(6);
    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 1,
        nonce,
        at,
    }));

    // Observable: a Pong processed after the deadline still proves
    // liveness — the arrival was recorded at +6, inside the window
    // (without the record the late Pong would hand the key to the
    // contender).
    let actions = a.handle(ArbEvent::Ask(AskEvent::Pong {
        key: key(),
        conn: 1,
        nonce,
        now: now + Duration::from_secs(20),
    }));
    assert_eq!(
        actions,
        vec![ArbAction::SupersedeContender { contender: 2 }]
    );
}

#[test]
fn timely_recorded_pong_arrival_beats_a_cross_driver_tick() {
    // #163: the Pong ARRIVED before the deadline (recorded by the
    // reader at read time) but the incumbent's driver has not
    // processed it yet; another driver's post-deadline tick must not
    // award the contender — the arrival record decides.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    // Pong arrives at t+5 (deadline is t+15), recorded at read time.
    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 1,
        nonce,
        at: now + Duration::from_secs(5),
    }));
    // Another driver's tick at t+20 (past the deadline) — the
    // incumbent's driver still has not processed the Pong.
    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(20),
    });
    assert_eq!(
        actions,
        vec![ArbAction::SupersedeContender { contender: 2 }],
        "timely arrival must beat the cross-driver tick"
    );
}

#[test]
fn timely_arrival_survives_a_very_late_tick() {
    // #180: the old global retention pass deleted this record before
    // the expiry check once it was older than 2×liveness (30 s).
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 1,
        nonce,
        at: now + Duration::from_secs(5),
    }));

    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(40),
    });
    assert_eq!(
        actions,
        vec![ArbAction::SupersedeContender { contender: 2 }]
    );
}

#[test]
fn late_recorded_pong_arrival_still_loses() {
    // #163: a Pong arriving AFTER the deadline does not save the
    // incumbent — semantics unchanged from before the arrival record.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);
    a.handle(ArbEvent::Tell(TellEvent::PongArrived {
        conn: 1,
        nonce,
        at: now + Duration::from_secs(20), // past the t+15 deadline
    }));
    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(25),
    });
    assert!(matches!(
        actions.as_slice(),
        [ArbAction::ContenderWon { contender: 2, .. }]
    ));
}

#[test]
fn duplicate_probe_sent_does_not_rearm_the_deadline() {
    // #274: a repeated ProbeSent in AwaitingPong is inert — stale or
    // duplicated feedback must not extend the established response
    // window. Drive to AwaitingPong with the deadline at t+15, send a
    // duplicate ProbeSent at t+10 (which the old code would re-arm to
    // t+25), then tick at t+16: the arbitration must expire on the
    // ORIGINAL deadline.
    let mut a = Arbitrator::new(&cfg());
    let now = t0();
    let actions = a.handle(ArbEvent::Ask(AskEvent::DuplicateHello {
        key: key(),
        incumbent: 1,
        contender: 2,
        hello_seq: 1,
        now,
    }));
    let nonce = probe_nonce(&actions);
    mark_probe_sent(&mut a, key(), 1, nonce, now);

    // Duplicate ProbeSent well before the original deadline.
    a.handle(ArbEvent::Tell(TellEvent::ProbeSent {
        key: key(),
        conn: 1,
        nonce,
        now: now + Duration::from_secs(10),
    }));

    // t+16 is past the original t+15 deadline but inside the re-armed
    // t+25 window the old code would have created.
    let actions = a.handle(ArbEvent::Tick {
        now: now + Duration::from_secs(16),
    });
    assert!(
        matches!(
            actions.as_slice(),
            [ArbAction::ContenderWon { contender: 2, .. }]
        ),
        "duplicate ProbeSent must not re-arm the deadline, got {actions:?}"
    );
}
