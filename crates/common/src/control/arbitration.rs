//! Server-side duplicate-owner arbitration (#91 baseline spec §5):
//! probe-first takeover, serialized per owner key.
//!
//! On a duplicate Hello for an owner key that already has a live
//! connection, the server probes the INCUMBENT (a Ping with a dedicated
//! nonce — ping doubles as the probe; there is no separate probe message
//! type, #91 amendment §8):
//!
//! - Pong within the deadline → the incumbent keeps everything; the
//!   contender gets Result{SUPERSEDED} (a live legitimate client survives
//!   takeover attempts — strictly better than v3's same-key eviction).
//! - Silence past the deadline (or a demonstrable close) → the incumbent is
//!   purged and the contender gets the final HelloAck{wait:0}.
//! - A third connection mid-arbitration is rejected (serialized per key).
//! - A contender that dies mid-arbitration aborts it; the incumbent keeps
//!   everything.
//!
//! Sans-I/O like the machine: `handle(ArbEvent) -> Vec<ArbAction>`, all
//! times arrive with events. The adapter routes actions to the named
//! connections (its own or, via the drivers map, the other party's).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::machine::Config;
use super::proto::ErrorCode;

/// Adapter-assigned connection identity — globally unique, never reused.
/// Doubles as the stale-message guard: applies check the current entry's
/// conn id, so a purged connection's late messages are inert.
pub type ConnId = u64;

/// Owner key = (principal, client_id) (#58/#91 §5).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OwnerKey {
    pub principal: String,
    pub client_id: String,
}

#[derive(Clone, Debug)]
pub enum ArbEvent {
    /// A Hello arrived for an owner key that already has a live connection.
    DuplicateHello {
        key: OwnerKey,
        incumbent: ConnId,
        contender: ConnId,
        /// The contender's Hello seq — needed to correlate the rejection
        /// Result when a third connection is refused mid-arbitration.
        hello_seq: u32,
        now: Instant,
    },
    /// A Pong arrived on some connection of this owner key.
    Pong {
        key: OwnerKey,
        conn: ConnId,
        nonce: u64,
        now: Instant,
    },
    /// A connection of this owner key closed (any reason: TCP close,
    /// liveness deadline, protocol error).
    Closed { key: OwnerKey, conn: ConnId },
    /// Adapter timer tick — deadline enforcement.
    Tick { now: Instant },
}

#[derive(Clone, Debug, PartialEq)]
pub enum ArbAction {
    /// Send a Ping with this nonce on the incumbent (proof of life).
    /// Carries the owner key so the adapter can report a demonstrable
    /// death (Closed) when the probe is undeliverable (#110 race 1).
    Probe {
        key: OwnerKey,
        incumbent: ConnId,
        nonce: u64,
    },
    /// Answer the contender's Hello with this wait hint.
    WaitHint {
        contender: ConnId,
        hint_secs: u32,
        /// The contender's Hello seq (HelloDecision correlation).
        seq: u32,
    },
    /// Incumbent proved live: the contender gets Result{SUPERSEDED}.
    SupersedeContender { contender: ConnId },
    /// Incumbent lost: the winner's driver purges the loser and claims
    /// the owner key atomically under one lock hold (#110 race 3) —
    /// delivered as a driver message, not two separate actions, so no
    /// third Hello can register the freed key in between.
    ContenderWon {
        key: OwnerKey,
        incumbent: ConnId,
        contender: ConnId,
    },
    /// A third connection mid-arbitration: reject it (serialized per key).
    RejectThird {
        contender: ConnId,
        /// The contender's Hello seq (Result correlation).
        seq: u32,
        code: ErrorCode,
        detail: String,
    },
    /// The contender died mid-arbitration: the incumbent keeps everything.
    Aborted { key: OwnerKey },
}

struct Arbitration {
    incumbent: ConnId,
    contender: ConnId,
    deadline: Instant,
    probe_nonce: u64,
}

pub struct Arbitrator {
    liveness_timeout: Duration,
    next_nonce: u64,
    in_progress: HashMap<OwnerKey, Arbitration>,
}

impl Arbitrator {
    pub fn new(cfg: &Config) -> Self {
        Self {
            liveness_timeout: cfg.liveness_timeout,
            next_nonce: 1,
            in_progress: HashMap::new(),
        }
    }

    /// Probe nonces carry the top bit, disjoint from machine-generated
    /// ping nonces — a Pong for any outstanding ping proves liveness, but
    /// the arbitrator only accepts its own probe nonce.
    fn fresh_probe_nonce(&mut self) -> u64 {
        let n = self.next_nonce | (1 << 63);
        self.next_nonce += 1;
        n
    }

    /// #109: is an arbitration in progress for this owner key? Used by
    /// the server's generation-entry pruning to avoid pruning mid-
    /// arbitration.
    pub fn in_progress(&self, key: &OwnerKey) -> bool {
        self.in_progress.contains_key(key)
    }

    pub fn handle(&mut self, event: ArbEvent) -> Vec<ArbAction> {
        match event {
            ArbEvent::DuplicateHello {
                key,
                incumbent,
                contender,
                hello_seq,
                now,
            } => {
                if self.in_progress.contains_key(&key) {
                    // Serialized per key: one contender at a time.
                    return vec![ArbAction::RejectThird {
                        contender,
                        seq: hello_seq,
                        code: ErrorCode::OwnerConflict,
                        detail: "arbitration already in progress for this owner".into(),
                    }];
                }
                let nonce = self.fresh_probe_nonce();
                self.in_progress.insert(
                    key.clone(),
                    Arbitration {
                        incumbent,
                        contender,
                        deadline: now + self.liveness_timeout,
                        probe_nonce: nonce,
                    },
                );
                vec![
                    ArbAction::Probe {
                        key,
                        incumbent,
                        nonce,
                    },
                    ArbAction::WaitHint {
                        contender,
                        hint_secs: self.liveness_timeout.as_secs() as u32,
                        seq: hello_seq,
                    },
                ]
            }
            ArbEvent::Pong {
                key,
                conn,
                nonce,
                now,
            } => {
                let Some(arb) = self.in_progress.get(&key) else {
                    return vec![];
                };
                if conn != arb.incumbent || nonce != arb.probe_nonce {
                    return vec![];
                }
                let arb = self.in_progress.remove(&key).expect("checked above");
                if now <= arb.deadline {
                    vec![ArbAction::SupersedeContender {
                        contender: arb.contender,
                    }]
                } else {
                    // Late Pong: the deadline already decided.
                    vec![ArbAction::ContenderWon {
                        key,
                        incumbent: arb.incumbent,
                        contender: arb.contender,
                    }]
                }
            }
            ArbEvent::Closed { key, conn } => {
                let Some(arb) = self.in_progress.get(&key) else {
                    return vec![];
                };
                if conn == arb.contender {
                    self.in_progress.remove(&key);
                    vec![ArbAction::Aborted { key }]
                } else if conn == arb.incumbent {
                    // Demonstrable death — no need to wait out the probe.
                    let arb = self.in_progress.remove(&key).expect("checked above");
                    vec![ArbAction::ContenderWon {
                        key,
                        incumbent: arb.incumbent,
                        contender: arb.contender,
                    }]
                } else {
                    vec![]
                }
            }
            ArbEvent::Tick { now } => {
                let expired: Vec<OwnerKey> = self
                    .in_progress
                    .iter()
                    .filter(|(_, a)| now > a.deadline)
                    .map(|(k, _)| k.clone())
                    .collect();
                let mut actions = Vec::new();
                for key in expired {
                    let arb = self.in_progress.remove(&key).expect("collected above");
                    actions.push(ArbAction::ContenderWon {
                        key,
                        incumbent: arb.incumbent,
                        contender: arb.contender,
                    });
                }
                actions
            }
        }
    }
}

#[cfg(test)]
mod tests {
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
    fn duplicate_hello_starts_probe_and_wait_hint() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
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
        assert_eq!(
            actions[1],
            ArbAction::WaitHint {
                contender: 2,
                hint_secs: 15,
                seq: 1
            }
        );
    }

    #[test]
    fn pong_in_time_supersedes_the_contender() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = match actions[0] {
            ArbAction::Probe { nonce, .. } => nonce,
            _ => panic!(),
        };
        // Pong from the incumbent with the probe nonce, within the deadline.
        let actions = a.handle(ArbEvent::Pong {
            key: key(),
            conn: 1,
            nonce,
            now: now + Duration::from_secs(10),
        });
        assert_eq!(
            actions,
            vec![ArbAction::SupersedeContender { contender: 2 }]
        );
        // Arbitration is over: further events are no-ops.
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
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = match actions[0] {
            ArbAction::Probe { nonce, .. } => nonce,
            _ => panic!(),
        };
        let actions = a.handle(ArbEvent::Pong {
            key: key(),
            conn: 1,
            nonce,
            now: now + Duration::from_secs(16), // past the 15 s deadline
        });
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
    fn silence_past_deadline_purges_the_incumbent() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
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
    }

    #[test]
    fn wrong_pong_is_ignored() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = match actions[0] {
            ArbAction::Probe { nonce, .. } => nonce,
            _ => panic!(),
        };
        // Wrong connection.
        assert!(a
            .handle(ArbEvent::Pong {
                key: key(),
                conn: 2,
                nonce,
                now: now + Duration::from_secs(1),
            })
            .is_empty());
        // Wrong nonce (a regular ping's nonce, top bit clear).
        assert!(a
            .handle(ArbEvent::Pong {
                key: key(),
                conn: 1,
                nonce: nonce & !(1 << 63),
                now: now + Duration::from_secs(1),
            })
            .is_empty());
        // Unknown key.
        assert!(a
            .handle(ArbEvent::Pong {
                key: OwnerKey {
                    principal: "px".into(),
                    client_id: "y".into()
                },
                conn: 1,
                nonce,
                now: now + Duration::from_secs(1),
            })
            .is_empty());
    }

    #[test]
    fn contender_death_aborts_incumbent_keeps() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let actions = a.handle(ArbEvent::Closed {
            key: key(),
            conn: 2,
        });
        assert_eq!(actions, vec![ArbAction::Aborted { key: key() }]);
        // No purge, no accept — and the deadline no longer fires.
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
        a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let actions = a.handle(ArbEvent::Closed {
            key: key(),
            conn: 1,
        });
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
    fn simultaneous_death_leaves_the_key_free() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        // Incumbent closes first: the contender-wins action…
        let first = a.handle(ArbEvent::Closed {
            key: key(),
            conn: 1,
        });
        assert_eq!(first.len(), 1);
        // …then the contender closes: the arbitration is already gone, so
        // this is a no-op (the adapter drops actions for dead connections).
        assert!(a
            .handle(ArbEvent::Closed {
                key: key(),
                conn: 2,
            })
            .is_empty());
    }

    #[test]
    fn third_connection_mid_arbitration_is_rejected() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 3,
            hello_seq: 1,
            now: now + Duration::from_secs(1),
        });
        assert_eq!(
            actions,
            vec![ArbAction::RejectThird {
                contender: 3,
                seq: 1,
                code: ErrorCode::OwnerConflict,
                detail: "arbitration already in progress for this owner".into(),
            }]
        );
        // The original arbitration is untouched.
        let nonce_actions = a.handle(ArbEvent::Tick {
            now: now + Duration::from_secs(16),
        });
        assert_eq!(nonce_actions.len(), 1, "original arbitration still runs");
    }

    #[test]
    fn flapping_contender_restarts_arbitration() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        a.handle(ArbEvent::Closed {
            key: key(),
            conn: 2,
        });
        // The client reconnects (new conn id): a fresh arbitration starts.
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 3,
            hello_seq: 1,
            now: now + Duration::from_secs(2),
        });
        assert_eq!(actions.len(), 2);
        assert!(matches!(actions[0], ArbAction::Probe { incumbent: 1, .. }));
        assert_eq!(
            actions[1],
            ArbAction::WaitHint {
                contender: 3,
                hint_secs: 15,
                seq: 1
            }
        );
    }

    #[test]
    fn independent_keys_arbitrate_independently() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let other = OwnerKey {
            principal: "p1".into(),
            client_id: "stack-b".into(),
        };
        a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: other.clone(),
            incumbent: 5,
            contender: 6,
            hello_seq: 1,
            now,
        });
        assert_eq!(
            actions.len(),
            2,
            "a different key is not a third connection"
        );
        // Deadline expiry hits only the expired key.
        let actions = a.handle(ArbEvent::Tick {
            now: now + Duration::from_secs(16),
        });
        assert_eq!(
            actions.len(),
            2,
            "both arbitrations expire (one ContenderWon each)"
        );
    }
}
