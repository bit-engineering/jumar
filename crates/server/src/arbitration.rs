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
//! - A third connection during arbitration or the winner's pending claim is
//!   rejected (serialized per key, #186).
//! - A contender that dies mid-arbitration aborts it; the incumbent keeps
//!   everything. A winner that dies before claiming releases the reservation.
//!
//! Sans-I/O like the machine: `handle(ArbEvent) -> Vec<ArbAction>`, all
//! times arrive with events. The adapter routes actions to the named
//! connections (its own or, via the drivers map, the other party's).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use jumar_common::control::machine::Config;
use jumar_common::control::proto::ErrorCode;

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
    /// #186: the winner finished its atomic purge+claim (or failed). The
    /// owner key stays reserved between ContenderWon and this event so a
    /// third Hello cannot register in the cleanup/claim window.
    ClaimFinished { key: OwnerKey, conn: ConnId },
    /// #163: a Pong frame ARRIVED on a connection — recorded by the
    /// reader at read time so a timely Pong cannot lose to another
    /// driver's post-deadline tick while still queued in the incumbent's
    /// driver channel (the #110 race-2 arrival-time fix only protected
    /// the incumbent's own tick). Resolution still happens via the
    /// driver-processed Pong or the Tick arm, which checks this record.
    PongArrived {
        conn: ConnId,
        nonce: u64,
        at: Instant,
    },
    /// #181: the adapter is starting the actual probe write. This is the
    /// lower bound for a valid Pong arrival, not the queue/enqueue time.
    ProbeSending {
        key: OwnerKey,
        conn: ConnId,
        nonce: u64,
        now: Instant,
    },
    /// #181: the probe write completed successfully. The arbitration
    /// response deadline starts here, not when the probe was queued.
    ProbeSent {
        key: OwnerKey,
        conn: ConnId,
        nonce: u64,
        now: Instant,
    },
    /// Adapter timer tick — deadline enforcement.
    Tick { now: Instant },
}

/// Events sent fire-and-forget via `Arbiter::tell` (#243): their arms
/// never emit actions, so the type enforces what the old doc comment
/// only requested ("events whose arm can emit actions must NOT use
/// tell").
pub enum TellEvent {
    /// #163/#182: a Pong frame ARRIVED on a connection — recorded by the
    /// reader at read time.
    PongArrived {
        conn: ConnId,
        nonce: u64,
        at: Instant,
    },
    /// #181: the probe write completed successfully; arms the response
    /// deadline.
    ProbeSent {
        key: OwnerKey,
        conn: ConnId,
        nonce: u64,
        now: Instant,
    },
    /// #186: the winner finished its atomic purge+claim; releases the
    /// owner-key reservation.
    ClaimFinished { key: OwnerKey, conn: ConnId },
}

/// Events sent round-trip via `Arbiter::handle` (#243): their arms can
/// emit actions, so they need the reply channel for caller-targeted
/// parts.
pub enum AskEvent {
    /// A Hello arrived for an owner key that already has a live connection.
    DuplicateHello {
        key: OwnerKey,
        incumbent: ConnId,
        contender: ConnId,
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
    /// #181: the adapter is starting the actual probe write.
    ProbeSending {
        key: OwnerKey,
        conn: ConnId,
        nonce: u64,
        now: Instant,
    },
    /// A connection of this owner key closed (any reason).
    Closed { key: OwnerKey, conn: ConnId },
}

impl From<TellEvent> for ArbEvent {
    fn from(e: TellEvent) -> Self {
        match e {
            TellEvent::PongArrived { conn, nonce, at } => ArbEvent::PongArrived { conn, nonce, at },
            TellEvent::ProbeSent {
                key,
                conn,
                nonce,
                now,
            } => ArbEvent::ProbeSent {
                key,
                conn,
                nonce,
                now,
            },
            TellEvent::ClaimFinished { key, conn } => ArbEvent::ClaimFinished { key, conn },
        }
    }
}

impl From<AskEvent> for ArbEvent {
    fn from(e: AskEvent) -> Self {
        match e {
            AskEvent::DuplicateHello {
                key,
                incumbent,
                contender,
                hello_seq,
                now,
            } => ArbEvent::DuplicateHello {
                key,
                incumbent,
                contender,
                hello_seq,
                now,
            },
            AskEvent::Pong {
                key,
                conn,
                nonce,
                now,
            } => ArbEvent::Pong {
                key,
                conn,
                nonce,
                now,
            },
            AskEvent::ProbeSending {
                key,
                conn,
                nonce,
                now,
            } => ArbEvent::ProbeSending {
                key,
                conn,
                nonce,
                now,
            },
            AskEvent::Closed { key, conn } => ArbEvent::Closed { key, conn },
        }
    }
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
    /// #181: the probe never started writing within the outer queue
    /// timeout. Keep the incumbent, cancel the queued probe's liveness
    /// effect, and resolve the deferred contender as Superseded rather
    /// than leaving the owner key locked forever.
    ProbeDeliveryTimeout {
        contender: ConnId,
        incumbent: ConnId,
        nonce: u64,
    },
    /// Incumbent lost: the winner's driver purges the loser and claims
    /// the owner key atomically under one lock hold (#110 race 3) —
    /// delivered as a driver message, not two separate actions, so no
    /// third Hello can register the freed key in between.
    ContenderWon {
        key: OwnerKey,
        incumbent: ConnId,
        contender: ConnId,
    },
    /// A third connection during arbitration or a pending winner claim:
    /// reject it (serialized per key, #186).
    RejectThird {
        contender: ConnId,
        /// The contender's Hello seq (Result correlation).
        seq: u32,
        code: ErrorCode,
        detail: String,
    },
    /// The contender died mid-arbitration: the incumbent keeps everything.
    /// The adapter retracts the queued/sent probe's liveness effect.
    Aborted {
        key: OwnerKey,
        incumbent: ConnId,
        nonce: u64,
    },
}

/// Arbitration phase (#243): the phase was encoded in independent
/// Options (probe_started_at, deadline) plus the awaiting_claim bool,
/// with resolution logic reading those combinations in several paths.
/// One enum makes invalid combinations unrepresentable.
#[derive(Clone, Copy, Debug)]
enum Phase {
    /// Probe emitted; the write has not started. Bounded by
    /// created_at + liveness_timeout (the queue bound, #181).
    Queued,
    /// Write started; ProbeSent not yet processed (#181: valid Pong
    /// proof must not predate the write start).
    Sending { started_at: Instant },
    /// Probe sent; the response deadline is armed (#181).
    AwaitingPong {
        started_at: Instant,
        deadline: Instant,
    },
    /// ContenderWon was emitted; the owner key stays reserved until the
    /// winner claims it or dies (#186). Tick/Pong/probe events are inert.
    AwaitingClaim,
}

struct Arbitration {
    incumbent: ConnId,
    contender: ConnId,
    /// #181: Hello/arbitration creation bounds the time a probe may sit
    /// queued before its write starts.
    created_at: Instant,
    probe_nonce: u64,
    phase: Phase,
    /// #182: reader-recorded arrival for THIS probe only. Keeping the
    /// timestamp here bounds arrival state by active arbitrations and
    /// gives unmatched/pre-probe Pongs nowhere to accumulate.
    pong_arrival: Option<Instant>,
}

pub struct Arbitrator {
    liveness_timeout: Duration,
    next_nonce: u64,
    in_progress: HashMap<OwnerKey, Arbitration>,
    /// #182: O(1) lookup from an active probe to its owner key. Entries
    /// are inserted with `in_progress` and removed by `remove_arbitration`,
    /// so this index is bounded by the active arbitrations themselves.
    active_probes: HashMap<(ConnId, u64), OwnerKey>,
    /// #163: last probe emission per owner key — the cooldown bound.
    last_probe: HashMap<OwnerKey, Instant>,
}

impl Arbitrator {
    pub fn new(cfg: &Config) -> Self {
        Self {
            liveness_timeout: cfg.liveness_timeout,
            next_nonce: 1,
            in_progress: HashMap::new(),
            active_probes: HashMap::new(),
            last_probe: HashMap::new(),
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

    /// #186: may a connection register this owner when `conns` has no
    /// entry? False during probing AND between ContenderWon and the
    /// winner's claim finishing, closing the cleanup/registration window.
    pub fn registration_allowed(&self, key: &OwnerKey) -> bool {
        !self.in_progress.contains_key(key)
    }

    /// Mark a won arbitration as awaiting its winner's atomic claim. The
    /// map entry remains as a registration barrier; only the probe index is
    /// retired immediately. Repeated events cannot emit a second win.
    fn contender_won(&mut self, key: &OwnerKey) -> Vec<ArbAction> {
        let Some(arb) = self.in_progress.get_mut(key) else {
            return vec![];
        };
        if matches!(arb.phase, Phase::AwaitingClaim) {
            return vec![];
        }
        arb.phase = Phase::AwaitingClaim;
        self.active_probes.remove(&(arb.incumbent, arb.probe_nonce));
        vec![ArbAction::ContenderWon {
            key: key.clone(),
            incumbent: arb.incumbent,
            contender: arb.contender,
        }]
    }

    /// Remove an arbitration and its active-probe index entry together.
    /// Every resolution path uses this helper so arrival/index state cannot
    /// outlive the arbitration (#182). Callers check membership first.
    fn remove_arbitration(&mut self, key: &OwnerKey) -> Arbitration {
        let arb = self
            .in_progress
            .remove(key)
            .expect("caller checked arbitration membership");
        self.active_probes.remove(&(arb.incumbent, arb.probe_nonce));
        arb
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
                // #163: per-owner-key probe cooldown. Without it,
                // contender churn (close → immediate re-Hello) emits
                // unbounded probes at the incumbent: frame-bucket drain
                // killing the live incumbent (→ ContenderWon, route
                // takeover with a stolen token), unbounded arb-channel
                // growth and biased-select starvation of the incumbent's
                // queued Pong. One probe per liveness_timeout per key
                // bounds the rate to ~0.07/s — far below the frame
                // bucket's 10/s refill. A contender that lost a probe
                // waits out the cooldown before retrying (the incumbent
                // is alive anyway).
                if let Some(ts) = self.last_probe.get(&key) {
                    if now < *ts + self.liveness_timeout {
                        return vec![ArbAction::RejectThird {
                            contender,
                            seq: hello_seq,
                            code: ErrorCode::OwnerConflict,
                            detail: "probe cooldown — retry later".into(),
                        }];
                    }
                }
                let nonce = self.fresh_probe_nonce();
                self.last_probe.insert(key.clone(), now);
                self.in_progress.insert(
                    key.clone(),
                    Arbitration {
                        incumbent,
                        contender,
                        created_at: now,
                        probe_nonce: nonce,
                        phase: Phase::Queued,
                        pong_arrival: None,
                    },
                );
                self.active_probes.insert((incumbent, nonce), key.clone());
                vec![
                    ArbAction::Probe {
                        key,
                        incumbent,
                        nonce,
                    },
                    ArbAction::WaitHint {
                        contender,
                        // #181: queue (1×) + bounded write (1×) + fresh
                        // response window (1×), plus one timeout of
                        // scheduling margin so the client cannot abort
                        // just before the server's latest resolution.
                        hint_secs: self
                            .liveness_timeout
                            .as_secs()
                            .saturating_mul(4)
                            .clamp(1, u32::MAX as u64) as u32,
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
                // #181: a Pong cannot resolve an arbitration before the
                // probe was actually written and its deadline armed —
                // only the AwaitingPong phase carries both.
                let Phase::AwaitingPong {
                    started_at: started,
                    deadline,
                } = arb.phase
                else {
                    return vec![];
                };
                // #180: prefer the reader's arrival record over the later
                // driver-processing timestamp. `now` remains a fallback for
                // direct/synthetic events without a reader record.
                let arrived_at = arb.pong_arrival.unwrap_or(now);
                if arrived_at < started {
                    // Pre-transmission nonce spraying is not liveness proof.
                    return vec![];
                }
                if arrived_at <= deadline {
                    let arb = self.remove_arbitration(&key);
                    vec![ArbAction::SupersedeContender {
                        contender: arb.contender,
                    }]
                } else {
                    // Late Pong: the deadline already decided. Keep the key
                    // reserved until the winner's claim finishes (#186).
                    self.contender_won(&key)
                }
            }
            // #163/#180/#182/#181: record only an arrival for an ACTIVE,
            // already-transmitting probe. The index makes this an O(1)
            // lookup; unmatched and pre-transmission Pongs are ignored.
            // Keep the EARLIEST valid arrival: a duplicate nonce spray must
            // not overwrite timely proof with a later, losing timestamp.
            ArbEvent::PongArrived { conn, nonce, at } => {
                let Some(key) = self.active_probes.get(&(conn, nonce)).cloned() else {
                    return vec![];
                };
                if let Some(arb) = self.in_progress.get_mut(&key) {
                    // Record only once transmission has begun (Sending or
                    // AwaitingPong). In AwaitingClaim the record would be
                    // write-only — every reader checks the phase first.
                    let started = match arb.phase {
                        Phase::Sending { started_at } | Phase::AwaitingPong { started_at, .. } => {
                            Some(started_at)
                        }
                        Phase::Queued | Phase::AwaitingClaim => None,
                    };
                    if started.is_some_and(|started| at >= started) {
                        arb.pong_arrival = Some(arb.pong_arrival.map_or(at, |first| first.min(at)));
                    }
                }
                vec![]
            }
            ArbEvent::ProbeSending {
                key,
                conn,
                nonce,
                now,
            } => {
                let Some(arb) = self.in_progress.get(&key) else {
                    return vec![];
                };
                if arb.incumbent != conn
                    || arb.probe_nonce != nonce
                    || !matches!(arb.phase, Phase::Queued)
                {
                    return vec![];
                }
                // #181: enforce the queue bound at the transmission event
                // itself, not only on Tick. A stalled driver processes its
                // pending Probe before its next Tick; without this check a
                // late write could bypass the queue timeout and arm a fresh
                // arbitration deadline after the contender should have been
                // rejected.
                if now > arb.created_at + self.liveness_timeout {
                    let arb = self.remove_arbitration(&key);
                    return vec![ArbAction::ProbeDeliveryTimeout {
                        contender: arb.contender,
                        incumbent: arb.incumbent,
                        nonce: arb.probe_nonce,
                    }];
                }
                if let Some(arb) = self.in_progress.get_mut(&key) {
                    arb.phase = Phase::Sending { started_at: now };
                }
                vec![]
            }
            ArbEvent::ProbeSent {
                key,
                conn,
                nonce,
                now,
            } => {
                let timeout = self.liveness_timeout;
                if let Some(arb) = self.in_progress.get_mut(&key) {
                    if arb.incumbent == conn && arb.probe_nonce == nonce {
                        // Arming from Sending; a duplicate ProbeSent in
                        // AwaitingPong re-arms the deadline, as before.
                        if let Phase::Sending { started_at }
                        | Phase::AwaitingPong { started_at, .. } = arb.phase
                        {
                            arb.phase = Phase::AwaitingPong {
                                started_at,
                                deadline: now + timeout,
                            };
                        }
                    }
                }
                vec![]
            }
            ArbEvent::Closed { key, conn } => {
                let Some(arb) = self.in_progress.get(&key) else {
                    return vec![];
                };
                if matches!(arb.phase, Phase::AwaitingClaim) {
                    // The incumbent is already gone. Only the winner's death
                    // releases the reservation; a duplicate incumbent close
                    // or an unrelated third connection must not do so.
                    if conn == arb.contender {
                        self.remove_arbitration(&key);
                    }
                    return vec![];
                }
                if conn == arb.contender {
                    let arb = self.remove_arbitration(&key);
                    vec![ArbAction::Aborted {
                        key,
                        incumbent: arb.incumbent,
                        nonce: arb.probe_nonce,
                    }]
                } else if conn == arb.incumbent {
                    // Demonstrable death — no need to wait out the probe.
                    self.contender_won(&key)
                } else {
                    vec![]
                }
            }
            ArbEvent::ClaimFinished { key, conn } => {
                let Some(arb) = self.in_progress.get(&key) else {
                    return vec![];
                };
                if matches!(arb.phase, Phase::AwaitingClaim) && arb.contender == conn {
                    self.remove_arbitration(&key);
                }
                vec![]
            }
            ArbEvent::Tick { now } => {
                // #163: cooldown records past their window no longer bind.
                // Pong arrival state needs no global retention pass (#182):
                // it is stored on, and removed with, each active arbitration.
                self.last_probe
                    .retain(|_, ts| now.saturating_duration_since(*ts) < self.liveness_timeout);
                let timeout = self.liveness_timeout;
                let expired: Vec<OwnerKey> = self
                    .in_progress
                    .iter()
                    .filter(|(_, a)| match a.phase {
                        Phase::AwaitingClaim => false,
                        Phase::AwaitingPong { deadline, .. } => now > deadline,
                        // #181: a probe that never started writing gets a
                        // bounded, fail-safe contender rejection. Once
                        // writing started, the bounded write/close path owns
                        // the outcome.
                        Phase::Queued => now > a.created_at + timeout,
                        Phase::Sending { .. } => false,
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                let mut actions = Vec::new();
                for key in expired {
                    let Some(arb) = self.in_progress.get(&key) else {
                        continue;
                    };
                    let Phase::AwaitingPong {
                        started_at: started,
                        deadline,
                    } = arb.phase
                    else {
                        // Queued expiry: the probe never started writing.
                        let arb = self.remove_arbitration(&key);
                        actions.push(ArbAction::ProbeDeliveryTimeout {
                            contender: arb.contender,
                            incumbent: arb.incumbent,
                            nonce: arb.probe_nonce,
                        });
                        continue;
                    };
                    // #163/#180/#181: a Pong that ARRIVED after write start
                    // and before the deadline wins even when driver
                    // processing lags past it (cross-driver tick race).
                    let timely_pong = match arb.pong_arrival {
                        Some(at) => at >= started && at <= deadline,
                        None => false,
                    };
                    if timely_pong {
                        let arb = self.remove_arbitration(&key);
                        actions.push(ArbAction::SupersedeContender {
                            contender: arb.contender,
                        });
                    } else {
                        actions.extend(self.contender_won(&key));
                    }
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
                hint_secs: 60,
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
        assert_eq!(a.active_probes.len(), 1);
        mark_probe_sent(&mut a, key(), 1, nonce, now);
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
        assert!(a.active_probes.is_empty());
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
        mark_probe_sent(&mut a, key(), 1, nonce, now);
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
    fn driver_pong_uses_reader_arrival_not_later_processing_time() {
        // #180: t1 is before the deadline, t2 after it. The driver-processed
        // Pong must not discard the reader's timely arrival proof.
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&actions);
        mark_probe_sent(&mut a, key(), 1, nonce, now);
        a.handle(ArbEvent::PongArrived {
            conn: 1,
            nonce,
            at: now + Duration::from_secs(5), // t1 < deadline (15 s)
        });

        let actions = a.handle(ArbEvent::Pong {
            key: key(),
            conn: 1,
            nonce,
            now: now + Duration::from_secs(20), // t2 > deadline
        });
        assert_eq!(
            actions,
            vec![ArbAction::SupersedeContender { contender: 2 }]
        );
    }

    #[test]
    fn silence_past_deadline_purges_the_incumbent() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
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
        mark_probe_sent(&mut a, key(), 1, nonce, now);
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
        let initial = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&initial);
        let actions = a.handle(ArbEvent::Closed {
            key: key(),
            conn: 2,
        });
        assert_eq!(
            actions,
            vec![ArbAction::Aborted {
                key: key(),
                incumbent: 1,
                nonce,
            }]
        );
        assert!(a.active_probes.is_empty());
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
        assert!(a.active_probes.is_empty());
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
        // Incumbent closes first: the contender-wins action reserves the key
        // until the winner claims it (#186).
        let first = a.handle(ArbEvent::Closed {
            key: key(),
            conn: 1,
        });
        assert_eq!(first.len(), 1);
        assert!(!a.registration_allowed(&key()));
        // The contender then closes before claiming: its death releases the
        // reservation without another action, leaving the key free.
        assert!(a
            .handle(ArbEvent::Closed {
                key: key(),
                conn: 2,
            })
            .is_empty());
        assert!(a.registration_allowed(&key()));
    }

    #[test]
    fn third_connection_cannot_register_until_winner_claim_finishes() {
        // #186: incumbent 1 dies, contender 2 wins, and third connection 3
        // arrives after unregistration but before 2's atomic claim.
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let initial = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&initial);
        mark_probe_sent(&mut a, key(), 1, nonce, now);
        let actions = a.handle(ArbEvent::Tick {
            now: now + Duration::from_secs(16),
        });
        assert!(matches!(
            actions.as_slice(),
            [ArbAction::ContenderWon { contender: 2, .. }]
        ));
        assert!(!a.registration_allowed(&key()));
        assert!(a.in_progress(&key()));
        assert!(a.active_probes.is_empty());

        // Expiry and late events are inert while the claim is pending.
        assert!(a
            .handle(ArbEvent::Tick {
                now: now + Duration::from_secs(20),
            })
            .is_empty());
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 3,
            hello_seq: 1,
            now: now + Duration::from_secs(20),
        });
        assert!(matches!(
            actions.as_slice(),
            [ArbAction::RejectThird { contender: 3, .. }]
        ));

        // Only conn 2 may finish its own claim.
        assert!(a
            .handle(ArbEvent::ClaimFinished {
                key: key(),
                conn: 3,
            })
            .is_empty());
        assert!(!a.registration_allowed(&key()));
        assert!(a
            .handle(ArbEvent::ClaimFinished {
                key: key(),
                conn: 2,
            })
            .is_empty());
        assert!(a.registration_allowed(&key()));
        assert!(!a.in_progress(&key()));
    }

    #[test]
    fn third_connection_mid_arbitration_is_rejected() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let initial = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&initial);
        mark_probe_sent(&mut a, key(), 1, nonce, now);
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
        // #163: semantics changed — instant restart on churn was the
        // probe-flood vector (frame-bucket drain killing the incumbent).
        // A flapping contender is now throttled by the per-key cooldown;
        // the restart happens once the cooldown window has passed.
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
        // Immediate reconnect (new conn id) within the cooldown window:
        // rejected, no new probe.
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 3,
            hello_seq: 1,
            now: now + Duration::from_secs(2),
        });
        assert_eq!(actions.len(), 1, "cooldown rejects the flap");
        assert!(matches!(
            actions[0],
            ArbAction::RejectThird { contender: 3, .. }
        ));
        // After the cooldown window the reconnect starts a fresh
        // arbitration (the incumbent may genuinely have died).
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 4,
            hello_seq: 1,
            now: now + Duration::from_secs(16),
        });
        assert_eq!(actions.len(), 2);
        assert!(matches!(actions[0], ArbAction::Probe { incumbent: 1, .. }));
        assert_eq!(
            actions[1],
            ArbAction::WaitHint {
                contender: 4,
                hint_secs: 60,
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
        let initial = a.handle(ArbEvent::DuplicateHello {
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
        mark_probe_sent(&mut a, key(), 1, probe_nonce(&initial), now);
        mark_probe_sent(&mut a, other.clone(), 5, probe_nonce(&actions), now);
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

    fn probe_nonce(actions: &[ArbAction]) -> u64 {
        match actions[0] {
            ArbAction::Probe { nonce, .. } => nonce,
            ref other => panic!("expected Probe, got {other:?}"),
        }
    }

    fn probe_sending(a: &mut Arbitrator, key: OwnerKey, conn: ConnId, nonce: u64, now: Instant) {
        a.handle(ArbEvent::ProbeSending {
            key,
            conn,
            nonce,
            now,
        });
    }

    fn probe_sent(a: &mut Arbitrator, key: OwnerKey, conn: ConnId, nonce: u64, now: Instant) {
        a.handle(ArbEvent::ProbeSent {
            key,
            conn,
            nonce,
            now,
        });
    }

    fn mark_probe_sent(a: &mut Arbitrator, key: OwnerKey, conn: ConnId, nonce: u64, now: Instant) {
        probe_sending(a, key.clone(), conn, nonce, now);
        probe_sent(a, key, conn, nonce, now);
    }

    #[test]
    fn probe_cooldown_rejects_contender_churn_within_window() {
        // #163: contender close aborts the arbitration, but an immediate
        // re-Hello must NOT start a new probe — the cooldown bounds the
        // probe rate that could drain the incumbent's frame bucket.
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        assert_eq!(actions.len(), 2, "first Hello starts a probe");
        let nonce = probe_nonce(&actions);
        // Contender dies mid-arbitration → aborted.
        let actions = a.handle(ArbEvent::Closed {
            key: key(),
            conn: 2,
        });
        assert_eq!(
            actions,
            vec![ArbAction::Aborted {
                key: key(),
                incumbent: 1,
                nonce,
            }]
        );
        // Immediate re-Hello from a new contender → cooldown rejection.
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 3,
            hello_seq: 1,
            now: now + Duration::from_secs(1),
        });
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
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 3,
            hello_seq: 1,
            now: now + Duration::from_secs(16),
        });
        assert_eq!(actions.len(), 2, "cooldown expired — probe allowed");
        assert!(matches!(actions[0], ArbAction::Probe { .. }));
    }

    #[test]
    fn unsent_probe_times_out_without_takeover() {
        // #181: if the probe never starts writing, the incumbent keeps the
        // key and the deferred contender is rejected instead of winning by
        // default or leaving the key locked forever.
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let initial = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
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
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&actions);
        let sent_at = now + Duration::from_secs(10);
        probe_sending(&mut a, key(), 1, nonce, sent_at);
        probe_sent(&mut a, key(), 1, nonce, sent_at);
        a.handle(ArbEvent::PongArrived {
            conn: 1,
            nonce,
            at: now + Duration::from_secs(20),
        });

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
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&actions);
        a.handle(ArbEvent::PongArrived {
            conn: 1,
            nonce,
            at: now + Duration::from_secs(5),
        });
        probe_sending(&mut a, key(), 1, nonce, now + Duration::from_secs(10));
        probe_sent(&mut a, key(), 1, nonce, now + Duration::from_secs(10));
        assert_eq!(a.in_progress.get(&key()).unwrap().pong_arrival, None);

        let actions = a.handle(ArbEvent::Tick {
            now: now + Duration::from_secs(26),
        });
        assert!(matches!(
            actions.as_slice(),
            [ArbAction::ContenderWon { contender: 2, .. }]
        ));
    }

    #[test]
    fn duplicate_pong_cannot_overwrite_the_earliest_valid_arrival() {
        // #180/#181: a timely Pong followed by a duplicate nonce spray after
        // the deadline must still prove liveness. Overwriting the first
        // arrival with the later duplicate would purge a live incumbent.
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&actions);
        mark_probe_sent(&mut a, key(), 1, nonce, now);
        let timely = now + Duration::from_secs(14);
        a.handle(ArbEvent::PongArrived {
            conn: 1,
            nonce,
            at: timely,
        });
        a.handle(ArbEvent::PongArrived {
            conn: 1,
            nonce,
            at: now + Duration::from_secs(16),
        });
        assert_eq!(
            a.in_progress.get(&key()).unwrap().pong_arrival,
            Some(timely)
        );

        let actions = a.handle(ArbEvent::Pong {
            key: key(),
            conn: 1,
            nonce,
            now: now + Duration::from_secs(17),
        });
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
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&actions);
        let late = now + Duration::from_secs(20);
        let actions = a.handle(ArbEvent::ProbeSending {
            key: key(),
            conn: 1,
            nonce,
            now: late,
        });
        assert_eq!(
            actions,
            vec![ArbAction::ProbeDeliveryTimeout {
                contender: 2,
                incumbent: 1,
                nonce,
            }]
        );

        assert!(a
            .handle(ArbEvent::ProbeSent {
                key: key(),
                conn: 1,
                nonce,
                now: late,
            })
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
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&actions);
        let actions = a.handle(ArbEvent::Closed {
            key: key(),
            conn: 2,
        });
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
        a.handle(ArbEvent::PongArrived {
            conn: 1,
            nonce,
            at: now + Duration::from_secs(5),
        });
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        assert_eq!(probe_nonce(&actions), nonce);
        assert_eq!(a.in_progress.get(&key()).unwrap().pong_arrival, None);
        mark_probe_sent(&mut a, key(), 1, nonce, now);

        let actions = a.handle(ArbEvent::Tick {
            now: now + Duration::from_secs(20),
        });
        assert!(matches!(
            actions.as_slice(),
            [ArbAction::ContenderWon { contender: 2, .. }]
        ));
    }

    #[test]
    fn unmatched_pong_arrivals_do_not_populate_active_arbitration() {
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&actions);
        probe_sending(&mut a, key(), 1, nonce, now);

        a.handle(ArbEvent::PongArrived {
            conn: 2, // wrong connection
            nonce,
            at: now + Duration::from_secs(5),
        });
        a.handle(ArbEvent::PongArrived {
            conn: 1,
            nonce: nonce + 1, // wrong nonce
            at: now + Duration::from_secs(5),
        });
        assert_eq!(a.in_progress.get(&key()).unwrap().pong_arrival, None);

        let at = now + Duration::from_secs(6);
        a.handle(ArbEvent::PongArrived { conn: 1, nonce, at });
        assert_eq!(a.in_progress.get(&key()).unwrap().pong_arrival, Some(at));
    }

    #[test]
    fn timely_recorded_pong_arrival_beats_a_cross_driver_tick() {
        // #163: the Pong ARRIVED before the deadline (recorded by the
        // reader at read time) but the incumbent's driver has not
        // processed it yet; another driver's post-deadline tick must not
        // award the contender — the arrival record decides.
        let mut a = Arbitrator::new(&cfg());
        let now = t0();
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&actions);
        mark_probe_sent(&mut a, key(), 1, nonce, now);
        // Pong arrives at t+5 (deadline is t+15), recorded at read time.
        a.handle(ArbEvent::PongArrived {
            conn: 1,
            nonce,
            at: now + Duration::from_secs(5),
        });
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
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&actions);
        mark_probe_sent(&mut a, key(), 1, nonce, now);
        a.handle(ArbEvent::PongArrived {
            conn: 1,
            nonce,
            at: now + Duration::from_secs(5),
        });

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
        let actions = a.handle(ArbEvent::DuplicateHello {
            key: key(),
            incumbent: 1,
            contender: 2,
            hello_seq: 1,
            now,
        });
        let nonce = probe_nonce(&actions);
        mark_probe_sent(&mut a, key(), 1, nonce, now);
        a.handle(ArbEvent::PongArrived {
            conn: 1,
            nonce,
            at: now + Duration::from_secs(20), // past the t+15 deadline
        });
        let actions = a.handle(ArbEvent::Tick {
            now: now + Duration::from_secs(25),
        });
        assert!(matches!(
            actions.as_slice(),
            [ArbAction::ContenderWon { contender: 2, .. }]
        ));
    }
}
