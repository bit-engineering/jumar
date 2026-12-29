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
mod tests;
