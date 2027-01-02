//! Server-side duplicate-owner arbitration (PROTOCOL.md §4.3):
//! probe-first takeover, serialized per owner key.
//!
//! On a duplicate Hello for an owner key that already has a live
//! connection, the server probes the INCUMBENT (a Ping with a dedicated
//! nonce — ping doubles as the probe; there is no separate probe message
//! type, PROTOCOL.md §4.3):
//!
//! - Pong within the deadline → the incumbent keeps everything; the
//!   contender gets Result{SUPERSEDED} (a live legitimate client survives
//!   takeover attempts — strictly better than v3's same-key eviction).
//! - Silence past the deadline (or a demonstrable close) → the incumbent is
//!   purged and the contender gets the final HelloAck{wait:0}.
//! - A third connection during arbitration or the winner's pending claim is
//!   rejected (serialized per key).
//! - A contender that dies mid-arbitration aborts it; the incumbent keeps
//!   everything. A winner that dies before claiming releases the reservation.
//!
//! Sans-I/O like the machine: `handle_ask`/`handle_tell`/`handle_tick`,
//! all times arrive with events. The adapter routes actions to the named
//! connections (its own or the other party's).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use jumar_common::control::arrivals::{arrival_ttl, PongArrivals};
use jumar_common::control::machine::Config;
use jumar_common::control::proto::ErrorCode;

/// Adapter-assigned connection identity — globally unique, never reused.
/// Doubles as the stale-message guard: applies check the current entry's
/// conn id, so a purged connection's late messages are inert.
pub type ConnId = u64;

/// Owner key = (principal, client_id) (PROTOCOL.md §4.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OwnerKey {
    pub principal: String,
    pub client_id: String,
}

/// Events sent fire-and-forget via `Arbiter::tell`: their arms
/// never emit actions, so the type enforces the tell/ask contract
/// (events whose arm can emit actions must NOT use tell).
#[derive(Clone, Debug)]
pub enum TellEvent {
    /// a Pong frame ARRIVED on a connection — recorded by the
    /// reader at read time so a timely Pong cannot lose to another
    /// driver's post-deadline tick while still queued in the incumbent's
    /// driver channel (the race-2 arrival-time fix only protected
    /// the incumbent's own tick). Resolution still happens via the
    /// driver-processed Pong or the Tick arm, which checks this record.
    PongArrived {
        conn: ConnId,
        nonce: u64,
        at: Instant,
    },
    /// the probe write completed successfully. The arbitration
    /// response deadline starts here, not when the probe was queued,
    /// and this completion stamp is the postdating anchor: a valid
    /// Pong must arrive at or after it, not merely after the write
    /// started. `now` is stamped by the driver immediately after the
    /// write future resolved (event time, deliberately carried
    /// through the mailbox unchanged).
    ProbeSent {
        key: OwnerKey,
        conn: ConnId,
        nonce: u64,
        now: Instant,
    },
    /// the winner finished its atomic purge+claim (or failed). The
    /// owner key stays reserved between ContenderWon and this event so a
    /// third Hello cannot register in the cleanup/claim window.
    ClaimFinished { key: OwnerKey, conn: ConnId },
}

/// Events sent round-trip via `Arbiter::handle`: their arms can
/// emit actions, so they need the reply channel for caller-targeted
/// parts.
#[derive(Clone, Debug)]
pub enum AskEvent {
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
    /// the adapter is starting the actual probe write. Carries NO
    /// timestamp: the actor stamps it at HANDLING time (the
    /// `handled_at` parameter of [`Arbitrator::handle_ask`]). An
    /// enqueue-time stamp would predate the bounded-mailbox wait and
    /// bypass both the queue-deadline check and the postdating
    /// anchor. (The other variants keep their event-time stamps:
    /// the Hello's and the Pong's arrival times.)
    ProbeSending {
        key: OwnerKey,
        conn: ConnId,
        nonce: u64,
    },
    /// A connection of this owner key closed (any reason: TCP close,
    /// liveness deadline, protocol error).
    Closed { key: OwnerKey, conn: ConnId },
}

#[derive(Clone, Debug, PartialEq)]
pub enum ArbAction {
    /// Send a Ping with this nonce on the incumbent (proof of life).
    /// Carries the owner key so the adapter can report a demonstrable
    /// death (Closed) when the probe is undeliverable — a driver that
    /// cannot receive the probe is gone.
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
    /// the probe never started writing within the outer queue
    /// timeout. Keep the incumbent, cancel the queued probe's liveness
    /// effect, and resolve the deferred contender as Superseded rather
    /// than leaving the owner key locked forever.
    ProbeDeliveryTimeout {
        contender: ConnId,
        incumbent: ConnId,
        nonce: u64,
    },
    /// Incumbent lost: the winner's driver purges the loser and claims
    /// the owner key atomically under one lock hold — delivered as a
    /// driver message, not two separate actions, so no third Hello can
    /// register the freed key in between.
    ContenderWon {
        key: OwnerKey,
        incumbent: ConnId,
        contender: ConnId,
    },
    /// A third connection during arbitration or a pending winner claim:
    /// reject it (serialized per key).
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
    /// AwaitingClaim backstop: the winner's closed()/ClaimFinished was
    /// lost and the reservation outlived its owner (a full arbiter
    /// mailbox during cleanup must not lock the owner key until
    /// restart). ROUTING IS LOG-ONLY by design: the contender may be a
    /// LIVE registered winner whose ClaimFinished was lost — messaging
    /// it Superseded would evict a legitimate holder. The registry is
    /// the source of truth for key ownership, so releasing the
    /// reservation is fail-safe in every scenario (dead winner before
    /// or after the claim, live winner, lost tell).
    ClaimBackstop { key: OwnerKey, contender: ConnId },
}

/// Arbitration phase: the phase was encoded in independent
/// Options (probe_started_at, deadline) plus the awaiting_claim bool,
/// with resolution logic reading those combinations in several paths.
/// One enum makes invalid combinations unrepresentable. The Pong
/// arrival record lives only in AwaitingPong — the one phase where a
/// recorded arrival can be valid proof.
#[derive(Clone, Copy, Debug)]
enum Phase {
    /// Probe emitted; the write has not started. Bounded by
    /// created_at + liveness_timeout (the queue bound).
    Queued,
    /// Write started; ProbeSent not yet processed. Records NO
    /// arrivals: no Pong can be valid before the write COMPLETED, so
    /// there is nothing to record yet (arrivals that raced ahead are
    /// re-checked against `sent_at` at resolution via the shared
    /// read-time record). Backstop: expires at created_at + 2×liveness
    /// with the fail-safe ProbeDeliveryTimeout action (a lost closed()
    /// must not lock the key until restart).
    Sending,
    /// Probe write COMPLETED at `sent_at`; the response deadline is
    /// armed and `sent_at` is the postdating anchor — a valid Pong
    /// must arrive at or after the confirmed transmission, not merely
    /// after the write start.
    AwaitingPong {
        sent_at: Instant,
        deadline: Instant,
        /// reader-recorded arrival for THIS probe only; always
        /// >= sent_at (arrivals predating it are not recorded).
        pong_arrival: Option<Instant>,
    },
    /// ContenderWon was emitted; the owner key stays reserved until the
    /// winner claims it or dies. Tick/Pong/probe events are inert.
    /// Backstop: expires at created_at + 2×liveness with the log-only
    /// ClaimBackstop action (a lost closed()/ClaimFinished must not
    /// lock the key until restart; the registry stays the source of
    /// truth for ownership).
    AwaitingClaim,
}

struct Arbitration {
    incumbent: ConnId,
    contender: ConnId,
    /// Hello/arbitration creation bounds the time a probe may sit
    /// queued before its write starts.
    created_at: Instant,
    probe_nonce: u64,
    phase: Phase,
}

pub struct Arbitrator {
    liveness_timeout: Duration,
    next_nonce: u64,
    /// Read-time Pong arrival record, written synchronously by the
    /// readers and reconciled here before a tick expires a probe — a
    /// timely Pong whose mailbox tell is still in flight (cross-thread
    /// enqueue after the drain, or a blocked sender on a full mailbox)
    /// must not lose to the tick. Empty unless constructed with
    /// [`Arbitrator::with_arrivals`].
    arrivals: PongArrivals,
    in_progress: HashMap<OwnerKey, Arbitration>,
    /// O(1) lookup from an active probe to its owner key. Entries
    /// are inserted with `in_progress` and removed by `remove_arbitration`,
    /// so this index is bounded by the active arbitrations themselves.
    active_probes: HashMap<(ConnId, u64), OwnerKey>,
    /// last probe emission per owner key — the cooldown bound.
    last_probe: HashMap<OwnerKey, Instant>,
}

impl Arbitrator {
    /// Test constructor with an empty arrival record; production
    /// wiring uses [`Arbitrator::with_arrivals`].
    #[cfg(test)]
    pub fn new(cfg: &Config) -> Self {
        Self::with_arrivals(cfg, PongArrivals::new())
    }

    /// Construct with the shared read-time arrival record (production
    /// wiring; tests use [`Arbitrator::new`] unless they exercise the
    /// reconciliation).
    pub fn with_arrivals(cfg: &Config, arrivals: PongArrivals) -> Self {
        Self {
            liveness_timeout: cfg.liveness_timeout,
            next_nonce: 1,
            arrivals,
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

    /// is an arbitration in progress for this owner key? Used by
    /// the server's generation-entry pruning to avoid pruning mid-
    /// arbitration, and as the registration barrier: registration is
    /// allowed exactly when no arbitration is in progress (false during
    /// probing AND between ContenderWon and the winner's claim
    /// finishing, closing the cleanup/registration window). ONE query —
    /// the inverse is derived at the call sites, not maintained as a
    /// second API.
    pub fn in_progress(&self, key: &OwnerKey) -> bool {
        self.in_progress.contains_key(key)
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
    /// outlive the arbitration. Callers check membership first.
    fn remove_arbitration(&mut self, key: &OwnerKey) -> Arbitration {
        let arb = self
            .in_progress
            .remove(key)
            .expect("caller checked arbitration membership");
        self.active_probes.remove(&(arb.incumbent, arb.probe_nonce));
        arb
    }

    /// Dispatch one Ask event — the arms that can emit actions. The
    /// per-event `on_*` methods below carry the logic, as the control
    /// machines already do.
    /// Dispatch one Ask event. `handled_at` is the actor's handling
    /// time — captured when the mailbox request is processed, not when
    /// it was enqueued. Only `ProbeSending` consumes it (write-start
    /// anchor and queue-deadline check); the other variants carry
    /// their own event-time stamps.
    pub fn handle_ask(&mut self, ask: AskEvent, handled_at: Instant) -> Vec<ArbAction> {
        match ask {
            AskEvent::DuplicateHello {
                key,
                incumbent,
                contender,
                hello_seq,
                now,
            } => self.on_duplicate_hello(key, incumbent, contender, hello_seq, now),
            AskEvent::Pong {
                key,
                conn,
                nonce,
                now,
            } => self.on_pong(key, conn, nonce, now),
            AskEvent::ProbeSending { key, conn, nonce } => {
                self.on_probe_sending(key, conn, nonce, handled_at)
            }
            AskEvent::Closed { key, conn } => self.on_closed(key, conn),
        }
    }

    /// Dispatch one Tell event — action-less BY CONSTRUCTION: the
    /// handler returns (), so a future action-emitting Tell arm does
    /// not compile. The contract is enforced in the type, not in a
    /// comment.
    pub fn handle_tell(&mut self, tell: TellEvent) {
        match tell {
            TellEvent::PongArrived { conn, nonce, at } => self.on_pong_arrived(conn, nonce, at),
            TellEvent::ProbeSent {
                key,
                conn,
                nonce,
                now,
            } => self.on_probe_sent(key, conn, nonce, now),
            TellEvent::ClaimFinished { key, conn } => self.on_claim_finished(key, conn),
        }
    }

    /// The arbitration clock tick — deadline expiry emits actions.
    pub fn handle_tick(&mut self, now: Instant) -> Vec<ArbAction> {
        self.on_tick(now)
    }

    fn on_duplicate_hello(
        &mut self,
        key: OwnerKey,
        incumbent: ConnId,
        contender: ConnId,
        hello_seq: u32,
        now: Instant,
    ) -> Vec<ArbAction> {
        if self.in_progress.contains_key(&key) {
            // Serialized per key: one contender at a time.
            return vec![ArbAction::RejectThird {
                contender,
                seq: hello_seq,
                code: ErrorCode::OwnerConflict,
                detail: "arbitration already in progress for this owner".into(),
            }];
        }
        // per-owner-key probe cooldown. Without it,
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
                // queue (1×) + bounded write (1×) + fresh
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

    fn on_pong(&mut self, key: OwnerKey, conn: ConnId, nonce: u64, now: Instant) -> Vec<ArbAction> {
        let Some(arb) = self.in_progress.get(&key) else {
            return vec![];
        };
        if conn != arb.incumbent || nonce != arb.probe_nonce {
            return vec![];
        }
        // a Pong cannot resolve an arbitration before the
        // probe was actually written and its deadline armed —
        // only the AwaitingPong phase carries both.
        let Phase::AwaitingPong {
            sent_at,
            deadline,
            pong_arrival,
        } = arb.phase
        else {
            return vec![];
        };
        // prefer the reader's arrival record over the later
        // driver-processing timestamp. `now` remains a fallback for
        // direct/synthetic events without a reader record.
        let arrived_at = pong_arrival.unwrap_or(now);
        if arrived_at < sent_at {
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
            // reserved until the winner's claim finishes.
            self.contender_won(&key)
        }
    }

    /// record only an arrival for an ACTIVE,
    /// already-transmitting probe. The index makes this an O(1)
    /// lookup; unmatched and pre-transmission Pongs are ignored.
    /// Keep the EARLIEST valid arrival: a duplicate nonce spray must
    /// not overwrite timely proof with a later, losing timestamp.
    fn on_pong_arrived(&mut self, conn: ConnId, nonce: u64, at: Instant) {
        let Some(key) = self.active_probes.get(&(conn, nonce)).cloned() else {
            return;
        };
        let Some(arb) = self.in_progress.get_mut(&key) else {
            return;
        };
        // Record only in AwaitingPong and only when the arrival
        // postdates the CONFIRMED transmission (sent_at): a Pong that
        // arrived while the probe was still being written is not
        // liveness proof. The shared read-time entry is consumed only
        // when this mailbox record actually took over — otherwise it
        // stays for the tick reconcile, which re-checks it against
        // sent_at.
        if let Phase::AwaitingPong {
            sent_at,
            pong_arrival,
            ..
        } = &mut arb.phase
        {
            if at >= *sent_at {
                *pong_arrival = Some(pong_arrival.map_or(at, |first| first.min(at)));
                self.arrivals.remove(conn, nonce);
            }
        }
    }

    fn on_probe_sending(
        &mut self,
        key: OwnerKey,
        conn: ConnId,
        nonce: u64,
        now: Instant,
    ) -> Vec<ArbAction> {
        let Some(arb) = self.in_progress.get(&key) else {
            return vec![];
        };
        if arb.incumbent != conn || arb.probe_nonce != nonce || !matches!(arb.phase, Phase::Queued)
        {
            return vec![];
        }
        // enforce the queue bound at the transmission event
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
            arb.phase = Phase::Sending;
        }
        vec![]
    }

    fn on_probe_sent(&mut self, key: OwnerKey, conn: ConnId, nonce: u64, now: Instant) {
        let timeout = self.liveness_timeout;
        if let Some(arb) = self.in_progress.get_mut(&key) {
            if arb.incumbent == conn && arb.probe_nonce == nonce {
                // Arm only from Sending; a duplicate ProbeSent in
                // AwaitingPong is INERT — repeated/stale feedback must
                // not extend the established response window.
                if matches!(arb.phase, Phase::Sending) {
                    // Re-anchor at the CONFIRMED write completion:
                    // `now` is stamped by the driver immediately after
                    // the write future resolved. Anything that arrived
                    // while the write was in flight predates it and is
                    // not proof — the Sending phase recorded none.
                    arb.phase = Phase::AwaitingPong {
                        sent_at: now,
                        deadline: now + timeout,
                        pong_arrival: None,
                    };
                }
            }
        }
    }

    fn on_closed(&mut self, key: OwnerKey, conn: ConnId) -> Vec<ArbAction> {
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

    fn on_claim_finished(&mut self, key: OwnerKey, conn: ConnId) {
        let Some(arb) = self.in_progress.get(&key) else {
            return;
        };
        if matches!(arb.phase, Phase::AwaitingClaim) && arb.contender == conn {
            self.remove_arbitration(&key);
        }
    }

    fn on_tick(&mut self, now: Instant) -> Vec<ArbAction> {
        // cooldown records past their window no longer bind.
        // Pong arrival state needs no global retention pass:
        // it is stored on, and removed with, each active arbitration.
        self.last_probe
            .retain(|_, ts| now.saturating_duration_since(*ts) < self.liveness_timeout);
        // bounded growth of the shared read-time arrival record.
        self.arrivals.prune(now, arrival_ttl(self.liveness_timeout));
        let timeout = self.liveness_timeout;
        let expired: Vec<OwnerKey> = self
            .in_progress
            .iter()
            .filter(|(_, a)| match a.phase {
                // Backstop: a lost closed()/ClaimFinished must not lock
                // the owner key until restart. HONEST BOUND: any finite
                // backstop can fire early on a slow-but-healthy flow —
                // the normal remote ContenderWon claim path (arb_rx →
                // deliver_arb → registry.claim → tell) carries NO
                // timeout of its own, and once the contender is
                // Deferred no carried pre-auth deadline bounds it
                // either. Early firing is fail-safe (the claim guard
                // prevents dual ownership; the registry stays the
                // source of truth; a displaced winner fails closed with
                // KeyClaimedElsewhere and re-arbitrates) but costs
                // availability: a slow healthy claim can be displaced.
                // Bounding that remote path belongs to the claim-path
                // restructuring follow-up, not to this backstop.
                Phase::AwaitingClaim => now > a.created_at + timeout * 2,
                Phase::AwaitingPong { deadline, .. } => now > deadline,
                // a probe that never started writing gets a
                // bounded, fail-safe contender rejection.
                Phase::Queued => now > a.created_at + timeout,
                // Backstop for a lost closed()/ProbeSent tell. Same
                // honest bound as AwaitingClaim above: the write stall
                // timeout bounds the write itself, but reply scheduling
                // and the ProbeSent delivery sit outside it, so a slow
                // healthy flow can trip this early — fail-safe
                // (ProbeAborted + Superseded), availability cost only.
                Phase::Sending => now > a.created_at + timeout * 2,
            })
            .map(|(k, _)| k.clone())
            .collect();
        let mut actions = Vec::new();
        for key in expired {
            let Some(arb) = self.in_progress.get(&key) else {
                continue;
            };
            let phase = arb.phase; // Phase is Copy; ends the map borrow
            match phase {
                Phase::Queued | Phase::Sending => {
                    // The probe never completed within its bound:
                    // incumbent keeps the key, contender rejected
                    // (fail-safe). Sending reuses the Queued action
                    // shape — ProbeAborted retracts the probe's
                    // liveness effect and Superseded resolves the
                    // deferred contender wait; both are no-ops for a
                    // dead incumbent.
                    let arb = self.remove_arbitration(&key);
                    actions.push(ArbAction::ProbeDeliveryTimeout {
                        contender: arb.contender,
                        incumbent: arb.incumbent,
                        nonce: arb.probe_nonce,
                    });
                }
                Phase::AwaitingClaim => {
                    // Backstop for a lost closed()/ClaimFinished — see
                    // the action's doc: log-only routing, reservation
                    // released, the registry stays the source of truth
                    // for key ownership.
                    let arb = self.remove_arbitration(&key);
                    actions.push(ArbAction::ClaimBackstop {
                        key: key.clone(),
                        contender: arb.contender,
                    });
                }
                Phase::AwaitingPong {
                    sent_at,
                    deadline,
                    pong_arrival,
                } => {
                    // a Pong that ARRIVED after the confirmed transmission
                    // and before the deadline wins even when driver
                    // processing lags past it (cross-driver tick race).
                    let timely_pong = match pong_arrival {
                        Some(at) => at >= sent_at && at <= deadline,
                        None => false,
                    };
                    // Reconcile the shared read-time record: a timely Pong
                    // whose mailbox tell is still in flight (enqueued after
                    // the drain on another worker, or blocked on a full
                    // mailbox) must not lose to this tick. Same guards as the
                    // mailbox record — postdating the confirmed transmission,
                    // within the deadline.
                    let timely_pong = timely_pong
                        || self
                            .arrivals
                            .get(arb.incumbent, arb.probe_nonce)
                            .is_some_and(|at| at >= sent_at && at <= deadline);
                    if timely_pong {
                        let arb = self.remove_arbitration(&key);
                        actions.push(ArbAction::SupersedeContender {
                            contender: arb.contender,
                        });
                    } else {
                        actions.extend(self.contender_won(&key));
                    }
                }
            }
        }
        actions
    }
}

#[cfg(test)]
mod tests;
