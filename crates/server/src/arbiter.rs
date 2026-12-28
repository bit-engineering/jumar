//! #177 step 1: the arbiter actor — single owner of the `Arbitrator`.
//!
//! Design decisions (issue #177, comments D1–D4):
//!
//! - **One global actor task per server** solely owns the `Arbitrator`;
//!   all events flow through **one bounded mpsc mailbox** with
//!   backpressure (`send().await`, never `try_send` — `Closed` and
//!   `PongArrived` must not be droppable).
//! - The actor **never takes `conns`/`routes` locks**: it returns actions
//!   as data and callers execute them. This inverts today's lock order
//!   and removes the deadlock class by construction; race classes
//!   (#110, #132, #163, #186) disappear because events are processed
//!   sequentially, one at a time.
//! - **Steps 1–3 (done):** a thin async façade mirrors today's
//!   `Mutex<Arbitrator>::lock().await.handle(event)` signature, so call
//!   sites changed mechanically only; action-less arms (`PongArrived`,
//!   `ProbeSent`, `ClaimFinished`) moved to fire-and-forget `tell`.
//!   Events whose arm can emit actions (`DuplicateHello`, `Pong`,
//!   `Closed`, `ProbeSending`, `Tick`) keep the round-trip `handle`.
//! - **Step 4 (planned):** the actor takes over the arbitration clock
//!   (D3: `select!` over mailbox + interval, no `Tick` event), the
//!   façade and the last round-trips go away, and action routing to
//!   other connections moves to per-connection command mailboxes (D2) —
//!   which needs an actor-owned connection registry (open design point,
//!   issue #177).

use jumar_common::control::arbitration::{ArbAction, ArbEvent, Arbitrator, OwnerKey};
use jumar_common::control::machine;
use tokio::sync::{mpsc, oneshot};

/// Bounded mailbox capacity (D1). Arbitration events are low-rate (one
/// per control-connection lifecycle event, plus per-Pong arrivals); the
/// bound exists so a bug cannot grow the queue without limit — senders
/// feel backpressure, events are never dropped.
const MAILBOX_CAP: usize = 256;

enum ArbRequest {
    Event {
        event: ArbEvent,
        reply: oneshot::Sender<Vec<ArbAction>>,
    },
    /// Fire-and-forget event (#177 step 2): the sender stamps any
    /// timestamps at event creation and needs no reply. Mailbox FIFO
    /// still orders it against later round-trip events from the same
    /// causal chain (see `tell`).
    Tell(ArbEvent),
    RegistrationAllowed {
        key: OwnerKey,
        reply: oneshot::Sender<bool>,
    },
    InProgress {
        key: OwnerKey,
        reply: oneshot::Sender<bool>,
    },
}

/// Cloneable handle to the arbiter actor (#177 step 1 façade).
#[derive(Clone)]
pub struct Arbiter {
    tx: mpsc::Sender<ArbRequest>,
}

impl Arbiter {
    /// Spawn the actor task owning a fresh `Arbitrator` built from `cfg`.
    pub fn spawn(cfg: &machine::Config) -> Self {
        let (tx, rx) = mpsc::channel(MAILBOX_CAP);
        tokio::spawn(actor(Arbitrator::new(cfg), rx));
        Self { tx }
    }

    /// Façade for `Mutex<Arbitrator>::lock().await.handle(event)`
    /// (#177 step 1). Returns no actions when the actor is gone (server
    /// shutdown) — no side effects during teardown.
    pub async fn handle(&self, event: ArbEvent) -> Vec<ArbAction> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(ArbRequest::Event {
                event,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return vec![];
        }
        reply_rx.await.unwrap_or_default()
    }

    /// Fire-and-forget event send (#177 step 2, reader-path
    /// `PongArrived`): awaits mailbox capacity only (backpressure, D1),
    /// never the actor's processing — no round-trip on the read path.
    ///
    /// Ordering guarantee: the send completes (event enqueue) before the
    /// caller's next causal step, so a later round-trip `handle` from the
    /// same chain (e.g. the driver-processed `Pong`) is processed by the
    /// actor AFTER this event — the #163/#180 arrival record is in place
    /// before any resolution that depends on it. Events whose arm can
    /// emit actions for the sender must NOT use `tell`.
    pub async fn tell(&self, event: ArbEvent) {
        let _ = self.tx.send(ArbRequest::Tell(event)).await;
    }

    /// Façade for `Arbitrator::registration_allowed`. Fails closed (false)
    /// when the actor is gone: no new registration during shutdown.
    pub async fn registration_allowed(&self, key: &OwnerKey) -> bool {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(ArbRequest::RegistrationAllowed {
                key: key.clone(),
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return false;
        }
        reply_rx.await.unwrap_or(false)
    }

    /// Façade for `Arbitrator::in_progress`. Fails closed (true) when the
    /// actor is gone: generation pruning is skipped rather than pruning a
    /// key an arbitration might still reference.
    pub async fn in_progress(&self, key: &OwnerKey) -> bool {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(ArbRequest::InProgress {
                key: key.clone(),
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return true;
        }
        reply_rx.await.unwrap_or(true)
    }
}

/// The actor loop: sole owner of the `Arbitrator`. Processing is
/// synchronous and O(1) per request — no awaits, no I/O, no other locks —
/// so a stalled mailbox cannot cascade into the connection tasks (D1).
async fn actor(mut arbitrator: Arbitrator, mut rx: mpsc::Receiver<ArbRequest>) {
    while let Some(req) = rx.recv().await {
        match req {
            ArbRequest::Event { event, reply } => {
                let _ = reply.send(arbitrator.handle(event));
            }
            ArbRequest::Tell(event) => {
                let _ = arbitrator.handle(event);
            }
            ArbRequest::RegistrationAllowed { key, reply } => {
                let _ = reply.send(arbitrator.registration_allowed(&key));
            }
            ArbRequest::InProgress { key, reply } => {
                let _ = reply.send(arbitrator.in_progress(&key));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn key(label: &str) -> OwnerKey {
        OwnerKey {
            principal: "p1".into(),
            client_id: label.into(),
        }
    }

    #[tokio::test]
    async fn duplicate_hello_roundtrip_emits_probe_and_wait_hint() {
        let arbiter = Arbiter::spawn(&machine::Config::default());
        let actions = arbiter
            .handle(ArbEvent::DuplicateHello {
                key: key("a"),
                incumbent: 1,
                contender: 2,
                hello_seq: 7,
                now: Instant::now(),
            })
            .await;
        assert_eq!(actions.len(), 2);
        assert!(matches!(actions[0], ArbAction::Probe { incumbent: 1, .. }));
        assert!(matches!(
            actions[1],
            ArbAction::WaitHint {
                contender: 2,
                seq: 7,
                ..
            }
        ));
        assert!(arbiter.in_progress(&key("a")).await);
        assert!(!arbiter.registration_allowed(&key("a")).await);
    }

    #[tokio::test]
    async fn contender_death_aborts_and_releases_the_key() {
        let arbiter = Arbiter::spawn(&machine::Config::default());
        let _ = arbiter
            .handle(ArbEvent::DuplicateHello {
                key: key("a"),
                incumbent: 1,
                contender: 2,
                hello_seq: 1,
                now: Instant::now(),
            })
            .await;
        let actions = arbiter
            .handle(ArbEvent::Closed {
                key: key("a"),
                conn: 2,
            })
            .await;
        assert!(matches!(
            actions.as_slice(),
            [ArbAction::Aborted { incumbent: 1, .. }]
        ));
        assert!(!arbiter.in_progress(&key("a")).await);
        assert!(arbiter.registration_allowed(&key("a")).await);
    }

    #[tokio::test]
    async fn unknown_key_queries_return_defaults() {
        let arbiter = Arbiter::spawn(&machine::Config::default());
        assert!(!arbiter.in_progress(&key("nope")).await);
        assert!(arbiter.registration_allowed(&key("nope")).await);
        let actions = arbiter
            .handle(ArbEvent::Closed {
                key: key("nope"),
                conn: 9,
            })
            .await;
        assert!(actions.is_empty());
    }

    /// #163/#180 through the actor (step 2 invariant): a Pong that
    /// ARRIVED before the deadline wins even when the driver-processed
    /// Pong event is handled long after it — the fire-and-forget `tell`
    /// record is processed first (mailbox FIFO across the causal chain:
    /// reader's tell send completes before the frame reaches the driver,
    /// whose Pong send happens later).
    #[tokio::test]
    async fn tell_arrival_record_beats_late_processed_pong() {
        let cfg = machine::Config {
            liveness_timeout: Duration::from_secs(15),
            ..machine::Config::default()
        };
        let arbiter = Arbiter::spawn(&cfg);
        let t0 = Instant::now();
        let k = key("a");
        let actions = arbiter
            .handle(ArbEvent::DuplicateHello {
                key: k.clone(),
                incumbent: 1,
                contender: 2,
                hello_seq: 1,
                now: t0,
            })
            .await;
        let nonce = match actions[0] {
            ArbAction::Probe { nonce, .. } => nonce,
            ref a => panic!("expected Probe, got {a:?}"),
        };
        // Probe write starts at t0+1s; response deadline = start + 15s.
        let _ = arbiter
            .handle(ArbEvent::ProbeSending {
                key: k.clone(),
                conn: 1,
                nonce,
                now: t0 + Duration::from_secs(1),
            })
            .await;
        let _ = arbiter
            .handle(ArbEvent::ProbeSent {
                key: k.clone(),
                conn: 1,
                nonce,
                now: t0 + Duration::from_secs(1),
            })
            .await;
        // The Pong ARRIVED at t0+2s (before the t0+16s deadline) —
        // recorded fire-and-forget, as the reader does at read time.
        arbiter
            .tell(ArbEvent::PongArrived {
                conn: 1,
                nonce,
                at: t0 + Duration::from_secs(2),
            })
            .await;
        // The driver-processed Pong is handled at t0+100s — far past the
        // deadline. The arrival record must still win.
        let actions = arbiter
            .handle(ArbEvent::Pong {
                key: k.clone(),
                conn: 1,
                nonce,
                now: t0 + Duration::from_secs(100),
            })
            .await;
        assert!(
            matches!(
                actions.as_slice(),
                [ArbAction::SupersedeContender { contender: 2 }]
            ),
            "timely arrival must supersede despite late processing, got {actions:?}"
        );
        assert!(!arbiter.in_progress(&k).await);
    }

    /// D1 invariant: many concurrent senders are serialized by the single
    /// actor — every round-trip completes and each key's state transitions
    /// are atomic (no lost or duplicated events).
    #[tokio::test]
    async fn concurrent_senders_are_serialized() {
        let arbiter = Arbiter::spawn(&machine::Config::default());
        let mut handles = Vec::new();
        for i in 0..64u64 {
            let a = arbiter.clone();
            handles.push(tokio::spawn(async move {
                let k = key(&format!("c{i}"));
                let actions = a
                    .handle(ArbEvent::DuplicateHello {
                        key: k.clone(),
                        incumbent: 1000 + i,
                        contender: 2000 + i,
                        hello_seq: 1,
                        now: Instant::now(),
                    })
                    .await;
                assert_eq!(actions.len(), 2, "probe + wait hint for key {k:?}");
                assert!(a.in_progress(&k).await);
                let actions = a
                    .handle(ArbEvent::Closed {
                        key: k.clone(),
                        conn: 2000 + i,
                    })
                    .await;
                assert_eq!(actions.len(), 1, "abort for key {k:?}");
                assert!(!a.in_progress(&k).await);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    }
}
