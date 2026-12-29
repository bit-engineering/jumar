//! #177: the arbiter actor — single owner of the `Arbitrator` and of the
//! arbitration routing registry.
//!
//! Design decisions (issue #177, comments D1–D5):
//!
//! - **One global actor task per server** solely owns the `Arbitrator`;
//!   all events flow through **one bounded mpsc mailbox** with
//!   backpressure (`send().await`, never `try_send` — `Closed` and
//!   `PongArrived` must not be droppable).
//! - The actor **never takes `conns`/`routes`/`drivers` locks**: state
//!   transitions happen synchronously inside the actor; side effects are
//!   executed afterwards by the connection tasks. Race classes (#110,
//!   #132, #163, #186) disappear because events are processed
//!   sequentially, one at a time.
//! - **Action routing (D2/D5):** the actor maps every `ArbAction` to
//!   `(target ConnId, ArbMsg)` parts with ONE mapping function.
//!   Caller-targeted parts return via the oneshot reply of `handle`;
//!   remote parts are sent directly into the target's arbitration
//!   channel through the **actor-owned registry** (connections register
//!   via `RegisterConn` mailbox events — no locks on the routing path).
//! - **Send-failure = demonstrable death (D5):** a connection leaves
//!   `conns` only via teardown or purge, and both make its driver exit
//!   → its arbitration channel closes. A failed registry send on a
//!   `Probe`/`ContenderWon` therefore means the target is dead, and the
//!   actor resolves internally — the #110 race-1 `conns` revalidation
//!   is redundant by construction.
//! - **The actor owns the arbitration clock (D3):** `select!` over the
//!   mailbox and a 500 ms interval (matching the per-driver machine
//!   tick); `MissedTickBehavior::Skip`. Ticks no longer stop when all
//!   drivers are flooded, and cannot queue behind an event backlog.
//! - Registry channels stay **unbounded** (D5 refinement): the #105/#163
//!   comments document that a blocked cross-driver send can deadlock
//!   two flooded drivers; the #163 probe cooldown bounds the rate
//!   (≤1 probe per owner key per liveness timeout).

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use jumar_common::control::arbitration::{
    ArbAction, ArbEvent, Arbitrator, AskEvent, ConnId, OwnerKey, TellEvent,
};
use jumar_common::control::machine;
use jumar_common::logging::{info, sanitize_log_field, warn};
use tokio::sync::{mpsc, oneshot};

use crate::state::ArbMsg;

/// Bounded mailbox capacity (D1). Arbitration events are low-rate (one
/// per control-connection lifecycle event, plus per-Pong arrivals); the
/// bound exists so a bug cannot grow the queue without limit — senders
/// feel backpressure, events are never dropped.
const MAILBOX_CAP: usize = 256;

/// Arbitration clock interval (D3). Matches the per-driver machine tick
/// (500 ms in `drive_control_v4`), so deadline-enforcement granularity
/// is unchanged; unlike driver-sent ticks, this clock keeps running
/// when every driver is flooded.
const TICK_INTERVAL: Duration = Duration::from_millis(500);

enum ArbRequest {
    /// Round-trip event (arms that can emit actions). The reply carries
    /// the caller-targeted action parts, pre-mapped to `ArbMsg` by
    /// the same mapping used for registry sends (D5 refinement 2).
    Event {
        event: ArbEvent,
        caller: ConnId,
        reply: oneshot::Sender<Vec<ArbMsg>>,
    },
    /// Fire-and-forget event (action-less arms: `PongArrived`,
    /// `ProbeSent`, `ClaimFinished`). Awaits mailbox capacity only.
    Tell(ArbEvent),
    /// Registry management (D5): the actor owns the ConnId → channel
    /// map, so routing never takes a lock.
    RegisterConn {
        conn_id: ConnId,
        tx: mpsc::UnboundedSender<ArbMsg>,
    },
    DeregisterConn {
        conn_id: ConnId,
    },
    RegistrationAllowed {
        key: OwnerKey,
        reply: oneshot::Sender<bool>,
    },
    InProgress {
        key: OwnerKey,
        reply: oneshot::Sender<bool>,
    },
}

/// Cloneable handle to the arbiter actor.
#[derive(Clone)]
pub struct Arbiter {
    tx: mpsc::Sender<ArbRequest>,
}

impl Arbiter {
    /// Spawn the actor task owning a fresh `Arbitrator` built from `cfg`.
    pub fn spawn(cfg: &machine::Config) -> Self {
        let (tx, rx) = mpsc::channel(MAILBOX_CAP);
        // #225: supervise — a dead arbiter currently answers every
        // registration_allowed with false (misleading "arbitration or
        // claim already in progress"); exit loudly so the operator's
        // supervisor restarts the server.
        jumar_common::startup::supervise(
            "arbiter",
            tokio::spawn(actor(Arbitrator::new(cfg), rx)),
            jumar_common::startup::SupervisePolicy::ExitProcess,
        );
        Self { tx }
    }

    /// Round-trip event send: returns the caller-targeted action parts
    /// as `ArbMsg`s (process them like arbitration-channel messages).
    /// #243: takes `AskEvent` only — action-emitting arms need the reply.
    /// Remote parts are already routed by the actor. Returns no messages
    /// when the actor is gone (server shutdown).
    pub async fn handle(&self, event: AskEvent, caller: ConnId) -> Vec<ArbMsg> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(ArbRequest::Event {
                event: event.into(),
                caller,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return vec![];
        }
        reply_rx.await.unwrap_or_default()
    }

    /// Fire-and-forget event send: awaits mailbox capacity only
    /// (backpressure, D1), never the actor's processing.
    ///
    /// Ordering guarantee: the send completes (event enqueue) before the
    /// caller's next causal step, so a later round-trip `handle` from
    /// the same chain is processed AFTER this event — e.g. the #163/#180
    /// arrival record is in place before any resolution depending on it.
    ///
    /// #243: takes `TellEvent` only — events whose arm can emit actions
    /// are unrepresentable here (they need `handle`'s reply channel).
    pub async fn tell(&self, event: TellEvent) {
        let _ = self.tx.send(ArbRequest::Tell(event.into())).await;
    }

    /// #235: cleanup notification for a dead connection. Round-trip like
    /// `handle` (so a subsequent in_progress check observes the processed
    /// event), but the caller is dead and has NO reply channel: any
    /// caller-targeted messages are discarded by contract instead of
    /// being routed into a tearing-down driver (the old cleanup loop fed
    /// them to driver.on_arb_msg — a re-entrancy hazard that could
    /// mutate registration state during teardown). Remote actions
    /// (Aborted/ContenderWon to other connections) are still routed by
    /// the actor.
    pub async fn closed(&self, key: OwnerKey, conn: ConnId) {
        let msgs = self.handle(AskEvent::Closed { key, conn }, conn).await;
        debug_assert!(
            msgs.is_empty(),
            "ArbEvent::Closed must not produce caller-targeted messages"
        );
    }

    /// Register a connection's arbitration channel with the actor (D5).
    /// Called at driver start, before the driver can become an
    /// arbitration target: mailbox FIFO orders this before any later
    /// event that names this ConnId (Hello-accept → conns → another
    /// driver's DuplicateHello all happen after this send completes).
    pub async fn register_conn(&self, conn_id: ConnId, tx: mpsc::UnboundedSender<ArbMsg>) {
        let _ = self.tx.send(ArbRequest::RegisterConn { conn_id, tx }).await;
    }

    /// Deregister at driver exit. Until the actor processes this, sends
    /// to the closed channel fail and are treated as demonstrable death
    /// — correct, because the driver is already gone.
    pub async fn deregister_conn(&self, conn_id: ConnId) {
        let _ = self.tx.send(ArbRequest::DeregisterConn { conn_id }).await;
    }

    /// Query: may this owner key register? Fails closed (false) when the
    /// actor is gone: no new registration during shutdown.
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

    /// Query: is an arbitration/claim in progress for this key? Fails
    /// closed (true) when the actor is gone: generation pruning is
    /// skipped rather than pruning a key an arbitration might reference.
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

/// The actor loop: sole owner of the `Arbitrator` and the routing
/// registry. All processing is synchronous — no awaits, no I/O, no
/// locks — so a stalled mailbox cannot cascade into connection tasks.
async fn actor(mut arbitrator: Arbitrator, mut rx: mpsc::Receiver<ArbRequest>) {
    let mut registry: HashMap<ConnId, mpsc::UnboundedSender<ArbMsg>> = HashMap::new();
    let mut queue: VecDeque<ArbAction> = VecDeque::new();
    let mut tick = tokio::time::interval(TICK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        // Drain routing work generated by the previous iteration first,
        // so actions are never reordered behind newer events.
        while let Some(action) = queue.pop_front() {
            route_action(
                &mut arbitrator,
                &registry,
                action,
                None,
                &mut Vec::new(),
                &mut queue,
            );
        }
        tokio::select! {
            maybe = rx.recv() => {
                let Some(req) = maybe else { break };
                match req {
                    ArbRequest::Event { event, caller, reply } => {
                        queue.extend(arbitrator.handle(event));
                        let mut reply_msgs = Vec::new();
                        while let Some(action) = queue.pop_front() {
                            route_action(
                                &mut arbitrator,
                                &registry,
                                action,
                                Some(caller),
                                &mut reply_msgs,
                                &mut queue,
                            );
                        }
                        let _ = reply.send(reply_msgs);
                    }
                    ArbRequest::Tell(event) => {
                        queue.extend(arbitrator.handle(event));
                    }
                    ArbRequest::RegisterConn { conn_id, tx } => {
                        registry.insert(conn_id, tx);
                    }
                    ArbRequest::DeregisterConn { conn_id } => {
                        registry.remove(&conn_id);
                    }
                    ArbRequest::RegistrationAllowed { key, reply } => {
                        let _ = reply.send(arbitrator.registration_allowed(&key));
                    }
                    ArbRequest::InProgress { key, reply } => {
                        let _ = reply.send(arbitrator.in_progress(&key));
                    }
                }
            }
            _ = tick.tick() => {
                queue.extend(arbitrator.handle(ArbEvent::Tick {
                    now: Instant::now(),
                }));
            }
        }
    }
}

/// Deliver one message part to its target: caller-targeted parts go to
/// the reply, remote parts into the target's arbitration channel.
/// Returns false when the target is unreachable (driver gone).
fn deliver(
    registry: &HashMap<ConnId, mpsc::UnboundedSender<ArbMsg>>,
    caller: Option<ConnId>,
    reply: &mut Vec<ArbMsg>,
    target: ConnId,
    msg: ArbMsg,
) -> bool {
    if Some(target) == caller {
        reply.push(msg);
        return true;
    }
    match registry.get(&target) {
        Some(tx) => tx.send(msg).is_ok(),
        None => false,
    }
}

/// Route one action's parts (D2/D5). Iterative: death resolutions
/// append follow-up actions to `queue` (no recursion), like the
/// pre-actor work queue did.
fn route_action(
    arbitrator: &mut Arbitrator,
    registry: &HashMap<ConnId, mpsc::UnboundedSender<ArbMsg>>,
    action: ArbAction,
    caller: Option<ConnId>,
    reply: &mut Vec<ArbMsg>,
    queue: &mut VecDeque<ArbAction>,
) {
    match action {
        ArbAction::Probe {
            key,
            incumbent,
            nonce,
        } => {
            let delivered = deliver(
                registry,
                caller,
                reply,
                incumbent,
                ArbMsg::Event(machine::ServerEvent::Probe { nonce }),
            );
            if !delivered {
                // #110 race 1, structural (D5): the incumbent's driver is
                // gone — teardown and purge both exit the driver and
                // close its channel, so send-failure IS the demonstrable
                // death the old conns revalidation probed for.
                queue.extend(arbitrator.handle(ArbEvent::Closed {
                    key,
                    conn: incumbent,
                }));
            }
        }
        ArbAction::WaitHint {
            contender,
            hint_secs,
            seq,
        } => {
            deliver(
                registry,
                caller,
                reply,
                contender,
                ArbMsg::Event(machine::ServerEvent::HelloDecision {
                    seq,
                    decision: machine::HelloDecision::Wait { hint_secs },
                }),
            );
        }
        ArbAction::SupersedeContender { contender } => {
            info!("arbiter: conn {contender} superseded — incumbent proved live");
            deliver(
                registry,
                caller,
                reply,
                contender,
                ArbMsg::Event(machine::ServerEvent::ArbitrationResolved {
                    outcome: machine::ArbitrationOutcome::Superseded,
                }),
            );
        }
        ArbAction::ProbeDeliveryTimeout {
            contender,
            incumbent,
            nonce,
        } => {
            warn!(
                "arbiter: probe delivery timed out — contender {contender} rejected, incumbent keeps the owner key (#181)"
            );
            deliver(
                registry,
                caller,
                reply,
                incumbent,
                ArbMsg::Event(machine::ServerEvent::ProbeAborted { nonce }),
            );
            deliver(
                registry,
                caller,
                reply,
                contender,
                ArbMsg::Event(machine::ServerEvent::ArbitrationResolved {
                    outcome: machine::ArbitrationOutcome::Superseded,
                }),
            );
        }
        ArbAction::ContenderWon {
            key,
            incumbent,
            contender,
        } => {
            info!("arbiter: incumbent {incumbent} lost — conn {contender} won");
            let delivered = deliver(
                registry,
                caller,
                reply,
                contender,
                ArbMsg::ArbitrationWon { incumbent },
            );
            if !delivered {
                // #186: a winner that cannot receive the claim must not
                // leave the owner key reserved forever.
                queue.extend(arbitrator.handle(ArbEvent::ClaimFinished {
                    key,
                    conn: contender,
                }));
            }
        }
        ArbAction::RejectThird {
            contender,
            seq,
            code,
            detail,
        } => {
            // #175: log the ACTUAL rejection reason (#163 reuses this
            // action for probe-cooldown rejections).
            warn!(
                "arbiter: conn {contender} Hello rejected ({code:?}): {}",
                sanitize_log_field(&detail, 256)
            );
            deliver(
                registry,
                caller,
                reply,
                contender,
                ArbMsg::Event(machine::ServerEvent::HelloDecision {
                    seq,
                    decision: machine::HelloDecision::Reject { code, detail },
                }),
            );
        }
        ArbAction::Aborted {
            key,
            incumbent,
            nonce,
        } => {
            info!(
                "arbiter: arbitration for {}/{} aborted — contender gone, incumbent keeps everything",
                key.principal,
                sanitize_log_field(&key.client_id, 128)
            );
            deliver(
                registry,
                caller,
                reply,
                incumbent,
                ArbMsg::Event(machine::ServerEvent::ProbeAborted { nonce }),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jumar_common::control::arbitration::{AskEvent, TellEvent};
    use std::time::Instant;

    fn key(label: &str) -> OwnerKey {
        OwnerKey {
            principal: "p1".into(),
            client_id: label.into(),
        }
    }

    /// A registered dummy connection; returns the receiving end so tests
    /// can assert what the actor routed to it.
    async fn register(arbiter: &Arbiter, conn_id: ConnId) -> mpsc::UnboundedReceiver<ArbMsg> {
        let (tx, rx) = mpsc::unbounded_channel();
        arbiter.register_conn(conn_id, tx).await;
        rx
    }

    #[tokio::test]
    async fn duplicate_hello_routes_probe_remote_and_wait_hint_to_caller() {
        let arbiter = Arbiter::spawn(&machine::Config::default());
        let mut incumbent_rx = register(&arbiter, 1).await;
        let _contender_rx = register(&arbiter, 2).await;

        let reply = arbiter
            .handle(
                AskEvent::DuplicateHello {
                    key: key("a"),
                    incumbent: 1,
                    contender: 2,
                    hello_seq: 7,
                    now: Instant::now(),
                },
                2,
            )
            .await;

        // Caller-targeted part: WaitHint comes back pre-mapped.
        assert_eq!(reply.len(), 1);
        assert!(matches!(
            reply[0],
            ArbMsg::Event(machine::ServerEvent::HelloDecision {
                seq: 7,
                decision: machine::HelloDecision::Wait { .. },
            })
        ));
        // Remote part: the Probe went straight to the incumbent's channel.
        let msg = incumbent_rx.try_recv().expect("probe routed to incumbent");
        assert!(matches!(
            msg,
            ArbMsg::Event(machine::ServerEvent::Probe { .. })
        ));
        assert!(arbiter.in_progress(&key("a")).await);
        assert!(!arbiter.registration_allowed(&key("a")).await);
    }

    #[tokio::test]
    async fn closed_routes_remote_abort_and_no_caller_reply() {
        // #235: the cleanup notification must not route anything back into
        // the dead driver (debug_assert in closed() pins the contract),
        // while remote routing still happens.
        let arbiter = Arbiter::spawn(&machine::Config::default());
        let mut incumbent_rx = register(&arbiter, 1).await;
        let _contender_rx = register(&arbiter, 2).await;

        let reply = arbiter
            .handle(
                AskEvent::DuplicateHello {
                    key: key("a"),
                    incumbent: 1,
                    contender: 2,
                    hello_seq: 7,
                    now: Instant::now(),
                },
                2,
            )
            .await;
        assert_eq!(reply.len(), 1); // WaitHint to the contender (caller)
        let probe = incumbent_rx.try_recv().expect("probe routed to incumbent");
        assert!(matches!(
            probe,
            ArbMsg::Event(machine::ServerEvent::Probe { .. })
        ));

        // The contender dies during cleanup: closed() round-trips (a later
        // in_progress check observes it) and returns no caller messages.
        arbiter.closed(key("a"), 2).await;
        let msg = incumbent_rx.try_recv().expect("abort routed to incumbent");
        assert!(matches!(
            msg,
            ArbMsg::Event(machine::ServerEvent::ProbeAborted { .. })
        ));
        assert!(!arbiter.in_progress(&key("a")).await);
    }

    #[tokio::test]
    async fn undeliverable_probe_is_demonstrable_death() {
        // D5 invariant: no registry entry for the incumbent (driver
        // gone) → the Probe send fails → the actor resolves internally
        // as Closed → the contender wins, all without any conns lock.
        let arbiter = Arbiter::spawn(&machine::Config::default());
        let _contender_rx = register(&arbiter, 2).await;

        let reply = arbiter
            .handle(
                AskEvent::DuplicateHello {
                    key: key("a"),
                    incumbent: 1,
                    contender: 2,
                    hello_seq: 1,
                    now: Instant::now(),
                },
                2,
            )
            .await;

        // Probe to conn 1 undeliverable → Closed → ContenderWon, whose
        // target (2) is the caller → ArbitrationWon in the reply.
        assert!(reply
            .iter()
            .any(|m| matches!(m, ArbMsg::ArbitrationWon { incumbent: 1 })));
        // The winner must still finish the claim to release the key.
        assert!(arbiter.in_progress(&key("a")).await);
        arbiter
            .tell(TellEvent::ClaimFinished {
                key: key("a"),
                conn: 2,
            })
            .await;
        // tell is fire-and-forget; the following query queues behind it.
        assert!(!arbiter.in_progress(&key("a")).await);
        assert!(arbiter.registration_allowed(&key("a")).await);
    }

    #[tokio::test]
    async fn contender_death_aborts_and_notifies_incumbent() {
        let arbiter = Arbiter::spawn(&machine::Config::default());
        let mut incumbent_rx = register(&arbiter, 1).await;
        let _contender_rx = register(&arbiter, 2).await;
        let _ = arbiter
            .handle(
                AskEvent::DuplicateHello {
                    key: key("a"),
                    incumbent: 1,
                    contender: 2,
                    hello_seq: 1,
                    now: Instant::now(),
                },
                2,
            )
            .await;
        let _ = incumbent_rx.try_recv(); // drain the Probe

        let reply = arbiter
            .handle(
                AskEvent::Closed {
                    key: key("a"),
                    conn: 2,
                },
                2,
            )
            .await;
        assert!(reply.is_empty(), "Aborted targets the incumbent (remote)");
        let msg = incumbent_rx.try_recv().expect("ProbeAborted routed");
        assert!(matches!(
            msg,
            ArbMsg::Event(machine::ServerEvent::ProbeAborted { .. })
        ));
        assert!(!arbiter.in_progress(&key("a")).await);
        assert!(arbiter.registration_allowed(&key("a")).await);
    }

    #[tokio::test]
    async fn unknown_key_queries_return_defaults() {
        let arbiter = Arbiter::spawn(&machine::Config::default());
        assert!(!arbiter.in_progress(&key("nope")).await);
        assert!(arbiter.registration_allowed(&key("nope")).await);
        let reply = arbiter
            .handle(
                AskEvent::Closed {
                    key: key("nope"),
                    conn: 9,
                },
                9,
            )
            .await;
        assert!(reply.is_empty());
    }

    /// #163/#180 through the actor: a Pong that ARRIVED before the
    /// deadline wins even when the driver-processed Pong event is
    /// handled long after it — the fire-and-forget `tell` record is
    /// processed first (mailbox FIFO across the causal chain).
    #[tokio::test]
    async fn tell_arrival_record_beats_late_processed_pong() {
        let cfg = machine::Config {
            liveness_timeout: Duration::from_secs(15),
            ..machine::Config::default()
        };
        let arbiter = Arbiter::spawn(&cfg);
        let mut incumbent_rx = register(&arbiter, 1).await;
        let mut contender_rx = register(&arbiter, 2).await;
        let t0 = Instant::now();
        let k = key("a");
        let reply = arbiter
            .handle(
                AskEvent::DuplicateHello {
                    key: k.clone(),
                    incumbent: 1,
                    contender: 2,
                    hello_seq: 1,
                    now: t0,
                },
                2,
            )
            .await;
        assert_eq!(reply.len(), 1, "WaitHint to the caller");
        let nonce = match incumbent_rx.try_recv().expect("probe routed") {
            ArbMsg::Event(machine::ServerEvent::Probe { nonce }) => nonce,
            _ => panic!("expected Probe on the incumbent channel"),
        };
        // Probe write starts at t0+1s; response deadline = start + 15s.
        let _ = arbiter
            .handle(
                AskEvent::ProbeSending {
                    key: k.clone(),
                    conn: 1,
                    nonce,
                    now: t0 + Duration::from_secs(1),
                },
                1,
            )
            .await;
        arbiter
            .tell(TellEvent::ProbeSent {
                key: k.clone(),
                conn: 1,
                nonce,
                now: t0 + Duration::from_secs(1),
            })
            .await;
        // The Pong ARRIVED at t0+2s (before the t0+16s deadline).
        arbiter
            .tell(TellEvent::PongArrived {
                conn: 1,
                nonce,
                at: t0 + Duration::from_secs(2),
            })
            .await;
        // The driver-processed Pong is handled at t0+100s — far past the
        // deadline. The arrival record must still win.
        let reply = arbiter
            .handle(
                AskEvent::Pong {
                    key: k.clone(),
                    conn: 1,
                    nonce,
                    now: t0 + Duration::from_secs(100),
                },
                1,
            )
            .await;
        assert!(
            reply.is_empty(),
            "SupersedeContender targets conn 2 (remote)"
        );
        let msg = contender_rx
            .try_recv()
            .expect("Superseded routed to contender");
        assert!(matches!(
            msg,
            ArbMsg::Event(machine::ServerEvent::ArbitrationResolved {
                outcome: machine::ArbitrationOutcome::Superseded,
            })
        ));
        assert!(!arbiter.in_progress(&k).await);
    }

    /// D1 invariant: many concurrent senders are serialized by the single
    /// actor — every round-trip completes and each key's state
    /// transitions are atomic (no lost or duplicated events).
    #[tokio::test]
    async fn concurrent_senders_are_serialized() {
        let arbiter = Arbiter::spawn(&machine::Config::default());
        let mut handles = Vec::new();
        for i in 0..64u64 {
            let a = arbiter.clone();
            handles.push(tokio::spawn(async move {
                let k = key(&format!("c{i}"));
                let incumbent = 1000 + i;
                let contender = 2000 + i;
                // Register both parties so Probe delivery succeeds.
                let (tx, _rx) = mpsc::unbounded_channel();
                a.register_conn(incumbent, tx).await;
                let (tx2, _rx2) = mpsc::unbounded_channel();
                a.register_conn(contender, tx2).await;
                let reply = a
                    .handle(
                        AskEvent::DuplicateHello {
                            key: k.clone(),
                            incumbent,
                            contender,
                            hello_seq: 1,
                            now: Instant::now(),
                        },
                        contender,
                    )
                    .await;
                assert_eq!(reply.len(), 1, "WaitHint for key {k:?}");
                assert!(a.in_progress(&k).await);
                let reply = a
                    .handle(
                        AskEvent::Closed {
                            key: k.clone(),
                            conn: contender,
                        },
                        contender,
                    )
                    .await;
                assert!(reply.is_empty(), "Aborted is remote for key {k:?}");
                assert!(!a.in_progress(&k).await);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    }
}
