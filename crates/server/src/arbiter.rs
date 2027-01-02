//! The arbiter actor — single owner of the `Arbitrator` and of the
//! arbitration routing registry.
//!
//! - **One global actor task per server** solely owns the `Arbitrator`;
//!   all events flow through **one bounded mpsc mailbox**. Most senders
//!   use backpressure (`send().await`) — `Closed` and `PongArrived`
//!   must not be droppable. The single exception is the winner's
//!   `ClaimFinished` (`try_tell`, fire-and-forget): a full mailbox must
//!   never park the claim path, and the AwaitingClaim backstop covers
//!   the loss.
//! - The actor **never takes the Registry lock**: state transitions
//!   happen synchronously inside the actor; side effects are executed
//!   afterwards by the connection tasks. Race classes disappear because
//!   events are processed sequentially, one at a time.
//! - **Action routing:** the actor maps every `ArbAction` to
//!   `(target ConnId, ArbMsg)` parts with ONE mapping function.
//!   Caller-targeted parts return via the oneshot reply of `handle`;
//!   remote parts are sent directly into the target's arbitration
//!   channel through the **actor-owned registry** (connections register
//!   via `RegisterConn` mailbox events — no locks on the routing path).
//! - **Send-failure = demonstrable death:** a connection leaves the
//!   registry only via teardown or purge, and both make its driver exit
//!   → its arbitration channel closes. A failed registry send on a
//!   `Probe`/`ContenderWon` therefore means the target is dead, and the
//!   actor resolves the arbitration internally without revalidation.
//! - **The actor owns the arbitration clock:** `select!` over the
//!   mailbox and a 500 ms interval (matching the per-driver machine
//!   tick); `MissedTickBehavior::Skip`. Ticks keep running when drivers
//!   are flooded and cannot queue behind an event backlog. Before every
//!   tick the mailbox is drained first (no await in between), so a
//!   timely PongArrived that is already enqueued is recorded before
//!   the tick can expire the probe it answers.
//! - Registry channels stay **unbounded**: a blocked cross-driver send
//!   can deadlock two flooded drivers; the probe cooldown bounds the
//!   rate (≤1 probe per owner key per liveness timeout).

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use crate::arbitration::{ArbAction, Arbitrator, AskEvent, ConnId, OwnerKey, TellEvent};
use jumar_common::control::machine;
use jumar_common::logging::{info, sanitize_log_field, warn};
use tokio::sync::{mpsc, oneshot};

use crate::state::ArbMsg;

/// Bounded mailbox capacity. Arbitration events are low-rate (one
/// per control-connection lifecycle event, plus per-Pong arrivals); the
/// bound exists so a bug cannot grow the queue without limit. Senders
/// feel backpressure and events are never dropped — except the
/// fire-and-forget `ClaimFinished` (`try_tell`), whose loss is covered
/// by the AwaitingClaim backstop.
const MAILBOX_CAP: usize = 256;

enum ArbRequest {
    /// Round-trip event (arms that can emit actions). The reply carries
    /// the caller-targeted action parts, pre-mapped to `ArbMsg` by
    /// the same mapping used for registry sends (D5 refinement 2).
    Event {
        event: AskEvent,
        caller: ConnId,
        reply: oneshot::Sender<Vec<ArbMsg>>,
    },
    /// Fire-and-forget event (action-less arms: `PongArrived`,
    /// `ProbeSent`, `ClaimFinished`). Awaits mailbox capacity only.
    Tell(TellEvent),
    /// Registry management: the actor owns the ConnId → channel
    /// map, so routing never takes a lock.
    RegisterConn {
        conn_id: ConnId,
        tx: mpsc::UnboundedSender<ArbMsg>,
    },
    DeregisterConn {
        conn_id: ConnId,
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
    /// Read-time Pong arrival record shared with the reader hooks and
    /// the drive loops; the actor's `Arbitrator` reconciles it before
    /// expiring a probe.
    arrivals: jumar_common::control::arrivals::PongArrivals,
}

impl Arbiter {
    /// Spawn the actor task owning a fresh `Arbitrator` built from `cfg`.
    pub fn spawn(cfg: &machine::Config) -> Self {
        let (tx, rx) = mpsc::channel(MAILBOX_CAP);
        let arrivals = jumar_common::control::arrivals::PongArrivals::new();
        // supervise — a dead arbiter would answer every in_progress
        // query with the fail-closed default (misleading "arbitration
        // or claim already in progress" for every Hello); exit loudly
        // so the operator's supervisor restarts the server.
        jumar_common::startup::supervise(
            "arbiter",
            tokio::spawn(actor(Arbitrator::with_arrivals(cfg, arrivals.clone()), rx)),
            jumar_common::startup::SupervisePolicy::ExitProcess,
        );
        Self { tx, arrivals }
    }

    /// The shared read-time Pong arrival record — reader hooks write
    /// into it synchronously at read completion; the drive loops and
    /// the actor reconcile it before deadline enforcement.
    pub fn arrivals(&self) -> jumar_common::control::arrivals::PongArrivals {
        self.arrivals.clone()
    }

    /// Round-trip event send: returns the caller-targeted action parts
    /// as `ArbMsg`s (process them like arbitration-channel messages).
    /// takes `AskEvent` only — action-emitting arms need the reply.
    /// Remote parts are already routed by the actor. Returns no messages
    /// when the actor is gone (server shutdown).
    pub async fn handle(&self, event: AskEvent, caller: ConnId) -> Vec<ArbMsg> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(ArbRequest::Event {
                event,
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
    /// the same chain is processed AFTER this event — e.g. the
    /// arrival record is in place before any resolution depending on it.
    ///
    /// takes `TellEvent` only — events whose arm can emit actions
    /// are unrepresentable here (they need `handle`'s reply channel).
    pub async fn tell(&self, event: TellEvent) {
        let _ = self.tx.send(ArbRequest::Tell(event)).await;
    }

    /// Fire-and-forget variant of `tell` for notifications whose loss is
    /// covered by a backstop: the winner's ClaimFinished after a claim.
    /// A full mailbox must never park the claim path (a mutation
    /// followed by an interruptible wait); on loss the AwaitingClaim
    /// backstop (created_at + 2×liveness) releases the reservation
    /// log-only — the registry is the source of truth.
    pub fn try_tell(&self, event: TellEvent) {
        let _ = self.tx.try_send(ArbRequest::Tell(event));
    }

    /// cleanup notification for a dead connection. Round-trip like
    /// `handle` (so a subsequent in_progress check observes the processed
    /// event), but the caller is dead and has NO reply channel: any
    /// caller-targeted messages are discarded by contract instead of
    /// being routed into a tearing-down driver (feeding them to
    /// driver.on_arb_msg during teardown would be a re-entrancy hazard
    /// that could mutate registration state). Remote actions
    /// (Aborted/ContenderWon to other connections) are still routed by
    /// the actor.
    pub async fn closed(&self, key: OwnerKey, conn: ConnId) {
        let msgs = self.handle(AskEvent::Closed { key, conn }, conn).await;
        debug_assert!(
            msgs.is_empty(),
            "AskEvent::Closed must not produce caller-targeted messages"
        );
    }

    /// Register a connection's arbitration channel with the actor.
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

    /// Query: is an arbitration/claim in progress for this key? Fails
    /// closed (true) when the actor is gone: generation pruning is
    /// skipped rather than pruning a key an arbitration might reference,
    /// and registration is refused (registration is allowed exactly
    /// when no arbitration is in progress — ONE query, not two inverse
    /// APIs).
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

/// Process one mailbox request synchronously — no awaits, no I/O, no
/// locks. Event requests route their actions immediately (caller reply
/// included); tells and registry management are action-less or routed
/// at the top of the loop.
fn handle_request(
    arbitrator: &mut Arbitrator,
    registry: &mut HashMap<ConnId, mpsc::UnboundedSender<ArbMsg>>,
    queue: &mut VecDeque<ArbAction>,
    req: ArbRequest,
) {
    match req {
        ArbRequest::Event {
            event,
            caller,
            reply,
        } => {
            // Asks are stamped at HANDLING time, not enqueue time:
            // an enqueue stamp would predate the bounded-mailbox wait
            // ( ProbeSending's queue-deadline check and postdating
            // anchor must see the real write-start time).
            queue.extend(arbitrator.handle_ask(event, Instant::now()));
            let mut reply_msgs = Vec::new();
            {
                let mut router = Router {
                    registry,
                    caller: Some(caller),
                    reply: &mut reply_msgs,
                };
                while let Some(action) = queue.pop_front() {
                    route_action(arbitrator, &mut router, action, queue);
                }
            }
            let _ = reply.send(reply_msgs);
        }
        ArbRequest::Tell(event) => {
            arbitrator.handle_tell(event);
        }
        ArbRequest::RegisterConn { conn_id, tx } => {
            registry.insert(conn_id, tx);
        }
        ArbRequest::DeregisterConn { conn_id } => {
            registry.remove(&conn_id);
        }
        ArbRequest::InProgress { key, reply } => {
            let _ = reply.send(arbitrator.in_progress(&key));
        }
    }
}

/// The actor loop: sole owner of the `Arbitrator` and the routing
/// registry. All processing is synchronous — no awaits, no I/O, no
/// locks — so a stalled mailbox cannot cascade into connection tasks.
async fn actor(mut arbitrator: Arbitrator, mut rx: mpsc::Receiver<ArbRequest>) {
    let mut registry: HashMap<ConnId, mpsc::UnboundedSender<ArbMsg>> = HashMap::new();
    let mut queue: VecDeque<ArbAction> = VecDeque::new();
    // the shared driver tick — same deadline-enforcement granularity
    // as the per-driver machine tick; this clock keeps running even
    // when every driver is flooded.
    let mut tick = tokio::time::interval(jumar_common::timing::DRIVER_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        // Drain routing work generated by the previous iteration first,
        // so actions are never reordered behind newer events. No caller
        // here: everything routes to the registry.
        let mut discarded = Vec::new();
        {
            let mut router = Router {
                registry: &registry,
                caller: None,
                reply: &mut discarded,
            };
            while let Some(action) = queue.pop_front() {
                route_action(&mut arbitrator, &mut router, action, &mut queue);
            }
        }
        // Drain every pending mailbox request before waiting — the
        // mailbox stays empty between iterations, so a fire-and-forget
        // tell (PongArrived) never blocks past a probe deadline behind
        // a full mailbox.
        if !drain_mailbox(&mut arbitrator, &mut registry, &mut queue, &mut rx) {
            return;
        }
        tokio::select! {
            maybe = rx.recv() => {
                let Some(req) = maybe else { break };
                handle_request(&mut arbitrator, &mut registry, &mut queue, req);
            }
            _ = tick.tick() => {
                if !tick_arm(&mut arbitrator, &mut registry, &mut queue, &mut rx) {
                    return;
                }
            }
        }
    }
}

/// Drain every pending mailbox request. Returns false when the
/// mailbox is disconnected — the actor must exit.
fn drain_mailbox(
    arbitrator: &mut Arbitrator,
    registry: &mut HashMap<ConnId, mpsc::UnboundedSender<ArbMsg>>,
    queue: &mut VecDeque<ArbAction>,
    rx: &mut mpsc::Receiver<ArbRequest>,
) -> bool {
    loop {
        match rx.try_recv() {
            Ok(req) => handle_request(arbitrator, registry, queue, req),
            Err(mpsc::error::TryRecvError::Empty) => return true,
            Err(mpsc::error::TryRecvError::Disconnected) => return false,
        }
    }
}

/// The tick arm as one ordered composition: drain the mailbox FIRST,
/// then enforce deadlines. A timely PongArrived that is already
/// enqueued must be recorded before the tick can expire the probe it
/// answers — with an unbiased select, the tick and a mailbox arrival
/// are simultaneously ready in exactly that window, and letting the
/// tick win wrongfully awards the contender. There is no await
/// between the drain and handle_tick, so nothing can enqueue in
/// between; tick actions queue and route at the top of the next
/// iteration. Returns false when the mailbox is disconnected — the
/// actor must exit.
fn tick_arm(
    arbitrator: &mut Arbitrator,
    registry: &mut HashMap<ConnId, mpsc::UnboundedSender<ArbMsg>>,
    queue: &mut VecDeque<ArbAction>,
    rx: &mut mpsc::Receiver<ArbRequest>,
) -> bool {
    if !drain_mailbox(arbitrator, registry, queue, rx) {
        return false;
    }
    queue.extend(arbitrator.handle_tick(Instant::now()));
    true
}

/// The action router: bundles the registry, the caller and the
/// reply buffer that every delivery would otherwise thread as three
/// separate arguments through nine call sites. Caller-targeted parts
/// go to the reply, remote parts into the target's arbitration channel.
struct Router<'a> {
    registry: &'a HashMap<ConnId, mpsc::UnboundedSender<ArbMsg>>,
    caller: Option<ConnId>,
    reply: &'a mut Vec<ArbMsg>,
}

impl Router<'_> {
    /// Deliver one message part to its target. Returns false when the
    /// target is unreachable (driver gone).
    fn send(&mut self, target: ConnId, msg: ArbMsg) -> bool {
        if Some(target) == self.caller {
            self.reply.push(msg);
            return true;
        }
        match self.registry.get(&target) {
            Some(tx) => tx.send(msg).is_ok(),
            None => false,
        }
    }
}

/// Route one action's parts (D2/D5). Iterative: death resolutions
/// append follow-up actions to `queue` (no recursion), like the
/// pre-actor work queue did.
fn route_action(
    arbitrator: &mut Arbitrator,
    router: &mut Router,
    action: ArbAction,
    queue: &mut VecDeque<ArbAction>,
) {
    match action {
        ArbAction::Probe {
            key,
            incumbent,
            nonce,
        } => {
            let delivered = router.send(
                incumbent,
                ArbMsg::Event(machine::ServerEvent::Probe { nonce }),
            );
            if !delivered {
                // The incumbent's driver is gone: teardown and purge
                // both exit the driver and close its channel, so a
                // failed send IS the demonstrable death.
                queue.extend(arbitrator.handle_ask(
                    AskEvent::Closed {
                        key,
                        conn: incumbent,
                    },
                    Instant::now(),
                ));
            }
        }
        ArbAction::WaitHint {
            contender,
            hint_secs,
            seq,
        } => {
            router.send(
                contender,
                ArbMsg::Event(machine::ServerEvent::HelloDecision {
                    seq,
                    // decision time = arbiter handling time; the
                    // machine checks it against the carried pre-auth
                    // deadline before applying.
                    at: Instant::now(),
                    decision: machine::HelloDecision::Wait { hint_secs },
                }),
            );
        }
        ArbAction::SupersedeContender { contender } => {
            info!("arbiter: conn {contender} superseded — incumbent proved live");
            router.send(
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
                "arbiter: probe delivery timed out — contender {contender} rejected, incumbent keeps the owner key"
            );
            router.send(
                incumbent,
                ArbMsg::Event(machine::ServerEvent::ProbeAborted { nonce }),
            );
            router.send(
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
            let delivered = router.send(contender, ArbMsg::ArbitrationWon { incumbent });
            if !delivered {
                // a winner that cannot receive the claim must not
                // leave the owner key reserved forever.
                arbitrator.handle_tell(TellEvent::ClaimFinished {
                    key,
                    conn: contender,
                });
            }
        }
        ArbAction::RejectThird {
            contender,
            seq,
            code,
            detail,
        } => {
            // log the ACTUAL rejection reason (reuses this
            // action for probe-cooldown rejections).
            warn!(
                "arbiter: conn {contender} Hello rejected ({code:?}): {}",
                sanitize_log_field(&detail, 256)
            );
            router.send(
                contender,
                ArbMsg::Event(machine::ServerEvent::HelloDecision {
                    seq,
                    at: Instant::now(),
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
            router.send(
                incumbent,
                ArbMsg::Event(machine::ServerEvent::ProbeAborted { nonce }),
            );
        }
        ArbAction::ClaimBackstop { key, contender } => {
            // Log-only by design — see the action's doc: the contender
            // may be a live registered winner whose ClaimFinished was
            // lost; the registry remains the source of truth for key
            // ownership, so no message is sent to anyone.
            warn!(
                "arbiter: claim backstop for {}/{} — reservation released (winner {contender}: closed()/ClaimFinished lost)",
                key.principal,
                sanitize_log_field(&key.client_id, 128)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arbitration::{AskEvent, TellEvent};
    use std::time::{Duration, Instant};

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
                ..
            })
        ));
        // Remote part: the Probe went straight to the incumbent's channel.
        let msg = incumbent_rx.try_recv().expect("probe routed to incumbent");
        assert!(matches!(
            msg,
            ArbMsg::Event(machine::ServerEvent::Probe { .. })
        ));
        assert!(arbiter.in_progress(&key("a")).await);
        assert!(arbiter.in_progress(&key("a")).await);
    }

    /// The tick arm must record an enqueued timely PongArrived
    /// BEFORE expiring the probe it answers. Driven directly against
    /// the production `tick_arm` composition: the select race itself
    /// (tick and mailbox arrival simultaneously ready) cannot be
    /// opened deterministically on a single-threaded runtime — the
    /// timer only fires when the runtime parks, by which time the
    /// mailbox has already been drained — so the ordered composition
    /// is pinned here instead. Removing the drain from `tick_arm`
    /// fails this test deterministically: the contender would win.
    #[test]
    fn tick_arm_records_enqueued_arrival_before_expiring_the_probe() {
        let cfg = machine::Config::default();
        let mut arbitrator = Arbitrator::new(&cfg);
        let mut registry = HashMap::new();
        let mut queue: VecDeque<ArbAction> = VecDeque::new();
        let (tx, mut rx) = mpsc::channel(MAILBOX_CAP);

        // Event times are std instants; the probe events are dated in
        // the recent past so the response deadline (probe_at +
        // liveness_timeout = t0 - 15 s) is already expired at tick
        // time, while pong_at sits inside [probe_at, deadline] — the
        // arrival is timely.
        let t0 = Instant::now();
        let probe_at = t0 - Duration::from_secs(30);
        let pong_at = t0 - Duration::from_secs(20);

        // contender's duplicate Hello -> probe for the incumbent.
        queue.extend(arbitrator.handle_ask(
            AskEvent::DuplicateHello {
                key: key("a"),
                incumbent: 1,
                contender: 2,
                hello_seq: 7,
                now: t0,
            },
            Instant::now(), // ignored for DuplicateHello (event-time stamp)
        ));
        let nonce = queue
            .iter()
            .find_map(|a| match a {
                ArbAction::Probe { nonce, .. } => Some(*nonce),
                _ => None,
            })
            .expect("the duplicate Hello must emit a Probe action");
        queue.clear();

        // the incumbent starts and completes the probe write — the
        // (already expired) response deadline is armed.
        queue.extend(arbitrator.handle_ask(
            AskEvent::ProbeSending {
                key: key("a"),
                conn: 1,
                nonce,
            },
            probe_at,
        ));
        queue.clear();
        arbitrator.handle_tell(TellEvent::ProbeSent {
            key: key("a"),
            conn: 1,
            nonce,
            now: probe_at,
        });

        // the timely arrival is ENQUEUED but not yet processed —
        // exactly the state the select race leaves behind when the
        // tick branch wins.
        tx.try_send(ArbRequest::Tell(TellEvent::PongArrived {
            conn: 1,
            nonce,
            at: pong_at,
        }))
        .expect("mailbox has capacity");

        // the production tick arm: drain, then enforce deadlines.
        assert!(tick_arm(
            &mut arbitrator,
            &mut registry,
            &mut queue,
            &mut rx
        ));

        // the timely arrival wins: the contender is superseded, not
        // awarded the key, and the incumbent is not purged.
        assert!(
            queue
                .iter()
                .any(|a| matches!(a, ArbAction::SupersedeContender { contender: 2 })),
            "the timely arrival must supersede the contender"
        );
        assert!(
            !queue
                .iter()
                .any(|a| matches!(a, ArbAction::ContenderWon { .. })),
            "the live incumbent must not lose the key"
        );
    }

    #[tokio::test]
    async fn closed_routes_remote_abort_and_no_caller_reply() {
        // the cleanup notification must not route anything back into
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
        // as Closed → the contender wins, all without the actor taking
        // the Registry lock.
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
        assert!(!arbiter.in_progress(&key("a")).await);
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
        assert!(!arbiter.in_progress(&key("a")).await);
    }

    #[tokio::test]
    async fn unknown_key_queries_return_defaults() {
        let arbiter = Arbiter::spawn(&machine::Config::default());
        assert!(!arbiter.in_progress(&key("nope")).await);
        assert!(!arbiter.in_progress(&key("nope")).await);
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

    /// through the actor: a Pong that ARRIVED before the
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
        // Probe write completes at t0+1s (the ProbeSent stamp);
        // response deadline = completion + 15s.
        let _ = arbiter
            .handle(
                AskEvent::ProbeSending {
                    key: k.clone(),
                    conn: 1,
                    nonce,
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
