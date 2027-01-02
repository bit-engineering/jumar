//! The client supervisor: the dial/backoff/connected state
//! machine that owns the connection task and applies live config
//! reloads. `main` only builds the context and loops
//! `state = state.step(&mut ctx).await`.

use jumar_common::logging::{error, info, warn};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::ClientConfig;
use crate::connection::{run_connection, ConnCommand, ConnectionEnd};
use crate::reload;
use tokio::sync::mpsc::error::TrySendError;
use tokio_util::sync::CancellationToken;

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A connection that lived at least this long counts as STABLE:
/// its teardown resets the exponential backoff to the minimum.
/// Shorter-lived connections keep the backoff advancing, so a peer
/// that accepts and immediately drops every attempt cannot pin the
/// reconnect cadence at the 1 s minimum.
const STABLE_CONNECTION: Duration = Duration::from_secs(60);
/// Upper bound for a server-directed Retry-After delay, so a
/// malicious server cannot park the client indefinitely.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

/// Whether a connection that lived `connected_for` resets the
/// exponential backoff to the minimum: only a STABLE connection
/// (at least STABLE_CONNECTION) does. A peer that accepts and
/// immediately drops every attempt keeps the backoff advancing
/// instead of pinning the reconnect cadence at the 1 s minimum — and
/// so does one that never lets the handshake complete: connected_for
/// is None until ReadyForSnapshot.
fn resets_backoff(connected_for: Option<Duration>) -> bool {
    connected_for.is_some_and(|d| d >= STABLE_CONNECTION)
}

/// how a reloaded config affects the live connection.
/// Classified BEFORE the config assignment in the main loop.
/// - identity change (server/token/label/CA) or an
///   expected_visitors_per_client change → reconnect (Shutdown + redial):
///   the derived inbound limits back a semaphore / rate bucket created
///   once per connection, and a live resize is not cleanly supported
/// - timing knobs (backend connect timeout, liveness timeout, stream
///   idle timeout) → UpdateTiming on the live task: new streams get the
///   new values immediately (the idle timeout is read per spawn from the
///   live config); existing streams keep their spawn-time idle timeout;
///   no visitor stream is dropped
/// - route list change → snapshot push on the live control stream
/// - logging-only change → nothing on the live connection (the warning
///   was already emitted by classification)
struct ReloadImpact {
    identity_changed: bool,
    inbound_limit_changed: bool,
    /// the route list itself changed — only then is a snapshot
    /// push warranted (a timing- or logging-only reload must not push
    /// an identical snapshot and claim a routes reload).
    timing_changed: bool,
    routes_changed: bool,
    /// logging (level/format) is installed ONCE at startup — a
    /// live reload cannot apply it, so it is classified separately and
    /// warned about instead of being misreported as a routes-only
    /// reload.
    logging_changed: bool,
}

/// What a reload requires on the LIVE connection: one explicit
/// plan derived from the impact, so a timing- or logging-only change
/// cannot fall through to an unconditional route push.
enum ReloadPlan {
    /// Tear down and redial (identity or inbound-limit change).
    Reconnect { identity_changed: bool },
    /// Keep the connection; apply what changed.
    Apply {
        update_timing: bool,
        push_routes: bool,
    },
}

impl ReloadImpact {
    fn reconnect(&self) -> bool {
        self.identity_changed || self.inbound_limit_changed
    }

    fn plan(&self) -> ReloadPlan {
        if self.reconnect() {
            ReloadPlan::Reconnect {
                identity_changed: self.identity_changed,
            }
        } else {
            ReloadPlan::Apply {
                update_timing: self.timing_changed,
                push_routes: self.routes_changed,
            }
        }
    }
}

fn reload_impact(notice: &reload::ReloadNotice, config: &ClientConfig) -> ReloadImpact {
    // Exhaustive destructuring of BOTH configs — no `..` — so adding a
    // config field becomes a compile error HERE, at the classification
    // site, instead of a silently unclassified reload. Every binding is
    // used in exactly one comparison below.
    let ClientConfig {
        server_addr: new_server_addr,
        client_id: new_client_id,
        token: new_token,
        ca_trust: new_ca_trust,
        backend_connect_timeout_secs: new_backend_connect_timeout_secs,
        liveness_timeout_secs: new_liveness_timeout_secs,
        stream_idle_timeout_secs: new_stream_idle_timeout_secs,
        expected_visitors_per_client: new_expected_visitors_per_client,
        log: new_log,
        routes: new_routes,
    } = &notice.config;
    let ClientConfig {
        server_addr,
        client_id,
        token,
        ca_trust,
        backend_connect_timeout_secs,
        liveness_timeout_secs,
        stream_idle_timeout_secs,
        expected_visitors_per_client,
        log,
        routes,
    } = config;
    ReloadImpact {
        // identity change (server/token/label/CA path, or CA content at
        // the same path — carried by the notice, not the config):
        // tears the connection down first; routes-only changes are
        // pushed on the live stream.
        identity_changed: new_server_addr != server_addr
            || new_token != token
            || new_client_id != client_id
            || new_ca_trust != ca_trust
            || notice.ca_content_changed,
        inbound_limit_changed: new_expected_visitors_per_client != expected_visitors_per_client,
        timing_changed: new_backend_connect_timeout_secs != backend_connect_timeout_secs
            || new_liveness_timeout_secs != liveness_timeout_secs
            || new_stream_idle_timeout_secs != stream_idle_timeout_secs,
        routes_changed: new_routes != routes,
        logging_changed: new_log != log,
    }
}

/// classify a reload AND warn when it changes logging
/// (level/format are installed once at startup — a live reload cannot
/// apply them, so the operator must be told a restart is required).
/// Used by EVERY config-assignment path so no path misreports a
/// logging-only change as an applied routes reload or drops it
/// silently.
fn classify_reload(notice: &reload::ReloadNotice, config: &ClientConfig) -> ReloadImpact {
    let impact = reload_impact(notice, config);
    if impact.logging_changed {
        warn!(
            "logging config changed — restart required to apply (level/format are installed once at startup)"
        );
    }
    impact
}

/// apply a reload notice while NO connection task exists (the
/// no-task pickup and the backoff interruption) — the next dial uses
/// the new config directly, so only classification and the logging
/// warning matter. Returns the impact for the caller's log message.
fn pickup_reload(notice: &reload::ReloadNotice, config: &mut ClientConfig) -> ReloadImpact {
    let impact = classify_reload(notice, config);
    *config = notice.config.clone();
    impact
}

/// fold a drained batch of watcher events into the single
/// ReloadNotice main classifies — drain-and-fold coalescing replaces
/// the watch channel's latest-value semantics. The LAST event's config
/// wins (a save storm must not apply intermediate configs) and the CA
/// flag is OR-ed (any CaChanged in the batch means one identity
/// teardown — exactly one per drained batch, never one per event).
pub(crate) fn fold_reload_events(events: Vec<reload::ReloadEvent>) -> reload::ReloadNotice {
    let mut config: Option<ClientConfig> = None;
    let mut ca_content_changed = false;
    for event in events {
        match event {
            reload::ReloadEvent::Config(cfg) => config = Some(cfg),
            reload::ReloadEvent::CaChanged(cfg) => {
                config = Some(cfg);
                ca_content_changed = true;
            }
        }
    }
    reload::ReloadNotice {
        config: config.expect("fold_reload_events folds a non-empty batch"),
        ca_content_changed,
    }
}

/// marker for "the config watcher is gone" (all senders
/// dropped). Every supervisor path treats it identically: log loudly
/// and exit(1) so the operator's supervisor (Docker/systemd) restarts
/// the client — a dead watcher must never spin the select loop or
/// silently disable reloads. Exiting without applying still-queued
/// events loses nothing: the restart re-reads the config and CA bytes
/// from disk at startup (seeding) and every dial re-reads the CA
/// file, so the restarted client converges on the on-disk state.
#[derive(Debug)]
struct WatcherGone;

/// drain every event queued after `first` and fold the whole
/// batch into one notice. Returns Err(WatcherGone) when the queue is
/// fully drained and all senders are gone.
fn fold_drained(
    first: reload::ReloadEvent,
    rx: &mut tokio::sync::mpsc::Receiver<reload::ReloadEvent>,
) -> Result<reload::ReloadNotice, WatcherGone> {
    let mut events = vec![first];
    loop {
        match rx.try_recv() {
            Ok(event) => events.push(event),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                return Ok(fold_reload_events(events));
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                return Err(WatcherGone);
            }
        }
    }
}

/// non-blocking drain of the whole reload queue (the Dial state,
/// which has no received event to start from). `None` = nothing queued
/// right now.
fn drain_reload_queue(
    rx: &mut tokio::sync::mpsc::Receiver<reload::ReloadEvent>,
) -> Option<Result<reload::ReloadNotice, WatcherGone>> {
    match rx.try_recv() {
        Ok(event) => Some(fold_drained(event, rx)),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty) => None,
        Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => Some(Err(WatcherGone)),
    }
}

/// the watcher is gone — exit loudly so the supervisor restarts
/// the client (and with it the watcher).
fn exit_watcher_gone() -> ! {
    error!("config watcher gone — exiting so the supervisor restarts the client");
    std::process::exit(1);
}

/// Wait for the next reload notice, folding drained events into one.
/// Exits loudly when the watcher is gone (all senders dropped) —
/// otherwise a dead watcher would make recv() return None immediately
/// forever and spin the select loop at 100% CPU. Safe to cancel: the
/// only await is the recv (cancel-safe, no message loss), and
/// fold_drained runs synchronously once a message arrived — so a
/// select! arm that loses the race leaves no side effects. The arms
/// then receive a FINISHED notice instead of a nested Option.
async fn next_notice(
    rx: &mut tokio::sync::mpsc::Receiver<reload::ReloadEvent>,
) -> reload::ReloadNotice {
    let event = match rx.recv().await {
        Some(event) => event,
        None => exit_watcher_gone(),
    };
    match fold_drained(event, rx) {
        Ok(notice) => notice,
        Err(WatcherGone) => exit_watcher_gone(),
    }
}

/// Supervisor state machine: dial, backoff and connected are explicit
/// variants (no implicit "no task" encoding).
pub enum Supervisor {
    /// No connection task: dial now (initial or post-backoff).
    Dial,
    /// Sleeping before the redial; reloads still apply.
    Backoff { deadline: std::time::Instant },
    /// Connection task live.
    Connected {
        task: tokio::task::JoinHandle<ConnectionEnd>,
        cmd_tx: tokio::sync::mpsc::Sender<ConnCommand>,
        /// Operator shutdown for this connection (identity change):
        /// cancelled to tear the task down even mid-write.
        shutdown: CancellationToken,
    },
}

/// The mutable context the supervisor states operate on.
pub struct SupervisorCtx {
    config: ClientConfig,
    backoff: Duration,
    reload_rx: tokio::sync::mpsc::Receiver<reload::ReloadEvent>,
}

impl SupervisorCtx {
    pub fn new(
        config: ClientConfig,
        reload_rx: tokio::sync::mpsc::Receiver<reload::ReloadEvent>,
    ) -> Self {
        SupervisorCtx {
            config,
            backoff: MIN_BACKOFF,
            reload_rx,
        }
    }
}

impl Supervisor {
    /// Run the current state until it transitions; returns the next.
    pub async fn step(self, ctx: &mut SupervisorCtx) -> Supervisor {
        match self {
            Supervisor::Dial => dial(ctx).await,
            Supervisor::Backoff { deadline } => backoff(ctx, deadline).await,
            Supervisor::Connected {
                task,
                cmd_tx,
                shutdown,
            } => connected(ctx, task, cmd_tx, shutdown).await,
        }
    }
}

/// No live connection: pick up queued reloads, then (re)dial with the
/// current config.
async fn dial(ctx: &mut SupervisorCtx) -> Supervisor {
    // pick up reloads queued while backing off — non-blocking
    // drain-and-fold (the mpsc replacement for the watch channel's
    // has_changed/borrow_and_update). A gone watcher is loud here too
    // (no silent has_changed().unwrap_or(false) swallow).
    match drain_reload_queue(&mut ctx.reload_rx) {
        None => {}
        Some(Err(WatcherGone)) => exit_watcher_gone(),
        Some(Ok(notice)) => {
            // classify + warn consistently with the connected
            // path — a logging-only change must not pass silently here
            // either.
            let _ = pickup_reload(&notice, &mut ctx.config);
            ctx.backoff = MIN_BACKOFF;
        }
    }
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(run_connection(ctx.config.clone(), rx, shutdown.clone()));
    Supervisor::Connected {
        task,
        cmd_tx: tx,
        shutdown,
    }
}

/// sleeping before the redial; reloads still apply. An IDENTITY
/// change (corrected token/CA/server/label) interrupts the backoff — the
/// operator must not wait out up to MAX_RETRY_AFTER for a credential fix;
/// routes-only changes apply without defeating the backoff.
async fn backoff(ctx: &mut SupervisorCtx, deadline: Instant) -> Supervisor {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Supervisor::Dial;
    }
    // Record which branch fired; handle after the select. The reload
    // arm receives a FINISHED notice (next_notice exits internally
    // when the watcher is gone).
    let mut notice: Option<reload::ReloadNotice> = None;
    tokio::select! {
        _ = tokio::time::sleep(remaining) => {}
        n = next_notice(&mut ctx.reload_rx) => { notice = Some(n); }
    }
    match notice {
        None => Supervisor::Dial,
        Some(notice) => {
            // same classification as the connected path — a
            // logging-only change must not be reported as an applied
            // routes reload.
            let impact = pickup_reload(&notice, &mut ctx.config);
            if impact.identity_changed {
                info!("identity config reloaded during backoff — reconnecting immediately");
                ctx.backoff = MIN_BACKOFF;
                Supervisor::Dial
            } else {
                info!("config reloaded during backoff — applied, backoff continues");
                Supervisor::Backoff { deadline }
            }
        }
    }
}

/// Connection task live: wait for it to end or for a reload notice.
async fn connected(
    ctx: &mut SupervisorCtx,
    mut task: tokio::task::JoinHandle<ConnectionEnd>,
    cmd_tx: tokio::sync::mpsc::Sender<ConnCommand>,
    shutdown: CancellationToken,
) -> Supervisor {
    // The select chooses exactly ONE branch — the enum makes the
    // exclusivity explicit instead of two independent Options.
    // Biased task-first: a finished task must not ride into the next
    // Connected state, where its stale Retry-After would override a
    // concurrently queued identity reload. Consumed now, the queued
    // notice interrupts the following Backoff state (which resets the
    // backoff).
    let fired = tokio::select! {
        biased;
        res = &mut task => Fired::Task(res),
        n = next_notice(&mut ctx.reload_rx) => Fired::Notice(n),
    };
    match fired {
        Fired::Task(res) => on_task_end(ctx, res, &shutdown),
        Fired::Notice(n) => {
            on_notice(ctx, n, &cmd_tx, &shutdown);
            Supervisor::Connected {
                task,
                cmd_tx,
                shutdown,
            }
        }
    }
}

/// Which [`connected`] select branch fired.
enum Fired {
    Task(Result<ConnectionEnd, tokio::task::JoinError>),
    Notice(reload::ReloadNotice),
}

/// The connection task ended: apply the backoff rule and return the
/// Backoff state. The stale-Retry-After suppression stays here: a
/// server-directed Retry-After from a connection the operator already
/// cancelled (identity reload won the select while the task was still
/// pending) must not delay the reconnect under the NEW identity — the
/// old connection is torn down regardless.
fn on_task_end(
    ctx: &mut SupervisorCtx,
    res: Result<ConnectionEnd, tokio::task::JoinError>,
    shutdown: &CancellationToken,
) -> Supervisor {
    let ConnectionEnd {
        connected_for,
        retry_after,
    } = match res {
        Ok(v) => v,
        Err(e) => {
            // a panicked connection task was silently treated
            // as an ordinary failed dial.
            error!("connection task failed: {e}");
            ConnectionEnd {
                connected_for: None,
                retry_after: None,
            }
        }
    };
    let retry_after = retry_after.filter(|_| !shutdown.is_cancelled());
    let delay = next_backoff(ctx, retry_after, connected_for);
    info!("reconnecting in {delay:?}");
    Supervisor::Backoff {
        deadline: Instant::now() + delay,
    }
}

/// The backoff rule: reset after a stable connection, then either the
/// server-directed Retry-After (clamped to a sane range) or the
/// exponential backoff. Updates ctx.backoff for the next round: a
/// Retry-After round restarts at MIN_BACKOFF, otherwise the backoff
/// doubles (capped). An identity reload during the Backoff state
/// resets it to MIN_BACKOFF there.
fn next_backoff(
    ctx: &mut SupervisorCtx,
    retry_after: Option<Duration>,
    connected_for: Option<Duration>,
) -> Duration {
    if resets_backoff(connected_for) {
        ctx.backoff = MIN_BACKOFF; // reset after a stable connection
    }
    // a server-directed Retry-After wins over the exponential
    // backoff (clamped to a sane range); otherwise back off
    // exponentially.
    let delay = match retry_after {
        Some(d) => d.clamp(MIN_BACKOFF, MAX_RETRY_AFTER),
        None => ctx.backoff,
    };
    // the next backoff value is fixed now; an identity reload
    // during the Backoff state resets it to MIN_BACKOFF there.
    ctx.backoff = if retry_after.is_some() {
        MIN_BACKOFF
    } else {
        std::cmp::min(ctx.backoff * 2, MAX_BACKOFF)
    };
    delay
}

/// A reload notice arrived while the connection is live: classify and
/// apply it — reconnect (tear down first), push an Apply on the live
/// control stream, or nothing for logging-only changes.
fn on_notice(
    ctx: &mut SupervisorCtx,
    notice: reload::ReloadNotice,
    cmd_tx: &tokio::sync::mpsc::Sender<ConnCommand>,
    shutdown: &CancellationToken,
) {
    // the connected path uses the same pickup_reload helper as
    // dial/backoff — classification, logging warning and config
    // assignment in one place.
    let impact = pickup_reload(&notice, &mut ctx.config);
    // one explicit plan — a timing- or logging-only
    // reload must not push an identical route snapshot.
    match impact.plan() {
        ReloadPlan::Reconnect { identity_changed } => {
            // Tear down first, then redial (PROTOCOL.md
            // §8): a live old connection would win
            // arbitration against the new one, and a new
            // label is a new owner key — the old
            // connection's routes must not leak into it.
            if identity_changed {
                info!("config reloaded with new identity — tearing down and redialing");
            } else {
                info!("expected_visitors_per_client changed — tearing down and redialing");
            }
            // the cancellation token tears the task down even
            // mid-write — a backpressured control stream must not
            // delay the revocation until the stall timeout.
            shutdown.cancel();
            ctx.backoff = MIN_BACKOFF;
        }
        ReloadPlan::Apply {
            update_timing,
            push_routes,
        } => {
            if update_timing || push_routes {
                // one Apply carries the whole config; the
                // driver derives routes and timing from
                // it. Push a snapshot on the live control
                // stream — no reconnect, no routing gap.
                // (If no connection is live, the redial
                // picks the new config up.)
                // try_send, never an awaited send: a full queue
                // means the driver is not draining (a
                // backpressured control stream can wedge it),
                // and blocking here would stop the supervisor
                // from observing shutdown signals and further
                // reloads. On Full, reconnect instead — the
                // next dial picks the latest config up.
                match cmd_tx.try_send(ConnCommand::Apply {
                    config: Arc::new(ctx.config.clone()),
                    update_timing,
                    push_routes,
                }) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        warn!(
                            "connection command queue full — reconnecting to apply the new config"
                        );
                        shutdown.cancel();
                        ctx.backoff = MIN_BACKOFF;
                    }
                    // the task is gone; the task-done arm
                    // reconnects and the next dial picks the
                    // config up.
                    Err(TrySendError::Closed(_)) => {}
                }
            } else {
                // Logging-only (or no effective) change:
                // the classification already warned about
                // the logging part; nothing to do live.
                info!("config reloaded — no live-connection change needed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RouteConfig;

    #[test]
    fn backoff_resets_only_after_a_stable_connection() {
        // never connected / momentary / just under the threshold:
        // the exponential backoff keeps advancing.
        assert!(!resets_backoff(None));
        assert!(!resets_backoff(Some(Duration::ZERO)));
        assert!(!resets_backoff(Some(Duration::from_secs(59))));
        // at and past the threshold: reset to the minimum.
        assert!(resets_backoff(Some(STABLE_CONNECTION)));
        assert!(resets_backoff(Some(Duration::from_secs(3600))));
    }

    #[tokio::test]
    async fn full_command_queue_reconnects_instead_of_blocking() {
        // regression: the Apply arm used an awaited send; with the
        // driver not draining (queue full) the supervisor blocked
        // inside the send and could observe neither shutdown nor
        // further reloads. It now reconnects — the next dial picks
        // the latest config up.
        let (reload_tx, reload_rx) = tokio::sync::mpsc::channel::<reload::ReloadEvent>(8);
        let mut ctx = SupervisorCtx::new(base_config(), reload_rx);
        let task = tokio::spawn(std::future::pending::<ConnectionEnd>());
        // a command queue filled to its cap: the driver is wedged
        let (cmd_tx, _cmd_rx) = tokio::sync::mpsc::channel::<ConnCommand>(8);
        for _ in 0..8 {
            cmd_tx
                .try_send(ConnCommand::Apply {
                    config: Arc::new(base_config()),
                    update_timing: true,
                    push_routes: true,
                })
                .unwrap();
        }
        let shutdown = CancellationToken::new();
        // a routes-only reload arrives
        let mut new = base_config();
        new.routes = vec![route("app.example.com", "127.0.0.1:3000")];
        reload_tx
            .send(reload::ReloadEvent::Config(new))
            .await
            .unwrap();
        let next = tokio::time::timeout(
            Duration::from_secs(5),
            connected(&mut ctx, task, cmd_tx, shutdown),
        )
        .await
        .expect("the supervisor must not block on a full command queue");
        match next {
            Supervisor::Connected { task, shutdown, .. } => {
                assert!(
                    shutdown.is_cancelled(),
                    "a full queue must tear the connection down"
                );
                task.abort();
            }
            _ => panic!("expected the Connected state back"),
        }
        assert_eq!(ctx.backoff, MIN_BACKOFF);
        // the reloaded config was picked up for the next dial
        assert_eq!(ctx.config.routes.len(), 1);
    }

    #[tokio::test]
    async fn finished_task_result_wins_over_a_queued_identity_notice() {
        // Regression: the unbiased select could take the reload branch
        // while the task had already finished — the finished task rode
        // into the next Connected state and its stale Retry-After then
        // overrode the identity reload's backoff reset (up to
        // MAX_RETRY_AFTER despite the corrected credential). The biased
        // select consumes the finished task first; the queued notice
        // interrupts the following Backoff state.
        let (reload_tx, reload_rx) = tokio::sync::mpsc::channel::<reload::ReloadEvent>(8);
        let mut ctx = SupervisorCtx::new(base_config(), reload_rx);
        let task = tokio::spawn(async move {
            ConnectionEnd {
                connected_for: None,
                retry_after: Some(Duration::from_secs(300)),
            }
        });
        while !task.is_finished() {
            tokio::task::yield_now().await;
        }
        // an identity-changing reload (new token) is queued
        let mut new = base_config();
        new.token = "fedcba9876543210fedcba9876543210".to_string();
        reload_tx
            .send(reload::ReloadEvent::Config(new))
            .await
            .unwrap();
        let (cmd_tx, _cmd_rx) = tokio::sync::mpsc::channel::<ConnCommand>(8);
        let shutdown = CancellationToken::new();
        let next = connected(&mut ctx, task, cmd_tx, shutdown).await;
        // The finished task's result is consumed NOW: Backoff with the
        // clamped Retry-After — the task does not ride into the next
        // Connected state.
        let deadline = match next {
            Supervisor::Backoff { deadline } => deadline,
            _ => panic!("the finished task must be consumed before the notice"),
        };
        // The queued identity notice interrupts the Backoff state.
        let next = backoff(&mut ctx, deadline).await;
        assert!(matches!(next, Supervisor::Dial));
        assert_eq!(ctx.backoff, MIN_BACKOFF);
        assert_eq!(ctx.config.token, "fedcba9876543210fedcba9876543210");
    }

    #[tokio::test]
    async fn cancelled_shutdown_suppresses_a_stale_retry_after() {
        // Regression: the identity notice won the select while the task
        // was still PENDING, so the both-ready task preference did not
        // apply; the supervisor cancelled the token and returned
        // Connected with the old task. When that task then finished
        // with a server-directed Retry-After, the next step applied the
        // stale delay to the NEW identity (up to MAX_RETRY_AFTER).
        let (reload_tx, reload_rx) = tokio::sync::mpsc::channel::<reload::ReloadEvent>(8);
        let mut ctx = SupervisorCtx::new(base_config(), reload_rx);
        // The old task stays pending until signalled, then finishes
        // with a stale server-directed Retry-After.
        let (signal_tx, signal_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = signal_rx.await;
            ConnectionEnd {
                connected_for: None,
                retry_after: Some(Duration::from_secs(300)),
            }
        });
        // An identity-changing reload is queued while the task pends.
        let mut new = base_config();
        new.token = "fedcba9876543210fedcba9876543210".to_string();
        reload_tx
            .send(reload::ReloadEvent::Config(new))
            .await
            .unwrap();
        let (cmd_tx, _cmd_rx) = tokio::sync::mpsc::channel::<ConnCommand>(8);
        let shutdown = CancellationToken::new();
        // The notice wins (task pending): reconnect plan cancels the token.
        let next = connected(&mut ctx, task, cmd_tx, shutdown).await;
        let Supervisor::Connected {
            task,
            cmd_tx,
            shutdown,
        } = next
        else {
            panic!("expected the Connected state back after the reload");
        };
        assert!(
            shutdown.is_cancelled(),
            "the reload must cancel the old task"
        );
        assert_eq!(ctx.backoff, MIN_BACKOFF);
        // The old task now finishes with its stale Retry-After.
        signal_tx.send(()).unwrap();
        while !task.is_finished() {
            tokio::task::yield_now().await;
        }
        // The cancelled token must suppress the stale delay: Backoff
        // with the (reset) exponential backoff, not 300 s.
        let next = connected(&mut ctx, task, cmd_tx, shutdown).await;
        let deadline = match next {
            Supervisor::Backoff { deadline } => deadline,
            _ => panic!("the finished task must produce a Backoff state"),
        };
        let wait = deadline.saturating_duration_since(Instant::now());
        assert!(
            wait <= MIN_BACKOFF + Duration::from_secs(1),
            "stale Retry-After leaked through a cancelled shutdown: {wait:?}"
        );
        assert_eq!(ctx.config.token, "fedcba9876543210fedcba9876543210");
    }

    fn base_config() -> ClientConfig {
        ClientConfig {
            server_addr: "jumar.example.com".to_string(),
            client_id: "test-client".to_string(),
            token: "0123456789abcdef0123456789abcdef".to_string(),
            ca_trust: crate::config::CaTrust::System,
            backend_connect_timeout_secs: 5,
            liveness_timeout_secs: 30,
            stream_idle_timeout_secs: 300,
            expected_visitors_per_client: 64,
            log: Default::default(),
            routes: vec![],
        }
    }

    fn notice(config: ClientConfig) -> reload::ReloadNotice {
        reload::ReloadNotice {
            config,
            ca_content_changed: false,
        }
    }

    #[test]
    fn watcher_gone_is_a_first_class_state_not_a_no_op() {
        // regression: once all senders are dropped, recv()
        // returns None and try_recv() returns Disconnected immediately on
        // EVERY poll — treating that as "no notice" spins the supervisor
        // select loop at 100% CPU. Every drain path must classify it as
        // Gone (exit loudly), never ignore it — including the Dial path,
        // which the watch-channel design silently ignored.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<reload::ReloadEvent>(8);
        drop(tx);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for _ in 0..3 {
            assert!(rt.block_on(rx.recv()).is_none());
            assert!(matches!(
                rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
            ));
            assert!(matches!(
                drain_reload_queue(&mut rx),
                Some(Err(WatcherGone))
            ));
        }
        // A live sender with a queued event still drains as a notice.
        let (tx2, mut rx2) = tokio::sync::mpsc::channel::<reload::ReloadEvent>(8);
        tx2.try_send(reload::ReloadEvent::Config(base_config()))
            .unwrap();
        match drain_reload_queue(&mut rx2) {
            Some(Ok(notice)) => assert!(!notice.ca_content_changed),
            other => panic!("expected a folded notice, got {other:?}"),
        }
    }

    #[test]
    fn fold_reload_events_coalesces_a_batch() {
        // a drained batch folds into ONE notice — the last config
        // wins (the watch channel's latest-value semantics) and the CA
        // flag is OR-ed, so a save storm causes one classification and at
        // most one teardown.
        let mut a = base_config();
        a.client_id = "a".to_string();
        let mut b = base_config();
        b.client_id = "b".to_string();
        let mut c = base_config();
        c.client_id = "c".to_string();

        // Config, CaChanged, Config → last config wins, CA flag set.
        let notice = fold_reload_events(vec![
            reload::ReloadEvent::Config(a.clone()),
            reload::ReloadEvent::CaChanged(b.clone()),
            reload::ReloadEvent::Config(c.clone()),
        ]);
        assert_eq!(notice.config.client_id, "c");
        assert!(notice.ca_content_changed);

        // No CaChanged in the batch → flag false, last config wins.
        let notice = fold_reload_events(vec![
            reload::ReloadEvent::Config(a.clone()),
            reload::ReloadEvent::Config(b.clone()),
        ]);
        assert_eq!(notice.config.client_id, "b");
        assert!(!notice.ca_content_changed);

        // A single CaChanged carries its config and sets the flag.
        let notice = fold_reload_events(vec![reload::ReloadEvent::CaChanged(a.clone())]);
        assert_eq!(notice.config.client_id, "a");
        assert!(notice.ca_content_changed);
    }

    #[test]
    fn drain_reload_queue_coalesces_queued_events_into_one_notice() {
        // several events queued before main drains (a save storm)
        // come out of one drain call as a single folded notice, and the
        // queue is empty afterwards.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<reload::ReloadEvent>(8);
        let mut a = base_config();
        a.client_id = "a".to_string();
        let mut b = base_config();
        b.client_id = "b".to_string();
        tx.try_send(reload::ReloadEvent::Config(a)).unwrap();
        tx.try_send(reload::ReloadEvent::CaChanged(b.clone()))
            .unwrap();
        tx.try_send(reload::ReloadEvent::Config(b)).unwrap();
        match drain_reload_queue(&mut rx) {
            Some(Ok(notice)) => {
                assert_eq!(notice.config.client_id, "b", "last config wins");
                assert!(notice.ca_content_changed, "CA flag is OR-ed");
            }
            other => panic!("expected a folded notice, got {other:?}"),
        }
        assert!(drain_reload_queue(&mut rx).is_none());
    }

    #[test]
    fn reload_impact_routes_only_change() {
        let cfg = base_config();
        let mut new = base_config();
        new.routes = vec![]; // same routes; nothing else changed
        let impact = reload_impact(&notice(new), &cfg);
        assert!(!impact.reconnect());
        assert!(!impact.timing_changed);
        assert!(!impact.logging_changed);
    }

    fn route(host: &str, backend: &str) -> RouteConfig {
        RouteConfig {
            edge: jumar_common::RouteKey {
                port: 443,
                hostname: Some(host.to_string()),
            },
            backend: backend.to_string(),
            proxy_protocol: Default::default(),
        }
    }

    #[test]
    fn pickup_reload_logging_only_change_is_classified_and_applied() {
        // the no-task/backoff pickup must classify a logging-only
        // change exactly like the connected path (warn: restart
        // required) instead of silently applying it.
        let mut cfg = base_config();
        let mut new = base_config();
        new.log.level = jumar_common::logging::LogLevel::Debug;
        let impact = pickup_reload(&notice(new), &mut cfg);
        assert!(impact.logging_changed, "logging change must be classified");
        assert!(!impact.reconnect());
        assert_eq!(cfg.log.level, jumar_common::logging::LogLevel::Debug);
    }

    #[test]
    fn pickup_reload_routes_only_change_is_not_a_logging_change() {
        // a routes-only change through the no-task/backoff pickup
        // must NOT raise the logging warning and must update the routes.
        let mut cfg = base_config();
        let mut new = base_config();
        new.routes = vec![route("app.example.com", "127.0.0.1:3000")];
        let impact = pickup_reload(&notice(new), &mut cfg);
        assert!(!impact.logging_changed);
        assert!(!impact.reconnect());
        assert_eq!(cfg.routes.len(), 1);
    }

    #[test]
    fn reload_impact_logging_change_is_classified_not_ignored() {
        // a log-level/format edit must be classified as
        // logging_changed (warned: restart required) — not silently
        // misreported as a routes-only reload.
        let cfg = base_config();
        let mut new = base_config();
        new.log.level = jumar_common::logging::LogLevel::Debug;
        let impact = reload_impact(&notice(new), &cfg);
        assert!(!impact.reconnect());
        assert!(!impact.timing_changed);
        assert!(impact.logging_changed);
    }

    #[test]
    fn reload_plan_timing_only_change_does_not_push_routes() {
        // a timing-only reload updates timing on the live task but
        // must NOT push an identical route snapshot.
        let cfg = base_config();
        let mut new = base_config();
        new.stream_idle_timeout_secs = 60;
        let impact = reload_impact(&notice(new), &cfg);
        assert!(impact.timing_changed);
        assert!(!impact.routes_changed);
        match impact.plan() {
            ReloadPlan::Apply {
                update_timing,
                push_routes,
            } => {
                assert!(update_timing);
                assert!(!push_routes, "timing-only change must not push routes");
            }
            ReloadPlan::Reconnect { .. } => panic!("timing change must not reconnect"),
        }
    }

    #[test]
    fn reload_plan_logging_only_change_needs_no_live_action() {
        // a logging-only reload warns (restart required) and does
        // nothing on the live connection — in particular no route push.
        let cfg = base_config();
        let mut new = base_config();
        new.log.level = jumar_common::logging::LogLevel::Debug;
        let impact = reload_impact(&notice(new), &cfg);
        match impact.plan() {
            ReloadPlan::Apply {
                update_timing,
                push_routes,
            } => {
                assert!(!update_timing);
                assert!(!push_routes, "logging-only change must not push routes");
            }
            ReloadPlan::Reconnect { .. } => panic!("logging change must not reconnect"),
        }
    }

    #[test]
    fn reload_plan_routes_only_change_pushes_snapshot() {
        // a routes-only reload pushes exactly one snapshot and
        // touches neither timing nor the connection.
        let cfg = base_config();
        let mut new = base_config();
        new.routes = vec![route("app.example.com", "127.0.0.1:3000")];
        let impact = reload_impact(&notice(new), &cfg);
        assert!(impact.routes_changed);
        match impact.plan() {
            ReloadPlan::Apply {
                update_timing,
                push_routes,
            } => {
                assert!(!update_timing);
                assert!(push_routes);
            }
            ReloadPlan::Reconnect { .. } => panic!("routes change must not reconnect"),
        }
    }

    #[test]
    fn reload_plan_identity_change_reconnects() {
        let cfg = base_config();
        let mut new = base_config();
        new.client_id = "other".to_string();
        let impact = reload_impact(&notice(new), &cfg);
        match impact.plan() {
            ReloadPlan::Reconnect { identity_changed } => assert!(identity_changed),
            ReloadPlan::Apply { .. } => panic!("identity change must reconnect"),
        }
    }

    #[test]
    fn reload_impact_stream_idle_timeout_is_live_timing() {
        // the idle timeout goes through UpdateTiming — new streams
        // get the new value, no reconnect.
        let cfg = base_config();
        let mut new = base_config();
        new.stream_idle_timeout_secs = 60;
        let impact = reload_impact(&notice(new), &cfg);
        assert!(!impact.reconnect());
        assert!(impact.timing_changed);
    }

    #[test]
    fn reload_impact_backend_and_liveness_timeouts_are_live_timing() {
        let cfg = base_config();
        let mut new = base_config();
        new.backend_connect_timeout_secs = 10;
        new.liveness_timeout_secs = 60;
        let impact = reload_impact(&notice(new), &cfg);
        assert!(!impact.reconnect());
        assert!(impact.timing_changed);
    }

    #[test]
    fn reload_impact_expected_visitors_reconnects() {
        // the derived inbound limits back
        // once-created state (the semaphore / the rate bucket) — a
        // change of the base knob reconnects (without being an
        // identity change).
        let cfg = base_config();
        let mut new = base_config();
        new.expected_visitors_per_client = 32;
        let impact = reload_impact(&notice(new), &cfg);
        assert!(impact.reconnect());
        assert!(!impact.identity_changed);
        assert!(impact.inbound_limit_changed);
    }

    #[test]
    fn expected_visitors_per_client_defaults_and_derives() {
        // absent → 64, deriving 256 streams / 512 per
        // second (≈ the pre-0.5 defaults of 256 / 500).
        let base = "server_addr = \"jumar.example.com\"\nclient_id = \"c\"\ntoken = \"0123456789abcdef0123456789abcdef\"\n";
        let routes = "\n[[routes]]\nedge = \"app.example.com\"\nbackend = \"127.0.0.1:3000\"\n";
        let parse = |toml: &str| {
            jumar_common::startup::load_config_str::<crate::config::RawClientConfig>(toml, "test")
                .unwrap()
                .into_validated()
                .unwrap()
        };
        let cfg: ClientConfig = parse(&format!("{base}{routes}"));
        assert_eq!(cfg.expected_visitors_per_client, 64);
        assert_eq!(cfg.max_inbound_streams(), 256);
        assert_eq!(cfg.max_inbound_streams_per_sec(), 512);
        let cfg: ClientConfig = parse(&format!(
            "{base}expected_visitors_per_client = 10\n{routes}"
        ));
        assert_eq!(cfg.max_inbound_streams(), 40);
        assert_eq!(cfg.max_inbound_streams_per_sec(), 80);
    }

    #[test]
    fn reload_impact_identity_change_reconnects() {
        let cfg = base_config();
        let mut new = base_config();
        new.token = "ffffffffffffffffffffffffffffffff".to_string();
        let impact = reload_impact(&notice(new), &cfg);
        assert!(impact.reconnect());
        assert!(impact.identity_changed);
    }
}
