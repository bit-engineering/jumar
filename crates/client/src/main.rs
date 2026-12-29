//! jumar client — agent component.
//!
//! Connects to the edge's HTTPS port with TLS, performs the v4 control
//! handshake (HTTP Upgrade + Bearer token + version negotiation only, see
//! docs/PROTOCOL.md), then serves tunneled request streams by piping them
//! to the local backends. Route changes are pushed as RouteSnapshots on
//! the live control stream (#91); identity changes tear the connection
//! down first and redial. Reconnects with backoff when the connection
//! drops.

mod backend;
mod config;
mod connection;
mod handshake;
mod reload;

use jumar_common::logging::{error, info, warn};
use std::sync::Arc;
use std::time::Duration;

use crate::config::{ClientConfig, RouteConfig};

use connection::{run_connection, ConnCommand};

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Upper bound for a server-directed Retry-After delay (#21), so a
/// malicious server cannot park the client indefinitely.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

/// #111/#120: does this reload notice change the connection identity
/// (server/token/label/CA path, or CA content at the same path)? Identity
/// changes tear the connection down first; routes-only changes are pushed
/// on the live stream.
fn is_identity_change(notice: &reload::ReloadNotice, config: &ClientConfig) -> bool {
    let new_config = &notice.config;
    new_config.server_addr != config.server_addr
        || new_config.token != config.token
        || new_config.client_id != config.client_id
        || new_config.ca_cert != config.ca_cert
        || new_config.ca_cert_only != config.ca_cert_only
        || notice.ca_content_changed
}

/// #121/#151: how a reloaded config affects the live connection.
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
    /// #247: the route list itself changed — only then is a snapshot
    /// push warranted (a timing- or logging-only reload must not push
    /// an identical snapshot and claim a routes reload).
    timing_changed: bool,
    routes_changed: bool,
    /// #172: logging (level/format) is installed ONCE at startup — a
    /// live reload cannot apply it, so it is classified separately and
    /// warned about instead of being misreported as a routes-only
    /// reload.
    logging_changed: bool,
}

/// What a reload requires on the LIVE connection (#247): one explicit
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
    let new = &notice.config;
    ReloadImpact {
        identity_changed: is_identity_change(notice, config),
        inbound_limit_changed: new.expected_visitors_per_client
            != config.expected_visitors_per_client,
        timing_changed: new.backend_connect_timeout_secs != config.backend_connect_timeout_secs
            || new.liveness_timeout_secs != config.liveness_timeout_secs
            || new.stream_idle_timeout_secs != config.stream_idle_timeout_secs,
        routes_changed: new.routes != config.routes,
        logging_changed: new.log != config.log,
    }
}

/// #172/#194: classify a reload AND warn when it changes logging
/// (level/format are installed once at startup — a live reload cannot
/// apply them, so the operator must be told a restart is required).
/// Used by EVERY config-assignment path so no path misreports a
/// logging-only change as an applied routes reload or drops it
/// silently.
fn classify_reload(notice: &reload::ReloadNotice, config: &ClientConfig) -> ReloadImpact {
    let impact = reload_impact(notice, config);
    if impact.logging_changed {
        warn!(
            "logging config changed — restart required to apply (level/format are installed once at startup, #172)"
        );
    }
    impact
}

/// #194: apply a reload notice while NO connection task exists (the
/// no-task pickup and the backoff interruption) — the next dial uses
/// the new config directly, so only classification and the logging
/// warning matter. Returns the impact for the caller's log message.
fn pickup_reload(
    notice: &reload::ReloadNotice,
    config: &mut ClientConfig,
    routes: &mut Arc<Vec<RouteConfig>>,
) -> ReloadImpact {
    let impact = classify_reload(notice, config);
    *config = notice.config.clone();
    *routes = Arc::new(config.routes.clone());
    impact
}

/// #245: fold a drained batch of watcher events into the single
/// ReloadNotice main classifies — drain-and-fold coalescing replaces
/// the watch channel's latest-value semantics. The LAST event's config
/// wins (a save storm must not apply intermediate configs) and the CA
/// flag is OR-ed (any CaChanged in the batch means one identity
/// teardown — exactly one per drained batch, never one per event).
fn fold_reload_events(events: Vec<reload::ReloadEvent>) -> reload::ReloadNotice {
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

/// #224/#245: marker for "the config watcher is gone" (all senders
/// dropped). Every supervisor path treats it identically: log loudly
/// and exit(1) so the operator's supervisor (Docker/systemd) restarts
/// the client — a dead watcher must never spin the select loop or
/// silently disable reloads. Exiting without applying still-queued
/// events loses nothing: the restart re-reads the config and CA bytes
/// from disk at startup (#152 seeding) and every dial re-reads the CA
/// file, so the restarted client converges on the on-disk state.
#[derive(Debug)]
struct WatcherGone;

/// #245: drain every event queued after `first` and fold the whole
/// batch into one notice. Returns Err(WatcherGone) when the queue is
/// fully drained and all senders are gone (#224).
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

/// #245: non-blocking drain of the whole reload queue (the Dial state,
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

/// #224: the watcher is gone — exit loudly so the supervisor restarts
/// the client (and with it the watcher).
fn exit_watcher_gone() -> ! {
    error!("config watcher gone — exiting so the supervisor restarts the client");
    std::process::exit(1);
}

/// Supervisor state (#243): "no task" meant both the initial dial and
/// the post-backoff redial, and the backoff slept inline inside the
/// task-completed arm. One enum makes the three states explicit.
enum Supervisor {
    /// No connection task: dial now (initial or post-backoff).
    Dial,
    /// Sleeping before the redial; reloads still apply (#120).
    Backoff { deadline: std::time::Instant },
    /// Connection task live.
    Connected {
        task: tokio::task::JoinHandle<(bool, Option<Duration>)>,
        cmd_tx: tokio::sync::mpsc::Sender<ConnCommand>,
    },
}

#[tokio::main]
async fn main() {
    // Process-level rustls provider (ring) — also used by ureq for the
    // self-update download (#38). Must be installed before any TLS use.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let path = match jumar_common::startup::parse_arg(
        "jumar-client",
        std::env::args().nth(1),
        std::env::args().nth(2),
        "client.toml",
    ) {
        jumar_common::startup::Action::Exit => return,
        jumar_common::startup::Action::ExitFailure => std::process::exit(1),
        jumar_common::startup::Action::Config(p) => p,
    };
    // #152: read the config ONCE and parse the very bytes read — the same
    // bytes seed the reload watcher's baseline, so a write racing the
    // watcher startup is detected as a change instead of being latched
    // as "already applied" (the #140 pattern, applied at initialization).
    // #205/#206: async capped read — a huge/sparse file at the config
    // path must not be read whole into memory at startup either.
    let raw_config = match jumar_common::fsutil::read_file_capped_async(
        &path,
        jumar_common::fsutil::MAX_CONFIG_BYTES,
    )
    .await
    {
        Ok(bytes) => String::from_utf8(bytes).unwrap_or_else(|e| {
            // #76: pre-init — no logging subscriber yet, error! would be dropped.
            eprintln!("config {path} is not valid UTF-8: {e}");
            std::process::exit(1);
        }),
        Err(e) => {
            // #76: pre-init — no logging subscriber yet, error! would be dropped.
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    let mut config: ClientConfig = jumar_common::startup::load_config_str(&raw_config, &path)
        .unwrap_or_else(|e| {
            // #76: pre-init — no logging subscriber yet, error! would be dropped.
            eprintln!("{e}");
            std::process::exit(1);
        });
    if let Err(e) = crate::config::validate_client_config(&config) {
        // #76: pre-init, see above.
        eprintln!("invalid config {path}: {e}");
        std::process::exit(1);
    }

    // #4: structured logging — installed once the config is known.
    jumar_common::logging::init(&config.log);
    // #84: first log line — build info, so a stale binary is obvious in
    // logs and test output. The JUMAR_GIT_* vars come from this crate's
    // build.rs (env! only sees the compiling crate's variables).
    jumar_common::build_info::log_build_info(
        env!("CARGO_PKG_NAME"),
        env!("JUMAR_GIT_COMMIT"),
        env!("JUMAR_GIT_COMMITTED_AT"),
        env!("JUMAR_GIT_DIRTY"),
    );
    // #77: the config holds the plaintext token — warn if it is
    // readable by group/others (after init; pre-init warn! is dropped).
    jumar_common::startup::warn_if_config_exposed(&path);

    // #34: graceful shutdown on SIGTERM/SIGINT. The client usually runs as
    // PID 1 in its container, and the kernel only delivers signals to PID 1
    // when a handler is installed — without this, docker stop waits out the
    // full SIGKILL grace period. Direct exit is fine: the client is
    // stateless and simply redials on the next start.
    #[cfg(unix)]
    jumar_common::startup::spawn_exit_on_signal();

    info!("jumar-client");
    info!("  server   : {} ({})", config.server_addr, config.client_id);
    for route in &config.routes {
        info!(
            "  route    : {} -> {}",
            jumar_common::format_edge(&route.edge),
            route.backend
        );
    }

    // #6/#91/#245: live config reload. The watcher pushes validated new
    // configs as events on a BOUNDED mpsc queue; main drains each batch
    // and folds it into one notice (last config wins, CA flag OR-ed) — a
    // save storm coalesces instead of causing redundant reconnects.
    // Routes-only changes are pushed as a RouteSnapshot on the LIVE
    // control stream (no reconnect, #91); identity changes
    // (token/label/server/CA) tear the connection down first and redial —
    // a live old connection would win probe-first arbitration or leak its
    // routes under a new label (#91 amendment).
    let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel::<reload::ReloadEvent>(8);
    // #152: the CA bytes this startup loaded seed the watcher's CA
    // baseline — a change racing the watcher startup is detected as an
    // identity change instead of being latched as already-applied.
    // (Connections re-read the CA file per dial; a difference from these
    // bytes surfaces as a watcher notice and a teardown+redial.)
    // #171: capped read (mirrors the server's #161) — a huge/sparse file
    // at the CA path must not be read whole at startup either.
    // #205: async variant — the whole open+fstat+read runs inside one
    // deadline with a race-free non-regular-file check.
    let initial_ca = match config.ca_cert.as_deref() {
        Some(p) => {
            jumar_common::fsutil::read_file_capped_async(p, jumar_common::fsutil::MAX_PEM_BYTES)
                .await
                .ok()
        }
        None => None,
    };
    // #225: supervise the watcher — #224 exits when its sender drops;
    // this additionally logs a panic itself before the exit.
    jumar_common::startup::supervise(
        "config-watcher",
        reload::spawn_config_watcher(
            std::path::PathBuf::from(&path),
            config.clone(),
            raw_config.into_bytes(),
            initial_ca,
            reload_tx,
        ),
        jumar_common::startup::SupervisePolicy::ExitProcess,
    );

    let mut routes = Arc::new(config.routes.clone());
    let mut backoff = MIN_BACKOFF;
    let mut state = Supervisor::Dial;
    loop {
        match std::mem::replace(&mut state, Supervisor::Dial) {
            // No live connection: (re)dial with the current config.
            Supervisor::Dial => {
                // #245: pick up reloads queued while backing off —
                // non-blocking drain-and-fold (the mpsc replacement for
                // the watch channel's has_changed/borrow_and_update).
                // Unlike the old Dial path (which silently ignored a gone
                // watcher via has_changed().unwrap_or(false)), a gone
                // watcher is loud here too (#224).
                match drain_reload_queue(&mut reload_rx) {
                    None => {}
                    Some(Err(WatcherGone)) => exit_watcher_gone(),
                    Some(Ok(notice)) => {
                        // #194: classify + warn consistently with the
                        // connected path — a logging-only change must not
                        // pass silently here either.
                        let _ = pickup_reload(&notice, &mut config, &mut routes);
                        backoff = MIN_BACKOFF;
                    }
                }
                let (tx, rx) = tokio::sync::mpsc::channel(8);
                let task = tokio::spawn(run_connection(config.clone(), routes.clone(), rx));
                state = Supervisor::Connected { task, cmd_tx: tx };
            }
            // #120: sleeping before the redial; reloads still apply. An
            // IDENTITY change (corrected token/CA/server/label) interrupts
            // the backoff — the operator must not wait out up to
            // MAX_RETRY_AFTER for a credential fix; routes-only changes
            // apply without defeating the backoff.
            Supervisor::Backoff { deadline } => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    state = Supervisor::Dial;
                    continue;
                }
                // Record which branch fired; handle after the select.
                let mut reload_fired: Option<Option<reload::ReloadEvent>> = None;
                tokio::select! {
                    _ = tokio::time::sleep(remaining) => {}
                    res = reload_rx.recv() => { reload_fired = Some(res); }
                }
                match reload_fired {
                    None => state = Supervisor::Dial,
                    // #224: all senders dropped — exit loudly so the
                    // supervisor restarts the client (silently sleeping on
                    // would leave reload dead).
                    Some(None) => exit_watcher_gone(),
                    Some(Some(event)) => match fold_drained(event, &mut reload_rx) {
                        Err(WatcherGone) => exit_watcher_gone(),
                        Ok(notice) => {
                            // #194: same classification as the connected
                            // path — a logging-only change must not be
                            // reported as an applied routes reload.
                            let impact = pickup_reload(&notice, &mut config, &mut routes);
                            if impact.identity_changed {
                                info!("identity config reloaded during backoff — reconnecting immediately (#120)");
                                backoff = MIN_BACKOFF;
                                state = Supervisor::Dial;
                            } else {
                                info!("config reloaded during backoff — applied, backoff continues (#120)");
                                state = Supervisor::Backoff { deadline };
                            }
                        }
                    },
                }
            }
            Supervisor::Connected { mut task, cmd_tx } => {
                // Record which branch fired; handle after the select so
                // the task/cmd_tx borrows are released before they move
                // back into the state.
                let mut task_done: Option<
                    Result<(bool, Option<Duration>), tokio::task::JoinError>,
                > = None;
                let mut reload_fired: Option<Option<reload::ReloadEvent>> = None;
                tokio::select! {
                    res = &mut task => { task_done = Some(res); }
                    res = reload_rx.recv() => { reload_fired = Some(res); }
                }
                if let Some(res) = task_done {
                    let (was_connected, retry_after) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            // #225: a panicked connection task was silently
                            // treated as an ordinary failed dial.
                            error!("connection task failed: {e}");
                            (false, None)
                        }
                    };
                    if was_connected {
                        backoff = MIN_BACKOFF; // reset after a successful connection
                    }
                    // #21: a server-directed Retry-After wins over the
                    // exponential backoff (clamped to a sane range);
                    // otherwise back off exponentially.
                    let delay = match retry_after {
                        Some(d) => d.clamp(MIN_BACKOFF, MAX_RETRY_AFTER),
                        None => backoff,
                    };
                    info!("reconnecting in {delay:?}");
                    // #243: the next backoff value is fixed now; an
                    // identity reload during the Backoff state resets it
                    // to MIN_BACKOFF there (the old `interrupted` flag).
                    backoff = if retry_after.is_some() {
                        MIN_BACKOFF
                    } else {
                        std::cmp::min(backoff * 2, MAX_BACKOFF)
                    };
                    state = Supervisor::Backoff {
                        deadline: std::time::Instant::now() + delay,
                    };
                } else if let Some(res) = reload_fired {
                    match res {
                        // #224: all senders dropped — a dead watcher would
                        // otherwise make recv() return None immediately
                        // forever and spin the select loop at 100% CPU.
                        None => exit_watcher_gone(),
                        Some(event) => match fold_drained(event, &mut reload_rx) {
                            Err(WatcherGone) => exit_watcher_gone(),
                            Ok(notice) => {
                                // #121/#151/#194: classify the reload before
                                // the config assignment below (the shared
                                // helper also warns about logging changes,
                                // #172).
                                let impact = classify_reload(&notice, &config);
                                config = notice.config;
                                routes = Arc::new(config.routes.clone());
                                // #247: one explicit plan — a timing- or
                                // logging-only reload must not push an
                                // identical route snapshot.
                                match impact.plan() {
                                    ReloadPlan::Reconnect { identity_changed } => {
                                        // Tear down first, then redial (#91
                                        // amendment): a live old connection
                                        // would win arbitration against the
                                        // new one, and a new label is a new
                                        // owner key whose old routes would
                                        // leak (#88 class).
                                        if identity_changed {
                                            info!("config reloaded with new identity — tearing down and redialing");
                                        } else {
                                            info!(
                                                "expected_visitors_per_client changed — tearing down and redialing (#151)"
                                            );
                                        }
                                        let _ = cmd_tx.send(ConnCommand::Shutdown).await;
                                        backoff = MIN_BACKOFF;
                                    }
                                    ReloadPlan::Apply {
                                        update_timing,
                                        push_routes,
                                    } => {
                                        if update_timing {
                                            let _ = cmd_tx
                                                .send(ConnCommand::UpdateTiming {
                                                    backend_connect_timeout_secs: config
                                                        .backend_connect_timeout_secs,
                                                    liveness_timeout_secs: config
                                                        .liveness_timeout_secs,
                                                    stream_idle_timeout_secs: config
                                                        .stream_idle_timeout_secs,
                                                })
                                                .await;
                                        }
                                        if push_routes {
                                            // Push a snapshot on the live
                                            // control stream — no reconnect,
                                            // no routing gap. (If no
                                            // connection is live, the redial
                                            // picks the new routes up.)
                                            info!(
                                                "config reloaded — pushing new route snapshot (#91)"
                                            );
                                            let _ = cmd_tx
                                                .send(ConnCommand::PushRoutes(routes.clone()))
                                                .await;
                                        } else if !update_timing {
                                            // Logging-only (or no effective)
                                            // change: the classification
                                            // already warned about the
                                            // logging part; nothing to do
                                            // live.
                                            info!(
                                                "config reloaded — no live-connection change needed"
                                            );
                                        }
                                    }
                                }
                                state = Supervisor::Connected { task, cmd_tx };
                            }
                        },
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> ClientConfig {
        ClientConfig {
            server_addr: "jumar.example.com".to_string(),
            client_id: "test-client".to_string(),
            token: "0123456789abcdef0123456789abcdef".to_string(),
            ca_cert: None,
            ca_cert_only: false,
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
        // #224/#245 regression: once all senders are dropped, recv()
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
        // #245: a drained batch folds into ONE notice — the last config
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
        // #245: several events queued before main drains (a save storm)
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
        // #194: the no-task/backoff pickup must classify a logging-only
        // change exactly like the connected path (warn: restart
        // required) instead of silently applying it.
        let mut cfg = base_config();
        let mut routes = Arc::new(cfg.routes.clone());
        let mut new = base_config();
        new.log.level = jumar_common::logging::LogLevel::Debug;
        let impact = pickup_reload(&notice(new), &mut cfg, &mut routes);
        assert!(impact.logging_changed, "logging change must be classified");
        assert!(!impact.reconnect());
        assert_eq!(cfg.log.level, jumar_common::logging::LogLevel::Debug);
    }

    #[test]
    fn pickup_reload_routes_only_change_is_not_a_logging_change() {
        // #194: a routes-only change through the no-task/backoff pickup
        // must NOT raise the logging warning and must update the routes.
        let mut cfg = base_config();
        let mut routes = Arc::new(cfg.routes.clone());
        let mut new = base_config();
        new.routes = vec![route("app.example.com", "127.0.0.1:3000")];
        let impact = pickup_reload(&notice(new), &mut cfg, &mut routes);
        assert!(!impact.logging_changed);
        assert!(!impact.reconnect());
        assert_eq!(routes.len(), 1);
        assert_eq!(cfg.routes.len(), 1);
    }

    #[test]
    fn reload_impact_logging_change_is_classified_not_ignored() {
        // #172: a log-level/format edit must be classified as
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
        // #247: a timing-only reload updates timing on the live task but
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
        // #247: a logging-only reload warns (restart required) and does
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
        // #247: a routes-only reload pushes exactly one snapshot and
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
        // #151: the idle timeout goes through UpdateTiming — new streams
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
        // #151/#167/#176 step 4: the derived inbound limits back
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
        // #176 step 4: absent → 64, deriving 256 streams / 512 per
        // second (≈ the pre-0.5 defaults of 256 / 500).
        let minimal = "server_addr = \"jumar.example.com\"\nclient_id = \"c\"\ntoken = \"0123456789abcdef0123456789abcdef\"\nroutes = []";
        let cfg: ClientConfig = jumar_common::startup::load_config_str(minimal, "test").unwrap();
        assert_eq!(cfg.expected_visitors_per_client, 64);
        assert_eq!(cfg.max_inbound_streams(), 256);
        assert_eq!(cfg.max_inbound_streams_per_sec(), 512);
        let cfg: ClientConfig = jumar_common::startup::load_config_str(
            &format!("{minimal}\nexpected_visitors_per_client = 10"),
            "test",
        )
        .unwrap();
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
