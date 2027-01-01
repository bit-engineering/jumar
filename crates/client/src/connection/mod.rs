//! One control connection (v4, PROTOCOL.md §3): establish the dial/TLS/handshake
//! ([`connect`]), then drive the control channel and the inbound data plane
//! ([`control_driver`], [`inbound`]) until a teardown reason. Route changes
//! are pushed as RouteSnapshots on the live stream; identity changes tear
//! the connection down first.

mod connect;
mod control_driver;
mod inbound;

pub use control_driver::ConnCommand;

use jumar_common::logging::{info, warn};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::ClientConfig;
use jumar_common::control::machine;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use connect::Established;

/// How one connection task ended: how long the connection was
/// REGISTERED (drives the backoff cadence — None = it never reached
/// ReadyForSnapshot: the dial failed or the peer never completed the
/// handshake, however long the attempt lived) and the server-directed
/// reconnect delay from a Retry-After header on 429/503, if any.
pub struct ConnectionEnd {
    pub connected_for: Option<Duration>,
    pub retry_after: Option<Duration>,
}

impl ConnectionEnd {
    /// An attempt that ended before the drive loop ran (shutdown during
    /// dial, a gone supervisor, or a setup failure after the transport
    /// was up): never registered, no server-directed delay.
    fn aborted() -> Self {
        Self {
            connected_for: None,
            retry_after: None,
        }
    }
}

/// Abort the reader task when the guard drops, so every exit path of
/// [`run_connection`] releases it without a manual `abort()` call that
/// a future path could forget. An explicit `drop(reader)` keeps the
/// current ordering where it matters (after the graceful close).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// One connection attempt. Returns how it ended (see [`ConnectionEnd`]).
pub async fn run_connection(
    config: ClientConfig,
    mut cmd_rx: mpsc::Receiver<ConnCommand>,
    shutdown: CancellationToken,
) -> ConnectionEnd {
    // one Arc is the connection's single config source; routes derive
    // from it (see ConnCommand::Apply).
    let config = Arc::new(config);
    let (established, deferred) = match dial_phase(&config, &mut cmd_rx, &shutdown).await {
        Ok(pair) => pair,
        Err(end) => return end,
    };
    let Established {
        host,
        port,
        edge_ip,
        mut conn,
        control,
    } = established;
    let StartedDriver {
        mut driver,
        reader,
        ctrl_rx,
    } = match start_driver(&config, host.clone(), port, edge_ip, control, &shutdown).await {
        Ok(started) => started,
        Err(end) => return end,
    };

    // a command stashed mid-dial (Apply) is delivered to the driver
    // now that the connection is up; a failure tears down like the
    // drive loop's own command handling.
    let reason = match deferred {
        Some(cmd) => match driver.handle_command(cmd) {
            Ok(()) => driver.drive(&mut conn, cmd_rx, ctrl_rx).await,
            Err(reason) => reason,
        },
        None => driver.drive(&mut conn, cmd_rx, ctrl_rx).await,
    };

    close_transport(&mut conn).await;
    // abort the reader only now — after the graceful close (the guard
    // covers every earlier exit path).
    drop(reader);
    // abort all request tasks — yamux's Drop for Connection does
    // not wake parked streams in the Closing/Closed states, so without
    // this the tasks (and their backend sockets/permits) would survive
    // the teardown and leak across reconnects. (JoinSet's own Drop would
    // abort them too; explicit is clearer.)
    driver.inbound_mut().abort_all();
    warn!(
        "connection to {host}:{port} ended: {}",
        jumar_common::logging::error_chain(&reason)
    );
    ConnectionEnd {
        connected_for: driver.registered_at().map(|t| t.elapsed()),
        retry_after: None,
    }
}

/// The control-channel write half the driver writes through.
type ControlWrite = tokio::io::WriteHalf<connect::ControlIo>;

/// The pieces [`start_driver`] hands to the drive phase.
struct StartedDriver {
    driver: control_driver::ClientDriver<ControlWrite>,
    reader: AbortOnDrop,
    ctrl_rx: mpsc::Receiver<jumar_common::control::channel::ReaderMsg<machine::ClientEvent>>,
}

/// The dial phase: race the establish future against the operator
/// shutdown and the command channel. An Apply that arrives mid-dial is
/// stashed and returned for post-establish delivery. Err is the
/// ConnectionEnd for an attempt that never established a control
/// channel.
async fn dial_phase(
    config: &Arc<ClientConfig>,
    cmd_rx: &mut mpsc::Receiver<ConnCommand>,
    shutdown: &CancellationToken,
) -> Result<(Established, Option<ConnCommand>), ConnectionEnd> {
    // Cancellation-aware dial: an operator shutdown (identity change)
    // while the attempt is still in flight aborts the dial instead of
    // parking the task until every phase timeout expires — it rides
    // the cancellation token, selected biased-first like the drive
    // loop. cmd_rx is ALWAYS polled too: a parked Apply must not mask
    // a gone supervisor. An Apply that arrives mid-dial is stashed and
    // delivered to the driver once the connection is up.
    let mut deferred: Option<ConnCommand> = None;
    let mut establish = std::pin::pin!(connect::establish(config));
    let established = loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                info!("shutdown during dial to {} — abandoning the attempt", config.server_addr);
                return Err(ConnectionEnd::aborted());
            }
            cmd = cmd_rx.recv() => {
                match dial_command(cmd, &mut deferred) {
                    DialCmd::Continue => {}
                    // the supervisor is gone — stop the attempt.
                    DialCmd::SupervisorGone => {
                        return Err(ConnectionEnd::aborted());
                    }
                }
            }
            r = &mut establish => break r,
        }
    };
    match established {
        Ok(e) => Ok((e, deferred)),
        Err(e) => {
            // one boundary log for the whole dial: the stage plus the
            // cause chain (Display carries context only).
            warn!(
                "dial to {} failed: {}",
                config.server_addr,
                jumar_common::logging::error_chain(&e)
            );
            Err(ConnectionEnd {
                // a control-stream-stage failure had the data plane up
                // only momentarily — far below any stability threshold.
                connected_for: e.was_connected().then_some(Duration::ZERO),
                retry_after: e.retry_after(),
            })
        }
    }
}

/// Set up the control channel on an established transport: the
/// sans-I/O machine, the driver, the reader task and the initial
/// sends (the Hello). Err is the ConnectionEnd for a setup failure —
/// the reader guard aborts the task on every such path.
async fn start_driver(
    config: &Arc<ClientConfig>,
    host: String,
    port: u16,
    edge_ip: Option<std::net::IpAddr>,
    control: connect::ControlIo,
    shutdown: &CancellationToken,
) -> Result<StartedDriver, ConnectionEnd> {
    let (ctrl_rd, ctrl_w) = tokio::io::split(control);
    // The stability timer starts at REGISTRATION (ReadyForSnapshot),
    // not here: a peer that accepts the connection but never completes
    // the handshake must not reset the backoff (the HelloAck deadline
    // bounds how long such an attempt can live).

    // The sans-I/O machine: construction emits the Hello.
    // the liveness timeout is configurable (was hardcoded 15 s via
    // Config::default()); the operator aligns it with the server's
    // limits.liveness_timeout_secs — the value is not negotiated.
    let (machine, initial) = machine::ClientMachine::new(
        config.machine_config(),
        Instant::now(),
        config.client_id.clone(),
        0,
        machine::NO_WAIT_CAP,
    );
    // bounded — a flooding server backs up against TCP instead of
    // growing this queue without bound.
    let (ctrl_tx, ctrl_rx) = mpsc::channel(32);
    let max_frame_payload = machine.config().max_frame_payload;
    let mut driver = control_driver::ClientDriver::new(
        config.clone(),
        host.clone(),
        port,
        edge_ip,
        machine,
        ctrl_w,
        shutdown.clone(),
    );
    // the reader hook records Pong arrivals into the driver's shared
    // read-time record (tick reconciliation).
    let reader = AbortOnDrop(control_driver::spawn_control_reader(
        ctrl_rd,
        ctrl_tx,
        max_frame_payload,
        driver.arrivals(),
    ));
    // Write the initial actions (the Hello) directly, then run the loop.
    // A fresh machine's initial actions are exactly one Hello send; any
    // other variant is a construction bug — handled loudly, not filtered
    // silently.
    for action in initial {
        let machine::ClientAction::Send { seq, msg } = action else {
            warn!("unexpected initial action on control stream to {host}:{port} — reconnecting");
            return Err(ConnectionEnd::aborted());
        };
        if driver.write_send(seq, &msg).await.is_err() {
            return Err(ConnectionEnd::aborted());
        }
        driver.feed_sent(seq);
    }
    Ok(StartedDriver {
        driver,
        reader,
        ctrl_rx,
    })
}

/// Flush + graceful close: a final frame (e.g. the SEQ_EXHAUSTED
/// farewell) must reach the socket before the connection is dropped.
/// Intentionally duplicated with the server's drain-and-close
/// (server/src/control/driver/run.rs, "Flush + graceful close") — a
/// close-handshake fix must land in BOTH copies.
async fn close_transport(conn: &mut connect::EdgeConn) {
    let flush = async {
        while let Some(Ok(_)) = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await {}
    };
    let _ = tokio::time::timeout(jumar_common::timing::CLOSE_DRAIN_TIMEOUT, flush).await;
    let _ = tokio::time::timeout(
        jumar_common::timing::CLOSE_TIMEOUT,
        futures::future::poll_fn(|cx| conn.poll_close(cx)),
    )
    .await;
}

/// What the dial loop does with one command received mid-dial.
#[derive(Debug, PartialEq, Eq)]
enum DialCmd {
    /// Keep dialing — an Apply was parked in `deferred`.
    Continue,
    /// Abandon the attempt: the supervisor is gone.
    SupervisorGone,
}

/// Handle one command received during the dial. An Apply is parked in
/// `deferred` for post-establish delivery — the latest replaces any
/// earlier one (applies are full state) — and a parked Apply never
/// masks a gone supervisor: the command channel is always polled while
/// the dial is in flight. An operator shutdown rides the cancellation
/// token, not this channel.
fn dial_command(cmd: Option<ConnCommand>, deferred: &mut Option<ConnCommand>) -> DialCmd {
    match cmd {
        Some(c) => {
            // Coalesce mid-dial Applies: the latest config wins, but
            // the delta flags OR together — two disjoint reloads during
            // ONE dial (routes-only then timing-only, or vice versa)
            // must both take effect at delivery. Over-applying is
            // safe: route pushes are full-state and idempotent, and
            // timing applies in place.
            *deferred = Some(match (deferred.take(), c) {
                (
                    Some(ConnCommand::Apply {
                        update_timing: old_timing,
                        push_routes: old_routes,
                        ..
                    }),
                    ConnCommand::Apply {
                        config,
                        update_timing,
                        push_routes,
                    },
                ) => ConnCommand::Apply {
                    config,
                    update_timing: old_timing || update_timing,
                    push_routes: old_routes || push_routes,
                },
                (_, c) => c,
            });
            DialCmd::Continue
        }
        None => DialCmd::SupervisorGone,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(client_id: &str) -> ConnCommand {
        apply_flags(client_id, true, true)
    }

    fn apply_flags(client_id: &str, update_timing: bool, push_routes: bool) -> ConnCommand {
        ConnCommand::Apply {
            config: Arc::new(ClientConfig {
                server_addr: "jumar.example.com".to_string(),
                client_id: client_id.to_string(),
                token: "0123456789abcdef0123456789abcdef".to_string(),
                ca_trust: crate::config::CaTrust::System,
                backend_connect_timeout_secs: 5,
                liveness_timeout_secs: 30,
                stream_idle_timeout_secs: 300,
                expected_visitors_per_client: 64,
                log: Default::default(),
                routes: vec![],
            }),
            update_timing,
            push_routes,
        }
    }

    #[test]
    fn gone_supervisor_abandons_the_dial_even_with_an_apply_parked() {
        let mut deferred = Some(apply("old"));
        assert_eq!(dial_command(None, &mut deferred), DialCmd::SupervisorGone);
    }

    #[test]
    fn applies_coalesce_to_the_latest() {
        let mut deferred = None;
        assert_eq!(
            dial_command(Some(apply("a")), &mut deferred),
            DialCmd::Continue
        );
        assert_eq!(
            dial_command(Some(apply("b")), &mut deferred),
            DialCmd::Continue
        );
        let Some(ConnCommand::Apply { config, .. }) = deferred else {
            panic!("expected a parked Apply");
        };
        assert_eq!(config.client_id, "b", "the latest Apply wins");
    }

    #[test]
    fn disjoint_reloads_coalesce_flags_routes_then_timing() {
        // Two disjoint reloads during ONE dial: routes-only first,
        // timing-only second. The latest config wins AND both deltas
        // must survive (previously the second Apply's flags replaced
        // the first, losing the routes push).
        let mut deferred = None;
        dial_command(Some(apply_flags("a", false, true)), &mut deferred);
        dial_command(Some(apply_flags("b", true, false)), &mut deferred);
        let Some(ConnCommand::Apply {
            config,
            update_timing,
            push_routes,
        }) = deferred
        else {
            panic!("expected a parked Apply");
        };
        assert_eq!(config.client_id, "b", "the latest config wins");
        assert!(update_timing, "the earlier timing delta survives");
        assert!(push_routes, "the earlier routes delta survives");
    }

    #[test]
    fn disjoint_reloads_coalesce_flags_timing_then_routes() {
        // The reversed ordering loses the timing update without the
        // flag OR-merge.
        let mut deferred = None;
        dial_command(Some(apply_flags("a", true, false)), &mut deferred);
        dial_command(Some(apply_flags("b", false, true)), &mut deferred);
        let Some(ConnCommand::Apply {
            config,
            update_timing,
            push_routes,
        }) = deferred
        else {
            panic!("expected a parked Apply");
        };
        assert_eq!(config.client_id, "b");
        assert!(update_timing && push_routes, "both disjoint deltas survive");
    }
}
