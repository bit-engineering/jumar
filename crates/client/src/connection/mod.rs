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

use connect::Established;

/// How one connection task ended: how long a connection existed
/// (drives the backoff cadence — None = the dial never got a
/// connection up) and the server-directed reconnect delay from a
/// Retry-After header on 429/503, if any.
pub struct ConnectionEnd {
    pub connected_for: Option<Duration>,
    pub retry_after: Option<Duration>,
}

/// One connection attempt. Returns how it ended (see [`ConnectionEnd`]).
pub async fn run_connection(
    config: ClientConfig,
    mut cmd_rx: mpsc::Receiver<ConnCommand>,
) -> ConnectionEnd {
    // one Arc is the connection's single config source; routes derive
    // from it (see ConnCommand::Apply).
    let config = Arc::new(config);
    // Cancellation-aware dial: a Shutdown queued while the attempt is
    // still in flight (operator identity change, supervisor reconnect)
    // aborts the dial instead of parking the task until every phase
    // timeout expires. An Apply that arrives mid-dial is stashed and
    // delivered to the driver once the connection is up.
    let mut deferred: Option<ConnCommand> = None;
    let mut establish = std::pin::pin!(connect::establish(&config));
    let established = loop {
        tokio::select! {
            r = &mut establish => break r,
            cmd = cmd_rx.recv(), if deferred.is_none() => {
                match cmd {
                    Some(ConnCommand::Shutdown) => {
                        info!("shutdown during dial to {} — abandoning the attempt", config.server_addr);
                        return ConnectionEnd {
                            connected_for: None,
                            retry_after: None,
                        };
                    }
                    Some(c) => deferred = Some(c),
                    // the supervisor is gone — stop the attempt.
                    None => {
                        return ConnectionEnd {
                            connected_for: None,
                            retry_after: None,
                        };
                    }
                }
            }
        }
    };
    let Established {
        host,
        port,
        edge_ip,
        mut conn,
        control,
    } = match established {
        Ok(e) => e,
        Err(e) => {
            // one boundary log for the whole dial: the stage plus the
            // cause chain (Display carries context only).
            warn!(
                "dial to {} failed: {}",
                config.server_addr,
                jumar_common::logging::error_chain(&e)
            );
            return ConnectionEnd {
                // a control-stream-stage failure had the data plane up
                // only momentarily — far below any stability threshold.
                connected_for: e.was_connected().then_some(Duration::ZERO),
                retry_after: e.retry_after(),
            };
        }
    };
    let (ctrl_rd, ctrl_w) = tokio::io::split(control);
    // from HERE the connection existed — the supervisor resets the
    // backoff only if it lived past the stability threshold.
    let established_at = Instant::now();

    // The sans-I/O machine: construction emits the Hello.
    // the liveness timeout is configurable (was hardcoded 15 s via
    // Config::default()); the operator aligns it with the server's
    // limits.liveness_timeout_secs — the value is not negotiated.
    let cfg = machine::Config {
        liveness_timeout: config.liveness_timeout(),
        ..machine::Config::default()
    };
    let (machine, initial) = machine::ClientMachine::new(
        cfg.clone(),
        Instant::now(),
        config.client_id.clone(),
        0,
        machine::NO_WAIT_CAP,
    );
    // bounded — a flooding server backs up against TCP instead of
    // growing this queue without bound.
    let (ctrl_tx, ctrl_rx) = mpsc::channel(32);
    let max_frame_payload = cfg.max_frame_payload;
    let mut driver = control_driver::ClientDriver::new(
        config.clone(),
        host.clone(),
        port,
        edge_ip,
        machine,
        cfg,
        ctrl_w,
    );
    // the reader hook records Pong arrivals into the driver's shared
    // read-time record (tick reconciliation).
    let reader = control_driver::spawn_control_reader(
        ctrl_rd,
        ctrl_tx,
        max_frame_payload,
        driver.arrivals(),
    );
    // Write the initial actions (the Hello) directly, then run the loop.
    // A fresh machine's initial actions are exactly one Hello send; any
    // other variant is a construction bug — handled loudly, not filtered
    // silently.
    for action in initial {
        let machine::ClientAction::Send { seq, msg } = action else {
            warn!("unexpected initial action on control stream to {host}:{port} — reconnecting");
            reader.abort();
            return ConnectionEnd {
                connected_for: Some(established_at.elapsed()),
                retry_after: None,
            };
        };
        if !driver.write_send(seq, &msg).await {
            reader.abort();
            return ConnectionEnd {
                connected_for: Some(established_at.elapsed()),
                retry_after: None,
            };
        }
    }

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

    // Flush + graceful close: a final frame (e.g. the SEQ_EXHAUSTED
    // farewell) must reach the socket before the connection is dropped.
    // Intentionally duplicated with the server's drain-and-close
    // (server/src/control/driver.rs, "Flush + graceful close"): common
    // stays transport-agnostic (no yamux dependency), so a close-
    // handshake fix must land in BOTH copies.
    let flush = async {
        while let Some(Ok(_)) = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await {}
    };
    let _ = tokio::time::timeout(jumar_common::timing::CLOSE_DRAIN_TIMEOUT, flush).await;
    let _ = tokio::time::timeout(
        jumar_common::timing::CLOSE_TIMEOUT,
        futures::future::poll_fn(|cx| conn.poll_close(cx)),
    )
    .await;

    reader.abort();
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
        connected_for: Some(established_at.elapsed()),
        retry_after: None,
    }
}
