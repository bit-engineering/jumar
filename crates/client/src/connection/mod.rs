//! One control connection (v4, PROTOCOL.md §3): establish the dial/TLS/handshake
//! ([`connect`]), then drive the control channel and the inbound data plane
//! ([`control_driver`], [`inbound`]) until a teardown reason. Route changes
//! are pushed as RouteSnapshots on the live stream; identity changes tear
//! the connection down first.

mod connect;
mod control_driver;
mod inbound;

pub use control_driver::ConnCommand;

use jumar_common::logging::warn;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::{ClientConfig, RouteConfig};
use jumar_common::control::machine;
use tokio::sync::mpsc;

use connect::Established;

/// One connection attempt. Returns (was_connected, server_retry_after):
/// the second element is the server-directed reconnect delay from a
/// Retry-After header on 429/503, if any.
pub async fn run_connection(
    config: ClientConfig,
    routes: Arc<Vec<RouteConfig>>,
    cmd_rx: mpsc::Receiver<ConnCommand>,
) -> (bool, Option<Duration>) {
    let Established {
        host,
        port,
        edge_ip,
        mut conn,
        control,
    } = match connect::establish(&config).await {
        Ok(e) => e,
        Err(f) => return (f.was_connected, f.retry_after),
    };
    let (ctrl_rd, ctrl_w) = tokio::io::split(control);

    // The sans-I/O machine: construction emits the Hello.
    // the liveness timeout is configurable (was hardcoded 15 s via
    // Config::default()); the operator aligns it with the server's
    // limits.liveness_timeout_secs — the value is not negotiated.
    let cfg = machine::Config {
        liveness_timeout: config.liveness_timeout(),
        ..machine::Config::default()
    };
    let (machine, initial) =
        machine::ClientMachine::new(cfg.clone(), Instant::now(), config.client_id.clone(), 0);
    // bounded — a flooding server backs up against TCP instead of
    // growing this queue without bound.
    let (ctrl_tx, ctrl_rx) = mpsc::channel(32);
    let reader = control_driver::spawn_control_reader(ctrl_rd, ctrl_tx, cfg.max_frame_payload);

    let mut driver = control_driver::ClientDriver::new(
        config,
        routes,
        host.clone(),
        port,
        edge_ip,
        machine,
        cfg,
        ctrl_w,
    );
    // Write the initial actions (the Hello) directly, then run the loop.
    if !driver.write_actions(initial).await {
        reader.abort();
        return (true, None);
    }

    let reason = driver.drive(&mut conn, cmd_rx, ctrl_rx).await;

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
    (true, None)
}
