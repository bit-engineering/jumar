//! jumar client — agent component.
//!
//! Connects to the edge's HTTPS port with TLS, performs the v4 control
//! handshake (HTTP Upgrade + Bearer token + version negotiation only, see
//! docs/PROTOCOL.md), then serves tunneled request streams by piping them
//! to the local backends. Route changes are pushed as RouteSnapshots on
//! the live control stream (PROTOCOL.md §4.2); identity changes tear the connection
//! down first and redial. Reconnects with backoff when the connection
//! drops.

mod backend;
mod config;
mod connection;
mod dial;
mod handshake;
mod reload;
mod supervisor;

use crate::config::ClientConfig;
use jumar_common::logging::{error, info};

#[tokio::main]
async fn main() {
    // Process-level rustls provider (ring) — also used by ureq for the
    // self-update download. Must be installed before any TLS use.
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
    // read the config ONCE and parse the very bytes read — the same
    // bytes seed the reload watcher's baseline, so a write racing the
    // watcher startup is detected as a change instead of being latched
    // as "already applied". One shared loader (capped, FIFO-safe,
    // deadline-bounded read + UTF-8 check + parse).
    let (raw_config, raw_config_bytes): (crate::config::RawClientConfig, Vec<u8>) =
        match jumar_common::startup::load_config_bytes_async(&path).await {
            Ok(v) => v,
            Err(e) => {
                // pre-init — no logging subscriber yet, error! would be dropped.
                eprintln!("{}", jumar_common::logging::error_chain(&e));
                std::process::exit(1);
            }
        };
    // validate + convert into the typed runtime config (the raw CA
    // pair becomes the CaTrust enum here).
    let config: ClientConfig = match raw_config.into_validated() {
        Ok(c) => c,
        Err(e) => {
            // pre-init, see above.
            eprintln!(
                "invalid config {path}: {}",
                jumar_common::logging::error_chain(&e)
            );
            std::process::exit(1);
        }
    };

    // structured logging — installed once the config is known.
    jumar_common::logging::init(&config.log);
    // first log line — build info, so a stale binary is obvious in
    // logs and test output. The JUMAR_GIT_* vars come from this crate's
    // build.rs (env! only sees the compiling crate's variables).
    jumar_common::build_info::log_build_info(
        env!("CARGO_PKG_NAME"),
        env!("JUMAR_GIT_COMMIT"),
        env!("JUMAR_GIT_COMMITTED_AT"),
        env!("JUMAR_GIT_DIRTY"),
    );
    // the config holds the plaintext token — warn if it is
    // readable by group/others (after init; pre-init warn! is dropped).
    jumar_common::startup::warn_if_config_exposed(&path);

    // graceful shutdown on SIGTERM/SIGINT. The client usually runs as
    // PID 1 in its container, and the kernel only delivers signals to PID 1
    // when a handler is installed — without this, docker stop waits out the
    // full SIGKILL grace period. Direct exit is fine: the client is
    // stateless and simply redials on the next start.
    #[cfg(unix)]
    if let Err(e) = jumar_common::startup::spawn_exit_on_signal() {
        // a missing shutdown handler must fail startup loudly —
        // docker stop would otherwise wait out the SIGKILL grace
        // period on every stop.
        error!("cannot install signal handlers: {e}");
        std::process::exit(1);
    }

    info!("jumar-client");
    info!("  server   : {} ({})", config.server_addr, config.client_id);
    for route in &config.routes {
        info!(
            "  route    : {} -> {}",
            jumar_common::format_edge(&route.edge),
            route.backend
        );
    }

    // live config reload. The watcher pushes validated new
    // configs as events on a BOUNDED mpsc queue; main drains each batch
    // and folds it into one notice (last config wins, CA flag OR-ed) — a
    // save storm coalesces instead of causing redundant reconnects.
    // Routes-only changes are pushed as a RouteSnapshot on the LIVE
    // control stream (no reconnect, PROTOCOL.md §4.2); identity changes
    // (token/label/server/CA) tear the connection down first and redial —
    // a live old connection would win probe-first arbitration or leak its
    // routes under a new label (PROTOCOL.md §8).
    let (reload_tx, reload_rx) = tokio::sync::mpsc::channel::<reload::ReloadEvent>(8);
    // the CA bytes this startup loaded seed the watcher's CA
    // baseline — a change racing the watcher startup is detected as an
    // identity change instead of being latched as already-applied.
    // (Connections re-read the CA file per dial; a difference from these
    // bytes surfaces as a watcher notice and a teardown+redial.)
    // A configured CA that fails to read here is FATAL, not "no CA":
    // every dial would fail closed anyway, and seeding the baseline
    // with the failure would conflate it with an absent CA — a later
    // revocation would then compare None == None and stay silent
    // while the old-CA connection lives on.
    // capped read (mirrors the server's) — a huge/sparse file
    // at the CA path must not be read whole at startup either.
    // async variant — the whole open+fstat+read runs inside one
    // deadline with a race-free non-regular-file check.
    let initial_ca = match config.ca_trust.path() {
        Some(p) => {
            match jumar_common::fsutil::read_file_capped_async(
                p,
                jumar_common::fsutil::MAX_PEM_BYTES,
            )
            .await
            {
                Ok(bytes) => Some(bytes),
                Err(e) => {
                    // pre-init — no logging subscriber yet, eprintln.
                    eprintln!(
                        "cannot read CA certificate {p}: {}",
                        jumar_common::logging::error_chain(&e)
                    );
                    std::process::exit(1);
                }
            }
        }
        None => None,
    };
    // supervise the watcher — exits when its sender drops;
    // this additionally logs a panic itself before the exit.
    jumar_common::startup::supervise(
        "config-watcher",
        reload::spawn_config_watcher(
            std::path::PathBuf::from(&path),
            config.clone(),
            raw_config_bytes,
            initial_ca,
            reload_tx,
        ),
        jumar_common::startup::SupervisePolicy::ExitProcess,
    );

    let mut ctx = supervisor::SupervisorCtx::new(config, reload_rx);
    let mut state = supervisor::Supervisor::Dial;
    loop {
        state = state.step(&mut ctx).await;
    }
}
