//! jumar server — edge component.
//!
//! Terminates TLS on the configured sni-mode listeners (one or more
//! wildcard certificates, selected by SNI; unmatched SNI names are refused
//! at the handshake, #73/#83). Listeners route exclusively by the SNI name
//! under the (port, optional hostname) key (#66) — the edge never parses
//! visitor HTTP (#83). The reserved `control` address dispatches to the
//! v4 control channel (HTTP Upgrade with Bearer auth + version negotiation
//! only; identity and routes move into the protobuf control stream, #91)
//! on its configured port; passthrough listeners pipe raw TCP end-to-end.

mod accept;
mod admission;
mod arbiter;
mod arbitration;
mod config;
mod control;
mod edge;
mod edge_log;
mod http;
mod limits;

mod register;
mod state;
mod tls;

use jumar_common::logging::{error, info, warn};
use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::config::{AdmissionPolicy, ListenerMode, ServerConfig};
use arbiter::Arbiter;
use config::validate_config;
use edge_log::{EdgeLog, FLUSH_INTERVAL};
use jumar_common::control::machine;
use jumar_common::{format_edge, normalize_hostname, RouteKey};
use limits::{ConnLimiter, FailureTracker, RateLimiter};
use state::{Dest, Principal, RouteEntry, Shared};
use tls::{build_tls_config, spawn_pem_watcher, PendingReload};

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    // Process-level rustls provider (ring) — needed by the TLS stack
    // and by ureq for the self-update download (#38).
    // Must be installed before any TLS use, including the flags below.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let path = match jumar_common::startup::parse_arg(
        "jumar-server",
        std::env::args().nth(1),
        std::env::args().nth(2),
        "server.toml",
    ) {
        jumar_common::startup::Action::Exit => return,
        jumar_common::startup::Action::ExitFailure => std::process::exit(1),
        jumar_common::startup::Action::Config(p) => p,
    };
    let config: ServerConfig = jumar_common::startup::load_config(&path).unwrap_or_else(|e| {
        // #76: pre-init — no logging subscriber yet, error! would be dropped.
        eprintln!("{e}");
        std::process::exit(1);
    });
    if let Err(e) = validate_config(&config) {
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
    // #77: the config holds plaintext tokens — warn if it is readable
    // by group/others (after init; pre-init warn! is dropped).
    jumar_common::startup::warn_if_config_exposed(&path);

    // #25/#35: graceful shutdown on SIGTERM/SIGINT — installed early,
    // before the certificate retry loop, so docker stop does not wait out the
    // SIGKILL grace period even while certificates are still loading.
    // Exiting directly is fine: the routing table is in-memory and
    // clients re-register on reconnect.
    #[cfg(unix)]
    jumar_common::startup::spawn_exit_on_signal();

    // Certificate files may not be readable yet at startup (freshly mounted
    // volume, an external ACME client mid-renewal); retry with backoff
    // before giving up.
    let mut tls_config = None;
    let mut pending_reloads: Vec<PendingReload> = Vec::new();
    let mut wait = Duration::from_secs(2);
    for attempt in 1..=30 {
        match build_tls_config(&config).await {
            Ok((c, reloads)) => {
                tls_config = Some(c);
                pending_reloads = reloads;
                break;
            }
            Err(e) => {
                warn!("cannot load certificates (attempt {attempt}/30): {e}");
                tokio::time::sleep(wait).await;
                wait = std::cmp::min(wait * 2, Duration::from_secs(60));
            }
        }
    }
    let tls_config = tls_config.unwrap_or_else(|| std::process::exit(1));
    // #55: watch PEM certificate files so externally renewed certificates
    // are picked up without a restart. The watcher loop never exits
    // normally, so any exit means reloads stopped (e.g. a panic).
    // #272 (decision 7 of 9): ExitProcess — a dead watcher means certificate
    // reloads silently stop (the server would keep serving a stale cert
    // until expiry), so the operator's supervisor restarts the process.
    if let Some(handle) = spawn_pem_watcher(pending_reloads) {
        jumar_common::startup::supervise(
            "pem-watcher",
            handle,
            jumar_common::startup::SupervisePolicy::ExitProcess,
        );
    }

    // #66: the control route is preseeded under its (port, hostname) key —
    // exactly one route, on its configured sni-mode port. Lookups on
    // other ports or modes simply miss it (structural, no special-casing).
    let control_host = normalize_hostname(
        config
            .control
            .hostname
            .as_deref()
            .expect("control hostname validated at startup"),
    );
    let control_key = RouteKey {
        port: config.control.port,
        hostname: Some(control_host),
    };
    let mut routes = HashMap::new();
    routes.insert(
        control_key.clone(),
        RouteEntry {
            owner: None, // internal control route — unclaimable by clients
            dest: Dest::Control,
        },
    );
    let limits = config.limits.clone();
    // #58: token → principal lookup table, keyed by SHA-256(token) so raw
    // tokens never appear in map keys or debug output. #211: a rule may
    // configure the hash directly (token_sha256) instead of the plaintext. The principal id is
    // the rule's explicit `id`, defaulting to its array position (do not
    // reorder [[auth]] rules across a config reload).
    let mut principals = HashMap::new();
    for (i, rule) in config.auth.iter().enumerate() {
        principals.insert(
            rule.lookup_key(),
            Principal {
                id: crate::config::principal_id(rule, i),
                allowed_hostnames: rule.allowed_hostnames.clone(),
                allowed_tcp_ports: rule.allowed_tcp_ports.clone(),
            },
        );
    }
    // #62: port → listener mode, for registration-time allowlist checks.
    let listener_modes: HashMap<u16, ListenerMode> =
        config.listeners.iter().map(|l| (l.port, l.mode)).collect();
    // #174: ports whose admission is control_only — routes on them are
    // rejected at snapshot validation (port_not_routable).
    let control_only_ports: std::collections::HashSet<u16> = config
        .listeners
        .iter()
        .filter(|l| l.admission == AdmissionPolicy::ControlOnly)
        .map(|l| l.port)
        .collect();
    let control_cfg = machine::Config {
        liveness_timeout: limits.liveness_timeout(),
        ..machine::Config::default()
    };
    let shared = Arc::new(Shared {
        registry: crate::state::Registry::new(crate::state::RegistryState {
            conns: HashMap::new(),
            routes,
            generations: HashMap::new(),
        }),
        principals,
        listener_modes,
        control_only_ports,
        arbiter: Arbiter::spawn(&control_cfg),
        next_conn_id: AtomicU64::new(1),
        // #176 step 4: all caps derived from the three base knobs.
        control_semaphore: Arc::new(Semaphore::new(limits.max_control_connections())),
        data_semaphore: Arc::new(Semaphore::new(limits.max_data_connections())),
        handshake_semaphore: Arc::new(Semaphore::new(limits.max_control_handshakes())),
        principal_conns: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
        conn_limiter: Arc::new(ConnLimiter::new(limits.max_connections_per_ip())),
        handshake_limiter: Arc::new(ConnLimiter::new(limits.max_handshakes_per_ip())),
        conn_rate: RateLimiter::new(limits.conn_rate_per_sec as f64),
        control_rate: RateLimiter::new(limits.control_rate_per_min as f64 / 60.0),
        auth_failures: FailureTracker::new(
            crate::config::AUTH_FAIL_THRESHOLD,
            std::time::Duration::from_secs(crate::config::AUTH_FAIL_WINDOW_SECS),
        ),
        edge_log: Arc::new(EdgeLog::default()),
        limits,
    });

    // #183: one timer for all fixed-reason edge rejection summaries. The
    // task owns only the aggregator, not Shared, and flushes final partial
    // windows even when the flood stops.
    let edge_log = shared.edge_log.clone();
    // #225: supervise — a dead flusher silently stops all edge rejection
    // logging; log it (non-critical, no exit).
    jumar_common::startup::supervise(
        "edge-log-flusher",
        tokio::spawn(async move {
            let mut tick = tokio::time::interval_at(
                tokio::time::Instant::now() + FLUSH_INTERVAL,
                FLUSH_INTERVAL,
            );
            loop {
                tick.tick().await;
                edge_log.flush();
            }
        }),
        jumar_common::startup::SupervisePolicy::LogOnly,
    );

    info!("jumar-server");
    for l in &config.listeners {
        info!(
            "  listen   : {} ({}, admission {})",
            l.bind_addr(),
            l.mode.as_str(),
            l.admission.as_str()
        );
    }
    info!(
        "  control  : {} (sni-mode listener)",
        format_edge(&control_key)
    );
    for c in &config.certificates {
        info!(
            "  cert     : {} ({})",
            c.zone,
            c.cert_file.as_deref().unwrap_or("?")
        );
    }
    info!("  auth     : {} rule(s)", config.auth.len());

    // Kept as Arc<ServerConfig> (not a prebuilt acceptor): each connection
    // clones the config to wrap the cert resolver with an SniRecorder, so a
    // failed handshake can be logged with the requested SNI (see tls.rs).
    let tls_config = Arc::new(tls_config);

    // #62: one accept loop per configured listener, each dispatching by
    // its fixed mode. Bind failures are fatal (fail fast).
    for l in &config.listeners {
        let addr = l.bind_addr();
        let tcp = TcpListener::bind(&addr).await.unwrap_or_else(|e| {
            error!("cannot bind {addr}: {e}");
            std::process::exit(1);
        });
        let shared = shared.clone();
        let tls_config = tls_config.clone();
        let mode = l.mode;
        let port = l.port;
        let admission = l.admission;
        // #225: supervise — a panicked accept loop currently kills that
        // listener silently while main parks forever; exit so the
        // operator's supervisor restarts the server.
        jumar_common::startup::supervise(
            format!("accept-loop:{port}"),
            tokio::spawn(async move {
                accept::accept_loop(tcp, mode, port, admission, shared, tls_config).await;
            }),
            jumar_common::startup::SupervisePolicy::ExitProcess,
        );
    }

    info!("listening.");

    // The accept loops run in their own tasks; park forever. SIGTERM/SIGINT
    // exit directly (#25).
    std::future::pending::<()>().await;
}
