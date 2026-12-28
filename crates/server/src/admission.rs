//! ONE home for every permit and guard a connection holds
//! (#176 step 1: centralize, no behavior change).
//!
//! Rule: everything that RETURNS a permit/guard is acquired here —
//! semaphore permits, per-IP connection/handshake/stream guards, the
//! per-principal connection guard. Stateless checks (rate limiters,
//! failure counters) stay at their call sites until the hierarchical
//! limiter lands (step 2); budget creation (the per-connection stream
//! semaphore in drive_control_v4) stays with the driver until knob
//! derivation (step 4).
//!
//! The phase enum makes the connection's current budget explicit; every
//! transition is a function in this module, reviewable in one place.

use std::net::IpAddr;
use std::sync::Arc;

use tokio::sync::OwnedSemaphorePermit;

use jumar_common::AdmissionPolicy;

use crate::edge_log::EdgeRejectReason;
use crate::limits::{ConnGuard, ConnLimiter, IpStreamPermit};
use crate::state::{ClientDest, PrincipalConnGuard, Shared};

/// The pre-auth edge permit, decided once at accept from the listener's
/// admission policy (moved from edge.rs; #147/#149/#169).
// Variant fields are held for their Drop side effect (permit release),
// never read — that is the point of the RAII budgets.
#[allow(dead_code)]
pub enum EdgePermit {
    /// Acquired at accept on `data_capped` listeners; bounds every
    /// connection including pre-auth control handshakes (#147). Released
    /// only after the control permit is secured post-auth, or held for
    /// the whole connection lifetime on visitor routes.
    Data(OwnedSemaphorePermit),
    /// #169: pre-auth handshake-phase guards on `control_only` listeners
    /// — the per-IP handshake guard (listener knob
    /// `max_handshakes_per_ip`) plus the global handshake backstop permit
    /// (`limits.max_control_handshakes`). Both are released at the
    /// post-auth swap in `authed`: unauthenticated peers hold only their
    /// own IP's handshake slots, never authenticated control slots.
    ControlHandshake {
        per_ip: ConnGuard,
        global: OwnedSemaphorePermit,
    },
}

/// What a connection holds at each phase (#176, discussion 3: one
/// centralized runtime phase machine, guarantees via invariant tests).
// Variant fields are held for their Drop side effect (permit release),
// never read — that is the point of the RAII budgets.
#[allow(dead_code)]
pub enum Phase {
    /// TCP accepted: per-IP connection guard + the policy permit.
    Accepted(AcceptBudget),
    /// Control route dispatched, authentication pending: same budget.
    PreAuth(AcceptBudget),
    /// Authenticated control connection: conn guard + principal guard +
    /// control permit (pre-auth permit released at the swap).
    Authed(AuthedBudget),
    /// Visitor connection routed to a client: accept budget (conn guard
    /// + data permit) held for the connection lifetime.
    Visitor(VisitorBudget),
    /// Visitor stream established: visitor budget + per-IP stream guard
    /// + per-stream permit, held for the pipe lifetime.
    Streaming(StreamBudget),
}

pub struct AcceptBudget {
    _conn: ConnGuard,
    permit: EdgePermit,
}

pub struct AuthedBudget {
    _conn: ConnGuard,
    _principal: PrincipalConnGuard,
    _control: OwnedSemaphorePermit,
}

pub struct VisitorBudget {
    _accept: AcceptBudget,
}

pub struct StreamBudget {
    _visitor: VisitorBudget,
    _ip_stream: IpStreamPermit,
    _stream: OwnedSemaphorePermit,
}

/// Accept phase: per-IP connection guard + the policy permit
/// (#125/#147/#149/#169). Records the matching edge-log reason on every
/// rejection. Rate checks stay at the call site (stateless, step 2).
pub fn accept(
    shared: &Arc<Shared>,
    ip: IpAddr,
    policy: AdmissionPolicy,
    handshake_limiter: &Arc<ConnLimiter>,
) -> Result<Phase, ()> {
    // #13: concurrent connection limit per source IP. The guard lives as
    // long as the connection (moves through the phase chain).
    let Some(conn) = shared.conn_limiter.try_acquire(ip) else {
        shared
            .edge_log
            .record(EdgeRejectReason::ConnectionLimit, ip);
        return Err(());
    };
    let permit = match policy {
        AdmissionPolicy::DataCapped => {
            // Data-capped listeners acquire the data permit, which also
            // bounds pre-auth control handshakes (#147).
            let Ok(p) = shared.data_semaphore.clone().try_acquire_owned() else {
                shared
                    .edge_log
                    .record(EdgeRejectReason::DataConnectionLimit, ip);
                return Err(());
            };
            EdgePermit::Data(p)
        }
        AdmissionPolicy::ControlOnly => {
            // Control_only listeners acquire handshake-phase guards
            // instead — per-IP handshake cap plus the global backstop
            // (#169); the real control permit is taken only post-auth.
            let Some(per_ip) = handshake_limiter.try_acquire(ip) else {
                shared
                    .edge_log
                    .record(EdgeRejectReason::HandshakePerIpLimit, ip);
                return Err(());
            };
            let Ok(global) = shared.handshake_semaphore.clone().try_acquire_owned() else {
                shared
                    .edge_log
                    .record(EdgeRejectReason::HandshakeGlobalLimit, ip);
                return Err(());
            };
            EdgePermit::ControlHandshake { per_ip, global }
        }
    };
    Ok(Phase::Accepted(AcceptBudget {
        _conn: conn,
        permit,
    }))
}

/// Visitor dispatch (sni and passthrough): the accept budget moves into
/// the visitor phase, held for the connection lifetime. A ControlHandshake
/// permit on a visitor route means a client route on a control_only
/// listener — operator misconfiguration; refuse it loudly rather than
/// letting visitors consume control slots. `host` selects the log detail
/// (sni paths log the hostname, passthrough does not).
pub fn visitor(
    phase: Phase,
    shared: &Arc<Shared>,
    ip: IpAddr,
    host: Option<&str>,
) -> Result<Phase, ()> {
    let Phase::Accepted(budget) = phase else {
        return Err(());
    };
    if let EdgePermit::ControlHandshake { .. } = budget.permit {
        match host {
            Some(h) => shared.edge_log.record_with_detail(
                EdgeRejectReason::ControlOnlyMisconfiguration,
                ip,
                h,
            ),
            None => shared
                .edge_log
                .record(EdgeRejectReason::ControlOnlyMisconfiguration, ip),
        }
        return Err(());
    }
    Ok(Phase::Visitor(VisitorBudget { _accept: budget }))
}

/// #201: per-source stream budget within one client connection — one
/// address cannot fill the shared per-client pool and starve the
/// client's other routes. Records StreamLimitPerIp on refusal.
pub fn ip_stream_permit(
    dest: &ClientDest,
    ip: IpAddr,
    host: Option<&str>,
    shared: &Arc<Shared>,
) -> Result<IpStreamPermit, ()> {
    match dest.ip_streams.acquire(ip) {
        Some(p) => Ok(p),
        None => {
            match host {
                Some(h) => {
                    shared
                        .edge_log
                        .record_with_detail(EdgeRejectReason::StreamLimitPerIp, ip, h)
                }
                None => shared
                    .edge_log
                    .record(EdgeRejectReason::StreamLimitPerIp, ip),
            }
            Err(())
        }
    }
}

/// #13: per-client concurrent stream permit — acquired before any send,
/// so the limit is answered instantly. No logging here; the caller maps
/// the error to its OpenError and records the reason.
pub fn stream_permit(dest: &ClientDest) -> Result<OwnedSemaphorePermit, ()> {
    dest.streams.clone().try_acquire_owned().map_err(|_| ())
}

/// Streaming phase: visitor budget + per-IP stream guard + per-stream
/// permit, held for the pipe lifetime. Caller contract: only visitor
/// phases stream; anything else is returned unchanged (permits dropped).
pub fn streaming(phase: Phase, ip_stream: IpStreamPermit, stream: OwnedSemaphorePermit) -> Phase {
    let Phase::Visitor(visitor) = phase else {
        return phase;
    };
    Phase::Streaming(StreamBudget {
        _visitor: visitor,
        _ip_stream: ip_stream,
        _stream: stream,
    })
}

/// Post-auth swap (#129/#154/#70/#147/#149/#169): the per-principal cap,
/// then the global control backstop — secured FIRST, then the pre-auth
/// permit is released, so the connection never holds neither. The per-IP
/// conn guard moves into the authed phase (held for the whole connection,
/// as before). Records the specific rejection reason; both rejections
/// answer the same 429 at the call site.
pub fn authed(
    shared: &Arc<Shared>,
    principal_id: &str,
    ip: IpAddr,
    phase: Phase,
) -> Result<Phase, ()> {
    let Phase::PreAuth(AcceptBudget { _conn, permit }) = phase else {
        return Err(());
    };
    // #129/#154: per-principal cap on live control connections — pre-Hello
    // connections count too, so one token cannot park the global slots
    // with connections that never send a Hello.
    let Some(principal_guard) = shared.try_acquire_principal_conn(
        principal_id,
        shared.limits.max_control_connections_per_principal,
    ) else {
        shared
            .edge_log
            .record(EdgeRejectReason::PrincipalConnectionLimit, ip);
        return Err(());
    };
    // #70: global backstop on live control connections, across all
    // principals. Fail fast rather than queue behind the cap.
    let Ok(control) = shared.control_semaphore.clone().try_acquire_owned() else {
        shared
            .edge_log
            .record(EdgeRejectReason::ControlConnectionLimit, ip);
        return Err(());
    };
    // The swap: pre-auth permit released only now, after the control
    // permit is secured.
    drop(permit);
    Ok(Phase::Authed(AuthedBudget {
        _conn,
        _principal: principal_guard,
        _control: control,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge_log::EdgeLog;
    use crate::limits::{FailureTracker, RateLimiter};
    use jumar_common::control::arbitration::Arbitrator;
    use jumar_common::control::machine;
    use jumar_common::LimitsConfig;
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;
    use tokio::sync::{Mutex, Semaphore};

    /// Shared with small, countable budgets for permit accounting tests.
    fn test_shared(
        data_cap: usize,
        handshake_cap: usize,
        control_cap: usize,
        per_ip: usize,
    ) -> Arc<Shared> {
        let limits = LimitsConfig::default();
        let cfg = machine::Config::default();
        Arc::new(Shared {
            routes: Mutex::new(HashMap::new()),
            principals: HashMap::new(),
            listener_modes: HashMap::new(),
            control_only_ports: HashSet::new(),
            conns: Mutex::new(HashMap::new()),
            generations: Mutex::new(HashMap::new()),
            drivers: Mutex::new(HashMap::new()),
            arbitrator: Mutex::new(Arbitrator::new(&cfg)),
            next_conn_id: AtomicU64::new(1),
            control_semaphore: Arc::new(Semaphore::new(control_cap)),
            data_semaphore: Arc::new(Semaphore::new(data_cap)),
            handshake_semaphore: Arc::new(Semaphore::new(handshake_cap)),
            principal_conns: Arc::new(std::sync::Mutex::new(HashMap::new())),
            edge_log: Arc::new(EdgeLog::default()),
            limits,
            conn_limiter: Arc::new(ConnLimiter::new(per_ip)),
            conn_rate: RateLimiter::new(1000.0),
            control_rate: RateLimiter::new(1000.0),
            auth_failures: FailureTracker::new(5, Duration::from_secs(60)),
        })
    }

    fn ip(octet: u8) -> IpAddr {
        IpAddr::from([127, 0, 0, octet])
    }

    /// Invariant: pre-auth phases never hold an authenticated slot.
    #[test]
    fn pre_auth_never_holds_an_authenticated_slot() {
        let shared = test_shared(4, 4, 4, 8);
        let hl = Arc::new(ConnLimiter::new(8));

        // data_capped accept: data permit held, control untouched.
        let phase = accept(&shared, ip(1), AdmissionPolicy::DataCapped, &hl).unwrap();
        assert_eq!(shared.data_semaphore.available_permits(), 3);
        assert_eq!(
            shared.control_semaphore.available_permits(),
            4,
            "pre-auth must not hold a control slot"
        );
        assert_eq!(shared.handshake_semaphore.available_permits(), 4);

        // control_only accept: handshake guards held, control untouched.
        let phase2 = accept(&shared, ip(2), AdmissionPolicy::ControlOnly, &hl).unwrap();
        assert_eq!(shared.handshake_semaphore.available_permits(), 3);
        assert_eq!(
            shared.control_semaphore.available_permits(),
            4,
            "pre-auth must not hold a control slot"
        );

        // Dropping either phase releases everything (exit-path invariant).
        drop(phase);
        drop(phase2);
        assert_eq!(shared.data_semaphore.available_permits(), 4);
        assert_eq!(shared.handshake_semaphore.available_permits(), 4);
        assert!(
            shared.conn_limiter.try_acquire(ip(1)).is_some(),
            "conn guard released on drop"
        );
    }

    /// Invariant: the post-auth swap releases the pre-auth permit and
    /// secures the control permit; dropping Authed releases everything.
    #[test]
    fn post_auth_swap_releases_pre_auth_and_secures_control() {
        let shared = test_shared(4, 4, 4, 8);
        let hl = Arc::new(ConnLimiter::new(8));

        // data_capped: data permit released at the swap, control held.
        let phase = accept(&shared, ip(1), AdmissionPolicy::DataCapped, &hl).unwrap();
        let Phase::Accepted(budget) = phase else {
            panic!("accept returns Accepted")
        };
        let authed_phase = authed(&shared, "principal-a", ip(1), Phase::PreAuth(budget)).unwrap();
        assert_eq!(
            shared.data_semaphore.available_permits(),
            4,
            "pre-auth data permit released at the swap"
        );
        assert_eq!(shared.control_semaphore.available_permits(), 3);
        assert_eq!(
            shared
                .principal_conns
                .lock()
                .unwrap()
                .get("principal-a")
                .copied(),
            Some(1)
        );
        drop(authed_phase);
        assert_eq!(shared.control_semaphore.available_permits(), 4);
        assert!(shared.principal_conns.lock().unwrap().is_empty());

        // control_only: handshake guards released at the swap.
        let phase = accept(&shared, ip(2), AdmissionPolicy::ControlOnly, &hl).unwrap();
        let Phase::Accepted(budget) = phase else {
            panic!("accept returns Accepted")
        };
        let authed_phase = authed(&shared, "principal-b", ip(2), Phase::PreAuth(budget)).unwrap();
        assert_eq!(
            shared.handshake_semaphore.available_permits(),
            4,
            "handshake backstop released at the swap"
        );
        assert_eq!(shared.control_semaphore.available_permits(), 3);
        drop(authed_phase);
        assert_eq!(shared.control_semaphore.available_permits(), 4);
    }

    /// Invariant: a ControlHandshake permit can never become a visitor
    /// budget (control_only misconfiguration), and rejection releases.
    #[test]
    fn visitor_rejects_control_handshake_permit() {
        let shared = test_shared(4, 4, 4, 8);
        let hl = Arc::new(ConnLimiter::new(8));
        let phase = accept(&shared, ip(1), AdmissionPolicy::ControlOnly, &hl).unwrap();
        assert!(visitor(phase, &shared, ip(1), Some("app.example.com")).is_err());
        assert_eq!(
            shared.handshake_semaphore.available_permits(),
            4,
            "rejected visitor releases the handshake guards"
        );
        assert!(
            shared.conn_limiter.try_acquire(ip(1)).is_some(),
            "conn guard released on rejection"
        );
    }

    /// Invariant: every exit path releases — accept then drop without
    /// any dispatch leaves all budgets full.
    #[test]
    fn every_exit_path_releases() {
        let shared = test_shared(2, 2, 2, 2);
        let hl = Arc::new(ConnLimiter::new(2));
        let phase = accept(&shared, ip(1), AdmissionPolicy::DataCapped, &hl).unwrap();
        assert_eq!(shared.data_semaphore.available_permits(), 1);
        drop(phase);
        assert_eq!(shared.data_semaphore.available_permits(), 2);
        assert_eq!(shared.control_semaphore.available_permits(), 2);
        assert_eq!(shared.handshake_semaphore.available_permits(), 2);
        // Bind the guards — a temporary Option would drop instantly and
        // never reach the cap.
        let g1 = shared.conn_limiter.try_acquire(ip(1)).unwrap();
        let g2 = shared.conn_limiter.try_acquire(ip(1)).unwrap();
        assert!(
            shared.conn_limiter.try_acquire(ip(1)).is_none(),
            "per-IP cap still enforced after release"
        );
        drop(g1);
        drop(g2);
    }
}
