//! ONE home for every permit and guard a connection holds
//! (#176 step 1: centralize; step 3: post-SNI data permit).
//!
//! Rule: everything that RETURNS a permit/guard is acquired here —
//! semaphore permits, per-IP connection/handshake/stream guards, the
//! per-principal connection guard. Stateless checks (rate limiters,
//! failure counters) stay at their call sites; budget creation (the
//! per-connection stream semaphore in drive_control_v4) stays with the
//! driver until knob derivation (step 4).
//!
//! The phase enum makes the connection's current budget explicit; every
//! transition is a function in this module, reviewable in one place.
//!
//! Budget lifecycle (#176 step 3): every accepted connection holds the
//! per-IP conn guard plus HANDSHAKE-phase guards (per-IP handshake cap +
//! global backstop) until dispatch — before TLS/SNI nothing distinguishes
//! visitors from clients, so the data permit is never spent at accept
//! (#130). Visitor dispatch swaps the handshake guards for the data
//! permit, acquired only now, post-SNI; control dispatch keeps the
//! handshake guards until the post-auth swap secures the control permit.
//! Every swap secures the new budget FIRST, so a connection never holds
//! neither old nor new.

use std::net::IpAddr;
use std::sync::Arc;

use tokio::sync::OwnedSemaphorePermit;

use jumar_common::AdmissionPolicy;

use crate::edge_log::EdgeRejectReason;
use crate::limits::{ConnGuard, ConnLimiter, IpStreamPermit};
use crate::state::{ClientDest, PrincipalConnGuard, Shared};

/// The pre-dispatch budget every accepted connection holds (#176 step 3):
/// the per-IP handshake guard (listener knob `max_handshakes_per_ip`)
/// plus the global handshake backstop permit
/// (`limits.max_control_handshakes`). Released at the transition out of
/// the pre-dispatch phase — the visitor swap (data permit secured first)
/// or the post-auth swap (control permit secured first).
// Variant fields are held for their Drop side effect (permit release),
// never read — that is the point of the RAII budgets.
#[allow(dead_code)]
pub struct HandshakeBudget {
    _per_ip: ConnGuard,
    _global: OwnedSemaphorePermit,
}

/// What a connection holds at each phase (#176, discussion 3: one
/// centralized runtime phase machine, guarantees via invariant tests).
// Variant fields are held for their Drop side effect (permit release),
// never read — that is the point of the RAII budgets.
#[allow(dead_code)]
pub enum Phase {
    /// TCP accepted: per-IP conn guard + handshake-phase guards.
    Accepted(AcceptBudget),
    /// Control route dispatched, authentication pending: same budget.
    PreAuth(AcceptBudget),
    /// Authenticated control connection: conn guard + principal guard +
    /// control permit (handshake guards released at the swap).
    Authed(AuthedBudget),
    /// Visitor connection routed to a client: conn guard + data permit
    /// (swapped in at dispatch, post-SNI — #176 step 3).
    Visitor(VisitorBudget),
    /// Visitor stream established: visitor budget + per-IP stream guard
    /// + per-stream permit, held for the pipe lifetime.
    Streaming(StreamBudget),
}

pub struct AcceptBudget {
    _conn: ConnGuard,
    handshake: HandshakeBudget,
    /// Listener policy, needed at dispatch: visitor routes are refused
    /// on control_only listeners (defense in depth — config and snapshot
    /// validation already prevent routes there, #174).
    policy: AdmissionPolicy,
}

pub struct AuthedBudget {
    _conn: ConnGuard,
    _principal: PrincipalConnGuard,
    _control: OwnedSemaphorePermit,
}

pub struct VisitorBudget {
    _conn: ConnGuard,
    _data: OwnedSemaphorePermit,
}

pub struct StreamBudget {
    _visitor: VisitorBudget,
    _ip_stream: IpStreamPermit,
    _stream: OwnedSemaphorePermit,
}

/// Accept phase: per-IP connection guard + handshake-phase guards
/// (#13/#125/#169, #176 step 3). Records the matching edge-log reason on
/// every rejection. Rate checks stay at the call site (stateless).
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
    // #176 step 3: EVERY listener bounds its pre-dispatch phase by
    // handshake-phase guards — per-IP cap plus global backstop — never
    // by the data permit. Before TLS/SNI nothing distinguishes visitors
    // from clients, so spending the data permit here would let a visitor
    // flood block reconnecting clients at accept (#130).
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
    Ok(Phase::Accepted(AcceptBudget {
        _conn: conn,
        handshake: HandshakeBudget {
            _per_ip: per_ip,
            _global: global,
        },
        policy,
    }))
}

/// Visitor dispatch (sni post-SNI, passthrough immediate): on
/// `data_capped` listeners the handshake guards are swapped for the DATA
/// permit — acquired only now, after SNI identified the route, so control
/// connections never touch the data cap and a data-cap flood cannot drop
/// client reconnects (#176 step 3, #130). A visitor route on a
/// `control_only` listener is operator misconfiguration (config +
/// snapshot validation already reject it, #174); refuse it loudly rather
/// than letting visitors consume control slots. `host` selects the log
/// detail (sni paths log the hostname, passthrough does not).
pub fn visitor(
    phase: Phase,
    shared: &Arc<Shared>,
    ip: IpAddr,
    host: Option<&str>,
) -> Result<Phase, ()> {
    let Phase::Accepted(budget) = phase else {
        return Err(());
    };
    if budget.policy == AdmissionPolicy::ControlOnly {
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
    // Secure the data permit FIRST, then release the handshake guards —
    // the connection never holds neither budget.
    let Ok(data) = shared.data_semaphore.clone().try_acquire_owned() else {
        match host {
            Some(h) => {
                shared
                    .edge_log
                    .record_with_detail(EdgeRejectReason::DataConnectionLimit, ip, h)
            }
            None => shared
                .edge_log
                .record(EdgeRejectReason::DataConnectionLimit, ip),
        }
        return Err(());
    };
    let AcceptBudget {
        _conn,
        handshake,
        policy: _,
    } = budget;
    drop(handshake);
    Ok(Phase::Visitor(VisitorBudget { _conn, _data: data }))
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

/// Post-auth swap (#129/#154/#70/#169, #176 step 3): the per-principal
/// cap, then the global control backstop — secured FIRST, then the
/// handshake guards are released, so the connection never holds neither.
/// The per-IP conn guard moves into the authed phase (held for the whole
/// connection, as before). Records the specific rejection reason; both
/// rejections answer the same 429 at the call site.
pub fn authed(
    shared: &Arc<Shared>,
    principal_id: &str,
    ip: IpAddr,
    phase: Phase,
) -> Result<Phase, ()> {
    let Phase::PreAuth(budget) = phase else {
        return Err(());
    };
    let AcceptBudget {
        _conn,
        handshake,
        policy: _,
    } = budget;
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
    // The swap: handshake guards released only now, after the control
    // permit is secured.
    drop(handshake);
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

    /// Invariant: pre-auth phases never hold an authenticated slot, and
    /// (step 3) never hold a data slot either — accept spends only
    /// handshake-phase guards on every listener.
    #[test]
    fn pre_auth_never_holds_an_authenticated_slot() {
        let shared = test_shared(4, 4, 4, 8);
        let hl = Arc::new(ConnLimiter::new(8));

        // data_capped accept: handshake guards held, data AND control
        // untouched.
        let phase = accept(&shared, ip(1), AdmissionPolicy::DataCapped, &hl).unwrap();
        assert_eq!(
            shared.handshake_semaphore.available_permits(),
            3,
            "pre-dispatch holds a handshake backstop slot"
        );
        assert_eq!(
            shared.data_semaphore.available_permits(),
            4,
            "pre-dispatch must not hold a data slot (step 3)"
        );
        assert_eq!(
            shared.control_semaphore.available_permits(),
            4,
            "pre-auth must not hold a control slot"
        );

        // control_only accept: same handshake-phase budget.
        let phase2 = accept(&shared, ip(2), AdmissionPolicy::ControlOnly, &hl).unwrap();
        assert_eq!(shared.handshake_semaphore.available_permits(), 2);
        assert_eq!(shared.control_semaphore.available_permits(), 4);
        assert_eq!(shared.data_semaphore.available_permits(), 4);

        // Dropping either phase releases everything (exit-path invariant).
        drop(phase);
        drop(phase2);
        assert_eq!(shared.handshake_semaphore.available_permits(), 4);
        assert_eq!(shared.data_semaphore.available_permits(), 4);
        assert!(
            shared.conn_limiter.try_acquire(ip(1)).is_some(),
            "conn guard released on drop"
        );
    }

    /// Invariant: the post-auth swap releases the handshake guards and
    /// secures the control permit; dropping Authed releases everything.
    #[test]
    fn post_auth_swap_releases_pre_auth_and_secures_control() {
        let shared = test_shared(4, 4, 4, 8);
        let hl = Arc::new(ConnLimiter::new(8));

        // data_capped: handshake guards released at the swap, control
        // held, data never touched.
        let phase = accept(&shared, ip(1), AdmissionPolicy::DataCapped, &hl).unwrap();
        let Phase::Accepted(budget) = phase else {
            panic!("accept returns Accepted")
        };
        let authed_phase = authed(&shared, "principal-a", ip(1), Phase::PreAuth(budget)).unwrap();
        assert_eq!(
            shared.handshake_semaphore.available_permits(),
            4,
            "handshake backstop released at the swap"
        );
        assert_eq!(shared.control_semaphore.available_permits(), 3);
        assert_eq!(
            shared.data_semaphore.available_permits(),
            4,
            "control never touches the data cap (step 3)"
        );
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

        // control_only: same swap.
        let phase = accept(&shared, ip(2), AdmissionPolicy::ControlOnly, &hl).unwrap();
        let Phase::Accepted(budget) = phase else {
            panic!("accept returns Accepted")
        };
        let authed_phase = authed(&shared, "principal-b", ip(2), Phase::PreAuth(budget)).unwrap();
        assert_eq!(shared.handshake_semaphore.available_permits(), 4);
        assert_eq!(shared.control_semaphore.available_permits(), 3);
        drop(authed_phase);
        assert_eq!(shared.control_semaphore.available_permits(), 4);
    }

    /// Invariant (step 3): visitor dispatch swaps the handshake guards
    /// for the data permit — secured first, released after.
    #[test]
    fn visitor_swap_takes_data_permit_post_dispatch() {
        let shared = test_shared(4, 4, 4, 8);
        let hl = Arc::new(ConnLimiter::new(8));

        let phase = accept(&shared, ip(1), AdmissionPolicy::DataCapped, &hl).unwrap();
        assert_eq!(shared.handshake_semaphore.available_permits(), 3);
        assert_eq!(shared.data_semaphore.available_permits(), 4);

        let phase = visitor(phase, &shared, ip(1), Some("app.example.com")).unwrap();
        assert_eq!(
            shared.handshake_semaphore.available_permits(),
            4,
            "handshake guards released at the visitor swap"
        );
        assert_eq!(
            shared.data_semaphore.available_permits(),
            3,
            "data permit held for the visitor connection lifetime"
        );
        drop(phase);
        assert_eq!(shared.data_semaphore.available_permits(), 4);
        assert!(
            shared.conn_limiter.try_acquire(ip(1)).is_some(),
            "conn guard released on drop"
        );
    }

    /// Invariant (step 3, the #130 fix): a FULL data cap refuses visitor
    /// dispatch but never control — a visitor flood holding every data
    /// slot cannot block client reconnects.
    #[test]
    fn data_cap_exhaustion_blocks_visitors_not_control() {
        let shared = test_shared(1, 4, 4, 8);
        let hl = Arc::new(ConnLimiter::new(8));

        // One visitor holds the only data slot.
        let phase = accept(&shared, ip(1), AdmissionPolicy::DataCapped, &hl).unwrap();
        let visitor_phase = visitor(phase, &shared, ip(1), Some("app.example.com")).unwrap();
        assert_eq!(shared.data_semaphore.available_permits(), 0);

        // A second visitor passes accept (handshake guards are free) but
        // is refused at dispatch — post-SNI, not pre-TLS.
        let phase = accept(&shared, ip(2), AdmissionPolicy::DataCapped, &hl).unwrap();
        assert!(
            visitor(phase, &shared, ip(2), Some("app.example.com")).is_err(),
            "visitor refused at dispatch when the data cap is full"
        );
        assert_eq!(
            shared.handshake_semaphore.available_permits(),
            4,
            "refused visitor released its handshake guards"
        );

        // A control connection still authenticates with the data cap
        // fully held by visitors: accept, dispatch, post-auth swap all
        // succeed without ever needing a data slot.
        let phase = accept(&shared, ip(3), AdmissionPolicy::DataCapped, &hl).unwrap();
        let Phase::Accepted(budget) = phase else {
            panic!("accept returns Accepted")
        };
        let authed_phase = authed(&shared, "principal-a", ip(3), Phase::PreAuth(budget)).unwrap();
        assert_eq!(shared.control_semaphore.available_permits(), 3);
        assert_eq!(
            shared.data_semaphore.available_permits(),
            0,
            "control never consumed a data slot"
        );
        drop(authed_phase);
        drop(visitor_phase);
        assert_eq!(shared.data_semaphore.available_permits(), 1);
        assert_eq!(shared.control_semaphore.available_permits(), 4);
    }

    /// Invariant: a visitor route on a control_only listener is refused
    /// (misconfiguration), and the rejection releases everything.
    #[test]
    fn visitor_rejects_control_only_policy() {
        let shared = test_shared(4, 4, 4, 8);
        let hl = Arc::new(ConnLimiter::new(8));
        let phase = accept(&shared, ip(1), AdmissionPolicy::ControlOnly, &hl).unwrap();
        assert!(visitor(phase, &shared, ip(1), Some("app.example.com")).is_err());
        assert_eq!(
            shared.handshake_semaphore.available_permits(),
            4,
            "rejected visitor releases the handshake guards"
        );
        assert_eq!(
            shared.data_semaphore.available_permits(),
            4,
            "rejected visitor never touched the data cap"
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
        assert_eq!(shared.handshake_semaphore.available_permits(), 1);
        drop(phase);
        assert_eq!(shared.handshake_semaphore.available_permits(), 2);
        assert_eq!(shared.data_semaphore.available_permits(), 2);
        assert_eq!(shared.control_semaphore.available_permits(), 2);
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
