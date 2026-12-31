//! ONE home for every permit and guard a connection holds
//! (typestate transitions).
//!
//! Rule: everything that RETURNS a permit/guard is acquired here —
//! semaphore permits, per-IP connection/handshake/stream guards, the
//! per-principal connection guard. Stateless checks (rate limiters,
//! failure counters) stay at their call sites; budget creation (the
//! per-connection stream semaphore in drive_control_v4) stays with the
//! driver.
//!
//! The budget TYPES make the connection's current phase explicit in the
//! type system: transitions are methods on the concrete budget
//! (`AcceptBudget::into_visitor`, `PreAuthBudget::into_authed`,
//! `VisitorBudget::into_opening` → `OpeningStreamBudget::into_streaming`),
//! so a wrong transition does not
//! compile instead of looking like a limit rejection. Every swap
//! secures the new budget FIRST, so a connection never holds neither
//! old nor new.
//!
//! Budget lifecycle: every accepted connection holds the
//! per-IP conn guard plus HANDSHAKE-phase guards (per-IP handshake cap +
//! global backstop) until dispatch — before TLS/SNI nothing distinguishes
//! visitors from clients, so the data permit is never spent at accept
//!. Visitor dispatch swaps the handshake guards for the data
//! permit, acquired only now, post-SNI; control dispatch keeps the
//! handshake guards until the post-auth swap secures the control permit.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use tokio::sync::OwnedSemaphorePermit;

use crate::config::AdmissionPolicy;

use crate::edge_log::EdgeRejectReason;
use crate::limits::{ConnGuard, IpStreamPermit};
use crate::state::{ClientDest, Shared};

/// A refused transition: the reason was already aggregate-logged
/// at the point of refusal, so the marker carries no data. A wrong-phase
/// transition does not compile — only valid transitions are methods on
/// the concrete budget types.
#[derive(Debug)]
pub struct Reject;

/// The pre-dispatch handshake guards every accepted connection holds
/// the per-IP handshake guard (derived `2×C`, one
/// shared limiter) plus the global handshake backstop permit (derived
/// `256×C`). Released at the transition out of the pre-dispatch phase —
/// the visitor swap (data permit secured first) or the post-auth swap
/// (control permit secured first).
// Variant fields are held for their Drop side effect (permit release),
// never read — that is the point of the RAII budgets.
pub struct HandshakeBudget {
    _per_ip: ConnGuard,
    _global: OwnedSemaphorePermit,
}

/// TCP accepted: per-IP conn guard + handshake-phase guards + the
/// listener policy needed at dispatch.
pub struct AcceptBudget {
    conn: ConnGuard,
    handshake: HandshakeBudget,
    /// Listener policy, needed at dispatch: visitor routes are refused
    /// on control_only listeners (defense in depth — config and snapshot
    /// validation already prevent routes there).
    policy: AdmissionPolicy,
}

/// Control route dispatched, authentication pending: the same guards as
/// Accepted; the listener policy is only needed for visitor dispatch and
/// is dropped at the transition.
pub struct PreAuthBudget {
    conn: ConnGuard,
    handshake: HandshakeBudget,
}

/// Per-principal cap on live control connections (pre-registration
/// connections count too, so one token cannot park the global control
/// slots with pre-Hello connections). Owned by `Shared`; the cap is
/// fixed at construction (derived `2×C`). std Mutex: the critical
/// section never awaits and the RAII guard must decrement
/// synchronously on drop.
pub struct PrincipalConnLimiter {
    /// principal id → live control connections. Private: the tests
    /// child module inspects it directly.
    counts: std::sync::Mutex<HashMap<String, usize>>,
    cap: usize,
}

impl PrincipalConnLimiter {
    pub fn new(cap: usize) -> Self {
        Self {
            counts: std::sync::Mutex::new(HashMap::new()),
            cap,
        }
    }

    /// Count one more live control connection for this principal.
    /// Returns None when the per-principal cap is reached.
    pub fn try_acquire(self: &Arc<Self>, principal: &str) -> Option<PrincipalConnGuard> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let c = counts.entry(principal.to_string()).or_insert(0);
        if *c >= self.cap {
            return None;
        }
        *c += 1;
        Some(PrincipalConnGuard {
            principal: principal.to_string(),
            limiter: Arc::clone(self),
        })
    }
}

/// RAII guard for one live control connection of a principal.
/// Decrements the count on drop (connection end, any reason).
pub struct PrincipalConnGuard {
    principal: String,
    limiter: Arc<PrincipalConnLimiter>,
}

impl Drop for PrincipalConnGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(c) = counts.get_mut(&self.principal) {
            *c -= 1;
            if *c == 0 {
                counts.remove(&self.principal);
            }
        }
    }
}

/// Authenticated control connection: conn guard + principal guard +
/// control permit (handshake guards released at the swap).
pub struct AuthedBudget {
    _conn: ConnGuard,
    _principal: PrincipalConnGuard,
    _control: OwnedSemaphorePermit,
}

/// Visitor connection routed to a client: conn guard + data permit
/// (swapped in at dispatch, post-SNI).
pub struct VisitorBudget {
    _conn: ConnGuard,
    _data: OwnedSemaphorePermit,
}

/// Visitor stream established: visitor budget + per-IP stream guard +
/// per-stream permit, held for the pipe lifetime.
pub struct StreamBudget {
    _visitor: VisitorBudget,
    _ip_stream: IpStreamPermit,
    _stream: OwnedSemaphorePermit,
}

/// Visitor stream being opened: the same three permits, assembled
/// BEFORE the open I/O (the yamux open and the bounded open-frame
/// write) so they travel as one typed value through the error-prone
/// phase — raw permits can no longer be paired with the wrong
/// visitor or destination after the fact.
pub struct OpeningStreamBudget {
    _visitor: VisitorBudget,
    _ip_stream: IpStreamPermit,
    _stream: OwnedSemaphorePermit,
}

/// Accept phase: per-IP connection guard + handshake-phase guards
///. Records the matching edge-log reason on
/// every rejection. Rate checks stay at the call site (stateless).
pub fn accept(
    shared: &Arc<Shared>,
    ip: IpAddr,
    policy: AdmissionPolicy,
) -> Result<AcceptBudget, Reject> {
    // concurrent connection limit per source IP. The guard lives as
    // long as the connection (moves through the budget chain).
    let Some(conn) = shared.conn_limiter.try_acquire(ip) else {
        shared
            .edge_log
            .record(EdgeRejectReason::ConnectionLimit, ip);
        return Err(Reject);
    };
    // EVERY listener bounds its pre-dispatch phase by
    // handshake-phase guards — per-IP cap plus global backstop — never
    // by the data permit. Before TLS/SNI nothing distinguishes visitors
    // from clients, so spending the data permit here would let a visitor
    // flood block reconnecting clients at accept. The per-IP cap
    // is derived (2×C), one shared limiter for all
    // listeners.
    let Some(per_ip) = shared.handshake_limiter.try_acquire(ip) else {
        shared
            .edge_log
            .record(EdgeRejectReason::HandshakePerIpLimit, ip);
        return Err(Reject);
    };
    let Ok(global) = shared.handshake_semaphore.clone().try_acquire_owned() else {
        shared
            .edge_log
            .record(EdgeRejectReason::HandshakeGlobalLimit, ip);
        return Err(Reject);
    };
    Ok(AcceptBudget {
        conn,
        handshake: HandshakeBudget {
            _per_ip: per_ip,
            _global: global,
        },
        policy,
    })
}

impl AcceptBudget {
    /// Control dispatch: the budget moves to the pre-auth phase
    /// unchanged — NO permit release at dispatch, the handshake guards
    /// are released only after auth succeeded and the control permit is
    /// secured, so pre-auth handshakes stay globally bounded. Control
    /// never touches the data cap.
    pub fn into_pre_auth(self) -> PreAuthBudget {
        PreAuthBudget {
            conn: self.conn,
            handshake: self.handshake,
        }
    }

    /// Visitor dispatch (sni post-SNI, passthrough immediate): on
    /// `data_capped` listeners the handshake guards are swapped for the
    /// DATA permit — acquired only now, after SNI identified the route,
    /// so control connections never touch the data cap and a data-cap
    /// flood cannot drop client reconnects. A visitor
    /// route on a `control_only` listener is operator misconfiguration
    /// (config + snapshot validation already reject it); refuse it
    /// loudly rather than letting visitors consume control slots. `host`
    /// selects the log detail (sni paths log the hostname, passthrough
    /// does not).
    pub fn into_visitor(
        self,
        shared: &Arc<Shared>,
        ip: IpAddr,
        host: Option<&str>,
    ) -> Result<VisitorBudget, Reject> {
        if self.policy == AdmissionPolicy::ControlOnly {
            shared
                .edge_log
                .record_opt(EdgeRejectReason::ControlOnlyMisconfiguration, ip, host);
            return Err(Reject);
        }
        // Secure the data permit FIRST, then release the handshake
        // guards — the connection never holds neither budget.
        let Ok(data) = shared.data_semaphore.clone().try_acquire_owned() else {
            shared
                .edge_log
                .record_opt(EdgeRejectReason::DataConnectionLimit, ip, host);
            return Err(Reject);
        };
        drop(self.handshake);
        Ok(VisitorBudget {
            _conn: self.conn,
            _data: data,
        })
    }
}

impl PreAuthBudget {
    /// Post-auth swap: the per-principal
    /// cap, then the global control backstop — secured FIRST, then the
    /// handshake guards are released, so the connection never holds
    /// neither. The per-IP conn guard moves into the authed budget (held
    /// for the whole connection). Records the specific
    /// rejection reason; both rejections answer the same 429 at the call
    /// site.
    pub fn into_authed(
        self,
        shared: &Arc<Shared>,
        principal_id: &str,
        ip: IpAddr,
    ) -> Result<AuthedBudget, (Reject, PreAuthBudget)> {
        // per-principal cap on live control connections —
        // pre-Hello connections count too, so one token cannot park the
        // global slots with connections that never send a Hello.
        let Some(principal_guard) = shared.principal_limiter.try_acquire(principal_id) else {
            shared
                .edge_log
                .record(EdgeRejectReason::PrincipalConnectionLimit, ip);
            // the failed transition is RECOVERABLE: the caller keeps
            // the pre-auth budget alive across the 429 write, so a
            // backpressured peer keeps counting against the handshake
            // caps until the response is done.
            return Err((Reject, self));
        };
        // global backstop on live control connections, across all
        // principals. Fail fast rather than queue behind the cap.
        let Ok(control) = shared.control_semaphore.clone().try_acquire_owned() else {
            shared
                .edge_log
                .record(EdgeRejectReason::ControlConnectionLimit, ip);
            // principal_guard drops here (local); the pre-auth budget
            // returns to the caller for the response write.
            return Err((Reject, self));
        };
        // The swap: handshake guards released only now, after the control
        // permit is secured.
        drop(self.handshake);
        Ok(AuthedBudget {
            _conn: self.conn,
            _principal: principal_guard,
            _control: control,
        })
    }
}

impl VisitorBudget {
    /// Opening phase: assemble the stream budget BEFORE the open I/O.
    /// The permits move into one typed value here, at their
    /// acquisition site, so the open and the frame write cannot pair
    /// them with the wrong visitor afterwards. Infallible — only a
    /// VisitorBudget can open a stream; wrong-phase transitions are
    /// unrepresentable (typestate), not silently swallowed.
    pub fn into_opening(
        self,
        ip_stream: IpStreamPermit,
        stream: OwnedSemaphorePermit,
    ) -> OpeningStreamBudget {
        OpeningStreamBudget {
            _visitor: self,
            _ip_stream: ip_stream,
            _stream: stream,
        }
    }
}

impl OpeningStreamBudget {
    /// Streaming phase: the open I/O succeeded; the same permits now
    /// bound the pipe lifetime. Argument-free — the budget already
    /// holds exactly the permits it was assembled with.
    pub fn into_streaming(self) -> StreamBudget {
        StreamBudget {
            _visitor: self._visitor,
            _ip_stream: self._ip_stream,
            _stream: self._stream,
        }
    }
}

/// per-source stream budget within one client connection — one
/// address cannot fill the shared per-client pool and starve the
/// client's other routes. Records StreamLimitPerIp on refusal.
pub fn ip_stream_permit(
    dest: &ClientDest,
    ip: IpAddr,
    host: Option<&str>,
    shared: &Arc<Shared>,
) -> Result<IpStreamPermit, Reject> {
    match dest.ip_streams.acquire(ip) {
        Some(p) => Ok(p),
        None => {
            shared
                .edge_log
                .record_opt(EdgeRejectReason::StreamLimitPerIp, ip, host);
            Err(Reject)
        }
    }
}

/// per-client concurrent stream permit — acquired before any send,
/// so the limit is answered instantly. No logging here; the caller maps
/// the error to its OpenError and records the reason.
/// records its own rejection like its siblings (ip_stream_permit etc.).
pub fn stream_permit(
    dest: &ClientDest,
    ip: IpAddr,
    host: Option<&str>,
    shared: &Arc<Shared>,
) -> Result<OwnedSemaphorePermit, Reject> {
    dest.streams.clone().try_acquire_owned().map_err(|_| {
        shared
            .edge_log
            .record_opt(EdgeRejectReason::StreamLimit, ip, host);
        Reject
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::config::LimitsConfig;

    use crate::limits::{ConnLimiter, FailureTracker, RateLimiter};

    use std::collections::{HashMap, HashSet};

    use std::time::Duration;
    use tokio::sync::Semaphore;

    /// Shared with small, countable budgets for permit accounting tests.
    /// Built through Shared::new like production, then the budgets are
    /// overridden with the test's countable values.
    fn test_shared(
        data_cap: usize,
        handshake_cap: usize,
        control_cap: usize,
        per_ip: usize,
    ) -> Arc<Shared> {
        let mut shared = Shared::new(
            LimitsConfig::default(),
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            HashSet::new(),
        );
        shared.control_semaphore = Arc::new(Semaphore::new(control_cap));
        shared.data_semaphore = Arc::new(Semaphore::new(data_cap));
        shared.handshake_semaphore = Arc::new(Semaphore::new(handshake_cap));
        shared.conn_limiter = Arc::new(ConnLimiter::new(per_ip));
        shared.handshake_limiter = Arc::new(ConnLimiter::new(per_ip));
        shared.conn_rate = RateLimiter::new(1000.0);
        shared.control_rate = RateLimiter::new(1000.0);
        shared.auth_failures = FailureTracker::new(5, Duration::from_secs(60));
        Arc::new(shared)
    }

    fn ip(octet: u8) -> IpAddr {
        IpAddr::from([127, 0, 0, octet])
    }

    /// Invariant: pre-auth phases never hold an authenticated slot, and
    /// never hold a data slot either — accept spends only
    /// handshake-phase guards on every listener.
    #[tokio::test]
    async fn pre_auth_never_holds_an_authenticated_slot() {
        let shared = test_shared(4, 4, 4, 8);

        // data_capped accept: handshake guards held, data AND control
        // untouched.
        let phase = accept(&shared, ip(1), AdmissionPolicy::DataCapped).unwrap();
        assert_eq!(
            shared.handshake_semaphore.available_permits(),
            3,
            "pre-dispatch holds a handshake backstop slot"
        );
        assert_eq!(
            shared.data_semaphore.available_permits(),
            4,
            "pre-dispatch must not hold a data slot"
        );
        assert_eq!(
            shared.control_semaphore.available_permits(),
            4,
            "pre-auth must not hold a control slot"
        );

        // control_only accept: same handshake-phase budget.
        let phase2 = accept(&shared, ip(2), AdmissionPolicy::ControlOnly).unwrap();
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

    /// Invariant: a failed post-auth transition returns the pre-auth
    /// budget — the caller keeps it alive across the 429 write, so a
    /// backpressured peer keeps counting against the connection and
    /// handshake caps until the response is done.
    #[tokio::test]
    async fn failed_authed_transition_returns_the_pre_auth_budget() {
        // control cap 1, per-IP caps 1: the single control slot is
        // held elsewhere, so the post-auth swap must fail.
        let shared = test_shared(4, 4, 1, 1);
        let held = shared
            .control_semaphore
            .clone()
            .try_acquire_owned()
            .unwrap();
        let budget = accept(&shared, ip(1), AdmissionPolicy::DataCapped).unwrap();
        let pre = budget.into_pre_auth();
        let handshake_held = shared.handshake_semaphore.available_permits();

        let (budget, _) = match pre.into_authed(&shared, "principal-a", ip(1)) {
            Ok(_) => panic!("control cap full must reject"),
            Err((_reject, budget)) => (budget, ()),
        };
        // the returned budget still holds its guards — the caller can
        // keep it alive across the 429 write.
        assert_eq!(
            shared.handshake_semaphore.available_permits(),
            handshake_held,
            "the returned budget still holds the handshake backstop slot"
        );
        assert!(
            shared.conn_limiter.try_acquire(ip(1)).is_none(),
            "the returned budget still holds the per-IP conn guard"
        );
        // dropping it (after the response write) releases everything.
        drop(budget);
        drop(held);
        assert_eq!(shared.handshake_semaphore.available_permits(), 4);
        assert!(
            shared.conn_limiter.try_acquire(ip(1)).is_some(),
            "conn guard released on drop"
        );
    }

    /// Invariant: the post-auth swap releases the handshake guards and
    /// secures the control permit; dropping Authed releases everything.
    #[tokio::test]
    async fn post_auth_swap_releases_pre_auth_and_secures_control() {
        let shared = test_shared(4, 4, 4, 8);

        // data_capped: handshake guards released at the swap, control
        // held, data never touched.
        let budget = accept(&shared, ip(1), AdmissionPolicy::DataCapped).unwrap();
        let authed_phase = budget
            .into_pre_auth()
            .into_authed(&shared, "principal-a", ip(1))
            .ok()
            .expect("authed transition succeeds");
        assert_eq!(
            shared.handshake_semaphore.available_permits(),
            4,
            "handshake backstop released at the swap"
        );
        assert_eq!(shared.control_semaphore.available_permits(), 3);
        assert_eq!(
            shared.data_semaphore.available_permits(),
            4,
            "control never touches the data cap"
        );
        assert_eq!(
            shared
                .principal_limiter
                .counts
                .lock()
                .unwrap()
                .get("principal-a")
                .copied(),
            Some(1)
        );
        drop(authed_phase);
        assert_eq!(shared.control_semaphore.available_permits(), 4);
        assert!(shared.principal_limiter.counts.lock().unwrap().is_empty());

        // control_only: same swap.
        let budget = accept(&shared, ip(2), AdmissionPolicy::ControlOnly).unwrap();
        let authed_phase = budget
            .into_pre_auth()
            .into_authed(&shared, "principal-b", ip(2))
            .ok()
            .expect("authed transition succeeds");
        assert_eq!(shared.handshake_semaphore.available_permits(), 4);
        assert_eq!(shared.control_semaphore.available_permits(), 3);
        drop(authed_phase);
        assert_eq!(shared.control_semaphore.available_permits(), 4);
    }

    /// Invariant: visitor dispatch swaps the handshake guards
    /// for the data permit — secured first, released after.
    #[tokio::test]
    async fn visitor_swap_takes_data_permit_post_dispatch() {
        let shared = test_shared(4, 4, 4, 8);

        let phase = accept(&shared, ip(1), AdmissionPolicy::DataCapped).unwrap();
        assert_eq!(shared.handshake_semaphore.available_permits(), 3);
        assert_eq!(shared.data_semaphore.available_permits(), 4);

        let phase = phase
            .into_visitor(&shared, ip(1), Some("app.example.com"))
            .unwrap();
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

    /// Invariant: a FULL data cap refuses visitor
    /// dispatch but never control — a visitor flood holding every data
    /// slot cannot block client reconnects.
    #[tokio::test]
    async fn data_cap_exhaustion_blocks_visitors_not_control() {
        let shared = test_shared(1, 4, 4, 8);

        // One visitor holds the only data slot.
        let phase = accept(&shared, ip(1), AdmissionPolicy::DataCapped).unwrap();
        let visitor_phase = phase
            .into_visitor(&shared, ip(1), Some("app.example.com"))
            .unwrap();
        assert_eq!(shared.data_semaphore.available_permits(), 0);

        // A second visitor passes accept (handshake guards are free) but
        // is refused at dispatch — post-SNI, not pre-TLS.
        let phase = accept(&shared, ip(2), AdmissionPolicy::DataCapped).unwrap();
        assert!(
            phase
                .into_visitor(&shared, ip(2), Some("app.example.com"))
                .is_err(),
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
        let budget = accept(&shared, ip(3), AdmissionPolicy::DataCapped).unwrap();
        let authed_phase = budget
            .into_pre_auth()
            .into_authed(&shared, "principal-a", ip(3))
            .ok()
            .expect("authed transition succeeds");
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
    #[tokio::test]
    async fn visitor_rejects_control_only_policy() {
        let shared = test_shared(4, 4, 4, 8);
        let phase = accept(&shared, ip(1), AdmissionPolicy::ControlOnly).unwrap();
        assert!(phase
            .into_visitor(&shared, ip(1), Some("app.example.com"))
            .is_err());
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
    #[tokio::test]
    async fn every_exit_path_releases() {
        let shared = test_shared(2, 2, 2, 2);
        let phase = accept(&shared, ip(1), AdmissionPolicy::DataCapped).unwrap();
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
