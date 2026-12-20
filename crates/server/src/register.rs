//! Route registration: the pure accept/reject/evict decision, extracted from
//! the control handshake so it can be unit-tested without any I/O.
//!
//! Locking contract: the caller holds BOTH `conns` and `routes` locks (in
//! that order — lock order everywhere: conns → routes) for the duration of
//! the call. The functions here never lock, never await, never do I/O.

use std::collections::HashMap;
use std::sync::Arc;

use jumar_common::{is_authorized, is_valid_hostname, normalize_hostname};
use tokio::sync::Notify;

use crate::state::{ClientDest, ConnHandle, Dest, Owner, RouteEntry};

/// Outcome of one registration attempt.
pub struct Registration {
    /// Requested hostnames that were accepted (granted + valid + free),
    /// normalized.
    pub accepted: Vec<String>,
    /// Rejected requests as `"hostname:reason"` entries (the raw request
    /// echoed for invalid hostnames, so a typo is visible in the response).
    pub rejected: Vec<String>,
    /// The previous connection holding the same owner, if it was evicted.
    /// The caller must `notify_one()` it AFTER releasing the locks
    /// (issue #23: `notify_one` stores the permit, so this is safe even if
    /// the old driver task is not yet waiting).
    pub evicted: Option<ConnHandle>,
}

/// Decide and apply a registration atomically under the caller's locks.
///
/// Accept/reject is decided FIRST; only if at least one route is accepted
/// does the new connection evict the previous one for the same owner
/// (issue #14: a rejected handshake must never kick a live client).
/// Ownership is the (principal, label) pair (#58): a different principal
/// using the same label is a different owner and gets `conflict`.
pub fn register(
    conns: &mut HashMap<Owner, ConnHandle>,
    routes: &mut HashMap<String, RouteEntry>,
    allowed_hostnames: &[String],
    owner: &Owner,
    requested: &[&str],
    handle: ConnHandle,
    dest: ClientDest,
) -> Registration {
    let mut accepted: Vec<String> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    for h in requested {
        let host = normalize_hostname(h);
        if !is_valid_hostname(&host) {
            rejected.push(format!("{h}:invalid_hostname"));
        } else if !is_authorized(allowed_hostnames, &host) {
            rejected.push(format!("{host}:not_authorized"));
        } else if routes
            .get(&host)
            .is_some_and(|e| e.owner.as_ref() != Some(owner))
        {
            // The internal control route has owner None, which never
            // equals an external Some(owner) → always a conflict.
            rejected.push(format!("{host}:conflict"));
        } else {
            accepted.push(host);
        }
    }

    // No acceptable routes: the handshake fails without touching any
    // existing connection or route (issue #14).
    if accepted.is_empty() {
        return Registration {
            accepted,
            rejected,
            evicted: None,
        };
    }

    // ── LAST ONE WINS within one owner — by design, not a bug ────
    // Route ownership is the (principal, label) pair (#58): the
    // principal comes from the authenticated token's auth rule, the
    // label from X-Jumar-Client. A new connection with the SAME owner
    // replaces the previous connection and ALL of its routes — this
    // is what makes reconnects and route changes work with zero
    // server-side configuration. A DIFFERENT principal using the same
    // label is a different owner: its registrations conflict with the
    // victim's routes instead of evicting them (cross-principal
    // takeover is impossible by construction; see THREAT-MODEL.md).
    // Within one principal, tokens shared across stacks can still
    // take over each other's labels (accepted tradeoff).
    // A handshake that accepts no route never evicts (#14).
    let evicted = conns.insert(owner.clone(), handle);
    routes.retain(|_, e| e.owner.as_ref() != Some(owner));
    for host in &accepted {
        routes.insert(
            host.clone(),
            RouteEntry {
                owner: Some(owner.clone()),
                dest: Dest::Client(dest.clone()),
            },
        );
    }

    Registration {
        accepted,
        rejected,
        evicted,
    }
}

/// Remove a connection and its routes, but only if it is still the
/// registered one for its owner (guard against a newer connection having
/// taken over in the meantime — issue #17: the purge must happen while
/// still holding the conns lock, which the caller guarantees).
///
/// Returns `true` if this connection was the current one and was removed.
pub fn unregister_if_current(
    conns: &mut HashMap<Owner, ConnHandle>,
    routes: &mut HashMap<String, RouteEntry>,
    owner: &Owner,
    shutdown: &Arc<Notify>,
) -> bool {
    let still_current = conns
        .get(owner)
        .is_some_and(|h| Arc::ptr_eq(&h.shutdown, shutdown));
    if still_current {
        conns.remove(owner);
        routes.retain(|_, e| e.owner.as_ref() != Some(owner));
    }
    still_current
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::{mpsc, Semaphore};

    const P1: &str = "principal-1";
    const P2: &str = "principal-2";

    fn owner(principal: &str, label: &str) -> Owner {
        Owner {
            principal: principal.into(),
            label: label.into(),
        }
    }

    fn handle() -> ConnHandle {
        conn(Arc::new(Notify::new()))
    }

    fn conn(shutdown: Arc<Notify>) -> ConnHandle {
        ConnHandle {
            shutdown,
            streams: Arc::new(Semaphore::new(4)),
        }
    }

    fn dest() -> ClientDest {
        let (tx, _rx) = mpsc::channel(1);
        ClientDest {
            open: tx,
            streams: Arc::new(Semaphore::new(4)),
            v2: true,
        }
    }

    fn grants() -> Vec<String> {
        vec!["*.example.com".to_string(), "exact.example.org".to_string()]
    }

    fn seeded_route(owner: Option<Owner>) -> RouteEntry {
        RouteEntry {
            owner,
            dest: Dest::Control,
        }
    }

    #[test]
    fn accepts_authorized_host_and_inserts_route_and_conn() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let o = owner(P1, "stack-a");
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            &o,
            &["app.example.com"],
            handle(),
            dest(),
        );
        assert_eq!(reg.accepted, vec!["app.example.com"]);
        assert!(reg.rejected.is_empty());
        assert!(reg.evicted.is_none());
        assert_eq!(
            routes.get("app.example.com").unwrap().owner,
            Some(o.clone())
        );
        assert!(conns.contains_key(&o));
    }

    #[test]
    fn rejects_hostname_outside_grants() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            &owner(P1, "stack-a"),
            &["evil.other.net"],
            handle(),
            dest(),
        );
        assert!(reg.accepted.is_empty());
        assert_eq!(reg.rejected, vec!["evil.other.net:not_authorized"]);
        assert!(conns.is_empty() && routes.is_empty());
    }

    #[test]
    fn rejects_invalid_hostname_echoing_raw_input() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            &owner(P1, "stack-a"),
            &["bad host!.example.com"],
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["bad host!.example.com:invalid_hostname"]);
    }

    #[test]
    fn rejects_conflict_with_other_owners_route() {
        // Same principal, different label → different owner → conflict.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        routes.insert(
            "app.example.com".to_string(),
            seeded_route(Some(owner(P1, "stack-b"))),
        );
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            &owner(P1, "stack-a"),
            &["app.example.com"],
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["app.example.com:conflict"]);
        assert_eq!(
            routes.get("app.example.com").unwrap().owner,
            Some(owner(P1, "stack-b"))
        );
    }

    #[test]
    fn cross_principal_same_label_conflicts_and_never_evicts() {
        // #58: the vulnerability this change fixes — a token of principal 2
        // naming principal 1's label must not evict anything, even for a
        // host principal 2 is granted.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let victim = owner(P1, "stack-a");
        conns.insert(victim.clone(), handle());
        routes.insert(
            "app.example.com".to_string(),
            seeded_route(Some(victim.clone())),
        );
        let attacker = owner(P2, "stack-a");
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            &attacker,
            &["app.example.com"],
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["app.example.com:conflict"]);
        assert!(reg.accepted.is_empty());
        assert!(reg.evicted.is_none());
        assert_eq!(routes.get("app.example.com").unwrap().owner, Some(victim));
        assert!(!conns.contains_key(&attacker));
    }

    #[test]
    fn cross_principal_same_label_may_register_free_hosts_without_evicting() {
        // #58: the other half — principal 2 may register its own granted,
        // free host under the same label; the victim's routes and
        // connection stay untouched.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let victim = owner(P1, "stack-a");
        conns.insert(victim.clone(), handle());
        routes.insert(
            "app.example.com".to_string(),
            seeded_route(Some(victim.clone())),
        );
        let attacker = owner(P2, "stack-a");
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            &attacker,
            &["other.example.com"],
            handle(),
            dest(),
        );
        assert_eq!(reg.accepted, vec!["other.example.com"]);
        assert!(reg.rejected.is_empty());
        assert!(reg.evicted.is_none());
        assert_eq!(
            routes.get("app.example.com").unwrap().owner,
            Some(victim.clone())
        );
        assert_eq!(
            routes.get("other.example.com").unwrap().owner,
            Some(attacker.clone())
        );
        assert!(conns.contains_key(&victim));
        assert!(conns.contains_key(&attacker));
    }

    #[test]
    fn control_route_owner_none_always_conflicts() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        routes.insert("app.example.com".to_string(), seeded_route(None));
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            &owner(P1, "stack-a"),
            &["app.example.com"],
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["app.example.com:conflict"]);
        assert!(conns.is_empty());
    }

    #[test]
    fn same_owner_reregistration_evicts_and_replaces_routes() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let o = owner(P1, "stack-a");
        let old_shutdown = Arc::new(Notify::new());
        conns.insert(o.clone(), conn(old_shutdown.clone()));
        routes.insert("old.example.com".to_string(), seeded_route(Some(o.clone())));

        let new_shutdown = Arc::new(Notify::new());
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            &o,
            &["new.example.com"],
            conn(new_shutdown.clone()),
            dest(),
        );

        assert_eq!(reg.accepted, vec!["new.example.com"]);
        let evicted = reg.evicted.expect("old connection evicted");
        assert!(Arc::ptr_eq(&evicted.shutdown, &old_shutdown));
        assert!(!routes.contains_key("old.example.com"));
        assert_eq!(
            routes.get("new.example.com").unwrap().owner,
            Some(o.clone())
        );
        assert!(Arc::ptr_eq(&conns.get(&o).unwrap().shutdown, &new_shutdown));
    }

    #[test]
    fn all_rejected_handshake_does_not_evict() {
        // Issue #14: a handshake where every route is refused must leave
        // the existing connection and its routes untouched.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let o = owner(P1, "stack-a");
        let old_shutdown = Arc::new(Notify::new());
        conns.insert(o.clone(), conn(old_shutdown.clone()));
        routes.insert("app.example.com".to_string(), seeded_route(Some(o.clone())));

        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            &o,
            &["evil.other.net"],
            handle(),
            dest(),
        );

        assert!(reg.accepted.is_empty());
        assert!(reg.evicted.is_none());
        assert!(Arc::ptr_eq(&conns.get(&o).unwrap().shutdown, &old_shutdown));
        assert!(routes.contains_key("app.example.com"));
    }

    #[test]
    fn no_routes_sent_does_not_evict() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let o = owner(P1, "stack-a");
        conns.insert(o.clone(), handle());
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            &o,
            &[],
            handle(),
            dest(),
        );
        assert!(reg.accepted.is_empty());
        assert!(reg.evicted.is_none());
        assert!(conns.contains_key(&o));
    }

    #[test]
    fn mixed_accepted_and_rejected_evicts_and_inserts_only_accepted() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let o = owner(P1, "stack-a");
        conns.insert(o.clone(), handle());
        routes.insert(
            "stale.example.com".to_string(),
            seeded_route(Some(o.clone())),
        );

        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            &o,
            &["good.example.com", "evil.other.net"],
            handle(),
            dest(),
        );

        assert_eq!(reg.accepted, vec!["good.example.com"]);
        assert_eq!(reg.rejected, vec!["evil.other.net:not_authorized"]);
        assert!(reg.evicted.is_some());
        assert!(!routes.contains_key("stale.example.com"));
        assert!(routes.contains_key("good.example.com"));
        assert!(!routes.contains_key("evil.other.net"));
    }

    #[test]
    fn unregister_removes_conn_and_routes_when_current() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let o = owner(P1, "stack-a");
        let shutdown = Arc::new(Notify::new());
        conns.insert(o.clone(), conn(shutdown.clone()));
        routes.insert("app.example.com".to_string(), seeded_route(Some(o.clone())));

        assert!(unregister_if_current(
            &mut conns,
            &mut routes,
            &o,
            &shutdown
        ));
        assert!(conns.is_empty());
        assert!(routes.is_empty());
    }

    #[test]
    fn unregister_keeps_newer_connections_routes() {
        // Issue #17: a newer connection with the same owner registered in
        // the meantime — the old connection's cleanup must not remove the
        // fresh conn or its routes.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let o = owner(P1, "stack-a");
        conns.insert(o.clone(), handle()); // the NEW connection
        routes.insert(
            "fresh.example.com".to_string(),
            seeded_route(Some(o.clone())),
        );

        assert!(!unregister_if_current(
            &mut conns,
            &mut routes,
            &o,
            &Arc::new(Notify::new()) // the OLD connection's shutdown
        ));
        assert!(conns.contains_key(&o));
        assert!(routes.contains_key("fresh.example.com"));
    }
}
