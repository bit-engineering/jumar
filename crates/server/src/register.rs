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

use crate::state::{ClientDest, ConnHandle, Dest, RouteEntry};

/// Outcome of one registration attempt.
pub struct Registration {
    /// Requested hostnames that were accepted (granted + valid + free),
    /// normalized.
    pub accepted: Vec<String>,
    /// Rejected requests as `"hostname:reason"` entries (the raw request
    /// echoed for invalid hostnames, so a typo is visible in the response).
    pub rejected: Vec<String>,
    /// The previous connection holding the same owner label, if it was
    /// evicted. The caller must `notify_one()` it AFTER releasing the locks
    /// (issue #23: `notify_one` stores the permit, so this is safe even if
    /// the old driver task is not yet waiting).
    pub evicted: Option<ConnHandle>,
}

/// Decide and apply a registration atomically under the caller's locks.
///
/// Accept/reject is decided FIRST; only if at least one route is accepted
/// does the new connection evict the previous one for the same owner label
/// (issue #14: a rejected handshake must never kick a live client).
pub fn register(
    conns: &mut HashMap<String, ConnHandle>,
    routes: &mut HashMap<String, RouteEntry>,
    allowed_hostnames: &[String],
    client_id: &str,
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
            .is_some_and(|e| e.owner.as_deref() != Some(client_id))
        {
            // The internal control route has owner None, which never
            // equals an external Some(label) → always a conflict.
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

    // ── LAST ONE WINS — this is by design, not a bug ────────────
    // Route ownership is the client-chosen X-Jumar-Client label,
    // NOT the token. A new connection with the same label replaces
    // the previous connection and ALL of its routes. This is what
    // makes reconnects and route changes work with zero server-side
    // configuration: a stack simply dials again with its label and
    // its (possibly new) route set.
    //
    // Accepted tradeoff (documented in docs/THREAT-MODEL.md): any
    // token that can register at least one hostname can evict ANY
    // label by naming it — eviction removes all of that label's
    // routes, including ones the attacker's token does not grant.
    // Tokens are therefore trusted operators, not isolated
    // principals. Binding ownership to (auth rule, label) would
    // isolate tokens from each other; deliberately not done (KISS).
    // A handshake that accepts no route never evicts (#14).
    // Drop the previous connection and its routes (owner None =
    // the internal control route never matches an external label).
    let evicted = conns.insert(client_id.to_string(), handle);
    routes.retain(|_, e| e.owner.as_deref() != Some(client_id));
    for host in &accepted {
        routes.insert(
            host.clone(),
            RouteEntry {
                owner: Some(client_id.to_string()),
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
/// registered one for its label (guard against a newer connection having
/// taken over in the meantime — issue #17: the purge must happen while
/// still holding the conns lock, which the caller guarantees).
///
/// Returns `true` if this connection was the current one and was removed.
pub fn unregister_if_current(
    conns: &mut HashMap<String, ConnHandle>,
    routes: &mut HashMap<String, RouteEntry>,
    client_id: &str,
    shutdown: &Arc<Notify>,
) -> bool {
    let still_current = conns
        .get(client_id)
        .is_some_and(|h| Arc::ptr_eq(&h.shutdown, shutdown));
    if still_current {
        conns.remove(client_id);
        routes.retain(|_, e| e.owner.as_deref() != Some(client_id));
    }
    still_current
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::{mpsc, Semaphore};

    fn handle() -> ConnHandle {
        ConnHandle {
            shutdown: Arc::new(Notify::new()),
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

    fn seeded_route(owner: Option<&str>) -> RouteEntry {
        RouteEntry {
            owner: owner.map(str::to_string),
            dest: Dest::Control,
        }
    }

    #[test]
    fn accepts_authorized_host_and_inserts_route_and_conn() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            "stack-a",
            &["app.example.com"],
            handle(),
            dest(),
        );
        assert_eq!(reg.accepted, vec!["app.example.com"]);
        assert!(reg.rejected.is_empty());
        assert!(reg.evicted.is_none());
        assert_eq!(
            routes.get("app.example.com").unwrap().owner.as_deref(),
            Some("stack-a")
        );
        assert!(conns.contains_key("stack-a"));
    }

    #[test]
    fn rejects_hostname_outside_grants() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            "stack-a",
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
            "stack-a",
            &["bad host!.example.com"],
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["bad host!.example.com:invalid_hostname"]);
    }

    #[test]
    fn rejects_conflict_with_other_labels_route() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        routes.insert("app.example.com".to_string(), seeded_route(Some("stack-b")));
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            "stack-a",
            &["app.example.com"],
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["app.example.com:conflict"]);
        assert_eq!(
            routes.get("app.example.com").unwrap().owner.as_deref(),
            Some("stack-b")
        );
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
            "stack-a",
            &["app.example.com"],
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["app.example.com:conflict"]);
        assert!(conns.is_empty());
    }

    #[test]
    fn same_label_reregistration_evicts_and_replaces_routes() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let old_shutdown = Arc::new(Notify::new());
        conns.insert(
            "stack-a".to_string(),
            ConnHandle {
                shutdown: old_shutdown.clone(),
            },
        );
        routes.insert("old.example.com".to_string(), seeded_route(Some("stack-a")));

        let new_shutdown = Arc::new(Notify::new());
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            "stack-a",
            &["new.example.com"],
            ConnHandle {
                shutdown: new_shutdown.clone(),
            },
            dest(),
        );

        assert_eq!(reg.accepted, vec!["new.example.com"]);
        let evicted = reg.evicted.expect("old connection evicted");
        assert!(Arc::ptr_eq(&evicted.shutdown, &old_shutdown));
        assert!(!routes.contains_key("old.example.com"));
        assert_eq!(
            routes.get("new.example.com").unwrap().owner.as_deref(),
            Some("stack-a")
        );
        assert!(Arc::ptr_eq(
            &conns.get("stack-a").unwrap().shutdown,
            &new_shutdown
        ));
    }

    #[test]
    fn all_rejected_handshake_does_not_evict() {
        // Issue #14: a handshake where every route is refused must leave
        // the existing connection and its routes untouched.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let old_shutdown = Arc::new(Notify::new());
        conns.insert(
            "stack-a".to_string(),
            ConnHandle {
                shutdown: old_shutdown.clone(),
            },
        );
        routes.insert("app.example.com".to_string(), seeded_route(Some("stack-a")));

        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            "stack-a",
            &["evil.other.net"],
            handle(),
            dest(),
        );

        assert!(reg.accepted.is_empty());
        assert!(reg.evicted.is_none());
        assert!(Arc::ptr_eq(
            &conns.get("stack-a").unwrap().shutdown,
            &old_shutdown
        ));
        assert!(routes.contains_key("app.example.com"));
    }

    #[test]
    fn no_routes_sent_does_not_evict() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        conns.insert("stack-a".to_string(), handle());
        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            "stack-a",
            &[],
            handle(),
            dest(),
        );
        assert!(reg.accepted.is_empty());
        assert!(reg.evicted.is_none());
        assert!(conns.contains_key("stack-a"));
    }

    #[test]
    fn mixed_accepted_and_rejected_evicts_and_inserts_only_accepted() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        conns.insert("stack-a".to_string(), handle());
        routes.insert(
            "stale.example.com".to_string(),
            seeded_route(Some("stack-a")),
        );

        let reg = register(
            &mut conns,
            &mut routes,
            &grants(),
            "stack-a",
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
        let shutdown = Arc::new(Notify::new());
        conns.insert(
            "stack-a".to_string(),
            ConnHandle {
                shutdown: shutdown.clone(),
            },
        );
        routes.insert("app.example.com".to_string(), seeded_route(Some("stack-a")));

        assert!(unregister_if_current(
            &mut conns,
            &mut routes,
            "stack-a",
            &shutdown
        ));
        assert!(conns.is_empty());
        assert!(routes.is_empty());
    }

    #[test]
    fn unregister_keeps_newer_connections_routes() {
        // Issue #17: a newer connection with the same label registered in
        // the meantime — the old connection's cleanup must not remove the
        // fresh conn or its routes.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let old_shutdown = Arc::new(Notify::new());
        conns.insert("stack-a".to_string(), handle()); // the NEW connection
        routes.insert(
            "fresh.example.com".to_string(),
            seeded_route(Some("stack-a")),
        );

        assert!(!unregister_if_current(
            &mut conns,
            &mut routes,
            "stack-a",
            &old_shutdown
        ));
        assert!(conns.contains_key("stack-a"));
        assert!(routes.contains_key("fresh.example.com"));
    }
}
