//! Route registration: the pure accept/reject/evict decision, extracted from
//! the control handshake so it can be unit-tested without any I/O.
//!
//! Locking contract: the caller holds BOTH `conns` and `routes` locks (in
//! that order — lock order everywhere: conns → routes) for the duration of
//! the call. The functions here never lock, never await, never do I/O.

use std::collections::HashMap;
use std::sync::Arc;

use jumar_common::{
    is_authorized, is_valid_hostname, normalize_hostname, tcp_route_key, ListenerMode,
};
use tokio::sync::Notify;

use crate::state::{ClientDest, ConnHandle, Dest, Owner, RouteEntry};

/// Outcome of one registration attempt.
pub struct Registration {
    /// Requested routes that were accepted (granted + valid + free):
    /// normalized hostnames, and `tcp:<port>` keys for TCP routes (#61).
    pub accepted: Vec<String>,
    /// Rejected requests as `"route:reason"` entries (the raw request
    /// echoed for invalid hostnames/ports, so a typo is visible in the
    /// response).
    pub rejected: Vec<String>,
    /// The previous connection holding the same owner, if it was evicted.
    /// The caller must `notify_one()` it AFTER releasing the locks
    /// (issue #23: `notify_one` stores the permit, so this is safe even if
    /// the old driver task is not yet waiting).
    pub evicted: Option<ConnHandle>,
}

/// One route requested in the control handshake (#61): a hostname route
/// (X-Jumar-Route) or a raw-TCP port route (X-Jumar-TCP-Route, v3 only).
/// Both share one registration path — accept/reject/evict semantics are
/// identical, only the validation differs.
#[derive(Debug, Clone, Copy)]
pub enum RouteRequest<'a> {
    Hostname(&'a str),
    TcpPort(&'a str),
}

/// Operator policy for one registration (#62): the principal's grants
/// plus the server's listener table. Owned so tests construct it
/// trivially; the handshake builds it from the authenticated principal
/// and the shared listener table.
#[derive(Debug, Clone, Default)]
pub struct RoutePolicy {
    pub allowed_hostnames: Vec<String>,
    /// Raw-TCP ports the principal may register (strict allowlist).
    pub allowed_tcp_ports: Vec<u16>,
    /// port → configured listener mode, from [[listeners]].
    pub listener_modes: HashMap<u16, ListenerMode>,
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
    policy: &RoutePolicy,
    owner: &Owner,
    requested: &[RouteRequest<'_>],
    handle: ConnHandle,
    dest: ClientDest,
) -> Registration {
    let mut accepted: Vec<String> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    for req in requested {
        match req {
            RouteRequest::Hostname(h) => {
                let host = normalize_hostname(h);
                if !is_valid_hostname(&host) {
                    rejected.push(format!("{h}:invalid_hostname"));
                } else if !is_authorized(&policy.allowed_hostnames, &host) {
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
            RouteRequest::TcpPort(p) => {
                // Raw-TCP passthrough routes (#61/#62) live in the SAME
                // routing table under synthetic "tcp:<port>" keys, so
                // ownership, conflict, eviction and cleanup semantics are
                // identical to hostname routes. Registration is a strict
                // allowlist: the port must be a configured passthrough
                // listener AND granted to this principal.
                let port = match p.parse::<u16>() {
                    Ok(port) if port != 0 => port,
                    _ => {
                        rejected.push(format!("{p}:invalid_port"));
                        continue;
                    }
                };
                let key = tcp_route_key(port);
                match policy.listener_modes.get(&port) {
                    None => {
                        rejected.push(format!("{key}:no_listener"));
                        continue;
                    }
                    Some(m) if *m != ListenerMode::Passthrough => {
                        // Client-visible: the port's configured mode. The
                        // holder's principal/label never appears here.
                        rejected.push(format!("{key}:mode_{}", m.as_str()));
                        continue;
                    }
                    _ => {}
                }
                if !policy.allowed_tcp_ports.contains(&port) {
                    rejected.push(format!("{key}:not_authorized"));
                    continue;
                }
                if routes
                    .get(&key)
                    .is_some_and(|e| e.owner.as_ref() != Some(owner))
                {
                    rejected.push(format!("{key}:conflict"));
                    continue;
                }
                accepted.push(key);
            }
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
    for key in &accepted {
        routes.insert(
            key.clone(),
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
            version: jumar_common::ControlVersion::V2,
        }
    }

    fn grants() -> Vec<String> {
        vec!["*.example.com".to_string(), "exact.example.org".to_string()]
    }

    fn pol() -> RoutePolicy {
        RoutePolicy {
            allowed_hostnames: grants(),
            ..Default::default()
        }
    }

    fn pol_tcp(granted_ports: &[u16], modes: &[(u16, ListenerMode)]) -> RoutePolicy {
        RoutePolicy {
            allowed_hostnames: grants(),
            allowed_tcp_ports: granted_ports.to_vec(),
            listener_modes: modes.iter().copied().collect(),
        }
    }

    fn hosts<'a>(requested: &'a [&'a str]) -> Vec<RouteRequest<'a>> {
        requested
            .iter()
            .copied()
            .map(RouteRequest::Hostname)
            .collect()
    }

    fn tcp<'a>(ports: &'a [&'a str]) -> Vec<RouteRequest<'a>> {
        ports.iter().copied().map(RouteRequest::TcpPort).collect()
    }

    fn both<'a>(hostnames: &'a [&'a str], ports: &'a [&'a str]) -> Vec<RouteRequest<'a>> {
        hosts(hostnames).into_iter().chain(tcp(ports)).collect()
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
            &pol(),
            &o,
            &hosts(&["app.example.com"]),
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
            &pol(),
            &owner(P1, "stack-a"),
            &hosts(&["evil.other.net"]),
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
            &pol(),
            &owner(P1, "stack-a"),
            &hosts(&["bad host!.example.com"]),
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
            &pol(),
            &owner(P1, "stack-a"),
            &hosts(&["app.example.com"]),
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
            &pol(),
            &attacker,
            &hosts(&["app.example.com"]),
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
            &pol(),
            &attacker,
            &hosts(&["other.example.com"]),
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
            &pol(),
            &owner(P1, "stack-a"),
            &hosts(&["app.example.com"]),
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
            &pol(),
            &o,
            &hosts(&["new.example.com"]),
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
            &pol(),
            &o,
            &hosts(&["evil.other.net"]),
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
        let reg = register(&mut conns, &mut routes, &pol(), &o, &[], handle(), dest());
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
            &pol(),
            &o,
            &hosts(&["good.example.com", "evil.other.net"]),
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

    #[test]
    fn tcp_route_accepted_under_synthetic_key() {
        // #61/#62: a free, configured, granted passthrough port is accepted
        // into the same table as hostnames.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let o = owner(P1, "stack-a");
        let reg = register(
            &mut conns,
            &mut routes,
            &pol_tcp(&[2525], &[(2525, ListenerMode::Passthrough)]),
            &o,
            &tcp(&["2525"]),
            handle(),
            dest(),
        );
        assert_eq!(reg.accepted, vec!["tcp:2525"]);
        assert!(reg.rejected.is_empty());
        assert_eq!(routes.get("tcp:2525").unwrap().owner, Some(o.clone()));
        assert!(conns.contains_key(&o));
    }

    #[test]
    fn tcp_route_invalid_ports_rejected_echoing_raw_input() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let reg = register(
            &mut conns,
            &mut routes,
            &pol(),
            &owner(P1, "stack-a"),
            &tcp(&["abc", "0", "70000", "-1"]),
            handle(),
            dest(),
        );
        assert!(reg.accepted.is_empty());
        assert_eq!(
            reg.rejected,
            vec![
                "abc:invalid_port",
                "0:invalid_port",
                "70000:invalid_port",
                "-1:invalid_port"
            ]
        );
        assert!(conns.is_empty() && routes.is_empty());
    }

    #[test]
    fn tcp_route_conflict_with_other_owner() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        routes.insert(
            "tcp:2525".to_string(),
            seeded_route(Some(owner(P1, "stack-b"))),
        );
        let reg = register(
            &mut conns,
            &mut routes,
            &pol_tcp(&[2525], &[(2525, ListenerMode::Passthrough)]),
            &owner(P1, "stack-a"),
            &tcp(&["2525"]),
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["tcp:2525:conflict"]);
        assert_eq!(
            routes.get("tcp:2525").unwrap().owner,
            Some(owner(P1, "stack-b"))
        );
    }

    #[test]
    fn cross_principal_tcp_conflict_never_evicts() {
        // #58/#61: a different principal naming the victim's label and
        // port must conflict, not evict — same guarantee as hostnames.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let victim = owner(P1, "stack-a");
        conns.insert(victim.clone(), handle());
        routes.insert("tcp:2525".to_string(), seeded_route(Some(victim.clone())));
        let attacker = owner(P2, "stack-a");
        let reg = register(
            &mut conns,
            &mut routes,
            &pol_tcp(&[2525], &[(2525, ListenerMode::Passthrough)]),
            &attacker,
            &tcp(&["2525"]),
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["tcp:2525:conflict"]);
        assert!(reg.evicted.is_none());
        assert_eq!(routes.get("tcp:2525").unwrap().owner, Some(victim));
        assert!(!conns.contains_key(&attacker));
    }

    #[test]
    fn same_owner_reregistration_replaces_tcp_routes() {
        // Last-one-wins applies to TCP routes too: the reconnect purges
        // the owner's old tcp keys along with its hostname routes.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let o = owner(P1, "stack-a");
        let old_shutdown = Arc::new(Notify::new());
        conns.insert(o.clone(), conn(old_shutdown.clone()));
        routes.insert("tcp:2525".to_string(), seeded_route(Some(o.clone())));
        routes.insert("old.example.com".to_string(), seeded_route(Some(o.clone())));

        let reg = register(
            &mut conns,
            &mut routes,
            &pol_tcp(&[2526], &[(2526, ListenerMode::Passthrough)]),
            &o,
            &both(&["new.example.com"], &["2526"]),
            handle(),
            dest(),
        );

        assert_eq!(reg.accepted, vec!["new.example.com", "tcp:2526"]);
        assert!(reg.evicted.is_some());
        assert!(!routes.contains_key("tcp:2525"));
        assert!(!routes.contains_key("old.example.com"));
        assert!(routes.contains_key("tcp:2526"));
        assert!(routes.contains_key("new.example.com"));
    }

    #[test]
    fn all_rejected_tcp_handshake_does_not_evict() {
        // #14 analog for TCP: a handshake whose only TCP request conflicts
        // must leave the existing connection and routes untouched.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let o = owner(P1, "stack-a");
        let old_shutdown = Arc::new(Notify::new());
        conns.insert(o.clone(), conn(old_shutdown.clone()));
        routes.insert(
            "tcp:2525".to_string(),
            seeded_route(Some(owner(P1, "stack-b"))),
        );

        let reg = register(
            &mut conns,
            &mut routes,
            &pol_tcp(&[2525], &[(2525, ListenerMode::Passthrough)]),
            &o,
            &tcp(&["2525"]),
            handle(),
            dest(),
        );

        assert!(reg.accepted.is_empty());
        assert!(reg.evicted.is_none());
        assert!(Arc::ptr_eq(&conns.get(&o).unwrap().shutdown, &old_shutdown));
        assert!(routes.contains_key("tcp:2525"));
    }

    #[test]
    fn unregister_removes_tcp_routes_too() {
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let o = owner(P1, "stack-a");
        let shutdown = Arc::new(Notify::new());
        conns.insert(o.clone(), conn(shutdown.clone()));
        routes.insert("tcp:2525".to_string(), seeded_route(Some(o.clone())));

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
    fn tcp_route_without_listener_rejected() {
        // #62: strict allowlist — a granted port with no configured
        // listener cannot be registered.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let reg = register(
            &mut conns,
            &mut routes,
            &pol_tcp(&[2525], &[]),
            &owner(P1, "stack-a"),
            &tcp(&["2525"]),
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["tcp:2525:no_listener"]);
        assert!(conns.is_empty() && routes.is_empty());
    }

    #[test]
    fn tcp_route_on_non_passthrough_port_rejected_with_mode() {
        // #62: the mode is fixed per port by the operator; the client-
        // visible rejection names the configured mode.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let reg = register(
            &mut conns,
            &mut routes,
            &pol_tcp(
                &[443, 465],
                &[(443, ListenerMode::Https), (465, ListenerMode::Sni)],
            ),
            &owner(P1, "stack-a"),
            &tcp(&["443", "465"]),
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["tcp:443:mode_https", "tcp:465:mode_sni"]);
        assert!(conns.is_empty() && routes.is_empty());
    }

    #[test]
    fn tcp_route_not_granted_rejected() {
        // #62: a configured passthrough port the principal was not granted.
        let mut conns = HashMap::new();
        let mut routes = HashMap::new();
        let reg = register(
            &mut conns,
            &mut routes,
            &pol_tcp(&[], &[(2525, ListenerMode::Passthrough)]),
            &owner(P1, "stack-a"),
            &tcp(&["2525"]),
            handle(),
            dest(),
        );
        assert_eq!(reg.rejected, vec!["tcp:2525:not_authorized"]);
        assert!(conns.is_empty() && routes.is_empty());
    }
}
