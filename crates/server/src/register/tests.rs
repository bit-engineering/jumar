use super::*;
use jumar_common::parse_edge;
use tokio::sync::{mpsc, Semaphore};

const P1: &str = "principal-1";
const P2: &str = "principal-2";

fn owner(principal: &str, label: &str) -> Arc<Owner> {
    Arc::new(Owner {
        principal: principal.into(),
        label: label.into(),
    })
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
        version: ControlVersion::V3,
    }
}

fn key(edge: &str) -> RouteKey {
    parse_edge(edge).unwrap()
}

fn keys(edges: &[&str]) -> Vec<RouteKey> {
    edges.iter().map(|e| key(e)).collect()
}

fn grants() -> Vec<String> {
    vec!["*.example.com".to_string(), "exact.example.org".to_string()]
}

/// Listener table used by most tests: two https ports, one sni port,
/// one passthrough port.
fn pol() -> RoutePolicy {
    RoutePolicy {
        allowed_hostnames: grants(),
        allowed_tcp_ports: vec![],
        listener_modes: [
            (443, ListenerMode::Sni),
            (8443, ListenerMode::Sni),
            (4465, ListenerMode::Sni),
            (25, ListenerMode::Passthrough),
        ]
        .into_iter()
        .collect(),
        version: ControlVersion::V3,
        max_routes: 64,
        max_owners_per_principal: 256,
    }
}

fn pol_tcp(granted_ports: &[u16]) -> RoutePolicy {
    RoutePolicy {
        allowed_tcp_ports: granted_ports.to_vec(),
        ..pol()
    }
}

fn seeded_route(owner: Option<Arc<Owner>>) -> RouteEntry {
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
        &keys(&["app.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.accepted, vec!["app.example.com:443"]);
    assert!(reg.rejected.is_empty());
    assert!(reg.evicted.is_none());
    assert_eq!(
        routes.get(&key("app.example.com")).unwrap().owner,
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
        &keys(&["evil.other.net"]),
        handle(),
        dest(),
    );
    assert!(reg.accepted.is_empty());
    assert_eq!(reg.rejected, vec!["evil.other.net:443:not_authorized"]);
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
        &keys(&["bad host!.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(
        reg.rejected,
        vec!["bad host!.example.com:443:invalid_hostname"]
    );
}

#[test]
fn normalizes_hostnames_into_one_canonical_key() {
    // Case and trailing dots must not create a second route or dodge
    // a conflict check.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let o = owner(P1, "stack-a");
    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &o,
        &keys(&["App.Example.COM."]),
        handle(),
        dest(),
    );
    assert_eq!(reg.accepted, vec!["app.example.com:443"]);
    assert!(routes.contains_key(&key("app.example.com")));
    // The same host written differently conflicts with the first route.
    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &owner(P1, "stack-b"),
        &keys(&["APP.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.rejected, vec!["APP.example.com:443:conflict"]);
}

#[test]
fn rejects_conflict_with_other_owners_route() {
    // Same principal, different label → different owner → conflict.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    routes.insert(
        key("app.example.com"),
        seeded_route(Some(owner(P1, "stack-b"))),
    );
    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &owner(P1, "stack-a"),
        &keys(&["app.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.rejected, vec!["app.example.com:443:conflict"]);
    assert_eq!(
        routes.get(&key("app.example.com")).unwrap().owner,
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
        key("app.example.com"),
        seeded_route(Some(victim.clone())),
    );
    let attacker = owner(P2, "stack-a");
    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &attacker,
        &keys(&["app.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.rejected, vec!["app.example.com:443:conflict"]);
    assert!(reg.accepted.is_empty());
    assert!(reg.evicted.is_none());
    assert_eq!(
        routes.get(&key("app.example.com")).unwrap().owner,
        Some(victim)
    );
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
        key("app.example.com"),
        seeded_route(Some(victim.clone())),
    );
    let attacker = owner(P2, "stack-a");
    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &attacker,
        &keys(&["other.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.accepted, vec!["other.example.com:443"]);
    assert!(reg.rejected.is_empty());
    assert!(reg.evicted.is_none());
    assert_eq!(
        routes.get(&key("app.example.com")).unwrap().owner,
        Some(victim.clone())
    );
    assert_eq!(
        routes.get(&key("other.example.com")).unwrap().owner,
        Some(attacker.clone())
    );
    assert!(conns.contains_key(&victim));
    assert!(conns.contains_key(&attacker));
}

#[test]
fn control_route_owner_none_always_conflicts() {
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    routes.insert(key("app.example.com"), seeded_route(None));
    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &owner(P1, "stack-a"),
        &keys(&["app.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.rejected, vec!["app.example.com:443:conflict"]);
    assert!(conns.is_empty());
}

#[test]
fn same_owner_reregistration_evicts_and_replaces_routes() {
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let o = owner(P1, "stack-a");
    let old_shutdown = Arc::new(Notify::new());
    conns.insert(o.clone(), conn(old_shutdown.clone()));
    routes.insert(
        key("old.example.com"),
        seeded_route(Some(o.clone())),
    );

    let new_shutdown = Arc::new(Notify::new());
    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &o,
        &keys(&["new.example.com"]),
        conn(new_shutdown.clone()),
        dest(),
    );

    assert_eq!(reg.accepted, vec!["new.example.com:443"]);
    let evicted = reg.evicted.expect("old connection evicted");
    assert!(Arc::ptr_eq(&evicted.shutdown, &old_shutdown));
    assert!(!routes.contains_key(&key("old.example.com")));
    assert_eq!(
        routes.get(&key("new.example.com")).unwrap().owner,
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
    routes.insert(
        key("app.example.com"),
        seeded_route(Some(o.clone())),
    );

    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &o,
        &keys(&["evil.other.net"]),
        handle(),
        dest(),
    );

    assert!(reg.accepted.is_empty());
    assert!(reg.evicted.is_none());
    assert!(Arc::ptr_eq(&conns.get(&o).unwrap().shutdown, &old_shutdown));
    assert!(routes.contains_key(&key("app.example.com")));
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
        key("stale.example.com"),
        seeded_route(Some(o.clone())),
    );

    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &o,
        &keys(&["good.example.com", "evil.other.net"]),
        handle(),
        dest(),
    );

    assert_eq!(reg.accepted, vec!["good.example.com:443"]);
    assert_eq!(reg.rejected, vec!["evil.other.net:443:not_authorized"]);
    assert!(reg.evicted.is_some());
    assert!(!routes.contains_key(&key("stale.example.com")));
    assert!(routes.contains_key(&key("good.example.com")));
    assert!(!routes.contains_key(&key("evil.other.net")));
}

#[test]
fn unregister_removes_conn_and_routes_when_current() {
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let o = owner(P1, "stack-a");
    let shutdown = Arc::new(Notify::new());
    conns.insert(o.clone(), conn(shutdown.clone()));
    routes.insert(
        key("app.example.com"),
        seeded_route(Some(o.clone())),
    );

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
        key("fresh.example.com"),
        seeded_route(Some(o.clone())),
    );

    assert!(!unregister_if_current(
        &mut conns,
        &mut routes,
        &o,
        &Arc::new(Notify::new()) // the OLD connection's shutdown
    ));
    assert!(conns.contains_key(&o));
    assert!(routes.contains_key(&key("fresh.example.com")));
}

// ── #66: the (port, hostname) key model ────────────────────────

#[test]
fn same_hostname_on_two_ports_is_two_independent_routes() {
    // #66 core: one hostname may map to different backends per port.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let o = owner(P1, "stack-a");
    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &o,
        &keys(&["app.example.com:443", "app.example.com:8443"]),
        handle(),
        dest(),
    );
    assert_eq!(
        reg.accepted,
        vec!["app.example.com:443", "app.example.com:8443"]
    );
    assert!(routes.contains_key(&key("app.example.com:443")));
    assert!(routes.contains_key(&key("app.example.com:8443")));

    // A conflict on one port does not affect the other.
    let mut routes = HashMap::new();
    routes.insert(
        key("app.example.com:8443"),
        seeded_route(Some(owner(P1, "stack-b"))),
    );
    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &owner(P1, "stack-a"),
        &keys(&["app.example.com:443", "app.example.com:8443"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.accepted, vec!["app.example.com:443"]);
    assert_eq!(reg.rejected, vec!["app.example.com:8443:conflict"]);
}

#[test]
fn hostname_route_on_sni_port_accepted() {
    // #66: sni-mode listeners are host-routed, so hostname routes are
    // valid on them.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &owner(P1, "stack-a"),
        &keys(&["mail.example.com:4465"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.accepted, vec!["mail.example.com:4465"]);
    assert!(routes.contains_key(&key("mail.example.com:4465")));
}

#[test]
fn hostname_route_on_passthrough_port_rejected_with_mode() {
    // #66 fail-fast: passthrough extracts no hostname, so the key
    // could never match a visitor.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let reg = register(
        &mut conns,
        &mut routes,
        &pol_tcp(&[25]),
        &owner(P1, "stack-a"),
        &keys(&["app.example.com:25"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.rejected, vec!["app.example.com:25:mode_passthrough"]);
    assert!(conns.is_empty() && routes.is_empty());
}

#[test]
fn port_only_route_on_host_routed_port_rejected_with_mode() {
    // #66 fail-fast: https/sni always extract a hostname, so a
    // port-only key could never match.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let reg = register(
        &mut conns,
        &mut routes,
        &pol_tcp(&[443, 4465]),
        &owner(P1, "stack-a"),
        &keys(&[":443", ":4465"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.rejected, vec![":443:mode_sni", ":4465:mode_sni"]);
    assert!(conns.is_empty() && routes.is_empty());
}

#[test]
fn route_on_unconfigured_port_rejected() {
    // #66 fail-fast: no listener, no route — for both key shapes.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let reg = register(
        &mut conns,
        &mut routes,
        &pol_tcp(&[9999]),
        &owner(P1, "stack-a"),
        &keys(&["app.example.com:9999", ":9999"]),
        handle(),
        dest(),
    );
    assert_eq!(
        reg.rejected,
        vec!["app.example.com:9999:no_listener", ":9999:no_listener"]
    );
    assert!(conns.is_empty() && routes.is_empty());
}

#[test]
fn port_only_route_accepted() {
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let o = owner(P1, "stack-a");
    let reg = register(
        &mut conns,
        &mut routes,
        &pol_tcp(&[25]),
        &o,
        &keys(&[":25"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.accepted, vec![":25"]);
    assert!(reg.rejected.is_empty());
    assert_eq!(routes.get(&key(":25")).unwrap().owner, Some(o.clone()));
    assert!(conns.contains_key(&o));
}

#[test]
fn port_only_route_not_granted_rejected() {
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let reg = register(
        &mut conns,
        &mut routes,
        &pol(),
        &owner(P1, "stack-a"),
        &keys(&[":25"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.rejected, vec![":25:not_authorized"]);
    assert!(conns.is_empty() && routes.is_empty());
}

#[test]
fn port_only_route_conflict_with_other_owner() {
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    routes.insert(key(":25"), seeded_route(Some(owner(P1, "stack-b"))));
    let reg = register(
        &mut conns,
        &mut routes,
        &pol_tcp(&[25]),
        &owner(P1, "stack-a"),
        &keys(&[":25"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.rejected, vec![":25:conflict"]);
    assert_eq!(
        routes.get(&key(":25")).unwrap().owner,
        Some(owner(P1, "stack-b"))
    );
}

#[test]
fn cross_principal_port_only_conflict_never_evicts() {
    // #58: same guarantee as hostnames, for port-only keys.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let victim = owner(P1, "stack-a");
    conns.insert(victim.clone(), handle());
    routes.insert(key(":25"), seeded_route(Some(victim.clone())));
    let attacker = owner(P2, "stack-a");
    let reg = register(
        &mut conns,
        &mut routes,
        &pol_tcp(&[25]),
        &attacker,
        &keys(&[":25"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.rejected, vec![":25:conflict"]);
    assert!(reg.evicted.is_none());
    assert_eq!(routes.get(&key(":25")).unwrap().owner, Some(victim));
    assert!(!conns.contains_key(&attacker));
}

#[test]
fn same_owner_reregistration_replaces_all_route_shapes() {
    // Last-one-wins purges host and port-only routes alike.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let o = owner(P1, "stack-a");
    let old_shutdown = Arc::new(Notify::new());
    conns.insert(o.clone(), conn(old_shutdown.clone()));
    routes.insert(key(":25"), seeded_route(Some(o.clone())));
    routes.insert(key("old.example.com"), seeded_route(Some(o.clone())));

    let mut policy = pol_tcp(&[2526]);
    policy
        .listener_modes
        .insert(2526, ListenerMode::Passthrough);
    let reg = register(
        &mut conns,
        &mut routes,
        &policy,
        &o,
        &keys(&["new.example.com", ":2526"]),
        handle(),
        dest(),
    );

    assert_eq!(reg.accepted, vec!["new.example.com:443", ":2526"]);
    assert!(reg.evicted.is_some());
    assert!(!routes.contains_key(&key(":25")));
    assert!(!routes.contains_key(&key("old.example.com")));
    assert!(routes.contains_key(&key(":2526")));
    assert!(routes.contains_key(&key("new.example.com")));
}

#[test]
fn all_rejected_port_only_handshake_does_not_evict() {
    // #14 analog for port-only routes.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let o = owner(P1, "stack-a");
    let old_shutdown = Arc::new(Notify::new());
    conns.insert(o.clone(), conn(old_shutdown.clone()));
    routes.insert(key(":25"), seeded_route(Some(owner(P1, "stack-b"))));

    let reg = register(
        &mut conns,
        &mut routes,
        &pol_tcp(&[25]),
        &o,
        &keys(&[":25"]),
        handle(),
        dest(),
    );

    assert!(reg.accepted.is_empty());
    assert!(reg.evicted.is_none());
    assert!(Arc::ptr_eq(&conns.get(&o).unwrap().shutdown, &old_shutdown));
    assert!(routes.contains_key(&key(":25")));
}

#[test]
fn unregister_removes_port_only_routes_too() {
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let o = owner(P1, "stack-a");
    let shutdown = Arc::new(Notify::new());
    conns.insert(o.clone(), conn(shutdown.clone()));
    routes.insert(key(":25"), seeded_route(Some(o.clone())));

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
fn pre_v3_rejects_port_only_and_non_443_port_keys() {
    // #66: pre-v3 frames cannot represent these keys — reject with a
    // clear reason instead of accepting a route that cannot be served.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let mut policy = pol_tcp(&[25]);
    policy.version = ControlVersion::V2;
    let reg = register(
        &mut conns,
        &mut routes,
        &policy,
        &owner(P1, "stack-a"),
        &keys(&[":25", "app.example.com:8443"]),
        handle(),
        dest(),
    );
    assert!(reg.accepted.is_empty());
    assert_eq!(
        reg.rejected,
        vec![":25:requires_v3", "app.example.com:8443:requires_v3"]
    );
    assert!(conns.is_empty() && routes.is_empty());
}

#[test]
fn pre_v3_accepts_legacy_443_hostname_keys() {
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let mut policy = pol();
    policy.version = ControlVersion::V1;
    let reg = register(
        &mut conns,
        &mut routes,
        &policy,
        &owner(P1, "stack-a"),
        &keys(&["app.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.accepted, vec!["app.example.com:443"]);
    assert!(routes.contains_key(&key("app.example.com")));
}

#[test]
fn route_cap_rejects_excess_per_route() {
    // #70: beyond max_routes, further routes are rejected per-route
    // with a clear reason; the accepted ones still register.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let mut policy = pol();
    policy.max_routes = 2;
    let reg = register(
        &mut conns,
        &mut routes,
        &policy,
        &owner(P1, "stack-a"),
        &keys(&["a.example.com", "b.example.com", "c.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.accepted, vec!["a.example.com:443", "b.example.com:443"]);
    assert_eq!(reg.rejected, vec!["c.example.com:443:too_many_routes"]);
    assert!(!reg.owner_cap_exceeded);
    assert_eq!(routes.len(), 2);
}

#[test]
fn owner_cap_refuses_new_owner_beyond_cap() {
    // #70: with the cap reached, a NEW owner of the same principal is
    // refused before anything is registered or evicted.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let mut policy = pol();
    policy.max_owners_per_principal = 1;

    let first = owner(P1, "stack-a");
    let reg = register(
        &mut conns,
        &mut routes,
        &policy,
        &first,
        &keys(&["a.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.accepted, vec!["a.example.com:443"]);

    let second = owner(P1, "stack-b");
    let reg = register(
        &mut conns,
        &mut routes,
        &policy,
        &second,
        &keys(&["b.example.com"]),
        handle(),
        dest(),
    );
    assert!(reg.accepted.is_empty());
    assert!(reg.owner_cap_exceeded);
    assert!(reg.evicted.is_none());
    // The first owner's connection and routes are untouched.
    assert!(conns.contains_key(&first));
    assert!(!conns.contains_key(&second));
    assert!(routes.contains_key(&key("a.example.com")));
    assert!(!routes.contains_key(&key("b.example.com")));
}

#[test]
fn owner_cap_allows_reconnect_of_existing_owner() {
    // #70: a reconnect of an existing owner replaces itself even at
    // the cap — last-one-wins must keep working.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let mut policy = pol();
    policy.max_owners_per_principal = 1;

    let o = owner(P1, "stack-a");
    let old_shutdown = Arc::new(Notify::new());
    conns.insert(o.clone(), conn(old_shutdown.clone()));
    routes.insert(key("a.example.com"), seeded_route(Some(o.clone())));

    let new_shutdown = Arc::new(Notify::new());
    let reg = register(
        &mut conns,
        &mut routes,
        &policy,
        &o,
        &keys(&["b.example.com"]),
        conn(new_shutdown.clone()),
        dest(),
    );
    assert_eq!(reg.accepted, vec!["b.example.com:443"]);
    assert!(!reg.owner_cap_exceeded);
    assert!(reg.evicted.is_some());
    assert!(Arc::ptr_eq(&conns.get(&o).unwrap().shutdown, &new_shutdown));
    assert!(!routes.contains_key(&key("a.example.com")));
    assert!(routes.contains_key(&key("b.example.com")));
}

#[test]
fn owner_cap_counts_per_principal() {
    // #70: the cap is per principal — another principal's owners do
    // not count against it.
    let mut conns = HashMap::new();
    let mut routes = HashMap::new();
    let mut policy = pol();
    policy.max_owners_per_principal = 1;

    let reg = register(
        &mut conns,
        &mut routes,
        &policy,
        &owner(P1, "stack-a"),
        &keys(&["a.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.accepted, vec!["a.example.com:443"]);

    let reg = register(
        &mut conns,
        &mut routes,
        &policy,
        &owner(P2, "stack-b"),
        &keys(&["b.example.com"]),
        handle(),
        dest(),
    );
    assert_eq!(reg.accepted, vec!["b.example.com:443"]);
    assert!(!reg.owner_cap_exceeded);
}
