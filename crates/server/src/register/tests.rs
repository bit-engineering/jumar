//! Tests for the v4 registration decisions: snapshot validation, WYSIWYG
//! apply (incl. idempotency and the all-rejected purge), the stale-update
//! guard (#91 §5), owner caps and generations.

use super::*;
use crate::state::{ConnHandle, Dest};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::{mpsc, Notify, Semaphore};

fn owner(principal: &str, label: &str) -> Arc<Owner> {
    Arc::new(Owner {
        principal: principal.into(),
        label: label.into(),
    })
}

fn key(host: &str, port: u16) -> RouteKey {
    RouteKey {
        port,
        hostname: if host.is_empty() {
            None
        } else {
            Some(host.into())
        },
    }
}

fn policy() -> RoutePolicy {
    RoutePolicy {
        allowed_hostnames: vec!["*.example.com".into()],
        allowed_tcp_ports: vec![25],
        listener_modes: HashMap::from([
            (443, ListenerMode::Sni),
            (8443, ListenerMode::Sni),
            (25, ListenerMode::Passthrough),
            // Passthrough listener that is NOT in allowed_tcp_ports — a
            // port-only route on it must fail the grants check.
            (2525, ListenerMode::Passthrough),
        ]),
        control_only_ports: HashSet::new(),
        max_routes: 2,
    }
}

fn handle() -> ConnHandle {
    ConnHandle {
        shutdown: Arc::new(Notify::new()),
    }
}

fn dest() -> ClientDest {
    ClientDest {
        open: mpsc::channel(1).0,
        streams: Arc::new(Semaphore::new(4)),
        ip_streams: Arc::new(crate::limits::IpStreamBudget::new(0)),
        visitor_shutdown: tokio::sync::watch::channel(false).0,
    }
}

fn entry(conn_id: ConnId, generation: u64) -> ConnEntry {
    ConnEntry {
        handle: handle(),
        conn_id,
        generation,
    }
}

fn route_entry(owner: &Arc<Owner>) -> RouteEntry {
    RouteEntry {
        owner: Some(owner.clone()),
        dest: Dest::Client(dest()),
    }
}

// ---------------------------------------------------------------------------
// validate_snapshot
// ---------------------------------------------------------------------------

#[test]
fn validate_rejects_routes_on_control_only_ports() {
    // #174: a route on a control_only port is rejected at snapshot
    // validation (port_not_routable) instead of being acked as accepted
    // while dispatch closes every visitor as misconfiguration.
    let mut p = policy();
    p.control_only_ports = HashSet::from([443]);
    let routes = HashMap::new();
    let (accepted, rejected) = validate_snapshot(
        &p,
        &owner("p", "a"),
        &[key("app.example.com", 443), key("app.example.com", 8443)],
        &routes,
    );
    assert_eq!(accepted, vec![key("app.example.com", 8443)]);
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].key, key("app.example.com", 443));
    assert_eq!(rejected[0].code, Some(ErrorCode::PortNotRoutable));
    assert_eq!(rejected[0].detail, "port_not_routable");
}

#[test]
fn validate_accepts_granted_routes_and_normalizes() {
    let routes = HashMap::new();
    let (accepted, rejected) = validate_snapshot(
        &policy(),
        &owner("p", "a"),
        &[key("ToolB.Example.COM", 443), key("", 25)],
        &routes,
    );
    assert!(rejected.is_empty());
    assert_eq!(
        accepted,
        vec![key("toolb.example.com", 443), key("", 25)],
        "hostnames normalized"
    );
}

#[test]
fn validate_rejection_reasons_and_codes() {
    let routes = HashMap::new();
    let o = owner("p", "a");
    let cases: Vec<(RouteKey, ErrorCode, &str)> = vec![
        // no listener configured for the port
        (
            key("a.example.com", 9999),
            ErrorCode::IdentityUnsupported,
            "no_listener",
        ),
        // hostname route on a passthrough port (granted hostname, so the
        // mode is disclosed #189)
        (
            key("a.example.com", 25),
            ErrorCode::IdentityUnsupported,
            "mode_passthrough",
        ),
        // #189: a port-only route on a host-routed port the principal is
        // NOT granted for TCP reveals nothing about the listener — it is
        // a plain authorization failure (was: mode_sni).
        (key("", 443), ErrorCode::GrantMissing, "not_authorized"),
        // invalid hostname
        (
            key("bad host!", 443),
            ErrorCode::IdentityUnsupported,
            "invalid_hostname",
        ),
        // outside the hostname grants
        (
            key("evil.other.com", 443),
            ErrorCode::GrantMissing,
            "not_authorized",
        ),
        // port-only route outside the TCP-port grants
        (key("", 2525), ErrorCode::GrantMissing, "not_authorized"),
    ];
    for (k, code, detail) in cases {
        let (accepted, rejected) =
            validate_snapshot(&policy(), &o, std::slice::from_ref(&k), &routes);
        assert!(accepted.is_empty(), "{k:?} must not be accepted");
        assert_eq!(rejected.len(), 1, "{k:?}");
        assert_eq!(rejected[0].code, Some(code), "{k:?}");
        assert_eq!(rejected[0].detail, detail, "{k:?}");
        assert_eq!(rejected[0].key, k.normalized(), "{k:?}");
    }
}

#[test]
fn validate_unauthorized_probes_get_uniform_not_authorized() {
    // #189 ordering regression: a probe outside the principal's grants
    // must return the SAME rejection regardless of whether the port
    // exists, its listener mode, or its admission policy — otherwise any
    // token holder could enumerate the server's listener table.
    let mut p = policy();
    p.control_only_ports = HashSet::from([8443]);
    let routes = HashMap::new();
    let o = owner("p", "a");
    // Unauthorized hostname on: unconfigured port, passthrough port,
    // SNI port, control_only port.
    for k in [
        key("evil.other.com", 9999),
        key("evil.other.com", 25),
        key("evil.other.com", 443),
        key("evil.other.com", 8443),
    ] {
        let (accepted, rejected) = validate_snapshot(&p, &o, std::slice::from_ref(&k), &routes);
        assert!(accepted.is_empty(), "{k:?} must not be accepted");
        assert_eq!(rejected.len(), 1, "{k:?}");
        assert_eq!(rejected[0].code, Some(ErrorCode::GrantMissing), "{k:?}");
        assert_eq!(rejected[0].detail, "not_authorized", "{k:?}");
    }
    // Port-only routes on ports outside allowed_tcp_ports: unconfigured,
    // SNI, other-passthrough, control_only — all indistinguishable.
    for k in [key("", 9999), key("", 443), key("", 2525), key("", 8443)] {
        let (accepted, rejected) = validate_snapshot(&p, &o, std::slice::from_ref(&k), &routes);
        assert!(accepted.is_empty(), "{k:?} must not be accepted");
        assert_eq!(rejected.len(), 1, "{k:?}");
        assert_eq!(rejected[0].code, Some(ErrorCode::GrantMissing), "{k:?}");
        assert_eq!(rejected[0].detail, "not_authorized", "{k:?}");
    }
}

#[test]
fn validate_listener_details_only_for_granted_routes() {
    // #189: once the grants pass, the precise listener reasons are
    // still returned (operators and legit clients keep the granularity).
    let mut p = policy();
    p.allowed_tcp_ports = vec![25, 443];
    let routes = HashMap::new();
    let o = owner("p", "a");
    // Port-only route on a granted host-routed port → mode_sni.
    let (_a, rejected) = validate_snapshot(&p, &o, &[key("", 443)], &routes);
    assert_eq!(rejected[0].code, Some(ErrorCode::IdentityUnsupported));
    assert_eq!(rejected[0].detail, "mode_sni");
    // Granted hostname on an unconfigured port → no_listener.
    let (_a, rejected) = validate_snapshot(&p, &o, &[key("a.example.com", 9999)], &routes);
    assert_eq!(rejected[0].detail, "no_listener");
    // Granted hostname on a control_only port → port_not_routable.
    p.control_only_ports = HashSet::from([443]);
    let (_a, rejected) = validate_snapshot(&p, &o, &[key("a.example.com", 443)], &routes);
    assert_eq!(rejected[0].code, Some(ErrorCode::PortNotRoutable));
    assert_eq!(rejected[0].detail, "port_not_routable");
}

#[test]
fn validate_conflict_only_against_other_owners() {
    let o = owner("p", "a");
    let other = owner("p", "b");
    let mut routes = HashMap::new();
    routes.insert(key("a.example.com", 443), route_entry(&other));
    routes.insert(key("b.example.com", 443), route_entry(&o));

    // Same key owned by a different owner → conflict.
    let (accepted, rejected) =
        validate_snapshot(&policy(), &o, &[key("a.example.com", 443)], &routes);
    assert!(accepted.is_empty());
    assert_eq!(rejected[0].code, Some(ErrorCode::OwnerConflict));
    assert_eq!(rejected[0].detail, "conflict");

    // The owner's OWN previous route does not conflict (it is replaced).
    let (accepted, rejected) =
        validate_snapshot(&policy(), &o, &[key("b.example.com", 443)], &routes);
    assert!(rejected.is_empty());
    assert_eq!(accepted, vec![key("b.example.com", 443)]);

    // The internal control route (owner None) always conflicts.
    let mut routes2 = HashMap::new();
    routes2.insert(
        key("jumar.example.com", 443),
        RouteEntry {
            owner: None,
            dest: Dest::Control,
        },
    );
    let (_accepted, rejected) =
        validate_snapshot(&policy(), &o, &[key("jumar.example.com", 443)], &routes2);
    assert_eq!(rejected[0].detail, "conflict");
}

#[test]
fn validate_caps_routes_per_snapshot() {
    let routes = HashMap::new();
    let o = owner("p", "a");
    let requested = vec![
        key("a.example.com", 443),
        key("b.example.com", 443),
        key("c.example.com", 443),
    ];
    let (accepted, rejected) = validate_snapshot(&policy(), &o, &requested, &routes);
    assert_eq!(accepted.len(), 2, "max_routes = 2");
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].code, Some(ErrorCode::RouteLimit));
    assert_eq!(rejected[0].detail, "too_many_routes");
}

// ---------------------------------------------------------------------------
// register_conn (Hello-accept)
// ---------------------------------------------------------------------------

#[test]
fn register_conn_assigns_incrementing_generations() {
    let mut conns = HashMap::new();
    let mut generations = HashMap::new();
    let o = owner("p", "a");
    let g1 = register_conn(&mut conns, &mut generations, &o, 1, handle(), 2).unwrap();
    assert_eq!(g1, 1);
    // After unregister, the next registration gets the next generation —
    // the counter persists until the idle prune at driver exit (#109).
    unregister_if_current(&mut conns, &mut HashMap::new(), &o, 1);
    let g2 = register_conn(&mut conns, &mut generations, &o, 2, handle(), 2).unwrap();
    assert_eq!(g2, 2);
    assert_eq!(conns.get(&o).unwrap().conn_id, 2);
    assert_eq!(conns.get(&o).unwrap().generation, 2);
}

#[test]
fn prune_generation_only_when_fully_idle() {
    // #109: the generations entry is pruned only when no live connection
    // and no in-progress arbitration can reference the owner key.
    let mut conns = HashMap::new();
    let mut generations = HashMap::new();
    let o = owner("p", "label-a");
    generations.insert(o.clone(), 7);

    // Live connection → keep.
    conns.insert(
        o.clone(),
        ConnEntry {
            handle: handle(),
            conn_id: 1,
            generation: 7,
        },
    );
    assert!(!prune_generation_if_idle(
        &conns,
        &mut generations,
        &o,
        false
    ));
    assert_eq!(generations.get(&o), Some(&7));

    // No live conn but arbitration in progress → keep.
    conns.remove(&o);
    assert!(!prune_generation_if_idle(
        &conns,
        &mut generations,
        &o,
        true
    ));
    assert_eq!(generations.get(&o), Some(&7));

    // Fully idle → pruned.
    assert!(prune_generation_if_idle(
        &conns,
        &mut generations,
        &o,
        false
    ));
    assert!(!generations.contains_key(&o));

    // Already absent → false, no panic.
    assert!(!prune_generation_if_idle(
        &conns,
        &mut generations,
        &o,
        false
    ));

    // Re-registering after a prune starts a fresh generation — safe
    // because every staleness guard is conn_id-based and conn ids are
    // globally unique, never reused.
    let g = register_conn(&mut conns, &mut generations, &o, 99, handle(), 2).unwrap();
    assert_eq!(g, 1);
    assert_eq!(conns.get(&o).unwrap().conn_id, 99);
}

#[test]
fn register_conn_enforces_the_owner_cap() {
    let mut conns = HashMap::new();
    let mut generations = HashMap::new();
    // Cap 2: two owners of principal "p" fit, a third does not.
    register_conn(
        &mut conns,
        &mut generations,
        &owner("p", "a"),
        1,
        handle(),
        2,
    )
    .unwrap();
    register_conn(
        &mut conns,
        &mut generations,
        &owner("p", "b"),
        2,
        handle(),
        2,
    )
    .unwrap();
    let err = register_conn(
        &mut conns,
        &mut generations,
        &owner("p", "c"),
        3,
        handle(),
        2,
    );
    assert_eq!(err, Err(RegisterError::OwnerCapExceeded));
    assert!(!conns.contains_key(&owner("p", "c")), "nothing registered");
    // A different principal has its own budget.
    assert!(register_conn(
        &mut conns,
        &mut generations,
        &owner("q", "c"),
        4,
        handle(),
        2
    )
    .is_ok());
    // Defensive: re-registering an EXISTING owner is always allowed.
    assert!(register_conn(
        &mut conns,
        &mut generations,
        &owner("p", "a"),
        5,
        handle(),
        2
    )
    .is_ok());
}

// ---------------------------------------------------------------------------
// apply_snapshot — WYSIWYG desired-state replace
// ---------------------------------------------------------------------------

fn registered() -> (HashMap<Arc<Owner>, ConnEntry>, Arc<Owner>) {
    let mut conns = HashMap::new();
    let o = owner("p", "a");
    conns.insert(o.clone(), entry(1, 1));
    (conns, o)
}

#[test]
fn apply_replaces_the_owners_set_exactly() {
    let (conns, o) = registered();
    let other = owner("p", "b");
    let mut routes = HashMap::new();
    routes.insert(key("old.example.com", 443), route_entry(&o));
    routes.insert(key("keep.example.com", 443), route_entry(&other));

    // New desired state: one route. The old one is dropped, the other
    // owner's route is untouched.
    let applied = apply_snapshot(
        &conns,
        &mut routes,
        &o,
        1,
        1,
        &[key("new.example.com", 443)],
        dest(),
    );
    assert!(applied);
    assert!(
        !routes.contains_key(&key("old.example.com", 443)),
        "old route dropped"
    );
    assert!(routes.contains_key(&key("new.example.com", 443)));
    assert!(
        routes.contains_key(&key("keep.example.com", 443)),
        "other owner untouched"
    );
}

#[test]
fn apply_all_rejected_purges_the_owner() {
    let (conns, o) = registered();
    let mut routes = HashMap::new();
    routes.insert(key("old.example.com", 443), route_entry(&o));
    // WYSIWYG: an all-rejected snapshot leaves the owner serving NOTHING.
    let applied = apply_snapshot(&conns, &mut routes, &o, 1, 1, &[], dest());
    assert!(applied);
    assert!(routes.is_empty(), "all-rejected ⇒ owner serves nothing");
}

#[test]
fn apply_same_snapshot_preserves_route_set() {
    let (conns, o) = registered();
    let mut routes = HashMap::new();
    let desired = vec![key("a.example.com", 443), key("", 25)];
    assert!(apply_snapshot(
        &conns,
        &mut routes,
        &o,
        1,
        1,
        &desired,
        dest()
    ));
    // #236: compare as a set — HashMap iteration order is not a
    // contractual idempotency property.
    let first: HashSet<_> = routes.keys().cloned().collect();
    // The same snapshot again changes nothing (#91 §5: idempotent).
    assert!(apply_snapshot(
        &conns,
        &mut routes,
        &o,
        1,
        1,
        &desired,
        dest()
    ));
    let second: HashSet<_> = routes.keys().cloned().collect();
    assert_eq!(first, second);
    assert_eq!(routes.len(), 2);
}

#[test]
fn apply_rejects_stale_updates_from_purged_connections() {
    let (conns, o) = registered();
    let mut routes = HashMap::new();
    routes.insert(key("current.example.com", 443), route_entry(&o));

    // Wrong conn id (an older, purged connection of the same owner key).
    assert!(!apply_snapshot(
        &conns,
        &mut routes,
        &o,
        99,
        1,
        &[key("stale.example.com", 443)],
        dest()
    ));
    // Wrong generation.
    assert!(!apply_snapshot(
        &conns,
        &mut routes,
        &o,
        1,
        77,
        &[key("stale.example.com", 443)],
        dest()
    ));
    // Unknown owner entirely.
    assert!(!apply_snapshot(
        &conns,
        &mut routes,
        &owner("p", "ghost"),
        1,
        1,
        &[key("stale.example.com", 443)],
        dest()
    ));
    // Nothing was applied.
    assert!(!routes.contains_key(&key("stale.example.com", 443)));
    assert!(routes.contains_key(&key("current.example.com", 443)));
}

#[test]
fn stale_update_in_pipeline_is_inert_after_re_registration() {
    // #100 required test: a purged connection's in-flight snapshot must
    // not clobber the new registration.
    let mut conns = HashMap::new();
    let mut generations = HashMap::new();
    let mut routes = HashMap::new();
    let o = owner("p", "a");

    // Generation 1 (conn 1) registers and applies a snapshot.
    let g1 = register_conn(&mut conns, &mut generations, &o, 1, handle(), 2).unwrap();
    assert!(apply_snapshot(
        &conns,
        &mut routes,
        &o,
        1,
        g1,
        &[key("v1.example.com", 443)],
        dest()
    ));

    // Conn 1 is purged (arbitration loss); conn 2 re-registers (gen 2).
    purge_conn(&mut conns, &mut routes, &o, 1);
    let g2 = register_conn(&mut conns, &mut generations, &o, 2, handle(), 2).unwrap();
    assert_eq!(g2, 2);
    assert!(apply_snapshot(
        &conns,
        &mut routes,
        &o,
        2,
        g2,
        &[key("v2.example.com", 443)],
        dest()
    ));

    // The late snapshot from purged conn 1 arrives now — inert.
    assert!(!apply_snapshot(
        &conns,
        &mut routes,
        &o,
        1,
        g1,
        &[key("v1.example.com", 443)],
        dest()
    ));
    assert!(!routes.contains_key(&key("v1.example.com", 443)));
    assert!(routes.contains_key(&key("v2.example.com", 443)));
}

// ---------------------------------------------------------------------------
// unregister / purge
// ---------------------------------------------------------------------------

#[test]
fn unregister_only_removes_the_current_connection() {
    let (mut conns, o) = registered();
    let mut routes = HashMap::new();
    routes.insert(key("a.example.com", 443), route_entry(&o));

    // Stale conn id: nothing removed (#17 guard).
    assert!(!unregister_if_current(&mut conns, &mut routes, &o, 99));
    assert!(conns.contains_key(&o));
    assert!(routes.contains_key(&key("a.example.com", 443)));

    // Current conn id: removed.
    assert!(unregister_if_current(&mut conns, &mut routes, &o, 1));
    assert!(!conns.contains_key(&o));
    assert!(routes.is_empty());
}

#[test]
fn purge_removes_routes_and_returns_the_entry() {
    let (mut conns, o) = registered();
    let mut routes = HashMap::new();
    routes.insert(key("a.example.com", 443), route_entry(&o));

    // Stale conn id: no-op.
    assert!(purge_conn(&mut conns, &mut routes, &o, 99).is_none());
    assert!(conns.contains_key(&o));

    // Current: entry returned (caller signals shutdown), routes gone.
    let removed = purge_conn(&mut conns, &mut routes, &o, 1).expect("current entry");
    assert_eq!(removed.conn_id, 1);
    assert!(!conns.contains_key(&o));
    assert!(routes.is_empty());
}

#[test]
fn claim_after_arbitration_registers_the_winner() {
    // #102: the incumbent was purged, the key is free — the contender
    // claims it and gets the next generation.
    let mut conns = HashMap::new();
    let mut generations = HashMap::new();
    let o = owner("p", "a");
    register_conn(&mut conns, &mut generations, &o, 1, handle(), 4).unwrap();
    purge_conn(&mut conns, &mut HashMap::new(), &o, 1);

    let g = claim_after_arbitration(&mut conns, &mut generations, &o, 2, handle(), 4).unwrap();
    assert_eq!(g, 2, "generation counter persists across the purge");
    assert_eq!(conns.get(&o).unwrap().conn_id, 2);
    assert_eq!(conns.get(&o).unwrap().generation, 2);
}

#[test]
fn claim_after_arbitration_refuses_to_overwrite_a_racing_claim() {
    // #102 third-Hello race: another connection claimed the key between
    // the purge and this claim — the loser must fail, not overwrite.
    let mut conns = HashMap::new();
    let mut generations = HashMap::new();
    let o = owner("p", "a");
    register_conn(&mut conns, &mut generations, &o, 7, handle(), 4).unwrap();

    let err = claim_after_arbitration(&mut conns, &mut generations, &o, 2, handle(), 4);
    assert_eq!(err, Err(ClaimError::KeyClaimedElsewhere));
    assert_eq!(
        conns.get(&o).unwrap().conn_id,
        7,
        "the racing winner's entry is untouched"
    );
}

#[test]
fn claim_after_arbitration_enforces_the_owner_cap() {
    let mut conns = HashMap::new();
    let mut generations = HashMap::new();
    // Cap 1: principal "p" already has one live owner (a different key).
    register_conn(
        &mut conns,
        &mut generations,
        &owner("p", "b"),
        1,
        handle(),
        1,
    )
    .unwrap();

    let err = claim_after_arbitration(
        &mut conns,
        &mut generations,
        &owner("p", "a"),
        2,
        handle(),
        1,
    );
    assert_eq!(err, Err(ClaimError::OwnerCapExceeded));
    assert!(!conns.contains_key(&owner("p", "a")));
}
