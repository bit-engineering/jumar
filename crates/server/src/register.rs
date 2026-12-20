//! Route registration: the pure accept/reject/evict decision, extracted from
//! the control handshake so it can be unit-tested without any I/O.
//!
//! Locking contract: the caller holds BOTH `conns` and `routes` locks (in
//! that order — lock order everywhere: conns → routes) for the duration of
//! the call. The functions here never lock, never await, never do I/O.

use std::collections::HashMap;
use std::sync::Arc;

use jumar_common::{
    format_edge, is_authorized, is_valid_hostname, ControlVersion, ListenerMode, RouteKey,
    DEFAULT_ROUTE_PORT,
};
use tokio::sync::Notify;

use crate::state::{ClientDest, ConnHandle, Dest, Owner, RouteEntry};

/// Outcome of one registration attempt.
pub struct Registration {
    /// Requested routes that were accepted (granted + valid + free), in
    /// canonical `host:port` / `:port` form (#66).
    pub accepted: Vec<String>,
    /// Rejected requests as `"edge:reason"` entries (the requested edge
    /// echoed, so a typo is visible in the response).
    pub rejected: Vec<String>,
    /// The previous connection holding the same owner, if it was evicted.
    /// The caller must `notify_one()` it AFTER releasing the locks
    /// (issue #23: `notify_one` stores the permit, so this is safe even if
    /// the old driver task is not yet waiting).
    pub evicted: Option<ConnHandle>,
    /// #70: the handshake would create an owner beyond the principal's
    /// live-owner cap — the caller must refuse it (429); nothing was
    /// registered or evicted.
    pub owner_cap_exceeded: bool,
}

/// Operator policy for one registration (#62/#66): the principal's grants,
/// the server's listener table and the negotiated protocol version. Owned
/// so tests construct it trivially; the handshake builds it from the
/// authenticated principal and the shared listener table.
#[derive(Debug, Clone)]
pub struct RoutePolicy {
    pub allowed_hostnames: Vec<String>,
    /// Port-only (passthrough) ports the principal may register (strict
    /// allowlist).
    pub allowed_tcp_ports: Vec<u16>,
    /// port → configured listener mode, from [[listeners]].
    pub listener_modes: HashMap<u16, ListenerMode>,
    /// Negotiated control version: pre-v3 connections may only register
    /// the legacy (443, hostname) keys (#66).
    pub version: ControlVersion,
    /// Max routes accepted per handshake (#70); excess are rejected
    /// per-route as `too_many_routes`.
    pub max_routes: usize,
    /// Max live owners per principal (#70); a handshake that would create
    /// an owner beyond the cap fails with `owner_cap_exceeded`.
    pub max_owners_per_principal: usize,
}

/// Decide and apply a registration atomically under the caller's locks.
///
/// Accept/reject is decided FIRST; only if at least one route is accepted
/// does the new connection evict the previous one for the same owner
/// (issue #14: a rejected handshake must never kick a live client).
/// Ownership is the (principal, label) pair (#58): a different principal
/// using the same label is a different owner and gets `conflict`.
///
/// Every route is keyed by (port, optional hostname) (#66) and validated
/// against the listener table, fail-fast: a route whose key could never
/// match a visitor — a hostname route on a passthrough port (no hostname
/// is ever extracted there), a port-only route on a host-routed port (a
/// hostname is always extracted there), any route on an unconfigured
/// port — is rejected with a clear reason instead of dangling.
pub fn register(
    conns: &mut HashMap<Arc<Owner>, ConnHandle>,
    routes: &mut HashMap<RouteKey, RouteEntry>,
    policy: &RoutePolicy,
    owner: &Arc<Owner>,
    requested: &[RouteKey],
    handle: ConnHandle,
    dest: ClientDest,
) -> Registration {
    let mut accepted: Vec<RouteKey> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    for key in requested {
        let edge = format_edge(key);
        // #66: port-only routes and non-443 ports exist only on v3
        // connections — pre-v3 frames cannot represent them.
        if policy.version != ControlVersion::V3
            && (key.port != DEFAULT_ROUTE_PORT || key.hostname.is_none())
        {
            rejected.push(format!("{edge}:requires_v3"));
            continue;
        }
        // Fail fast on keys that could never match a visitor (#66).
        match policy.listener_modes.get(&key.port) {
            None => {
                rejected.push(format!("{edge}:no_listener"));
                continue;
            }
            Some(mode) => {
                let host_routed = *mode == ListenerMode::Sni;
                if host_routed != key.hostname.is_some() {
                    rejected.push(format!("{edge}:mode_{}", mode.as_str()));
                    continue;
                }
            }
        }
        // One canonical form per key: hostnames are normalized (case,
        // trailing dot) before validity, grants and conflict checks.
        let key = key.normalized();
        match &key.hostname {
            Some(host) => {
                if !is_valid_hostname(host) {
                    rejected.push(format!("{edge}:invalid_hostname"));
                    continue;
                }
                if !is_authorized(&policy.allowed_hostnames, host) {
                    rejected.push(format!("{edge}:not_authorized"));
                    continue;
                }
            }
            None => {
                if !policy.allowed_tcp_ports.contains(&key.port) {
                    rejected.push(format!("{edge}:not_authorized"));
                    continue;
                }
            }
        }
        if routes
            .get(&key)
            .is_some_and(|e| e.owner.as_ref() != Some(owner))
        {
            // The internal control route has owner None, which never
            // equals an external Some(owner) → always a conflict.
            rejected.push(format!("{edge}:conflict"));
            continue;
        }
        // #70: cap the routes one handshake can pin in the table.
        if accepted.len() >= policy.max_routes {
            rejected.push(format!("{edge}:too_many_routes"));
            continue;
        }
        accepted.push(key);
    }

    // No acceptable routes: the handshake fails without touching any
    // existing connection or route (issue #14).
    if accepted.is_empty() {
        return Registration {
            accepted: Vec::new(),
            rejected,
            evicted: None,
            owner_cap_exceeded: false,
        };
    }

    // #70: cap live owners per principal. A reconnect of an EXISTING
    // owner is always allowed (it replaces itself); a NEW owner beyond
    // the cap is refused before anything is registered or evicted.
    if !conns.contains_key(owner)
        && conns
            .keys()
            .filter(|o| o.principal == owner.principal)
            .count()
            >= policy.max_owners_per_principal
    {
        return Registration {
            accepted: Vec::new(),
            rejected,
            evicted: None,
            owner_cap_exceeded: true,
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
        accepted: accepted.iter().map(format_edge).collect(),
        rejected,
        evicted,
        owner_cap_exceeded: false,
    }
}

/// Remove a connection and its routes, but only if it is still the
/// registered one for its owner (guard against a newer connection having
/// taken over in the meantime — issue #17: the purge must happen while
/// still holding the conns lock, which the caller guarantees).
///
/// Returns `true` if this connection was the current one and was removed.
pub fn unregister_if_current(
    conns: &mut HashMap<Arc<Owner>, ConnHandle>,
    routes: &mut HashMap<RouteKey, RouteEntry>,
    owner: &Arc<Owner>,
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
mod tests;
