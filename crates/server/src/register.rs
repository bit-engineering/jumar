//! Route registration for wire v4: the pure validate/apply/purge decisions,
//! extracted from the control-channel driver so they can be unit-tested
//! without any I/O.
//!
//! v4 semantics (#91 + amendment): registration happens at Hello-accept
//! (owner key claimed), routes arrive as desired-state RouteSnapshots and
//! are applied WYSIWYG — the owner's route set becomes EXACTLY the accepted
//! routes. Locking contract: the caller holds BOTH `conns` and `routes`
//! locks (in that order — lock order everywhere: conns → routes, then
//! generations) for the duration of the call. The functions here never
//! lock, never await, never do I/O.

use std::collections::HashMap;
use std::sync::Arc;

use jumar_common::control::arbitration::ConnId;
use jumar_common::control::machine::RejectedRoute;
use jumar_common::control::proto::ErrorCode;
use jumar_common::{is_authorized, is_valid_hostname, ListenerMode, RouteKey};

use crate::state::{ClientDest, ConnEntry, ConnHandle, Dest, Owner, RouteEntry};

/// Operator policy for snapshot validation (#62/#66): the principal's
/// grants, the server's listener table and the limits. Owned so tests
/// construct it trivially; the driver builds it from the authenticated
/// principal and the shared listener table.
#[derive(Debug, Clone)]
pub struct RoutePolicy {
    pub allowed_hostnames: Vec<String>,
    /// Port-only (passthrough) ports the principal may register (strict
    /// allowlist).
    pub allowed_tcp_ports: Vec<u16>,
    /// port → configured listener mode, from [[listeners]].
    pub listener_modes: HashMap<u16, ListenerMode>,
    /// #174: ports whose admission is control_only — routes on them can
    /// never serve visitors and are rejected as `port_not_routable`.
    pub control_only_ports: std::collections::HashSet<u16>,
    /// Max routes accepted per snapshot (#70); excess are rejected
    /// per-route as `too_many_routes` (ErrorCode::RouteLimit).
    pub max_routes: usize,
}

/// Validate one snapshot's routes against the policy. Returns the accepted
/// keys (normalized) and per-route rejections with an ErrorCode plus the
/// precise detail string (keeps the granularity the v3 header reasons had).
///
/// Check order (#189): identity validity and the principal's GRANTS come
/// BEFORE any listener-table lookup, so an unauthorized probe receives the
/// same `not_authorized` no matter whether the port exists, which mode it
/// has, or whether it is control_only — listener existence, mode and
/// admission policy are only disclosed for routes the principal is
/// actually granted. After the grants, fail-fast on keys that could never
/// match a visitor (#66): a hostname route on a passthrough port, a
/// port-only route on a host-routed port, any route on an unconfigured
/// port, #174: any route on a control_only port. Conflicts are checked
/// against the CURRENT routing table — routes owned by a different owner
/// conflict; the owner's own previous routes are replaced, not conflicted.
pub fn validate_snapshot(
    policy: &RoutePolicy,
    owner: &Arc<Owner>,
    requested: &[RouteKey],
    routes: &HashMap<RouteKey, RouteEntry>,
) -> (Vec<RouteKey>, Vec<RejectedRoute>) {
    let mut accepted: Vec<RouteKey> = Vec::new();
    let mut rejected: Vec<RejectedRoute> = Vec::new();
    for key in requested {
        // One canonical form per key: hostnames are normalized (case,
        // trailing dot) before validity, grants and conflict checks.
        let key = key.normalized();
        let reject = |code: ErrorCode, detail: &str, rejected: &mut Vec<RejectedRoute>| {
            rejected.push(RejectedRoute {
                key: key.clone(),
                code: Some(code),
                raw_code: code as i32,
                detail: detail.to_string(),
            });
        };
        // #189: grants before listener disclosure (see fn doc).
        match &key.hostname {
            Some(host) => {
                if !is_valid_hostname(host) {
                    reject(
                        ErrorCode::IdentityUnsupported,
                        "invalid_hostname",
                        &mut rejected,
                    );
                    continue;
                }
                if !is_authorized(&policy.allowed_hostnames, host) {
                    reject(ErrorCode::GrantMissing, "not_authorized", &mut rejected);
                    continue;
                }
            }
            None => {
                if !policy.allowed_tcp_ports.contains(&key.port) {
                    reject(ErrorCode::GrantMissing, "not_authorized", &mut rejected);
                    continue;
                }
            }
        }
        // Fail fast on keys that could never match a visitor (#66) —
        // only reached for routes the principal is granted (#189).
        match policy.listener_modes.get(&key.port) {
            None => {
                reject(ErrorCode::IdentityUnsupported, "no_listener", &mut rejected);
                continue;
            }
            Some(mode) => {
                let host_routed = *mode == ListenerMode::Sni;
                if host_routed != key.hostname.is_some() {
                    reject(
                        ErrorCode::IdentityUnsupported,
                        &format!("mode_{}", mode.as_str()),
                        &mut rejected,
                    );
                    continue;
                }
            }
        }
        // #174: a route on a control_only port can never serve visitors
        // (dispatch closes them as misconfiguration, #149) — reject it
        // here so the client learns the route is not live instead of
        // believing the SnapshotAck accepted it. The dispatch-time
        // warn+close stays as defense in depth.
        if policy.control_only_ports.contains(&key.port) {
            reject(
                ErrorCode::PortNotRoutable,
                "port_not_routable",
                &mut rejected,
            );
            continue;
        }
        if routes
            .get(&key)
            .is_some_and(|e| e.owner.as_ref() != Some(owner))
        {
            // The internal control route has owner None, which never
            // equals an external Some(owner) → always a conflict.
            reject(ErrorCode::OwnerConflict, "conflict", &mut rejected);
            continue;
        }
        // #70: cap the routes one snapshot can pin in the table.
        if accepted.len() >= policy.max_routes {
            reject(ErrorCode::RouteLimit, "too_many_routes", &mut rejected);
            continue;
        }
        accepted.push(key);
    }
    (accepted, rejected)
}

/// Why a Hello-accept registration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterError {
    /// #70: the handshake would create an owner beyond the principal's
    /// live-owner cap.
    OwnerCapExceeded,
}

/// Claim an owner key for a connection at Hello-accept time (#91 §5).
/// Returns the new per-owner-key generation. A reconnect of an EXISTING
/// owner is always allowed (it goes through arbitration instead — this
/// path is only reached when no live connection holds the key); a NEW
/// owner beyond the #70 cap is refused before anything is registered.
///
/// Locking: caller holds `conns` and `generations`.
pub fn register_conn(
    conns: &mut HashMap<Arc<Owner>, ConnEntry>,
    generations: &mut HashMap<Arc<Owner>, u64>,
    owner: &Arc<Owner>,
    conn_id: ConnId,
    handle: ConnHandle,
    max_owners_per_principal: usize,
) -> Result<u64, RegisterError> {
    if !conns.contains_key(owner)
        && conns
            .keys()
            .filter(|o| o.principal == owner.principal)
            .count()
            >= max_owners_per_principal
    {
        return Err(RegisterError::OwnerCapExceeded);
    }
    let generation = {
        let g = generations.entry(owner.clone()).or_insert(0);
        *g += 1;
        *g
    };
    conns.insert(
        owner.clone(),
        ConnEntry {
            handle,
            conn_id,
            generation,
        },
    );
    Ok(generation)
}

/// Why a post-arbitration owner-key claim was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimError {
    /// #70: the live-owner cap was reached while the contender waited.
    OwnerCapExceeded,
    /// Another connection claimed the owner key between the incumbent's
    /// purge and this claim (third-Hello race) — the loser must close and
    /// re-arbitrate rather than silently overwrite the winner.
    KeyClaimedElsewhere,
}

/// Claim an owner key for a contender that WON arbitration (#102): the
/// incumbent was purged, so the key should be free — but a third Hello can
/// race in between, so the claim is guarded and atomic under the caller's
/// locks. Returns the new per-owner-key generation.
///
/// Locking: caller holds `conns` and `generations`.
pub fn claim_after_arbitration(
    conns: &mut HashMap<Arc<Owner>, ConnEntry>,
    generations: &mut HashMap<Arc<Owner>, u64>,
    owner: &Arc<Owner>,
    conn_id: ConnId,
    handle: ConnHandle,
    max_owners_per_principal: usize,
) -> Result<u64, ClaimError> {
    if conns.contains_key(owner) {
        return Err(ClaimError::KeyClaimedElsewhere);
    }
    register_conn(
        conns,
        generations,
        owner,
        conn_id,
        handle,
        max_owners_per_principal,
    )
    .map_err(|RegisterError::OwnerCapExceeded| ClaimError::OwnerCapExceeded)
}

/// Apply a validated snapshot atomically — WYSIWYG desired-state replace
/// (#91 amendment §5): the owner's route set becomes EXACTLY the accepted
/// routes. Rejected routes are dropped even if previously live (a
/// transient rejection puts the route down until the next push), and an
/// all-rejected snapshot leaves the owner serving nothing. Both sides log
/// rejections loudly; the client treats its config as the truth.
///
/// Guarded by conn_id + generation: a purged connection's late snapshot
/// is inert (#91 §5 stale-update-in-pipeline). Returns false when stale —
/// the caller logs and drops the update.
///
/// Locking: caller holds `conns` (shared) and `routes` (exclusive).
pub fn apply_snapshot(
    conns: &HashMap<Arc<Owner>, ConnEntry>,
    routes: &mut HashMap<RouteKey, RouteEntry>,
    owner: &Arc<Owner>,
    conn_id: ConnId,
    generation: u64,
    accepted: &[RouteKey],
    dest: ClientDest,
) -> bool {
    let current = conns
        .get(owner)
        .is_some_and(|e| e.conn_id == conn_id && e.generation == generation);
    if !current {
        return false;
    }
    routes.retain(|_, e| e.owner.as_ref() != Some(owner));
    for key in accepted {
        routes.insert(
            key.clone(),
            RouteEntry {
                owner: Some(owner.clone()),
                dest: Dest::Client(dest.clone()),
            },
        );
    }
    true
}

/// Remove a connection and its routes, but only if it is still the
/// registered one for its owner key (conn_id guard — replaces the v3
/// Arc-ptr-equality guard, #17). Returns true when this connection was
/// the current one and was removed.
///
/// Locking: caller holds `conns` and `routes`.
pub fn unregister_if_current(
    conns: &mut HashMap<Arc<Owner>, ConnEntry>,
    routes: &mut HashMap<RouteKey, RouteEntry>,
    owner: &Arc<Owner>,
    conn_id: ConnId,
) -> bool {
    let still_current = conns.get(owner).is_some_and(|e| e.conn_id == conn_id);
    if still_current {
        conns.remove(owner);
        routes.retain(|_, e| e.owner.as_ref() != Some(owner));
    }
    still_current
}

/// Purge an owner key's connection and routes while the connection may
/// still be open (arbitration loss, liveness death of a silently-dead
/// peer). Guarded by conn_id. Returns the removed entry so the caller can
/// signal its shutdown. The generation counter persists until the idle
/// prune at driver exit (#109).
///
/// Locking: caller holds `conns` and `routes`.
pub fn purge_conn(
    conns: &mut HashMap<Arc<Owner>, ConnEntry>,
    routes: &mut HashMap<RouteKey, RouteEntry>,
    owner: &Arc<Owner>,
    conn_id: ConnId,
) -> Option<ConnEntry> {
    let still_current = conns.get(owner).is_some_and(|e| e.conn_id == conn_id);
    if !still_current {
        return None;
    }
    routes.retain(|_, e| e.owner.as_ref() != Some(owner));
    conns.remove(owner)
}

/// #109: prune the generations entry for an owner key that has no live
/// connection and no in-progress arbitration — bounds the map against
/// label-cycling growth (connect with a fresh valid label, disconnect,
/// repeat), which previously grew it without bound until process exit.
///
/// Safe because every staleness guard is conn_id-based and conn ids are
/// globally unique, never reused: a repeated generation number cannot
/// resurrect a stale update (`apply_snapshot` checks conn_id +
/// generation against the live entry; the arbitrator works purely on
/// conn ids and probe nonces and never reads the counter).
///
/// Locking: caller holds `conns` (liveness check) and `generations`
/// (conns → generations order). The arbitration check is passed in as a
/// bool — the arbitrator lock is never held together with conns.
pub fn prune_generation_if_idle(
    conns: &HashMap<Arc<Owner>, ConnEntry>,
    generations: &mut HashMap<Arc<Owner>, u64>,
    owner: &Arc<Owner>,
    arbitration_in_progress: bool,
) -> bool {
    if arbitration_in_progress || conns.contains_key(owner) {
        return false;
    }
    generations.remove(owner).is_some()
}

#[cfg(test)]
mod tests;
