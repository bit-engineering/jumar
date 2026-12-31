//! The PEM certificate watcher: picks up externally renewed
//! certificate/key pairs without a restart. Content-compared polling
//! as an async task — every read runs inside fsutil's READ_TIMEOUT,
//! so a stalled filesystem returns control to the poll loop instead
//! of parking it forever.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use rustls::sign::CertifiedKey;

use jumar_common::fsutil::{self, MAX_PEM_BYTES};
use jumar_common::logging::{error, info, warn};

use crate::config::PemFiles;

use super::{check_leaf_certificate, load_certified_key, LeafStatus, TlsError};

/// One PEM-sourced certificate slot to watch for file changes.
pub struct PendingReload {
    pub zone: String,
    pub pem: PemFiles,
    pub slot: Arc<RwLock<Arc<CertifiedKey>>>,
    /// CONTENT of the pair as loaded by build_tls_config (read
    /// BEFORE the load). The watcher compares content against these bytes —
    /// not a fresh read at init — so a replace between load and watcher
    /// init is still detected on the first poll, and timestamp-preserving
    /// replaces (cp -p, rsync -t) are detected too; mtime-only watching
    /// missed those.
    pub loaded_content: PemBytes,
}

/// The content of one PEM pair as read from disk — both files present
/// by construction; an unreadable file is an `Err`, not a `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemBytes {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

/// How often PEM certificate files are checked for changes. Renewal
/// cycles are ~60 days, so a minute of pickup delay is irrelevant.
pub(super) const PEM_POLL_INTERVAL: Duration = Duration::from_secs(60);

/// Outcome of one poll iteration for a single PEM slot.
#[derive(Debug, PartialEq)]
pub(super) enum PollOutcome {
    Unchanged,
    Reloaded,
    Failed(String),
    /// Read skipped — backing off after repeated read timeouts (a
    /// timed-out read may still be blocked on a stalled filesystem;
    /// retrying every poll would park one blocking thread per poll).
    Skipped,
}

/// Mutable state of one watched PEM slot.
pub(super) struct PemSlot {
    // Fields are pub(super): the parent module's tests construct and
    // inspect PemSlot directly.
    pub(super) zone: String,
    pub(super) pem: PemFiles,
    pub(super) slot: Arc<RwLock<Arc<CertifiedKey>>>,
    /// Content of the last successfully read pair. A failed reload leaves
    /// it untouched so the attempt is retried on the next poll: a writer
    /// may replace cert and key in two steps, and the intermediate
    /// mismatched pair must not stick.
    pub(super) last_ok: PemBytes,
    /// Consecutive read timeouts. A timed-out read may STILL be blocked
    /// on a stalled filesystem — tokio's fs pool cannot cancel the
    /// underlying syscall — so each retry risks parking another
    /// blocking thread. Retries therefore back off exponentially
    /// (capped) instead of running every poll; any successful read
    /// resets the count.
    pub(super) consecutive_timeouts: u32,
    /// Earliest instant the next read attempt may run.
    pub(super) retry_not_before: tokio::time::Instant,
}

/// Max PEM file size the loader will read: a local writer
/// substituting a huge or sparse file must not make every 60 s poll
/// read it fully (memory + CPU on the blocking thread, retried forever
/// on parse failure). Larger files are treated as unreadable — a failed
/// reload that keeps the previous certificate serving.
/// Read the current content of a cert/key pair. Uses the shared capped
/// ASYNC reader, which additionally rejects non-regular files and runs
/// the whole open + fstat + read inside ONE READ_TIMEOUT deadline — a
/// stalled filesystem returns an error instead of parking the caller
/// forever. The typed FsError (permission vs not-found vs size cap vs
/// timeout) is kept as the TlsError source so the reload log names the
/// actual cause.
pub(super) async fn read_pair(pem: &PemFiles) -> Result<PemBytes, TlsError> {
    let cert_pem = fsutil::read_file_capped_async(&pem.cert_file, MAX_PEM_BYTES)
        .await
        .map_err(|source| TlsError::Read {
            path: pem.cert_file.clone(),
            source,
        })?;
    let key_pem = fsutil::read_file_capped_async(&pem.key_file, MAX_PEM_BYTES)
        .await
        .map_err(|source| TlsError::Read {
            path: pem.key_file.clone(),
            source,
        })?;
    Ok(PemBytes { cert_pem, key_pem })
}

impl PemSlot {
    /// build watcher state from a PendingReload, comparing
    /// against the content of what build_tls_config actually loaded — not
    /// a fresh read at init (a replace in between would otherwise stick).
    pub(super) fn from_pending(p: PendingReload) -> Self {
        PemSlot {
            zone: p.zone,
            pem: p.pem,
            slot: p.slot,
            last_ok: p.loaded_content,
            consecutive_timeouts: 0,
            retry_not_before: tokio::time::Instant::now(),
        }
    }
}

/// True when the pair read failed because the READ_TIMEOUT fired — the
/// filesystem may be stalled (dead NFS, delegated FUSE mount).
fn is_read_timeout(e: &TlsError) -> bool {
    matches!(
        e,
        TlsError::Read {
            source: fsutil::FsError::ReadTimeout { .. },
            ..
        }
    )
}

pub(super) async fn poll_pem_slot(state: &mut PemSlot, now: tokio::time::Instant) -> PollOutcome {
    // Back off after read timeouts: a timed-out read may still be
    // blocked on a stalled filesystem, and each retry would park
    // another blocking thread. Skip until the backoff expires.
    if now < state.retry_not_before {
        return PollOutcome::Skipped;
    }
    // CONTENT comparison, not mtime — a timestamp-preserving replace
    // (cp -p, rsync -t, some ACME hooks) must still trigger a reload.
    let read = read_pair(&state.pem).await;
    // The backoff anchors to the read's COMPLETION, not the round
    // start (`now`): the watcher awaits every slot sequentially, so
    // earlier slots may have consumed the round's time while this
    // read was still running — a backoff anchored in the past would
    // retry too early and weaken the parked-thread bound.
    let completed_at = tokio::time::Instant::now();
    let cur = match read {
        Ok(cur) => cur,
        Err(e) => {
            let msg = jumar_common::logging::error_chain(&e);
            if is_read_timeout(&e) {
                state.consecutive_timeouts = state.consecutive_timeouts.saturating_add(1);
                // exponential backoff capped at ~64 min: bounds the
                // parked-thread accumulation to one per backoff step
                // while still self-healing when the filesystem recovers.
                let shift = (state.consecutive_timeouts - 1).min(6);
                state.retry_not_before = completed_at + PEM_POLL_INTERVAL * 2u32.pow(shift);
                if state.consecutive_timeouts >= 3 {
                    // alert on repeated timeouts — renewals for this
                    // zone are degraded until the filesystem recovers.
                    error!(
                        "tls: {} certificate read timed out {} consecutive times — possibly a stalled filesystem; reloads back off, previous certificate keeps serving",
                        state.zone, state.consecutive_timeouts
                    );
                } else {
                    warn!(
                        "tls: reload of {} from {} timed out; keeping previous certificate, retry backed off",
                        state.zone, state.pem.cert_file
                    );
                }
            } else {
                // Unreadable/missing file: keep the previous certificate and
                // retry on the next poll (last_ok stays unchanged).
                warn!(
                    "tls: reload of {} from {} failed: {msg}; keeping previous certificate",
                    state.zone, state.pem.cert_file
                );
            }
            return PollOutcome::Failed(msg);
        }
    };
    // a successful read resets the timeout backoff.
    state.consecutive_timeouts = 0;
    state.retry_not_before = completed_at;
    if cur == state.last_ok {
        return PollOutcome::Unchanged;
    }
    match load_certified_key(
        &cur.cert_pem,
        &cur.key_pem,
        &state.pem.cert_file,
        &state.pem.key_file,
    ) {
        Ok(ck) => {
            // (decision A): reload stays STRICT — an expired or
            // not-yet-valid new pair is not swapped in; the previous
            // certificate keeps serving and the attempt is retried on
            // the next poll (last_ok stays unchanged).
            if let LeafStatus::Invalid(msg) =
                check_leaf_certificate(&ck.cert[0], &state.zone, &state.pem.cert_file)
            {
                warn!(
                    "tls: reload of {} from {} refused: {msg}; keeping previous certificate",
                    state.zone, state.pem.cert_file
                );
                return PollOutcome::Failed(msg);
            }
            *state.slot.write() = ck;
            state.last_ok = cur;
            info!(
                "tls: {} reloaded from {} (file change detected)",
                state.zone, state.pem.cert_file
            );
            PollOutcome::Reloaded
        }
        Err(e) => {
            // Keep the previous certificate; last_ok stays unchanged so the
            // next poll retries.
            warn!(
                "tls: reload of {} from {} failed: {}; keeping previous certificate",
                state.zone,
                state.pem.cert_file,
                jumar_common::logging::error_chain(&e)
            );
            PollOutcome::Failed(jumar_common::logging::error_chain(&e))
        }
    }
}

/// Background task: pick up externally renewed PEM certificates without a
/// restart. Spawned once, after the TLS config builds successfully.
///
/// the watcher is an async task: every read runs inside fsutil's
/// READ_TIMEOUT, so a stalled filesystem fails the poll instead of
/// parking the loop — other slots keep polling and the timeout
/// backoff in poll_pem_slot bounds the parked blocking threads the
/// fs pool cannot cancel. The returned handle is supervised by the
/// caller: a panic would otherwise stop certificate reloads silently.
pub fn spawn_pem_watcher(pending: Vec<PendingReload>) -> Option<tokio::task::JoinHandle<()>> {
    if pending.is_empty() {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut states: Vec<PemSlot> = pending.into_iter().map(PemSlot::from_pending).collect();
        loop {
            tokio::time::sleep(PEM_POLL_INTERVAL).await;
            let now = tokio::time::Instant::now();
            for state in &mut states {
                poll_pem_slot(state, now).await;
            }
        }
    }))
}
