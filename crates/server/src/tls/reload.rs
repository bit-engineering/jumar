//! The PEM certificate watcher: picks up externally renewed
//! certificate/key pairs without a restart. Content-compared polling
//! on the blocking threadpool.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use rustls::sign::CertifiedKey;

use jumar_common::fsutil::{self, MAX_PEM_BYTES};
use jumar_common::logging::{info, warn};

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
const PEM_POLL_INTERVAL: Duration = Duration::from_secs(60);

/// Outcome of one poll iteration for a single PEM slot.
#[derive(Debug, PartialEq)]
pub(super) enum PollOutcome {
    Unchanged,
    Reloaded,
    Failed(String),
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
}

/// Max PEM file size the loader will read: a local writer
/// substituting a huge or sparse file must not make every 60 s poll
/// read it fully (memory + CPU on the blocking thread, retried forever
/// on parse failure). Larger files are treated as unreadable — a failed
/// reload that keeps the previous certificate serving.
/// Read the current content of a cert/key pair. Uses the shared capped
/// reader, which additionally rejects non-regular files; the typed
/// FsError (permission vs not-found vs size cap) is kept as the
/// TlsError source so the reload log names the actual cause.
pub(super) fn read_pair(pem: &PemFiles) -> Result<PemBytes, TlsError> {
    let cert_pem = fsutil::read_file_capped(&pem.cert_file, MAX_PEM_BYTES).map_err(|source| {
        TlsError::Read {
            path: pem.cert_file.clone(),
            source,
        }
    })?;
    let key_pem = fsutil::read_file_capped(&pem.key_file, MAX_PEM_BYTES).map_err(|source| {
        TlsError::Read {
            path: pem.key_file.clone(),
            source,
        }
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
        }
    }
}

pub(super) fn poll_pem_slot(state: &mut PemSlot) -> PollOutcome {
    // CONTENT comparison, not mtime — a timestamp-preserving replace
    // (cp -p, rsync -t, some ACME hooks) must still trigger a reload.
    let cur = match read_pair(&state.pem) {
        Ok(cur) => cur,
        Err(e) => {
            // Unreadable/missing file: keep the previous certificate and
            // retry on the next poll (last_ok stays unchanged).
            let msg = jumar_common::logging::error_chain(&e);
            warn!(
                "tls: reload of {} from {} failed: {msg}; keeping previous certificate",
                state.zone, state.pem.cert_file
            );
            return PollOutcome::Failed(msg);
        }
    };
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
/// the watcher is pure blocking I/O (stat + read + parse once a
/// minute) — it runs on the blocking threadpool via spawn_blocking, so
/// the async executor never waits on file I/O. The returned handle is
/// supervised by the caller: a panic would otherwise stop certificate
/// reloads silently.
pub fn spawn_pem_watcher(pending: Vec<PendingReload>) -> Option<tokio::task::JoinHandle<()>> {
    if pending.is_empty() {
        return None;
    }
    Some(tokio::task::spawn_blocking(move || {
        let mut states: Vec<PemSlot> = pending.into_iter().map(PemSlot::from_pending).collect();
        loop {
            std::thread::sleep(PEM_POLL_INTERVAL);
            for state in &mut states {
                poll_pem_slot(state);
            }
        }
    }))
}
