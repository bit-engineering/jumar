//! The PEM certificate watcher (#55): picks up externally renewed
//! certificate/key pairs without a restart. Content-compared polling
//! (#118/#139) on the blocking threadpool (#82/C8).

use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use rustls::sign::CertifiedKey;

use jumar_common::fsutil::{self, MAX_PEM_BYTES};
use jumar_common::logging::{info, warn};

use super::{check_leaf_certificate, load_certified_key, LeafStatus};

/// One PEM-sourced certificate slot to watch for file changes (#55).
pub struct PendingReload {
    pub zone: String,
    pub cert_file: String,
    pub key_file: String,
    pub slot: Arc<RwLock<Arc<CertifiedKey>>>,
    /// #118/#139: CONTENT of the pair as loaded by build_tls_config (read
    /// BEFORE the load). The watcher compares content against these bytes —
    /// not a fresh read at init — so a replace between load and watcher
    /// init is still detected on the first poll, and timestamp-preserving
    /// replaces (cp -p, rsync -t) are detected too; mtime-only watching
    /// missed those (#139).
    pub loaded_content: (Option<Vec<u8>>, Option<Vec<u8>>),
}

/// How often PEM certificate files are checked for changes (#55). Renewal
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
    pub(super) cert_file: String,
    pub(super) key_file: String,
    pub(super) slot: Arc<RwLock<Arc<CertifiedKey>>>,
    /// Content of the last successfully loaded pair. A failed reload leaves
    /// it untouched so the attempt is retried on the next poll: a writer
    /// may replace cert and key in two steps, and the intermediate
    /// mismatched pair must not stick.
    pub(super) last_ok: (Option<Vec<u8>>, Option<Vec<u8>>),
}

/// Max PEM file size the loader will read (#161): a local writer
/// substituting a huge or sparse file must not make every 60 s poll
/// read it fully (memory + CPU on the blocking thread, retried forever
/// on parse failure). Larger files are treated as unreadable — a failed
/// reload that keeps the previous certificate serving.
/// Read the current content of a cert/key pair (None when unreadable or
/// over the size cap, #161). #247: uses the shared capped reader, which
/// additionally rejects non-regular files (#205) — strictly stronger
/// than the old local plain-open reader.
pub(super) fn read_pair(cert_file: &str, key_file: &str) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (
        fsutil::read_file_capped(cert_file, MAX_PEM_BYTES).ok(),
        fsutil::read_file_capped(key_file, MAX_PEM_BYTES).ok(),
    )
}

impl PemSlot {
    /// #118/#139: build watcher state from a PendingReload, comparing
    /// against the content of what build_tls_config actually loaded — not
    /// a fresh read at init (a replace in between would otherwise stick).
    pub(super) fn from_pending(p: PendingReload) -> Self {
        PemSlot {
            zone: p.zone,
            cert_file: p.cert_file,
            key_file: p.key_file,
            slot: p.slot,
            last_ok: p.loaded_content,
        }
    }
}

pub(super) fn poll_pem_slot(state: &mut PemSlot) -> PollOutcome {
    // #139: CONTENT comparison, not mtime — a timestamp-preserving replace
    // (cp -p, rsync -t, some ACME hooks) must still trigger a reload.
    let cur = read_pair(&state.cert_file, &state.key_file);
    if cur == state.last_ok {
        return PollOutcome::Unchanged;
    }
    let (Some(cert_pem), Some(key_pem)) = (&cur.0, &cur.1) else {
        // Unreadable/missing file: keep the previous certificate and retry
        // on the next poll (last_ok stays unchanged).
        warn!(
            "tls: reload of {} from {} failed: file unreadable; keeping previous certificate",
            state.zone, state.cert_file
        );
        return PollOutcome::Failed("file unreadable".to_string());
    };
    match load_certified_key(cert_pem, key_pem, &state.cert_file, &state.key_file) {
        Ok(ck) => {
            // #203 (decision A): reload stays STRICT — an expired or
            // not-yet-valid new pair is not swapped in; the previous
            // certificate keeps serving and the attempt is retried on
            // the next poll (last_ok stays unchanged).
            if let LeafStatus::Invalid(msg) =
                check_leaf_certificate(&ck.cert[0], &state.zone, &state.cert_file)
            {
                warn!(
                    "tls: reload of {} from {} refused: {msg}; keeping previous certificate (#203)",
                    state.zone, state.cert_file
                );
                return PollOutcome::Failed(msg);
            }
            *state.slot.write() = ck;
            state.last_ok = cur;
            info!(
                "tls: {} reloaded from {} (file change detected)",
                state.zone, state.cert_file
            );
            PollOutcome::Reloaded
        }
        Err(e) => {
            // Keep the previous certificate; last_ok stays unchanged so the
            // next poll retries.
            warn!(
                "tls: reload of {} from {} failed: {e}; keeping previous certificate",
                state.zone, state.cert_file
            );
            PollOutcome::Failed(e.to_string())
        }
    }
}

/// Background task: pick up externally renewed PEM certificates without a
/// restart (#55). Spawned once, after the TLS config builds successfully.
///
/// #82/C8: the watcher is pure blocking I/O (stat + read + parse once a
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
