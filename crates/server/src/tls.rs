//! TLS: certificate slots, SNI-based selection, and config building.

use jumar_common::logging::{info, warn};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::RwLock;

use jumar_common::{host_matches, normalize_hostname, validate_pattern, ServerConfig};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig as RustlsConfig;

// ---------------------------------------------------------------------------
// TLS: certificate selection by SNI
// ---------------------------------------------------------------------------

/// One swappable certificate slot: the PEM file watcher (#55) replaces
/// the key in place when a fresh certificate arrives.
#[derive(Debug)]
struct CertSlot {
    zone: String,
    key: Arc<RwLock<Arc<CertifiedKey>>>,
}

#[derive(Debug)]
struct SniResolver {
    /// Certificate slots. Since #83 there is no default slot: an SNI name
    /// matching no zone is refused at the handshake (strict, #73).
    slots: Vec<CertSlot>,
}

impl SniResolver {
    fn new(slots: Vec<CertSlot>) -> Self {
        Self { slots }
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // No SNI at all: refuse the handshake (return None) rather than
        // serve a certificate to a connection that named no host.
        let sni = client_hello.server_name()?;
        let name = normalize_hostname(sni);
        for slot in &self.slots {
            if host_matches(&slot.zone, &name) {
                return Some(slot.key.read().clone());
            }
        }
        // #73/#83: strict — an SNI name matching no configured zone is
        // refused. No default-certificate fallback: routing and certificate
        // validity bind to the same name.
        None
    }
}

/// What the per-connection resolver wrapper recorded about the requested
/// SNI, for handshake-failure logging. `Unknown` (the default) means the
/// resolver never ran: the connection died before a ClientHello arrived
/// (port scanners, TCP-only health checks, plain-HTTP clients on :443).
#[derive(Debug, Clone, PartialEq)]
pub enum RequestedSni {
    Unknown,
    Absent,
    Name(String),
}

impl std::fmt::Display for RequestedSni {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestedSni::Unknown => write!(f, "<no ClientHello received>"),
            RequestedSni::Absent => write!(f, "<absent>"),
            RequestedSni::Name(n) => write!(f, "{n}"),
        }
    }
}

/// Cloneable handle to the SNI recorded for one connection.
#[derive(Clone, Debug)]
pub struct SniLog {
    requested: Arc<RwLock<RequestedSni>>,
}

impl SniLog {
    pub fn get(&self) -> RequestedSni {
        self.requested.read().clone()
    }
}

/// Per-connection resolver wrapper: records the requested SNI (normalized)
/// before delegating, so a failed handshake can be logged with the domain
/// that was asked for. Without this, "no server certificate chain
/// resolved" is indistinguishable in the logs between "no SNI sent",
/// "SNI matched no configured zone" (#73/#83 strict refusal) and
/// "connection closed before any ClientHello".
#[derive(Debug)]
pub struct SniRecorder {
    inner: Arc<dyn ResolvesServerCert>,
    log: SniLog,
}

impl SniRecorder {
    pub fn new(inner: Arc<dyn ResolvesServerCert>) -> (Self, SniLog) {
        let log = SniLog {
            requested: Arc::new(RwLock::new(RequestedSni::Unknown)),
        };
        (
            Self {
                inner,
                log: log.clone(),
            },
            log,
        )
    }
}

impl ResolvesServerCert for SniRecorder {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        *self.log.requested.write() = match client_hello.server_name() {
            Some(sni) => RequestedSni::Name(normalize_hostname(sni)),
            None => RequestedSni::Absent,
        };
        self.inner.resolve(client_hello)
    }
}

fn load_certified_key(cert_file: &str, key_file: &str) -> std::io::Result<Arc<CertifiedKey>> {
    // PemObject (rustls-pki-types) replaces the unmaintained rustls-pemfile (#42).
    let certs: Vec<CertificateDer> = CertificateDer::pem_file_iter(cert_file)
        .map_err(std::io::Error::other)?
        .collect::<Result<_, _>>()
        .map_err(std::io::Error::other)?;
    if certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("no certificates in {cert_file}"),
        ));
    }
    let key: PrivateKeyDer =
        PrivateKeyDer::from_pem_file(key_file).map_err(std::io::Error::other)?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unsupported key: {e}"),
        )
    })?;
    let ck = CertifiedKey::new(certs, signing_key);
    // #24/#55: never load a pair whose private key does not match the leaf
    // certificate. At startup this fails fast; at reload time the caller
    // keeps the previous certificate (see poll_pem_slot).
    ck.keys_match().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("private key {key_file} does not match certificate {cert_file}: {e}"),
        )
    })?;
    Ok(Arc::new(ck))
}

/// One PEM-sourced certificate slot to watch for file changes (#55).
pub struct PendingReload {
    pub zone: String,
    pub cert_file: String,
    pub key_file: String,
    pub slot: Arc<RwLock<Arc<CertifiedKey>>>,
    /// #118: mtimes of the pair as loaded by build_tls_config (statted
    /// BEFORE the load). The watcher compares against these — not a
    /// fresh stat at init — so a replace between load and watcher init
    /// is still detected on the first poll.
    pub loaded_mtimes: (Option<SystemTime>, Option<SystemTime>),
}

/// How often PEM certificate files are checked for changes (#55). Renewal
/// cycles are ~60 days, so a minute of pickup delay is irrelevant.
const PEM_POLL_INTERVAL: Duration = Duration::from_secs(60);

/// Outcome of one poll iteration for a single PEM slot.
#[derive(Debug, PartialEq)]
enum PollOutcome {
    Unchanged,
    Reloaded,
    Failed(String),
}

/// Mutable state of one watched PEM slot.
struct PemSlot {
    zone: String,
    cert_file: String,
    key_file: String,
    slot: Arc<RwLock<Arc<CertifiedKey>>>,
    /// mtimes of the last successfully loaded pair. A failed reload leaves
    /// them untouched so the attempt is retried on the next poll: a writer
    /// may replace cert and key in two steps, and the intermediate
    /// mismatched pair must not stick.
    last_ok: (Option<SystemTime>, Option<SystemTime>),
}

fn mtime(path: &str) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

impl PemSlot {
    /// #118: build watcher state from a PendingReload, comparing against
    /// the mtimes of what build_tls_config actually loaded — not a fresh
    /// stat at init (a replace in between would otherwise stick).
    fn from_pending(p: PendingReload) -> Self {
        PemSlot {
            zone: p.zone,
            cert_file: p.cert_file,
            key_file: p.key_file,
            slot: p.slot,
            last_ok: p.loaded_mtimes,
        }
    }
}

fn poll_pem_slot(state: &mut PemSlot) -> PollOutcome {
    let cur = (mtime(&state.cert_file), mtime(&state.key_file));
    if cur == state.last_ok {
        return PollOutcome::Unchanged;
    }
    match load_certified_key(&state.cert_file, &state.key_file) {
        Ok(ck) => {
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

pub async fn build_tls_config(
    config: &ServerConfig,
) -> std::io::Result<(RustlsConfig, Vec<PendingReload>)> {
    let mut slots = Vec::new();
    let mut reloads: Vec<PendingReload> = Vec::new();
    for c in &config.certificates {
        validate_pattern(&c.zone).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("zone: {e}"))
        })?;
        let key: Arc<RwLock<Arc<CertifiedKey>>> = match (&c.cert_file, &c.key_file) {
            (Some(cf), Some(kf)) => {
                // #118: stat BEFORE loading and carry these mtimes into
                // the watcher — it must compare against what was actually
                // loaded, not re-stat at init (a replace between load and
                // watcher init would otherwise stick unnoticed). Statting
                // before the load means a change during the load causes
                // one harmless extra reload on the next poll rather than
                // a missed one.
                let loaded_mtimes = (mtime(cf), mtime(kf));
                let slot = Arc::new(RwLock::new(load_certified_key(cf, kf)?));
                reloads.push(PendingReload {
                    zone: c.zone.clone(),
                    cert_file: cf.clone(),
                    key_file: kf.clone(),
                    slot: slot.clone(),
                    loaded_mtimes,
                });
                slot
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "certificate {}: set both cert_file and key_file (PEM pair)",
                        c.zone
                    ),
                ))
            }
        };
        slots.push(CertSlot {
            zone: c.zone.clone(),
            key,
        });
    }
    if slots.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "no certificates configured",
        ));
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = RustlsConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniResolver::new(slots)));
    // #89: no ALPN advertisement. The edge serves a single protocol and
    // http/1.1 is the implicit fallback when no ALPN happens, so the
    // advertisement bought nothing; on mail ports it was also semantically
    // wrong. (Empirically, rustls 0.23 completes handshakes on ALPN
    // mismatch without negotiating — verified by e2e against the old
    // code — so this is hygiene, not a handshake-abort fix.) Per-route
    // ALPN registration is future work on the control stream (#91).
    Ok((tls, reloads))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("jumar-tls-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Self-signed cert+key PEM pair (rcgen, test-only).
    fn gen_pair(dir: &Path, name: &str, cn: &str) -> (PathBuf, PathBuf) {
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_path = dir.join(format!("{name}.pem"));
        let key_path = dir.join(format!("{name}.key"));
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    /// Build a watched slot from files on disk, mirroring spawn_pem_watcher.
    fn pem_slot(cert_file: &Path, key_file: &Path) -> (PemSlot, Arc<CertifiedKey>) {
        let cert_file = cert_file.to_string_lossy().into_owned();
        let key_file = key_file.to_string_lossy().into_owned();
        // #118: mirror build_tls_config — stat before loading.
        let loaded_mtimes = (mtime(&cert_file), mtime(&key_file));
        let loaded = load_certified_key(&cert_file, &key_file).unwrap();
        let slot = Arc::new(RwLock::new(loaded.clone()));
        let state = PemSlot {
            zone: "*.test".into(),
            last_ok: loaded_mtimes,
            cert_file,
            key_file,
            slot: slot.clone(),
        };
        (state, loaded)
    }

    #[test]
    fn mismatched_pair_is_rejected() {
        let dir = temp_dir("mismatch");
        let (cert_a, _) = gen_pair(&dir, "a", "a.test");
        let (_, key_b) = gen_pair(&dir, "b", "b.test");
        // #24/#55: cert from A with key from B must not load.
        assert!(load_certified_key(cert_a.to_str().unwrap(), key_b.to_str().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_keeps_old_on_failure_and_retries() {
        let dir = temp_dir("reload");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (cert_b, key_b) = gen_pair(&dir, "b", "b.test");
        let (mut state, orig) = pem_slot(&cert_a, &key_a);

        // A writer replaces cert and key in two steps; the intermediate
        // state (cert B + key A) is mismatched. Force "files changed"
        // deterministically instead of relying on mtime granularity.
        std::fs::copy(&cert_b, &cert_a).unwrap();
        state.last_ok = (None, None);
        match poll_pem_slot(&mut state) {
            PollOutcome::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        // The old certificate stays in the slot and the attempt is retried.
        assert!(Arc::ptr_eq(&state.slot.read(), &orig));
        assert_eq!(state.last_ok, (None, None));

        // The writer finishes (key B arrives): the next poll succeeds.
        std::fs::copy(&key_b, &key_a).unwrap();
        assert_eq!(poll_pem_slot(&mut state), PollOutcome::Reloaded);
        assert!(!Arc::ptr_eq(&state.slot.read(), &orig));

        // No further changes: no reload.
        assert_eq!(poll_pem_slot(&mut state), PollOutcome::Unchanged);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unchanged_files_are_not_reloaded() {
        let dir = temp_dir("unchanged");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (mut state, orig) = pem_slot(&cert_a, &key_a);
        assert_eq!(poll_pem_slot(&mut state), PollOutcome::Unchanged);
        assert!(Arc::ptr_eq(&state.slot.read(), &orig));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mtime_change_triggers_reload() {
        let dir = temp_dir("mtime");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (cert_b, key_b) = gen_pair(&dir, "b", "b.test");
        let (mut state, orig) = pem_slot(&cert_a, &key_a);
        // Real mtime-based change detection, no last_ok manipulation.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::copy(&cert_b, &cert_a).unwrap();
        std::fs::copy(&key_b, &key_a).unwrap();
        assert_eq!(poll_pem_slot(&mut state), PollOutcome::Reloaded);
        assert!(!Arc::ptr_eq(&state.slot.read(), &orig));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_between_load_and_watcher_init_is_detected() {
        // #118: the watcher must compare against the mtimes of what was
        // loaded, not re-stat at init — otherwise a replace in the gap
        // between build_tls_config's load and watcher init sticks
        // unnoticed (slot holds the old pair, last_ok the new mtimes).
        let dir = temp_dir("startup-race");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (cert_b, key_b) = gen_pair(&dir, "b", "b.test");
        // Phase 1: build_tls_config loads pair A (stat before load).
        let cert_file = cert_a.to_string_lossy().into_owned();
        let key_file = key_a.to_string_lossy().into_owned();
        let loaded_mtimes = (mtime(&cert_file), mtime(&key_file));
        let loaded = load_certified_key(&cert_file, &key_file).unwrap();
        let slot = Arc::new(RwLock::new(loaded.clone()));
        let pending = PendingReload {
            zone: "*.test".into(),
            cert_file,
            key_file,
            slot: slot.clone(),
            loaded_mtimes,
        };
        // Phase 2: files replaced with pair B before the watcher starts.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::copy(&cert_b, &cert_a).unwrap();
        std::fs::copy(&key_b, &key_a).unwrap();
        // Phase 3: watcher init from the PendingReload, then first poll.
        let mut state = PemSlot::from_pending(pending);
        assert_eq!(poll_pem_slot(&mut state), PollOutcome::Reloaded);
        assert!(!Arc::ptr_eq(&state.slot.read(), &loaded));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
