//! TLS: certificate slots, SNI-based selection, and config building.

use jumar_common::logging::{info, warn};
use std::sync::Arc;
use std::time::Duration;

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

fn load_certified_key(
    cert_pem: &[u8],
    key_pem: &[u8],
    cert_file: &str,
    key_file: &str,
) -> std::io::Result<Arc<CertifiedKey>> {
    // PemObject (rustls-pki-types) replaces the unmaintained rustls-pemfile (#42).
    // #139: load from the exact bytes the caller read — the watcher
    // compares CONTENT, so the loaded pair and the comparison baseline
    // must be the same bytes.
    let certs: Vec<CertificateDer> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(std::io::Error::other)?;
    if certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("no certificates in {cert_file}"),
        ));
    }
    let key: PrivateKeyDer =
        PrivateKeyDer::from_pem_slice(key_pem).map_err(std::io::Error::other)?;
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
    /// Content of the last successfully loaded pair. A failed reload leaves
    /// it untouched so the attempt is retried on the next poll: a writer
    /// may replace cert and key in two steps, and the intermediate
    /// mismatched pair must not stick.
    last_ok: (Option<Vec<u8>>, Option<Vec<u8>>),
}

/// Max PEM file size the loader will read (#161): a local writer
/// substituting a huge or sparse file must not make every 60 s poll
/// read it fully (memory + CPU on the blocking thread, retried forever
/// on parse failure). Larger files are treated as unreadable — a failed
/// reload that keeps the previous certificate serving.
const MAX_PEM_BYTES: u64 = 1 << 20; // 1 MiB

/// Read one PEM file, capped at MAX_PEM_BYTES (#161). None when
/// unreadable or larger than the cap.
fn read_pem_capped(path: &str) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take(MAX_PEM_BYTES + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_PEM_BYTES {
        return None;
    }
    Some(buf)
}

/// Read the current content of a cert/key pair (None when unreadable or
/// over the size cap, #161).
fn read_pair(cert_file: &str, key_file: &str) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (read_pem_capped(cert_file), read_pem_capped(key_file))
}

impl PemSlot {
    /// #118/#139: build watcher state from a PendingReload, comparing
    /// against the content of what build_tls_config actually loaded — not
    /// a fresh read at init (a replace in between would otherwise stick).
    fn from_pending(p: PendingReload) -> Self {
        PemSlot {
            zone: p.zone,
            cert_file: p.cert_file,
            key_file: p.key_file,
            slot: p.slot,
            last_ok: p.loaded_content,
        }
    }
}

fn poll_pem_slot(state: &mut PemSlot) -> PollOutcome {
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
                // #118/#139: read the pair BEFORE loading and carry the
                // exact bytes into the watcher — it must compare against
                // what was actually loaded (a replace between load and
                // watcher init would otherwise stick unnoticed), and
                // content comparison catches timestamp-preserving replaces
                // that mtime-only watching missed. Reading before the load
                // means a change during the load causes one harmless extra
                // reload on the next poll rather than a missed one.
                let loaded_content = read_pair(cf, kf);
                let (Some(cert_pem), Some(key_pem)) = (&loaded_content.0, &loaded_content.1) else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("cannot read certificate pair {cf} / {kf}"),
                    ));
                };
                let slot = Arc::new(RwLock::new(load_certified_key(cert_pem, key_pem, cf, kf)?));
                reloads.push(PendingReload {
                    zone: c.zone.clone(),
                    cert_file: cf.clone(),
                    key_file: kf.clone(),
                    slot: slot.clone(),
                    loaded_content,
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

    #[test]
    fn pem_reads_are_size_capped() {
        // #161: a huge substituted PEM must not be read fully on every
        // poll — over-cap files read as None (failed reload, previous
        // certificate keeps serving); at/under the cap reads normally.
        let dir = temp_dir("cap");
        let small = dir.join("small.pem");
        std::fs::write(&small, "x".repeat(1024)).unwrap();
        assert_eq!(
            read_pem_capped(small.to_str().unwrap()).unwrap().len(),
            1024
        );

        let exact = dir.join("exact.pem");
        std::fs::write(&exact, "x".repeat(MAX_PEM_BYTES as usize)).unwrap();
        assert_eq!(
            read_pem_capped(exact.to_str().unwrap()).unwrap().len(),
            MAX_PEM_BYTES as usize
        );

        let huge = dir.join("huge.pem");
        std::fs::write(&huge, "x".repeat(MAX_PEM_BYTES as usize + 1)).unwrap();
        assert!(read_pem_capped(huge.to_str().unwrap()).is_none());

        // Unreadable path is None, as before.
        assert!(read_pem_capped(dir.join("missing.pem").to_str().unwrap()).is_none());

        let _ = std::fs::remove_dir_all(&dir);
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
        // #118/#139: mirror build_tls_config — read before loading.
        let loaded_content = read_pair(&cert_file, &key_file);
        let loaded = load_certified_key(
            loaded_content.0.as_deref().unwrap(),
            loaded_content.1.as_deref().unwrap(),
            &cert_file,
            &key_file,
        )
        .unwrap();
        let slot = Arc::new(RwLock::new(loaded.clone()));
        let state = PemSlot {
            zone: "*.test".into(),
            last_ok: loaded_content,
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
        let cert_pem = std::fs::read(&cert_a).unwrap();
        let key_pem = std::fs::read(&key_b).unwrap();
        assert!(
            load_certified_key(&cert_pem, &key_pem, "a.pem", "b.key").is_err(),
            "mismatched pair must not load"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_keeps_old_on_failure_and_retries() {
        let dir = temp_dir("reload");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (cert_b, key_b) = gen_pair(&dir, "b", "b.test");
        let (mut state, orig) = pem_slot(&cert_a, &key_a);

        // A writer replaces cert and key in two steps; the intermediate
        // state (cert B + key A) is mismatched. Content comparison detects
        // the change deterministically — no mtime granularity involved.
        std::fs::copy(&cert_b, &cert_a).unwrap();
        match poll_pem_slot(&mut state) {
            PollOutcome::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        // The old certificate stays in the slot and the attempt is retried.
        assert!(Arc::ptr_eq(&state.slot.read(), &orig));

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
    fn content_change_triggers_reload() {
        let dir = temp_dir("content");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (cert_b, key_b) = gen_pair(&dir, "b", "b.test");
        let (mut state, orig) = pem_slot(&cert_a, &key_a);
        std::fs::copy(&cert_b, &cert_a).unwrap();
        std::fs::copy(&key_b, &key_a).unwrap();
        assert_eq!(poll_pem_slot(&mut state), PollOutcome::Reloaded);
        assert!(!Arc::ptr_eq(&state.slot.read(), &orig));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mtime_only_change_is_not_a_reload() {
        // #139 inverse: detection is content-based, so rewriting the SAME
        // bytes (new mtime) must NOT reload — and conversely a
        // timestamp-preserving replace (same mtime, new content) IS
        // detected, which mtime-only watching missed. The code no longer
        // reads mtimes at all; this test pins the same-content side.
        let dir = temp_dir("mtime-only");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (mut state, orig) = pem_slot(&cert_a, &key_a);
        let cert_bytes = std::fs::read(&cert_a).unwrap();
        let key_bytes = std::fs::read(&key_a).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&cert_a, &cert_bytes).unwrap();
        std::fs::write(&key_a, &key_bytes).unwrap();
        assert_eq!(poll_pem_slot(&mut state), PollOutcome::Unchanged);
        assert!(Arc::ptr_eq(&state.slot.read(), &orig));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_between_load_and_watcher_init_is_detected() {
        // #118/#139: the watcher must compare against the content of what
        // was loaded, not re-read at init — otherwise a replace in the gap
        // between build_tls_config's load and watcher init sticks
        // unnoticed (slot holds the old pair, last_ok the new content).
        let dir = temp_dir("startup-race");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (cert_b, key_b) = gen_pair(&dir, "b", "b.test");
        // Phase 1: build_tls_config loads pair A (read before load).
        let cert_file = cert_a.to_string_lossy().into_owned();
        let key_file = key_a.to_string_lossy().into_owned();
        let loaded_content = read_pair(&cert_file, &key_file);
        let loaded = load_certified_key(
            loaded_content.0.as_deref().unwrap(),
            loaded_content.1.as_deref().unwrap(),
            &cert_file,
            &key_file,
        )
        .unwrap();
        let slot = Arc::new(RwLock::new(loaded.clone()));
        let pending = PendingReload {
            zone: "*.test".into(),
            cert_file,
            key_file,
            slot: slot.clone(),
            loaded_content,
        };
        // Phase 2: files replaced with pair B before the watcher starts.
        std::fs::copy(&cert_b, &cert_a).unwrap();
        std::fs::copy(&key_b, &key_a).unwrap();
        // Phase 3: watcher init from the PendingReload, then first poll.
        let mut state = PemSlot::from_pending(pending);
        assert_eq!(poll_pem_slot(&mut state), PollOutcome::Reloaded);
        assert!(!Arc::ptr_eq(&state.slot.read(), &loaded));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
