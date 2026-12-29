//! TLS: certificate slots, SNI-based selection, and config building.

use jumar_common::fsutil::{self, MAX_PEM_BYTES};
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

/// Load a certificate/key pair — STRUCTURAL checks only (PEM parse,
/// non-empty chain, supported key, key matches leaf). The #199 leaf
/// content check (validity period, SAN coverage) is deliberately NOT
/// done here: since #203 each caller applies its own policy via
/// `check_leaf_certificate` — startup serves an invalid leaf with a
/// loud warning (one bad zone must not take down all zones + control),
/// reload refuses it (keeps the previous certificate).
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

/// #199: warn when the leaf expires within this many days — flags a
/// broken ACME renewal early. Fixed constant, not a config knob (keep
/// the configuration surface minimal).
const EXPIRY_WARN_DAYS: i64 = 14;

/// #199: warnings from the pure leaf check, logged by the caller.
#[derive(Debug, PartialEq)]
struct LeafWarnings {
    san_mismatch: bool,
    days_to_expiry: i64,
}

/// #199: pure leaf-certificate checks against an injectable `now`
/// (unix seconds) — unit-tested without waiting on real time.
///
/// Hard refusals (Err): unparseable leaf, not-yet-valid, expired — a
/// deploy mix-up must not be served until someone notices; at reload
/// the caller keeps the previous certificate. Warnings (Ok): SANs not
/// covering the configured zone (the strict SNI resolver matches the
/// configured zone, so clients would reject the cert) and expiry
/// within EXPIRY_WARN_DAYS.
fn check_leaf_at(leaf: &CertificateDer, zone: &str, now_ts: i64) -> Result<LeafWarnings, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|e| format!("cannot parse leaf certificate: {e}"))?;
    let validity = cert.validity();
    let not_before = validity.not_before.timestamp();
    let not_after = validity.not_after.timestamp();
    if now_ts < not_before {
        return Err(format!(
            "certificate is not yet valid (notBefore {})",
            validity.not_before
        ));
    }
    if now_ts > not_after {
        return Err(format!(
            "certificate is expired (notAfter {})",
            validity.not_after
        ));
    }
    let sans: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    x509_parser::extensions::GeneralName::DNSName(d) => Some(d.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(LeafWarnings {
        san_mismatch: !san_covers_zone(&sans, zone),
        days_to_expiry: (not_after - now_ts) / 86_400,
    })
}

/// #199: do the certificate's DNS SANs cover the configured zone?
///
/// The strict SNI resolver (#73/#83) matches the CONFIGURED zone, so
/// coverage is what clients will actually validate:
/// - exact zone `app.example.com`: covered by an exact SAN of the same
///   name or a wildcard SAN that matches it (`*.example.com`);
/// - wildcard zone `*.example.com`: covered only by the same wildcard
///   SAN — an apex SAN covers no subdomain, and a shallower wildcard
///   (`*.com`) matches different names than the zone does.
fn san_covers_zone(sans: &[String], zone: &str) -> bool {
    let zone = normalize_hostname(zone);
    if zone.starts_with("*.") {
        sans.iter().any(|s| normalize_hostname(s) == zone)
    } else {
        sans.iter().any(|s| host_matches(s, &zone))
    }
}

/// #199: io wrapper around `check_leaf_at` — hard refusals become
/// InvalidData errors (startup fails fast; reload keeps the previous
/// certificate), warnings are logged.
/// #203: outcome of the #199 leaf check. Callers apply their own policy
/// (decision A, #203): startup serves an `Invalid` leaf with a loud
/// warning, reload refuses it and keeps the previous certificate.
enum LeafStatus {
    Valid,
    /// Expired or not yet valid — the message names the reason.
    Invalid(String),
}

/// #199/#203: X.509 leaf content check — warns on SAN/zone mismatch and
/// approaching expiry (both paths), reports expired / not-yet-valid as
/// `LeafStatus::Invalid` for the caller's policy decision.
fn check_leaf_certificate(leaf: &CertificateDer, zone: &str, cert_file: &str) -> LeafStatus {
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match check_leaf_at(leaf, zone, now_ts) {
        Ok(w) => {
            if w.san_mismatch {
                warn!(
                    "tls: certificate {cert_file} SANs do not cover the configured zone {zone:?} — clients will reject it (#199)"
                );
            }
            if w.days_to_expiry < EXPIRY_WARN_DAYS {
                warn!(
                    "tls: certificate {cert_file} for zone {zone:?} expires in {} day(s) — check the ACME renewal (#199)",
                    w.days_to_expiry
                );
            }
            LeafStatus::Valid
        }
        Err(e) => LeafStatus::Invalid(format!("{cert_file}: {e}")),
    }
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
/// Read the current content of a cert/key pair (None when unreadable or
/// over the size cap, #161). #247: uses the shared capped reader, which
/// additionally rejects non-regular files (#205) — strictly stronger
/// than the old local plain-open reader.
fn read_pair(cert_file: &str, key_file: &str) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (
        fsutil::read_file_capped(cert_file, MAX_PEM_BYTES).ok(),
        fsutil::read_file_capped(key_file, MAX_PEM_BYTES).ok(),
    )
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
                let key = load_certified_key(cert_pem, key_pem, cf, kf)?;
                // #203 (decision A): at startup a leaf failing only the
                // #199 validity check is served ANYWAY with a loud
                // warning — one expired zone must not take down all
                // zones + the control port (clients reject this zone
                // until renewed; the pre-#199 blast radius). Structural
                // errors above still fail startup fast.
                if let LeafStatus::Invalid(msg) = check_leaf_certificate(&key.cert[0], &c.zone, cf)
                {
                    warn!(
                        "tls: zone {:?}: {msg} — serving anyway at startup; clients will reject this zone until the certificate is renewed (#203)",
                        c.zone
                    );
                }
                let slot = Arc::new(RwLock::new(key));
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
            fsutil::read_file_capped(small.to_str().unwrap(), MAX_PEM_BYTES)
                .unwrap()
                .len(),
            1024
        );

        let exact = dir.join("exact.pem");
        std::fs::write(&exact, "x".repeat(MAX_PEM_BYTES as usize)).unwrap();
        assert_eq!(
            fsutil::read_file_capped(exact.to_str().unwrap(), MAX_PEM_BYTES)
                .unwrap()
                .len(),
            MAX_PEM_BYTES as usize
        );

        let huge = dir.join("huge.pem");
        std::fs::write(&huge, "x".repeat(MAX_PEM_BYTES as usize + 1)).unwrap();
        assert!(fsutil::read_file_capped(huge.to_str().unwrap(), MAX_PEM_BYTES).is_err());

        // Unreadable path is None, as before.
        assert!(
            fsutil::read_file_capped(dir.join("missing.pem").to_str().unwrap(), MAX_PEM_BYTES)
                .is_err()
        );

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
            zone: "a.test".into(),
            last_ok: loaded_content,
            cert_file,
            key_file,
            slot: slot.clone(),
        };
        (state, loaded)
    }

    /// Cert+key PEM pair with fully controlled validity dates and SANs
    /// (rcgen, test-only) — dates as (year, month, day) tuples so tests
    /// never wait on real time.
    fn gen_pair_dates(
        dir: &Path,
        name: &str,
        sans: Vec<String>,
        not_before: (i32, u8, u8),
        not_after: (i32, u8, u8),
    ) -> (PathBuf, PathBuf) {
        let mut params = rcgen::CertificateParams::new(sans).unwrap();
        params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
        params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_path = dir.join(format!("{name}.pem"));
        let key_path = dir.join(format!("{name}.key"));
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    fn leaf_of(pem: &[u8]) -> CertificateDer<'_> {
        CertificateDer::pem_slice_iter(pem).next().unwrap().unwrap()
    }

    /// 2025-06-01T00:00:00Z as unix seconds — the injectable "now" for
    /// the pure leaf checks.
    const NOW_TS: i64 = 1_748_736_000;

    #[test]
    fn leaf_check_accepts_valid_covering_cert() {
        let dir = temp_dir("leaf-valid");
        let (cert_path, _) =
            gen_pair_dates(&dir, "v", vec!["a.test".into()], (2020, 1, 1), (2035, 1, 1));
        let pem = std::fs::read(&cert_path).unwrap();
        let w = check_leaf_at(&leaf_of(&pem), "a.test", NOW_TS).unwrap();
        assert!(!w.san_mismatch);
        assert!(w.days_to_expiry > 365, "{:?}", w.days_to_expiry);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaf_check_refuses_expired_and_not_yet_valid() {
        // #199: hard refusals — a deploy mix-up must not be served.
        let dir = temp_dir("leaf-dates");
        let (expired, _) = gen_pair_dates(
            &dir,
            "exp",
            vec!["a.test".into()],
            (2020, 1, 1),
            (2021, 1, 1),
        );
        let pem = std::fs::read(&expired).unwrap();
        let err = check_leaf_at(&leaf_of(&pem), "a.test", NOW_TS).unwrap_err();
        assert!(err.contains("expired"), "{err}");
        let (future, _) = gen_pair_dates(
            &dir,
            "fut",
            vec!["a.test".into()],
            (2030, 1, 1),
            (2035, 1, 1),
        );
        let pem = std::fs::read(&future).unwrap();
        let err = check_leaf_at(&leaf_of(&pem), "a.test", NOW_TS).unwrap_err();
        assert!(err.contains("not yet valid"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaf_check_flags_san_mismatch_and_approaching_expiry() {
        // #199: warnings, not refusals (decision A).
        let dir = temp_dir("leaf-warn");
        let (wrong, _) = gen_pair_dates(
            &dir,
            "w",
            vec!["other.test".into()],
            (2020, 1, 1),
            (2035, 1, 1),
        );
        let pem = std::fs::read(&wrong).unwrap();
        let w = check_leaf_at(&leaf_of(&pem), "a.test", NOW_TS).unwrap();
        assert!(w.san_mismatch, "SAN outside the zone must warn");
        // Expires 2025-06-10, nine days after NOW_TS (< EXPIRY_WARN_DAYS).
        let (soon, _) = gen_pair_dates(
            &dir,
            "s",
            vec!["a.test".into()],
            (2020, 1, 1),
            (2025, 6, 10),
        );
        let pem = std::fs::read(&soon).unwrap();
        let w = check_leaf_at(&leaf_of(&pem), "a.test", NOW_TS).unwrap();
        assert!(!w.san_mismatch);
        assert_eq!(w.days_to_expiry, 9);
        assert!(w.days_to_expiry < EXPIRY_WARN_DAYS);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn san_covers_zone_semantics() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // Exact zone: an exact SAN or a matching wildcard SAN covers it.
        assert!(san_covers_zone(&s(&["app.example.com"]), "app.example.com"));
        assert!(san_covers_zone(&s(&["*.example.com"]), "app.example.com"));
        assert!(!san_covers_zone(&s(&["example.com"]), "app.example.com"));
        assert!(!san_covers_zone(&s(&["other.com"]), "app.example.com"));
        // Wildcard zone: only the same wildcard SAN covers it.
        assert!(san_covers_zone(&s(&["*.example.com"]), "*.example.com"));
        assert!(
            !san_covers_zone(&s(&["example.com"]), "*.example.com"),
            "an apex SAN covers no subdomain"
        );
        assert!(
            !san_covers_zone(&s(&["*.com"]), "*.example.com"),
            "a shallower wildcard matches different names than the zone"
        );
        assert!(!san_covers_zone(&s(&["app.example.com"]), "*.example.com"));
        // Case / trailing-dot normalization.
        assert!(san_covers_zone(
            &s(&["APP.Example.COM."]),
            "app.example.com"
        ));
        // No SANs at all → mismatch.
        assert!(!san_covers_zone(&[], "app.example.com"));
    }

    #[tokio::test]
    async fn leaf_policy_split_startup_serves_reload_refuses() {
        // #199/#203: load_certified_key is structural-only; the leaf
        // policy lives in the callers. Startup (build_tls_config) serves
        // an expired zone with a warning (decision A — one bad zone must
        // not take down all zones + control); reload (poll_pem_slot)
        // refuses it and keeps the previous certificate. Uses real
        // "now" — the dates are far in the past / future respectively.
        let dir = temp_dir("leaf-policy");
        let (exp_cert, exp_key) = gen_pair_dates(
            &dir,
            "exp",
            vec!["a.test".into()],
            (2020, 1, 1),
            (2021, 1, 1),
        );
        let (ok_cert, ok_key) = gen_pair_dates(
            &dir,
            "ok",
            vec!["a.test".into()],
            (2020, 1, 1),
            (2035, 1, 1),
        );
        let exp_pem = std::fs::read(&exp_cert).unwrap();
        let exp_key_pem = std::fs::read(&exp_key).unwrap();

        // Structural load succeeds on the expired pair (policy is the
        // caller's job now); the leaf check reports Invalid.
        let ck = load_certified_key(&exp_pem, &exp_key_pem, "c.pem", "k.key").unwrap();
        assert!(matches!(
            check_leaf_certificate(&ck.cert[0], "a.test", "c.pem"),
            LeafStatus::Invalid(_)
        ));

        // Reload strictness: a watched slot holding a VALID pair refuses
        // an expired replacement and keeps serving the previous one.
        std::fs::copy(&ok_cert, dir.join("watched.pem")).unwrap();
        std::fs::copy(&ok_key, dir.join("watched.key")).unwrap();
        let (mut state, _orig) = pem_slot(&dir.join("watched.pem"), &dir.join("watched.key"));
        std::fs::copy(&exp_cert, dir.join("watched.pem")).unwrap();
        std::fs::copy(&exp_key, dir.join("watched.key")).unwrap();
        match poll_pem_slot(&mut state) {
            PollOutcome::Failed(msg) => assert!(msg.contains("expired"), "{msg}"),
            other => panic!("expected Failed, got {other:?}"),
        }
        // The previous (valid) certificate is still the live one.
        let live = state.slot.read().clone();
        assert!(matches!(
            check_leaf_certificate(&live.cert[0], "a.test", "watched.pem"),
            LeafStatus::Valid
        ));

        // Startup policy: build_tls_config with one EXPIRED zone and one
        // valid zone must SUCCEED (serve-anyway) — the #203 regression
        // test: before this fix the expired zone failed the whole build.
        let (b_cert, b_key) =
            gen_pair_dates(&dir, "b", vec!["b.test".into()], (2020, 1, 1), (2035, 1, 1));
        let cfg = ServerConfig {
            listeners: vec![],
            control: jumar_common::RouteKey {
                port: 443,
                hostname: Some("edge.a.test".into()),
            },
            certificates: vec![
                jumar_common::CertificateConfig {
                    zone: "a.test".into(),
                    cert_file: Some(exp_cert.to_string_lossy().into_owned()),
                    key_file: Some(exp_key.to_string_lossy().into_owned()),
                },
                jumar_common::CertificateConfig {
                    zone: "b.test".into(),
                    cert_file: Some(b_cert.to_string_lossy().into_owned()),
                    key_file: Some(b_key.to_string_lossy().into_owned()),
                },
            ],
            auth: vec![],
            limits: Default::default(),
            log: Default::default(),
        };
        let (tls, reloads) = build_tls_config(&cfg)
            .await
            .expect("startup must not fail on an expired zone (#203)");
        assert_eq!(reloads.len(), 2, "both zones loaded and watched");
        drop(tls);
        let _ = std::fs::remove_dir_all(&dir);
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
