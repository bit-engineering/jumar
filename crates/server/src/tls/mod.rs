//! TLS: certificate slots, SNI-based selection, and config building.

use jumar_common::logging::warn;
use std::sync::Arc;

use parking_lot::RwLock;

use crate::config::CertificateConfig;
use jumar_common::{host_matches, normalize_hostname, validate_pattern};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig as RustlsConfig;

mod reload;

use reload::read_pair;
pub use reload::{spawn_pem_watcher, PendingReload};

/// Failure classes of the server TLS layer: domain errors are no
/// longer packed into `std::io::Error` (InvalidData/InvalidInput/other);
/// callers can match on the variant instead. Display renders the
/// context only; the typed cause travels in `source` and the logs
/// render the chain via `logging::error_chain`.
///
/// File reads go through `jumar_common::fsutil`, which keeps the OS
/// error typed (`FsError`) — that typed cause is preserved here as the
/// `source` of the `Read` variant rather than being flattened into a
/// message.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// Operator-config problems: invalid zone pattern, no certificates
    /// configured. (A half-configured cert_file/key_file pair is
    /// rejected earlier, at config validation.) `source` carries the
    /// typed cause where one exists (the pattern validation's
    /// ConfigError).
    #[error("{message}")]
    Config {
        message: String,
        #[source]
        source: Option<jumar_common::BoxError>,
    },
    /// The certificate/key pair could not be read from disk. `source`
    /// keeps the typed FsError (permission vs not-found vs size cap),
    /// so a silent cert-renewal failure logs its actual cause.
    #[error("cannot read {path}")]
    Read {
        path: String,
        #[source]
        source: jumar_common::fsutil::FsError,
    },
    /// Structural pair failures: unparseable PEM, empty chain,
    /// unsupported key, key/cert mismatch. `source` keeps the typed
    /// cause (PEM parse error, rustls error).
    #[error("{message}")]
    Certificate {
        message: String,
        #[source]
        source: Option<jumar_common::BoxError>,
    },
    /// leaf content refusal: unparseable, not-yet-valid, expired.
    /// `source` carries the x509 parse error where one exists.
    #[error("{message}")]
    Leaf {
        message: String,
        #[source]
        source: Option<jumar_common::BoxError>,
    },
    /// The rustls config builder rejected the stack setup (e.g. no safe
    /// protocol versions) — not operator-fixable config. `source`
    /// keeps the typed rustls error.
    #[error("{message}")]
    Builder {
        message: String,
        #[source]
        source: Option<jumar_common::BoxError>,
    },
}

impl TlsError {
    fn config(message: String) -> Self {
        Self::Config {
            message,
            source: None,
        }
    }

    fn certificate(message: String) -> Self {
        Self::Certificate {
            message,
            source: None,
        }
    }

    fn leaf(message: String) -> Self {
        Self::Leaf {
            message,
            source: None,
        }
    }

    fn builder(message: String) -> Self {
        Self::Builder {
            message,
            source: None,
        }
    }

    /// Attach the typed cause; Display stays context-only and the logs
    /// render the chain via `logging::error_chain`.
    fn caused_by(mut self, cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        match &mut self {
            Self::Config { source, .. }
            | Self::Certificate { source, .. }
            | Self::Leaf { source, .. }
            | Self::Builder { source, .. } => *source = Some(Box::new(cause)),
            Self::Read { .. } => {}
        }
        self
    }
}

// ---------------------------------------------------------------------------
// TLS: certificate selection by SNI
// ---------------------------------------------------------------------------

/// One swappable certificate slot: the PEM file watcher replaces
/// the key in place when a fresh certificate arrives.
#[derive(Debug)]
struct CertSlot {
    zone: String,
    key: Arc<RwLock<Arc<CertifiedKey>>>,
}

#[derive(Debug)]
struct SniResolver {
    /// Certificate slots. Since there is no default slot: an SNI name
    /// matching no zone is refused at the handshake (strict).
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
        // strict — an SNI name matching no configured zone is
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
/// "SNI matched no configured zone" (/ strict refusal) and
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
/// non-empty chain, supported key, key matches leaf). The leaf
/// content check (validity period, SAN coverage) is deliberately NOT
/// done here: since each caller applies its own policy via
/// `check_leaf_certificate` — startup serves an invalid leaf with a
/// loud warning (one bad zone must not take down all zones + control),
/// reload refuses it (keeps the previous certificate).
fn load_certified_key(
    cert_pem: &[u8],
    key_pem: &[u8],
    cert_file: &str,
    key_file: &str,
) -> Result<Arc<CertifiedKey>, TlsError> {
    // PemObject (rustls-pki-types) replaces the unmaintained rustls-pemfile.
    // load from the exact bytes the caller read — the watcher
    // compares CONTENT, so the loaded pair and the comparison baseline
    // must be the same bytes.
    let certs: Vec<CertificateDer> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| {
            TlsError::certificate(format!("cannot parse certificates from {cert_file}"))
                .caused_by(e)
        })?;
    if certs.is_empty() {
        return Err(TlsError::certificate(format!(
            "no certificates in {cert_file}"
        )));
    }
    let key: PrivateKeyDer = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| {
        TlsError::certificate(format!("cannot parse private key from {key_file}")).caused_by(e)
    })?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| {
        TlsError::certificate(format!("unsupported private key in {key_file}")).caused_by(e)
    })?;
    let ck = CertifiedKey::new(certs, signing_key);
    // never load a pair whose private key does not match the leaf
    // certificate. At startup this fails fast; at reload time the caller
    // keeps the previous certificate (see poll_pem_slot).
    ck.keys_match().map_err(|e| {
        TlsError::certificate(format!(
            "private key {key_file} does not match certificate {cert_file}"
        ))
        .caused_by(e)
    })?;
    Ok(Arc::new(ck))
}

/// warn when the leaf expires within this many days — flags a
/// broken ACME renewal early. Fixed constant, not a config knob (keep
/// the configuration surface minimal).
const EXPIRY_WARN_DAYS: i64 = 14;

/// warnings from the pure leaf check, logged by the caller.
#[derive(Debug, PartialEq)]
struct LeafWarnings {
    san_mismatch: bool,
    days_to_expiry: i64,
}

/// pure leaf-certificate checks against an injectable `now`
/// (unix seconds) — unit-tested without waiting on real time.
///
/// Hard refusals (Err): unparseable leaf, not-yet-valid, expired — a
/// deploy mix-up must not be served until someone notices; at reload
/// the caller keeps the previous certificate. Warnings (Ok): SANs not
/// covering the configured zone (the strict SNI resolver matches the
/// configured zone, so clients would reject the cert) and expiry
/// within EXPIRY_WARN_DAYS.
fn check_leaf_at(leaf: &CertificateDer, zone: &str, now_ts: i64) -> Result<LeafWarnings, TlsError> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|e| TlsError::leaf("cannot parse leaf certificate".to_string()).caused_by(e))?;
    let validity = cert.validity();
    let not_before = validity.not_before.timestamp();
    let not_after = validity.not_after.timestamp();
    if now_ts < not_before {
        return Err(TlsError::leaf(format!(
            "certificate is not yet valid (notBefore {})",
            validity.not_before
        )));
    }
    if now_ts > not_after {
        return Err(TlsError::leaf(format!(
            "certificate is expired (notAfter {})",
            validity.not_after
        )));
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

/// do the certificate's DNS SANs cover the configured zone?
///
/// The strict SNI resolver matches the CONFIGURED zone, so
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

/// Outcome of the leaf check. Hard refusals from `check_leaf_at`
/// become `LeafStatus::Invalid` carrying the message. Callers apply
/// their own policy: startup serves an `Invalid` leaf with a loud
/// warning, reload refuses it and keeps the previous certificate.
enum LeafStatus {
    Valid,
    /// Expired or not yet valid — the message names the reason.
    Invalid(String),
}

/// X.509 leaf content check — warns on SAN/zone mismatch and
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
                    "tls: certificate {cert_file} SANs do not cover the configured zone {zone:?} — clients will reject it"
                );
            }
            if w.days_to_expiry < EXPIRY_WARN_DAYS {
                warn!(
                    "tls: certificate {cert_file} for zone {zone:?} expires in {} day(s) — check the ACME renewal",
                    w.days_to_expiry
                );
            }
            LeafStatus::Valid
        }
        Err(e) => LeafStatus::Invalid(format!("{cert_file}: {e}")),
    }
}

pub async fn build_tls_config(
    certificates: &[CertificateConfig],
) -> Result<(RustlsConfig, Vec<PendingReload>), TlsError> {
    let mut slots = Vec::new();
    let mut reloads: Vec<PendingReload> = Vec::new();
    for c in certificates {
        validate_pattern(&c.zone).map_err(|e| {
            TlsError::config(format!("invalid zone pattern {:?}", c.zone)).caused_by(e)
        })?;
        // The pair is complete by construction (PemFiles) — a
        // half-configured pair was rejected at config validation.
        // Read the pair BEFORE loading and carry the exact bytes into
        // the watcher — it must compare against what was actually
        // loaded (a replace between load and watcher init would
        // otherwise stick unnoticed), and content comparison catches
        // timestamp-preserving replaces that mtime-only watching
        // missed. Reading before the load means a change during the
        // load causes one harmless extra reload on the next poll rather
        // than a missed one. An unreadable file is a typed TlsError::Read
        // the caller retries with backoff.
        let loaded_content = read_pair(&c.pem).await?;
        let key = load_certified_key(
            &loaded_content.cert_pem,
            &loaded_content.key_pem,
            &c.pem.cert_file,
            &c.pem.key_file,
        )?;
        // (decision A): at startup a leaf failing only the
        // validity check is served ANYWAY with a loud
        // warning — one expired zone must not take down all
        // zones + the control port (clients reject this zone
        // until renewed; the pre- blast radius). Structural
        // errors above still fail startup fast.
        if let LeafStatus::Invalid(msg) =
            check_leaf_certificate(&key.cert[0], &c.zone, &c.pem.cert_file)
        {
            warn!(
                "tls: zone {:?}: {msg} — serving anyway at startup; clients will reject this zone until the certificate is renewed",
                c.zone
            );
        }
        let slot = Arc::new(RwLock::new(key));
        reloads.push(PendingReload {
            zone: c.zone.clone(),
            pem: c.pem.clone(),
            slot: slot.clone(),
            loaded_content,
        });
        slots.push(CertSlot {
            zone: c.zone.clone(),
            key: slot,
        });
    }
    if slots.is_empty() {
        return Err(TlsError::config("no certificates configured".to_string()));
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = RustlsConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            TlsError::builder("rustls rejected the TLS stack setup".to_string()).caused_by(e)
        })?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniResolver::new(slots)));
    // no ALPN advertisement. The edge serves a single protocol and
    // http/1.1 is the implicit fallback when no ALPN happens, so the
    // advertisement bought nothing; on mail ports it was also semantically
    // wrong. (Empirically, rustls 0.23 completes handshakes on ALPN
    // mismatch without negotiating — verified by e2e against the old
    // code — so this is hygiene, not a handshake-abort fix.) Per-route
    // ALPN registration is future work on the control stream (PROTOCOL.md §3.5).
    Ok((tls, reloads))
}

#[cfg(test)]
mod tests {
    use super::reload::{poll_pem_slot, PemSlot, PollOutcome, PEM_POLL_INTERVAL};
    use super::*;
    use crate::config::PemFiles;
    use jumar_common::fsutil::{self, MAX_PEM_BYTES};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("jumar-tls-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pem_reads_are_size_capped() {
        // a huge substituted PEM must not be read fully on every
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

        // A missing file is an error, not a panic.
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
    async fn pem_slot(cert_file: &Path, key_file: &Path) -> (PemSlot, Arc<CertifiedKey>) {
        let pem = PemFiles {
            cert_file: cert_file.to_string_lossy().into_owned(),
            key_file: key_file.to_string_lossy().into_owned(),
        };
        // mirror build_tls_config — read before loading.
        let loaded_content = read_pair(&pem).await.unwrap();
        let loaded = load_certified_key(
            &loaded_content.cert_pem,
            &loaded_content.key_pem,
            &pem.cert_file,
            &pem.key_file,
        )
        .unwrap();
        let slot = Arc::new(RwLock::new(loaded.clone()));
        let state = PemSlot {
            zone: "a.test".into(),
            pem,
            last_ok: loaded_content,
            slot: slot.clone(),
            consecutive_timeouts: 0,
            retry_not_before: tokio::time::Instant::now(),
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
        // hard refusals — a deploy mix-up must not be served.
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
        // the failure class is matchable, the text unchanged.
        assert!(matches!(err, TlsError::Leaf { .. }));
        assert!(err.to_string().contains("expired"), "{err}");
        let (future, _) = gen_pair_dates(
            &dir,
            "fut",
            vec!["a.test".into()],
            (2030, 1, 1),
            (2035, 1, 1),
        );
        let pem = std::fs::read(&future).unwrap();
        let err = check_leaf_at(&leaf_of(&pem), "a.test", NOW_TS).unwrap_err();
        assert!(matches!(err, TlsError::Leaf { .. }));
        assert!(err.to_string().contains("not yet valid"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaf_check_flags_san_mismatch_and_approaching_expiry() {
        // warnings, not refusals (decision A).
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
        // load_certified_key is structural-only; the leaf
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
        let (mut state, _orig) = pem_slot(&dir.join("watched.pem"), &dir.join("watched.key")).await;
        std::fs::copy(&exp_cert, dir.join("watched.pem")).unwrap();
        std::fs::copy(&exp_key, dir.join("watched.key")).unwrap();
        match poll_pem_slot(&mut state, tokio::time::Instant::now()).await {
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
        // valid zone must SUCCEED (serve-anyway) — the regression
        // test: before this fix the expired zone failed the whole build.
        let (b_cert, b_key) =
            gen_pair_dates(&dir, "b", vec!["b.test".into()], (2020, 1, 1), (2035, 1, 1));
        let certificates = vec![
            CertificateConfig {
                zone: "a.test".into(),
                pem: PemFiles {
                    cert_file: exp_cert.to_string_lossy().into_owned(),
                    key_file: exp_key.to_string_lossy().into_owned(),
                },
            },
            CertificateConfig {
                zone: "b.test".into(),
                pem: PemFiles {
                    cert_file: b_cert.to_string_lossy().into_owned(),
                    key_file: b_key.to_string_lossy().into_owned(),
                },
            },
        ];
        let (tls, reloads) = build_tls_config(&certificates)
            .await
            .expect("startup must not fail on an expired zone");
        assert_eq!(reloads.len(), 2, "both zones loaded and watched");
        drop(tls);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mismatched_pair_is_rejected() {
        let dir = temp_dir("mismatch");
        let (cert_a, _) = gen_pair(&dir, "a", "a.test");
        let (_, key_b) = gen_pair(&dir, "b", "b.test");
        // cert from A with key from B must not load.
        let cert_pem = std::fs::read(&cert_a).unwrap();
        let key_pem = std::fs::read(&key_b).unwrap();
        assert!(
            load_certified_key(&cert_pem, &key_pem, "a.pem", "b.key").is_err(),
            "mismatched pair must not load"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reload_keeps_old_on_failure_and_retries() {
        let dir = temp_dir("reload");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (cert_b, key_b) = gen_pair(&dir, "b", "b.test");
        let (mut state, orig) = pem_slot(&cert_a, &key_a).await;

        // A writer replaces cert and key in two steps; the intermediate
        // state (cert B + key A) is mismatched. Content comparison detects
        // the change deterministically — no mtime granularity involved.
        std::fs::copy(&cert_b, &cert_a).unwrap();
        match poll_pem_slot(&mut state, tokio::time::Instant::now()).await {
            PollOutcome::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        // The old certificate stays in the slot and the attempt is retried.
        assert!(Arc::ptr_eq(&state.slot.read(), &orig));

        // The writer finishes (key B arrives): the next poll succeeds.
        std::fs::copy(&key_b, &key_a).unwrap();
        assert_eq!(
            poll_pem_slot(&mut state, tokio::time::Instant::now()).await,
            PollOutcome::Reloaded
        );
        assert!(!Arc::ptr_eq(&state.slot.read(), &orig));

        // No further changes: no reload.
        assert_eq!(
            poll_pem_slot(&mut state, tokio::time::Instant::now()).await,
            PollOutcome::Unchanged
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unchanged_files_are_not_reloaded() {
        let dir = temp_dir("unchanged");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (mut state, orig) = pem_slot(&cert_a, &key_a).await;
        assert_eq!(
            poll_pem_slot(&mut state, tokio::time::Instant::now()).await,
            PollOutcome::Unchanged
        );
        assert!(Arc::ptr_eq(&state.slot.read(), &orig));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn content_change_triggers_reload() {
        let dir = temp_dir("content");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (cert_b, key_b) = gen_pair(&dir, "b", "b.test");
        let (mut state, orig) = pem_slot(&cert_a, &key_a).await;
        std::fs::copy(&cert_b, &cert_a).unwrap();
        std::fs::copy(&key_b, &key_a).unwrap();
        assert_eq!(
            poll_pem_slot(&mut state, tokio::time::Instant::now()).await,
            PollOutcome::Reloaded
        );
        assert!(!Arc::ptr_eq(&state.slot.read(), &orig));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mtime_only_change_is_not_a_reload() {
        // inverse: detection is content-based, so rewriting the SAME
        // bytes (new mtime) must NOT reload — and conversely a
        // timestamp-preserving replace (same mtime, new content) IS
        // detected, which mtime-only watching missed. The code no longer
        // reads mtimes at all; this test pins the same-content side.
        let dir = temp_dir("mtime-only");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (mut state, orig) = pem_slot(&cert_a, &key_a).await;
        let cert_bytes = std::fs::read(&cert_a).unwrap();
        let key_bytes = std::fs::read(&key_a).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&cert_a, &cert_bytes).unwrap();
        std::fs::write(&key_a, &key_bytes).unwrap();
        assert_eq!(
            poll_pem_slot(&mut state, tokio::time::Instant::now()).await,
            PollOutcome::Unchanged
        );
        assert!(Arc::ptr_eq(&state.slot.read(), &orig));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn replace_between_load_and_watcher_init_is_detected() {
        // the watcher must compare against the content of what
        // was loaded, not re-read at init — otherwise a replace in the gap
        // between build_tls_config's load and watcher init sticks
        // unnoticed (slot holds the old pair, last_ok the new content).
        let dir = temp_dir("startup-race");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (cert_b, key_b) = gen_pair(&dir, "b", "b.test");
        // Phase 1: build_tls_config loads pair A (read before load).
        let pem = PemFiles {
            cert_file: cert_a.to_string_lossy().into_owned(),
            key_file: key_a.to_string_lossy().into_owned(),
        };
        let loaded_content = read_pair(&pem).await.unwrap();
        let loaded = load_certified_key(
            &loaded_content.cert_pem,
            &loaded_content.key_pem,
            &pem.cert_file,
            &pem.key_file,
        )
        .unwrap();
        let slot = Arc::new(RwLock::new(loaded.clone()));
        let pending = PendingReload {
            zone: "*.test".into(),
            pem,
            slot: slot.clone(),
            loaded_content,
        };
        // Phase 2: files replaced with pair B before the watcher starts.
        std::fs::copy(&cert_b, &cert_a).unwrap();
        std::fs::copy(&key_b, &key_a).unwrap();
        // Phase 3: watcher init from the PendingReload, then first poll.
        let mut state = PemSlot::from_pending(pending);
        assert_eq!(
            poll_pem_slot(&mut state, tokio::time::Instant::now()).await,
            PollOutcome::Reloaded
        );
        assert!(!Arc::ptr_eq(&state.slot.read(), &loaded));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn read_timeout_backoff_skips_polls_until_retry() {
        // regression: a timed-out read may still be blocked on a
        // stalled filesystem (the fs pool cannot cancel the syscall),
        // so a slot backing off after read timeouts must NOT attempt
        // reads until the backoff expires — each attempt would park
        // another blocking thread.
        let dir = temp_dir("backoff");
        let (cert_a, key_a) = gen_pair(&dir, "a", "a.test");
        let (mut state, _orig) = pem_slot(&cert_a, &key_a).await;
        let t0 = tokio::time::Instant::now();
        // simulate three consecutive read timeouts.
        state.consecutive_timeouts = 3;
        state.retry_not_before = t0 + Duration::from_secs(120);

        // inside the backoff window: skipped, no read attempted.
        assert_eq!(
            poll_pem_slot(&mut state, t0 + Duration::from_secs(60)).await,
            PollOutcome::Skipped
        );
        // remove the files: any read attempt from now on fails loudly,
        // proving whether a read was attempted.
        std::fs::remove_file(&cert_a).unwrap();
        std::fs::remove_file(&key_a).unwrap();
        assert_eq!(
            poll_pem_slot(&mut state, t0 + Duration::from_secs(90)).await,
            PollOutcome::Skipped
        );
        // after the backoff expires the read is attempted again (and
        // fails here because the files are gone).
        match poll_pem_slot(&mut state, t0 + Duration::from_secs(180)).await {
            PollOutcome::Failed(_) => {}
            other => panic!("expected Failed after the backoff, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn timeout_backoff_anchors_to_the_read_completion_not_the_round_start() {
        // The watcher awaits slots sequentially, so a slot's read can
        // end long after the round started. The backoff must run from
        // the read's COMPLETION — anchoring it at the round start
        // would retry too early and weaken the parked-thread bound.
        let dir = temp_dir("backoff-anchor");
        let (cert, key) = gen_pair(&dir, "a", "a.test");
        let (state, _orig) = pem_slot(&cert, &key).await;
        // Pad the cert file to the read cap so the read stays in
        // flight while the clock jumps past the read deadline.
        std::fs::write(&cert, vec![b'x'; fsutil::MAX_PEM_BYTES as usize]).unwrap();
        tokio::time::pause();
        let round_start = tokio::time::Instant::now();
        let task = tokio::spawn(async move {
            let mut state = state;
            let outcome = poll_pem_slot(&mut state, round_start).await;
            (state, outcome)
        });
        // let the poll reach the read (pending on the blocking pool),
        // then jump the clock past the read deadline
        tokio::task::yield_now().await;
        tokio::time::advance(fsutil::READ_TIMEOUT + Duration::from_secs(1)).await;
        let (state, outcome) = task.await.expect("poll task joined");
        // the read timed out — the only path that increments the
        // counter and arms a backoff
        assert_eq!(state.consecutive_timeouts, 1, "outcome: {outcome:?}");
        assert!(matches!(outcome, PollOutcome::Failed(_)));
        // the backoff runs from the completion (at/after the read
        // deadline), not from the round start; the old anchoring gave
        // exactly round_start + one poll interval.
        assert!(
            state.retry_not_before >= round_start + fsutil::READ_TIMEOUT + PEM_POLL_INTERVAL,
            "retry_not_before {:?} must anchor at/after the read deadline (round_start {:?})",
            state.retry_not_before,
            round_start
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
