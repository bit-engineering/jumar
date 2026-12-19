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

use crate::acme;

// ---------------------------------------------------------------------------
// TLS: certificate selection by SNI
// ---------------------------------------------------------------------------

/// One swappable certificate slot: the ACME renewal task or the PEM file
/// watcher (#55) replaces the key in place when a fresh certificate arrives.
#[derive(Debug)]
struct CertSlot {
    zone: String,
    key: Arc<RwLock<Arc<CertifiedKey>>>,
}

#[derive(Debug)]
struct SniResolver {
    /// Certificate slots; first entry is the default.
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
        // SNI present but matched no zone: serve the default (first)
        // certificate.
        self.slots.first().map(|s| s.key.read().clone())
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

/// Pending renewal task: (acme config, zone, resolver slot). Spawned by main
/// only after the TLS config builds successfully, so startup retries never
/// spawn duplicate renewal tasks.
pub type PendingRenewal = (
    jumar_common::AcmeConfig,
    String,
    Arc<RwLock<Arc<CertifiedKey>>>,
);

/// One PEM-sourced certificate slot to watch for file changes (#55).
pub struct PendingReload {
    pub zone: String,
    pub cert_file: String,
    pub key_file: String,
    pub slot: Arc<RwLock<Arc<CertifiedKey>>>,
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
pub fn spawn_pem_watcher(pending: Vec<PendingReload>) -> Option<tokio::task::JoinHandle<()>> {
    if pending.is_empty() {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut states: Vec<PemSlot> = pending
            .into_iter()
            .map(|p| {
                let last_ok = (mtime(&p.cert_file), mtime(&p.key_file));
                PemSlot {
                    zone: p.zone,
                    cert_file: p.cert_file,
                    key_file: p.key_file,
                    slot: p.slot,
                    last_ok,
                }
            })
            .collect();
        loop {
            tokio::time::sleep(PEM_POLL_INTERVAL).await;
            for state in &mut states {
                poll_pem_slot(state);
            }
        }
    }))
}

pub async fn build_tls_config(
    config: &ServerConfig,
) -> std::io::Result<(RustlsConfig, Vec<PendingRenewal>, Vec<PendingReload>)> {
    let mut slots = Vec::new();
    let mut pending: Vec<PendingRenewal> = Vec::new();
    let mut reloads: Vec<PendingReload> = Vec::new();
    for c in &config.certificates {
        validate_pattern(&c.zone).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("zone: {e}"))
        })?;
        let key: Arc<RwLock<Arc<CertifiedKey>>> = match (&c.cert_file, &c.key_file, &c.acme) {
            (Some(cf), Some(kf), None) => {
                let slot = Arc::new(RwLock::new(load_certified_key(cf, kf)?));
                reloads.push(PendingReload {
                    zone: c.zone.clone(),
                    cert_file: cf.clone(),
                    key_file: kf.clone(),
                    slot: slot.clone(),
                });
                slot
            }
            (None, None, Some(acme_cfg)) => {
                let (certs, key) = acme::load_or_issue(acme_cfg, &c.zone).await?;
                let ck = acme::certified_key(certs, key)?;
                let slot = Arc::new(RwLock::new(ck));
                pending.push((acme_cfg.clone(), c.zone.clone(), slot.clone()));
                slot
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "certificate {}: set exactly one of cert_file/key_file or acme",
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
    let mut tls = RustlsConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniResolver::new(slots)));
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((tls, pending, reloads))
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
        let loaded = load_certified_key(&cert_file, &key_file).unwrap();
        let slot = Arc::new(RwLock::new(loaded.clone()));
        let state = PemSlot {
            zone: "*.test".into(),
            last_ok: (mtime(&cert_file), mtime(&key_file)),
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
}
