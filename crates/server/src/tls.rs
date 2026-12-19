//! TLS: certificate slots, SNI-based selection, and config building.

use std::sync::{Arc, RwLock};

use jumar_common::{host_matches, normalize_hostname, validate_pattern, ServerConfig};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig as RustlsConfig;

use crate::acme;

// ---------------------------------------------------------------------------
// TLS: certificate selection by SNI
// ---------------------------------------------------------------------------

/// One swappable certificate slot: the ACME renewal task replaces the key
/// in place when a renewal succeeds.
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
                return Some(slot.key.read().unwrap().clone());
            }
        }
        // SNI present but matched no zone: serve the default (first)
        // certificate.
        self.slots.first().map(|s| s.key.read().unwrap().clone())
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
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

/// Pending renewal task: (acme config, zone, resolver slot). Spawned by main
/// only after the TLS config builds successfully, so startup retries never
/// spawn duplicate renewal tasks.
pub type PendingRenewal = (
    jumar_common::AcmeConfig,
    String,
    Arc<RwLock<Arc<CertifiedKey>>>,
);

pub async fn build_tls_config(
    config: &ServerConfig,
) -> std::io::Result<(RustlsConfig, Vec<PendingRenewal>)> {
    let mut slots = Vec::new();
    let mut pending: Vec<PendingRenewal> = Vec::new();
    for c in &config.certificates {
        validate_pattern(&c.zone).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("zone: {e}"))
        })?;
        let key: Arc<RwLock<Arc<CertifiedKey>>> = match (&c.cert_file, &c.key_file, &c.acme) {
            (Some(cf), Some(kf), None) => Arc::new(RwLock::new(load_certified_key(cf, kf)?)),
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
    Ok((tls, pending))
}
