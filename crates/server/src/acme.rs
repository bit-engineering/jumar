//! ACME DNS-01 certificate issuance, caching, and renewal.
//!
//! DNS-01 is provider-agnostic: a configurable hook command publishes the
//! TXT record (JUMAR_ACME_FQDN / JUMAR_ACME_VALUE environment variables),
//! e.g. wrapping a DNS provider CLI.

use jumar_common::logging::{info, warn};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use instant_acme::{
    Account, AccountCredentials, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus,
    RetryPolicy,
};
use jumar_common::AcmeConfig;
use parking_lot::RwLock;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

const DNS_HOOK_TIMEOUT: Duration = Duration::from_secs(60);
/// Renew at the later of: 30 days before expiry, or after 2/3 of the lifetime.
const MAX_RENEW_BEFORE_EXPIRY: Duration = Duration::from_secs(30 * 24 * 3600);

/// Write a cache file atomically (tmp + rename) so a crash can never leave
/// a half-written cert/key pair; private files (keys, account) get 0600.
#[cfg(unix)]
fn write_cache_file(path: &Path, data: &[u8], private: bool) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    if private {
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    std::io::Write::write_all(&mut f, data)?;
    drop(f);
    std::fs::rename(&tmp, path)
}

#[cfg(not(unix))]
fn write_cache_file(path: &Path, data: &[u8], _private: bool) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

fn cache_paths(cache_dir: &str, zone: &str) -> (PathBuf, PathBuf, PathBuf) {
    let dir = Path::new(cache_dir);
    let safe = zone.replace('*', "wildcard");
    (
        dir.join(format!("{safe}.crt.pem")),
        dir.join(format!("{safe}.key.pem")),
        dir.join("account.json"),
    )
}

fn time_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// (not_before, not_after) of the certificate in seconds since epoch.
fn cert_validity(cert: &CertificateDer<'_>) -> Option<(i64, i64)> {
    let parsed = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
    let v = parsed.1.validity();
    Some((v.not_before.timestamp(), v.not_after.timestamp()))
}

/// How long to wait before the next renewal of this certificate.
fn renewal_delay(cert: &CertificateDer<'_>) -> Duration {
    match cert_validity(cert) {
        Some((not_before, not_after)) => {
            Duration::from_secs(renewal_delay_secs(not_before, not_after, time_now()))
        }
        None => Duration::from_secs(3600),
    }
}

/// Renewal threshold in seconds: the smaller of 30 days and a third of
/// the certificate's lifetime.
fn renew_threshold_secs(lifetime_secs: u64) -> u64 {
    MAX_RENEW_BEFORE_EXPIRY.as_secs().min(lifetime_secs / 3)
}

/// Verdict for a certificate with the given validity window, evaluated at
/// `now` (all seconds since epoch). Pure: no clock, no filesystem.
#[derive(Debug, PartialEq, Eq)]
enum CertStatus {
    /// Valid beyond the renewal threshold: load and serve.
    Valid,
    /// Still valid but inside the renewal window: reissue.
    Renew,
    /// Expired: reissue.
    Expired,
}

/// Decide what to do with a certificate. Compares in i64 throughout: an
/// already-expired certificate has a negative remaining lifetime, which
/// must NOT wrap around to a huge u64 and count as "still valid" (#15).
fn cert_status(not_before: i64, not_after: i64, now: i64) -> CertStatus {
    let lifetime = (not_after - not_before).max(1) as u64;
    let remaining = not_after - now;
    if remaining <= 0 {
        CertStatus::Expired
    } else if remaining <= renew_threshold_secs(lifetime) as i64 {
        CertStatus::Renew
    } else {
        CertStatus::Valid
    }
}

/// Seconds to wait before the next renewal of a certificate with this
/// validity window, evaluated at `now`. At least 60s so a failed renewal
/// retries at most once a minute.
fn renewal_delay_secs(not_before: i64, not_after: i64, now: i64) -> u64 {
    let lifetime = (not_after - not_before).max(1) as u64;
    let left = (not_after - now).max(0) as u64;
    let wait = left - renew_threshold_secs(lifetime).min(left);
    wait.max(60)
}

/// Load a cached certificate if it is still valid long enough; otherwise
/// issue a new one via ACME DNS-01 and cache it.
pub async fn load_or_issue(
    cfg: &AcmeConfig,
    zone: &str,
) -> std::io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let (crt_path, key_path, acct_path) = cache_paths(&cfg.cache_dir, zone);
    if let Ok((certs, key)) = load_cached(&crt_path, &key_path) {
        if let Some((not_before, not_after)) = certs.first().and_then(cert_validity) {
            if cert_status(not_before, not_after, time_now()) == CertStatus::Valid {
                return Ok((certs, key));
            }
        }
    }
    issue(cfg, zone, &crt_path, &key_path, &acct_path).await
}

fn load_cached(
    crt_path: &Path,
    key_path: &Path,
) -> std::io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(crt_path)
        .map_err(std::io::Error::other)?
        .collect::<Result<_, _>>()
        .map_err(std::io::Error::other)?;
    let key = PrivateKeyDer::from_pem_file(key_path).map_err(std::io::Error::other)?;
    if certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "cached cert file empty",
        ));
    }
    Ok((certs, key))
}

fn make_builder(cfg: &AcmeConfig) -> std::io::Result<instant_acme::AccountBuilder> {
    match &cfg.ca_root_cert {
        Some(p) => Account::builder_with_root(p),
        None => Account::builder(),
    }
    .map_err(std::io::Error::other)
}

async fn account(cfg: &AcmeConfig, acct_path: &Path) -> std::io::Result<Account> {
    // Reuse a cached ACME account if present.
    if let Ok(raw) = std::fs::read_to_string(acct_path) {
        if let Ok(creds) = serde_json::from_str::<AccountCredentials>(&raw) {
            if let Ok(account) = make_builder(cfg)?.from_credentials(creds).await {
                return Ok(account);
            }
        }
    }

    let contact = format!("mailto:{}", cfg.email);
    let (account, creds) = make_builder(cfg)?
        .create(
            &NewAccount {
                contact: &[contact.as_str()],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            cfg.directory_url.clone(),
            None,
        )
        .await
        .map_err(std::io::Error::other)?;
    if let Some(dir) = acct_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    write_cache_file(
        acct_path,
        serde_json::to_string(&creds)
            .map_err(std::io::Error::other)?
            .as_bytes(),
        true,
    )?;
    Ok(account)
}

/// Run the DNS-01 hook: publish TXT `fqdn = value`.
async fn run_dns_hook(cfg: &AcmeConfig, fqdn: &str, value: &str) -> std::io::Result<()> {
    let out = tokio::time::timeout(
        DNS_HOOK_TIMEOUT,
        tokio::process::Command::new(&cfg.dns_command)
            .env("JUMAR_ACME_FQDN", fqdn)
            .env("JUMAR_ACME_VALUE", value)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "dns hook timed out"))?
    .map_err(std::io::Error::other)?;
    if !out.status.success() {
        return Err(std::io::Error::other(format!(
            "dns hook {} failed: {}",
            cfg.dns_command,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

async fn issue(
    cfg: &AcmeConfig,
    zone: &str,
    crt_path: &Path,
    key_path: &Path,
    acct_path: &Path,
) -> std::io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    info!("acme: requesting certificate for {zone}");
    let account = account(cfg, acct_path).await?;

    let mut order = account
        .new_order(&NewOrder::new(&[Identifier::Dns(zone.to_string())]))
        .await
        .map_err(std::io::Error::other)?;

    let mut authzs = order.authorizations();
    while let Some(authz) = authzs.next().await {
        let mut authz = authz.map_err(std::io::Error::other)?;
        let fqdn = match authz.identifier().identifier {
            Identifier::Dns(d) => format!("_acme-challenge.{d}"),
            other => {
                return Err(std::io::Error::other(format!(
                    "unexpected identifier {other:?}"
                )))
            }
        };
        let mut ch = authz.challenge(ChallengeType::Dns01).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "no dns-01 challenge offered",
            )
        })?;
        let key_auth = ch.key_authorization();
        run_dns_hook(cfg, &fqdn, &key_auth.dns_value()).await?;
        ch.set_ready().await.map_err(std::io::Error::other)?;
    }

    let policy = RetryPolicy::new().timeout(Duration::from_secs(120));
    match order
        .poll_ready(&policy)
        .await
        .map_err(std::io::Error::other)?
    {
        OrderStatus::Ready => {}
        s => return Err(std::io::Error::other(format!("order not ready: {s:?}"))),
    }

    // CSR with the wildcard zone as SAN.
    let mut params =
        rcgen::CertificateParams::new(vec![zone.to_string()]).map_err(std::io::Error::other)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key_pair = rcgen::KeyPair::generate().map_err(std::io::Error::other)?;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(std::io::Error::other)?;
    order
        .finalize_csr(csr.der().as_ref())
        .await
        .map_err(std::io::Error::other)?;
    let pem = order
        .poll_certificate(&policy)
        .await
        .map_err(std::io::Error::other)?;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(std::io::Error::other)?;
    if certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ACME returned empty chain",
        ));
    }
    let key = PrivateKeyDer::try_from(key_pair.serialize_der()).map_err(std::io::Error::other)?;

    if let Some(dir) = crt_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    write_cache_file(crt_path, pem.as_bytes(), false)?;
    write_cache_file(key_path, key_pair.serialize_pem().as_bytes(), true)?;

    info!("acme: certificate for {zone} issued and cached");
    Ok((certs, key))
}

/// Build a `CertifiedKey` from cert chain + private key.
pub fn certified_key(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> std::io::Result<Arc<rustls::sign::CertifiedKey>> {
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unsupported key: {e}"),
        )
    })?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(
        certs,
        signing_key,
    )))
}

/// Background task: keep the certificate for `zone` fresh, swapping it
/// into the live resolver slot whenever a renewal succeeds.
pub fn spawn_renewal(
    cfg: AcmeConfig,
    zone: String,
    slot: Arc<RwLock<Arc<rustls::sign::CertifiedKey>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Exponential backoff on failure (60s → 1h) so a broken DNS hook or
        // CA outage doesn't hammer the CA's failed-validation rate limit.
        let mut fail_backoff = Duration::from_secs(60);
        loop {
            match load_or_issue(&cfg, &zone).await {
                Ok((certs, key)) => match certified_key(certs.clone(), key) {
                    Ok(ck) => {
                        *slot.write() = ck;
                        fail_backoff = Duration::from_secs(60);
                        let delay = certs
                            .first()
                            .map(renewal_delay)
                            .unwrap_or(Duration::from_secs(3600));
                        info!("acme: {zone} loaded, next renewal in {delay:?}");
                        tokio::time::sleep(delay).await;
                    }
                    Err(e) => {
                        warn!("acme: cannot install renewed cert for {zone}: {e}; retrying in {fail_backoff:?}");
                        tokio::time::sleep(fail_backoff).await;
                        fail_backoff = (fail_backoff * 2).min(Duration::from_secs(3600));
                    }
                },
                Err(e) => {
                    warn!("acme: issuance/renewal of {zone} failed: {e}; retrying in {fail_backoff:?}");
                    tokio::time::sleep(fail_backoff).await;
                    fail_backoff = (fail_backoff * 2).min(Duration::from_secs(3600));
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 3600;

    #[test]
    fn expired_cert_is_expired() {
        // #15: negative remaining lifetime must not wrap via `as u64`.
        assert_eq!(cert_status(1_000, 2_000, 3_000), CertStatus::Expired);
        // Exactly at not_after is already expired.
        assert_eq!(cert_status(1_000, 2_000, 2_000), CertStatus::Expired);
    }

    #[test]
    fn cert_inside_renewal_window_is_renew() {
        // 1000s lifetime -> threshold is a third of it (333s).
        assert_eq!(cert_status(1_000, 2_000, 1_800), CertStatus::Renew);
        // Exactly at the threshold still counts as inside the window.
        assert_eq!(cert_status(1_000, 2_000, 1_667), CertStatus::Renew);
    }

    #[test]
    fn cert_beyond_threshold_is_valid() {
        assert_eq!(cert_status(1_000, 2_000, 1_000), CertStatus::Valid);
        // 90-day cert: threshold is 30 days.
        let (nb, na) = (1_000_000, 1_000_000 + 90 * DAY);
        assert_eq!(cert_status(nb, na, na - 31 * DAY), CertStatus::Valid);
        assert_eq!(cert_status(nb, na, na - 30 * DAY), CertStatus::Renew);
        // 2-day cert (like the e2e test certs): threshold is a third (16h).
        let (nb, na) = (1_000_000, 1_000_000 + 2 * DAY);
        assert_eq!(cert_status(nb, na, nb), CertStatus::Valid);
        assert_eq!(cert_status(nb, na, na - 17 * 3600), CertStatus::Valid);
        assert_eq!(cert_status(nb, na, na - 15 * 3600), CertStatus::Renew);
    }

    #[test]
    fn renewal_delay_waits_until_the_threshold() {
        // 90-day cert, fresh: wait 60 days (until 30 days before expiry).
        let (nb, na) = (1_000_000, 1_000_000 + 90 * DAY);
        assert_eq!(renewal_delay_secs(nb, na, nb), (60 * DAY) as u64);
        // Inside the window and expired: recheck every 60s.
        assert_eq!(renewal_delay_secs(nb, na, na - 10 * DAY), 60);
        assert_eq!(renewal_delay_secs(nb, na, na + 1000), 60);
        // 2-day cert, fresh: wait 32h (until 16h before expiry).
        let (nb, na) = (1_000_000, 1_000_000 + 2 * DAY);
        assert_eq!(renewal_delay_secs(nb, na, nb), 32 * 3600);
    }
}
