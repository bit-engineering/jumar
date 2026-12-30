//! Shared config-validation helpers: the bounds both sides'
//! startup validation relies on. Role-specific validation lives in the
//! owning crates (server/src/config.rs, client/src/config.rs).

/// Failure classes of the config/startup/parse layer: callers can
/// match on the variant instead of matching error strings. Display
/// carries context only — the cause travels in `source` and top-level
/// print sites render the chain via `logging::error_chain`.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Semantic validation failure (the `validate_*` functions). Pure
    /// operator-facing messages — no underlying cause exists at this
    /// layer, so the variant stays a plain message.
    #[error("{0}")]
    Validation(String),
    /// Syntactic parse failure (the `parse_*` functions, TOML decoding).
    /// `source` carries the typed cause where one exists (TOML decode
    /// error, PEM parse error, ...); `None` for pure messages.
    #[error("{message}")]
    Parse {
        message: String,
        #[source]
        source: Option<crate::BoxError>,
    },
    /// The config source could not be read. `source` carries the typed
    /// cause where one reaches this layer (io error, UTF-8 error,
    /// FsError); `None` where the read fails closed upstream.
    #[error("{message}")]
    Read {
        message: String,
        #[source]
        source: Option<crate::BoxError>,
    },
}

impl ConfigError {
    /// A parse failure with a pure operator-facing message (no typed
    /// cause exists at this layer).
    pub fn parse(message: String) -> Self {
        Self::Parse {
            message,
            source: None,
        }
    }

    /// A read failure with a pure operator-facing message.
    pub fn read(message: String) -> Self {
        Self::Read {
            message,
            source: None,
        }
    }

    /// Attach the typed cause. The Display text stays context-only;
    /// top-level print sites render the chain via `error_chain`.
    pub fn caused_by(mut self, cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        match &mut self {
            Self::Parse { source, .. } | Self::Read { source, .. } => {
                *source = Some(Box::new(cause))
            }
            Self::Validation(_) => {}
        }
        self
    }
}

/// validate a value used as `tokio::sync::Semaphore::new` permits.
/// Tokio panics above MAX_PERMITS; centralize the bound so startup and
/// reload reject the named knob instead of crashing or crash-looping.
pub fn validate_semaphore_permits(name: &str, value: usize) -> Result<(), ConfigError> {
    let max = tokio::sync::Semaphore::MAX_PERMITS;
    if value > max {
        return Err(ConfigError::Validation(format!(
            "{name} must be <= {max} (Tokio semaphore maximum)"
        )));
    }
    Ok(())
}

/// shared bound check for every config-derived duration.
/// `Instant` arithmetic panics on overflow, so every duration must fit
/// MAX_CONFIG_DURATION_SECS; it must also be > 0 unless `allow_zero`
/// (an explicit opt-out like stream_idle_timeout_secs = 0). Both
/// crates' validators use this so the bounds cannot drift apart.
pub fn check_secs(name: &str, v: u64, allow_zero: bool) -> Result<(), ConfigError> {
    if v == 0 && !allow_zero {
        return Err(ConfigError::Validation(format!("{name} must be > 0")));
    }
    if v > MAX_CONFIG_DURATION_SECS {
        return Err(ConfigError::Validation(format!(
            "{name} must be <= {MAX_CONFIG_DURATION_SECS} (31 days)"
        )));
    }
    Ok(())
}

/// upper bound for every config-derived duration (seconds).
///
/// `Instant::now() + duration` (and tokio's timers, which add the
/// duration to the current instant internally) PANIC when the sum
/// overflows the representable instant range — a typo like
/// `handshake_timeout_secs = 18446744073709551615` would take down
/// connection tasks with panic logs. 31 days is far beyond any
/// legitimate timeout, idle timeout or failure-counting window, so the
/// bound rejects only misconfiguration. Validated on both the server
/// (limits.*) and the client side; `read_headers` additionally uses
/// checked_add as defense in depth.
pub const MAX_CONFIG_DURATION_SECS: u64 = 31 * 24 * 60 * 60;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_secs_bounds_are_enforced() {
        // the shared duration bound both validators rely on.
        assert!(check_secs("t", 1, false).is_ok());
        assert!(check_secs("t", MAX_CONFIG_DURATION_SECS, false).is_ok());
        assert!(check_secs("t", 0, true).is_ok(), "allow_zero opts out");
        let e = check_secs("t", 0, false).unwrap_err();
        assert_eq!(e.to_string(), "t must be > 0");
        let e = check_secs("t", MAX_CONFIG_DURATION_SECS + 1, true).unwrap_err();
        assert!(
            e.to_string().contains("must be <=") && e.to_string().contains("31 days"),
            "{e}"
        );
    }

    #[test]
    fn semaphore_permit_boundary_is_enforced() {
        // The helper enforces Tokio's permit bound directly (through the
        // client's V knob this bound is unreachable on 64-bit — the
        // tighter u32 consumer bound binds first — so it is tested here
        // at the helper level as defense in depth).
        assert!(validate_semaphore_permits("test", tokio::sync::Semaphore::MAX_PERMITS).is_ok());
        let error = validate_semaphore_permits("test", tokio::sync::Semaphore::MAX_PERMITS + 1)
            .unwrap_err();
        assert!(matches!(error, ConfigError::Validation(_)));
        assert!(
            error.to_string().contains("Tokio semaphore maximum"),
            "{error}"
        );
    }
}
