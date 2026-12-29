//! Shared config-validation helpers (#240): the bounds both sides'
//! startup validation relies on. Role-specific validation lives in the
//! owning crates (server/src/config.rs, client/src/config.rs).

/// #185: validate a value used as `tokio::sync::Semaphore::new` permits.
/// Tokio panics above MAX_PERMITS; centralize the bound so startup and
/// reload reject the named knob instead of crashing or crash-looping.
pub fn validate_semaphore_permits(name: &str, value: usize) -> Result<(), String> {
    let max = tokio::sync::Semaphore::MAX_PERMITS;
    if value > max {
        return Err(format!("{name} must be <= {max} (Tokio semaphore maximum)"));
    }
    Ok(())
}

/// #208: upper bound for every config-derived duration (seconds).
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
    fn semaphore_permit_boundary_is_enforced() {
        // The helper enforces Tokio's permit bound directly (through the
        // client's V knob this bound is unreachable on 64-bit — the
        // tighter u32 consumer bound binds first — so it is tested here
        // at the helper level as defense in depth).
        assert!(validate_semaphore_permits("test", tokio::sync::Semaphore::MAX_PERMITS).is_ok());
        let error = validate_semaphore_permits("test", tokio::sync::Semaphore::MAX_PERMITS + 1)
            .unwrap_err();
        assert!(error.contains("Tokio semaphore maximum"), "{error}");
    }
}
