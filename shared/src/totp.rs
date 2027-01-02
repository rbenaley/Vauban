//! TOTP configuration constants shared across Vauban services.
//!
//! Centralizes TOTP parameters so they remain consistent between
//! `vauban-vault` (server-side verification) and `vauban-web` (secret
//! generation, QR codes, fallback verification).

/// Number of digits in a TOTP code.
pub const TOTP_DIGITS: usize = 6;

/// Skew (tolerance) in number of time steps.
/// `0` means only the current 30-second window is accepted.
pub const TOTP_SKEW: u8 = 0;

/// Time step duration in seconds.
pub const TOTP_STEP: u64 = 30;

/// Whether the code is the one of the time step just before the current one.
/// `check` is a TOTP verifier without tolerance, asked about a time in
/// seconds. Such a code is refused: this only tells the user why.
pub fn is_previous_code(check: impl Fn(u64) -> bool) -> bool {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|now| now.as_secs().checked_sub(TOTP_STEP))
        .is_some_and(check)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Asked about one step ago, once; no other time.
    #[test]
    fn only_the_step_before_is_an_expired_code() {
        let now = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        };
        let before = now();
        assert!(is_previous_code(
            |at| (before..=now()).contains(&(at + TOTP_STEP))
        ));
        assert!(!is_previous_code(|_| false));
    }

    /// SEC-06 regression: TOTP skew must remain at 0 (current window only).
    /// A skew > 0 would allow expired codes to be accepted, widening
    /// the attack surface for real-time TOTP interception (phishing relay).
    #[test]
    fn test_sec06_totp_skew_must_be_zero() {
        assert_eq!(
            TOTP_SKEW, 0,
            "SEC-06: TOTP_SKEW must be 0 to reject expired codes"
        );
    }

    #[test]
    fn test_totp_digits_is_six() {
        assert_eq!(TOTP_DIGITS, 6);
    }

    #[test]
    fn test_totp_step_is_thirty_seconds() {
        assert_eq!(TOTP_STEP, 30);
    }
}
