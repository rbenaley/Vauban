//! Helpers shared by the proxy's tests: wait for a condition, never for a
//! fixed time (a fixed pause is either too short on a loaded machine or
//! too long everywhere else).

use std::time::Duration;

/// Longest a test waits for a condition before failing.
pub(crate) const WAIT_LIMIT: Duration = Duration::from_secs(5);

/// Wait until `ready` holds; fail naming `what` past [`WAIT_LIMIT`].
pub(crate) async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    wait_for(what, || ready().then_some(())).await;
}

/// Wait until `probe` returns a value; fail naming `what` past
/// [`WAIT_LIMIT`].
pub(crate) async fn wait_for<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    loop {
        if let Some(v) = probe() {
            return v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn waits_until_the_condition_then_returns_its_value() {
        let mut n = 0;
        let got = wait_for("three probes", || {
            n += 1;
            (n >= 3).then_some(n)
        })
        .await;
        assert_eq!(got, 3);
        wait_until("already true", || true).await;
    }

    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "timed out waiting for never")]
    async fn fails_naming_what_never_came() {
        wait_until("never", || false).await;
    }
}
