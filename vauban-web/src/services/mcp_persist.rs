//! Writes an MCP action owes once it has begun, tried again while the
//! database is away.
//!
//! An action that already told someone something (the proxy, the audit, the
//! administrator) must reach its end: the end of a visit, the cut of the
//! visits a change closes, the sanction of a drift. Every wait is bounded,
//! and none holds a database connection.

use std::future::Future;
use std::time::Duration;

/// Waits between two tries: about four minutes in all.
pub const RETRY_WAITS: [Duration; 7] = [
    Duration::from_millis(200),
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(45),
    Duration::from_secs(60),
    Duration::from_secs(120),
];

/// Run `step` until it succeeds, at most once more than there are `waits`.
/// The last error comes back.
pub async fn until_done<T, E, F, Fut>(what: &str, waits: &[Duration], mut step: F) -> Result<T, E>
where
    E: std::fmt::Display,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    for wait in waits {
        match step().await {
            Ok(done) => return Ok(done),
            Err(e) => {
                tracing::warn!(what, error = %e, retry_in_ms = wait.as_millis() as u64, "MCP write refused; tried again");
            }
        }
        tokio::time::sleep(crate::waits::wait(*wait)).await;
    }
    let last = step().await;
    if let Err(e) = &last {
        tracing::error!(what, error = %e, "MCP write given up");
    }
    last
}

/// Run `step` until it succeeds, however long that takes: for what must not
/// be left undone while vauban-web runs. It ends with the process.
pub async fn until_it_is<T, E, F, Fut>(what: &str, waits: &[Duration], mut step: F) -> T
where
    E: std::fmt::Display,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    loop {
        if let Ok(done) = until_done(what, waits, &mut step).await {
            return done;
        }
        // Never at once again, whatever `waits` holds.
        let last = waits.last().copied().unwrap_or(Duration::from_secs(1));
        tokio::time::sleep(crate::waits::wait(last)).await;
    }
}

/// Waits of [`done_or_carried_on`] while somebody waits for the answer.
const AT_ONCE: [Duration; 2] = [Duration::from_millis(200), Duration::from_secs(1)];

/// Run what an action already made owes: now, three times if need be, then in
/// the background while the database stays away. Whether it is done: when it
/// is not, whoever acted is told so.
pub async fn done_or_carried_on<F, Fut>(what: &'static str, step: F) -> bool
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), String>> + Send,
{
    if until_done(what, &AT_ONCE, &step).await.is_ok() {
        return true;
    }
    std::mem::drop(tokio::spawn(async move {
        until_done(what, &RETRY_WAITS, &step).await
    }));
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn tries(failures: usize, waits: &[Duration]) -> (Result<usize, String>, usize) {
        let n = AtomicUsize::new(0);
        let out = until_done("test", waits, || async {
            let i = n.fetch_add(1, Ordering::SeqCst);
            if i < failures {
                Err(format!("failure {i}"))
            } else {
                Ok(i)
            }
        })
        .await;
        (out, n.load(Ordering::SeqCst))
    }

    /// Done within the wait of a request, or said not to be and done later.
    #[tokio::test(start_paused = true)]
    async fn what_is_not_done_at_once_is_said_and_carried_on() {
        for (failures, at_once) in [(0, true), (2, true), (5, false)] {
            let n = std::sync::Arc::new(AtomicUsize::new(0));
            let seen = n.clone();
            let done = done_or_carried_on("test", move || {
                let n = seen.clone();
                async move {
                    match n.fetch_add(1, Ordering::SeqCst) {
                        i if i < failures => Err(format!("failure {i}")),
                        _ => Ok(()),
                    }
                }
            })
            .await;
            assert_eq!(done, at_once, "{failures}");
            tokio::time::sleep(Duration::from_secs(300)).await;
            assert_eq!(n.load(Ordering::SeqCst), failures + 1, "{failures}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_step_is_tried_until_it_passes_and_never_for_ever() {
        assert_eq!(tries(0, &RETRY_WAITS).await, (Ok(0), 1));
        assert_eq!(tries(3, &RETRY_WAITS).await, (Ok(3), 4));
        assert_eq!(
            tries(RETRY_WAITS.len(), &RETRY_WAITS).await,
            (Ok(RETRY_WAITS.len()), RETRY_WAITS.len() + 1),
            "the last try counts"
        );
        assert_eq!(
            tries(usize::MAX, &RETRY_WAITS).await,
            (
                Err(format!("failure {}", RETRY_WAITS.len())),
                RETRY_WAITS.len() + 1
            )
        );
        assert_eq!(tries(1, &[]).await, (Err("failure 0".into()), 1));
    }

    /// However long the database is away, and without spinning.
    #[tokio::test(start_paused = true)]
    async fn what_must_not_be_left_undone_is_never_given_up() {
        for (waits, failures) in [(&RETRY_WAITS[..], 40), (&[], 5)] {
            let (n, start) = (AtomicUsize::new(0), tokio::time::Instant::now());
            let done = until_it_is("test", waits, || async {
                let i = n.fetch_add(1, Ordering::SeqCst);
                if i < failures { Err("away") } else { Ok(i) }
            })
            .await;
            assert_eq!((done, n.load(Ordering::SeqCst)), (failures, failures + 1));
            assert!(start.elapsed() >= Duration::from_secs(5));
        }
    }
}
