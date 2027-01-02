//! Audit emission helpers.
//!
//! Thin wrappers over [`crate::ipc::AuditClient`] that tolerate a missing
//! client, which only a test router has: fire-and-forget emissions become
//! no-ops and the others resolve `Ok(())`. The vauban-web program refuses to
//! start without its audit client and calls [`needs_the_audit`]: there, an
//! action that must be recorded is refused when it cannot be.

use crate::AppState;
use crate::ipc::AuditEvent;
use tracing::debug;

/// Fire-and-forget audit emission. Never blocks; drops if the queue is full
/// (the client logs the drop) or if no audit client is wired (dev/test).
pub fn emit_audit(state: &AppState, event: AuditEvent) {
    match &state.audit_client {
        Some(client) => client.emit(event),
        None => {
            debug!(event_type = ?event.event_type, "audit: no client; event not emitted (dev mode)")
        }
    }
}

/// Emit a security-critical audit event and await its durable ack.
///
/// In production (`audit_client` present) this returns `Ok(())` only after the
/// audit service has hash-chained the event to disk; an `AuditNack`/timeout is
/// an `Err`. Without a client, see [`needs_the_audit`].
pub async fn emit_audit_critical(state: &AppState, event: AuditEvent) -> Result<(), String> {
    match &state.audit_client {
        Some(client) => client.emit_critical(event).await,
        None => {
            debug!(event_type = ?event.event_type, "audit: no client; critical event not emitted (dev mode)");
            without_a_client()
        }
    }
}

static NEEDS_THE_AUDIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The program itself says so at its start; tests that need no audit do not.
/// From then on an audited action is refused when vauban-web has no audit
/// client.
pub fn needs_the_audit(needed: bool) {
    NEEDS_THE_AUDIT.store(needed, std::sync::atomic::Ordering::SeqCst);
}

/// The answer to an audited action when there is no audit client.
pub fn without_a_client() -> Result<(), String> {
    if NEEDS_THE_AUDIT.load(std::sync::atomic::Ordering::SeqCst) {
        return Err("vauban-web has no audit client".to_string());
    }
    Ok(())
}

/// Announce an action before it is done: `Ok` only when the audit confirmed
/// the line. On `Err` the caller does nothing.
///
/// A line that left without an answer in time may be written all the same:
/// the line `correction` builds follows it, so the log never keeps an
/// action that was not done.
pub async fn announce(
    state: &AppState,
    event: AuditEvent,
    correction: impl FnOnce() -> AuditEvent,
) -> Result<(), String> {
    let Some(client) = &state.audit_client else {
        debug!(event_type = ?event.event_type, "audit: no client; critical event not emitted (dev mode)");
        return without_a_client();
    };
    match client.emit_confirmed(event).await {
        Ok(()) => Ok(()),
        Err(e) => {
            if e.may_be_written() {
                let (state, line) = (state.clone(), correction());
                // On its own task: the caller has waited long enough.
                std::mem::drop(tokio::spawn(async move { correct(&state, line).await }));
            }
            Err(e.to_string())
        }
    }
}

/// Waits between two tries of a correction the audit did not confirm.
const CORRECTION_RETRIES: [std::time::Duration; 4] = [
    std::time::Duration::from_secs(5),
    std::time::Duration::from_secs(30),
    std::time::Duration::from_secs(120),
    std::time::Duration::from_secs(600),
];

/// [`correct`], without waiting for the audit: what the caller does next (the
/// end of a visit) must not wait for it.
pub fn correct_apart(state: &AppState, line: AuditEvent) {
    let state = state.clone();
    std::mem::drop(tokio::spawn(async move { correct(&state, line).await }));
}

/// Correct a line already in the log (or that may be): the action it
/// announced was not done. A correction the audit does not confirm is sent
/// again in the background, a bounded number of times.
pub async fn correct(state: &AppState, line: AuditEvent) {
    if let Some(client) = state.audit_client.clone() {
        written_at_last(client, line).await;
    }
}

/// The line of something done whatever the audit says, sent again until it is
/// written: see [`correct`].
pub async fn written_at_last(client: std::sync::Arc<crate::ipc::AuditClient>, line: AuditEvent) {
    let Err(e) = client.emit_confirmed(line.clone()).await else {
        return;
    };
    tracing::error!(error = %e, event_type = ?line.event_type, details = %line.details, "correction not confirmed by the audit");
    // Sent again even when it may be there: twice the same line does no harm,
    // and one that was refused after the wait would be missing.
    std::mem::drop(tokio::spawn(async move {
        for wait in CORRECTION_RETRIES {
            tokio::time::sleep(crate::waits::wait(wait)).await;
            if client.emit_confirmed(line.clone()).await.is_ok() {
                return;
            }
        }
        tracing::error!(event_type = ?line.event_type, details = %line.details, "correction given up: the audit refused it every time");
    }));
}
