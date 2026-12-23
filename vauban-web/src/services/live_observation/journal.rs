//! WORM journal of live observation.
//!
//! One observation is one cycle, correlated by `observation_id`:
//!
//! - `SessionObservationStarted`, written and durably acknowledged
//!   **before** the first image. No acknowledgement, no view, in every
//!   environment: unlike [`crate::services::emit_audit_critical`], a
//!   missing audit client is a refusal here (`audit_unavailable`).
//! - exactly one of `SessionObservationStopped` or
//!   `SessionObservationRevoked` when it ends, with the cause and the
//!   duration.
//!
//! A refused attempt writes `SessionObservationDenied`, without waiting
//! and at a bounded rate per operator, so that an account cannot flood
//! the journal.
//!
//! The events describe who watched what, when and why. They never carry
//! anything that was on the screen.

use std::net::IpAddr;
use std::time::Duration;

use serde_json::json;
use shared::messages::AuditEventType;
use tracing::{error, warn};
use uuid::Uuid;

use super::{EndCause, Protocol};
use crate::AppState;
use crate::ipc::AuditEvent;
use crate::ipc::audit::CRITICAL_ACK_TIMEOUT_SECS;

/// Budget of one acknowledged write, queueing included.
///
/// `AuditClient::emit_critical` bounds the wait for the acknowledgement
/// but not the wait for a place in its queue: the whole call is bounded
/// here, with the same budget plus a margin for the hand-over.
pub const AUDIT_BUDGET: Duration = Duration::from_secs(CRITICAL_ACK_TIMEOUT_SECS + 1);

/// The session being observed, as the journal describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub session: Uuid,
    pub owner: Uuid,
    pub owner_username: String,
    pub asset_name: String,
    pub asset_hostname: String,
    pub protocol: Protocol,
    /// When the session was established. For the page, not the journal.
    pub connected_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Who observes, and under which stated reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observer {
    pub observation_id: Uuid,
    pub operator: Uuid,
    pub operator_username: String,
    pub source_ip: Option<IpAddr>,
    pub reason: String,
}

fn base(
    event_type: AuditEventType,
    observer: &Observer,
    session: Uuid,
    details: String,
) -> AuditEvent {
    AuditEvent::new(event_type, details)
        .user(observer.operator.to_string())
        .session(session.to_string())
        .ip(observer.source_ip)
}

fn cycle_details(observer: &Observer, target: &Target) -> serde_json::Value {
    json!({
        "observation_id": observer.observation_id,
        "operator": observer.operator,
        "operator_username": observer.operator_username,
        "owner": target.owner,
        "owner_username": target.owner_username,
        "asset": target.asset_name,
        "hostname": target.asset_hostname,
        "protocol": target.protocol.as_str(),
        "reason": observer.reason,
    })
}

/// The event that opens a cycle.
pub fn started(observer: &Observer, target: &Target) -> AuditEvent {
    base(
        AuditEventType::SessionObservationStarted,
        observer,
        target.session,
        cycle_details(observer, target).to_string(),
    )
}

/// The event that closes a cycle: `Revoked` when a right was withdrawn
/// or could no longer be checked, `Stopped` otherwise.
pub fn ended(
    observer: &Observer,
    target: &Target,
    cause: EndCause,
    lasted: Duration,
) -> AuditEvent {
    let event_type = if cause.is_revocation() {
        AuditEventType::SessionObservationRevoked
    } else {
        AuditEventType::SessionObservationStopped
    };
    let mut details = cycle_details(observer, target);
    if let Some(map) = details.as_object_mut() {
        map.insert("cause".to_owned(), json!(cause.as_str()));
        map.insert(
            "duration_ms".to_owned(),
            json!(u64::try_from(lasted.as_millis()).unwrap_or(u64::MAX)),
        );
    }
    base(event_type, observer, target.session, details.to_string())
}

/// A refused attempt. The target is described only when the refusal
/// happened after it was read.
pub fn denied(
    observer: &Observer,
    session: Uuid,
    target: Option<&Target>,
    cause: EndCause,
) -> AuditEvent {
    let mut details = match target {
        Some(target) => cycle_details(observer, target),
        None => json!({
            "observation_id": observer.observation_id,
            "operator": observer.operator,
            "operator_username": observer.operator_username,
            "reason": observer.reason,
        }),
    };
    if let Some(map) = details.as_object_mut() {
        map.insert("cause".to_owned(), json!(cause.as_str()));
    }
    base(
        AuditEventType::SessionObservationDenied,
        observer,
        session,
        details.to_string(),
    )
}

/// Write the opening event and wait until it is durable.
///
/// `Err` is the cause to give the operator; nothing may be shown.
pub async fn write_started(state: &AppState, event: AuditEvent) -> Result<(), EndCause> {
    let Some(client) = state.audit_client.as_ref() else {
        warn!("live observation refused: no audit client (run under the supervisor)");
        return Err(EndCause::AuditUnavailable);
    };
    match tokio::time::timeout(AUDIT_BUDGET, client.emit_critical(event)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) if e.contains("NACK") => {
            warn!(error = %e, "live observation refused: audit service refused the event");
            Err(EndCause::AuditRefused)
        }
        Ok(Err(e)) => {
            warn!(error = %e, "live observation refused: audit service did not acknowledge");
            Err(EndCause::AuditUnavailable)
        }
        Err(_) => {
            warn!("live observation refused: audit write timed out");
            Err(EndCause::AuditUnavailable)
        }
    }
}

/// Write the closing event. The view is already cut when this runs: a
/// failure cannot be undone, only reported.
pub async fn write_ended(state: &AppState, event: AuditEvent, observation_id: Uuid) {
    let Some(client) = state.audit_client.as_ref() else {
        error!(%observation_id, "live observation ended without an audit client; end event LOST");
        return;
    };
    match tokio::time::timeout(AUDIT_BUDGET, client.emit_critical(event)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            error!(%observation_id, error = %e, "live observation end event NOT durable");
        }
        Err(_) => {
            error!(%observation_id, "live observation end event NOT durable: audit write timed out");
        }
    }
}

/// Close a cycle whose opening event may or may not be in the journal.
///
/// The write of the opening event was not acknowledged in time, so the
/// view is refused. The journal may still have written it: without a
/// closing event it would show a view that never ends. Written in the
/// background: the operator is not kept waiting for a journal that
/// just failed to answer.
pub fn close_uncertain_start(state: &AppState, event: AuditEvent, observation_id: Uuid) {
    let state = state.clone();
    tokio::spawn(async move {
        write_ended(&state, event, observation_id).await;
    });
}

/// Write a refusal, unless this operator already had one written
/// about this session within the rate window.
pub fn write_denied(state: &AppState, operator: Uuid, session: Uuid, event: AuditEvent) {
    if state.live_observation.allow_denied_audit(operator, session) {
        crate::services::emit_audit(state, event);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn observer() -> Observer {
        Observer {
            observation_id: Uuid::new_v4(),
            operator: Uuid::new_v4(),
            operator_username: "alice".to_owned(),
            source_ip: Some("192.0.2.7".parse().unwrap()),
            reason: "Incident INC-4821: \"odd\" \\ activity".to_owned(),
        }
    }

    fn target() -> Target {
        Target {
            session: Uuid::new_v4(),
            owner: Uuid::new_v4(),
            owner_username: "bob".to_owned(),
            asset_name: "db-01".to_owned(),
            asset_hostname: "db-01.example.org".to_owned(),
            protocol: Protocol::Rdp,
            connected_at: None,
        }
    }

    fn details(event: &AuditEvent) -> serde_json::Value {
        serde_json::from_str(&event.details).unwrap()
    }

    #[test]
    fn started_event_identifies_the_whole_cycle() {
        let (observer, target) = (observer(), target());
        let event = started(&observer, &target);

        assert_eq!(event.event_type, AuditEventType::SessionObservationStarted);
        assert_eq!(
            event.user_id.as_deref(),
            Some(observer.operator.to_string().as_str())
        );
        assert_eq!(
            event.session_id.as_deref(),
            Some(target.session.to_string().as_str())
        );
        assert_eq!(event.source_ip, observer.source_ip);

        let d = details(&event);
        assert_eq!(d["observation_id"], json!(observer.observation_id));
        assert_eq!(d["operator_username"], "alice");
        assert_eq!(d["owner"], json!(target.owner));
        assert_eq!(d["owner_username"], "bob");
        assert_eq!(d["asset"], "db-01");
        assert_eq!(d["hostname"], "db-01.example.org");
        assert_eq!(d["protocol"], "rdp");
        // The reason survives quoting untouched.
        assert_eq!(d["reason"], observer.reason);
    }

    #[test]
    fn end_event_is_revoked_exactly_for_revocation_causes() {
        let (observer, target) = (observer(), target());
        for cause in EndCause::ALL {
            let event = ended(&observer, &target, cause, Duration::from_millis(1500));
            let expected = if cause.is_revocation() {
                AuditEventType::SessionObservationRevoked
            } else {
                AuditEventType::SessionObservationStopped
            };
            assert_eq!(event.event_type, expected, "{cause:?}");
            let d = details(&event);
            assert_eq!(d["cause"], cause.as_str());
            assert_eq!(d["duration_ms"], 1500);
            assert_eq!(d["observation_id"], json!(observer.observation_id));
        }
    }

    #[test]
    fn denied_event_carries_the_cause_with_or_without_a_target() {
        let (observer, target) = (observer(), target());

        let early = denied(&observer, target.session, None, EndCause::TicketInvalid);
        assert_eq!(early.event_type, AuditEventType::SessionObservationDenied);
        let d = details(&early);
        assert_eq!(d["cause"], "ticket_invalid");
        assert!(d.get("owner").is_none());

        let late = denied(
            &observer,
            target.session,
            Some(&target),
            EndCause::OwnerAbsent,
        );
        let d = details(&late);
        assert_eq!(d["cause"], "owner_absent");
        assert_eq!(d["owner_username"], "bob");
    }

    #[test]
    fn audit_budget_covers_the_acknowledgement_wait() {
        assert!(AUDIT_BUDGET > Duration::from_secs(CRITICAL_ACK_TIMEOUT_SECS));
    }
}
