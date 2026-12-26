//! Wire values of a contestation's claim changes.
//!
//! Every change of claim is audited as `McpContestationClaimChanged` with
//! `details.change` naming what happened. Audit readers and the
//! verification tooling key on these strings: a rename breaks them
//! silently, so each one is frozen here, both in the source and as the
//! audit service receives it.
use serial_test::serial;
use shared::messages::AuditEventType;
use vauban_web::services::access_contestation as svc;

use crate::common::{TestApp, fake_audit, test_db};
use crate::fixtures::{create_admin_user, unique_name};
use crate::web::mcp_contestation_claims_e2e_test::contested;

/// Every `change` value the service sends, frozen.
const FROZEN: [&str; 6] = [
    "claimed",
    "claimed_not_applied",
    "taken_over",
    "take_over_not_applied",
    "expired",
    "expired_not_applied",
];

/// The `change` literals passed to the claim-change audit helper in the
/// service source.
fn changes_in_source() -> Vec<String> {
    let src = include_str!("../../src/services/access_contestation.rs");
    let prod = src.split("#[cfg(test)]").next().unwrap();
    let mut out = Vec::new();
    let call = "audit_claim_change(";
    for (at, _) in prod.match_indices(call) {
        let rest = &prod[at + call.len()..];
        // The definition itself takes parameters, not a literal.
        if rest.trim_start().starts_with("state: &AppState") {
            continue;
        }
        let open = rest.find('"').unwrap();
        let close = rest[open + 1..].find('"').unwrap();
        out.push(rest[open + 1..open + 1 + close].to_string());
    }
    // The corrections are named in one place, from the change they undo.
    let undone = &prod[prod.find("fn undone(").unwrap()..];
    let undone = &undone[..undone.find("\n}\n").unwrap()];
    out.extend(
        undone
            .split('"')
            .filter(|s| s.ends_with("_not_applied"))
            .map(str::to_string),
    );
    out.sort();
    out.dedup();
    out
}

#[test]
fn every_claim_change_value_is_frozen() {
    let mut frozen: Vec<String> = FROZEN.iter().map(|s| s.to_string()).collect();
    frozen.sort();
    assert_eq!(changes_in_source(), frozen);
}

fn changes(log: &crate::common::AuditLog) -> Vec<String> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|(t, _)| *t == AuditEventType::McpContestationClaimChanged)
        .map(|(_, d)| {
            serde_json::from_str::<serde_json::Value>(d).unwrap()["change"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect()
}

/// As the audit service receives them: a first claim is `claimed`, a
/// take-over `taken_over`, a claim released after 24 h `expired`.
#[tokio::test]
#[serial]
async fn claim_take_over_and_expiry_send_their_frozen_change() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("wire_auth")).await;
    let reviewer = create_admin_user(&mut conn, &app.auth_service, &unique_name("wire_rev")).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("wire_adm")).await;
    let (row, _) = contested(app, &mut conn, author.user.id).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);

    svc::claim_contestation(&state, row.uuid, reviewer.user.id)
        .await
        .unwrap();
    assert_eq!(changes(&log), vec!["claimed"]);
    svc::take_over_contestation(&state, row.uuid, admin.user.id)
        .await
        .unwrap();
    assert_eq!(changes(&log), vec!["claimed", "taken_over"]);
    let later = chrono::Utc::now() + chrono::Duration::hours(svc::CLAIM_TIMEOUT_HOURS + 1);
    let released = svc::release_expired_claims(&state, later).await.unwrap();
    assert!(released.iter().any(|r| r.uuid == row.uuid));
    assert_eq!(changes(&log), vec!["claimed", "taken_over", "expired"]);
    test_db::cleanup(&mut conn).await;
}

/// What an auditor and the user read of a visit its own user ended.
#[test]
fn the_end_of_a_visit_by_its_own_user_is_frozen() {
    use vauban_web::services::access_decision as decision;
    assert_eq!(decision::REASON_OWNER_ENDED, "owner_ended");
    assert_eq!(
        decision::reason_label("owner_ended"),
        "Ended by its own user"
    );
    assert_eq!(
        svc::ENDED_BY_ITS_USER,
        "This visit was ended by its own user: there is no decision to contest"
    );
    // Only that reason, by that user: another author or cause is a decision.
    for (reason, by, own) in [
        (Some("owner_ended"), Some(1), true),
        (Some("user_terminated"), Some(1), true),
        (Some("user_terminated"), Some(2), false),
        (Some("user_terminated"), None, false),
        (Some("mandate_drift"), Some(1), false),
        (None, Some(1), false),
    ] {
        assert_eq!(
            decision::ended_by_its_user(reason, by, 1),
            own,
            "{reason:?} {by:?}"
        );
    }
}
