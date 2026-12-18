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
