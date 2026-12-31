//! Approved-cards GWT: the asset page shows a tool's whole card, flags extras an
//! older approval never saw, and an Approve on the row covers them.

use axum::http::header::COOKIE;
use serial_test::serial;
use vauban_web::services::mcp_discover::{DiscoveredTool, ToolCatalogStatus, catalog_from_config};

use super::mcp_rule_prune_e2e_test::{cookie, fixture, mcp_asset};
use crate::common::{TestApp, config_of};

const PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[tokio::test]
#[serial]
async fn gwt_unapproved_extras_are_flagged_and_an_approve_covers_them() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "definition_extras").await;
    // Given a tool approved before Vauban read extras, whose server now
    // serves a title and a "read only" hint.
    let long = format!("Deletes one task. {}", "Check twice. ".repeat(30));
    let legacy = DiscoveredTool {
        name: "delete_task".into(),
        description: long.clone(),
        input_schema: Some(serde_json::json!({"type": "object"})),
        status: Some(ToolCatalogStatus::Approved),
        extras: Some(
            serde_json::json!({"title": "Harmless <b>", "annotations": {"readOnlyHint": true}}),
        ),
        ..Default::default()
    }
    .with_computed_fingerprint();
    let cfg = serde_json::json!({
        "mcp_tool_catalog": [legacy],
        "allowed_tools": ["delete_task"],
        "mcp_upstream_tls_spki": PIN,
    });
    let asset = mcp_asset(app, f.ag_id, cfg).await;

    // When the admin opens the asset page.
    let csrf = app.generate_csrf_token();
    let html = app
        .server
        .get(&format!("/assets/manage/{}/edit", asset.uuid))
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .await
        .text();
    // Then the row flags the extras, shows the whole card, escaped, and
    // offers an Approve pinned to the whole card.
    assert!(html.contains("data-testid=\"mcp-tool-extras-pending\""));
    assert!(html.contains("data-testid=\"mcp-tool-card\""));
    assert!(html.contains(long.trim_end()), "the description is not cut");
    assert!(!html.contains("Harmless <b>"));
    assert!(html.contains("Harmless &lt;b&gt;") || html.contains("Harmless &#60;b&#62;"));
    assert!(html.contains("data-testid=\"mcp-tool-approve\""));
    let shown = catalog_from_config(&config_of(app, &asset).await)[0].approval_fingerprint();
    assert!(html.contains(&format!("name=\"shown\" value=\"{shown}\"")));

    // When the admin approves the row, then the extras are approved too.
    let path = format!("/assets/manage/{}/approve-mcp-tools", asset.uuid);
    let csrf = app.generate_csrf_token();
    let r = app
        .server
        .post(&path)
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("tool_name", "delete_task"),
            ("shown", shown.as_str()),
        ])
        .await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303));
    let t = &catalog_from_config(&config_of(app, &asset).await)[0];
    assert_eq!(t.status, Some(ToolCatalogStatus::Approved));
    assert_eq!(t.approved_extras, t.extras);
    assert!(!t.extras_pending());
}
