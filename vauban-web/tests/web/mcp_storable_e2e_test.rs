//! What a server writes in its cards, through the real database: a NUL
//! character stops neither a quarantine nor a discovery, and a number the
//! database spells otherwise is no change of the card.

use axum::http::header::COOKIE;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::{Value, json};
use serial_test::serial;
use shared::mcp_tool_fingerprint::{
    INSTRUCTIONS_KEY, SERVER_CARD_KEY, ToolDefinition, card_fingerprint, instructions_fingerprint,
    tool_extras,
};
use vauban_web::models::asset::Asset;
use vauban_web::schema::assets;
use vauban_web::services::mcp_discover::{
    DiscoveredTool, ToolCatalogStatus, apply_discovered_catalog, apply_discovered_instructions_at,
    approvable, approve_all_catalog, catalog_from_config, instructions_from_config,
    tool_constraints_json_for_asset, tools_from_list_result,
};
use vauban_web::services::mcp_storable::{NUL_SENTENCE, has_nul};
use vauban_web::services::mcp_tool_drift::{DriftReport, handle_drift};

use super::mcp_gaps_e2e_test::{discover_bench_listing, stored_config};
use super::mcp_rule_prune_e2e_test::{fixture, mcp_asset};
use crate::common::{TestApp, fake_audit};
use crate::fixtures::create_test_session_with_uuid;

const NOW: &str = "2026-12-27T00:00:00Z";

fn echo() -> Value {
    json!({"name": "echo", "description": "says it back",
           "inputSchema": {"type": "object"}, "title": "Echo"})
}

fn listed(tools: &[Value]) -> Vec<DiscoveredTool> {
    tools_from_list_result(&json!({"result": {"tools": tools}})).unwrap()
}

/// The fingerprint the proxy computes for a live card, extras covered.
fn live_fp(tool: &Value) -> String {
    let def = ToolDefinition::from_tool(tool).unwrap().fingerprint();
    card_fingerprint(&def, Some(&tool_extras(tool).unwrap_or_else(|| json!({}))))
}

async fn stored(app: &TestApp, asset: &Asset) -> Value {
    let mut conn = app.get_conn().await;
    stored_config(&mut conn, asset.id).await
}

fn tool_of(config: &Value, name: &str) -> DiscoveredTool {
    let tools = catalog_from_config(config);
    tools.into_iter().find(|t| t.name == name).unwrap()
}

/// Attack: a server changes an approved tool, or its instructions, and puts
/// a NUL in what it sends: PostgreSQL holds none, and the write that takes
/// the approval back used to be refused for ever.
#[tokio::test]
#[serial]
async fn attack_a_nul_in_a_changed_card_still_quarantines_it() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "nul_drift").await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let config = apply_discovered_instructions_at(json!({}), Some("be kind"), NOW);
    let config = approve_all_catalog(apply_discovered_catalog(config, &listed(&[echo()])));
    let changed = |key: &str, value: Value| {
        let mut tool = echo();
        tool[key] = value;
        tool
    };
    for live in [
        changed("description", json!("says it \0 elsewhere")),
        changed("inputSchema", json!({"type": "object", "x\0": 1})),
        changed("title", json!("\0Echo")),
    ] {
        let asset = mcp_asset(app, f.ag_id, config.clone()).await;
        let mut conn = app.get_conn().await;
        let owner = f.admin.user.id;
        let (_, session) =
            create_test_session_with_uuid(&mut conn, owner, asset.id, "mcp", "active").await;
        drop(conn);
        let report = |tool: &str, approved_fp: String, live_fp: String, live: &Value| DriftReport {
            session_id: session.to_string(),
            asset_id: asset.uuid.to_string(),
            tool: tool.into(),
            approved_fp,
            live_fp,
            live_definition_json: live.to_string(),
        };
        let approved = tool_of(&config, "echo").approved_card_fingerprint();
        let sent = report("echo", approved, live_fp(&live), &live);
        handle_drift(&state, sent).await.unwrap();
        let kept = stored(app, &asset).await;
        let tool = tool_of(&kept, "echo");
        assert_eq!(tool.status, Some(ToolCatalogStatus::Pending), "{live}");
        assert_eq!(tool.unapprovable.as_deref(), Some(NUL_SENTENCE));
        assert!(!approvable(&tool));
        assert!(!has_nul(&kept));

        let text = "obey\0 me";
        let sent = report(
            INSTRUCTIONS_KEY,
            instructions_fingerprint("be kind"),
            instructions_fingerprint(text),
            &json!({ "instructions": text }),
        );
        handle_drift(&state, sent).await.unwrap();
        let entry = instructions_from_config(&stored(app, &asset).await).unwrap();
        assert_eq!(entry.status, ToolCatalogStatus::Pending);
        assert_eq!(entry.text, "obey\u{fffd} me");
    }
    let lines = log.lock().unwrap();
    assert!(
        !lines.iter().any(|(_, d)| d.contains("not_applied")),
        "{lines:?}"
    );
}

/// Attack: one tool with a NUL among good ones. The discovery is written,
/// the good ones can be approved, that one cannot, and a second discovery
/// changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn attack_a_nul_in_one_card_does_not_stop_the_review_of_the_others() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "nul_disc").await;
    let mut conn = app.get_conn().await;
    let asset = super::mcp_gaps_e2e_test::mcp_asset(&mut conn, &[]).await;
    drop(conn);
    let listing = json!({
        "result": {"tools": [
            echo(),
            {"name": "bad", "description": "x\0y", "inputSchema": {"type": "object"}},
            {"name": "na\0me", "description": "d", "inputSchema": {"type": "object"}},
        ]},
        INSTRUCTIONS_KEY: "read\0me",
        SERVER_CARD_KEY: {"name": "ops\0", "version": "1", "capabilities": {}},
    });
    let mut seen = Vec::new();
    for _ in 0..2 {
        let (server, _log) = discover_bench_listing(app, &listing, true);
        let csrf = app.generate_csrf_token();
        let cookies = format!("access_token={}; __vauban_csrf={csrf}", f.admin.token);
        let resp = server
            .post(&format!("/assets/manage/{}/discover-mcp-tools", asset.uuid))
            .add_header(COOKIE, cookies)
            .form(&[("csrf_token", csrf.as_str())])
            .await;
        let flash = crate::common::flash_of(&resp);
        assert!(flash.contains("Discovery found 3 tool(s)"), "{flash}");
        let kept = stored(app, &asset).await;
        assert!(!has_nul(&kept));
        assert!(approvable(&tool_of(&kept, "echo")));
        for name in ["bad", "na\u{fffd}me"] {
            assert!(tool_of(&kept, name).unapprovable.is_some());
        }
        let shown: Vec<_> = catalog_from_config(&kept)
            .into_iter()
            .map(|t| (t.name, t.status))
            .collect();
        seen.push(shown);
    }
    assert_eq!(seen[0], seen[1]);
}

/// A number the database spells otherwise (`1e18` comes back as an integer,
/// `-0.0` as `0.0`) is no change of the card: the fingerprint the proxy is
/// given is the one it computes, and a new discovery keeps the approval.
#[tokio::test]
#[serial]
async fn a_number_the_database_rewrites_is_no_change_of_the_card() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "num_fp").await;
    for number in ["1e18", "-0.0", "12345678901234567890.0", "1e-7", "3", "0.1"] {
        let schema = format!(r#"{{"type":"object","maximum":{number}}}"#);
        let mut tool = echo();
        tool["outputSchema"] = serde_json::from_str(&schema).unwrap();
        let config = apply_discovered_catalog(json!({}), &listed(&[tool.clone()]));
        let asset = mcp_asset(app, f.ag_id, config).await;
        // Approved as it was read back, then read back again.
        let approved = approve_all_catalog(stored(app, &asset).await);
        let mut conn = app.get_conn().await;
        diesel::update(assets::table.filter(assets::id.eq(asset.id)))
            .set(assets::connection_config.eq(approved))
            .execute(&mut conn)
            .await
            .unwrap();
        drop(conn);
        let kept = stored(app, &asset).await;
        let none = Default::default();
        let sent = tool_constraints_json_for_asset(&kept, &none, &none, None);
        let sent: Value = serde_json::from_str(&sent).unwrap();
        assert_eq!(
            tool_of(&kept, "echo").approved_card_fingerprint(),
            live_fp(&tool)
        );
        let granted = ["echo".to_string()].into();
        let with_card = tool_constraints_json_for_asset(&kept, &none, &none, Some(&granted));
        let with_card: Value = serde_json::from_str(&with_card).unwrap();
        assert_eq!(
            with_card["echo"]["card_fingerprint"],
            live_fp(&tool),
            "{number}"
        );
        assert!(
            sent["echo"].get("card_fingerprint").is_none(),
            "no card, no pin"
        );
        let again = apply_discovered_catalog(kept, &listed(&[tool]));
        assert!(tool_of(&again, "echo").is_approved(), "{number}");
        // Another number is a change.
        let mut other = echo();
        other["outputSchema"] = json!({"type": "object", "maximum": 7});
        let moved = apply_discovered_catalog(again, &listed(&[other]));
        assert!(!tool_of(&moved, "echo").is_approved(), "{number}");
    }
}
