//! Unverifiable-schema GWT: a tool whose input schema Vauban cannot check is shown,
//! flagged and never approved, by name or by "Approve all".

use axum::http::header::COOKIE;
use serial_test::serial;
use vauban_web::services::mcp_discover::{
    DiscoveredTool, ToolCatalogStatus, apply_discovered_catalog, approve_all_digest,
    catalog_from_config,
};

use super::mcp_rule_prune_e2e_test::{cookie, fixture, mcp_asset};
use crate::common::{TestApp, config_of};

const PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn found(name: &str, schema: serde_json::Value) -> DiscoveredTool {
    DiscoveredTool {
        name: name.into(),
        description: format!("{name} tool"),
        input_schema: Some(schema),
        ..Default::default()
    }
    .with_computed_fingerprint()
}

fn status_in(cfg: &serde_json::Value, tool: &str) -> Option<ToolCatalogStatus> {
    catalog_from_config(cfg)
        .into_iter()
        .find(|t| t.name == tool)
        .and_then(|t| t.status)
}

#[tokio::test]
#[serial]
async fn gwt_an_unverifiable_schema_is_flagged_and_never_approved() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "schema_odd").await;
    let mut cfg = apply_discovered_catalog(
        serde_json::json!({}),
        &[
            found(
                "odd",
                serde_json::json!({"type": "object", "unevaluatedProperties": false}),
            ),
            found("fine", serde_json::json!({"type": "object"})),
        ],
    );
    cfg["mcp_upstream_tls_spki"] = serde_json::json!(PIN);
    let asset = mcp_asset(app, f.ag_id, cfg).await;

    // Given the asset page, then the row says why and offers no Approve.
    let csrf = app.generate_csrf_token();
    let html = app
        .server
        .get(&format!("/assets/manage/{}/edit", asset.uuid))
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .await
        .text();
    assert!(html.contains("data-testid=\"mcp-tool-schema-unverifiable\""));
    assert!(html.contains(
        "Vauban cannot check its input schema, because it uses unevaluatedProperties, which Vauban does not check."
    ));
    assert!(html.contains("Approve all (1)"), "only the checkable tool");

    // When the admin approves it by name, with the fingerprint shown.
    let fp = catalog_from_config(&config_of(app, &asset).await)
        .into_iter()
        .find(|t| t.name == "odd")
        .unwrap()
        .fingerprint();
    let path = format!("/assets/manage/{}/approve-mcp-tools", asset.uuid);
    let csrf = app.generate_csrf_token();
    let r = app
        .server
        .post(&path)
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("tool_name", "odd"),
            ("shown", fp.as_str()),
        ])
        .await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303));
    assert_eq!(
        status_in(&config_of(app, &asset).await, "odd"),
        Some(ToolCatalogStatus::Pending),
        "then nothing is approved"
    );

    // When "Approve all" runs, then only the checkable tool is approved.
    let all = approve_all_digest(&config_of(app, &asset).await);
    let csrf = app.generate_csrf_token();
    app.server
        .post(&path)
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .form(&[("csrf_token", csrf.as_str()), ("shown", all.as_str())])
        .await;
    let cfg = config_of(app, &asset).await;
    assert_eq!(status_in(&cfg, "fine"), Some(ToolCatalogStatus::Approved));
    assert_eq!(status_in(&cfg, "odd"), Some(ToolCatalogStatus::Pending));
    assert_eq!(cfg["allowed_tools"], serde_json::json!(["fine"]));
}

/// Sixty tools whose schemas each carry 32 patterns: the verdicts are
/// computed once, when the catalogue is written, and kept with it; the
/// asset page reads them and renders without compiling a schema.
#[tokio::test]
#[serial]
async fn gwt_the_asset_page_reads_kept_verdicts_for_sixty_heavy_schemas() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "schema_heavy").await;
    let heavy = |i: usize| {
        let props: serde_json::Map<String, serde_json::Value> = (0..32)
            .map(|j| {
                (
                    format!("f{j}"),
                    serde_json::json!({"type": "string",
                                       "pattern": format!("^(t{i}x{j}|[a-z]{{1,64}})+$")}),
                )
            })
            .collect();
        serde_json::json!({"type": "object", "properties": props})
    };
    let mut tools: Vec<DiscoveredTool> =
        (0..60).map(|i| found(&format!("t{i}"), heavy(i))).collect();
    tools.push(found(
        "odd",
        serde_json::json!({"type": "object", "unevaluatedProperties": false}),
    ));
    let mut cfg = apply_discovered_catalog(serde_json::json!({}), &tools);
    cfg["mcp_upstream_tls_spki"] = serde_json::json!(PIN);
    let asset = mcp_asset(app, f.ag_id, cfg).await;

    // Given the stored catalogue, every schema carries its verdict.
    let stored = catalog_from_config(&config_of(app, &asset).await);
    assert!(stored.iter().all(|t| t.schema_verdict.is_some()));

    // When the page loads (several times), then it renders quickly from
    // the kept verdicts and still flags the odd tool.
    let started = std::time::Instant::now();
    for _ in 0..3 {
        let csrf = app.generate_csrf_token();
        let html = app
            .server
            .get(&format!("/assets/manage/{}/edit", asset.uuid))
            .add_header(COOKIE, cookie(&f.admin, &csrf))
            .await
            .text();
        assert!(html.contains("data-testid=\"mcp-tool-schema-unverifiable\""));
        assert!(html.contains("Approve all (60)"));
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "three loads took {:?}",
        started.elapsed()
    );
}
