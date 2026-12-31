//! An administrator's MCP action on an asset's tools is audited before it
//! is written (MCP Arch §13, "Admin MCP actions audited first").
//!
//! Approve, Approve all, Disapprove and turning identity forwarding on or
//! off send a critical audit event and write only once the audit service
//! confirmed it: refused, the asset is left as it was and the
//! administrator is told. Approve all records the names it approves
//! (bounded). A stale approval or a Disapprove with nothing to take away
//! is refused before the audit. A write that loses its row after the
//! audit is corrected with an `_not_applied` line. (Discover: see
//! `mcp_gaps_e2e_test`.)
use axum::http::header::COOKIE;
use axum_test::TestServer;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serial_test::serial;
use shared::messages::AuditEventType;
use vauban_web::handlers::web::{
    APPROVAL_STALE_MESSAGE, AUDIT_REFUSED_MESSAGE, DISAPPROVE_NOTHING_MESSAGE,
};
use vauban_web::models::asset::Asset;
use vauban_web::schema::assets;
use vauban_web::services::mcp_discover::{
    AUDIT_APPROVED_NAMES_MAX, ToolCatalogStatus, approve_all_digest, catalog_from_config,
};

use super::mcp_rule_prune_e2e_test::{Fixture, catalogue, cookie, fixture, mcp_asset};
use crate::common::{AuditLog, TestApp, build_test_router, fake_audit, flash_of, test_db};
use crate::fixtures::unique_name;

/// Web whose audit service confirms (`accept`) or refuses every event.
fn bench(app: &TestApp, accept: bool) -> (TestServer, AuditLog) {
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, accept);
    (TestServer::new(build_test_router(state)).unwrap(), log)
}

async fn post(
    server: &TestServer,
    app: &TestApp,
    f: &Fixture,
    path: &str,
    extra: &[(&str, &str)],
) -> String {
    let csrf = app.generate_csrf_token();
    let mut form: Vec<(&str, &str)> = vec![("csrf_token", csrf.as_str())];
    form.extend_from_slice(extra);
    let r = server
        .post(path)
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .form(&form)
        .await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303));
    flash_of(&r)
}

async fn config_of(app: &TestApp, asset: &Asset) -> serde_json::Value {
    let mut conn = app.get_conn().await;
    assets::table
        .filter(assets::id.eq(asset.id))
        .select(assets::connection_config)
        .first(&mut conn)
        .await
        .unwrap()
}

fn status_of(cfg: &serde_json::Value, tool: &str) -> Option<ToolCatalogStatus> {
    catalog_from_config(cfg)
        .into_iter()
        .find(|t| t.name == tool)
        .unwrap()
        .status
}

/// The MCP lines the audit service was asked for (the generic asset
/// lines, fire-and-forget, are left out).
fn events(log: &AuditLog) -> Vec<serde_json::Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|(kind, _)| *kind == AuditEventType::AssetUpdated)
        .map(|(_, details)| serde_json::from_str::<serde_json::Value>(details).unwrap())
        .filter(|d| d["action"].as_str().is_some_and(|a| a.starts_with("mcp_")))
        .collect()
}

fn fingerprint(cfg: &serde_json::Value, tool: &str) -> String {
    catalog_from_config(cfg)
        .into_iter()
        .find(|t| t.name == tool)
        .unwrap()
        .approval_fingerprint()
}

/// Approve one tool: refused by the audit, nothing is approved; confirmed,
/// the tool is approved and the event names it.
#[tokio::test]
#[serial]
async fn an_approval_the_audit_refuses_approves_nothing() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_one").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read", "write"], false)).await;
    let path = format!("/assets/manage/{}/approve-mcp-tools", asset.uuid);
    let fp = fingerprint(&asset.connection_config, "read");
    let form = [("tool_name", "read"), ("shown", fp.as_str())];

    let (refusing, refused) = bench(app, false);
    let flash = post(&refusing, app, &f, &path, &form).await;
    assert!(flash.contains(AUDIT_REFUSED_MESSAGE), "{flash}");
    assert_eq!(
        status_of(&config_of(app, &asset).await, "read"),
        Some(ToolCatalogStatus::Pending)
    );
    let asked = events(&refused);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0]["action"], "mcp_approve_tools");
    assert_eq!(asked[0]["tool"], "read");

    let (confirming, confirmed) = bench(app, true);
    post(&confirming, app, &f, &path, &form).await;
    let cfg = config_of(app, &asset).await;
    assert_eq!(status_of(&cfg, "read"), Some(ToolCatalogStatus::Approved));
    assert_eq!(status_of(&cfg, "write"), Some(ToolCatalogStatus::Pending));
    assert_eq!(events(&confirmed).len(), 1);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Approve all: refused by the audit, nothing is approved; confirmed,
/// every pending tool is approved and the event lists their names.
#[tokio::test]
#[serial]
async fn approve_all_is_audited_first_with_the_names_it_approves() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_all").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["alpha", "beta"], false)).await;
    let path = format!("/assets/manage/{}/approve-mcp-tools", asset.uuid);
    let shown = approve_all_digest(&asset.connection_config);

    let (refusing, refused) = bench(app, false);
    let flash = post(&refusing, app, &f, &path, &[("shown", &shown)]).await;
    assert!(flash.contains(AUDIT_REFUSED_MESSAGE), "{flash}");
    let cfg = config_of(app, &asset).await;
    assert_eq!(status_of(&cfg, "alpha"), Some(ToolCatalogStatus::Pending));
    assert_eq!(status_of(&cfg, "beta"), Some(ToolCatalogStatus::Pending));
    assert_eq!(events(&refused).len(), 1);

    let (confirming, confirmed) = bench(app, true);
    post(&confirming, app, &f, &path, &[("shown", &shown)]).await;
    let cfg = config_of(app, &asset).await;
    assert_eq!(status_of(&cfg, "alpha"), Some(ToolCatalogStatus::Approved));
    assert_eq!(status_of(&cfg, "beta"), Some(ToolCatalogStatus::Approved));
    let said = events(&confirmed);
    assert_eq!(said.len(), 1);
    assert_eq!(said[0]["action"], "mcp_approve_tools");
    assert_eq!(said[0]["tool"], "*");
    assert_eq!(said[0]["tools"], serde_json::json!(["alpha", "beta"]));
    assert_eq!(said[0]["tool_count"], 2);
    assert_eq!(said[0]["truncated"], false);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Approve all over more tools than the line lists: every tool is
/// approved, the line lists the bound and counts them all.
#[tokio::test]
#[serial]
async fn approve_all_of_many_tools_lists_a_bounded_set_and_the_exact_count() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_many").await;
    let names: Vec<String> = (0..AUDIT_APPROVED_NAMES_MAX + 3)
        .map(|i| format!("t{i:03}"))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let asset = mcp_asset(app, f.ag_id, catalogue(&refs, false)).await;
    let shown = approve_all_digest(&asset.connection_config);
    let (server, log) = bench(app, true);
    post(
        &server,
        app,
        &f,
        &format!("/assets/manage/{}/approve-mcp-tools", asset.uuid),
        &[("shown", &shown)],
    )
    .await;
    let cfg = config_of(app, &asset).await;
    assert!(
        refs.iter()
            .all(|t| status_of(&cfg, t) == Some(ToolCatalogStatus::Approved))
    );
    let said = events(&log);
    assert_eq!(said.len(), 1);
    assert_eq!(
        said[0]["tools"].as_array().unwrap().len(),
        AUDIT_APPROVED_NAMES_MAX
    );
    assert_eq!(said[0]["tool_count"], AUDIT_APPROVED_NAMES_MAX + 3);
    assert_eq!(said[0]["truncated"], true);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// An approval that no longer matches the catalogue is refused before
/// the audit: nothing is recorded, nothing is written.
#[tokio::test]
#[serial]
async fn attack_a_stale_approval_is_refused_before_the_audit() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_stale").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], false)).await;
    let (server, log) = bench(app, true);
    let flash = post(
        &server,
        app,
        &f,
        &format!("/assets/manage/{}/approve-mcp-tools", asset.uuid),
        &[("tool_name", "read"), ("shown", "not-what-was-shown")],
    )
    .await;
    assert!(flash.contains(APPROVAL_STALE_MESSAGE), "{flash}");
    assert!(events(&log).is_empty());
    assert_eq!(
        status_of(&config_of(app, &asset).await, "read"),
        Some(ToolCatalogStatus::Pending)
    );
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Disapprove: refused by the audit, the tool stays approved; confirmed,
/// it is refused. A tool that cannot be disapproved records nothing.
#[tokio::test]
#[serial]
async fn a_disapproval_the_audit_refuses_takes_nothing_away() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_dis").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["purge"], true)).await;
    let path = format!("/assets/manage/{}/disapprove-mcp-tool", asset.uuid);

    let (refusing, refused) = bench(app, false);
    let flash = post(&refusing, app, &f, &path, &[("tool_name", "purge")]).await;
    assert!(flash.contains(AUDIT_REFUSED_MESSAGE), "{flash}");
    assert_eq!(
        status_of(&config_of(app, &asset).await, "purge"),
        Some(ToolCatalogStatus::Approved)
    );
    let asked = events(&refused);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["action"], "mcp_disapprove_tool");
    assert_eq!(asked[0]["tool"], "purge");

    let (confirming, confirmed) = bench(app, true);
    post(&confirming, app, &f, &path, &[("tool_name", "purge")]).await;
    assert_eq!(
        status_of(&config_of(app, &asset).await, "purge"),
        Some(ToolCatalogStatus::Disapproved)
    );
    assert_eq!(events(&confirmed).len(), 1);

    let (again, nothing) = bench(app, true);
    let flash = post(&again, app, &f, &path, &[("tool_name", "unknown")]).await;
    assert!(flash.contains(DISAPPROVE_NOTHING_MESSAGE), "{flash}");
    assert!(events(&nothing).is_empty());
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Battle: another writer changes the catalogue each time the approval
/// waits for the row. Nothing is approved, and the audited line is
/// corrected (`mcp_approve_tools_not_applied`, reason `conflict`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_an_approval_that_keeps_losing_its_write_is_corrected() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_lost_a").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], false)).await;
    let fp = fingerprint(&asset.connection_config, "read");
    let (server, log) = bench(app, true);
    let hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    let path = format!("/assets/manage/{}/approve-mcp-tools", asset.uuid);
    let form = [("tool_name", "read"), ("shown", fp.as_str())];
    let approve = post(&server, app, &f, &path, &form);
    let other = crate::common::lose_asset_writes(
        hold,
        app,
        asset.id,
        vauban_web::models::asset::CONFIG_CAS_ATTEMPTS,
    );
    let (flash, ()) = tokio::join!(approve, other);
    assert!(
        flash.contains("The asset changed while the approval"),
        "{flash}"
    );
    assert_eq!(
        status_of(&config_of(app, &asset).await, "read"),
        Some(ToolCatalogStatus::Pending)
    );
    let said = events(&log);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[0]["action"], "mcp_approve_tools");
    assert_eq!(said[1]["action"], "mcp_approve_tools_not_applied");
    assert_eq!(said[1]["reason"], "conflict");
    assert_eq!(said[1]["tool"], "read");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Battle: the same for a Disapprove; the tool stays approved and the
/// audited line is corrected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_disapproval_that_keeps_losing_its_write_is_corrected() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_lost_d").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["purge"], true)).await;
    let (server, log) = bench(app, true);
    let hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    let path = format!("/assets/manage/{}/disapprove-mcp-tool", asset.uuid);
    let disapprove = post(&server, app, &f, &path, &[("tool_name", "purge")]);
    let other = crate::common::lose_asset_writes(
        hold,
        app,
        asset.id,
        vauban_web::models::asset::CONFIG_CAS_ATTEMPTS,
    );
    let (flash, ()) = tokio::join!(disapprove, other);
    assert!(
        flash.contains("The asset changed while the disapproval"),
        "{flash}"
    );
    assert_eq!(
        status_of(&config_of(app, &asset).await, "purge"),
        Some(ToolCatalogStatus::Approved)
    );
    let said = events(&log);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[1]["action"], "mcp_disapprove_tool_not_applied");
    assert_eq!(said[1]["reason"], "conflict");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

// ================================================ identity forwarding

async fn create_mcp(server: &TestServer, app: &TestApp, f: &Fixture, forward: &str) -> String {
    let hostname = format!("{}.mcp.test", unique_name("fwd"));
    let name = unique_name("mcp-fwd");
    let csrf = app.generate_csrf_token();
    let r = server
        .post("/assets/manage/new")
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("name", name.as_str()),
            ("hostname", hostname.as_str()),
            ("port", "19001"),
            ("asset_type", "mcp"),
            ("status", "online"),
            ("mcp_forward_identity", forward),
        ])
        .await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303));
    let _ = flash_of(&r);
    hostname
}

async fn by_hostname(app: &TestApp, hostname: &str) -> Option<Asset> {
    let mut conn = app.get_conn().await;
    assets::table
        .filter(assets::hostname.eq(hostname))
        .first(&mut conn)
        .await
        .ok()
}

async fn set_forward(
    server: &TestServer,
    app: &TestApp,
    f: &Fixture,
    asset: &Asset,
    answer: &str,
) -> String {
    let port = asset.port.to_string();
    post(
        server,
        app,
        f,
        &format!("/assets/manage/{}/edit", asset.uuid),
        &[
            ("name", asset.name.as_str()),
            ("hostname", asset.hostname.as_str()),
            ("port", port.as_str()),
            ("status", "online"),
            ("mcp_forward_identity", answer),
        ],
    )
    .await
}

fn forwarding_lines(log: &AuditLog) -> Vec<serde_json::Value> {
    events(log)
        .into_iter()
        .filter(|d| {
            d["action"]
                .as_str()
                .is_some_and(|a| a.starts_with("mcp_forward_identity"))
        })
        .collect()
}

/// Creating a forwarding MCP asset: refused by the audit, nothing is
/// created; confirmed, it is created and the line says forwarding is on.
/// A save that leaves forwarding off sends no forwarding line.
#[tokio::test]
#[serial]
async fn creating_a_forwarding_asset_is_audited_first() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_fwd_c").await;

    let (refusing, refused) = bench(app, false);
    let host = create_mcp(&refusing, app, &f, "on").await;
    assert!(by_hostname(app, &host).await.is_none(), "nothing created");
    assert_eq!(forwarding_lines(&refused).len(), 1);

    let (confirming, confirmed) = bench(app, true);
    let host = create_mcp(&confirming, app, &f, "on").await;
    let asset = by_hostname(app, &host).await.expect("created");
    let said = forwarding_lines(&confirmed);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0]["action"], "mcp_forward_identity");
    assert_eq!(said[0]["asset"], asset.uuid.to_string());
    assert_eq!(said[0]["forward_identity"], true);
    assert_eq!(said[0]["was"], false);

    let (quiet, none) = bench(app, false);
    let host = create_mcp(&quiet, app, &f, "off").await;
    assert!(
        by_hostname(app, &host).await.is_none(),
        "no identity goes there: the creation itself is not in the audit log"
    );
    assert!(forwarding_lines(&none).is_empty());
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Turning forwarding off on an asset: refused by the audit, it stays
/// on; confirmed, it is off and the line says so.
#[tokio::test]
#[serial]
async fn turning_forwarding_off_is_audited_first() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_fwd_u").await;
    let (open, _) = bench(app, true);
    let host = create_mcp(&open, app, &f, "on").await;
    let asset = by_hostname(app, &host).await.unwrap();

    let (refusing, refused) = bench(app, false);
    let flash = set_forward(&refusing, app, &f, &asset, "off").await;
    assert!(flash.contains(AUDIT_REFUSED_MESSAGE), "{flash}");
    let now = by_hostname(app, &host).await.unwrap();
    assert!(vauban_web::services::mcp_session::mcp_forward_identity(
        &now.connection_config
    ));
    assert_eq!(forwarding_lines(&refused).len(), 1);

    let (confirming, confirmed) = bench(app, true);
    set_forward(&confirming, app, &f, &now, "off").await;
    let after = by_hostname(app, &host).await.unwrap();
    assert!(!vauban_web::services::mcp_session::mcp_forward_identity(
        &after.connection_config
    ));
    let said = forwarding_lines(&confirmed);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0]["forward_identity"], false);
    assert_eq!(said[0]["was"], true);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Battle: the asset is edited by someone else while the forwarding save
/// waits for its row. The save writes nothing and the audited line is
/// corrected (`mcp_forward_identity_not_applied`, `asset_changed`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_forwarding_save_that_loses_its_row_is_corrected() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_fwd_l").await;
    let (open, _) = bench(app, true);
    let host = create_mcp(&open, app, &f, "off").await;
    let asset = by_hostname(app, &host).await.unwrap();

    let (server, log) = bench(app, true);
    let mut hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    let save = set_forward(&server, app, &f, &asset, "on");
    let other = async {
        hold.wait_for_waiter("UPDATE \"assets\"").await;
        diesel::sql_query(
            "UPDATE assets SET updated_at = updated_at + interval '1 second' WHERE id = $1",
        )
        .bind::<diesel::sql_types::Integer, _>(asset.id)
        .execute(hold.conn())
        .await
        .unwrap();
        hold.commit().await;
    };
    let (flash, ()) = tokio::join!(save, other);
    assert!(
        flash.contains(vauban_web::models::asset::ASSET_CHANGED_MESSAGE),
        "{flash}"
    );
    let after = by_hostname(app, &host).await.unwrap();
    assert!(!vauban_web::services::mcp_session::mcp_forward_identity(
        &after.connection_config
    ));
    let said = forwarding_lines(&log);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[0]["action"], "mcp_forward_identity");
    assert_eq!(said[1]["action"], "mcp_forward_identity_not_applied");
    assert_eq!(said[1]["reason"], "asset_changed");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Battle: the tool is approved by someone else after the approval was
/// audited and before it is written. Nothing more is written and the
/// audited line is corrected (`stale`); a correction the audit refuses
/// leaves the catalogue as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_an_approval_overtaken_after_its_audit_is_corrected_as_stale() {
    use vauban_web::services::mcp_discover::approve_tool_in_catalog;
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_stale_b").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], false)).await;
    let fp = fingerprint(&asset.connection_config, "read");
    let approved = approve_tool_in_catalog(asset.connection_config.clone(), "read");
    // The first line is confirmed, the correction refused.
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit_deciding(&mut state, |_, d| !d.contains("_not_applied"));
    let server = TestServer::new(build_test_router(state)).unwrap();
    let mut hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    let path = format!("/assets/manage/{}/approve-mcp-tools", asset.uuid);
    let form = [("tool_name", "read"), ("shown", fp.as_str())];
    let approve = post(&server, app, &f, &path, &form);
    let other = async {
        hold.wait_for_waiter("UPDATE \"assets\"").await;
        diesel::sql_query("UPDATE assets SET connection_config = $2 WHERE id = $1")
            .bind::<diesel::sql_types::Integer, _>(asset.id)
            .bind::<diesel::sql_types::Jsonb, _>(&approved)
            .execute(hold.conn())
            .await
            .unwrap();
        hold.commit().await;
    };
    let (flash, ()) = tokio::join!(approve, other);
    assert!(flash.contains(APPROVAL_STALE_MESSAGE), "{flash}");
    let said = events(&log);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[1]["action"], "mcp_approve_tools_not_applied");
    assert_eq!(said[1]["reason"], "stale");
    assert_eq!(config_of(app, &asset).await, approved);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// A forwarding asset whose insert fails (its name is taken): nothing is
/// created and the audited line is corrected (`not_created`); an edit
/// that turns forwarding on and fails the same way is corrected
/// (`database_error`), and forwarding stays off.
#[tokio::test]
#[serial]
async fn a_forwarding_save_that_fails_is_corrected() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_fwd_dup").await;
    let (open, _) = bench(app, true);
    let host = create_mcp(&open, app, &f, "off").await;
    let taken = by_hostname(app, &host).await.unwrap();

    let (server, log) = bench(app, true);
    let csrf = app.generate_csrf_token();
    let other_host = format!("{}.mcp.test", unique_name("fwd-dup"));
    let r = server
        .post("/assets/manage/new")
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("name", taken.name.as_str()),
            ("hostname", other_host.as_str()),
            ("port", "19001"),
            ("asset_type", "mcp"),
            ("status", "online"),
            ("mcp_forward_identity", "on"),
        ])
        .await;
    assert!(flash_of(&r).contains("already exists"));
    assert!(by_hostname(app, &other_host).await.is_none());
    let said = forwarding_lines(&log);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[1]["action"], "mcp_forward_identity_not_applied");
    assert_eq!(said[1]["reason"], "not_created");

    // An edit that takes the other asset's name while turning forwarding on.
    let host2 = create_mcp(&open, app, &f, "off").await;
    let second = by_hostname(app, &host2).await.unwrap();
    let (server, log) = bench(app, true);
    let port = second.port.to_string();
    post(
        &server,
        app,
        &f,
        &format!("/assets/manage/{}/edit", second.uuid),
        &[
            ("name", taken.name.as_str()),
            ("hostname", second.hostname.as_str()),
            ("port", port.as_str()),
            ("status", "online"),
            ("mcp_forward_identity", "on"),
        ],
    )
    .await;
    let after = by_hostname(app, &host2).await.unwrap();
    assert!(!vauban_web::services::mcp_session::mcp_forward_identity(
        &after.connection_config
    ));
    let said = forwarding_lines(&log);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[1]["reason"], "database_error");

    // A correction the audit refuses is only logged: nothing else changes.
    let mut state = app.app_state.clone();
    let refused =
        crate::common::fake_audit_deciding(&mut state, |_, d| !d.contains("_not_applied"));
    let server = TestServer::new(build_test_router(state)).unwrap();
    let csrf = app.generate_csrf_token();
    let r = server
        .post("/assets/manage/new")
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("name", taken.name.as_str()),
            ("hostname", other_host.as_str()),
            ("port", "19001"),
            ("asset_type", "mcp"),
            ("status", "online"),
            ("mcp_forward_identity", "on"),
        ])
        .await;
    assert!(flash_of(&r).contains("already exists"));
    assert_eq!(forwarding_lines(&refused).len(), 2);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// An approval whose write fails on a database error after its audit:
/// nothing is approved and the line is corrected (`database_error`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_approval_whose_write_fails_after_its_audit_is_corrected() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_dbw").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], false)).await;
    let fp = fingerprint(&asset.connection_config, "read");
    let (server, log) = bench(app, true);
    let mut hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    let path = format!("/assets/manage/{}/approve-mcp-tools", asset.uuid);
    let form = [("tool_name", "read"), ("shown", fp.as_str())];
    let approve = post(&server, app, &f, &path, &form);
    let other = async {
        // The first try and the three that follow it.
        for _ in 0..4 {
            hold.cancel_waiter("UPDATE \"assets\"").await;
        }
        hold.commit().await;
    };
    let (flash, ()) = tokio::join!(approve, other);
    assert!(flash.contains("Failed to save approvals"), "{flash}");
    assert_eq!(
        status_of(&config_of(app, &asset).await, "read"),
        Some(ToolCatalogStatus::Pending)
    );
    let said = events(&log);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[1]["action"], "mcp_approve_tools_not_applied");
    assert_eq!(said[1]["reason"], "database_error");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Battle: another administrator disapproves the same tool after this
/// Disapprove was audited and before it is written. Nothing more is
/// written and the line is corrected (`stale`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_disapproval_overtaken_after_its_audit_is_corrected_as_stale() {
    use vauban_web::services::mcp_discover::disapprove_tool_in_catalog;
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_dis_st").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["purge"], true)).await;
    let refused = disapprove_tool_in_catalog(asset.connection_config.clone(), "purge").unwrap();
    let (server, log) = bench(app, true);
    let mut hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    let path = format!("/assets/manage/{}/disapprove-mcp-tool", asset.uuid);
    let disapprove = post(&server, app, &f, &path, &[("tool_name", "purge")]);
    let other = async {
        hold.wait_for_waiter("UPDATE \"assets\"").await;
        diesel::sql_query("UPDATE assets SET connection_config = $2 WHERE id = $1")
            .bind::<diesel::sql_types::Integer, _>(asset.id)
            .bind::<diesel::sql_types::Jsonb, _>(&refused)
            .execute(hold.conn())
            .await
            .unwrap();
        hold.commit().await;
    };
    let (flash, ()) = tokio::join!(disapprove, other);
    assert!(flash.contains(DISAPPROVE_NOTHING_MESSAGE), "{flash}");
    let said = events(&log);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[1]["action"], "mcp_disapprove_tool_not_applied");
    assert_eq!(said[1]["reason"], "stale");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Attack: an edit that turns forwarding on also carries the route of a SQL
/// asset, which an MCP server has not. It is refused before anything is
/// announced: no line says that forwarding is on.
#[tokio::test]
#[serial]
async fn attack_a_refused_edit_leaves_no_forwarding_line() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "aa_fwd_sql").await;
    let (server, log) = bench(app, true);
    let host = create_mcp(&server, app, &f, "off").await;
    let asset = by_hostname(app, &host).await.unwrap();
    let port = asset.port.to_string();
    let form = [
        ("name", asset.name.as_str()),
        ("hostname", asset.hostname.as_str()),
        ("port", port.as_str()),
        ("status", "online"),
        ("mcp_forward_identity", "on"),
        ("db_tls_server_name", "db.contoso.com"),
    ];
    let path = format!("/assets/manage/{}/edit", asset.uuid);
    let said = post(&server, app, &f, &path, &form).await;
    let why = vauban_web::services::db_route::DbRouteRefusal::NotASqlAsset.to_string();
    assert!(said.contains(&why), "{said}");
    let after = by_hostname(app, &host).await.unwrap();
    assert_eq!(after.connection_config, asset.connection_config);
    let said = forwarding_lines(&log);
    assert!(said.is_empty(), "{said:?}");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}
