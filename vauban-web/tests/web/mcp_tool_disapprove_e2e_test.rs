//! Disapproving an MCP tool, end to end (MCP Arch §13.4, §13.5).
//!
//! An administrator refuses a tool on the asset page. The real router,
//! the real vauban-access (in process) and a fake proxy-mcp on an IPC
//! pair show that the tool leaves the catalogue's approved set, its mode
//! is erased from the rule, the visits that held it end, and only an
//! Approve (its row, or Approve all) brings it back, Off in the rules.
use axum::http::header::COOKIE;
use axum_test::TestServer;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serial_test::serial;
use shared::ipc::IpcChannel;
use shared::messages::Message;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;
use vauban_web::ipc::ProxyMcpClient;
use vauban_web::models::asset::Asset;
use vauban_web::schema::{assets, proxy_sessions, user_groups};
use vauban_web::services::mcp_discover::{
    DiscoveredTool, ToolCatalogStatus, apply_discovered_catalog, approve_all_digest,
    catalog_from_config,
};

use super::mcp_rule_prune_e2e_test::{
    Fixture, catalogue, cols_of, cookie, fixture, mcp_asset, pg, rule,
};
use crate::common::{TestApp, build_test_router, config_of, flash_of};
use crate::fixtures::{create_test_session_with_uuid, create_test_user, unique_name};

const PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// Web wired to a fake proxy-mcp that records what web sends.
struct Bench {
    server: TestServer,
    mcp: IpcChannel,
}

impl Bench {
    async fn new(app: &TestApp) -> Self {
        let mut state = app.app_state.clone();
        let (web_side, mcp) = IpcChannel::pair().unwrap();
        let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
        std::mem::forget(web_side);
        let pump = Arc::clone(&client);
        tokio::spawn(async move { pump.process_incoming().await });
        state.proxy_mcp = Some(Arc::clone(&client));
        client.set_runtime(state.clone());
        let server = TestServer::new(build_test_router(state)).unwrap();
        Self { server, mcp }
    }

    async fn post(
        &self,
        app: &TestApp,
        f: &Fixture,
        path: &str,
        extra: &[(&str, &str)],
    ) -> axum_test::TestResponse {
        let csrf = app.generate_csrf_token();
        let mut form: Vec<(&str, &str)> = vec![("csrf_token", csrf.as_str())];
        form.extend_from_slice(extra);
        self.server
            .post(path)
            .add_header(COOKIE, cookie(&f.admin, &csrf))
            .form(&form)
            .await
    }

    async fn disapprove(&self, app: &TestApp, f: &Fixture, asset: &Asset, tool: &str) -> String {
        let r = self
            .post(
                app,
                f,
                &format!("/assets/manage/{}/disapprove-mcp-tool", asset.uuid),
                &[("tool_name", tool)],
            )
            .await;
        assert!(
            matches!(r.status_code().as_u16(), 302 | 303),
            "{}",
            r.status_code()
        );
        flash_of(&r)
    }
}

/// Everything the fake proxy received once it stayed quiet for 200 ms:
/// used to clear what earlier steps sent, and to check that nothing came.
async fn received(peer: &IpcChannel) -> Vec<Message> {
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut out = Vec::new();
    while let Ok(m) = peer.try_recv() {
        out.push(m);
    }
    out
}

/// What the fake proxy received, gathered until `done` holds or 5 s pass:
/// a message that never comes fails the assertion that follows instead of
/// depending on a fixed pause.
async fn received_until(peer: &IpcChannel, done: impl Fn(&[Message]) -> bool) -> Vec<Message> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut out = Vec::new();
    loop {
        while let Ok(m) = peer.try_recv() {
            out.push(m);
        }
        if done(&out) || tokio::time::Instant::now() >= deadline {
            return out;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `msgs` end the visit `visit`.
fn ends(msgs: &[Message], visit: Uuid) -> bool {
    terminates(msgs)
        .iter()
        .any(|(sid, _)| *sid == visit.to_string())
}

fn status_in(cfg: &serde_json::Value, tool: &str) -> Option<ToolCatalogStatus> {
    catalog_from_config(cfg)
        .into_iter()
        .find(|t| t.name == tool)
        .map(|t| t.status_or_legacy_approved())
}

/// Approved catalogue `tools` with a pin, in the fixture's asset group.
async fn approved_asset(app: &TestApp, f: &Fixture, tools: &[&str]) -> Asset {
    let mut cfg = catalogue(tools, true);
    cfg["mcp_upstream_tls_spki"] = serde_json::json!(PIN);
    mcp_asset(app, f.ag_id, cfg).await
}

/// An agent in the rule's user group with an open visit on `asset`:
/// `(visit, agent uuid)`.
async fn open_visit_of(app: &TestApp, f: &Fixture, asset: &Asset) -> (Uuid, String) {
    let mut conn = app.get_conn().await;
    let agent_user = create_test_user(&mut conn, &app.auth_service, &unique_name("dis_agent"))
        .await
        .user;
    let agent = agent_user.id;
    diesel::insert_into(user_groups::table)
        .values((
            user_groups::user_id.eq(agent),
            user_groups::group_id.eq(f.ug_id),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let visit = create_test_session_with_uuid(&mut conn, agent, asset.id, "mcp", "active")
        .await
        .1;
    (visit, agent_user.uuid.to_string())
}

/// The sidebar notices a user's browser would receive, as they arrive.
async fn watch(app: &TestApp, user: &str) -> tokio::sync::mpsc::Receiver<String> {
    app.app_state
        .user_connections
        .register(user, format!("ws-{user}"))
        .await
        .1
}

/// What the proxy was told to end, by visit: `(visit, wire reason)`.
fn terminates(msgs: &[Message]) -> Vec<(String, String)> {
    msgs.iter()
        .filter_map(|m| match m {
            Message::McpSessionTerminate {
                session_id, reason, ..
            } => Some((session_id.clone(), reason.clone())),
            _ => None,
        })
        .collect()
}

async fn visit_row(app: &TestApp, visit: Uuid) -> (String, Option<String>, Option<String>) {
    let mut conn = app.get_conn().await;
    proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select((
            proxy_sessions::status,
            proxy_sessions::termination_reason,
            proxy_sessions::decision_id,
        ))
        .first(&mut conn)
        .await
        .unwrap()
}

/// Like an access-rule change: the visit that held the tool ends with a
/// sentence naming the tool and the asset, as a contestable decision. A
/// visit whose rule left the tool Off goes on, and so does a visit on
/// another asset.
#[tokio::test]
#[serial]
async fn gwt_disapproving_a_tool_ends_the_visits_that_held_it() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app).await;
    let f = fixture(app, "dis_end").await;
    let asset = approved_asset(app, &f, &["echo", "purge"]).await;
    let rule = rule(app, &f, (pg(&["echo", "purge"]), pg(&["purge"]), None)).await;
    let (visit, owner) = open_visit_of(app, &f, &asset).await;
    let mut owner_ws = watch(app, &owner).await;

    // Another user group on the same asset group, granted `echo` only.
    let other = fixture(app, "dis_off").await;
    let off = Fixture {
        admin: other.admin,
        ug_id: other.ug_id,
        ag_id: f.ag_id,
        ag_uuid: f.ag_uuid,
    };
    super::mcp_rule_prune_e2e_test::rule(app, &off, (pg(&["echo"]), None, None)).await;
    let (kept, kept_owner) = open_visit_of(app, &off, &asset).await;
    let mut kept_ws = watch(app, &kept_owner).await;

    // Someone with an open visit on another asset, in another group.
    let third = fixture(app, "dis_else").await;
    let other_asset = approved_asset(app, &third, &["purge"]).await;
    super::mcp_rule_prune_e2e_test::rule(app, &third, (pg(&["purge"]), None, None)).await;
    let (elsewhere, bystander) = open_visit_of(app, &third, &other_asset).await;
    let mut bystander_ws = watch(app, &bystander).await;
    let _ = received(&b.mcp).await;

    let flash = b.disapprove(app, &f, &asset, "purge").await;
    assert!(
        flash.contains("1 open session(s) that used it were closed"),
        "the flash says how many visits were closed: {flash}"
    );

    let sentence = shared::access_rule_revoke::tool_disapproved_sentence("purge", &asset.name);
    let cut = terminates(&received_until(&b.mcp, |m| ends(m, visit)).await);
    assert!(
        cut.contains(&(
            visit.to_string(),
            shared::access_rule_revoke::tool_disapproved_wire_reason("purge", &asset.name)
        )),
        "the visit that held the tool is ended with the tool sentence: {cut:?}"
    );
    assert!(
        !cut.iter()
            .any(|(sid, _)| *sid == kept.to_string() || *sid == elsewhere.to_string()),
        "only that visit: {cut:?}"
    );

    let (status, reason, decision) = visit_row(app, visit).await;
    assert_eq!(status, "terminated");
    assert_eq!(reason.as_deref(), Some(sentence.as_str()));
    assert!(
        decision.is_some_and(|d| d.starts_with("D-")),
        "a contestable decision"
    );
    assert_eq!(
        visit_row(app, kept).await.0,
        "active",
        "the tool was Off for it"
    );
    assert_eq!(visit_row(app, elsewhere).await.0, "active", "another asset");

    let notice = owner_ws.try_recv().expect("the visit owner is told");
    assert!(notice.contains("id=\"sidebar-mcp-notice\""), "{notice}");
    assert!(
        notice.contains("MCP tool disapproved: purge on"),
        "{notice}"
    );
    assert!(
        notice.contains("Open a new session to continue."),
        "{notice}"
    );
    assert!(
        kept_ws.try_recv().is_err(),
        "no notice for a visit that goes on"
    );
    assert!(
        bystander_ws.try_recv().is_err(),
        "no notice for another asset"
    );

    let cfg = config_of(app, &asset).await;
    assert_eq!(
        status_in(&cfg, "purge"),
        Some(ToolCatalogStatus::Disapproved)
    );
    assert_eq!(cfg["allowed_tools"], serde_json::json!(["echo"]));
    assert_eq!(
        cols_of(app, rule).await,
        (pg(&["echo"]), None, None),
        "the refused tool's modes are erased from the rule"
    );
}

/// The last tool of a visit: it ends for the disapproval, named as such.
#[tokio::test]
#[serial]
async fn gwt_disapproving_the_last_tool_ends_the_visit_for_that_reason() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app).await;
    let f = fixture(app, "dis_last").await;
    let asset = approved_asset(app, &f, &["echo"]).await;
    rule(app, &f, (pg(&["echo"]), None, None)).await;
    let (visit, owner) = open_visit_of(app, &f, &asset).await;
    let mut owner_ws = watch(app, &owner).await;
    let _ = received(&b.mcp).await;

    b.disapprove(app, &f, &asset, "echo").await;
    assert!(
        owner_ws
            .try_recv()
            .is_ok_and(|n| n.contains("MCP tool disapproved: echo")),
        "the owner is told why"
    );
    let mut msgs = received_until(&b.mcp, |m| ends(m, visit)).await;
    // A second end for the same visit would arrive right after: wait out
    // a quiet spell before counting.
    msgs.extend(received(&b.mcp).await);
    let cut = terminates(&msgs);
    let mine: Vec<&String> = cut
        .iter()
        .filter(|(sid, _)| *sid == visit.to_string())
        .map(|(_, r)| r)
        .collect();
    assert_eq!(mine.len(), 1, "ended once: {cut:?}");
    assert_eq!(
        shared::access_rule_revoke::reason_code(mine[0]),
        Some(shared::access_rule_revoke::TOOL_DISAPPROVED)
    );
}

/// No visit holds the tool: nothing is ended, the flash says so.
#[tokio::test]
#[serial]
async fn gwt_disapproving_an_unused_tool_ends_nothing() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app).await;
    let f = fixture(app, "dis_unused").await;
    let asset = approved_asset(app, &f, &["echo", "purge"]).await;
    rule(app, &f, (pg(&["echo"]), None, None)).await;
    let (visit, _) = open_visit_of(app, &f, &asset).await;
    let _ = received(&b.mcp).await;

    let flash = b.disapprove(app, &f, &asset, "purge").await;
    assert!(flash.contains("0 open session(s)"), "{flash}");
    assert!(terminates(&received(&b.mcp).await).is_empty());
    assert_eq!(visit_row(app, visit).await.0, "active");
}

#[tokio::test]
#[serial]
async fn gwt_approve_all_lifts_refusals_and_brings_them_back_off() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app).await;
    let f = fixture(app, "dis_lift").await;
    let mut cfg = catalogue(&["echo", "purge", "list"], false);
    cfg["mcp_upstream_tls_spki"] = serde_json::json!(PIN);
    let asset = mcp_asset(app, f.ag_id, cfg).await;
    let approve_path = format!("/assets/manage/{}/approve-mcp-tools", asset.uuid);

    // The page was shown, then another administrator refused `purge`:
    // that page's Approve all no longer matches and changes nothing.
    let before = approve_all_digest(&config_of(app, &asset).await);
    b.disapprove(app, &f, &asset, "purge").await;
    let stale = b
        .post(app, &f, &approve_path, &[("shown", before.as_str())])
        .await;
    assert!(matches!(stale.status_code().as_u16(), 302 | 303));
    let cfg = config_of(app, &asset).await;
    assert_eq!(
        status_in(&cfg, "purge"),
        Some(ToolCatalogStatus::Disapproved)
    );
    assert_eq!(cfg["allowed_tools"], serde_json::json!([]));

    // Approve all from the page as it is now: pending and refused alike.
    let shown = approve_all_digest(&cfg);
    let r = b
        .post(app, &f, &approve_path, &[("shown", shown.as_str())])
        .await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303));
    let cfg = config_of(app, &asset).await;
    for t in ["echo", "purge", "list"] {
        assert_eq!(status_in(&cfg, t), Some(ToolCatalogStatus::Approved), "{t}");
    }
    assert_eq!(
        cfg["allowed_tools"],
        serde_json::json!(["echo", "list", "purge"])
    );
}

#[tokio::test]
#[serial]
async fn gwt_approve_by_name_lifts_a_refusal_for_the_definition_shown_only() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app).await;
    let f = fixture(app, "dis_byname").await;
    let asset = approved_asset(app, &f, &["echo", "purge"]).await;
    let rule = rule(app, &f, (pg(&["echo", "purge"]), None, None)).await;
    b.disapprove(app, &f, &asset, "purge").await;
    assert_eq!(cols_of(app, rule).await, (pg(&["echo"]), None, None));
    let approve_path = format!("/assets/manage/{}/approve-mcp-tools", asset.uuid);

    let stale = b
        .post(
            app,
            &f,
            &approve_path,
            &[("tool_name", "purge"), ("shown", "not-what-was-shown")],
        )
        .await;
    assert!(matches!(stale.status_code().as_u16(), 302 | 303));
    assert_eq!(
        status_in(&config_of(app, &asset).await, "purge"),
        Some(ToolCatalogStatus::Disapproved),
        "an approval for another definition changes nothing"
    );
    let fp = catalog_from_config(&config_of(app, &asset).await)
        .into_iter()
        .find(|t| t.name == "purge")
        .unwrap()
        .fingerprint();
    b.post(
        app,
        &f,
        &approve_path,
        &[("tool_name", "purge"), ("shown", fp.as_str())],
    )
    .await;
    let cfg = config_of(app, &asset).await;
    assert_eq!(status_in(&cfg, "purge"), Some(ToolCatalogStatus::Approved));
    assert_eq!(cfg["allowed_tools"], serde_json::json!(["echo", "purge"]));
    assert_eq!(
        cols_of(app, rule).await,
        (pg(&["echo"]), None, None),
        "the re-approved tool comes back Off"
    );
}

#[tokio::test]
#[serial]
async fn attack_a_refused_tool_the_upstream_dropped_cannot_be_approved() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app).await;
    let f = fixture(app, "dis_dropped").await;
    let asset = approved_asset(app, &f, &["echo", "purge"]).await;
    b.disapprove(app, &f, &asset, "purge").await;
    let fp = catalog_from_config(&config_of(app, &asset).await)
        .into_iter()
        .find(|t| t.name == "purge")
        .unwrap()
        .fingerprint();

    // A discovery no longer sees `purge`.
    let served: Vec<DiscoveredTool> = catalog_from_config(&config_of(app, &asset).await)
        .into_iter()
        .filter(|t| t.name == "echo")
        .collect();
    let dropped = apply_discovered_catalog(config_of(app, &asset).await, &served);
    {
        let mut conn = app.get_conn().await;
        diesel::update(assets::table.filter(assets::id.eq(asset.id)))
            .set(assets::connection_config.eq(&dropped))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let approve_path = format!("/assets/manage/{}/approve-mcp-tools", asset.uuid);
    let by_name = b
        .post(
            app,
            &f,
            &approve_path,
            &[("tool_name", "purge"), ("shown", fp.as_str())],
        )
        .await;
    assert!(matches!(by_name.status_code().as_u16(), 302 | 303));
    assert_eq!(
        status_in(&config_of(app, &asset).await, "purge"),
        Some(ToolCatalogStatus::Disapproved),
        "an Approve naming a dropped tool changes nothing"
    );
    let all = approve_all_digest(&config_of(app, &asset).await);
    b.post(app, &f, &approve_path, &[("shown", all.as_str())])
        .await;
    let cfg = config_of(app, &asset).await;
    assert_eq!(
        status_in(&cfg, "purge"),
        Some(ToolCatalogStatus::Disapproved)
    );
    assert_eq!(cfg["allowed_tools"], serde_json::json!(["echo"]));

    let csrf = app.generate_csrf_token();
    let html = b
        .server
        .get(&format!("/assets/manage/{}/edit", asset.uuid))
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .await
        .text();
    assert!(html.contains("no longer served"));
    assert!(
        !html.contains("data-testid=\"mcp-approve-pending\""),
        "nothing to approve"
    );
}

#[tokio::test]
#[serial]
async fn gwt_the_page_shows_the_refusal_and_counts_what_approve_all_covers() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app).await;
    let f = fixture(app, "dis_page").await;
    let mut cfg = catalogue(&["echo", "purge"], false);
    cfg["mcp_upstream_tls_spki"] = serde_json::json!(PIN);
    let asset = mcp_asset(app, f.ag_id, cfg).await;
    b.disapprove(app, &f, &asset, "purge").await;

    let csrf = app.generate_csrf_token();
    let page = b
        .server
        .get(&format!("/assets/manage/{}/edit", asset.uuid))
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .await;
    assert_eq!(page.status_code().as_u16(), 200);
    let html = page.text();
    assert!(
        html.contains("Approve all (2)"),
        "echo pending and purge refused"
    );
    assert!(html.contains(">disapproved<"));
    assert!(html.contains("/disapprove-mcp-tool"));
}

#[tokio::test]
#[serial]
async fn attack_disapprove_refuses_forged_requests_and_changes_nothing() {
    use crate::fixtures::create_test_user as user;
    let app = TestApp::spawn().await;
    let b = Bench::new(app).await;
    let f = fixture(app, "dis_attack").await;
    let asset = approved_asset(app, &f, &["echo"]).await;
    let before = config_of(app, &asset).await;
    let path = format!("/assets/manage/{}/disapprove-mcp-tool", asset.uuid);

    // No CSRF token.
    let r = b
        .server
        .post(&path)
        .add_header(COOKIE, format!("access_token={}", f.admin.token))
        .form(&[("csrf_token", "forged"), ("tool_name", "echo")])
        .await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303 | 403));

    // A user without assets:manage.
    let plain = {
        let mut conn = app.get_conn().await;
        user(&mut conn, &app.auth_service, &unique_name("dis_plain")).await
    };
    let csrf = app.generate_csrf_token();
    let r = b
        .server
        .post(&path)
        .add_header(COOKIE, cookie(&plain, &csrf))
        .form(&[("csrf_token", csrf.as_str()), ("tool_name", "echo")])
        .await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303 | 403 | 404));

    // Unknown asset, a non-MCP target and a tool the catalogue does not hold.
    let unknown = format!("/assets/manage/{}/disapprove-mcp-tool", Uuid::new_v4());
    b.post(app, &f, &unknown, &[("tool_name", "echo")]).await;
    b.post(
        app,
        &f,
        "/assets/manage/not-a-uuid/disapprove-mcp-tool",
        &[("tool_name", "echo")],
    )
    .await;
    let flash = b.disapprove(app, &f, &asset, "rm -rf; <script>").await;
    assert!(
        !flash.contains("<script>"),
        "the tool name is not echoed raw"
    );
    b.disapprove(app, &f, &asset, "").await;

    assert_eq!(config_of(app, &asset).await, before, "nothing was written");

    // A tool the server no longer serves is not refusable.
    let mut conn = app.get_conn().await;
    let gone = vauban_web::services::mcp_discover::apply_discovered_catalog(before.clone(), &[]);
    diesel::update(assets::table.filter(assets::id.eq(asset.id)))
        .set(assets::connection_config.eq(&gone))
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    b.disapprove(app, &f, &asset, "echo").await;
    assert_eq!(
        status_in(&config_of(app, &asset).await, "echo"),
        Some(ToolCatalogStatus::Tombstone)
    );
}

#[tokio::test]
#[serial]
async fn attack_disapprove_on_a_non_mcp_asset_writes_nothing() {
    use vauban_web::models::asset::{AssetType, NewAsset};
    let app = TestApp::spawn().await;
    let b = Bench::new(app).await;
    let f = fixture(app, "dis_ssh").await;
    let cfg = serde_json::json!({"allowed_tools": ["echo"]});
    let ssh: Asset = {
        let mut conn = app.get_conn().await;
        diesel::insert_into(assets::table)
            .values(&NewAsset {
                uuid: Uuid::new_v4(),
                name: unique_name("dis-ssh"),
                hostname: format!("{}.dis.test", unique_name("h")),
                port: 22,
                asset_type: AssetType::Ssh,
                status: "online".into(),
                description: None,
                connection_config: cfg.clone(),
                created_by_id: None,
                updated_by_id: None,
                connection_username: "root".into(),
            })
            .get_result(&mut conn)
            .await
            .unwrap()
    };
    b.disapprove(app, &f, &ssh, "echo").await;
    assert_eq!(config_of(app, &ssh).await, cfg);
}

/// §13.4: refusals, a bulk approval and named approvals race on one
/// asset. Every answer is a redirect, and the stored catalogue stays
/// coherent: `allowed_tools` is exactly the approved names.
#[tokio::test]
#[serial]
async fn battle_disapprove_and_approve_race_on_one_catalogue() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app).await;
    let f = fixture(app, "dis_battle").await;
    let names: Vec<String> = (0..12).map(|i| format!("tool_{i:02}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut cfg = catalogue(&refs, false);
    cfg["mcp_upstream_tls_spki"] = serde_json::json!(PIN);
    let asset = mcp_asset(app, f.ag_id, cfg).await;
    let shown = approve_all_digest(&config_of(app, &asset).await);

    let approve_path = format!("/assets/manage/{}/approve-mcp-tools", asset.uuid);
    let refuse_path = format!("/assets/manage/{}/disapprove-mcp-tool", asset.uuid);
    let refuse_forms: Vec<[(&str, &str); 1]> = names
        .iter()
        .step_by(2)
        .map(|n| [("tool_name", n.as_str())])
        .collect();
    let approve_form = [("shown", shown.as_str())];
    let mut calls = Vec::new();
    for form in &refuse_forms {
        calls.push(b.post(app, &f, &refuse_path, form));
    }
    calls.push(b.post(app, &f, &approve_path, &approve_form));
    calls.push(b.post(app, &f, &approve_path, &approve_form));
    let answers = futures_util::future::join_all(calls).await;
    for r in &answers {
        assert!(
            matches!(r.status_code().as_u16(), 302 | 303),
            "a race never surfaces as an error page: {}",
            r.status_code()
        );
    }
    // A refusal that lost the race five times is not saved and says so;
    // the administrator sends it again.
    for (form, r) in refuse_forms.iter().zip(&answers) {
        if flash_of(r).contains("changed while the disapproval") {
            b.post(app, &f, &refuse_path, form).await;
        }
    }

    let cfg = config_of(app, &asset).await;
    let catalog = catalog_from_config(&cfg);
    assert_eq!(catalog.len(), names.len(), "no tool lost or duplicated");
    let approved: Vec<String> = catalog
        .iter()
        .filter(|t| t.is_approved())
        .map(|t| t.name.clone())
        .collect();
    assert_eq!(cfg["allowed_tools"], serde_json::json!(approved));
    for (i, n) in names.iter().enumerate() {
        let s = status_in(&cfg, n).unwrap();
        if i % 2 == 1 {
            assert_ne!(s, ToolCatalogStatus::Disapproved, "{n} was never refused");
        } else {
            assert_eq!(
                s,
                ToolCatalogStatus::Disapproved,
                "{n}: an Approve all shown before the refusal never lifts it"
            );
        }
        assert_ne!(s, ToolCatalogStatus::Tombstone);
    }
}
