//! E2E -- the catalogue of an MCP server: who may write it, and onto what.
//!
//! What an administrator saw of one server is never stored on another; an
//! old page overwrites nothing; a change seen in a visit follows the rules
//! of a discovery, and one about an older approval changes nothing; a
//! discovery is signed when the asset forwards identity, and its answer
//! says what an administrator can act on, never the server's own text.
use axum::http::header::COOKIE;
use axum_test::{TestResponse, TestServer};
use diesel::{ExpressionMethods, PgTextExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use serial_test::serial;
use shared::mcp_tool_fingerprint::{ABSENT_LIVE_FP, DUPLICATE_LIVE_FP, SAME_NAME_KEY};
use shared::messages::Message;
use uuid::Uuid;
use vauban_web::handlers::web::{DISCOVERY_FAILED_MESSAGE, SERVER_CHANGED_MESSAGE};
use vauban_web::models::asset::Asset;
use vauban_web::schema::{assets, email_outbox, proxy_sessions};
use vauban_web::services::mcp_discover::{ToolCatalogStatus, catalog_from_config};
use vauban_web::services::mcp_tool_drift::{DriftReport, handle_drift};

use crate::common::{RowHold, TestApp, build_test_router, config_of, flash_of, test_db};
use crate::fixtures::{
    TestUser, create_admin_user, create_simple_ssh_asset, create_test_session_with_uuid,
    create_test_user, unique_name,
};
use crate::web::mcp_gaps_e2e_test::{
    MockProxy, access_with_diagnostic_token, audited, discover_bench, mcp_asset, stored_catalogue,
    supervisor_that_connects,
};
use crate::web::mcp_rule_prune_e2e_test::{catalogue, cookie, fixture};

async fn discover(
    app: &TestApp,
    server: &TestServer,
    who: &TestUser,
    asset: &Asset,
) -> TestResponse {
    let csrf = app.generate_csrf_token();
    server
        .post(&format!("/assets/manage/{}/discover-mcp-tools", asset.uuid))
        .add_header(COOKIE, cookie(who, &csrf))
        .form(&[("csrf_token", csrf.as_str())])
        .await
}

/// While the discovery of one server is being saved, the asset is given
/// another one: nothing is saved, the page says why, the line is
/// corrected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_discovery_is_never_saved_onto_another_server() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("cat_move")).await;
    for moved in ["hostname = hostname || '.other'", "port = port + 1"] {
        let asset = mcp_asset(&mut conn, &["echo"]).await;
        let (server, log) = discover_bench(app, &["echo", "fresh"]);
        let mut hold = RowHold::take(app, "assets", asset.id).await;
        let other = async {
            hold.wait_for_waiter("UPDATE \"assets\"").await;
            diesel::sql_query(format!(
                "UPDATE assets SET {moved}, connection_config = connection_config \
                 || jsonb_build_object('moved', true) WHERE id = $1"
            ))
            .bind::<diesel::sql_types::Integer, _>(asset.id)
            .execute(hold.conn())
            .await
            .unwrap();
            hold.commit().await;
        };
        let (resp, ()) = tokio::join!(discover(app, &server, &admin, &asset), other);
        let said = flash_of(&resp);
        assert!(said.contains(SERVER_CHANGED_MESSAGE), "{moved}: {said}");
        assert_eq!(stored_catalogue(&mut conn, asset.id).await, ["echo"]);
        let fixed = audited(&log, "mcp_discover_not_applied", 1).await;
        assert_eq!(fixed.len(), 1);
        assert!(fixed[0].1.contains("server_changed"), "{}", fixed[0].1);
    }
    test_db::cleanup(&mut conn).await;
}

/// The asset is given another server while an approval, or its withdrawal,
/// is being saved: neither is written, the page says why, the line is
/// corrected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_approval_is_never_saved_onto_another_server() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "cat_appr").await;
    for approve in [true, false] {
        let config = catalogue(&["read"], !approve);
        let asset = crate::web::mcp_rule_prune_e2e_test::mcp_asset(app, f.ag_id, config).await;
        let mut state = app.app_state.clone();
        let log = crate::common::fake_audit(&mut state, true);
        let server = TestServer::new(build_test_router(state)).unwrap();
        let csrf = app.generate_csrf_token();
        let shown =
            vauban_web::services::mcp_discover::approve_all_digest(&asset.connection_config);
        let (route, field, corrected) = if approve {
            let form = ("shown", shown.as_str());
            ("approve-mcp-tools", form, "mcp_approve_tools_not_applied")
        } else {
            let form = ("tool_name", "read");
            (
                "disapprove-mcp-tool",
                form,
                "mcp_disapprove_tool_not_applied",
            )
        };
        let mut hold = RowHold::take(app, "assets", asset.id).await;
        let other = async {
            hold.wait_for_waiter("UPDATE \"assets\"").await;
            diesel::sql_query(
                "UPDATE assets SET port = port + 1, connection_config = connection_config \
                 || jsonb_build_object('moved', true) WHERE id = $1",
            )
            .bind::<diesel::sql_types::Integer, _>(asset.id)
            .execute(hold.conn())
            .await
            .unwrap();
            hold.commit().await;
        };
        let post = async {
            server
                .post(&format!("/assets/manage/{}/{route}", asset.uuid))
                .add_header(COOKIE, cookie(&f.admin, &csrf))
                .form(&[("csrf_token", csrf.as_str()), field])
                .await
        };
        let (resp, ()) = tokio::join!(post, other);
        let said = flash_of(&resp);
        assert!(said.contains(SERVER_CHANGED_MESSAGE), "{route}: {said}");
        let mut now = config_of(app, &asset).await;
        now.as_object_mut().unwrap().remove("moved");
        assert_eq!(now, asset.connection_config, "{route}: nothing written");
        let fixed = audited(&log, corrected, 1).await;
        assert_eq!(fixed.len(), 1);
        assert!(fixed[0].1.contains("server_changed"), "{}", fixed[0].1);
    }
    test_db::cleanup(&mut conn).await;
}

/// Two administrators have the same asset page open. The second to save
/// overwrites nothing: it is told, and the first one's change stays.
#[tokio::test]
#[serial]
async fn attack_an_old_asset_page_overwrites_nothing() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("cat_old")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let edit = format!("/assets/manage/{}/edit", asset.uuid);
    let version = async || {
        let csrf = app.generate_csrf_token();
        let html = app
            .server
            .get(&edit)
            .add_header(COOKIE, cookie(&admin, &csrf))
            .await
            .text();
        let at = html.find("name=\"version\" value=\"").expect("a version") + 22;
        html[at..].split('"').next().unwrap().to_string()
    };
    let save = async |version: &str, name: &str| {
        let csrf = app.generate_csrf_token();
        let port = asset.port.to_string();
        app.server
            .post(&edit)
            .add_header(COOKIE, cookie(&admin, &csrf))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("version", version),
                ("name", name),
                ("hostname", asset.hostname.as_str()),
                ("port", port.as_str()),
                ("status", "online"),
            ])
            .await
    };
    let shown = version().await;
    let (first, second) = (unique_name("cat-first"), unique_name("cat-second"));
    save(&shown, &first).await;
    let late = save(&shown, &second).await;
    let name: String = assets::table
        .filter(assets::id.eq(asset.id))
        .select(assets::name)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(name, first, "the first change stays");
    assert!(
        flash_of(&late).contains(vauban_web::models::asset::ASSET_CHANGED_MESSAGE),
        "{}",
        flash_of(&late)
    );
    save(&version().await, &second).await;
    let name: String = assets::table
        .filter(assets::id.eq(asset.id))
        .select(assets::name)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(name, second, "the page read again saves");
    test_db::cleanup(&mut conn).await;
}

/// The page of another asset carries its version too: saved over one that
/// somebody changed since, nothing is written.
#[tokio::test]
#[serial]
async fn attack_an_ssh_asset_saved_over_another_version_is_rejected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("cat_ssh")).await;
    let id = create_simple_ssh_asset(&mut conn, "cat-ssh-page", admin.user.id).await;
    diesel::update(assets::table.filter(assets::id.eq(id)))
        .set(assets::connection_config.eq(serde_json::json!({
            "username": "ops", "auth_type": "password", "password": "sealed"
        })))
        .execute(&mut conn)
        .await
        .unwrap();
    let (uuid, hostname): (uuid::Uuid, String) = assets::table
        .filter(assets::id.eq(id))
        .select((assets::uuid, assets::hostname))
        .first(&mut conn)
        .await
        .unwrap();
    let edit = format!("/assets/manage/{uuid}/edit");
    let csrf = app.generate_csrf_token();
    let html = app
        .server
        .get(&edit)
        .add_header(COOKIE, cookie(&admin, &csrf))
        .await
        .text();
    assert!(html.contains("name=\"hostname\""));
    let shown = html
        .split_once("name=\"version\" value=\"")
        .and_then(|(_, rest)| rest.split('"').next())
        .expect("the page carries its version")
        .to_string();
    let renamed = unique_name("cat-ssh-new");
    for (version, saved) in [("1".to_string(), false), (shown, true)] {
        let r = app
            .server
            .post(&edit)
            .add_header(COOKIE, cookie(&admin, &csrf))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("version", version.as_str()),
                ("name", renamed.as_str()),
                ("hostname", hostname.as_str()),
                ("port", "22"),
                ("status", "online"),
            ])
            .await;
        let name: String = assets::table
            .filter(assets::id.eq(id))
            .select(assets::name)
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!(name == renamed, saved, "{}", flash_of(&r));
    }
    test_db::cleanup(&mut conn).await;
}

/// A visit's report on `tool`, about the approval in force.
fn report(asset: &Asset, visit: Uuid, tool: &str, live_fp: &str, live: Value) -> DriftReport {
    let approved = catalog_from_config(&asset.connection_config)
        .into_iter()
        .find(|t| t.name == tool)
        .unwrap()
        .approved_card_fingerprint();
    DriftReport {
        session_id: visit.to_string(),
        asset_id: asset.uuid.to_string(),
        tool: tool.into(),
        approved_fp: approved,
        live_fp: live_fp.into(),
        live_definition_json: live.to_string(),
    }
}

/// A visit sees a tool gone, one over the limit, one whose name the server
/// gives twice: each ends as a discovery would leave it, and the mail asks
/// for no approval that is impossible.
#[tokio::test]
#[serial]
async fn e2e_a_change_seen_in_a_visit_follows_the_rules_of_a_discovery() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "cat_live").await;
    let asset = crate::web::mcp_rule_prune_e2e_test::mcp_asset(
        app,
        f.ag_id,
        catalogue(&["gone", "large", "twice", "kept"], true),
    )
    .await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("cat_liveu")).await;
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let mut state = app.app_state.clone();
    state.mailer = vauban_web::services::mailer::Mailer::new(
        std::sync::Arc::new(tokio::sync::Notify::new()),
        true,
        5,
    );
    // The three changes share one mail, however slow the run is.
    state.config.mcp.drift_mail_grouping_seconds = 3600;
    for (tool, fp, live) in [
        ("gone", ABSENT_LIVE_FP, json!({})),
        ("large", "0".repeat(64).as_str(), json!({})),
        (
            "twice",
            DUPLICATE_LIVE_FP,
            json!({"name": "twice", SAME_NAME_KEY: ["TWICE"]}),
        ),
    ] {
        handle_drift(&state, report(&asset, visit, tool, fp, live))
            .await
            .unwrap();
    }
    let cfg = config_of(app, &asset).await;
    let tools = catalog_from_config(&cfg);
    let of = |name: &str| tools.iter().find(|t| t.name == name).unwrap();
    assert_eq!(of("gone").status, Some(ToolCatalogStatus::Tombstone));
    for name in ["large", "twice"] {
        assert_eq!(of(name).status, Some(ToolCatalogStatus::Pending), "{name}");
        assert!(of(name).unapprovable.is_some(), "{name}");
    }
    assert_eq!(cfg["allowed_tools"], json!(["kept"]));

    let mut due = cfg.clone();
    assert_eq!(
        due["mcp_drift_mail"]["pending"].as_array().map(Vec::len),
        Some(3)
    );
    due["mcp_drift_mail"]["due"] = json!(chrono::Utc::now().timestamp() - 1);
    diesel::update(assets::table.filter(assets::id.eq(asset.id)))
        .set(assets::connection_config.eq(due))
        .execute(&mut conn)
        .await
        .unwrap();
    let sent = vauban_web::services::mcp_drift_mail::send_due(&state, asset.uuid).await;
    assert_eq!(sent, Ok(true));
    let body: String = email_outbox::table
        .filter(email_outbox::event_kind.eq("mcp.tool_definition_drift"))
        .filter(email_outbox::body_text.ilike(format!("%{}%", asset.name)))
        .select(email_outbox::body_text)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(body.contains("gone (no longer offered by the server)"));
    assert!(body.contains("large (cannot be approved: "));
    assert!(body.contains("twice (cannot be approved: "));
    assert!(body.contains("no approval can bring it back"), "{body}");
    assert!(!body.contains("approve it again"), "{body}");
    test_db::cleanup(&mut conn).await;
}

/// The audit confirms a quarantine too late: it is not written, the proxy
/// is not told it was, and the line is corrected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_quarantine_confirmed_too_late_is_corrected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "cat_slow").await;
    let asset =
        crate::web::mcp_rule_prune_e2e_test::mcp_asset(app, f.ag_id, catalogue(&["echo"], true))
            .await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("cat_slowu")).await;
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let before = config_of(app, &asset).await;
    let mut state = app.app_state.clone();
    let log = crate::web::mcp_audit_late_e2e_test::late_audit(&mut state);
    let seen = report(&asset, visit, "echo", ABSENT_LIVE_FP, json!({}));
    handle_drift(&state, seen).await.expect_err("sent again");
    let lines = crate::web::mcp_audit_late_e2e_test::two_lines(&log).await;
    assert_eq!(lines[1]["event"], "mcp_tool_quarantined_not_applied");
    assert_eq!(lines[1]["reason"], "audit_not_confirmed");
    assert_eq!(config_of(app, &asset).await, before);
    test_db::cleanup(&mut conn).await;
}

/// A visit opened before the last approval still says the tool changed.
/// The approval in force is about another definition: nothing is touched.
#[tokio::test]
#[serial]
async fn attack_an_old_signal_never_undoes_a_newer_approval() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "cat_late").await;
    let asset =
        crate::web::mcp_rule_prune_e2e_test::mcp_asset(app, f.ag_id, catalogue(&["echo"], true))
            .await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("cat_lateu")).await;
    let (id, visit) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let before = config_of(app, &asset).await;
    for fp in [ABSENT_LIVE_FP, DUPLICATE_LIVE_FP, "f".repeat(64).as_str()] {
        let mut old = report(&asset, visit, "echo", fp, json!({}));
        old.approved_fp = "0".repeat(64);
        handle_drift(&app.app_state, old).await.unwrap();
        assert_eq!(config_of(app, &asset).await, before, "{fp}");
    }
    let status: String = proxy_sessions::table
        .filter(proxy_sessions::id.eq(id))
        .select(proxy_sessions::status)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(status, "active");
    // The same signal about the approval in force does count.
    handle_drift(
        &app.app_state,
        report(&asset, visit, "echo", ABSENT_LIVE_FP, json!({})),
    )
    .await
    .unwrap();
    assert_ne!(config_of(app, &asset).await, before);
    test_db::cleanup(&mut conn).await;
}

/// A web whose proxy fails every discovery with `error`.
fn failing(app: &TestApp, error: &str) -> (MockProxy, TestServer) {
    let proxy = MockProxy::spawn(None, Some(error));
    let mut state = proxy.state(app);
    state.supervisor = Some(supervisor_that_connects());
    state.access_client = access_with_diagnostic_token(app.config.database.url.expose_secret());
    let server = TestServer::new(build_test_router(state)).unwrap();
    (proxy, server)
}

/// The supervisor never answers: the administrator reads that the
/// discovery took too long, before the page's own limit, and nothing is
/// saved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn limit_a_discovery_nobody_answers_says_so_before_the_page_gives_up() {
    use shared::ipc::IpcChannel;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("cat_mute")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (mute, web_side) = IpcChannel::pair().unwrap();
    let (read_fd, write_fd) = (web_side.read_fd(), web_side.write_fd());
    std::mem::forget(web_side);
    let (client, _boot) = vauban_web::ipc::SupervisorClient::new(read_fd, write_fd, None, None);
    let mut state = MockProxy::spawn(None, None).state(app);
    state.supervisor = Some(std::sync::Arc::new(client));
    state.access_client = access_with_diagnostic_token(app.config.database.url.expose_secret());
    let server = TestServer::new(build_test_router(state)).unwrap();
    let started = std::time::Instant::now();
    let said = flash_of(&discover(app, &server, &admin, &asset).await);
    let took = started.elapsed();
    let limit = std::time::Duration::from_secs(shared::mcp_policy::DISCOVER_LIMIT_SECS);
    let limit = vauban_web::waits::wait(limit);
    assert!(
        said.contains(shared::mcp_policy::DISCOVER_TOO_SLOW),
        "{said}"
    );
    assert!(took >= limit && took < limit * 2, "{took:?}");
    assert_eq!(stored_catalogue(&mut conn, asset.id).await, ["echo"]);
    drop(mute);
    test_db::cleanup(&mut conn).await;
}

/// The administrator reads the causes they can act on, word for word; any
/// other text, even one that contains such a sentence, stays in the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn attack_a_failed_discovery_says_only_vaubans_own_sentences() {
    use shared::mcp_policy as p;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("cat_say")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    for sentence in [
        p::DISCOVER_TOO_SLOW,
        p::DISCOVER_UNKNOWN_VERSION,
        p::DISCOVER_LIST_TOO_LARGE,
    ] {
        let (_proxy, server) = failing(app, sentence);
        let said = flash_of(&discover(app, &server, &admin, &asset).await);
        assert!(said.contains(sentence), "{said}");
        let (_proxy, server) = failing(app, &format!("{sentence} call this number"));
        let said = flash_of(&discover(app, &server, &admin, &asset).await);
        assert!(said.contains(DISCOVERY_FAILED_MESSAGE), "{said}");
        assert!(!said.contains("this number"), "{said}");
    }
    assert_eq!(stored_catalogue(&mut conn, asset.id).await, ["echo"]);
    test_db::cleanup(&mut conn).await;
}

/// An asset that forwards identity is asked for its tools in the name of
/// the administrator, signed with the asset's key: both reach the proxy,
/// the key as ciphertext, before the discovery itself. One that does not
/// sends neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn e2e_a_discovery_of_a_forwarding_asset_names_its_administrator() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("cat_sign")).await;
    let sealed = "v1:U0VBTEVELVNFRUQtRk9SLVRFU1Q=";
    for forwards in [true, false] {
        let asset = mcp_asset(&mut conn, &["echo"]).await;
        let mut cfg = asset.connection_config.clone();
        cfg["forward_identity_headers"] = json!(forwards);
        cfg["identity_signing_key"] = json!(sealed);
        cfg["identity_public_key"] = json!(crate::common::identity_public_key());
        diesel::update(assets::table.filter(assets::id.eq(asset.id)))
            .set(assets::connection_config.eq(&cfg))
            .execute(&mut conn)
            .await
            .unwrap();
        let (proxy, server) = failing(app, "refused");
        discover(app, &server, &admin, &asset).await;
        let order: Vec<&str> = proxy
            .received()
            .await
            .iter()
            .filter_map(|m| match m {
                Message::McpDiscoverIdentity {
                    user_name,
                    key_blob,
                    ..
                } => {
                    assert_eq!(*user_name, admin.user.username);
                    assert_eq!(key_blob, sealed.as_bytes(), "ciphertext only");
                    Some("identity")
                }
                Message::McpDiscover { .. } => Some("discover"),
                _ => None,
            })
            .collect();
        let want: &[&str] = if forwards {
            &["identity", "discover"]
        } else {
            &["discover"]
        };
        assert_eq!(order, want);
    }
    test_db::cleanup(&mut conn).await;
}
