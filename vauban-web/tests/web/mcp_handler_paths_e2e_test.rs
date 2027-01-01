//! The MCP web pages on the paths the router normally stands in front of
//! (MCP Arch §13.5): the HITL queue, the MCP access-rule forms and the
//! Connect button, each mounted alone behind the principal and the
//! permissions the test chooses, so the handler's own checks are what
//! answers. A vauban-access that fails one kind of request answers the
//! others from the real handlers ([`access_failing`]).
use std::sync::Arc;
use std::time::Duration;

use axum::Extension;
use axum::Router;
use axum::http::header::COOKIE;
use axum::routing::{get, post};
use axum_test::{TestResponse, TestServer};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use secrecy::ExposeSecret;
use serial_test::serial;
use shared::ipc::IpcChannel;
use shared::messages::{AccessRequest, AccessResponse, Message};
use uuid::Uuid;
use vauban_web::AppState;
use vauban_web::auth::PermissionContext;
use vauban_web::handlers::web as h;
use vauban_web::ipc::{AccessIpcClient, ProxyMcpClient};
use vauban_web::middleware::auth::AuthUser;
use vauban_web::schema::{access_rules, email_outbox, proxy_sessions, users};

use super::mcp_failure_paths_e2e_test::dead_pool;
use super::mcp_gaps_e2e_test::{MockProxy, grant, mcp_asset};
use super::mcp_recheck_paths_e2e_test::{capture, dead_access, dead_proxy, logged};
use crate::common::{TestApp, flash_of, test_db};
use crate::fixtures::{
    TestUser, create_admin_user, create_test_session_with_uuid, create_test_user, unique_name,
};

// ------------------------------------------------------------- helpers

/// Every MCP web page, mounted behind `user` (MFA done) and `perms` only.
pub(crate) fn bare(state: AppState, user: &TestUser, perms: PermissionContext) -> TestServer {
    bare_as(state, principal(user), perms)
}

fn principal(user: &TestUser) -> AuthUser {
    AuthUser {
        uuid: user.user.uuid.to_string(),
        username: user.user.username.clone(),
        mfa_verified: true,
        is_superuser: user.user.is_superuser,
        is_staff: user.user.is_staff,
    }
}

fn bare_as(state: AppState, who: AuthUser, perms: PermissionContext) -> TestServer {
    let router = Router::new()
        .route("/sessions/mcp", get(h::mcp_hitl_list))
        .route(
            "/sessions/mcp/access",
            get(h::mcp_access_list).post(h::create_mcp_access_rule_web),
        )
        .route("/sessions/mcp/access/new", get(h::mcp_access_create_form))
        .route("/sessions/mcp/access/matrix", get(h::mcp_access_matrix))
        .route("/sessions/mcp/access/{uuid}", get(h::mcp_access_detail))
        .route(
            "/sessions/mcp/access/{uuid}/edit",
            get(h::mcp_access_edit_form).post(h::update_mcp_access_rule_web),
        )
        .route(
            "/sessions/mcp/access/{uuid}/delete",
            post(h::delete_mcp_access_rule_web),
        )
        .route(
            "/sessions/mcp/{session_id}/{pending_id}/approve",
            post(h::mcp_hitl_approve_web),
        )
        .route(
            "/sessions/mcp/{session_id}/{pending_id}/deny",
            post(h::mcp_hitl_deny_web),
        )
        .route("/assets/{uuid}/connect-mcp", post(h::connect_mcp))
        // The general rule form, which must leave MCP rules alone.
        .route(
            "/assets/access/{uuid}/edit",
            post(h::update_access_rule_web),
        )
        .layer(Extension(perms))
        .layer(Extension(who))
        .with_state(state);
    TestServer::new(router).unwrap()
}

/// A vauban-access that answers `fails` requests with an error and every
/// other request from the real access handlers, on its own pool.
pub(crate) fn access_failing(
    app: &TestApp,
    fails: impl Fn(&AccessRequest) -> bool + Send + 'static,
) -> Arc<AccessIpcClient> {
    access_with(app, fails, |_| false, |_| false)
}

/// A vauban-access that does what the `loses` requests ask, and whose
/// answer to them never comes back whole.
pub(crate) fn access_losing(
    app: &TestApp,
    loses: impl Fn(&AccessRequest) -> bool + Send + 'static,
    fails: impl Fn(&AccessRequest) -> bool + Send + 'static,
) -> Arc<AccessIpcClient> {
    access_with(app, fails, loses, |_| false)
}

/// vauban-access that never answers the requests `mute` says, as when it is
/// killed in the middle of one and started again on the same pipes.
pub(crate) fn access_dying(
    app: &TestApp,
    mute: impl Fn(&AccessRequest) -> bool + Send + 'static,
) -> Arc<AccessIpcClient> {
    access_with(app, |_| false, |_| false, mute)
}

fn access_with(
    app: &TestApp,
    fails: impl Fn(&AccessRequest) -> bool + Send + 'static,
    loses: impl Fn(&AccessRequest) -> bool + Send + 'static,
    mute: impl Fn(&AccessRequest) -> bool + Send + 'static,
) -> Arc<AccessIpcClient> {
    use diesel_async::AsyncPgConnection;
    use diesel_async::pooled_connection::AsyncDieselConnectionManager;
    use diesel_async::pooled_connection::deadpool::Pool;
    let url = app
        .app_state
        .config
        .database
        .url
        .expose_secret()
        .to_string();
    let (web_side, peer) = IpcChannel::pair().unwrap();
    let client = AccessIpcClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let pool = Pool::builder(AsyncDieselConnectionManager::<AsyncPgConnection>::new(url))
            .max_size(1)
            .build()
            .unwrap();
        let key = shared::session_token::TokenIssuerKey::generate().expect("random");
        while let Ok(msg) = peer.recv() {
            if role_allowed(&peer, &msg) {
                continue;
            }
            let Message::AccessRequest {
                request_id,
                request,
            } = msg
            else {
                continue;
            };
            if mute(&request) {
                continue;
            }
            let lost = loses(&request);
            let response = if fails(&request) {
                AccessResponse::Error("refused by the test".into())
            } else if let AccessRequest::IssueSessionToken {
                user_uuid,
                asset_uuid,
                protocol,
                host,
                port,
                target_service,
                session_id,
            } = request
            {
                let params = shared::session_token::SessionTokenParams {
                    session_id,
                    user_uuid,
                    asset_uuid,
                    protocol,
                    host,
                    port,
                    target_service,
                };
                rt.block_on(vauban_access::handlers::handle_issue_session_token(
                    &pool, &key, params,
                ))
            } else {
                rt.block_on(vauban_access::handlers::handle_access_request(
                    &pool, request,
                ))
            };
            let response = if lost {
                AccessResponse::Error("the answer was lost".into())
            } else {
                response
            };
            let reply = Message::AccessResponse {
                request_id,
                response,
            };
            if peer.send(&reply).is_err() {
                return;
            }
        }
    });
    client
}

/// The roles are asked for too, by the whole router and by a page: allowed,
/// as for the administrators these tests sign in. `false`: another message.
fn role_allowed(peer: &IpcChannel, msg: &Message) -> bool {
    let Message::RbacCheck { request_id, .. } = msg else {
        return false;
    };
    let result = shared::messages::RbacResult {
        allowed: true,
        reason: None,
    };
    let _ = peer.send(&Message::RbacResponse {
        request_id: *request_id,
        result,
    });
    true
}

/// A vauban-access that answers the session-token mint with `tools` as
/// the effective tool list (`None`: not computed), and every other
/// request from the real handlers.
fn access_minting(app: &TestApp, tools: Option<Vec<String>>) -> Arc<AccessIpcClient> {
    use diesel_async::AsyncPgConnection;
    use diesel_async::pooled_connection::AsyncDieselConnectionManager;
    use diesel_async::pooled_connection::deadpool::Pool;
    let url = app
        .app_state
        .config
        .database
        .url
        .expose_secret()
        .to_string();
    let (web_side, peer) = IpcChannel::pair().unwrap();
    let client = AccessIpcClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let pool = Pool::builder(AsyncDieselConnectionManager::<AsyncPgConnection>::new(url))
            .max_size(1)
            .build()
            .unwrap();
        while let Ok(msg) = peer.recv() {
            if role_allowed(&peer, &msg) {
                continue;
            }
            let Message::AccessRequest {
                request_id,
                request,
            } = msg
            else {
                continue;
            };
            let response = if matches!(request, AccessRequest::IssueSessionToken { .. }) {
                AccessResponse::SessionTokenIssued {
                    token: vec![7u8; 32],
                    require_mfa: false,
                    require_approval: false,
                    max_session_duration: None,
                    effective_tools: tools.clone(),
                }
            } else {
                rt.block_on(vauban_access::handlers::handle_access_request(
                    &pool, request,
                ))
            };
            if peer
                .send(&Message::AccessResponse {
                    request_id,
                    response,
                })
                .is_err()
            {
                return;
            }
        }
    });
    client
}

fn csrf_cookie(app: &TestApp) -> (String, String) {
    let csrf = app.generate_csrf_token();
    (csrf.clone(), format!("__vauban_csrf={csrf}"))
}

async fn post_form(
    app: &TestApp,
    server: &TestServer,
    path: &str,
    extra: &[(&str, &str)],
) -> TestResponse {
    let (csrf, cookie) = csrf_cookie(app);
    let mut form: Vec<(&str, &str)> = vec![("csrf_token", csrf.as_str())];
    form.extend_from_slice(extra);
    server
        .post(path)
        .add_header(COOKIE, cookie)
        .form(&form)
        .await
}

/// Where it leads, without what was typed (`?draft=1&...`).
fn location(r: &TestResponse) -> String {
    r.headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split("?draft=1").next())
        .unwrap_or("")
        .to_string()
}

/// A redirect to `to` whose flash says `says`.
fn assert_redirect(r: &TestResponse, to: &str, says: &str) {
    assert_eq!(r.status_code().as_u16(), 303, "{}", r.text());
    assert_eq!(location(r), to);
    let flash = flash_of(r);
    assert!(flash.contains(says), "flash {flash:?} must say {says:?}");
}

fn supervise() -> PermissionContext {
    PermissionContext {
        sessions_supervise: true,
        ..PermissionContext::default()
    }
}

pub(crate) fn rules_rw() -> PermissionContext {
    PermissionContext {
        access_rules_read: true,
        access_rules_write: true,
        ..PermissionContext::default()
    }
}

/// A web client of a fake proxy-mcp (pump running) and the proxy's end.
fn proxy_link() -> (Arc<ProxyMcpClient>, IpcChannel) {
    let (web_side, peer) = IpcChannel::pair().unwrap();
    let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    (client, peer)
}

/// The proxy announces a pending; returns once web holds it.
async fn announce(
    client: &ProxyMcpClient,
    peer: &IpcChannel,
    session_id: &str,
    requester: &str,
    expires_at: &str,
) -> String {
    let pending_id = Uuid::new_v4().to_string();
    peer.send(&Message::McpHitlPendingNotify {
        session_id: session_id.to_string(),
        pending_id: pending_id.clone(),
        tool: "delete_task".into(),
        args_blake3: "00".into(),
        expires_at: expires_at.to_string(),
        requester_user_id: requester.to_string(),
        requester_api_key_id: String::new(),
        plan_contract_json: String::new(),
        plan_story_json: String::new(),
        mandate_id: String::new(),
        sealed_digest: String::new(),
        arguments_view: String::new(),
    })
    .unwrap();
    for _ in 0..250 {
        if client
            .list_hitl_pendings()
            .iter()
            .any(|p| p.pending_id == pending_id)
        {
            return pending_id;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("pending never reached web");
}

fn in_an_hour(hours: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::hours(hours)).to_rfc3339()
}

// ================================================================ HITL

/// Without `sessions:supervise` the queue sends a reader of MCP access
/// rules to the rules, anyone else to the sessions; approving is refused
/// the same way, and so is denying (checked again in the decision).
#[tokio::test]
#[serial]
async fn the_hitl_queue_and_its_decisions_need_sessions_supervise() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let viewer = create_test_user(&mut conn, &app.auth_service, &unique_name("hq_v")).await;
    let (client, peer) = proxy_link();
    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(Arc::clone(&client));
    let session = Uuid::new_v4().to_string();
    let pending = announce(&client, &peer, &session, "someone", &in_an_hour(1)).await;

    let reader = PermissionContext {
        access_rules_read: true,
        ..PermissionContext::default()
    };
    let r = bare(state.clone(), &viewer, reader)
        .get("/sessions/mcp")
        .await;
    assert_redirect(&r, "/sessions/mcp/access", "You need sessions:supervise");
    let server = bare(state.clone(), &viewer, PermissionContext::default());
    let r = server.get("/sessions/mcp").await;
    assert_redirect(&r, "/sessions", "You need sessions:supervise");

    let r = post_form(
        app,
        &server,
        &format!("/sessions/mcp/{session}/{pending}/approve"),
        &[],
    )
    .await;
    assert_redirect(&r, "/sessions", "You need sessions:supervise");
    let r = post_form(
        app,
        &server,
        &format!("/sessions/mcp/{session}/{pending}/deny"),
        &[],
    )
    .await;
    assert_redirect(&r, "/sessions/mcp", "You need sessions:supervise to decide");
    assert!(
        client.get_hitl_pending(&pending).is_some(),
        "the pending stays queued"
    );
    test_db::cleanup(&mut conn).await;
}

/// A supervisor decides while proxy-mcp is not linked: refused, nothing
/// sent.
#[tokio::test]
#[serial]
async fn a_hitl_decision_without_a_proxy_link_is_refused() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("hq_np")).await;
    let mut state = app.app_state.clone();
    state.proxy_mcp = None;
    let server = bare(state, &admin, supervise());
    let r = post_form(
        app,
        &server,
        &format!("/sessions/mcp/{}/{}/deny", Uuid::new_v4(), Uuid::new_v4()),
        &[],
    )
    .await;
    assert_redirect(&r, "/sessions/mcp", "vauban-proxy-mcp unavailable");
    // The contestations do not need the proxy: the page leads to them.
    let r = server.get("/sessions/mcp").await;
    assert_redirect(
        &r,
        "/sessions/mcp/contestations",
        "vauban-proxy-mcp unavailable",
    );
    test_db::cleanup(&mut conn).await;
}

/// The queue cannot read the database: the supervisor is sent back with
/// a constant sentence.
#[tokio::test]
#[serial]
async fn the_hitl_queue_on_an_unreachable_database_says_so() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("hq_db")).await;
    let (client, peer) = proxy_link();
    let mut state = dead_pool(app);
    state.proxy_mcp = Some(Arc::clone(&client));
    announce(&client, &peer, "s", "someone", &in_an_hour(1)).await;
    let r = bare(state, &admin, supervise()).get("/sessions/mcp").await;
    assert_redirect(&r, "/sessions", "Failed to load HITL queue");
    test_db::cleanup(&mut conn).await;
}

/// The queue lists the soonest expiry first and the pendings whose expiry
/// cannot be read last (in text order); each row names the visit's asset
/// when the visit is known ("MCP session" otherwise) and the requester by
/// name when it is a known user (its raw id otherwise).
#[tokio::test]
#[serial]
async fn the_hitl_queue_orders_by_expiry_and_labels_what_it_knows() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("hq_ord")).await;
    let requester = create_test_user(&mut conn, &app.auth_service, &unique_name("hq_req")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, requester.user.id, asset.id, "mcp", "active")
            .await;
    let (client, peer) = proxy_link();
    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(Arc::clone(&client));

    let req = requester.user.uuid.to_string();
    let late = announce(&client, &peer, &visit.to_string(), &req, &in_an_hour(2)).await;
    let soon_text = announce(&client, &peer, "not-a-uuid", "agent-7", "soon").await;
    let early = announce(
        &client,
        &peer,
        &Uuid::new_v4().to_string(),
        &req,
        &in_an_hour(1),
    )
    .await;
    let later_text = announce(&client, &peer, "not-a-uuid", "agent-7", "later").await;

    let r = bare(state, &admin, supervise()).get("/sessions/mcp").await;
    assert_eq!(r.status_code().as_u16(), 200, "{}", r.text());
    let html = r.text();
    let at = |id: &str| html.find(id).unwrap_or_else(|| panic!("{id} listed"));
    assert!(at(&early) < at(&late), "soonest first");
    assert!(at(&late) < at(&later_text), "unreadable expiries last");
    assert!(at(&later_text) < at(&soon_text), "in text order");
    assert!(
        html.contains(&asset.name),
        "the known visit names its asset"
    );
    assert!(html.contains("MCP session"));
    assert!(html.contains(&requester.user.username));
    assert!(
        html.contains("agent-7"),
        "an unknown requester keeps its id"
    );
    test_db::cleanup(&mut conn).await;
}

/// The requester's stored address would inject a mail header: the
/// decision still reaches proxy-mcp and is recorded; the mail that could
/// not be queued is logged.
#[tokio::test]
#[serial]
async fn a_hitl_decision_whose_mail_cannot_be_queued_is_still_recorded() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("hq_mail")).await;
    let requester = create_test_user(&mut conn, &app.auth_service, &unique_name("hq_mreq")).await;
    diesel::update(users::table.filter(users::id.eq(requester.user.id)))
        .set(users::email.eq("req@test.vauban.io\r\nBcc: x@evil.test"))
        .execute(&mut conn)
        .await
        .unwrap();
    let (client, peer) = proxy_link();
    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(Arc::clone(&client));
    state.mailer =
        vauban_web::services::mailer::Mailer::new(Arc::new(tokio::sync::Notify::new()), true, 5);
    client.set_runtime(state.clone());
    let session = Uuid::new_v4().to_string();
    let pending = announce(
        &client,
        &peer,
        &session,
        &requester.user.uuid.to_string(),
        &in_an_hour(1),
    )
    .await;
    let peer = crate::common::FakeMcpProxy::new(peer);
    let (logs, _guard) = capture();

    let server = bare(state, &admin, supervise());
    let r = post_form(
        app,
        &server,
        &format!("/sessions/mcp/{session}/{pending}/approve"),
        &[],
    )
    .await;
    assert_redirect(&r, "/sessions/mcp", "HITL approve recorded");
    logged(&logs, "Failed to queue mcp.hitl_decided email").await;
    let mails: i64 = email_outbox::table
        .filter(email_outbox::event_kind.eq("mcp.hitl_decided"))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(mails, 0);
    let sent = peer
        .take_received()
        .into_iter()
        .find_map(|m| match m {
            Message::McpHitlDecision {
                pending_id,
                decision,
                ..
            } => Some((pending_id, decision)),
            _ => None,
        })
        .unwrap();
    assert_eq!(sent, (pending.clone(), "approve".to_string()));
    test_db::cleanup(&mut conn).await;
}

// ========================================================= access rules

/// A user group and an asset group holding `asset_id`, with no rule.
async fn fresh_groups(conn: &mut vauban_web::db::DbConnection, asset_id: i32) -> (i32, i32) {
    use crate::fixtures::{create_test_asset_group, create_test_vauban_group};
    use vauban_web::schema::{asset_asset_groups, asset_groups, vauban_groups};
    let ug = create_test_vauban_group(conn, &unique_name("hp-ug")).await;
    let ug_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(ug))
        .select(vauban_groups::id)
        .first(conn)
        .await
        .unwrap();
    let ag = create_test_asset_group(conn, &unique_name("hp-ag")).await;
    let ag_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(ag))
        .select(asset_groups::id)
        .first(conn)
        .await
        .unwrap();
    diesel::insert_into(asset_asset_groups::table)
        .values(&vauban_web::models::asset::NewAssetAssetGroup {
            asset_id,
            asset_group_id: ag_id,
        })
        .execute(conn)
        .await
        .unwrap();
    (ug_id, ag_id)
}

/// Each MCP access page checks its own permission: without it, the reader
/// is sent back with the permission's name (the tool matrix answers 403);
/// a form posted with a bad CSRF token is refused first.
#[tokio::test]
#[serial]
async fn every_mcp_access_page_checks_its_own_permission() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ap_none")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let rule = grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let server = bare(app.app_state.clone(), &user, PermissionContext::default());

    let r = server.get("/sessions/mcp/access").await;
    assert_redirect(&r, "/sessions/mcp", "You need access_rules:read");
    let r = server.get(&format!("/sessions/mcp/access/{rule}")).await;
    assert_redirect(&r, "/sessions/mcp", "You need access_rules:read");
    let r = server.get("/sessions/mcp/access/new").await;
    assert_redirect(&r, "/sessions/mcp/access", "access_rules:write to create");
    let r = server
        .get(&format!("/sessions/mcp/access/{rule}/edit"))
        .await;
    assert_redirect(&r, "/sessions/mcp/access", "access_rules:write to edit");
    let r = server.get("/sessions/mcp/access/matrix").await;
    assert_eq!(r.status_code().as_u16(), 403);
    assert!(r.text().contains("access_rules:write"));

    let r = post_form(app, &server, "/sessions/mcp/access", &[("name", "x")]).await;
    assert_redirect(&r, "/sessions/mcp/access", "access_rules:write to create");
    let r = post_form(
        app,
        &server,
        &format!("/sessions/mcp/access/{rule}/edit"),
        &[("name", "x")],
    )
    .await;
    assert_redirect(&r, "/sessions/mcp/access", "access_rules:write to edit");
    let r = post_form(
        app,
        &server,
        &format!("/sessions/mcp/access/{rule}/delete"),
        &[],
    )
    .await;
    assert_redirect(&r, "/sessions/mcp/access", "access_rules:write to delete");
    let r = server
        .post(&format!("/sessions/mcp/access/{rule}/edit"))
        .add_header(COOKIE, "__vauban_csrf=forged")
        .form(&[("csrf_token", "other"), ("name", "x")])
        .await;
    assert_redirect(
        &r,
        &format!("/sessions/mcp/access/{rule}/edit"),
        "Invalid CSRF token",
    );

    let active: bool = access_rules::table
        .filter(access_rules::uuid.eq(rule))
        .select(access_rules::is_active)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(active, "nothing was changed");
    test_db::cleanup(&mut conn).await;
}

/// A rule that is not an MCP rule, or does not exist, is never shown,
/// edited or updated here; an update without a name and an unknown drift
/// IAM are refused before vauban-access is asked.
#[tokio::test]
#[serial]
async fn the_mcp_access_forms_refuse_foreign_unknown_or_incomplete_rules() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ap_adm")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let rule = grant(&mut conn, admin.user.id, &asset, &["echo"], &[], false).await;
    let ssh_rule = grant(&mut conn, admin.user.id, &asset, &["echo"], &[], false).await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(ssh_rule)))
        .set(access_rules::allowed_protocols.eq(vec![Some("ssh".to_string())]))
        .execute(&mut conn)
        .await
        .unwrap();
    let server = bare(app.app_state.clone(), &admin, rules_rw());

    let r = server
        .get(&format!("/sessions/mcp/access/{ssh_rule}"))
        .await;
    assert_redirect(&r, "/sessions/mcp/access", "Not an MCP access rule");
    let unknown = Uuid::new_v4();
    let r = server
        .get(&format!("/sessions/mcp/access/{unknown}/edit"))
        .await;
    assert_redirect(&r, "/sessions/mcp/access", "Access rule not found");
    let r = post_form(
        app,
        &server,
        &format!("/sessions/mcp/access/{unknown}/edit"),
        &[("name", "x")],
    )
    .await;
    assert_redirect(&r, "/sessions/mcp/access", "Access rule not found");
    let r = post_form(
        app,
        &server,
        &format!("/sessions/mcp/access/{rule}/edit"),
        &[("name", "  ")],
    )
    .await;
    assert_redirect(
        &r,
        &format!("/sessions/mcp/access/{rule}/edit"),
        "Rule name is required",
    );
    let r = post_form(
        app,
        &server,
        "/sessions/mcp/access",
        &[("name", "drifty"), ("mcp_drift_iam", "explode")],
    )
    .await;
    assert_eq!(r.status_code().as_u16(), 400);
    assert_eq!(r.text(), "Invalid mcp_drift_iam");
    test_db::cleanup(&mut conn).await;
}

/// vauban-access fails: the list, the new-rule form, a create, the edit
/// form (its groups), an update and a delete each answer a constant
/// sentence and change nothing.
#[tokio::test]
#[serial]
async fn the_mcp_access_forms_say_when_vauban_access_fails() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ap_fail")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let rule = grant(&mut conn, admin.user.id, &asset, &["echo"], &[], false).await;
    let (ug, ag) = fresh_groups(&mut conn, asset.id).await;
    let (ug, ag) = (ug.to_string(), ag.to_string());

    let mut gone = app.app_state.clone();
    gone.access_client = dead_access();
    // The review page sends who cannot supervise back here: not to it.
    for (sessions_supervise, back) in [(true, "/sessions/mcp"), (false, "/sessions")] {
        let who = PermissionContext {
            sessions_supervise,
            ..rules_rw()
        };
        let server = bare(gone.clone(), &admin, who);
        let r = server.get("/sessions/mcp/access").await;
        assert_redirect(&r, back, "Failed to load MCP access rules");
    }
    let server = bare(gone, &admin, rules_rw());
    let r = server.get("/sessions/mcp/access").await;
    assert_redirect(&r, "/sessions", "Failed to load MCP access rules");
    let r = server.get("/sessions/mcp/access/new").await;
    assert_redirect(&r, "/sessions/mcp/access", "Failed to load groups");
    let r = post_form(
        app,
        &server,
        "/sessions/mcp/access",
        &[
            ("name", "never"),
            ("user_group_id", &ug),
            ("asset_group_id", &ag),
        ],
    )
    .await;
    assert_redirect(
        &r,
        "/sessions/mcp/access/new",
        // Nobody can tell: it does not answer whether the rule exists.
        vauban_web::handlers::web::RULE_CHANGE_UNKNOWN,
    );

    let mut state = app.app_state.clone();
    state.access_client = access_failing(app, |r| {
        matches!(r, AccessRequest::ListUserGroupOptions { .. })
    });
    let r = bare(state, &admin, rules_rw())
        .get(&format!("/sessions/mcp/access/{rule}/edit"))
        .await;
    assert_redirect(&r, "/sessions/mcp/access", "Failed to load groups");

    let mut state = app.app_state.clone();
    state.access_client =
        access_failing(app, |r| matches!(r, AccessRequest::UpdateAccessRule { .. }));
    let r = post_form(
        app,
        &bare(state, &admin, rules_rw()),
        &format!("/sessions/mcp/access/{rule}/edit"),
        &[
            ("name", "renamed"),
            ("user_group_id", &ug),
            ("asset_group_id", &ag),
        ],
    )
    .await;
    assert_redirect(
        &r,
        &format!("/sessions/mcp/access/{rule}/edit"),
        "Failed to update MCP access rule",
    );

    let mut state = app.app_state.clone();
    state.access_client =
        access_failing(app, |r| matches!(r, AccessRequest::DeleteAccessRule { .. }));
    let r = post_form(
        app,
        &bare(state, &admin, rules_rw()),
        &format!("/sessions/mcp/access/{rule}/delete"),
        &[],
    )
    .await;
    assert_redirect(
        &r,
        &format!("/sessions/mcp/access/{rule}"),
        "Failed to delete MCP access rule",
    );
    let names: Vec<String> = access_rules::table
        .filter(access_rules::uuid.eq(rule))
        .select(access_rules::name)
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(names.len(), 1, "the rule is still there");
    assert_ne!(names[0], "renamed");
    test_db::cleanup(&mut conn).await;
}

/// The catalogue cannot be read (web's database is unreachable): no rule
/// is created, the form says to try again, and the tool matrix shows no
/// tool.
#[tokio::test]
#[serial]
async fn no_rule_is_created_while_the_catalogue_cannot_be_read() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ap_cat")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (ug, ag) = fresh_groups(&mut conn, asset.id).await;
    let name = unique_name("blind-rule");
    let server = bare(dead_pool(app), &admin, rules_rw());

    let r = post_form(
        app,
        &server,
        "/sessions/mcp/access",
        &[
            ("name", &name),
            ("user_group_id", &ug.to_string()),
            ("asset_group_id", &ag.to_string()),
            ("is_active", "on"),
            ("mcp_tool_mode[echo]", "allow"),
        ],
    )
    .await;
    assert_eq!(r.status_code().as_u16(), 303, "{}", r.text());
    assert!(
        flash_of(&r).contains("Nothing was saved, try again."),
        "{}",
        flash_of(&r)
    );
    let rules: i64 = access_rules::table
        .filter(access_rules::name.eq(&name))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(rules, 0);

    let r = server
        .get(&format!("/sessions/mcp/access/matrix?asset_group_id={ag}"))
        .await;
    assert_eq!(r.status_code().as_u16(), 200);
    assert!(!r.text().contains("echo"), "{}", r.text());
    test_db::cleanup(&mut conn).await;
}

// ============================================================= Connect

const JUSTIFICATION: &str = "coverage test: open a visit";

fn connect_perms() -> PermissionContext {
    PermissionContext {
        assets_connect_mcp: true,
        ..PermissionContext::default()
    }
}

async fn connect(app: &TestApp, server: &TestServer, asset: Uuid) -> TestResponse {
    post_form(
        app,
        server,
        &format!("/assets/{asset}/connect-mcp"),
        &[("justification", JUSTIFICATION)],
    )
    .await
}

async fn visits_of(conn: &mut vauban_web::db::DbConnection, user_id: i32) -> i64 {
    proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .count()
        .get_result(conn)
        .await
        .unwrap()
}

/// A user granted `echo` on a fresh MCP asset.
async fn connectable(app: &TestApp, tag: &str) -> (TestUser, vauban_web::models::asset::Asset) {
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name(tag)).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    (user, asset)
}

/// Connect refuses, with a sentence and no visit row, when the database
/// is unreachable, the asset is not MCP, the principal is no known user
/// (or not a UUID), the account is deactivated, or vauban-access cannot
/// check the access or compute the tools.
#[tokio::test]
#[serial]
async fn connect_refuses_what_it_cannot_check() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (user, asset) = connectable(app, "cn_ref").await;
    let state = app.app_state.clone();

    let r = connect(
        app,
        &bare(dead_pool(app), &user, connect_perms()),
        asset.uuid,
    )
    .await;
    assert_redirect(&r, "/assets", "Database unavailable");

    diesel::update(
        vauban_web::schema::assets::table.filter(vauban_web::schema::assets::id.eq(asset.id)),
    )
    .set(vauban_web::schema::assets::asset_type.eq("ssh"))
    .execute(&mut conn)
    .await
    .unwrap();
    let r = connect(
        app,
        &bare(state.clone(), &user, connect_perms()),
        asset.uuid,
    )
    .await;
    assert_redirect(&r, "/assets", "is not MCP");
    diesel::update(
        vauban_web::schema::assets::table.filter(vauban_web::schema::assets::id.eq(asset.id)),
    )
    .set(vauban_web::schema::assets::asset_type.eq("mcp"))
    .execute(&mut conn)
    .await
    .unwrap();

    let mut ghost = principal(&user);
    ghost.uuid = "not-a-uuid".into();
    let r = connect(
        app,
        &bare_as(state.clone(), ghost.clone(), connect_perms()),
        asset.uuid,
    )
    .await;
    assert_redirect(&r, "/assets", "Invalid user");
    ghost.uuid = Uuid::new_v4().to_string();
    let r = connect(
        app,
        &bare_as(state.clone(), ghost, connect_perms()),
        asset.uuid,
    )
    .await;
    assert_redirect(&r, "/assets", "User not found");

    let mut gone = state.clone();
    gone.access_client = dead_access();
    let r = connect(app, &bare(gone, &user, connect_perms()), asset.uuid).await;
    assert_redirect(&r, "/assets", "Access check failed");

    let mut no_tools = state.clone();
    no_tools.access_client = access_failing(app, |r| {
        matches!(r, AccessRequest::ComputeMcpEffectiveTools { .. })
    });
    let r = connect(app, &bare(no_tools, &user, connect_perms()), asset.uuid).await;
    assert_redirect(&r, "/assets", "Failed to resolve MCP tool whitelist");

    diesel::update(users::table.filter(users::id.eq(user.user.id)))
        .set(users::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    let r = connect(app, &bare(state, &user, connect_perms()), asset.uuid).await;
    assert_redirect(&r, "/assets", "Account deactivated");

    assert_eq!(visits_of(&mut conn, user.user.id).await, 0);
    test_db::cleanup(&mut conn).await;
}

/// A lock on `proxy_sessions` in `mode`, held by another connection,
/// with a second connection to cancel the statement that waits on it.
struct TableLock {
    conn: vauban_web::db::DbConnection,
    watch: vauban_web::db::DbConnection,
}

impl TableLock {
    async fn take(app: &TestApp, table: &str, mode: &str) -> Self {
        let mut conn = app.get_conn().await;
        diesel::sql_query("BEGIN").execute(&mut conn).await.unwrap();
        diesel::sql_query(format!("LOCK TABLE {table} IN {mode} MODE"))
            .execute(&mut conn)
            .await
            .unwrap();
        Self {
            conn,
            watch: app.get_conn().await,
        }
    }

    /// Cancel the first statement starting with `prefix` that waits.
    async fn cancel(&mut self, prefix: &str) {
        #[derive(diesel::QueryableByName)]
        struct Cancelled {
            #[diesel(sql_type = diesel::sql_types::BigInt)]
            n: i64,
        }
        for _ in 0..500 {
            let c: Cancelled = diesel::sql_query(
                "SELECT count(pg_cancel_backend(pid)) AS n FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock' \
                 AND query ILIKE $1",
            )
            .bind::<diesel::sql_types::Text, _>(format!("{prefix}%"))
            .get_result(&mut self.watch)
            .await
            .unwrap();
            if c.n > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no `{prefix}` statement waited on the locked table");
    }

    async fn release(mut self) {
        diesel::sql_query("COMMIT")
            .execute(&mut self.conn)
            .await
            .unwrap();
    }
}

/// The session limits cannot be read, or the visit row cannot be
/// written: Connect refuses with a constant sentence and leaves no row.
#[tokio::test]
#[serial]
async fn connect_refuses_when_the_visit_cannot_be_counted_or_written() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (user, asset) = connectable(app, "cn_db").await;
    let proxy = MockProxy::spawn(None, None);
    let server = bare(proxy.state(app), &user, connect_perms());

    let mut lock = TableLock::take(app, "proxy_sessions", "ACCESS EXCLUSIVE").await;
    let (r, ()) = tokio::join!(connect(app, &server, asset.uuid), async {
        lock.cancel("SELECT").await;
    });
    lock.release().await;
    assert_redirect(&r, "/assets", "Unable to start session");

    let mut lock = TableLock::take(app, "proxy_sessions", "SHARE").await;
    let (r, ()) = tokio::join!(connect(app, &server, asset.uuid), async {
        lock.cancel("INSERT").await;
    });
    lock.release().await;
    assert_redirect(&r, "/assets", "Failed to create session");
    assert_eq!(visits_of(&mut conn, user.user.id).await, 0);
    test_db::cleanup(&mut conn).await;
}

/// The session-token mint names no tool, or no tool list at all: the open
/// is refused before proxy-mcp is asked and the visit row is removed.
#[tokio::test]
#[serial]
async fn connect_refuses_a_ticket_minted_without_tools() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (user, asset) = connectable(app, "cn_mint").await;
    let proxy = MockProxy::spawn(None, None);
    for (tools, says) in [
        (
            Some(vec![]),
            "No MCP tools granted by access rules (empty whitelist)",
        ),
        (None, "Access did not return MCP effective_tools"),
    ] {
        let mut state = proxy.state(app);
        state.access_client = access_minting(app, tools);
        let r = connect(app, &bare(state, &user, connect_perms()), asset.uuid).await;
        assert_redirect(&r, "/assets", says);
    }
    assert_eq!(visits_of(&mut conn, user.user.id).await, 0);
    assert!(
        !proxy
            .received()
            .await
            .iter()
            .any(|m| matches!(m, Message::McpSessionOpen { .. })),
        "proxy-mcp was never asked"
    );
    test_db::cleanup(&mut conn).await;
}

/// A fake supervisor: every TCP connect is answered `success` with
/// `error`; `None` for `success` drops the link (the request fails).
pub(crate) fn supervisor(success: Option<bool>) -> Arc<vauban_web::ipc::SupervisorClient> {
    let (sup, web_side) = IpcChannel::pair().unwrap();
    let (read_fd, write_fd) = (web_side.read_fd(), web_side.write_fd());
    std::mem::forget(web_side);
    let (client, _boot) = vauban_web::ipc::SupervisorClient::new(read_fd, write_fd, None, None);
    match success {
        None => drop(sup),
        Some(success) => {
            std::thread::spawn(move || {
                while let Ok(msg) = sup.recv() {
                    if let Message::TcpConnectRequest {
                        request_id,
                        session_id,
                        ..
                    } = msg
                        && sup
                            .send(&Message::TcpConnectResponse {
                                request_id,
                                session_id,
                                success,
                                error: None,
                            })
                            .is_err()
                    {
                        break;
                    }
                }
            });
        }
    }
    Arc::new(client)
}

/// With a supervisor, the upstream TCP is brokered before the open: a
/// refused or failed broker refuses Connect (no row); a brokered one
/// opens the visit. With `[mcp] require_seal`, every approved tool of the
/// catalogue travels as require-plan.
#[tokio::test]
#[serial]
async fn connect_brokers_the_upstream_through_the_supervisor() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (user, asset) = connectable(app, "cn_sup").await;

    for (sup, says) in [
        (Some(false), "Failed to establish MCP upstream TCP"),
        (None, "MCP TcpConnect request failed"),
    ] {
        let proxy = MockProxy::spawn(None, None);
        let mut state = proxy.state(app);
        state.supervisor = Some(supervisor(sup));
        let r = connect(app, &bare(state, &user, connect_perms()), asset.uuid).await;
        assert_redirect(&r, "/assets", says);
    }
    assert_eq!(visits_of(&mut conn, user.user.id).await, 0);

    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.supervisor = Some(supervisor(Some(true)));
    state.config.mcp.require_seal = true;
    let r = connect(app, &bare(state, &user, connect_perms()), asset.uuid).await;
    assert_eq!(r.status_code().as_u16(), 200, "{}", r.text());
    assert!(r.text().contains("vbw_"), "the ticket page");
    let open = proxy
        .received()
        .await
        .into_iter()
        .find_map(|m| match m {
            Message::McpSessionOpen {
                require_seal,
                tool_constraints_json,
                ..
            } => Some((require_seal, tool_constraints_json)),
            _ => None,
        })
        .expect("the open reached proxy-mcp");
    assert!(open.0, "require_seal travels");
    let constraints: serde_json::Value = serde_json::from_str(&open.1).unwrap();
    assert_eq!(constraints["echo"]["require_plan"], true, "{constraints}");
    assert_eq!(visits_of(&mut conn, user.user.id).await, 1);
    test_db::cleanup(&mut conn).await;
}

/// proxy-mcp is gone when the visit opens: Connect says why and removes
/// the row.
#[tokio::test]
#[serial]
async fn connect_with_the_proxy_gone_removes_the_visit() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (user, asset) = connectable(app, "cn_gone").await;
    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(dead_proxy());
    let r = connect(app, &bare(state, &user, connect_perms()), asset.uuid).await;
    assert_eq!(r.status_code().as_u16(), 303, "{}", r.text());
    assert_eq!(location(&r), "/assets");
    assert!(!flash_of(&r).is_empty());
    assert_eq!(visits_of(&mut conn, user.user.id).await, 0);
    test_db::cleanup(&mut conn).await;
}

// ------------------------------------------------------------- hop 1

/// Hop 1 alone, fed a `vbn_` key and its MFA-verified principal.
fn hop1_as(state: AppState, user: &TestUser) -> TestServer {
    let principal = AuthUser {
        uuid: user.user.uuid.to_string(),
        username: user.user.username.clone(),
        mfa_verified: true,
        is_superuser: false,
        is_staff: false,
    };
    let key = vauban_web::middleware::api_key::ApiKeyAuth {
        key_uuid: Uuid::new_v4(),
        scopes: Vec::new(),
    };
    let perms = PermissionContext {
        assets_connect_mcp: true,
        ..PermissionContext::default()
    };
    let router = Router::new()
        .route(
            "/api/v1/mcp/sessions",
            post(vauban_web::handlers::api::mcp_sessions::open_mcp_session),
        )
        .layer(Extension(principal))
        .layer(Extension(perms))
        .layer(Extension(key))
        .with_state(state);
    TestServer::new(router).unwrap()
}

/// Attack: the account is deleted between the check of its key and the open.
/// It is refused, and no visit is written.
#[tokio::test]
#[serial]
async fn attack_hop1_of_an_account_just_deleted_is_refused() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let mut user = create_test_user(&mut conn, &app.auth_service, &unique_name("hp_gone")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    user.user.uuid = Uuid::new_v4();
    let server = hop1_as(app.app_state.clone(), &user);
    let body = serde_json::json!({"asset_id": asset.uuid, "justification": JUSTIFICATION});
    let resp = server.post("/api/v1/mcp/sessions").json(&body).await;
    assert_eq!(resp.status_code().as_u16(), 403, "{}", resp.text());
    assert!(resp.text().contains("User not found"), "{}", resp.text());
    let visits: i64 = proxy_sessions::table
        .filter(proxy_sessions::asset_id.eq(asset.id))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(visits, 0);
    test_db::cleanup(&mut conn).await;
}

/// An asset lookup the database fails is a server error, not a 404.
#[tokio::test]
#[serial]
async fn hop1_whose_asset_lookup_fails_is_a_server_error() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("hp_alk")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let server = hop1_as(app.app_state.clone(), &user);
    let mut lock = TableLock::take(app, "assets", "ACCESS EXCLUSIVE").await;
    let body = serde_json::json!({"asset_id": asset.uuid, "justification": JUSTIFICATION});
    let (resp, ()) = tokio::join!(
        async { server.post("/api/v1/mcp/sessions").json(&body).await },
        lock.cancel("SELECT \"assets\"")
    );
    lock.release().await;
    assert_eq!(resp.status_code().as_u16(), 500, "{}", resp.text());
    assert!(!resp.text().contains("Asset not found"), "{}", resp.text());
    assert_eq!(visits_of(&mut conn, user.user.id).await, 0);
    test_db::cleanup(&mut conn).await;
}

// ------------------------------------------------------------- control

/// Suspend and resume refuse a session that is not MCP, and with
/// proxy-mcp gone they refuse and leave the visit as it was; a state
/// notify web does not know is refused.
#[tokio::test]
#[serial]
async fn suspend_and_resume_need_an_mcp_visit_and_proxy_mcp() {
    use vauban_web::services::mcp_control::{
        apply_proxy_state_notify, resume_mcp_session, suspend_mcp_session,
    };
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("hp_ctl")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (ssh, _) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "ssh", "active").await;
    let (mcp, mcp_uuid) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let ssh: vauban_web::models::session::ProxySession = proxy_sessions::table
        .find(ssh)
        .first(&mut conn)
        .await
        .unwrap();
    let mcp: vauban_web::models::session::ProxySession = proxy_sessions::table
        .find(mcp)
        .first(&mut conn)
        .await
        .unwrap();
    let actor = user.user.uuid.to_string();

    let mut state = app.app_state.clone();
    state.proxy_mcp = None;
    let err = suspend_mcp_session(&state, &ssh, "r", &actor)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("only apply to MCP sessions"),
        "{err}"
    );
    let err = resume_mcp_session(&state, &ssh, &actor).await.unwrap_err();
    assert!(
        err.to_string().contains("only apply to MCP sessions"),
        "{err}"
    );
    let err = suspend_mcp_session(&state, &mcp, "r", &actor)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("vauban-proxy-mcp unavailable"),
        "{err}"
    );
    let err = resume_mcp_session(&state, &mcp, &actor).await.unwrap_err();
    assert!(
        err.to_string().contains("vauban-proxy-mcp unavailable"),
        "{err}"
    );
    let err = apply_proxy_state_notify(&state, &mcp_uuid.to_string(), "paused", "r")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("unknown MCP state notify status"),
        "{err}"
    );
    // Audit: what vauban-proxy-mcp says of another protocol's session
    // changes nothing: it could end or pause any session of the bastion.
    for said in ["suspended", "active", "terminated"] {
        apply_proxy_state_notify(&state, &ssh.uuid.to_string(), said, "r")
            .await
            .unwrap();
        let kept: (String, Option<String>) = proxy_sessions::table
            .find(ssh.id)
            .select((proxy_sessions::status, proxy_sessions::termination_reason))
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!(kept, ("active".to_string(), None), "{said}");
    }
    let status: String = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(mcp_uuid))
        .select(proxy_sessions::status)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(status, "active");
    test_db::cleanup(&mut conn).await;
}

/// A user in no group gets no rule's HITL or require-plan tools.
#[tokio::test]
#[serial]
async fn a_user_in_no_group_gets_no_rule_hitl_or_plan_tools() {
    use vauban_web::services::mcp_session::resolve_rule_gates;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let lone = create_test_user(&mut conn, &app.auth_service, &unique_name("hp_lone")).await;
    let member = create_test_user(&mut conn, &app.auth_service, &unique_name("hp_memb")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(
        &mut conn,
        member.user.id,
        &asset,
        &["echo"],
        &["echo"],
        false,
    )
    .await;
    assert!(
        resolve_rule_gates(&mut conn, lone.user.id, &asset)
            .await
            .unwrap()
            .hitl
            .is_empty()
    );
    assert!(
        resolve_rule_gates(&mut conn, lone.user.id, &asset)
            .await
            .unwrap()
            .plan
            .is_empty()
    );
    assert!(
        resolve_rule_gates(&mut conn, member.user.id, &asset)
            .await
            .unwrap()
            .hitl
            .contains("echo")
    );
    test_db::cleanup(&mut conn).await;
}
