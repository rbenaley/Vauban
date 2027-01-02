//! Gaps (web): the MCP paths that had no end-to-end test.
//!
//! - hop 1 (`POST /api/v1/mcp/sessions`): one test per guard, and a
//!   refused or unreachable proxy leaves no `proxy_sessions` row;
//! - Connect (`POST /assets/{uuid}/connect-mcp`): its guards, same rule;
//! - the `McpSessionOpen` web actually sends to the proxy;
//! - the access recheck and the MCP recheck on a live visit, with a
//!   bystander visit that must stay untouched;
//! - the HITL page masks secrets found in a plan;
//! - a failed Discover shows a constant sentence, never the upstream text.
//!
//! A fake proxy is an `IpcChannel` peer on a thread: it records what web
//! sends and answers opens and discovers the way the test asks.
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Extension;
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use axum::routing::post;
use axum_test::{TestResponse, TestServer};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use serial_test::serial;
use shared::ipc::IpcChannel;
use shared::messages::Message;
use uuid::Uuid;
use vauban_web::auth::permissions::PermissionContext;
use vauban_web::ipc::{AccessIpcClient, ProxyMcpClient, SupervisorClient, VaultCryptoClient};
use vauban_web::middleware::auth::AuthUser;
use vauban_web::models::access_rule::NewAccessRule;
use vauban_web::models::asset::{Asset, AssetType, NewAsset, NewAssetAssetGroup};
use vauban_web::models::session::ProxySession;
use vauban_web::schema::{
    access_rules, api_keys, asset_asset_groups, asset_groups, assets, proxy_sessions, vauban_groups,
};

use crate::common::{TestApp, build_test_router, test_db};
use crate::fixtures::{
    TestUser, add_user_to_vauban_group, create_admin_user, create_test_asset_group,
    create_test_session_with_uuid, create_test_user, create_test_vauban_group, unique_name,
};

pub(crate) const PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const HOP1: &str = "/api/v1/mcp/sessions";
const GOOD_JUSTIFICATION: &str = "gap test: open a visit";

// ------------------------------------------------------------- fixtures

/// `connection_config` of an MCP asset whose catalogue approves `tools`.
pub(crate) fn catalogue(tools: &[&str]) -> Value {
    let entries: Vec<Value> = tools
        .iter()
        .map(|t| json!({"name": t, "description": format!("{t} tool"), "status": "approved"}))
        .collect();
    json!({
        "mcp_upstream_tls_spki": PIN,
        "allowed_tools": tools,
        "mcp_tool_catalog": entries,
    })
}

async fn insert_asset(
    conn: &mut vauban_web::db::DbConnection,
    asset_type: AssetType,
    cfg: Value,
) -> Asset {
    diesel::insert_into(assets::table)
        .values(&NewAsset {
            uuid: Uuid::new_v4(),
            name: unique_name("gap-asset"),
            hostname: format!("{}.mcp.test", unique_name("up")),
            port: 19001,
            asset_type,
            status: "online".into(),
            description: None,
            connection_config: cfg,
            created_by_id: None,
            updated_by_id: None,
            connection_username: String::new(),
        })
        .get_result(conn)
        .await
        .unwrap()
}

pub(crate) async fn mcp_asset(conn: &mut vauban_web::db::DbConnection, tools: &[&str]) -> Asset {
    insert_asset(conn, AssetType::Mcp, catalogue(tools)).await
}

/// A user group holding `user`, an asset group holding `asset`, and an
/// active MCP rule between them granting `tools`. Returns the rule uuid.
pub(crate) async fn grant(
    conn: &mut vauban_web::db::DbConnection,
    user_id: i32,
    asset: &Asset,
    tools: &[&str],
    hitl: &[&str],
    require_mfa: bool,
) -> Uuid {
    let ug = create_test_vauban_group(conn, &unique_name("gap-ug")).await;
    add_user_to_vauban_group(conn, user_id, &ug).await;
    let ug_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(ug))
        .select(vauban_groups::id)
        .first(conn)
        .await
        .unwrap();
    let ag = create_test_asset_group(conn, &unique_name("gap-ag")).await;
    let ag_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(ag))
        .select(asset_groups::id)
        .first(conn)
        .await
        .unwrap();
    diesel::insert_into(asset_asset_groups::table)
        .values(&NewAssetAssetGroup {
            asset_id: asset.id,
            asset_group_id: ag_id,
        })
        .execute(conn)
        .await
        .unwrap();
    let names = |list: &[&str]| -> Option<Vec<Option<String>>> {
        Some(list.iter().map(|t| Some(t.to_string())).collect())
    };
    let rule_uuid = Uuid::new_v4();
    diesel::insert_into(access_rules::table)
        .values(&NewAccessRule {
            uuid: rule_uuid,
            name: unique_name("gap-rule"),
            description: None,
            user_group_id: ug_id,
            asset_group_id: ag_id,
            allowed_protocols: vec![Some("mcp".into())],
            valid_from: None,
            valid_until: None,
            require_mfa,
            require_approval: false,
            max_session_duration: None,
            is_active: true,
            priority: 0,
            created_by_id: None,
            mcp_allowed_tools: names(tools),
            mcp_hitl_tools: if hitl.is_empty() { None } else { names(hitl) },
            mcp_require_plan_tools: None,
            mcp_drift_iam: "suspend_group".to_string(),
        })
        .execute(conn)
        .await
        .unwrap();
    rule_uuid
}

pub(crate) async fn rows_of(conn: &mut vauban_web::db::DbConnection, user_id: i32) -> i64 {
    proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .count()
        .get_result(conn)
        .await
        .unwrap()
}

pub(crate) async fn load(conn: &mut vauban_web::db::DbConnection, uuid: Uuid) -> ProxySession {
    proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(uuid))
        .first(conn)
        .await
        .unwrap()
}

fn error_of(resp: &TestResponse) -> String {
    let body: Value = serde_json::from_str(&resp.text()).unwrap_or(Value::Null);
    body["error"].as_str().unwrap_or("").to_string()
}

pub(crate) async fn hop1(
    server: &TestServer,
    app: &TestApp,
    user: &TestUser,
    body: Value,
) -> TestResponse {
    server
        .post(HOP1)
        .add_header(AUTHORIZATION, app.api_key_header(&user.api_key))
        .json(&body)
        .await
}

pub(crate) fn cookie(user: &TestUser, csrf: &str) -> String {
    format!("access_token={}; __vauban_csrf={csrf}", user.token)
}

/// POST Connect as HTMX: a refusal is a `200` with an error toast.
pub(crate) async fn connect(
    server: &TestServer,
    user: &TestUser,
    asset_uuid: Uuid,
    csrf_cookie: &str,
    csrf_form: &str,
    justification: &str,
) -> TestResponse {
    server
        .post(&format!("/assets/{asset_uuid}/connect-mcp"))
        .add_header(COOKIE, cookie(user, csrf_cookie))
        .add_header("HX-Request", "true")
        .form(&[("csrf_token", csrf_form), ("justification", justification)])
        .await
}

pub(crate) fn toast(resp: &TestResponse) -> String {
    resp.headers()
        .get("HX-Trigger")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// Connect refused with `message` as an error toast; no ticket page.
fn assert_connect_refused(resp: &TestResponse, message: &str) {
    assert_eq!(resp.status_code().as_u16(), 200, "{}", resp.text());
    let trigger = toast(resp);
    assert!(
        trigger.contains("showToast") && trigger.contains("\"error\""),
        "a refusal is an error toast: {trigger}"
    );
    assert!(
        trigger.contains(message),
        "toast must say {message:?}: {trigger}"
    );
    assert!(!resp.text().contains("vbw_"), "no ticket on a refusal");
}

// ------------------------------------------------------------ fake proxy

/// The listing of a proxy that says it worked and lists nothing.
const NO_LIST: &str = "no list";

/// Fake vauban-proxy-mcp. `open_error: None` accepts every open;
/// `Some(e)` refuses it with `e`. Every discover fails with
/// `discover_error`, unless built by [`MockProxy::spawn_listing`].
pub(crate) struct MockProxy {
    client: Arc<ProxyMcpClient>,
    log: Arc<Mutex<Vec<Message>>>,
}

impl MockProxy {
    pub(crate) fn spawn(open_error: Option<&str>, discover_error: Option<&str>) -> Self {
        Self::spawn_with(open_error, discover_error, None, None)
    }

    /// A proxy whose discover succeeds with this `tools/list` result.
    pub(crate) fn spawn_listing(tools_json: &str) -> Self {
        Self::spawn_with(None, None, Some(tools_json.to_string()), None)
    }

    /// A proxy whose discover succeeds and gives no list.
    pub(crate) fn spawn_without_list() -> Self {
        Self::spawn_listing(NO_LIST)
    }

    /// A proxy that accepts every open, but only once the test lets it:
    /// it names the visit on the returned receiver, then waits for one
    /// message on the returned sender before it answers.
    pub(crate) fn spawn_held() -> (
        Self,
        tokio::sync::mpsc::UnboundedReceiver<String>,
        std::sync::mpsc::Sender<()>,
    ) {
        Self::spawn_held_answering(None)
    }

    /// [`Self::spawn_held`], for a proxy that then refuses with `error`.
    pub(crate) fn spawn_held_answering(
        error: Option<&str>,
    ) -> (
        Self,
        tokio::sync::mpsc::UnboundedReceiver<String>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (opening, seen) = tokio::sync::mpsc::unbounded_channel();
        let (go, wait) = std::sync::mpsc::channel();
        let proxy = Self::spawn_with(error, None, None, Some((opening, wait)));
        (proxy, seen, go)
    }

    fn spawn_with(
        open_error: Option<&str>,
        discover_error: Option<&str>,
        listing: Option<String>,
        hold: Option<(
            tokio::sync::mpsc::UnboundedSender<String>,
            std::sync::mpsc::Receiver<()>,
        )>,
    ) -> Self {
        let (web_side, peer) = IpcChannel::pair().unwrap();
        let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
        std::mem::forget(web_side);
        let pump = Arc::clone(&client);
        tokio::spawn(async move { pump.process_incoming().await });
        let log = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&log);
        let open_error = open_error.map(str::to_string);
        let discover_error = discover_error.map(str::to_string);
        std::thread::spawn(move || {
            while let Ok(msg) = peer.recv() {
                if let (Message::McpSessionOpen { session_id, .. }, Some((opening, wait))) =
                    (&msg, &hold)
                {
                    let _ = opening.send(session_id.clone());
                    let _ = wait.recv_timeout(Duration::from_secs(10));
                }
                let reply = match &msg {
                    Message::McpSessionOpen {
                        request_id,
                        session_id,
                        ..
                    } => Some(Message::McpSessionOpened {
                        request_id: *request_id,
                        session_id: session_id.clone(),
                        success: open_error.is_none(),
                        error: open_error.clone(),
                    }),
                    Message::McpDiscover {
                        request_id,
                        session_id,
                        ..
                    } => Some(Message::McpDiscovered {
                        request_id: *request_id,
                        session_id: session_id.clone(),
                        success: listing.is_some(),
                        tools_json: listing.clone().filter(|l| l != NO_LIST),
                        error: discover_error.clone(),
                    }),
                    _ => None,
                };
                seen.lock().unwrap_or_else(|e| e.into_inner()).push(msg);
                if let Some(reply) = reply
                    && peer.send(&reply).is_err()
                {
                    break;
                }
            }
        });
        Self { client, log }
    }

    /// Everything web wrote to the proxy before this call. The pipe keeps
    /// order: a marker written now is seen after all of it, so a message
    /// that is absent was never sent (no fixed pause).
    pub(crate) async fn received(&self) -> Vec<Message> {
        let marker = format!("barrier-{}", Uuid::new_v4());
        self.client
            .ack_tool_drift(marker.clone(), String::new(), String::new(), String::new())
            .expect("the marker reaches the proxy");
        let is_marker = |m: &Message| matches!(m, Message::McpToolDefinitionDriftAck { asset_id, .. } if asset_id.starts_with("barrier-"));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            {
                let log = self.log.lock().unwrap_or_else(|e| e.into_inner());
                if log.iter().any(|m| {
                    matches!(m, Message::McpToolDefinitionDriftAck { asset_id, .. } if *asset_id == marker)
                }) {
                    return log.iter().filter(|m| !is_marker(m)).cloned().collect();
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the proxy never saw the marker"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    pub(crate) fn state(&self, app: &TestApp) -> vauban_web::AppState {
        let mut state = app.app_state.clone();
        state.proxy_mcp = Some(Arc::clone(&self.client));
        state
    }
}

pub(crate) fn terminates(msgs: &[Message]) -> Vec<(String, String)> {
    msgs.iter()
        .filter_map(|m| match m {
            Message::McpSessionTerminate {
                session_id, reason, ..
            } => Some((session_id.clone(), reason.clone())),
            _ => None,
        })
        .collect()
}

pub(crate) fn updates(msgs: &[Message]) -> Vec<(String, Option<Vec<String>>)> {
    msgs.iter()
        .filter_map(|m| match m {
            Message::McpSessionUpdate {
                session_id,
                allowed_tools,
                ..
            } => Some((session_id.clone(), allowed_tools.clone())),
            _ => None,
        })
        .collect()
}

// =================================================================== hop 1

/// A router with only hop 1, fed the principal and permissions the test
/// chooses. Reaches the handler's own guards that the API middleware
/// normally stands in front of.
fn bare_hop1(state: vauban_web::AppState, user: &TestUser, perms: PermissionContext) -> TestServer {
    let principal = AuthUser {
        uuid: user.user.uuid.to_string(),
        username: user.user.username.clone(),
        mfa_verified: true,
        is_superuser: false,
        is_staff: false,
    };
    let router = axum::Router::new()
        .route(
            HOP1,
            post(vauban_web::handlers::api::mcp_sessions::open_mcp_session),
        )
        .layer(Extension(principal))
        .layer(Extension(perms))
        .with_state(state);
    TestServer::new(router).unwrap()
}

#[tokio::test]
#[serial]
async fn hop1_without_connect_mcp_permission_is_refused() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_noperm")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;

    let server = bare_hop1(app.app_state.clone(), &user, PermissionContext::default());
    let resp = server
        .post(HOP1)
        .json(&json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION}))
        .await;
    assert_eq!(resp.status_code().as_u16(), 403, "{}", resp.text());
    assert!(
        error_of(&resp).contains("assets:connect_mcp"),
        "{}",
        resp.text()
    );
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

/// `[mcp] enabled = false` takes `assets:connect_mcp` away from every
/// key, and the handler checks the flag again on its own.
#[tokio::test]
#[serial]
async fn hop1_is_refused_when_mcp_is_disabled() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_off")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;

    let mut state = app.app_state.clone();
    state.config.mcp.enabled = false;
    let server = TestServer::new(build_test_router(state.clone())).unwrap();
    let body = json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION});
    let resp = hop1(&server, app, &user, body.clone()).await;
    assert_eq!(resp.status_code().as_u16(), 403, "{}", resp.text());
    assert!(
        error_of(&resp).contains("assets:connect_mcp"),
        "{}",
        resp.text()
    );

    // The handler's own check, with a permission context that says yes.
    let perms = PermissionContext {
        assets_connect_mcp: true,
        ..PermissionContext::default()
    };
    let resp = bare_hop1(state, &user, perms).post(HOP1).json(&body).await;
    assert_eq!(resp.status_code().as_u16(), 403, "{}", resp.text());
    assert!(
        error_of(&resp).contains("assets:connect_mcp"),
        "{}",
        resp.text()
    );
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

/// MCP is off: the asset list hides its servers, and an access to one cannot
/// be requested, which an administrator would approve for nothing. Both work
/// once MCP is on.
#[tokio::test]
#[serial]
async fn attack_no_access_is_requested_while_mcp_is_off() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_ask")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let rule = grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(rule)))
        .set(access_rules::require_approval.eq(true))
        .execute(&mut conn)
        .await
        .unwrap();
    let csrf = app.generate_csrf_token();
    let cookie = format!("access_token={}; __vauban_csrf={csrf}", user.token);
    for on in [false, true] {
        let mut state = app.app_state.clone();
        state.config.mcp.enabled = on;
        let server = TestServer::new(build_test_router(state)).unwrap();
        let list = server.get("/assets").add_header(COOKIE, &cookie).await;
        assert_eq!(list.status_code().as_u16(), 200);
        assert_eq!(list.text().contains(&asset.name), on);
        let api = server
            .get("/api/v1/assets?limit=1000")
            .add_header(AUTHORIZATION, app.api_key_header(&user.api_key))
            .await;
        assert_eq!(api.status_code().as_u16(), 200);
        assert_eq!(api.text().contains(&asset.name), on);
        let said = server
            .post("/sessions/request")
            .add_header(COOKIE, &cookie)
            .add_header("HX-Request", "true")
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("asset_uuid", asset.uuid.to_string().as_str()),
                ("session_type", "mcp"),
                ("justification", GOOD_JUSTIFICATION),
            ])
            .await
            .headers()
            .get("hx-trigger")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let expected = if on {
            "Access request submitted"
        } else {
            "No access rule grants you access"
        };
        assert!(said.contains(expected), "{on}: {said}");
        assert_eq!(rows_of(&mut conn, user.user.id).await, i64::from(on));
    }
    // Approved, then MCP is turned off: nothing offers to open it.
    diesel::update(proxy_sessions::table.filter(proxy_sessions::user_id.eq(user.user.id)))
        .set((
            proxy_sessions::status.eq("approved"),
            proxy_sessions::approved_at.eq(Some(chrono::Utc::now())),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    for on in [false, true] {
        let mut state = app.app_state.clone();
        state.config.mcp.enabled = on;
        let server = TestServer::new(build_test_router(state)).unwrap();
        let page = server
            .get("/sessions/my-requests")
            .add_header(COOKIE, &cookie)
            .await
            .text();
        assert!(page.contains(&asset.name));
        let connect = format!("data-connect-uuid=\"{}\"", asset.uuid);
        assert_eq!(page.contains(&connect), on);
        assert_eq!(page.contains("mcp-unavailable"), !on);
    }
    test_db::cleanup(&mut conn).await;
}

/// A JWT or a session cookie never opens hop 1: the API zone answers 401
/// before the handler, and the handler refuses a principal that did not
/// come with a `vbn_` key.
#[tokio::test]
#[serial]
async fn hop1_without_a_vbn_api_key_is_refused() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_jwt")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let body = json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION});

    let jwt = app
        .server
        .post(HOP1)
        .add_header(AUTHORIZATION, app.auth_header(&user.token))
        .json(&body)
        .await;
    assert_eq!(jwt.status_code().as_u16(), 401, "JWT: {}", jwt.text());
    let session_cookie = app
        .server
        .post(HOP1)
        .add_header(COOKIE, format!("access_token={}", user.token))
        .json(&body)
        .await;
    assert_eq!(
        session_cookie.status_code().as_u16(),
        401,
        "session cookie: {}",
        session_cookie.text()
    );

    let perms = PermissionContext {
        assets_connect_mcp: true,
        ..PermissionContext::default()
    };
    let resp = bare_hop1(app.app_state.clone(), &user, perms)
        .post(HOP1)
        .json(&body)
        .await;
    assert_eq!(resp.status_code().as_u16(), 403, "{}", resp.text());
    assert!(
        error_of(&resp).contains("requires a vbn_ API key"),
        "{}",
        resp.text()
    );
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn hop1_justification_outside_10_to_1000_characters_is_refused() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_just")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;

    for body in [
        json!({"asset_id": asset.uuid}),
        json!({"asset_id": asset.uuid, "justification": "too short"}),
        json!({"asset_id": asset.uuid, "justification": format!("  {}  ", "x".repeat(9))}),
        json!({"asset_id": asset.uuid, "justification": "y".repeat(1001)}),
    ] {
        let resp = hop1(&app.server, app, &user, body.clone()).await;
        assert_eq!(resp.status_code().as_u16(), 400, "{body}: {}", resp.text());
        assert!(
            error_of(&resp).contains("Justification is required for MCP sessions (10..1000"),
            "{}",
            resp.text()
        );
    }
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn hop1_unknown_asset_is_404() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_404")).await;
    let deleted = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &deleted, &["echo"], &[], false).await;
    diesel::update(assets::table.filter(assets::id.eq(deleted.id)))
        .set((
            assets::is_deleted.eq(true),
            assets::deleted_at.eq(Some(chrono::Utc::now())),
            assets::connection_config.eq(json!({})),
        ))
        .execute(&mut conn)
        .await
        .unwrap();

    for asset_id in [Uuid::new_v4(), deleted.uuid] {
        let resp = hop1(
            &app.server,
            app,
            &user,
            json!({"asset_id": asset_id, "justification": GOOD_JUSTIFICATION}),
        )
        .await;
        assert_eq!(resp.status_code().as_u16(), 404, "{}", resp.text());
        assert_eq!(error_of(&resp), "Asset not found");
    }
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn hop1_on_an_asset_that_is_not_mcp_is_refused() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_ssh")).await;
    let ssh = insert_asset(&mut conn, AssetType::Ssh, json!({})).await;
    grant(&mut conn, user.user.id, &ssh, &["echo"], &[], false).await;

    let resp = hop1(
        &app.server,
        app,
        &user,
        json!({"asset_id": ssh.uuid, "justification": GOOD_JUSTIFICATION}),
    )
    .await;
    assert_eq!(resp.status_code().as_u16(), 400, "{}", resp.text());
    assert!(error_of(&resp).contains("is not MCP"), "{}", resp.text());
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn hop1_without_an_access_rule_is_refused() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_norule")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    // A rule for somebody else on the same asset grants this user nothing.
    let other = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_other")).await;
    grant(&mut conn, other.user.id, &asset, &["echo"], &[], false).await;

    let resp = hop1(
        &app.server,
        app,
        &user,
        json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION}),
    )
    .await;
    assert_eq!(resp.status_code().as_u16(), 403, "{}", resp.text());
    assert_eq!(
        error_of(&resp),
        "No access rule grants you access to this asset"
    );
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

/// The proxy is unreachable (no proxy-mcp IPC under `cargo test`): the row
/// inserted before the open is deleted again. An MFA-gated rule does not
/// stop a `vbn_` key: the key's principal is MFA-verified by construction,
/// so the open goes as far as the proxy. (The handler's
/// `require_mfa && !mfa_verified` refusal cannot be reached over HTTP:
/// the `AuthUser` extractor already refuses a principal that is not
/// MFA-verified.)
#[tokio::test]
#[serial]
async fn hop1_with_the_proxy_unreachable_leaves_no_row() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    assert!(app.app_state.proxy_mcp.is_none());
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_down")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], true).await;

    let resp = hop1(
        &app.server,
        app,
        &user,
        json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION}),
    )
    .await;
    assert_eq!(resp.status_code().as_u16(), 500, "{}", resp.text());
    assert_eq!(error_of(&resp), "Internal server error");
    assert!(!resp.text().contains("vbw_"));
    assert_eq!(
        rows_of(&mut conn, user.user.id).await,
        0,
        "a failed open deletes the row it inserted"
    );

    test_db::cleanup(&mut conn).await;
}

/// The proxy answers the open with a refusal: no row is left, and the
/// proxy's text does not reach the agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn hop1_refused_by_the_proxy_leaves_no_row() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_refuse")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;

    let proxy = MockProxy::spawn(Some("upstream said NO-SUCH-TENANT-42"), None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let resp = hop1(
        &server,
        app,
        &user,
        json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION}),
    )
    .await;
    assert_eq!(resp.status_code().as_u16(), 500, "{}", resp.text());
    assert!(
        !resp.text().contains("NO-SUCH-TENANT-42"),
        "{}",
        resp.text()
    );
    let opened: Vec<String> = proxy
        .received()
        .await
        .into_iter()
        .filter_map(|m| match m {
            Message::McpSessionOpen { session_id, .. } => Some(session_id),
            _ => None,
        })
        .collect();
    assert_eq!(opened.len(), 1, "the open reached the proxy once");
    assert_eq!(
        rows_of(&mut conn, user.user.id).await,
        0,
        "the row of the refused open {} is deleted",
        opened[0]
    );

    test_db::cleanup(&mut conn).await;
}

/// An MCP asset whose hostname is a URL (`https://…`) is refused before
/// anything reaches the proxy: the upstream is always HTTPS to a bare
/// host, never a URL an administrator typed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn hop1_on_an_asset_whose_hostname_is_a_url_is_refused() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_url_host")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    for host in ["https://mcp.example", " HTTP://mcp.example"] {
        diesel::update(assets::table.filter(assets::id.eq(asset.id)))
            .set(assets::hostname.eq(host))
            .execute(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
        let resp = hop1(
            &server,
            app,
            &user,
            json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION}),
        )
        .await;
        assert!(
            resp.status_code().is_client_error(),
            "{host}: {} {}",
            resp.status_code(),
            resp.text()
        );
        assert!(
            resp.text().contains("hostname must be bare"),
            "{host}: refused for its URL, not for another reason: {}",
            resp.text()
        );
        assert!(
            proxy
                .received()
                .await
                .iter()
                .all(|m| !matches!(m, Message::McpSessionOpen { .. })),
            "{host}: nothing reaches the proxy"
        );
        assert_eq!(
            rows_of(&mut conn, user.user.id).await,
            0,
            "{host}: no visit stored"
        );
    }
    test_db::cleanup(&mut conn).await;
}

/// An asset that forwards identity sends its sealed signing key
/// before the open; a key in clear (saved without the vault) refuses the
/// open before anything reaches the proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn hop1_sends_the_sealed_identity_key_first_or_refuses() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_sign")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let sealed = "v1:U0VBTEVELVNFRUQtRk9SLVRFU1Q=";
    for (key, sent) in [
        (sealed, true),
        ("CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=", false),
    ] {
        let mut cfg = asset.connection_config.clone();
        cfg["forward_identity_headers"] = json!(true);
        cfg["identity_signing_key"] = json!(key);
        cfg["identity_public_key"] = json!(crate::common::identity_public_key());
        diesel::update(assets::table.filter(assets::id.eq(asset.id)))
            .set(assets::connection_config.eq(&cfg))
            .execute(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let state = proxy.state(app);
        let server = TestServer::new(build_test_router(state)).unwrap();
        let resp = hop1(
            &server,
            app,
            &user,
            json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION}),
        )
        .await;
        let msgs = proxy.received().await;
        if sent {
            assert_eq!(resp.status_code().as_u16(), 200, "{}", resp.text());
            let order: Vec<&str> = msgs
                .iter()
                .filter_map(|m| match m {
                    Message::McpSessionSigningKey { key_blob, .. } => {
                        assert_eq!(key_blob, sealed.as_bytes(), "ciphertext only");
                        Some("key")
                    }
                    Message::McpSessionOpen {
                        forward_identity_headers,
                        ..
                    } => {
                        assert!(forward_identity_headers);
                        Some("open")
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(order, ["key", "open"]);
        } else {
            assert!(resp.status_code().is_client_error(), "{}", resp.text());
            assert!(
                resp.text()
                    .contains(vauban_web::services::mcp_identity_key::NO_SEALED_KEY),
                "{}",
                resp.text()
            );
            assert!(
                !msgs.iter().any(|m| matches!(
                    m,
                    Message::McpSessionOpen { .. } | Message::McpSessionSigningKey { .. }
                )),
                "{msgs:?}"
            );
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// A fake vault: every encrypt answers an envelope derived from (never
/// containing) the plaintext.
pub(crate) fn fake_vault() -> Arc<VaultCryptoClient> {
    recording_fake_vault().0
}

/// What web asked the vault to seal: (verb, domain, asset id).
type SealRequests = Arc<Mutex<Vec<(String, String)>>>;

/// [`fake_vault`], recording each request.
fn recording_fake_vault() -> (Arc<VaultCryptoClient>, SealRequests) {
    let seen: SealRequests = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let (web_side, peer) = IpcChannel::pair().unwrap();
    let client = VaultCryptoClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    std::thread::spawn(move || {
        while let Ok(msg) = peer.recv() {
            let Message::VaultEncrypt {
                request_id,
                plaintext,
                domain,
            } = msg
            else {
                continue;
            };
            log.lock()
                .unwrap()
                .push((domain, plaintext.as_str().to_string()));
            {
                let ct = format!(
                    "v1:{}",
                    blake3::hash(plaintext.as_str().as_bytes()).to_hex()
                );
                let reply = Message::VaultEncryptResponse {
                    request_id,
                    ciphertext: Some(ct),
                    error: None,
                };
                if peer.send(&reply).is_err() {
                    break;
                }
            }
        }
    });
    (client, seen)
}

/// The audit lines of `action`, once at least `want` arrived, or what
/// arrived in 5 s.
pub(crate) async fn audited(
    audit: &crate::common::AuditLog,
    action: &str,
    want: usize,
) -> Vec<(shared::messages::AuditEventType, String)> {
    let needle = format!("\"action\":\"{action}\"");
    let mut lines = Vec::new();
    for _ in 0..100 {
        lines = audit
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, d)| d.contains(&needle))
            .cloned()
            .collect();
        if lines.len() >= want {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    lines
}

/// The identity key fields of an asset, as stored now.
async fn stored_identity_key(
    conn: &mut diesel_async::AsyncPgConnection,
    asset_id: i32,
) -> (Option<String>, Option<String>) {
    let cfg: Value = assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::connection_config)
        .first(conn)
        .await
        .unwrap();
    let field = |k: &str| cfg.get(k).and_then(Value::as_str).map(str::to_string);
    (field("identity_signing_key"), field("identity_public_key"))
}

/// Review: an asset that forwarded identity before signing keys
/// existed (no key) or saved without a vault (key in clear) is not broken
/// by the upgrade: its next visit seals the key, ships only ciphertext,
/// and the asset page then shows the public key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn hop1_seals_a_key_missing_since_before_keys_existed() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_seal")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let clear = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";
    for key in [None, Some(clear)] {
        let mut cfg = asset.connection_config.clone();
        cfg["forward_identity_headers"] = json!(true);
        if let Some(k) = key {
            cfg["identity_signing_key"] = json!(k);
            cfg["identity_public_key"] = json!("cHVibGlj");
        }
        diesel::update(assets::table.filter(assets::id.eq(asset.id)))
            .set(assets::connection_config.eq(&cfg))
            .execute(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let mut state = proxy.state(app);
        state.vault_client = Some(fake_vault());
        let audit = crate::common::fake_audit(&mut state, true);
        let server = TestServer::new(build_test_router(state)).unwrap();
        let resp = hop1(
            &server,
            app,
            &user,
            json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION}),
        )
        .await;
        assert_eq!(resp.status_code().as_u16(), 200, "{}", resp.text());
        let sealed_line = audited(&audit, "mcp_identity_key_sealed", 1)
            .await
            .pop()
            .expect("the sealing is audited");
        assert_eq!(
            sealed_line.0,
            shared::messages::AuditEventType::AssetUpdated
        );
        let (stored, public) = stored_identity_key(&mut conn, asset.id).await;
        let stored = stored.expect("a key is stored");
        assert!(stored.starts_with("v1:"), "sealed, never in clear");
        assert!(public.is_some(), "the asset page can show the public key");
        let shipped: Vec<Vec<u8>> = proxy
            .received()
            .await
            .into_iter()
            .filter_map(|m| match m {
                Message::McpSessionSigningKey { key_blob, .. } => Some(key_blob),
                _ => None,
            })
            .collect();
        assert_eq!(
            shipped,
            vec![stored.as_bytes().to_vec()],
            "the stored ciphertext only"
        );
    }

    test_db::cleanup(&mut conn).await;
}

/// SECURITY (ADR 015): an asset that holds a sealed Ed25519-only pair of an
/// earlier build. Without a vault its visit is refused and nothing reaches
/// the proxy; with one, the pair is replaced whole, audited as such, and the
/// proxy gets the new seed, never the former one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn attack_a_former_ed25519_pair_opens_no_visit_and_is_replaced() {
    use vauban_web::services::mcp_identity_key as key;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_former")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let former = "v1:Rk9STUVSLVNFRUQtRk9SLVRFU1Q=";
    let mut cfg = asset.connection_config.clone();
    cfg["forward_identity_headers"] = json!(true);
    cfg["identity_signing_key"] = json!(former);
    cfg["identity_public_key"] = json!("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
    diesel::update(assets::table.filter(assets::id.eq(asset.id)))
        .set(assets::connection_config.eq(&cfg))
        .execute(&mut conn)
        .await
        .unwrap();
    let body = json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION});

    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let resp = hop1(&server, app, &user, body.clone()).await;
    assert!(resp.status_code().is_client_error(), "{}", resp.text());
    assert!(resp.text().contains(key::NO_SEALED_KEY), "{}", resp.text());
    assert!(
        !proxy.received().await.iter().any(|m| matches!(
            m,
            Message::McpSessionOpen { .. } | Message::McpSessionSigningKey { .. }
        )),
        "nothing reaches the proxy"
    );

    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.vault_client = Some(fake_vault());
    let audit = crate::common::fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let resp = hop1(&server, app, &user, body).await;
    assert_eq!(resp.status_code().as_u16(), 200, "{}", resp.text());
    let (stored, public) = stored_identity_key(&mut conn, asset.id).await;
    let (stored, public) = (stored.unwrap(), public.unwrap());
    assert_ne!(stored, former);
    let now = json!({"identity_public_key": public});
    let line = audited(&audit, key::SEAL_ACTION, 1).await.pop().unwrap().1;
    let line: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(line["former_key_replaced"], true);
    assert_eq!(
        line["identity_public_key_sha256"],
        json!(key::identity_key_fingerprint(&now).expect("a composite key"))
    );
    let shipped: Vec<Vec<u8>> = proxy
        .received()
        .await
        .into_iter()
        .filter_map(|m| match m {
            Message::McpSessionSigningKey { key_blob, .. } => Some(key_blob),
            _ => None,
        })
        .collect();
    assert_eq!(shipped, vec![stored.into_bytes()]);
    test_db::cleanup(&mut conn).await;
}

/// Sealing a legacy key is audited first: refused by the audit, nothing
/// is stored and the visit is refused (no key to sign with); confirmed,
/// the key is stored and its line carries the fingerprint of the public key,
/// never the seed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn attack_a_legacy_key_seal_the_audit_refuses_is_not_stored() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_sealref")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let mut cfg = asset.connection_config.clone();
    cfg["forward_identity_headers"] = json!(true);
    diesel::update(assets::table.filter(assets::id.eq(asset.id)))
        .set(assets::connection_config.eq(&cfg))
        .execute(&mut conn)
        .await
        .unwrap();
    let body = json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION});

    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.vault_client = Some(fake_vault());
    let refused = crate::common::fake_audit_deciding(&mut state, |_, d| {
        !d.contains("mcp_identity_key_sealed")
    });
    let server = TestServer::new(build_test_router(state)).unwrap();
    let resp = hop1(&server, app, &user, body.clone()).await;
    assert!(resp.status_code().is_client_error(), "{}", resp.text());
    assert!(
        resp.text()
            .contains(vauban_web::services::mcp_identity_key::NO_SEALED_KEY),
        "{}",
        resp.text()
    );
    assert_eq!(stored_identity_key(&mut conn, asset.id).await, (None, None));
    assert_eq!(
        audited(&refused, "mcp_identity_key_sealed", 1).await.len(),
        1
    );
    assert!(
        !proxy
            .received()
            .await
            .iter()
            .any(|m| matches!(m, Message::McpSessionOpen { .. })),
        "no visit opened"
    );

    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.vault_client = Some(fake_vault());
    let audit = crate::common::fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let resp = hop1(&server, app, &user, body).await;
    assert_eq!(resp.status_code().as_u16(), 200, "{}", resp.text());
    let (stored, public) = stored_identity_key(&mut conn, asset.id).await;
    let line = audited(&audit, "mcp_identity_key_sealed", 1)
        .await
        .pop()
        .unwrap();
    let line: Value = serde_json::from_str(&line.1).unwrap();
    let now = json!({"identity_public_key": public});
    assert_eq!(
        line["identity_public_key_sha256"],
        json!(vauban_web::services::mcp_identity_key::identity_key_fingerprint(&now).unwrap())
    );
    assert_eq!(line["former_key_replaced"], false);
    assert!(!line.to_string().contains(stored.unwrap().as_str()));
    test_db::cleanup(&mut conn).await;
}

/// A vault that refuses every seal.
fn refusing_vault() -> Arc<VaultCryptoClient> {
    let (web_side, peer) = IpcChannel::pair().unwrap();
    let client = VaultCryptoClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    std::thread::spawn(move || {
        while let Ok(msg) = peer.recv() {
            let Message::VaultEncrypt { request_id, .. } = msg else {
                continue;
            };
            let reply = Message::VaultEncryptResponse {
                request_id,
                ciphertext: None,
                error: Some("refused by the test".into()),
            };
            if peer.send(&reply).is_err() {
                break;
            }
        }
    });
    client
}

/// Creating a forwarding MCP asset whose secrets the vault cannot seal
/// stores nothing: the identity seed is never written in clear.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn an_mcp_asset_the_vault_cannot_seal_is_not_created() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_noseal")).await;
    let mut state = app.app_state.clone();
    state.vault_client = Some(refusing_vault());
    let server = TestServer::new(build_test_router(state)).unwrap();
    let csrf = app.generate_csrf_token();
    let hostname = format!("{}.mcp.test", unique_name("noseal"));
    let name = unique_name("mcp-noseal");
    let resp = server
        .post("/assets/manage/new")
        .add_header(COOKIE, cookie(&admin, &csrf))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("name", name.as_str()),
            ("hostname", hostname.as_str()),
            ("port", "19001"),
            ("asset_type", "mcp"),
            ("status", "online"),
            ("mcp_forward_identity", "on"),
        ])
        .await;
    let flash = crate::common::flash_of(&resp);
    let refused = vauban_web::services::asset_credentials::VAULT_UNAVAILABLE_MESSAGE;
    assert!(flash.contains(refused), "{flash}");
    let n: i64 = assets::table
        .filter(assets::hostname.eq(&hostname))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(n, 0, "nothing stored");
    test_db::cleanup(&mut conn).await;
}

/// Saving a forwarding asset through the admin forms with a vault stores
/// its identity seed sealed, never in clear; the edit page shows the
/// public key. (Without a vault no key is stored: see
/// `mcp_asset_create_stores_identity_forwarding`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn a_forwarding_asset_saved_with_a_vault_stores_a_sealed_key() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_save")).await;
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.vault_client = Some(fake_vault());
    let server = TestServer::new(build_test_router(state)).unwrap();

    // Create, forwarding on.
    let csrf = app.generate_csrf_token();
    let hostname = format!("{}.mcp.test", unique_name("sealed"));
    let name = unique_name("mcp-sealed");
    let resp = server
        .post("/assets/manage/new")
        .add_header(COOKIE, cookie(&admin, &csrf))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("name", name.as_str()),
            ("hostname", hostname.as_str()),
            ("port", "19001"),
            ("asset_type", "mcp"),
            ("status", "online"),
            ("mcp_forward_identity", "on"),
        ])
        .await;
    assert!(
        matches!(resp.status_code().as_u16(), 302 | 303),
        "{}",
        resp.status_code()
    );
    let (id, uuid, port): (i32, Uuid, i32) = assets::table
        .filter(assets::hostname.eq(&hostname))
        .select((assets::id, assets::uuid, assets::port))
        .first(&mut conn)
        .await
        .unwrap();
    let (stored, public) = stored_identity_key(&mut conn, id).await;
    assert!(
        stored.expect("a key is stored").starts_with("v1:"),
        "sealed, never in clear"
    );
    let public = public.expect("the public key is kept");

    // Update with forwarding turned off then on: still sealed, same pair.
    for answer in ["off", "on"] {
        let csrf = app.generate_csrf_token();
        let port = port.to_string();
        let resp = server
            .post(&format!("/assets/manage/{uuid}/edit"))
            .add_header(COOKIE, cookie(&admin, &csrf))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", name.as_str()),
                ("hostname", hostname.as_str()),
                ("port", port.as_str()),
                ("status", "online"),
                ("mcp_forward_identity", answer),
            ])
            .await;
        assert!(
            matches!(resp.status_code().as_u16(), 302 | 303),
            "{}",
            resp.status_code()
        );
        let (stored, kept) = stored_identity_key(&mut conn, id).await;
        assert!(
            stored.expect("the key stays").starts_with("v1:"),
            "{answer}: sealed"
        );
        assert_eq!(
            kept.as_deref(),
            Some(public.as_str()),
            "{answer}: same pair"
        );
    }
    let page = server
        .get(&format!("/assets/manage/{uuid}/edit"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(page.contains(&public), "the edit page shows the public key");
    test_db::cleanup(&mut conn).await;
}

/// SECURITY: an MCP asset's identity seed and upstream bearer are encrypted
/// with the label of that asset and of what each is for, when the admin
/// forms save it: without it the MCP proxy refuses them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn an_mcp_assets_secrets_are_sealed_for_the_asset() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_bind")).await;
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    let (vault, seen) = recording_fake_vault();
    state.vault_client = Some(vault);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let csrf = app.generate_csrf_token();
    let hostname = format!("{}.mcp.test", unique_name("bound"));
    let name = unique_name("mcp-bound");
    let resp = server
        .post("/assets/manage/new")
        .add_header(COOKIE, cookie(&admin, &csrf))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("name", name.as_str()),
            ("hostname", hostname.as_str()),
            ("port", "19002"),
            ("asset_type", "mcp"),
            ("status", "online"),
            ("mcp_forward_identity", "on"),
        ])
        .await;
    assert!(
        matches!(resp.status_code().as_u16(), 302 | 303),
        "{}",
        resp.status_code()
    );
    let (id, uuid): (i32, Uuid) = assets::table
        .filter(assets::hostname.eq(&hostname))
        .select((assets::id, assets::uuid))
        .first(&mut conn)
        .await
        .unwrap();
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "the identity key alone");
        let (domain, text) = &seen[0];
        assert_eq!(domain, "credentials_mcp");
        let seed = shared::mcp_secret::unlabel(
            text,
            shared::mcp_secret::McpSecretKind::IdentityKey,
            &uuid.to_string(),
        );
        assert_eq!(seed.expect("labelled for this asset").len(), 88);
    }

    // A bearer provisioned in clear (lab, API) is sealed for the asset on
    // the next save.
    seen.lock().unwrap().clear();
    let mut cfg = stored_config(&mut conn, id).await;
    cfg["password"] = json!("sk-live-upstream");
    diesel::update(assets::table.filter(assets::id.eq(id)))
        .set(assets::connection_config.eq(&cfg))
        .execute(&mut conn)
        .await
        .unwrap();
    let csrf = app.generate_csrf_token();
    let resp = server
        .post(&format!("/assets/manage/{uuid}/edit"))
        .add_header(COOKIE, cookie(&admin, &csrf))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("name", name.as_str()),
            ("hostname", hostname.as_str()),
            ("port", "19002"),
            ("status", "online"),
            ("mcp_forward_identity", "on"),
        ])
        .await;
    assert!(
        matches!(resp.status_code().as_u16(), 302 | 303),
        "{}",
        resp.status_code()
    );
    assert_eq!(
        seen.lock().unwrap().clone(),
        vec![bearer_encryption(uuid, "sk-live-upstream")]
    );
    let cfg = stored_config(&mut conn, id).await;
    assert!(cfg["password"].as_str().unwrap().starts_with("v1:"));
    assert!(!cfg.to_string().contains("sk-live-upstream"));
    test_db::cleanup(&mut conn).await;
}

/// An asset's `connection_config` as stored now.
pub(crate) async fn stored_config(
    conn: &mut diesel_async::AsyncPgConnection,
    asset_id: i32,
) -> Value {
    assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::connection_config)
        .first(conn)
        .await
        .unwrap()
}

/// Battle: two first visits of a keyless asset at once seal one key; both
/// ship that same key, so the upstream trusts one public key. The order is
/// forced: both seals wait on the held row, so one lands and the other
/// loses and ships the key that landed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_two_first_visits_seal_one_key() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let a = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_seal_a")).await;
    let b = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_seal_b")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, a.user.id, &asset, &["echo"], &[], false).await;
    grant(&mut conn, b.user.id, &asset, &["echo"], &[], false).await;
    let mut cfg = asset.connection_config.clone();
    cfg["forward_identity_headers"] = json!(true);
    diesel::update(assets::table.filter(assets::id.eq(asset.id)))
        .set(assets::connection_config.eq(&cfg))
        .execute(&mut conn)
        .await
        .unwrap();
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.vault_client = Some(fake_vault());
    let audit = crate::common::fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let body = json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION});
    let mut hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    let release = async {
        hold.wait_for_waiters("UPDATE \"assets\"", 2).await;
        hold.commit().await;
    };
    let (ra, rb, ()) = tokio::join!(
        hop1(&server, app, &a, body.clone()),
        hop1(&server, app, &b, body.clone()),
        release
    );
    assert_eq!(
        audited(&audit, "mcp_identity_key_sealed", 2).await.len(),
        2,
        "both seals are audited before their write"
    );
    let lost = audited(&audit, "mcp_identity_key_sealed_not_applied", 1).await;
    assert_eq!(lost.len(), 1, "the seal that lost is corrected");
    let lost: Value = serde_json::from_str(&lost[0].1).unwrap();
    assert_eq!(lost["reason"], "asset_changed");
    assert_eq!(ra.status_code().as_u16(), 200, "{}", ra.text());
    assert_eq!(rb.status_code().as_u16(), 200, "{}", rb.text());
    let (stored, _) = stored_identity_key(&mut conn, asset.id).await;
    let stored = stored.expect("a key is stored");
    let shipped: Vec<Vec<u8>> = proxy
        .received()
        .await
        .into_iter()
        .filter_map(|m| match m {
            Message::McpSessionSigningKey { key_blob, .. } => Some(key_blob),
            _ => None,
        })
        .collect();
    assert_eq!(shipped.len(), 2);
    assert!(
        shipped.iter().all(|k| k == stored.as_bytes()),
        "both visits ship the one stored key"
    );
    test_db::cleanup(&mut conn).await;
}

/// A legacy key seal whose write fails (a database error) after its line
/// was confirmed: nothing stored, the visit refused, and the line
/// corrected (`mcp_identity_key_sealed_not_applied`, `database_error`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_legacy_key_seal_whose_write_fails_is_corrected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_sealdb")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let mut cfg = asset.connection_config.clone();
    cfg["forward_identity_headers"] = json!(true);
    diesel::update(assets::table.filter(assets::id.eq(asset.id)))
        .set(assets::connection_config.eq(&cfg))
        .execute(&mut conn)
        .await
        .unwrap();
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.vault_client = Some(fake_vault());
    // The correction itself is refused: it is only logged.
    let audit = crate::common::fake_audit_deciding(&mut state, |_, d| !d.contains("_not_applied"));
    let server = TestServer::new(build_test_router(state)).unwrap();
    let body = json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION});
    let mut hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    let fail = async {
        hold.cancel_waiter("UPDATE \"assets\"").await;
        hold.commit().await;
    };
    let (resp, ()) = tokio::join!(hop1(&server, app, &user, body), fail);
    assert!(!resp.status_code().is_success(), "{}", resp.text());
    assert_eq!(stored_identity_key(&mut conn, asset.id).await, (None, None));
    let fixed = audited(&audit, "mcp_identity_key_sealed_not_applied", 1).await;
    assert_eq!(fixed.len(), 1);
    let fixed: Value = serde_json::from_str(&fixed[0].1).unwrap();
    assert_eq!(fixed["reason"], "database_error");
    test_db::cleanup(&mut conn).await;
}

/// Item 3: what web sends the proxy on a granted open (`open_via_ipc`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn hop1_sends_the_proxy_the_open_it_granted() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_open")).await;
    let asset = mcp_asset(&mut conn, &["echo", "purge"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &["echo"], false).await;
    let key_uuid: Uuid = api_keys::table
        .filter(api_keys::user_id.eq(user.user.id))
        .select(api_keys::uuid)
        .first(&mut conn)
        .await
        .unwrap();

    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);
    let server = TestServer::new(build_test_router(state.clone())).unwrap();
    let justification = "  the open envelope reaches the proxy  ";
    let resp = hop1(
        &server,
        app,
        &user,
        json!({
            "asset_id": asset.uuid,
            "justification": justification,
            "requested_duration_seconds": 600,
        }),
    )
    .await;
    assert_eq!(resp.status_code().as_u16(), 200, "{}", resp.text());
    let body: Value = serde_json::from_str(&resp.text()).unwrap();
    let session_id = body["session_id"].as_str().unwrap().to_string();
    let bearer = body["bearer"].as_str().unwrap().to_string();
    assert!(bearer.starts_with("vbw_"));

    let opens: Vec<Message> = proxy
        .received()
        .await
        .into_iter()
        .filter(|m| matches!(m, Message::McpSessionOpen { .. }))
        .collect();
    assert_eq!(opens.len(), 1, "{opens:?}");
    let Message::McpSessionOpen {
        ipc_version,
        session_id: sent_session,
        asset_id,
        user_id,
        api_key_id,
        expires_at,
        vbw_hash,
        allowed_tools,
        tool_constraints_json,
        upstream_host,
        upstream_port,
        upstream_tls_spki_pin,
        justification: sent_justification,
        session_token,
        ..
    } = opens.into_iter().next().unwrap()
    else {
        unreachable!()
    };
    assert_eq!(ipc_version, 1);
    assert_eq!(sent_session, session_id);
    assert_eq!(asset_id, asset.uuid.to_string());
    assert_eq!(user_id, user.user.uuid.to_string());
    assert_eq!(
        api_key_id,
        key_uuid.to_string(),
        "the opener key, never the user"
    );
    assert_eq!(expires_at, body["expires_at"].as_str().unwrap());
    assert_eq!(vbw_hash, *blake3::hash(bearer.as_bytes()).as_bytes());
    assert!(!session_token.is_empty());
    assert_eq!(upstream_host, asset.hostname);
    assert_eq!(upstream_port, asset.port as u16);
    assert_eq!(upstream_tls_spki_pin.as_deref(), Some(PIN));
    assert_eq!(sent_justification, justification.trim());

    let effective = vauban_web::services::mcp_session::effective_tools_from_access(
        &state,
        &user.user.uuid.to_string(),
        &asset,
    )
    .await
    .unwrap();
    assert_eq!(effective, vec!["echo".to_string()]);
    assert_eq!(
        allowed_tools,
        Some(effective),
        "allowed tools = effective tools"
    );

    let constraints: Value = serde_json::from_str(&tool_constraints_json).unwrap();
    assert_eq!(constraints["echo"]["status"], "approved", "{constraints}");
    assert_eq!(constraints["echo"]["hitl"], true, "the rule's HITL travels");
    assert_eq!(constraints["echo"]["description"], "echo tool");
    assert!(
        constraints["purge"].get("description").is_none(),
        "a tool not granted carries no definition: {constraints}"
    );

    let row = load(&mut conn, Uuid::parse_str(&session_id).unwrap()).await;
    assert_eq!(row.status, "active");
    assert_eq!(row.user_id, user.user.id);
    assert_eq!(row.asset_id, asset.id);
    assert_eq!(row.justification.as_deref(), Some(justification.trim()));
    assert_eq!(
        row.expires_at
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        expires_at
    );
    assert_eq!(
        row.metadata["api_key_id"].as_str(),
        Some(key_uuid.to_string().as_str())
    );

    test_db::cleanup(&mut conn).await;
}

// ================================================================= Connect

/// A Connect user with a full MCP grant on a fresh asset.
async fn granted_connect(app: &TestApp, tag: &str) -> (TestUser, Asset) {
    let mut conn = app.get_conn().await;
    let user = create_admin_user(&mut conn, &app.auth_service, &unique_name(tag)).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    (user, asset)
}

#[tokio::test]
#[serial]
async fn connect_mcp_without_a_valid_csrf_token_is_refused() {
    let app = TestApp::spawn().await;
    let (user, asset) = granted_connect(app, "gap_c_csrf").await;
    let csrf = app.generate_csrf_token();
    let other = app.generate_csrf_token();

    for (in_cookie, in_form) in [
        ("", ""),
        (csrf.as_str(), ""),
        (csrf.as_str(), other.as_str()),
    ] {
        let resp = connect(
            &app.server,
            &user,
            asset.uuid,
            in_cookie,
            in_form,
            GOOD_JUSTIFICATION,
        )
        .await;
        assert_connect_refused(&resp, "Invalid CSRF token");
    }
    let mut conn = app.get_conn().await;
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

/// `[mcp] enabled = false`: no role holds `assets:connect_mcp`.
#[tokio::test]
#[serial]
async fn connect_mcp_without_permission_is_refused() {
    let app = TestApp::spawn().await;
    let (user, asset) = granted_connect(app, "gap_c_perm").await;
    let mut state = app.app_state.clone();
    state.config.mcp.enabled = false;
    let server = TestServer::new(build_test_router(state)).unwrap();
    let csrf = app.generate_csrf_token();

    let resp = connect(&server, &user, asset.uuid, &csrf, &csrf, GOOD_JUSTIFICATION).await;
    assert_connect_refused(&resp, "You do not have permission to open MCP sessions");
    let mut conn = app.get_conn().await;
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn connect_mcp_unknown_asset_is_refused() {
    let app = TestApp::spawn().await;
    let (user, _asset) = granted_connect(app, "gap_c_404").await;
    let csrf = app.generate_csrf_token();

    let resp = connect(
        &app.server,
        &user,
        Uuid::new_v4(),
        &csrf,
        &csrf,
        GOOD_JUSTIFICATION,
    )
    .await;
    assert_connect_refused(&resp, "Asset not found");
    let mut conn = app.get_conn().await;
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn connect_mcp_justification_outside_bounds_is_refused() {
    let app = TestApp::spawn().await;
    let (user, asset) = granted_connect(app, "gap_c_just").await;

    for justification in ["", "too short", &"z".repeat(1001)] {
        let csrf = app.generate_csrf_token();
        let resp = connect(&app.server, &user, asset.uuid, &csrf, &csrf, justification).await;
        assert_connect_refused(
            &resp,
            "Justification is required for MCP sessions (10..1000 characters)",
        );
    }
    let mut conn = app.get_conn().await;
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

/// A granted Connect whose open fails (proxy unreachable, then a proxy
/// that refuses) deletes the row it inserted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn connect_mcp_failed_open_leaves_no_row() {
    let app = TestApp::spawn().await;
    let (user, asset) = granted_connect(app, "gap_c_open").await;

    let csrf = app.generate_csrf_token();
    let resp = connect(
        &app.server,
        &user,
        asset.uuid,
        &csrf,
        &csrf,
        GOOD_JUSTIFICATION,
    )
    .await;
    assert_connect_refused(&resp, "MCP open requires proxy_mcp IPC");
    let mut conn = app.get_conn().await;
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    let proxy = MockProxy::spawn(Some("tenant closed"), None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let csrf = app.generate_csrf_token();
    let resp = connect(&server, &user, asset.uuid, &csrf, &csrf, GOOD_JUSTIFICATION).await;
    assert_connect_refused(&resp, "proxy-mcp refused open");
    assert!(
        proxy
            .received()
            .await
            .iter()
            .any(|m| matches!(m, Message::McpSessionOpen { .. })),
        "the open reached the proxy"
    );
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);

    test_db::cleanup(&mut conn).await;
}

/// The `Cache-Control` a response carries.
fn cache_control(resp: &TestResponse) -> Option<String> {
    resp.headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// Given a granted Connect, when the page shows the `vbw_` ticket (full
/// page and HTMX), then no browser or proxy may keep it: `no-store`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn connect_mcp_ticket_page_is_never_stored() {
    let app = TestApp::spawn().await;
    let (user, asset) = granted_connect(app, "gap_c_store").await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();

    for htmx in [false, true] {
        let csrf = app.generate_csrf_token();
        let mut req = server
            .post(&format!("/assets/{}/connect-mcp", asset.uuid))
            .add_header(COOKIE, cookie(&user, &csrf));
        if htmx {
            req = req.add_header("HX-Request", "true");
        }
        let resp = req
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("justification", GOOD_JUSTIFICATION),
            ])
            .await;
        assert_eq!(resp.status_code().as_u16(), 200, "htmx={htmx}");
        assert!(
            resp.text().contains("vbw_"),
            "htmx={htmx}: the ticket page is shown"
        );
        assert_eq!(
            cache_control(&resp).as_deref(),
            Some("no-store"),
            "htmx={htmx}: the ticket page is never stored"
        );
    }

    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Given a granted hop 1, when the JSON carries the `vbw_` bearer, then it
/// is `no-store` by the handler itself, not only by the API middleware.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn hop1_ticket_response_is_never_stored() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_h_store")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();

    let resp = hop1(
        &server,
        app,
        &user,
        json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION}),
    )
    .await;
    assert_eq!(resp.status_code().as_u16(), 200, "{}", resp.text());
    assert!(resp.text().contains("vbw_"));
    assert_eq!(cache_control(&resp).as_deref(), Some("no-store"));

    test_db::cleanup(&mut conn).await;
}

// ================================================================= recheck

/// Two users on one asset, each with a live visit and an MCP rule
/// granting `echo` and `purge`. `target` is the one the test changes.
struct TwoVisits {
    target_rule: Uuid,
    target_visit: Uuid,
    bystander_visit: Uuid,
}

async fn two_visits(app: &TestApp) -> TwoVisits {
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let asset = mcp_asset(&mut conn, &["echo", "purge"]).await;
    let target = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_rt")).await;
    let bystander = create_test_user(&mut conn, &app.auth_service, &unique_name("gap_rb")).await;
    let target_rule = grant(
        &mut conn,
        target.user.id,
        &asset,
        &["echo", "purge"],
        &[],
        false,
    )
    .await;
    grant(
        &mut conn,
        bystander.user.id,
        &asset,
        &["echo", "purge"],
        &[],
        false,
    )
    .await;
    let (_, target_visit) =
        create_test_session_with_uuid(&mut conn, target.user.id, asset.id, "mcp", "active").await;
    let (_, bystander_visit) =
        create_test_session_with_uuid(&mut conn, bystander.user.id, asset.id, "mcp", "active")
            .await;
    TwoVisits {
        target_rule,
        target_visit,
        bystander_visit,
    }
}

fn tools_of(list: &[&str]) -> Option<Vec<String>> {
    Some(list.iter().map(|t| t.to_string()).collect())
}

fn sorted(tools: Option<Vec<String>>) -> Option<Vec<String>> {
    tools.map(|mut t| {
        t.sort();
        t
    })
}

/// A tool taken off the rule: the next MCP recheck pushes the narrower
/// whitelist to that visit only; the bystander keeps both tools.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn mcp_recheck_run_once_shrinks_the_changed_visit_only() {
    let app = TestApp::spawn().await;
    let v = two_visits(app).await;
    let mut conn = app.get_conn().await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(v.target_rule)))
        .set(access_rules::mcp_allowed_tools.eq(Some(vec![Some("echo".to_string())])))
        .execute(&mut conn)
        .await
        .unwrap();

    let proxy = MockProxy::spawn(None, None);
    let (updated, terminated) =
        vauban_web::services::mcp_recheck::run_once(&proxy.state(app)).await;
    assert_eq!((updated, terminated), (2, 0));

    let sent = proxy.received().await;
    assert!(terminates(&sent).is_empty(), "{sent:?}");
    let pushed = updates(&sent);
    let of = |sid: Uuid| -> Vec<Option<Vec<String>>> {
        pushed
            .iter()
            .filter(|(s, _)| *s == sid.to_string())
            .map(|(_, t)| sorted(t.clone()))
            .collect()
    };
    assert_eq!(of(v.target_visit), vec![tools_of(&["echo"])]);
    assert_eq!(of(v.bystander_visit), vec![tools_of(&["echo", "purge"])]);
    assert_eq!(load(&mut conn, v.target_visit).await.status, "active");
    assert_eq!(load(&mut conn, v.bystander_visit).await.status, "active");

    test_db::cleanup(&mut conn).await;
}

/// The rule is deactivated: the MCP recheck ends that visit (no tool left)
/// and tells the proxy; the bystander is only refreshed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn mcp_recheck_run_once_ends_the_visit_whose_rule_is_off() {
    let app = TestApp::spawn().await;
    let v = two_visits(app).await;
    let mut conn = app.get_conn().await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(v.target_rule)))
        .set(access_rules::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();

    let proxy = MockProxy::spawn(None, None);
    let (updated, terminated) =
        vauban_web::services::mcp_recheck::run_once(&proxy.state(app)).await;
    assert_eq!((updated, terminated), (1, 1));

    let target = load(&mut conn, v.target_visit).await;
    assert_eq!(target.status, "terminated");
    assert_eq!(
        target.termination_reason.as_deref(),
        Some("no_tools_granted")
    );
    assert!(target.disconnected_at.is_some());
    let bystander = load(&mut conn, v.bystander_visit).await;
    assert_eq!(bystander.status, "active");
    assert!(bystander.termination_reason.is_none());

    let sent = proxy.received().await;
    let cut = terminates(&sent);
    assert!(
        cut.iter().any(|(s, _)| *s == v.target_visit.to_string()),
        "{cut:?}"
    );
    assert!(
        !cut.iter().any(|(s, _)| *s == v.bystander_visit.to_string()),
        "{cut:?}"
    );
    assert!(
        updates(&sent)
            .iter()
            .all(|(s, _)| *s == v.bystander_visit.to_string()),
        "only the bystander is refreshed"
    );

    test_db::cleanup(&mut conn).await;
}

/// Separation of duties (review of the verification audit): a visit cut
/// by the recheck an administrator's change triggers keeps that
/// administrator as the author of the decision, so they can never review
/// its contestation; the background tick cuts without an author; a
/// second, stale cut never overwrites the first decision or its author.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn a_cut_the_recheck_makes_for_an_admin_change_keeps_that_author() {
    use vauban_web::services::mcp_recheck::{notify_policy_changed, run_once};
    let app = TestApp::spawn().await;
    let v = two_visits(app).await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_sod")).await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(v.target_rule)))
        .set(access_rules::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    let proxy = MockProxy::spawn(None, None);
    notify_policy_changed(&proxy.state(app), Some(admin.user.id)).await;
    let target = load(&mut conn, v.target_visit).await;
    assert_eq!(target.status, "terminated");
    assert_eq!(
        target.decision_by_id,
        Some(admin.user.id),
        "the admin made this cut"
    );
    let first = target.decision_id.clone().expect("a decision was minted");

    // A stale list cuts the same visit again: nothing is overwritten.
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(v.target_visit)))
        .set(proxy_sessions::status.eq("active"))
        .execute(&mut conn)
        .await
        .unwrap();
    run_once(&proxy.state(app)).await;
    let again = load(&mut conn, v.target_visit).await;
    assert_eq!(
        again.decision_id.as_deref(),
        Some(first.as_str()),
        "first decision kept"
    );
    assert_eq!(
        again.decision_by_id,
        Some(admin.user.id),
        "first author kept"
    );

    // The background tick (no change behind it) cuts without an author.
    diesel::update(access_rules::table.filter(access_rules::is_active.eq(true)))
        .set(access_rules::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    run_once(&proxy.state(app)).await;
    let bystander = load(&mut conn, v.bystander_visit).await;
    assert_eq!(bystander.status, "terminated");
    assert_eq!(bystander.decision_by_id, None, "automatic: no author");
    test_db::cleanup(&mut conn).await;
}

/// The access recheck (`policy_recheck`) on the same change: Access no
/// longer allows the target's visit, which is cut; the bystander stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn policy_recheck_cuts_the_visit_whose_rule_is_off_only() {
    use vauban_web::services::policy_recheck::{FailureTracker, recheck_tick};
    let app = TestApp::spawn().await;
    let v = two_visits(app).await;
    let mut conn = app.get_conn().await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(v.target_rule)))
        .set(access_rules::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();

    let proxy = MockProxy::spawn(None, None);
    let (cut, _filled, _resent) =
        recheck_tick(&proxy.state(app), &mut FailureTracker::default()).await;
    assert_eq!(cut, 1);

    let target = load(&mut conn, v.target_visit).await;
    assert_eq!(target.status, "terminated");
    assert!(
        target
            .termination_reason
            .as_deref()
            .is_some_and(|r| r.contains("access_revoked")),
        "{:?}",
        target.termination_reason
    );
    let bystander = load(&mut conn, v.bystander_visit).await;
    assert_eq!(bystander.status, "active");
    assert!(bystander.disconnected_at.is_none());

    let cut = terminates(&proxy.received().await);
    assert!(
        cut.iter().any(|(s, _)| *s == v.target_visit.to_string()),
        "{cut:?}"
    );
    assert!(
        !cut.iter().any(|(s, _)| *s == v.bystander_visit.to_string()),
        "{cut:?}"
    );

    test_db::cleanup(&mut conn).await;
}

// ==================================================================== HITL

/// The HITL page shows a plan's story and steps through
/// `redact_sensitive_json`: a step argument under a sensitive key name
/// (`password`, a nested `Authorization`) and a `Bearer …` in a story
/// field are shown as `***`, never raw; the other text is kept.
#[tokio::test]
#[serial]
async fn hitl_page_masks_secrets_in_the_plan() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_hok")).await;
    let requester = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_hreq")).await;

    let (web_side, peer) = IpcChannel::pair().unwrap();
    let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(Arc::clone(&client));
    let server = TestServer::new(build_test_router(state)).unwrap();

    let contract = json!({
        "steps": [{
            "step_id": "s1",
            "operation": "deploy_release",
            "mode": "literal",
            "intent": "roll out the fix",
            "arguments": {
                "target": "prod-eu",
                "password": "Pw-123-HITL",
                "headers": {"Authorization": "Bearer xyz-hitl-bearer"},
                "note": "release notes attached",
            }
        }]
    });
    let story = json!({
        "summary": "Deploy release 4.2 to prod-eu",
        "context": "login with Bearer story-bearer-77",
        "objective": "ship the fix",
        "risks": "a short outage",
    });
    let pending_id = Uuid::new_v4().to_string();
    peer.send(&Message::McpHitlPendingNotify {
        session_id: Uuid::new_v4().to_string(),
        pending_id: pending_id.clone(),
        tool: "deploy_release".into(),
        args_blake3: "00".into(),
        expires_at: (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
        requester_user_id: requester.user.uuid.to_string(),
        requester_api_key_id: String::new(),
        plan_contract_json: contract.to_string(),
        plan_story_json: story.to_string(),
        mandate_id: String::new(),
        sealed_digest: String::new(),
        arguments_view: String::new(),
    })
    .unwrap();
    for _ in 0..100 {
        if client.get_hitl_pending(&pending_id).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client.get_hitl_pending(&pending_id).is_some());

    let page = server
        .get("/sessions/mcp")
        .add_header(COOKIE, format!("access_token={}", approver.token))
        .await;
    assert_eq!(page.status_code().as_u16(), 200);
    let html = page.text();
    assert!(
        html.contains("Deploy release 4.2 to prod-eu"),
        "the story renders"
    );
    assert!(html.contains("deploy_release") && html.contains("prod-eu"));
    assert!(
        html.contains("release notes attached"),
        "other text is kept"
    );
    assert!(html.contains("login with Bearer ***"), "the story's bearer");
    assert!(html.contains("***"), "the masked values are shown masked");
    for secret in ["Pw-123-HITL", "xyz-hitl-bearer", "story-bearer-77"] {
        assert!(!html.contains(secret), "the HITL page leaks {secret}");
    }

    test_db::cleanup(&mut conn).await;
}

/// The approver and the requester both read the arguments of a waiting
/// call, as text: markup in them is never interpreted.
#[tokio::test]
#[serial]
async fn attack_the_hitl_page_shows_a_calls_arguments_as_text() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let approver =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_args_appr")).await;
    let requester =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_args_req")).await;
    let (web_side, peer) = IpcChannel::pair().unwrap();
    let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(Arc::clone(&client));
    let server = TestServer::new(build_test_router(state)).unwrap();
    let pending_id = Uuid::new_v4().to_string();
    peer.send(&Message::McpHitlPendingNotify {
        session_id: Uuid::new_v4().to_string(),
        pending_id: pending_id.clone(),
        tool: "delete_user".into(),
        args_blake3: "00".into(),
        expires_at: (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
        requester_user_id: requester.user.uuid.to_string(),
        requester_api_key_id: String::new(),
        plan_contract_json: String::new(),
        plan_story_json: String::new(),
        mandate_id: String::new(),
        sealed_digest: String::new(),
        arguments_view: "INCOMPLETE: cut\n{ user: admin-root <script>evil()</script> }".into(),
    })
    .unwrap();
    for _ in 0..100 {
        if client.get_hitl_pending(&pending_id).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for viewer in [&approver, &requester] {
        let html = server
            .get("/sessions/mcp")
            .add_header(COOKIE, format!("access_token={}", viewer.token))
            .await
            .text();
        assert_eq!(html.matches("mcp-hitl-arguments").count(), 1);
        assert!(html.contains("user: admin-root") && html.contains("INCOMPLETE: cut"));
        assert!(!html.contains("<script>evil()"), "shown, never run");
    }

    test_db::cleanup(&mut conn).await;
}

// ================================================================ Discover

/// Access client whose service mints a diagnostic token (the shared test
/// service is fail-closed on that verb) and answers the rest like the real
/// one, allowing every RBAC check. Lets a Discover reach the proxy.
pub(crate) fn access_with_diagnostic_token(database_url: &str) -> Arc<AccessIpcClient> {
    use diesel_async::AsyncPgConnection;
    use diesel_async::pooled_connection::AsyncDieselConnectionManager;
    use diesel_async::pooled_connection::deadpool::Pool;
    use shared::messages::{AccessRequest, AccessResponse, RbacResult};

    let (web_side, svc) = IpcChannel::pair().unwrap();
    let (read_fd, write_fd) = (web_side.read_fd(), web_side.write_fd());
    std::mem::forget(web_side);
    let url = database_url.to_string();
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
        while let Ok(msg) = svc.recv() {
            let reply = match msg {
                Message::AccessRequest {
                    request_id,
                    request: AccessRequest::IssueDiagnosticToken { .. },
                } => Message::AccessResponse {
                    request_id,
                    response: AccessResponse::SessionTokenIssued {
                        token: vec![7u8; 32],
                        require_mfa: false,
                        require_approval: false,
                        max_session_duration: None,
                        effective_tools: None,
                    },
                },
                Message::AccessRequest {
                    request_id,
                    request,
                } => Message::AccessResponse {
                    request_id,
                    response: rt.block_on(vauban_access::handlers::handle_access_request(
                        &pool, request,
                    )),
                },
                Message::RbacCheck { request_id, .. } => Message::RbacResponse {
                    request_id,
                    result: RbacResult {
                        allowed: true,
                        reason: None,
                    },
                },
                _ => continue,
            };
            if svc.send(&reply).is_err() {
                break;
            }
        }
    });
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let client = AccessIpcClient::new(read_fd, write_fd).unwrap();
            tx.send(Arc::clone(&client)).unwrap();
            let _ = client.process_incoming().await;
        });
    });
    rx.recv().unwrap()
}

/// Fake supervisor that brokers every TCP connect.
pub(crate) fn supervisor_that_connects() -> Arc<SupervisorClient> {
    let (sup, web_side) = IpcChannel::pair().unwrap();
    let (read_fd, write_fd) = (web_side.read_fd(), web_side.write_fd());
    std::mem::forget(web_side);
    let (client, _boot) = SupervisorClient::new(read_fd, write_fd, None, None);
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
                        success: true,
                        error: None,
                    })
                    .is_err()
            {
                break;
            }
        }
    });
    Arc::new(client)
}

fn flash_cookie(resp: &TestResponse) -> String {
    resp.headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|c| c.to_str().ok())
        .find(|c| c.contains("__vauban_flash"))
        .and_then(|c| c.split(';').next())
        .unwrap_or_default()
        .to_string()
}

/// POST Discover, then open the page it redirects to with its flash.
/// Returns the page and the decoded flash.
async fn discover_and_follow(
    server: &TestServer,
    app: &TestApp,
    admin: &TestUser,
    asset: &Asset,
) -> (String, String) {
    let csrf = app.generate_csrf_token();
    let resp = server
        .post(&format!("/assets/manage/{}/discover-mcp-tools", asset.uuid))
        .add_header(COOKIE, cookie(admin, &csrf))
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert!(
        matches!(resp.status_code().as_u16(), 302 | 303),
        "{}",
        resp.status_code()
    );
    let location = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert_eq!(location, format!("/assets/manage/{}/edit", asset.uuid));
    let flash = flash_cookie(&resp);
    assert!(!flash.is_empty(), "Discover answers with a flash");
    let page = server
        .get(&location)
        .add_header(COOKIE, format!("access_token={}; {flash}", admin.token))
        .await;
    assert_eq!(page.status_code().as_u16(), 200);
    // The flash as the browser will read it: the cookie is base64, so a
    // leak is only visible once decoded.
    (page.text(), crate::common::flash_of(&resp))
}

/// The upstream server's error reaches web through the proxy; the admin
/// sees the constant sentence, never that text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn discover_failure_shows_the_constant_message_not_the_upstream_text() {
    use vauban_web::handlers::web::DISCOVERY_FAILED_MESSAGE;
    const UPSTREAM: &str = "UPSTREAM-SAYS-db-password-is-hunter2";

    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_disc")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;

    let proxy = MockProxy::spawn(None, Some(UPSTREAM));
    let mut state = proxy.state(app);
    state.supervisor = Some(supervisor_that_connects());
    state.access_client = access_with_diagnostic_token(app.config.database.url.expose_secret());
    let server = TestServer::new(build_test_router(state)).unwrap();

    let (html, flash) = discover_and_follow(&server, app, &admin, &asset).await;
    assert!(
        proxy
            .received()
            .await
            .iter()
            .any(|m| matches!(m, Message::McpDiscover { .. })),
        "the discover reached the proxy, which answered with the upstream text"
    );
    assert!(
        html.contains(DISCOVERY_FAILED_MESSAGE),
        "the admin sees the constant sentence"
    );
    assert!(!html.contains(UPSTREAM), "the page leaks the upstream text");
    assert!(
        flash.contains(DISCOVERY_FAILED_MESSAGE),
        "the flash is decoded: {flash}"
    );
    assert!(
        !flash.contains(UPSTREAM),
        "the flash leaks the upstream text"
    );

    test_db::cleanup(&mut conn).await;
}

/// Bench for a Discover that reaches a proxy answering `tools`.
pub(crate) fn discover_bench(
    app: &TestApp,
    tools: &[&str],
) -> (TestServer, crate::common::AuditLog) {
    discover_bench_audited(app, tools, true)
}

/// The same, with an audit service that confirms (`accept`) or refuses.
fn discover_bench_audited(
    app: &TestApp,
    tools: &[&str],
    accept: bool,
) -> (TestServer, crate::common::AuditLog) {
    let listed: Vec<Value> = tools
        .iter()
        .map(|t| json!({"name": t, "description": "a tool", "inputSchema": {"type": "object"}}))
        .collect();
    discover_bench_listing(app, &json!({"result": {"tools": listed}}), accept)
}

/// The same, on the whole answer of the proxy.
pub(crate) fn discover_bench_listing(
    app: &TestApp,
    listing: &Value,
    accept: bool,
) -> (TestServer, crate::common::AuditLog) {
    let proxy = MockProxy::spawn_listing(&listing.to_string());
    let mut state = proxy.state(app);
    state.supervisor = Some(supervisor_that_connects());
    state.access_client = access_with_diagnostic_token(app.config.database.url.expose_secret());
    let log = crate::common::fake_audit(&mut state, accept);
    (TestServer::new(build_test_router(state)).unwrap(), log)
}

/// The tool names in an asset's stored catalogue.
pub(crate) async fn stored_catalogue(
    conn: &mut diesel_async::AsyncPgConnection,
    asset_id: i32,
) -> Vec<String> {
    let cfg = stored_config(conn, asset_id).await;
    vauban_web::services::mcp_discover::catalog_from_config(&cfg)
        .into_iter()
        .map(|t| t.name)
        .collect()
}

/// A Discover the proxy answers is audited (`mcp_discover`, with the
/// number of tools), then merged into the catalogue as stored now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn a_discovery_is_audited_then_written() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_disc_ok")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (server, log) = discover_bench(app, &["echo", "fresh"]);
    let csrf = app.generate_csrf_token();
    let resp = server
        .post(&format!("/assets/manage/{}/discover-mcp-tools", asset.uuid))
        .add_header(COOKIE, cookie(&admin, &csrf))
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    let flash = crate::common::flash_of(&resp);
    assert!(flash.contains("Discovery found 2 tool(s)"), "{flash}");
    assert!(
        stored_catalogue(&mut conn, asset.id)
            .await
            .contains(&"fresh".to_string())
    );
    let line = audited(&log, "mcp_discover", 1)
        .await
        .pop()
        .expect("audited");
    let line: Value = serde_json::from_str(&line.1).unwrap();
    assert_eq!(line["tools"], 2);
    test_db::cleanup(&mut conn).await;
}

/// Discover writes the catalogue only once the audit confirmed it:
/// refused, the asset keeps its catalogue and the administrator is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn discover_is_audited_before_the_catalogue_is_written() {
    use vauban_web::handlers::web::AUDIT_REFUSED_MESSAGE;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_disc_r")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (server, log) = discover_bench_audited(app, &["echo", "fresh"], false);
    let (_, flash) = discover_and_follow(&server, app, &admin, &asset).await;
    assert!(flash.contains(AUDIT_REFUSED_MESSAGE), "{flash}");
    assert_eq!(
        stored_catalogue(&mut conn, asset.id).await,
        vec!["echo".to_string()],
        "nothing written"
    );
    let asked = audited(&log, "mcp_discover", 1).await;
    assert_eq!(asked.len(), 1, "{asked:?}");
    let line: Value = serde_json::from_str(&asked[0].1).unwrap();
    assert_eq!(line["tools"], 2);
    test_db::cleanup(&mut conn).await;
}

/// Battle: the asset is removed while the Discover waits for its row.
/// The write fails, the administrator is told, and the audited line is
/// corrected (`mcp_discover_not_applied`, `database_error`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_discovery_that_loses_its_asset_saves_nothing() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_disc_l")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (server, log) = discover_bench(app, &["echo"]);
    let mut hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    let csrf = app.generate_csrf_token();
    let discover = server
        .post(&format!("/assets/manage/{}/discover-mcp-tools", asset.uuid))
        .add_header(COOKIE, cookie(&admin, &csrf))
        .form(&[("csrf_token", csrf.as_str())]);
    let other = async {
        hold.wait_for_waiter("UPDATE \"assets\"").await;
        diesel::sql_query("DELETE FROM assets WHERE id = $1")
            .bind::<diesel::sql_types::Integer, _>(asset.id)
            .execute(hold.conn())
            .await
            .unwrap();
        hold.commit().await;
    };
    let (resp, ()) = tokio::join!(discover, other);
    let flash = crate::common::flash_of(&resp);
    assert!(flash.contains("Failed to save discovered tools"), "{flash}");
    assert_eq!(audited(&log, "mcp_discover", 1).await.len(), 1);
    let fixed = audited(&log, "mcp_discover_not_applied", 1).await;
    assert_eq!(fixed.len(), 1, "the audited line is corrected");
    let fixed: Value = serde_json::from_str(&fixed[0].1).unwrap();
    assert_eq!(fixed["reason"], "database_error");
    test_db::cleanup(&mut conn).await;
}

/// Battle: another writer changes the catalogue each time the Discover
/// waits for the row. Nothing is stored and the administrator is asked to
/// try again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_discovery_that_keeps_losing_its_write_saves_nothing() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_disc_c")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (server, log) = discover_bench(app, &["echo", "fresh"]);
    let hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    let csrf = app.generate_csrf_token();
    let discover = server
        .post(&format!("/assets/manage/{}/discover-mcp-tools", asset.uuid))
        .add_header(COOKIE, cookie(&admin, &csrf))
        .form(&[("csrf_token", csrf.as_str())]);
    let other = crate::common::lose_asset_writes(
        hold,
        app,
        asset.id,
        vauban_web::models::asset::CONFIG_CAS_ATTEMPTS,
    );
    let (resp, ()) = tokio::join!(discover, other);
    let flash = crate::common::flash_of(&resp);
    assert!(
        flash.contains("The asset changed while tools were being discovered"),
        "{flash}"
    );
    let fixed = audited(&log, "mcp_discover_not_applied", 1).await;
    assert_eq!(fixed.len(), 1, "the audited line is corrected");
    let fixed: Value = serde_json::from_str(&fixed[0].1).unwrap();
    assert_eq!(fixed["reason"], "conflict");
    assert!(
        !stored_catalogue(&mut conn, asset.id)
            .await
            .contains(&"fresh".to_string())
    );
    test_db::cleanup(&mut conn).await;
}

/// Without proxy-mcp (as under `cargo test`), Discover fails on web's own
/// error; the page shows the same constant sentence, not that error.
#[tokio::test]
#[serial]
async fn discover_without_proxy_shows_the_constant_message() {
    use vauban_web::handlers::web::DISCOVERY_FAILED_MESSAGE;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_disc0")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;

    let (html, flash) = discover_and_follow(&app.server, app, &admin, &asset).await;
    assert!(html.contains(DISCOVERY_FAILED_MESSAGE));
    assert!(
        flash.contains(DISCOVERY_FAILED_MESSAGE),
        "the flash is decoded: {flash}"
    );
    for internal in ["requires proxy_mcp", "requires supervisor", "brokered FD"] {
        assert!(!html.contains(internal), "page leaks {internal:?}");
        assert!(!flash.contains(internal), "flash leaks {internal:?}");
    }

    test_db::cleanup(&mut conn).await;
}

// ======================================================= upstream secret
//
// An MCP server that refuses any call without a shared secret in
// `Authorization` is given that secret on the asset forms ("Upstream
// secret"). It is stored as `connection_config.password`, encrypted with a
// label naming the asset, never shown again, and shipped to the proxy
// only as that ciphertext (`credential_blob`) on every open and discovery.

/// The envelope [`fake_vault`] answers for `plaintext`.
fn fake_envelope(plaintext: &str) -> String {
    format!("v1:{}", blake3::hash(plaintext.as_bytes()).to_hex())
}

/// The text web encrypts for the upstream secret of `asset`.
fn labelled_bearer(asset: Uuid, secret: &str) -> String {
    format!("vauban-mcp-secret:v1:bearer:{asset}:{secret}")
}

/// What [`fake_vault`] makes of it: the `password` the row keeps.
fn stored_secret(asset: Uuid, secret: &str) -> String {
    fake_envelope(&labelled_bearer(asset, secret))
}

/// The one encryption a new upstream secret asks for.
fn bearer_encryption(asset: Uuid, secret: &str) -> (String, String) {
    (
        "credentials_mcp".to_string(),
        labelled_bearer(asset, secret),
    )
}

/// The upstream secrets the vault was asked to encrypt.
fn credential_seals(seen: &SealRequests) -> Vec<(String, String)> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(_, text)| text.contains(":bearer:"))
        .cloned()
        .collect()
}

/// POST the create form for an MCP asset with `extra` fields; returns the
/// response and the hostname used.
async fn post_mcp_create(
    server: &TestServer,
    app: &TestApp,
    user: &TestUser,
    extra: &[(&str, &str)],
) -> (TestResponse, String) {
    let csrf = app.generate_csrf_token();
    let hostname = format!("{}.mcp.test", unique_name("secret"));
    let name = unique_name("mcp-secret");
    let mut form = vec![
        ("csrf_token", csrf.as_str()),
        ("name", name.as_str()),
        ("hostname", hostname.as_str()),
        ("port", "19003"),
        ("asset_type", "mcp"),
        ("status", "online"),
        ("mcp_tls_spki", PIN),
    ];
    form.extend_from_slice(extra);
    let resp = server
        .post("/assets/manage/new")
        .add_header(COOKIE, cookie(user, &csrf))
        .form(&form)
        .await;
    (resp, hostname)
}

/// The created asset `(id, uuid, name)` of `hostname`.
async fn created(
    conn: &mut diesel_async::AsyncPgConnection,
    hostname: &str,
) -> (i32, Uuid, String) {
    assets::table
        .filter(assets::hostname.eq(hostname))
        .select((assets::id, assets::uuid, assets::name))
        .first(conn)
        .await
        .unwrap()
}

/// POST the edit form of an MCP asset with `extra` fields, the CSRF pair
/// given by `csrf_cookie` / `csrf_form`.
#[allow(clippy::too_many_arguments)]
async fn post_mcp_edit(
    server: &TestServer,
    user: &TestUser,
    uuid: Uuid,
    name: &str,
    hostname: &str,
    csrf_cookie: &str,
    csrf_form: &str,
    extra: &[(&str, &str)],
) -> TestResponse {
    let mut form = vec![
        ("csrf_token", csrf_form),
        ("name", name),
        ("hostname", hostname),
        ("port", "19003"),
        ("status", "online"),
    ];
    form.extend_from_slice(extra);
    server
        .post(&format!("/assets/manage/{uuid}/edit"))
        .add_header(COOKIE, cookie(user, csrf_cookie))
        .form(&form)
        .await
}

/// Given an admin and a vault, when an MCP asset is created with an
/// upstream secret, then its `password` is the ciphertext of the secret
/// labelled for that asset (the generic Secret field is ignored), and
/// neither the secret nor its ciphertext reaches a page or the API.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn an_upstream_secret_set_on_create_is_sealed_for_the_asset_and_never_shown() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("sec_create")).await;
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    let (vault, seen) = recording_fake_vault();
    state.vault_client = Some(vault);
    let server = TestServer::new(build_test_router(state)).unwrap();

    let (resp, hostname) = post_mcp_create(
        &server,
        app,
        &admin,
        &[
            ("mcp_upstream_secret", "sk-crm-create"),
            ("ssh_password", "typed-in-the-ssh-field"),
        ],
    )
    .await;
    assert!(
        matches!(resp.status_code().as_u16(), 302 | 303),
        "{}",
        crate::common::flash_of(&resp)
    );
    let (id, uuid, _) = created(&mut conn, &hostname).await;
    assert_eq!(
        credential_seals(&seen),
        vec![bearer_encryption(uuid, "sk-crm-create")],
        "one encryption, labelled for this asset"
    );
    let cfg = stored_config(&mut conn, id).await;
    let sealed = stored_secret(uuid, "sk-crm-create");
    assert_eq!(cfg["password"].as_str(), Some(sealed.as_str()));
    assert!(shared::vault_envelope::is_vault_envelope(&sealed));
    let raw = cfg.to_string();
    assert!(!raw.contains("sk-crm-create"), "never in clear: {raw}");
    assert!(!raw.contains("typed-in-the-ssh-field"), "{raw}");

    for page in [
        format!("/assets/manage/{uuid}/edit"),
        format!("/assets/manage/{uuid}"),
        "/assets/manage".to_string(),
    ] {
        let body = server
            .get(&page)
            .add_header(COOKIE, format!("access_token={}", admin.token))
            .await
            .text();
        assert!(!body.contains("sk-crm-create"), "{page} shows the secret");
        assert!(!body.contains(&sealed), "{page} shows the ciphertext");
    }
    let edit = server
        .get(&format!("/assets/manage/{uuid}/edit"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(edit.contains("Leave blank to keep current secret"));
    let api = server
        .get("/api/v1/assets")
        .add_header(AUTHORIZATION, app.auth_header(&admin.token))
        .await
        .text();
    assert!(!api.contains(&sealed), "the API shows the ciphertext");
    test_db::cleanup(&mut conn).await;
}

/// Given an MCP asset, when its edit page is opened then it has no
/// Account Name; when the form is saved without that field then the save
/// goes through and the stored account and configuration are unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn an_mcp_edit_has_no_account_name_and_saves_without_it() {
    use vauban_web::schema::assets::dsl as a;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("no_acct")).await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let (_, hostname) = post_mcp_create(&server, app, &admin, &[]).await;
    let (id, uuid, name) = created(&mut conn, &hostname).await;
    // An asset saved while the field was still on the form.
    diesel::update(a::assets.filter(a::id.eq(id)))
        .set(a::connection_username.eq("legacy"))
        .execute(&mut conn)
        .await
        .unwrap();
    let mut before = stored_config(&mut conn, id).await;
    // Any save drops this leftover of the create form, account or not.
    before.as_object_mut().unwrap().remove("auth_type");

    let csrf = app.generate_csrf_token();
    let page = server
        .get(&format!("/assets/manage/{uuid}/edit"))
        .add_header(COOKIE, cookie(&admin, &csrf))
        .await
        .text();
    assert!(page.contains("MCP transport"), "the MCP edit page");
    assert!(!page.contains("vbn_account") && !page.contains("Account Name"));

    let renamed = format!("{name}-renamed");
    let resp = post_mcp_edit(
        &server,
        &admin,
        uuid,
        &renamed,
        &hostname,
        &csrf,
        &csrf,
        &[],
    )
    .await;
    assert!(matches!(resp.status_code().as_u16(), 302 | 303));
    let (stored_name, account): (String, String) = a::assets
        .filter(a::id.eq(id))
        .select((a::name, a::connection_username))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(stored_name, renamed, "the save went through");
    assert_eq!(account, "legacy");
    assert_eq!(stored_config(&mut conn, id).await, before);
}

/// Attack: an account posted by hand for an MCP asset, under either name
/// of the field, is ignored on create and on edit: neither the column nor
/// the configuration keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn attack_an_account_posted_for_an_mcp_asset_is_ignored() {
    use vauban_web::schema::assets::dsl as a;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("fg_acct")).await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let forged = "forged-account";

    let (_, hostname) = post_mcp_create(&server, app, &admin, &[("ssh_username", forged)]).await;
    let (id, uuid, name) = created(&mut conn, &hostname).await;
    let account = a::assets
        .filter(a::id.eq(id))
        .select(a::connection_username);
    let stored: String = account.first(&mut conn).await.unwrap();
    assert_ne!(stored, forged, "create");
    let config = stored_config(&mut conn, id).await;
    assert!(!config.to_string().contains(forged), "create: {config}");

    for field in ["vbn_account", "ssh_username"] {
        let csrf = app.generate_csrf_token();
        let renamed = format!("{name}-{field}");
        let resp = post_mcp_edit(
            &server,
            &admin,
            uuid,
            &renamed,
            &hostname,
            &csrf,
            &csrf,
            &[(field, forged)],
        )
        .await;
        assert!(matches!(resp.status_code().as_u16(), 302 | 303));
        let (saved, after): (String, String) = a::assets
            .filter(a::id.eq(id))
            .select((a::name, a::connection_username))
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!(saved, renamed, "{field}: the save went through");
        assert_eq!(after, stored, "{field}");
        let config = stored_config(&mut conn, id).await;
        assert!(!config.to_string().contains(forged), "{field}: {config}");
    }
}

/// Given an asset with an upstream secret, when the edit form is saved
/// with the field blank the secret is kept (nothing re-sealed); with a new
/// value it is replaced, sealed for the asset; ticking "Remove upstream
/// secret" with a new value is refused; ticking it alone removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn an_upstream_secret_edit_blank_keeps_new_replaces_remove_drops() {
    use vauban_web::handlers::web::MCP_UPSTREAM_SECRET_REMOVE_AND_SET;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("sec_edit")).await;
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    let (vault, seen) = recording_fake_vault();
    state.vault_client = Some(vault);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let (_, hostname) =
        post_mcp_create(&server, app, &admin, &[("mcp_upstream_secret", "sk-first")]).await;
    let (id, uuid, name) = created(&mut conn, &hostname).await;
    let password = |cfg: &Value| cfg["password"].as_str().map(str::to_string);

    // Blank (absent, empty, spaces): kept, nothing sealed again.
    seen.lock().unwrap().clear();
    for extra in [
        vec![],
        vec![("vbn_upstream_secret", "")],
        vec![("vbn_upstream_secret", "   ")],
    ] {
        let csrf = app.generate_csrf_token();
        let resp = post_mcp_edit(
            &server, &admin, uuid, &name, &hostname, &csrf, &csrf, &extra,
        )
        .await;
        assert!(matches!(resp.status_code().as_u16(), 302 | 303));
        assert_eq!(
            password(&stored_config(&mut conn, id).await),
            Some(stored_secret(uuid, "sk-first")),
            "{extra:?}"
        );
    }
    assert!(
        credential_seals(&seen).is_empty(),
        "a blank field seals nothing"
    );

    // A new value replaces it, sealed for this asset.
    let csrf = app.generate_csrf_token();
    post_mcp_edit(
        &server,
        &admin,
        uuid,
        &name,
        &hostname,
        &csrf,
        &csrf,
        &[("vbn_upstream_secret", "sk-rotated")],
    )
    .await;
    assert_eq!(
        password(&stored_config(&mut conn, id).await),
        Some(stored_secret(uuid, "sk-rotated"))
    );
    assert_eq!(
        credential_seals(&seen),
        vec![bearer_encryption(uuid, "sk-rotated")]
    );

    // Remove ticked with a new value: refused, nothing changes.
    let csrf = app.generate_csrf_token();
    let resp = post_mcp_edit(
        &server,
        &admin,
        uuid,
        &name,
        &hostname,
        &csrf,
        &csrf,
        &[
            ("vbn_upstream_secret", "sk-third"),
            ("mcp_upstream_secret_remove", "on"),
        ],
    )
    .await;
    assert!(
        crate::common::flash_of(&resp).contains(MCP_UPSTREAM_SECRET_REMOVE_AND_SET),
        "{}",
        crate::common::flash_of(&resp)
    );
    assert_eq!(
        password(&stored_config(&mut conn, id).await),
        Some(stored_secret(uuid, "sk-rotated"))
    );

    // Remove alone: gone, the rest of the row kept.
    let csrf = app.generate_csrf_token();
    post_mcp_edit(
        &server,
        &admin,
        uuid,
        &name,
        &hostname,
        &csrf,
        &csrf,
        &[("mcp_upstream_secret_remove", "on")],
    )
    .await;
    let cfg = stored_config(&mut conn, id).await;
    assert!(cfg.get("password").is_none(), "{cfg}");
    assert_eq!(cfg["mcp_upstream_tls_spki"], PIN);
    let edit = server
        .get(&format!("/assets/manage/{uuid}/edit"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(!edit.contains("Remove upstream secret"));
    test_db::cleanup(&mut conn).await;
}

/// An MCP server moves with its upstream secret, on the form and on the API:
/// the pin protects it, and stays. The audit names both addresses. The server
/// that answers there with another certificate gets nothing: the visit is
/// refused with the sentence that says so, and the asset is marked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn attack_a_moved_mcp_server_gets_its_secret_only_with_the_accepted_certificate() {
    use shared::mcp_policy::{OPEN_CERTIFICATE_CHANGED, SERVER_CERTIFICATE_CHANGED};
    use vauban_web::models::asset::TrustAnchorFlag;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("sec_move")).await;
    let refusal = format!("{OPEN_CERTIFICATE_CHANGED}: detail of the handshake");
    let proxy = MockProxy::spawn(Some(&refusal), None);
    let mut state = proxy.state(app);
    state.vault_client = Some(fake_vault());
    let log = crate::common::fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let (_, hostname) =
        post_mcp_create(&server, app, &admin, &[("mcp_upstream_secret", "sk-first")]).await;
    let (id, uuid, name) = created(&mut conn, &hostname).await;
    let config = async |conn: &mut diesel_async::AsyncPgConnection| -> Value {
        assets::table
            .filter(assets::id.eq(id))
            .select(assets::connection_config)
            .first(conn)
            .await
            .unwrap()
    };
    // The form writes a server without an account its own way: as it is once
    // saved.
    let csrf = app.generate_csrf_token();
    post_mcp_edit(&server, &admin, uuid, &name, &hostname, &csrf, &csrf, &[]).await;
    let before = config(&mut conn).await;
    assert!(before["password"].is_string() && before["mcp_upstream_tls_spki"].is_string());

    let moved = format!("moved-{hostname}");
    let csrf = app.generate_csrf_token();
    post_mcp_edit(&server, &admin, uuid, &name, &moved, &csrf, &csrf, &[]).await;
    assert_eq!(created(&mut conn, &moved).await.0, id);
    assert_eq!(config(&mut conn).await, before, "by the form");
    let again = format!("again-{hostname}");
    let api = server
        .put(&format!("/api/v1/assets/manage/{uuid}"))
        .add_header(AUTHORIZATION, app.api_key_header(&admin.api_key))
        .json(&json!({"hostname": again, "port": 19999}))
        .await;
    assert_eq!(api.status_code().as_u16(), 200, "{}", api.text());
    assert_eq!(config(&mut conn).await, before, "by the API");

    let lines: Vec<Value> = log
        .lock()
        .unwrap()
        .iter()
        .map(|(_, details)| serde_json::from_str::<Value>(details).unwrap_or_default())
        .filter(|v| v["changes"]["mcp_upstream"].is_object())
        .collect();
    let hosts = |at: &str| -> Vec<String> {
        let host = |l: &Value| l["changes"]["mcp_upstream"][at]["host"].to_string();
        lines.iter().map(host).collect()
    };
    let quoted = |h: &str| format!("\"{}\"", h.to_lowercase());
    assert_eq!(hosts("before"), [quoted(&hostname), quoted(&moved)]);
    assert_eq!(hosts("after"), [quoted(&moved), quoted(&again)]);

    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("sec_open")).await;
    let mut listed = before.clone();
    for (key, value) in catalogue(&["echo"]).as_object().unwrap() {
        listed[key] = value.clone();
    }
    listed["mcp_upstream_tls_spki"] = before["mcp_upstream_tls_spki"].clone();
    diesel::update(assets::table.filter(assets::id.eq(id)))
        .set(assets::connection_config.eq(listed))
        .execute(&mut conn)
        .await
        .unwrap();
    let asset: vauban_web::models::asset::Asset = assets::table
        .filter(assets::id.eq(id))
        .select(<vauban_web::models::asset::Asset as diesel::SelectableHelper<diesel::pg::Pg>>::as_select())
        .first(&mut conn)
        .await
        .unwrap();
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let open = json!({"asset_id": uuid, "justification": GOOD_JUSTIFICATION});
    let resp = hop1(&server, app, &user, open).await;
    assert_eq!(resp.status_code().as_u16(), 503, "{}", resp.text());
    assert!(
        resp.text().contains(SERVER_CERTIFICATE_CHANGED),
        "{}",
        resp.text()
    );
    let pins: Vec<Option<String>> = proxy
        .received()
        .await
        .into_iter()
        .filter_map(|m| match m {
            Message::McpSessionOpen {
                upstream_tls_spki_pin,
                ..
            } => Some(upstream_tls_spki_pin),
            _ => None,
        })
        .collect();
    let pin = before["mcp_upstream_tls_spki"].as_str().map(str::to_string);
    assert_eq!(pins, [pin], "the proxy was told whom to expect");
    let after = config(&mut conn).await;
    assert!(TrustAnchorFlag::McpServerCertMismatch.is_raised(&after));
    let page = server
        .get(&format!("/assets/manage/{uuid}"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(
        page.contains("data-testid=\"identity-refused\""),
        "the page says so"
    );
    test_db::cleanup(&mut conn).await;
}

/// Given an asset whose upstream secret was set on the form, a Discover
/// and a visit open both hand the proxy the stored ciphertext as
/// `credential_blob`, byte for byte (the proxy opens it for this asset and
/// sends `Authorization: Bearer <secret>` upstream).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn discovery_and_a_visit_open_send_the_sealed_upstream_secret() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("sec_ship")).await;
    let listing = json!({"result": {"tools": [
        {"name": "echo", "description": "a tool", "inputSchema": {"type": "object"}}
    ]}})
    .to_string();
    let proxy = MockProxy::spawn_listing(&listing);

    // The admin forms and Discover.
    let mut admin_state = proxy.state(app);
    admin_state.vault_client = Some(fake_vault());
    admin_state.supervisor = Some(supervisor_that_connects());
    admin_state.access_client =
        access_with_diagnostic_token(app.config.database.url.expose_secret());
    let admin_server = TestServer::new(build_test_router(admin_state)).unwrap();
    let (_, hostname) = post_mcp_create(
        &admin_server,
        app,
        &admin,
        &[("mcp_upstream_secret", "sk-crm-ship")],
    )
    .await;
    let (id, uuid, _) = created(&mut conn, &hostname).await;
    let sealed = stored_secret(uuid, "sk-crm-ship");
    let csrf = app.generate_csrf_token();
    let resp = admin_server
        .post(&format!("/assets/manage/{uuid}/discover-mcp-tools"))
        .add_header(COOKIE, cookie(&admin, &csrf))
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert!(
        crate::common::flash_of(&resp).contains("Discovery found 1 tool(s)"),
        "{}",
        crate::common::flash_of(&resp)
    );
    let discovered: Vec<Vec<u8>> = proxy
        .received()
        .await
        .into_iter()
        .filter_map(|m| match m {
            Message::McpDiscover {
                credential_blob, ..
            } => Some(credential_blob),
            _ => None,
        })
        .collect();
    assert_eq!(discovered, vec![sealed.as_bytes().to_vec()]);

    // A visit: approve the tool and grant it, then open.
    let mut cfg = stored_config(&mut conn, id).await;
    let approved = catalogue(&["echo"]);
    cfg["allowed_tools"] = approved["allowed_tools"].clone();
    cfg["mcp_tool_catalog"] = approved["mcp_tool_catalog"].clone();
    diesel::update(assets::table.filter(assets::id.eq(id)))
        .set(assets::connection_config.eq(&cfg))
        .execute(&mut conn)
        .await
        .unwrap();
    let asset: Asset = assets::table
        .filter(assets::id.eq(id))
        .first(&mut conn)
        .await
        .unwrap();
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("sec_visit")).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let resp = hop1(
        &server,
        app,
        &user,
        json!({"asset_id": uuid, "justification": GOOD_JUSTIFICATION}),
    )
    .await;
    assert_eq!(resp.status_code().as_u16(), 200, "{}", resp.text());
    let opened: Vec<Vec<u8>> = proxy
        .received()
        .await
        .into_iter()
        .filter_map(|m| match m {
            Message::McpSessionOpen {
                credential_blob, ..
            } => Some(credential_blob),
            _ => None,
        })
        .collect();
    assert_eq!(opened, vec![sealed.as_bytes().to_vec()]);
    test_db::cleanup(&mut conn).await;
}

/// Attack: a user without asset management, or a post without a valid
/// CSRF token, cannot set or replace an upstream secret; a secret that
/// would inject a header line is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn a_non_admin_or_csrf_less_post_cannot_set_the_upstream_secret() {
    use vauban_web::handlers::web::MCP_UPSTREAM_SECRET_CONTROL_CHARS;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("sec_atk_a")).await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("sec_atk_u")).await;
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    let (vault, seen) = recording_fake_vault();
    state.vault_client = Some(vault);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let (_, hostname) =
        post_mcp_create(&server, app, &admin, &[("mcp_upstream_secret", "sk-admin")]).await;
    let (id, uuid, name) = created(&mut conn, &hostname).await;
    seen.lock().unwrap().clear();

    // A non-admin cannot create an asset carrying a secret ...
    let (_, other_host) = post_mcp_create(
        &server,
        app,
        &user,
        &[("mcp_upstream_secret", "sk-attacker")],
    )
    .await;
    let n: i64 = assets::table
        .filter(assets::hostname.eq(&other_host))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(n, 0, "a non-admin creates nothing");

    // ... nor replace one, and neither can a CSRF-less admin post.
    let good = app.generate_csrf_token();
    let other = app.generate_csrf_token();
    for (who, cookie_csrf, form_csrf) in [
        (&user, good.as_str(), good.as_str()),
        (&admin, good.as_str(), other.as_str()),
        (&admin, good.as_str(), ""),
    ] {
        post_mcp_edit(
            &server,
            who,
            uuid,
            &name,
            &hostname,
            cookie_csrf,
            form_csrf,
            &[("vbn_upstream_secret", "sk-attacker")],
        )
        .await;
        assert_eq!(
            stored_config(&mut conn, id).await["password"].as_str(),
            Some(stored_secret(uuid, "sk-admin").as_str())
        );
    }
    assert!(credential_seals(&seen).is_empty(), "nothing was sealed");

    // A line break would smuggle a header upstream: refused, on both forms.
    let injected = "sk\r\nX-Evil: 1";
    let csrf = app.generate_csrf_token();
    let resp = post_mcp_edit(
        &server,
        &admin,
        uuid,
        &name,
        &hostname,
        &csrf,
        &csrf,
        &[("vbn_upstream_secret", injected)],
    )
    .await;
    assert!(crate::common::flash_of(&resp).contains(MCP_UPSTREAM_SECRET_CONTROL_CHARS));
    let (resp, host) =
        post_mcp_create(&server, app, &admin, &[("mcp_upstream_secret", injected)]).await;
    assert!(crate::common::flash_of(&resp).contains(MCP_UPSTREAM_SECRET_CONTROL_CHARS));
    let n: i64 = assets::table
        .filter(assets::hostname.eq(&host))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(n, 0);
    assert_eq!(
        stored_config(&mut conn, id).await["password"].as_str(),
        Some(stored_secret(uuid, "sk-admin").as_str())
    );
    test_db::cleanup(&mut conn).await;
}

/// Attack: a plaintext upstream secret never goes out on IPC. Without a
/// vault the forms refuse to store one; a secret put in clear by another
/// path (lab, SQL) stops the open and the Discover before the proxy is
/// sent anything carrying it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn a_plaintext_upstream_secret_is_never_shipped_on_ipc() {
    use vauban_web::handlers::web::MCP_UPSTREAM_SECRET_NEEDS_VAULT;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("sec_clear")).await;
    let proxy = MockProxy::spawn_listing(r#"{"result":{"tools":[]}}"#);

    // No vault: the create and the edit refuse the secret.
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let (resp, host) =
        post_mcp_create(&server, app, &admin, &[("mcp_upstream_secret", "sk-clear")]).await;
    assert!(
        crate::common::flash_of(&resp).contains(MCP_UPSTREAM_SECRET_NEEDS_VAULT),
        "{}",
        crate::common::flash_of(&resp)
    );
    let n: i64 = assets::table
        .filter(assets::hostname.eq(&host))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(n, 0);
    let (_, host) = post_mcp_create(&server, app, &admin, &[]).await;
    let (id, uuid, name) = created(&mut conn, &host).await;
    let csrf = app.generate_csrf_token();
    let resp = post_mcp_edit(
        &server,
        &admin,
        uuid,
        &name,
        &host,
        &csrf,
        &csrf,
        &[("vbn_upstream_secret", "sk-clear")],
    )
    .await;
    assert!(crate::common::flash_of(&resp).contains(MCP_UPSTREAM_SECRET_NEEDS_VAULT));
    assert!(stored_config(&mut conn, id).await.get("password").is_none());

    // A secret in clear on the row: the open and the Discover stop first.
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let mut cfg = asset.connection_config.clone();
    cfg["password"] = json!("sk-clear");
    diesel::update(assets::table.filter(assets::id.eq(asset.id)))
        .set(assets::connection_config.eq(&cfg))
        .execute(&mut conn)
        .await
        .unwrap();
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("sec_clear_u")).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let resp = hop1(
        &server,
        app,
        &user,
        json!({"asset_id": asset.uuid, "justification": GOOD_JUSTIFICATION}),
    )
    .await;
    assert_ne!(resp.status_code().as_u16(), 200, "{}", resp.text());
    assert!(
        error_of(&resp).contains("must be vault-encrypted"),
        "{}",
        resp.text()
    );
    let mut admin_state = proxy.state(app);
    admin_state.supervisor = Some(supervisor_that_connects());
    admin_state.access_client =
        access_with_diagnostic_token(app.config.database.url.expose_secret());
    let admin_server = TestServer::new(build_test_router(admin_state)).unwrap();
    let csrf = app.generate_csrf_token();
    let r = admin_server
        .post(&format!("/assets/manage/{}/discover-mcp-tools", asset.uuid))
        .add_header(COOKIE, cookie(&admin, &csrf))
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert!(
        crate::common::flash_of(&r).contains(vauban_web::handlers::web::DISCOVERY_FAILED_MESSAGE)
    );
    let sent = proxy.received().await;
    assert!(
        !sent.iter().any(|m| matches!(
            m,
            Message::McpSessionOpen { .. } | Message::McpDiscover { .. }
        )),
        "{sent:?}"
    );
    assert!(
        !format!("{sent:?}").contains("sk-clear"),
        "the plaintext reached the proxy"
    );
    test_db::cleanup(&mut conn).await;
}

/// A Discover whose upstream lists no tool: the admin is told so and the
/// stored catalogue is left as it was.
#[tokio::test]
#[serial]
async fn discover_of_an_upstream_with_no_tool_says_so() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_d0")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (server, _log) = discover_bench(app, &[]);
    let (_, flash) = discover_and_follow(&server, app, &admin, &asset).await;
    assert!(
        flash.contains("Upstream MCP server returned no tools"),
        "{flash}"
    );
    assert_eq!(stored_catalogue(&mut conn, asset.id).await, vec!["echo"]);
    test_db::cleanup(&mut conn).await;
}

/// Discovery itself refuses an asset that is not MCP, and needs a
/// supervisor that brokers the upstream TCP: without one, with one that
/// refuses, or with one that is gone, nothing reaches proxy-mcp.
#[tokio::test]
#[serial]
async fn discovery_needs_an_mcp_asset_and_a_brokered_upstream() {
    use super::mcp_handler_paths_e2e_test::supervisor;
    use vauban_web::services::mcp_discover::discover_tools_from_upstream;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("gap_dsup")).await;
    let admin_uuid = admin.user.uuid.to_string();
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let ssh = insert_asset(&mut conn, AssetType::Ssh, json!({})).await;
    let proxy = MockProxy::spawn_listing(r#"{"result":{"tools":[]}}"#);
    let mut state = proxy.state(app);
    state.access_client = access_with_diagnostic_token(app.config.database.url.expose_secret());

    let err = discover_tools_from_upstream(&state, &ssh, &admin_uuid, "admin")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("only available for MCP assets"),
        "{err}"
    );
    state.supervisor = None;
    let err = discover_tools_from_upstream(&state, &asset, &admin_uuid, "admin")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("requires supervisor TcpConnect"),
        "{err}"
    );
    state.supervisor = Some(supervisor(Some(false)));
    let err = discover_tools_from_upstream(&state, &asset, &admin_uuid, "admin")
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("TcpConnect failed for MCP discover"),
        "{err}"
    );
    state.supervisor = Some(supervisor(None));
    let err = discover_tools_from_upstream(&state, &asset, &admin_uuid, "admin")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("MCP discover TcpConnect"), "{err}");
    assert!(
        !proxy
            .received()
            .await
            .iter()
            .any(|m| matches!(m, Message::McpDiscover { .. })),
        "nothing reached proxy-mcp"
    );
    test_db::cleanup(&mut conn).await;
}
