//! E2E -- MCP requests whose database, access service or proxy lets them
//! down halfway, or answers something odd: each one is refused or says what
//! it does not know, and nothing is reported as done.
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum_test::TestServer;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use secrecy::ExposeSecret;
use serde_json::json;
use serial_test::serial;
use shared::messages::Message;
use uuid::Uuid;
use vauban_web::models::session::ProxySession;
use vauban_web::schema::{assets, proxy_sessions};
use vauban_web::services::{mcp_control, mcp_rule_prune, mcp_session};

use super::mcp_failure_paths_e2e_test::dead_pool;
use super::mcp_gaps_e2e_test::{
    MockProxy, access_with_diagnostic_token, grant, hop1, mcp_asset, stored_catalogue,
    supervisor_that_connects,
};
use super::mcp_recheck_paths_e2e_test::{capture, dead_access};
use super::mcp_session_control_e2e_test::Proxy;
use crate::common::{RowHold, TestApp, build_test_router, flash_of, test_db};
use crate::fixtures::{
    create_admin_user, create_test_session_with_uuid, create_test_user, unique_name,
};

/// Attack: a visit ends while someone suspends or resumes it. It stays
/// ended, and the answer does not say it was suspended nor resumed.
#[tokio::test]
#[serial]
async fn attack_a_visit_that_ends_meanwhile_is_neither_suspended_nor_resumed() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("lost_susp")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let actor = user.user.uuid.to_string();
    for (from, sentence) in [
        ("active", "session ended while suspending"),
        ("suspended", "session ended while resuming"),
    ] {
        let (id, _) =
            create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", from).await;
        let row = proxy_sessions::table.filter(proxy_sessions::id.eq(id));
        let session: ProxySession = row.first(&mut conn).await.unwrap();
        let state = MockProxy::spawn(None, None).state(app);
        let mut hold = RowHold::take(app, "proxy_sessions", id).await;
        let ask = async {
            if from == "active" {
                mcp_control::suspend_mcp_session(&state, &session, "ops", &actor).await
            } else {
                mcp_control::resume_mcp_session(&state, &session, &actor).await
            }
        };
        let end = async {
            hold.wait_for_waiter("UPDATE \"proxy_sessions\"").await;
            diesel::update(row)
                .set(proxy_sessions::status.eq("terminated"))
                .execute(hold.conn())
                .await
                .unwrap();
            hold.commit().await;
        };
        let (answer, ()) = tokio::join!(ask, end);
        let error = answer.unwrap_err().to_string();
        assert!(error.contains(sentence), "{error}");
        let now: ProxySession = row.first(&mut conn).await.unwrap();
        assert_eq!(now.status, "terminated");
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the proxy says a discovery worked and lists nothing readable, or
/// failed without saying why. The catalogue stays as it was, still approved.
#[tokio::test]
#[serial]
async fn attack_a_discovery_without_a_list_changes_no_catalogue() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("lost_disc_adm")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    for proxy in [
        MockProxy::spawn(None, None),
        MockProxy::spawn_without_list(),
        MockProxy::spawn_listing("{}"),
        MockProxy::spawn_listing("not json"),
    ] {
        let mut state = proxy.state(app);
        state.supervisor = Some(supervisor_that_connects());
        state.access_client = access_with_diagnostic_token(app.config.database.url.expose_secret());
        crate::common::fake_audit(&mut state, true);
        let server = TestServer::new(build_test_router(state)).unwrap();
        let csrf = app.generate_csrf_token();
        let r = server
            .post(&format!("/assets/manage/{}/discover-mcp-tools", asset.uuid))
            .add_header(AUTHORIZATION, app.auth_header(&admin.token))
            .add_header(COOKIE, format!("__vauban_csrf={csrf}"))
            .form(&[("csrf_token", csrf.as_str())])
            .await;
        assert!(
            flash_of(&r).contains(vauban_web::handlers::web::DISCOVERY_FAILED_MESSAGE),
            "{}",
            flash_of(&r)
        );
        assert_eq!(stored_catalogue(&mut conn, asset.id).await, ["echo"]);
        let kept: serde_json::Value = assets::table
            .filter(assets::id.eq(asset.id))
            .select(assets::connection_config)
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!(kept, asset.connection_config);
    }
    test_db::cleanup(&mut conn).await;
}

/// The rules could not be cleaned after a change: the log says which and
/// why, whichever of the database or the access service is away.
#[tokio::test]
#[serial]
async fn a_prune_that_fails_says_so_in_the_log() {
    let app = TestApp::spawn().await;
    let (logs, _guard) = capture();
    let mut no_access = app.app_state.clone();
    no_access.access_client = dead_access();
    mcp_rule_prune::prune_after_change(&no_access, vec![7], "test_change").await;
    let text = logs.text();
    assert!(text.contains("MCP rule tools prune failed"), "{text}");
    assert!(text.contains("test_change"), "{text}");

    mcp_rule_prune::prune_after_asset_change(&dead_pool(app), 7, "test_asset").await;
    let text = logs.text();
    assert!(text.contains("asset groups lookup failed"), "{text}");
    assert!(text.contains("test_asset"), "{text}");
}

/// Attack: whether a visit was cut cannot be read. That is an error, never
/// "it was not cut".
#[tokio::test]
#[serial]
async fn attack_an_unreadable_end_is_not_a_visit_left_uncut() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("lost_cut")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "terminated").await;
    let mut lock = RowHold::lock_table(app, "proxy_sessions").await;
    let (cut, ()) = tokio::join!(
        mcp_session::was_cut(&mut conn, user.user.id, visit),
        lock.cancel_waiter("SELECT \"proxy_sessions\"")
    );
    assert!(cut.is_err());
    lock.commit().await;
    assert!(
        mcp_session::was_cut(&mut conn, user.user.id, visit)
            .await
            .unwrap(),
        "ended without a reason of its own"
    );
    test_db::cleanup(&mut conn).await;
}

/// What a visit does past its envelope is what its asset says; a word nobody
/// knows is read as `throttle`.
#[tokio::test]
#[serial]
async fn a_visit_opens_with_the_envelope_reaction_of_its_asset() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("lost_env")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    for (kept, sent) in [
        (json!(" suspend "), "suspend"),
        (json!("alert"), "alert"),
        (json!("ignore"), "throttle"),
        (json!(1), "throttle"),
    ] {
        let mut cfg = asset.connection_config.clone();
        cfg["envelope_on_exceed"] = kept;
        diesel::update(assets::table.filter(assets::id.eq(asset.id)))
            .set(assets::connection_config.eq(&cfg))
            .execute(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
        let body = json!({"asset_id": asset.uuid, "justification": "envelope of the asset"});
        let resp = hop1(&server, app, &user, body).await;
        assert_eq!(resp.status_code().as_u16(), 200, "{}", resp.text());
        let opens: Vec<String> = proxy
            .received()
            .await
            .into_iter()
            .filter_map(|m| match m {
                Message::McpSessionOpen {
                    envelope_on_exceed, ..
                } => Some(envelope_on_exceed),
                _ => None,
            })
            .collect();
        assert_eq!(opens, [sent]);
    }
    test_db::cleanup(&mut conn).await;
}

/// The queue of approvals: a requester nobody knows is shown by their id; a
/// visit that cannot be read shows no queue at all; an asset whose name
/// cannot be read keeps its request on the page.
#[tokio::test]
#[serial]
async fn the_queue_never_hides_what_it_could_not_read() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("lost_hitl")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, admin.user.id, asset.id, "mcp", "active").await;
    let proxy = Proxy::new(app);
    let state = proxy.state.clone();
    let unknown = Uuid::new_v4().to_string();
    proxy
        .peer
        .send(&Message::McpHitlPendingNotify {
            session_id: visit.to_string(),
            pending_id: Uuid::new_v4().to_string(),
            tool: "echo".into(),
            args_blake3: "00".repeat(32),
            expires_at: (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc3339(),
            requester_user_id: unknown.clone(),
            requester_api_key_id: String::new(),
            plan_contract_json: String::new(),
            plan_story_json: String::new(),
            mandate_id: String::new(),
            sealed_digest: String::new(),
            arguments_view: String::new(),
        })
        .unwrap();
    let queue = state.proxy_mcp.clone().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while queue.list_hitl_pendings().is_empty() {
        assert!(std::time::Instant::now() < deadline, "not in the queue");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let server = TestServer::new(build_test_router(state)).unwrap();
    let page = || async {
        server
            .get("/sessions/mcp")
            .add_header(AUTHORIZATION, app.auth_header(&admin.token))
            .await
    };
    let shown = page().await.text();
    assert!(shown.contains(&unknown) && shown.contains(&asset.name));

    let mut lock = RowHold::lock_table(app, "proxy_sessions").await;
    let (refused, ()) = tokio::join!(page(), lock.cancel_waiter("SELECT \"proxy_sessions\""));
    lock.commit().await;
    assert_eq!(refused.status_code().as_u16(), 303);
    assert!(flash_of(&refused).contains("Failed to load HITL queue"));

    let mut lock = RowHold::lock_table(app, "assets").await;
    let (nameless, ()) = tokio::join!(page(), lock.cancel_waiter("SELECT \"assets\".\"name\""));
    lock.commit().await;
    let nameless = nameless.text();
    assert!(nameless.contains(&unknown) && nameless.contains("MCP asset"));
    test_db::cleanup(&mut conn).await;
}

/// Battle: several tasks update one visit at once, each with constraints too
/// large for one message, while it opens. The proxy reads every set whole:
/// no part of one lies between the parts of another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_large_constraints_of_one_visit_never_mix() {
    use shared::mcp_constraint_parts::{Assembler, INLINE_BYTES, parse_marker};
    use vauban_web::ipc::{McpSessionUpdateRequest, ProxyMcpClient};
    let (web_side, peer) = shared::ipc::IpcChannel::pair().unwrap();
    let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    const TASKS: usize = 4;
    const EACH: usize = 10;
    let reader = std::thread::spawn(move || {
        let (mut set, mut whole) = (Assembler::default(), 0);
        while whole < TASKS * EACH {
            match peer.recv().unwrap() {
                Message::McpSessionCards {
                    part, parts, chunk, ..
                } => set.add(part, parts, chunk).unwrap(),
                Message::McpSessionUpdate {
                    tool_constraints_json,
                    ..
                } => {
                    let (n, digest) = parse_marker(&tool_constraints_json).unwrap();
                    std::mem::take(&mut set).finish(n, &digest).unwrap();
                    whole += 1;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        whole
    });
    let senders: Vec<_> = (0..TASKS)
        .map(|task| {
            let client = client.clone();
            std::thread::spawn(move || {
                let letter = char::from(b'a' + task as u8).to_string();
                // Not the same number of parts for each.
                let json = letter.repeat(INLINE_BYTES * (task + 2));
                for _ in 0..EACH {
                    client
                        .update_session(McpSessionUpdateRequest {
                            session_id: "one-visit".into(),
                            allowed_tools: None,
                            tool_constraints_json: json.clone(),
                            envelope_max_calls: 1,
                            envelope_window_seconds: 1,
                            envelope_on_exceed: String::new(),
                            expires_at: None,
                        })
                        .unwrap();
                }
            })
        })
        .collect();
    for sender in senders {
        sender.join().unwrap();
    }
    assert_eq!(reader.join().unwrap(), TASKS * EACH);
}
