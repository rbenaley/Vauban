//! E2E -- what stands between an MCP open and its `vbw_` ticket.
//!
//! - "Require approval" on the access rule, on hop 1 and on Connect:
//!   without the caller's own live approved MCP request, no row, no
//!   message to the proxy, no ticket;
//! - a visit ended while the proxy opens it gives no ticket, its row
//!   stays, and the proxy is told to close it;
//! - the safety net resends the close of every MCP visit ended.
use axum::http::header::COOKIE;
use axum_test::{TestResponse, TestServer};
use chrono::{DateTime, Duration, Utc};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use serial_test::serial;
use shared::messages::{AccessRequest, Message};
use uuid::Uuid;
use vauban_web::models::asset::Asset;
use vauban_web::models::session::{NewProxySession, SessionType};
use vauban_web::schema::{access_rules, proxy_sessions};
use vauban_web::services::policy_recheck::{FailureTracker, recheck_tick};

use crate::common::{RowHold, TestApp, build_test_router, test_db};
use crate::fixtures::{TestUser, create_test_user, unique_name};
use crate::web::mcp_gaps_e2e_test::{
    MockProxy, connect, cookie, grant, hop1, load, mcp_asset, rows_of, terminates, toast,
};
use crate::web::mcp_handler_paths_e2e_test::{access_losing, supervisor};

const ASKED: &str = "what the caller typed at the open";
const APPROVED: &str = "what the approver read and approved";

/// A user and an MCP asset under a rule that requires an approval.
pub(crate) async fn scene(
    app: &TestApp,
    conn: &mut vauban_web::db::DbConnection,
    label: &str,
) -> (TestUser, Asset) {
    let user = create_test_user(conn, &app.auth_service, &unique_name(label)).await;
    let asset = mcp_asset(conn, &["echo"]).await;
    let rule = grant(conn, user.user.id, &asset, &["echo"], &[], false).await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(rule)))
        .set(access_rules::require_approval.eq(true))
        .execute(conn)
        .await
        .unwrap();
    (user, asset)
}

pub(crate) async fn request(
    conn: &mut AsyncPgConnection,
    user_id: i32,
    asset_id: i32,
    session_type: SessionType,
    status: &str,
    expires_at: DateTime<Utc>,
    max_session_duration: Option<i32>,
) -> Uuid {
    let uuid = Uuid::new_v4();
    diesel::insert_into(proxy_sessions::table)
        .values(&NewProxySession {
            uuid,
            user_id,
            asset_id,
            credential_id: "pending".into(),
            credential_username: "pending".into(),
            session_type,
            status: status.into(),
            client_ip: "127.0.0.1".parse().unwrap(),
            client_user_agent: None,
            proxy_instance: None,
            justification: Some(APPROVED.into()),
            is_recorded: false,
            metadata: json!({}),
            max_session_duration,
            industrial_protocol: None,
            ews_uuid: None,
            tunnel_target_addr: None,
            expires_at: Some(expires_at),
            connected_at: None,
        })
        .execute(conn)
        .await
        .unwrap();
    uuid
}

fn opens(msgs: &[Message]) -> usize {
    msgs.iter()
        .filter(|m| matches!(m, Message::McpSessionOpen { .. }))
        .count()
}

async fn web_connect(
    app: &TestApp,
    server: &TestServer,
    user: &TestUser,
    a: &Asset,
) -> TestResponse {
    let csrf = app.generate_csrf_token();
    connect(server, user, a.uuid, &csrf, &csrf, ASKED).await
}

pub(crate) async fn api_open(
    app: &TestApp,
    server: &TestServer,
    user: &TestUser,
    a: &Asset,
) -> TestResponse {
    hop1(
        server,
        app,
        user,
        json!({"asset_id": a.uuid, "justification": ASKED}),
    )
    .await
}

fn asks_for_a_request(resp: &TestResponse, asset: &Asset) {
    let trigger: Value = serde_json::from_str(&toast(resp)).unwrap_or_default();
    let detail = trigger
        .as_object()
        .and_then(|o| o.values().next())
        .cloned()
        .unwrap_or_default();
    assert_eq!(detail["asset_uuid"], asset.uuid.to_string(), "{trigger}");
    assert_eq!(detail["asset_type"], "mcp", "{trigger}");
    assert!(!resp.text().contains("vbw_"));
}

/// The defect: MCP opened without looking at "Require approval". Neither
/// no request, nor any request that is not the caller's own live approved
/// MCP request for this asset, opens a visit.
#[tokio::test]
#[serial]
async fn attack_no_mcp_visit_opens_without_the_callers_own_live_approval() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (user, asset) = scene(app, &mut conn, "gate_none").await;
    let (other, other_asset) = scene(app, &mut conn, "gate_other").await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let (uid, aid) = (user.user.id, asset.id);
    let later = Utc::now() + Duration::hours(1);
    let past = Utc::now() - Duration::minutes(1);

    let useless = [
        None,
        Some((uid, aid, SessionType::Mcp, "pending", later)),
        Some((uid, aid, SessionType::Mcp, "rejected", later)),
        Some((uid, aid, SessionType::Mcp, "approved", past)),
        Some((uid, aid, SessionType::Ssh, "approved", later)),
        Some((uid, other_asset.id, SessionType::Mcp, "approved", later)),
        Some((other.user.id, aid, SessionType::Mcp, "approved", later)),
    ];
    for case in useless {
        let label = format!("{case:?}");
        if let Some((u, a, kind, status, until)) = case {
            request(&mut conn, u, a, kind, status, until, None).await;
        }
        let before = rows_of(&mut conn, uid).await;

        let api = api_open(app, &server, &user, &asset).await;
        assert_eq!(api.status_code().as_u16(), 403, "{label}: {}", api.text());
        assert!(!api.text().contains("vbw_"), "{label}");

        asks_for_a_request(&web_connect(app, &server, &user, &asset).await, &asset);

        // Without HTMX the refusal is a redirect with the reason.
        let csrf = app.generate_csrf_token();
        let plain = server
            .post(&format!("/assets/{}/connect-mcp", asset.uuid))
            .add_header(COOKIE, cookie(&user, &csrf))
            .form(&[("csrf_token", csrf.as_str()), ("justification", ASKED)])
            .await;
        assert!(!plain.text().contains("vbw_"), "{label}");
        assert!(!plain.status_code().is_success(), "{label}");

        assert_eq!(rows_of(&mut conn, uid).await, before, "{label}: no row");
    }
    assert_eq!(opens(&proxy.received().await), 0, "the proxy saw no open");

    test_db::cleanup(&mut conn).await;
}

/// An approved request opens the visit, for the duration the approver
/// granted and with the justification the approver read.
#[tokio::test]
#[serial]
async fn an_approved_request_opens_the_visit_as_it_was_approved() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (user, asset) = scene(app, &mut conn, "gate_ok").await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let approver = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_by")).await;
    let asked = request(
        &mut conn,
        user.user.id,
        asset.id,
        SessionType::Mcp,
        "approved",
        Utc::now() + Duration::hours(1),
        Some(600),
    )
    .await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(asked)))
        .set(proxy_sessions::approved_by_id.eq(approver.user.id))
        .execute(&mut conn)
        .await
        .unwrap();

    let api = api_open(app, &server, &user, &asset).await;
    assert!(api.status_code().is_success(), "{}", api.text());
    let page = web_connect(app, &server, &user, &asset).await;
    assert!(page.text().contains("vbw_"), "Connect shows the ticket");

    let visits: Vec<(Option<String>, Option<DateTime<Utc>>)> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user.user.id))
        .filter(proxy_sessions::status.eq("active"))
        .select((proxy_sessions::justification, proxy_sessions::expires_at))
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(visits.len(), 2);
    for (justification, expires_at) in visits {
        assert_eq!(justification.as_deref(), Some(APPROVED));
        let left = expires_at.unwrap() - Utc::now();
        assert!(left <= Duration::seconds(600), "granted 600 s, left {left}");
    }
    assert_eq!(opens(&proxy.received().await), 2);

    // Audit: the visit names its approver, who never judges its end.
    let visits: Vec<(Uuid, Option<i32>)> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user.user.id))
        .filter(proxy_sessions::status.eq("active"))
        .select((proxy_sessions::uuid, proxy_sessions::approved_by_id))
        .load(&mut conn)
        .await
        .unwrap();
    for (visit, by) in visits {
        assert_eq!(by, Some(approver.user.id));
        let authors =
            vauban_web::services::access_contestation::decision_authors_of(&app.app_state, visit);
        assert_eq!(authors.await, vec![approver.user.id]);
    }

    test_db::cleanup(&mut conn).await;
}

/// The rule starts to require an approval, or a second factor, after the
/// open looked at it: the flag of the token refuses, before anything reaches
/// the proxy.
#[tokio::test]
#[serial]
async fn attack_the_token_flag_alone_refuses_an_unapproved_open() {
    use vauban_web::schema::access_rules;
    use vauban_web::services::access_request::APPROVAL_REQUIRED_MESSAGE;
    use vauban_web::services::mcp_session::MFA_REQUIRED;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (user, asset) = scene(app, &mut conn, "gate_token").await;
    let proxy = MockProxy::spawn(None, None);
    let now = Utc::now();
    for (asks_mfa, mfa_verified, sentence) in [
        (false, false, APPROVAL_REQUIRED_MESSAGE),
        (true, false, MFA_REQUIRED),
        (true, true, APPROVAL_REQUIRED_MESSAGE),
    ] {
        diesel::update(access_rules::table)
            .set(access_rules::require_mfa.eq(asks_mfa))
            .execute(&mut conn)
            .await
            .unwrap();
        let refused = vauban_web::services::mcp_session::open_on_proxy(
            &proxy.state(app),
            &user.user.uuid.to_string(),
            None,
            &asset,
            Uuid::new_v4(),
            now + Duration::minutes(5),
            ASKED,
            now,
            mfa_verified,
        )
        .await;
        assert!(
            matches!(&refused, Err(vauban_web::error::AppError::Authorization(m)) if m == sentence),
            "{sentence}: {refused:?}"
        );
    }
    assert_eq!(opens(&proxy.received().await), 0);

    test_db::cleanup(&mut conn).await;
}

/// Many opens at once without an approval: none slips through.
#[tokio::test]
#[serial]
async fn battle_parallel_opens_without_an_approval_all_fail() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (user, asset) = scene(app, &mut conn, "gate_battle").await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let all =
        futures_util::future::join_all((0..8).map(|_| api_open(app, &server, &user, &asset))).await;
    assert!(all.iter().all(|r| !r.status_code().is_success()));
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0);
    assert_eq!(opens(&proxy.received().await), 0);

    test_db::cleanup(&mut conn).await;
}

/// A terminate that lands while the proxy opens the visit wins: no
/// ticket, the row keeps who ended it, and the proxy closes the visit.
#[tokio::test]
#[serial]
async fn attack_a_visit_ended_while_it_opens_gives_no_ticket() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_race")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let (proxy, mut opening, go) = MockProxy::spawn_held();
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();

    // (Connect page or hop 1, row removed or terminated)
    for (web, gone) in [(false, false), (true, false), (false, true)] {
        let mut db = app.get_conn().await;
        let cut = async {
            let sid = Uuid::parse_str(&opening.recv().await.unwrap()).unwrap();
            let row = proxy_sessions::table.filter(proxy_sessions::uuid.eq(sid));
            if gone {
                diesel::delete(row).execute(&mut db).await.unwrap();
            } else {
                diesel::update(row)
                    .set((
                        proxy_sessions::status.eq("terminated"),
                        proxy_sessions::termination_reason.eq("cut by a supervisor"),
                        proxy_sessions::disconnected_at.eq(Utc::now()),
                    ))
                    .execute(&mut db)
                    .await
                    .unwrap();
            }
            go.send(()).unwrap();
            sid
        };
        let open = async {
            if web {
                web_connect(app, &server, &user, &asset).await
            } else {
                api_open(app, &server, &user, &asset).await
            }
        };
        let (resp, sid) = tokio::join!(open, cut);
        assert!(!resp.text().contains("vbw_"), "no ticket: {}", resp.text());
        let sentence = "The visit was ended while it was opening";
        if web {
            assert!(toast(&resp).contains(sentence), "{}", toast(&resp));
        } else {
            assert_eq!(resp.status_code().as_u16(), 409, "{}", resp.text());
            assert!(resp.text().contains(sentence), "{}", resp.text());
        }
        let reason = if gone {
            "open_not_confirmed"
        } else {
            let row = load(&mut conn, sid).await;
            assert_eq!(row.status, "terminated", "the ended row is kept");
            "cut by a supervisor"
        };
        assert!(
            terminates(&proxy.received().await).contains(&(sid.to_string(), reason.to_string())),
            "the proxy closes the visit it just opened"
        );
    }

    test_db::cleanup(&mut conn).await;
}

/// What may come back by itself answers 503 with a sentence that says to
/// try again: an MCP server that takes no connection (the supervisor or
/// the proxy says so) or no TLS handshake, a vault that does not answer. A
/// server with another certificate says so too. The cause stays in
/// the log, no row and no ticket are left. A refusal that will not pass
/// later stays a 500 that says nothing of trying again.
#[tokio::test]
#[serial]
async fn attack_an_open_that_may_pass_later_says_so_and_leaks_no_cause() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_503")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let server_down = "The MCP server cannot be reached. Try again in a moment; if it lasts, tell an administrator.";
    let vault_down = "The Vauban vault is not answering. Try again in a moment; if it lasts, tell an administrator.";
    let other_certificate = "The MCP server does not present the certificate Vauban expects, so nothing was sent to it. Tell an administrator: they must check the server, then pin its new certificate.";
    let refused = "Internal server error";

    for (broker, answer, status, says) in [
        (Some(false), None, 503, server_down),
        (None, None, 503, server_down),
        (
            Some(true),
            Some("Upstream connection unavailable"),
            503,
            server_down,
        ),
        (
            Some(true),
            Some(
                "Credential decrypt failed: the vault is unavailable, try again: vault did not answer in time",
            ),
            503,
            vault_down,
        ),
        (
            Some(true),
            Some(
                "Identity cannot be signed: the vault is unavailable, try again: vault connection closed",
            ),
            503,
            vault_down,
        ),
        (
            Some(true),
            Some("MCP upstream TLS failed: tls handshake eof"),
            503,
            server_down,
        ),
        (
            Some(true),
            Some("MCP upstream certificate changed: Expected pinned SPKI SHA256:abc"),
            503,
            other_certificate,
        ),
        (Some(true), Some("Credential refused: forged"), 500, refused),
        (Some(true), Some("Access denied"), 500, refused),
    ] {
        let proxy = MockProxy::spawn(answer, None);
        let mut state = proxy.state(app);
        state.supervisor = Some(supervisor(broker));
        let server = TestServer::new(build_test_router(state)).unwrap();
        let resp = api_open(app, &server, &user, &asset).await;
        assert_eq!(resp.status_code().as_u16(), status, "{}", resp.text());
        assert_eq!(
            resp.json::<Value>(),
            json!({"error": says, "status": status}),
            "{broker:?} {answer:?}"
        );
        let rows: i64 = proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(user.user.id))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(rows, 0, "{broker:?} {answer:?}");
    }
    test_db::cleanup(&mut conn).await;
}

/// The terminate reaches the proxy before it has opened the visit: the
/// proxy itself refuses. The caller reads the same 409 and sentence, not
/// an internal error, and the row keeps who ended it. Any other refusal
/// of the proxy stays an internal error that says nothing of a cut.
#[tokio::test]
#[serial]
async fn attack_an_open_the_proxy_refuses_as_ended_says_so() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_cut")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let sentence = "The visit was ended while it was opening";

    // The proxy's literal text: it is what crosses the IPC.
    let (proxy, mut opening, go) = MockProxy::spawn_held_answering(Some("Session terminated"));
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    for web in [false, true] {
        let mut db = app.get_conn().await;
        let cut = async {
            let sid = Uuid::parse_str(&opening.recv().await.unwrap()).unwrap();
            diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(sid)))
                .set((
                    proxy_sessions::status.eq("terminated"),
                    proxy_sessions::termination_reason.eq("cut by a supervisor"),
                    proxy_sessions::disconnected_at.eq(Utc::now()),
                ))
                .execute(&mut db)
                .await
                .unwrap();
            go.send(()).unwrap();
            sid
        };
        let open = async {
            if web {
                web_connect(app, &server, &user, &asset).await
            } else {
                api_open(app, &server, &user, &asset).await
            }
        };
        let (resp, sid) = tokio::join!(open, cut);
        assert!(!resp.text().contains("vbw_"), "no ticket: {}", resp.text());
        if web {
            assert!(toast(&resp).contains(sentence), "{}", toast(&resp));
        } else {
            assert_eq!(resp.status_code().as_u16(), 409, "{}", resp.text());
            assert!(resp.text().contains(sentence), "{}", resp.text());
        }
        let row = load(&mut conn, sid).await;
        assert_eq!(row.status, "terminated", "the ended row is kept");
        assert_eq!(
            row.termination_reason.as_deref(),
            Some("cut by a supervisor")
        );
    }

    let other = MockProxy::spawn(Some("Credential decrypt failed"), None);
    let server = TestServer::new(build_test_router(other.state(app))).unwrap();
    let resp = api_open(app, &server, &user, &asset).await;
    assert_eq!(resp.status_code().as_u16(), 500, "{}", resp.text());
    assert!(!resp.text().contains(sentence));

    test_db::cleanup(&mut conn).await;
}

/// Attack: a supervisor suspends the visit while the proxy opens it. The
/// proxy may have had no visit to suspend: none stays open, and no row is
/// left that somebody could resume, whether the proxy opened it or refused.
#[tokio::test]
#[serial]
async fn attack_a_visit_suspended_while_it_opens_leaves_no_ghost() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_susp")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    for refusal in [None, Some("Credential decrypt failed")] {
        let (proxy, mut opening, go) = MockProxy::spawn_held_answering(refusal);
        let state = proxy.state(app);
        let server = TestServer::new(build_test_router(state.clone())).unwrap();
        let mut db = app.get_conn().await;
        let suspend = async {
            let sid = Uuid::parse_str(&opening.recv().await.unwrap()).unwrap();
            let visit = load(&mut db, sid).await;
            let row = vauban_web::services::mcp_control::suspend_mcp_session(
                &state, &visit, "a look", "admin",
            )
            .await
            .unwrap();
            assert_eq!(row.status, "suspended");
            go.send(()).unwrap();
            sid
        };
        let (resp, sid) = tokio::join!(api_open(app, &server, &user, &asset), suspend);
        assert!(!resp.text().contains("vbw_"), "no ticket: {}", resp.text());
        let left: Vec<(String, Option<String>)> = proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(sid))
            .select((proxy_sessions::status, proxy_sessions::termination_reason))
            .load(&mut conn)
            .await
            .unwrap();
        if refusal.is_none() {
            assert_eq!(resp.status_code().as_u16(), 409, "{}", resp.text());
            let why = "open_not_confirmed".to_string();
            assert_eq!(left, [("terminated".to_string(), Some(why.clone()))]);
            assert!(terminates(&proxy.received().await).contains(&(sid.to_string(), why)));
        } else {
            assert!(left.is_empty(), "{left:?}");
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// The database is lost while the proxy opens the visit: whether it was
/// ended meanwhile cannot be read, so it gives no ticket and is closed.
#[tokio::test]
#[serial]
async fn attack_an_open_that_cannot_be_confirmed_gives_no_ticket() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_db")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let (proxy, mut opening, go) = MockProxy::spawn_held();
    let mut state = proxy.state(app);
    state.db_pool = vauban_web::db::create_pool(&state.config).await.unwrap();
    let pool = state.db_pool.clone();
    let server = TestServer::new(build_test_router(state)).unwrap();
    let (resp, sid) = tokio::join!(api_open(app, &server, &user, &asset), async {
        let sid = opening.recv().await.unwrap();
        pool.close();
        go.send(()).unwrap();
        sid
    });
    assert_eq!(resp.status_code().as_u16(), 409, "{}", resp.text());
    assert!(!resp.text().contains("vbw_"));
    let closed = (sid, "open_not_confirmed".to_string());
    assert!(terminates(&proxy.received().await).contains(&closed));

    test_db::cleanup(&mut conn).await;
}

/// Audit: an open kept its database connection while it asked for a
/// second one. As many opens at once as the pool has connections, and all
/// of vauban-web waited on them. With one connection left in the pool, an
/// open succeeds, a refused one still removes its row, and none is kept.
#[tokio::test]
#[serial]
async fn attack_an_open_never_needs_two_database_connections() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_pool")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;

    for refusal in [None, Some("Credential decrypt failed")] {
        let proxy = MockProxy::spawn(refusal, None);
        let mut state = proxy.state(app);
        state.config.database.max_connections = 4;
        state.db_pool = vauban_web::db::create_pool(&state.config).await.unwrap();
        let pool = state.db_pool.clone();
        let mut held = Vec::new();
        while held.len() + 1 < pool.status().max_size {
            held.push(pool.get().await.unwrap());
        }
        let server = TestServer::new(build_test_router(state)).unwrap();
        for web in [false, true] {
            let before = rows_of(&mut conn, user.user.id).await;
            let open = async {
                if web {
                    web_connect(app, &server, &user, &asset).await
                } else {
                    api_open(app, &server, &user, &asset).await
                }
            };
            let resp = tokio::time::timeout(std::time::Duration::from_secs(10), open)
                .await
                .expect("the open waits for a connection only it could give back");
            assert_eq!(
                resp.text().contains("vbw_"),
                refusal.is_none(),
                "web: {web}"
            );
            let after = rows_of(&mut conn, user.user.id).await;
            assert_eq!(after - before, i64::from(refusal.is_none()), "web: {web}");
        }
        drop(held);
    }

    test_db::cleanup(&mut conn).await;
}

/// More opens at once than the pool has connections: all are answered,
/// and an ordinary request is served meanwhile.
#[tokio::test]
#[serial]
async fn battle_more_opens_than_connections_never_freeze_the_web() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_storm")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.config.database.max_connections = 4;
    state.db_pool = vauban_web::db::create_pool(&state.config).await.unwrap();
    let opens = state.db_pool.status().max_size * 3;
    let server = TestServer::new(build_test_router(state)).unwrap();
    let all =
        futures_util::future::join_all((0..opens).map(|_| api_open(app, &server, &user, &asset)));
    let answers = tokio::time::timeout(std::time::Duration::from_secs(20), all)
        .await
        .expect("the opens wait for each other");
    // Opened, or refused by a session limit: never an internal error.
    for resp in answers {
        let status = resp.status_code().as_u16();
        assert!(matches!(status, 200 | 429), "{status}: {}", resp.text());
    }

    test_db::cleanup(&mut conn).await;
}

/// Audit: the caller hangs up while the proxy opens the visit. Nobody
/// holds the ticket: the row does not stay active, and the proxy closes it.
#[tokio::test]
#[serial]
async fn attack_an_abandoned_open_leaves_no_active_visit() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_gone")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let (proxy, mut opening, go) = MockProxy::spawn_held();
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    for web in [false, true] {
        let open = async {
            if web {
                web_connect(app, &server, &user, &asset).await
            } else {
                api_open(app, &server, &user, &asset).await
            }
        };
        // The request is dropped as soon as the proxy has the open.
        let sid = tokio::select! {
            _ = open => panic!("the proxy holds the open"),
            sid = opening.recv() => Uuid::parse_str(&sid.unwrap()).unwrap(),
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while load(&mut conn, sid).await.status == "active" {
            assert!(std::time::Instant::now() < deadline, "still active");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let row = load(&mut conn, sid).await;
        assert_eq!(row.termination_reason.as_deref(), Some("open_abandoned"));
        assert!(row.disconnected_at.is_some());
        go.send(()).unwrap();
        let told = (sid.to_string(), "open_abandoned".to_string());
        assert!(terminates(&proxy.received().await).contains(&told));
    }

    test_db::cleanup(&mut conn).await;
}

/// Attack: the proxy opened the visit, and the browser leaves at any
/// question web still asks the access service before the page: nobody holds
/// the ticket, the visit ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_browser_that_leaves_after_the_open_leaves_no_active_visit() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_last")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let mut left = 0;
    loop {
        let (proxy, mut opening, go) = MockProxy::spawn_held();
        let mut state = proxy.state(app);
        let (opened, asked) = (Arc::new(AtomicBool::new(false)), AtomicUsize::new(0));
        let (seen, mut asking) = tokio::sync::mpsc::unbounded_channel();
        let (answer, held) = std::sync::mpsc::channel::<()>();
        let (now, at) = (Arc::clone(&opened), left);
        state.access_client = access_losing(
            app,
            move |_| {
                if AtomicBool::load(&now, SeqCst) && asked.fetch_add(1, SeqCst) == at {
                    let _ = seen.send(());
                    let _ = held.recv_timeout(std::time::Duration::from_secs(10));
                }
                false
            },
            |_| false,
        );
        let server = TestServer::new(build_test_router(state)).unwrap();
        let mut sid = None;
        let page = tokio::select! {
            page = web_connect(app, &server, &user, &asset) => Some(page),
            () = async {
                sid = opening.recv().await;
                AtomicBool::store(&opened, true, SeqCst);
                go.send(()).unwrap();
                asking.recv().await.unwrap();
            } => None,
        };
        drop(answer);
        if let Some(page) = page {
            assert!(page.text().contains("vbw_"), "{}", page.text());
            break;
        }
        let sid = Uuid::parse_str(&sid.unwrap()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while load(&mut conn, sid).await.status == "active" {
            assert!(std::time::Instant::now() < deadline, "question {left}");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let row = load(&mut conn, sid).await;
        assert_eq!(row.termination_reason.as_deref(), Some("open_abandoned"));
        left += 1;
    }
    assert!(left > 0, "the rights are read again after the open");
    test_db::cleanup(&mut conn).await;
}

/// The page names the tools the visit holds: neither one taken away while
/// it was opening, nor one granted meanwhile, which the proxy gives to the
/// next visit only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_the_page_names_the_tools_the_visit_holds() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_page")).await;
    let asset = mcp_asset(&mut conn, &["echo", "erase", "late"]).await;
    let rule = grant(
        &mut conn,
        user.user.id,
        &asset,
        &["echo", "erase"],
        &[],
        false,
    )
    .await;
    let (proxy, mut opening, go) = MockProxy::spawn_held();
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let (page, ()) = tokio::join!(web_connect(app, &server, &user, &asset), async {
        opening.recv().await.unwrap();
        let tools = vec![Some("echo".to_string()), Some("late".to_string())];
        diesel::update(access_rules::table.filter(access_rules::uuid.eq(rule)))
            .set(access_rules::mcp_allowed_tools.eq(tools))
            .execute(&mut conn)
            .await
            .unwrap();
        go.send(()).unwrap();
    });
    let page = page.text();
    for (tool, listed) in [("echo", true), ("late", false), ("erase", false)] {
        assert_eq!(page.contains(&format!(">{tool}</li>")), listed, "{tool}");
    }
    let received = proxy.received().await;
    let sent = received.iter().rev().find_map(|m| match m {
        Message::McpSessionUpdate { allowed_tools, .. } => allowed_tools.clone(),
        _ => None,
    });
    assert_eq!(sent.unwrap_or_default(), ["echo"]);
    test_db::cleanup(&mut conn).await;
}

/// While a visit opens, its rule is changed for other tools only: the visit
/// could call none of them. It is closed, and no page says it is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_visit_left_without_a_tool_it_opened_with_is_closed() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_none")).await;
    let asset = mcp_asset(&mut conn, &["echo", "late"]).await;
    let rule = grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let (proxy, mut opening, go) = MockProxy::spawn_held();
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let (page, ()) = tokio::join!(web_connect(app, &server, &user, &asset), async {
        opening.recv().await.unwrap();
        diesel::update(access_rules::table.filter(access_rules::uuid.eq(rule)))
            .set(access_rules::mcp_allowed_tools.eq(vec![Some("late".to_string())]))
            .execute(&mut conn)
            .await
            .unwrap();
        go.send(()).unwrap();
    });
    assert!(!page.text().contains(">late</li>"));
    let (status, reason): (String, Option<String>) = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user.user.id))
        .select((proxy_sessions::status, proxy_sessions::termination_reason))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        (status.as_str(), reason.as_deref()),
        ("terminated", Some("no_tools_granted"))
    );
    test_db::cleanup(&mut conn).await;
}

/// The caller hangs up while the database and the proxy are both gone: the
/// end of the visit is tried and logged, nothing panics, and the ticket,
/// which nobody received, was never given.
#[tokio::test]
#[serial]
async fn an_abandoned_open_with_everything_down_is_only_logged() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_down")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;

    let (web_side, peer) = shared::ipc::IpcChannel::pair().unwrap();
    let client =
        vauban_web::ipc::ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    // The client owns the two ends from now on.
    std::mem::forget(web_side);
    let (opening, mut opened) = tokio::sync::mpsc::unbounded_channel();
    let (cut, wait) = std::sync::mpsc::channel::<()>();
    let gone = std::thread::spawn(move || {
        while let Ok(msg) = peer.recv() {
            if let Message::McpSessionOpen { session_id, .. } = msg {
                opening.send(session_id).unwrap();
                break;
            }
        }
        let _ = wait.recv_timeout(std::time::Duration::from_secs(10));
        drop(peer);
    });
    let mut state = app.app_state.clone();
    state.db_pool = vauban_web::db::create_pool(&state.config).await.unwrap();
    state.proxy_mcp = Some(std::sync::Arc::clone(&client));
    let pool = state.db_pool.clone();
    let server = TestServer::new(build_test_router(state)).unwrap();
    let before = std::sync::Arc::strong_count(&client);

    let sid = tokio::select! {
        _ = async {
            let _ = api_open(app, &server, &user, &asset).await;
        } => panic!("the proxy holds the open"),
        sid = async {
            let sid = opened.recv().await.unwrap();
            pool.close();
            cut.send(()).unwrap();
            gone.join().unwrap();
            sid
        } => Uuid::parse_str(&sid).unwrap(),
    };
    // The task that ends the visit holds the client until it is over; its
    // waits between two tries pass at once here.
    tokio::time::pause();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::sync::Arc::strong_count(&client) > before {
        assert!(std::time::Instant::now() < deadline, "never over");
        // Steps of the paused clock: minutes of waits in a few turns, on a
        // busy machine too.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    tokio::time::resume();
    let row = load(&mut conn, sid).await;
    assert_eq!(row.status, "active", "the database was out of reach");
    assert!(row.termination_reason.is_none());

    test_db::cleanup(&mut conn).await;
}

/// An open dropped where no runtime runs (the server is stopping) has
/// nothing to run its end on: it is dropped without a panic.
#[tokio::test]
#[serial]
async fn an_open_dropped_as_the_server_stops_does_not_panic() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_stop")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let (proxy, mut opening, go) = MockProxy::spawn_held();
    let later = Utc::now() + Duration::hours(1);
    let sid = request(
        &mut conn,
        user.user.id,
        asset.id,
        SessionType::Mcp,
        "active",
        later,
        None,
    )
    .await;
    let (state, user_uuid) = (proxy.state(app), user.user.uuid.to_string());
    let mut open = Box::pin(async move {
        let now = Utc::now();
        vauban_web::services::mcp_session::open_on_proxy(
            &state,
            &user_uuid,
            None,
            &asset,
            sid,
            now + Duration::hours(1),
            ASKED,
            now,
            true,
        )
        .await
        .is_ok()
    });
    tokio::select! {
        _ = &mut open => panic!("the proxy holds the open"),
        seen = opening.recv() => assert_eq!(seen.unwrap(), sid.to_string()),
    }
    std::thread::spawn(move || drop(open))
        .join()
        .expect("dropped without a panic");
    go.send(()).unwrap();
    assert!(terminates(&proxy.received().await).is_empty());

    test_db::cleanup(&mut conn).await;
}

/// The safety net resends the close of an MCP visit whatever ended it,
/// and leaves alone an SSH session its user ended and a live MCP visit.
#[tokio::test]
#[serial]
async fn the_safety_net_resends_every_ended_mcp_visit() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_net")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let later = Utc::now() + Duration::hours(1);
    let mut seed = async |kind, status: &str| {
        let sid = request(&mut conn, user.user.id, asset.id, kind, status, later, None).await;
        if status == "terminated" {
            diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(sid)))
                .set((
                    proxy_sessions::termination_reason.eq("user_terminated"),
                    proxy_sessions::disconnected_at.eq(Utc::now()),
                ))
                .execute(&mut conn)
                .await
                .unwrap();
        }
        sid.to_string()
    };
    let ended = seed(SessionType::Mcp, "terminated").await;
    let ssh = seed(SessionType::Ssh, "terminated").await;
    let live = seed(SessionType::Mcp, "active").await;

    let proxy = MockProxy::spawn(None, None);
    recheck_tick(&proxy.state(app), &mut FailureTracker::default()).await;
    let sent = terminates(&proxy.received().await);
    assert!(
        sent.contains(&(ended, "user_terminated".into())),
        "{sent:?}"
    );
    assert!(sent.iter().all(|(sid, _)| *sid != ssh && *sid != live));

    test_db::cleanup(&mut conn).await;
}

/// Attack: vauban-access is slow and visits are opened. An open holds no
/// connection while it waits: the last one of the pool is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_open_holds_no_connection_while_access_answers() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_slow")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.config.database.max_connections = 4;
    state.db_pool = vauban_web::db::create_pool(&state.config).await.unwrap();
    let pool = state.db_pool.clone();
    let mut held = Vec::new();
    while held.len() + 1 < pool.status().max_size {
        held.push(pool.get().await.unwrap());
    }
    let (asked, mut asking) = tokio::sync::mpsc::unbounded_channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    state.access_client = access_losing(
        app,
        move |r| {
            if matches!(r, AccessRequest::CheckAccessMulti { .. }) {
                asked.send(()).unwrap();
                wait.recv_timeout(std::time::Duration::from_secs(10)).ok();
            }
            false
        },
        |_| false,
    );
    let server = TestServer::new(build_test_router(state)).unwrap();
    for web in [false, true] {
        let open = async {
            if web {
                web_connect(app, &server, &user, &asset).await
            } else {
                api_open(app, &server, &user, &asset).await
            }
        };
        let (resp, free) = tokio::join!(open, async {
            asking.recv().await.unwrap();
            let last = tokio::time::timeout(std::time::Duration::from_secs(2), pool.get()).await;
            go.send(()).unwrap();
            last.is_ok()
        });
        assert!(free, "web: {web}: the open keeps the last connection");
        assert!(resp.text().contains("vbw_"), "{}", resp.text());
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: Vauban cut the visit while its client was idle, and the client
/// asks for the next one once its time is over. Refused, with nothing
/// written; a visit that ended by its time or its user is followed.
#[tokio::test]
#[serial]
async fn attack_no_visit_follows_one_vauban_cut() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_next")).await;
    let other = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_nxt2")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    for (owner, status, reason, opens) in [
        (&user, "terminated", Some("admin_terminated"), false),
        (&user, "terminated", Some("mandate_drift"), false),
        (&user, "terminated", None, false),
        (&user, "terminated", Some("expired"), true),
        (&user, "terminated", Some("session_expired"), true),
        (&user, "terminated", Some("owner_ended"), true),
        (&user, "active", None, true),
        // Someone else's says nothing, neither to refuse nor to tell.
        (&other, "terminated", Some("admin_terminated"), true),
    ] {
        let past = Utc::now() - Duration::minutes(1);
        let id = owner.user.id;
        let mcp = SessionType::Mcp;
        let visit = request(&mut conn, id, asset.id, mcp, status, past, None).await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
            .set(proxy_sessions::termination_reason.eq(reason))
            .execute(&mut conn)
            .await
            .unwrap();
        let before = rows_of(&mut conn, user.user.id).await;
        let body = json!({"asset_id": asset.uuid, "justification": ASKED, "replaces": visit});
        let resp = hop1(&server, app, &user, body).await;
        let said = resp.text();
        assert_eq!(said.contains("vbw_"), opens, "{status} {reason:?}: {said}");
        let made = rows_of(&mut conn, user.user.id).await - before;
        assert_eq!(made, i64::from(opens), "{status} {reason:?}");
        if !opens {
            assert_eq!(resp.status_code().as_u16(), 409);
            assert!(said.contains("Vauban ended the previous visit before its time"));
        }
        // One user may hold only so many visits at once.
        diesel::update(proxy_sessions::table.filter(proxy_sessions::user_id.eq(user.user.id)))
            .set(proxy_sessions::status.eq("terminated"))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    // An unknown visit is no reason to refuse; a malformed one is an error.
    let body = json!({"asset_id": asset.uuid, "justification": ASKED, "replaces": Uuid::new_v4()});
    assert!(
        hop1(&server, app, &user, body)
            .await
            .text()
            .contains("vbw_")
    );
    let body = json!({"asset_id": asset.uuid, "justification": ASKED, "replaces": "x"});
    assert!(
        !hop1(&server, app, &user, body)
            .await
            .status_code()
            .is_success()
    );
    test_db::cleanup(&mut conn).await;
}

/// The proxy refuses the open; the caller leaves, or the database refuses,
/// while its row is removed: the row does not stay active.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_refused_open_never_stays_active() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_row")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let refusal = Some("Credential decrypt failed");
    let (proxy, mut opening, go) = MockProxy::spawn_held_answering(refusal);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    const REMOVES: &str = "DELETE FROM \"proxy_sessions\"";
    for leaves in [true, false] {
        let open = api_open(app, &server, &user, &asset);
        let hold = async {
            let sid = Uuid::parse_str(&opening.recv().await.unwrap()).unwrap();
            let mut db = app.get_conn().await;
            let id = load(&mut db, sid).await.id;
            let mut hold = RowHold::take(app, "proxy_sessions", id).await;
            go.send(()).unwrap();
            hold.wait_for_waiter(REMOVES).await;
            (sid, hold)
        };
        let sid = if leaves {
            let (sid, mut hold) = tokio::select! {
                _ = open => panic!("the row is held"),
                held = hold => held,
            };
            // The delete left behind does not run either.
            hold.cancel_waiter(REMOVES).await;
            hold.commit().await;
            sid
        } else {
            let (resp, sid) = tokio::join!(open, async {
                let (sid, mut hold) = hold.await;
                hold.cancel_waiter(REMOVES).await;
                hold.commit().await;
                sid
            });
            assert_eq!(resp.status_code().as_u16(), 500, "{}", resp.text());
            sid
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while load(&mut conn, sid).await.status == "active" {
            assert!(std::time::Instant::now() < deadline, "leaves: {leaves}");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let reason = load(&mut conn, sid).await.termination_reason;
        assert_eq!(reason.as_deref(), Some("open_abandoned"));
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the write of a visit's row is abandoned. What PostgreSQL had not
/// committed is undone; a row that lands all the same after the first look,
/// which found nothing, is looked for again, and ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_row_that_lands_after_the_first_look_does_not_stay_open() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_late")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let visit = NewProxySession {
        uuid: Uuid::new_v4(),
        user_id: user.user.id,
        asset_id: asset.id,
        credential_id: "mcp".into(),
        credential_username: "mcp".into(),
        session_type: SessionType::Mcp,
        status: "active".into(),
        client_ip: "127.0.0.1".parse().unwrap(),
        client_user_agent: None,
        proxy_instance: Some("proxy_mcp".into()),
        justification: Some(ASKED.into()),
        is_recorded: true,
        metadata: json!({}),
        max_session_duration: Some(3600),
        expires_at: Some(Utc::now() + Duration::hours(1)),
        industrial_protocol: None,
        ews_uuid: None,
        tunnel_target_addr: None,
        connected_at: Some(Utc::now()),
    };
    let mut hold = RowHold::take_key(app, "assets", asset.id).await;
    // Outside the pool: a connection given back would make the first look
    // wait behind the write.
    let url = app
        .app_state
        .config
        .database
        .url
        .expose_secret()
        .to_string();
    let mut own = <AsyncPgConnection as diesel_async::AsyncConnection>::establish(&url)
        .await
        .unwrap();
    tokio::select! {
        _ = vauban_web::services::mcp_session::insert_opening_visit(
            &app.app_state, &mut own, &visit, None,
        ) => panic!("the row is held"),
        () = hold.wait_for_waiter("INSERT INTO \"proxy_sessions\"") => {}
    }
    drop(own);
    // Past the first look, before the last.
    tokio::time::sleep(vauban_web::waits::wait(std::time::Duration::from_millis(
        600,
    )))
    .await;
    hold.commit().await;
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0, "undone");
    // As a commit whose answer was lost would.
    diesel::insert_into(proxy_sessions::table)
        .values(&visit)
        .execute(&mut conn)
        .await
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let row: Option<(String, Option<String>)> = proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(visit.uuid))
            .select((proxy_sessions::status, proxy_sessions::termination_reason))
            .load(&mut conn)
            .await
            .unwrap()
            .pop();
        if row == Some(("terminated".into(), Some("open_abandoned".into()))) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{row:?}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    test_db::cleanup(&mut conn).await;
}

/// The caller leaves while the row of the visit is being written: nobody
/// opens the visit, no row stays open, and the proxy is told. A write
/// PostgreSQL refused left no row either, and there is nothing to tell.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_visit_whose_insert_answer_is_lost_does_not_stay_open() {
    const WRITES: &str = "INSERT INTO \"proxy_sessions\"";
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gate_ins")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    // The row is written, then waits for the check of its asset.
    let held = || RowHold::take_key(app, "assets", asset.id);
    let abandoned = |told: Vec<(String, String)>| {
        let of = |t: &&(String, String)| t.1 == "open_abandoned";
        told.iter().filter(of).count()
    };
    for (web, n) in [(false, 1), (true, 2)] {
        let mut hold = held().await;
        let open = async {
            if web {
                web_connect(app, &server, &user, &asset).await
            } else {
                api_open(app, &server, &user, &asset).await
            }
        };
        tokio::select! {
            _ = open => panic!("the row is held"),
            () = hold.wait_for_waiter(WRITES) => {}
        }
        hold.commit().await;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let seen = abandoned(terminates(&proxy.received().await));
            let rows: Vec<(String, Option<String>)> = proxy_sessions::table
                .filter(proxy_sessions::user_id.eq(user.user.id))
                .select((proxy_sessions::status, proxy_sessions::termination_reason))
                .load(&mut conn)
                .await
                .unwrap();
            let ended = ("terminated".to_string(), Some("open_abandoned".to_string()));
            if seen >= n && rows.iter().all(|r| *r == ended) {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "web {web}: {rows:?}");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    // Past the last look for a row that is not there.
    tokio::time::sleep(vauban_web::waits::wait(std::time::Duration::from_secs(6))).await;
    let before = abandoned(terminates(&proxy.received().await));
    assert!(before >= 2, "the proxy is told of both");

    let mut hold = held().await;
    let (resp, ()) = tokio::join!(api_open(app, &server, &user, &asset), async {
        hold.cancel_waiter(WRITES).await;
        hold.commit().await;
    });
    assert_eq!(resp.status_code().as_u16(), 500, "{}", resp.text());
    assert_eq!(rows_of(&mut conn, user.user.id).await, 0, "no row");
    assert_eq!(abandoned(terminates(&proxy.received().await)), before);
    test_db::cleanup(&mut conn).await;
}

/// A visit keeps what its rule asked for when it opened, by hop 1 as by the
/// Connect page; a second factor asked for since the caller looked, and
/// given, is noted too, so no check takes it for a change. An approval asked
/// for meanwhile refuses the open
/// (attack_a_rule_that_asks_for_an_approval_during_an_open_opens_nothing).
#[tokio::test]
#[serial]
async fn e2e_a_visit_notes_what_its_rule_asked_for() {
    use vauban_web::schema::access_rules;
    use vauban_web::services::mcp_session::RuleAsks;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (user, asset) = scene(app, &mut conn, "gate_asks").await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let noted = async |conn: &mut vauban_web::db::DbConnection| -> Vec<Option<RuleAsks>> {
        let all: Vec<serde_json::Value> = proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(user.user.id))
            .filter(proxy_sessions::connected_at.is_not_null())
            .order(proxy_sessions::id)
            .select(proxy_sessions::metadata)
            .load(conn)
            .await
            .unwrap();
        all.iter().map(RuleAsks::at_open).collect()
    };
    let asks = |mfa, approval| Some(RuleAsks { mfa, approval });
    let set = async |conn: &mut vauban_web::db::DbConnection, mfa: bool, approval: bool| {
        diesel::update(access_rules::table)
            .set((
                access_rules::require_mfa.eq(mfa),
                access_rules::require_approval.eq(approval),
            ))
            .execute(conn)
            .await
            .unwrap();
    };
    set(&mut conn, false, false).await;
    let r = api_open(app, &server, &user, &asset).await;
    assert!(r.status_code().is_success(), "{}", r.text());
    let r = web_connect(app, &server, &user, &asset).await;
    assert!(r.status_code().is_success(), "{}", r.text());
    assert_eq!(noted(&mut conn).await, [asks(false, false); 2]);

    // A second factor is required, and given, since the caller read the rule.
    set(&mut conn, true, false).await;
    let sid: Uuid = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user.user.id))
        .filter(proxy_sessions::connected_at.is_not_null())
        .order(proxy_sessions::id)
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let now = Utc::now();
    vauban_web::services::mcp_session::open_on_proxy(
        &proxy.state(app),
        &user.user.uuid.to_string(),
        None,
        &asset,
        sid,
        now + Duration::minutes(5),
        ASKED,
        now,
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        noted(&mut conn).await,
        [asks(true, false), asks(false, false)]
    );
    test_db::cleanup(&mut conn).await;
}
