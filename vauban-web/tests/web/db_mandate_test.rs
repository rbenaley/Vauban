/// VAUBAN Web - SQL mandates.
///
/// A mandate is the one-time secret a user gives to the SSH tunnel of
/// a SQL client. The web tier authenticates the request (CSRF, the
/// permission of the engine, fresh TOTP code), vauban-access decides,
/// vauban-proxy-db is told which address may connect.
///
/// These tests run against the database variant of the test app
/// (`[ssh.database] enabled = true`), with the real in-process
/// vauban-access and a recording mock in place of vauban-proxy-db.
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, COOKIE};
use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serial_test::serial;
use shared::messages::Message;
use uuid::Uuid;
use vauban_web::ipc::access::DbMandateIssue;
use vauban_web::models::session::SessionType;
use vauban_web::services::db_mandate::{self, IssueError, IssueRequest};

use crate::common::{TestApp, db_proxy_log, test_db, wait_db_proxy_message};
use crate::fixtures::{
    TestUserWithMfa, add_user_to_vauban_group, create_admin_user_with_mfa, create_simple_ssh_asset,
    create_test_access_rule_with_constraints, create_test_asset_group,
    create_test_session_with_uuid, create_test_user_with_mfa, create_test_vauban_group,
    current_totp_for, grant_user_access_to_asset, unique_name,
};

/// A SQL asset with a usable route: TLS straight to the server.
async fn sql_asset(conn: &mut AsyncPgConnection, hint: &str, engine: &str) -> (i32, Uuid) {
    use vauban_web::schema::assets;
    let uuid = Uuid::new_v4();
    diesel::insert_into(assets::table)
        .values((
            assets::uuid.eq(uuid),
            assets::name.eq(format!("{}-{}", unique_name(hint), &uuid.to_string()[..8])),
            assets::hostname.eq("db01.contoso.com"),
            assets::port.eq(if engine == "mysql" { 3306 } else { 5432 }),
            assets::asset_type.eq(engine),
            assets::status.eq("online"),
            assets::connection_config.eq(serde_json::json!({
                "password": "v1:ciphertext",
                "db_database": "appdb",
            })),
            assets::connection_username.eq("app_reader"),
            assets::db_route_mode.eq("direct_tls"),
            assets::db_tls_server_name.eq("db01.contoso.com"),
            assets::db_route_revision.eq(1),
        ))
        .returning((assets::id, assets::uuid))
        .get_result(conn)
        .await
        .expect("sql asset")
}

/// A user with MFA, a SQL asset of `engine`, and a rule that grants
/// `protocols` to the user on the asset.
struct Fixture {
    user: TestUserWithMfa,
    asset_id: i32,
    asset_uuid: Uuid,
}

impl Fixture {
    async fn new(
        conn: &mut AsyncPgConnection,
        app: &TestApp,
        hint: &str,
        engine: &str,
        protocols: &[&str],
    ) -> Self {
        let user = create_test_user_with_mfa(conn, &app.auth_service, &unique_name(hint)).await;
        let (asset_id, asset_uuid) = sql_asset(conn, hint, engine).await;
        if !protocols.is_empty() {
            grant_user_access_to_asset(conn, user.user.id, asset_id, &unique_name(hint), protocols)
                .await;
        }
        Self {
            user,
            asset_id,
            asset_uuid,
        }
    }

    fn cookie(&self, csrf: &str) -> String {
        format!("access_token={}; __vauban_csrf={}", self.user.token, csrf)
    }

    /// Ask for a mandate from the asset list, with a fresh TOTP code.
    async fn ask(&self, app: &TestApp) -> axum_test::TestResponse {
        self.ask_with(app, &current_totp_for(&self.user.mfa_secret))
            .await
    }

    async fn ask_with(&self, app: &TestApp, totp: &str) -> axum_test::TestResponse {
        ask_for(app, &self.user, self.asset_uuid, totp).await
    }

    /// Create a mandate through vauban-access directly (no TOTP), for
    /// tests that need one as a starting point.
    async fn mandate(&self, app: &TestApp) -> Uuid {
        let secret = db_mandate::draw_secret();
        let hash = shared::db_mandate::hash_secret(&secret).unwrap().to_bytes();
        let issued = app
            .app_state
            .access_client
            .issue_db_mandate(DbMandateIssue {
                user_uuid: &self.user.user.uuid.to_string(),
                asset_uuid: &self.asset_uuid.to_string(),
                secret_hash: hash,
                secret_prefix: shared::db_mandate::display_prefix(&secret),
                client_ip: "127.0.0.1",
            })
            .await
            .expect("vauban-access reachable")
            .expect("mandate issued");
        Uuid::parse_str(&issued.mandate_uuid).unwrap()
    }
}

async fn ask_for(
    app: &TestApp,
    user: &TestUserWithMfa,
    asset_uuid: Uuid,
    totp: &str,
) -> axum_test::TestResponse {
    let csrf = app.generate_csrf_token();
    app.server
        .post(&format!("/assets/{asset_uuid}/db-mandate"))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", user.token, csrf),
        )
        .form(&serde_json::json!({ "csrf_token": csrf, "totp_code": totp }))
        .await
}

/// Forget the last TOTP window the user consumed, as if 30 seconds had
/// passed: a test that asks twice does not have to wait for them.
async fn next_totp_window(conn: &mut AsyncPgConnection, user_id: i32) {
    use vauban_web::schema::users;
    diesel::update(users::table.filter(users::id.eq(user_id)))
        .set(users::last_totp_used_window.eq(None::<i64>))
        .execute(conn)
        .await
        .expect("reset totp window");
}

/// The secret a result fragment shows.
fn secret_in(body: &str) -> Option<String> {
    let at = body.find("vbd_")?;
    let candidate: String = body[at..]
        .chars()
        .take(shared::db_mandate::SECRET_LEN)
        .collect();
    shared::db_mandate::is_well_formed_secret(&candidate).then_some(candidate)
}

/// (uuid, hash, prefix, protocol, revoked at, reason), oldest first.
type MandateDbRow = (
    Uuid,
    String,
    String,
    String,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<String>,
);

async fn mandates_of(conn: &mut AsyncPgConnection, user_id: i32) -> Vec<MandateDbRow> {
    use vauban_web::schema::db_mandates as m;
    m::table
        .filter(m::user_id.eq(user_id))
        .order(m::id.asc())
        .select((
            m::uuid,
            m::secret_hash,
            m::secret_prefix,
            m::protocol,
            m::revoked_at,
            m::revoke_reason,
        ))
        .load(conn)
        .await
        .expect("mandates")
}

/// An open tunnel of a mandate, as vauban-access would have written it.
async fn open_tunnel(conn: &mut AsyncPgConnection, mandate: Uuid) -> i32 {
    use vauban_web::schema::{db_mandates as m, db_transports as t};
    let (mandate_id, user_id, asset_id, protocol, revision): (i32, i32, i32, String, i32) =
        m::table
            .filter(m::uuid.eq(mandate))
            .select((
                m::id,
                m::user_id,
                m::asset_id,
                m::protocol,
                m::route_revision,
            ))
            .first(conn)
            .await
            .expect("mandate");
    let peer: ipnetwork::IpNetwork = "127.0.0.1".parse().unwrap();
    diesel::insert_into(t::table)
        .values((
            t::mandate_id.eq(mandate_id),
            t::user_id.eq(user_id),
            t::asset_id.eq(asset_id),
            t::protocol.eq(protocol),
            t::route_revision.eq(revision),
            t::peer_ip.eq(peer),
        ))
        .returning(t::id)
        .get_result(conn)
        .await
        .expect("transport")
}

async fn asset_list(app: &TestApp, user: &TestUserWithMfa) -> String {
    app.server
        .get("/assets")
        .add_header(COOKIE, format!("access_token={}", user.token))
        .await
        .text()
}

async fn rows(app: &TestApp, user: &TestUserWithMfa, scope_all: bool) -> axum_test::TestResponse {
    let path = if scope_all {
        "/accounts/db-mandates/rows?scope=all"
    } else {
        "/accounts/db-mandates/rows"
    };
    app.server
        .get(path)
        .add_header(COOKIE, format!("access_token={}", user.token))
        .await
}

async fn post_revoke(app: &TestApp, user: &TestUserWithMfa, mandate: Uuid) -> StatusCode {
    let csrf = app.generate_csrf_token();
    app.server
        .post(&format!("/accounts/db-mandates/{mandate}/revoke"))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", user.token, csrf),
        )
        .form(&serde_json::json!({ "csrf_token": csrf }))
        .await
        .status_code()
}

// =============================================================================
// Issuance
// =============================================================================

#[tokio::test]
#[serial]
async fn e2e_issuance_shows_the_secret_once_and_announces_the_address() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_issue", "postgres", &["postgres"]).await;

    let response = f.ask(app).await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(
        response.header(CACHE_CONTROL).to_str().unwrap(),
        "no-store",
        "a fragment that holds the secret is never stored"
    );
    let body = response.text();
    let secret = secret_in(&body).expect("the fragment shows a mandate secret");
    assert_eq!(body.matches(&secret).count(), 1, "shown once");
    // The tunnel, then the database through it.
    assert!(body.contains("bastion.contoso.com"));
    assert!(body.contains(">2223<"));
    assert!(body.contains("PostgreSQL"));
    assert!(body.contains(">5432<"));
    assert!(body.contains("app_reader"));
    assert!(body.contains("appdb"));
    assert!(body.contains("Leave it empty"));
    // Never the credential of the asset, in any form.
    assert!(!body.contains("v1:ciphertext"));

    // What is stored is the hash and a prefix, never the secret.
    let stored = mandates_of(&mut conn, f.user.user.id).await;
    assert_eq!(stored.len(), 1);
    let (mandate_uuid, hash, prefix, protocol, revoked_at, _) = stored[0].clone();
    assert_eq!(
        hash,
        shared::db_mandate::hash_secret(&secret).unwrap().to_hex()
    );
    assert_ne!(hash, secret);
    assert_eq!(prefix, shared::db_mandate::display_prefix(&secret));
    assert!(prefix.len() < secret.len() / 4);
    assert_eq!(protocol, "postgres");
    assert!(revoked_at.is_none());

    // The proxy was told the address, and nothing secret.
    let wanted = mandate_uuid.to_string();
    let announced = wait_db_proxy_message(
        |m| matches!(m, Message::DbMandateAnnounce { mandate_uuid, .. } if *mandate_uuid == wanted),
    )
    .await;
    let Message::DbMandateAnnounce {
        ip, window_ends_at, ..
    } = announced
    else {
        unreachable!()
    };
    assert_eq!(ip, "127.0.0.1");
    assert!(window_ends_at > chrono::Utc::now().timestamp());
    for message in db_proxy_log() {
        let text = format!("{message:?}");
        assert!(!text.contains(&secret));
        assert!(!text.contains(&hash));
    }

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn mysql_asset_gets_the_window_of_its_engine() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_my", "mysql", &["mysql"]).await;
    let body = f.ask(app).await.text();
    assert!(secret_in(&body).is_some(), "{body}");
    assert!(body.contains("MySQL / MariaDB"));
    assert!(body.contains(">3306<"));
    assert!(body.contains("-L 3306:127.0.0.1:3306"));
    assert_eq!(mandates_of(&mut conn, f.user.user.id).await[0].3, "mysql");
    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_mandate_without_totp_is_rejected() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_nototp", "postgres", &["postgres"]).await;
    for code in ["", "000000", "12345", "abcdef"] {
        let body = f.ask_with(app, code).await.text();
        assert!(secret_in(&body).is_none(), "code {code:?}: {body}");
    }
    assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());
    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_replayed_totp_creates_no_second_mandate() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_replay", "postgres", &["postgres"]).await;
    let code = current_totp_for(&f.user.mfa_secret);
    assert!(secret_in(&f.ask_with(app, &code).await.text()).is_some());
    let again = f.ask_with(app, &code).await.text();
    assert!(secret_in(&again).is_none(), "{again}");
    assert_eq!(mandates_of(&mut conn, f.user.user.id).await.len(), 1);
    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_mandate_without_csrf_is_rejected() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_csrf", "postgres", &["postgres"]).await;
    let response = app
        .server
        .post(&format!("/assets/{}/db-mandate", f.asset_uuid))
        .add_header(COOKIE, f.cookie(&app.generate_csrf_token()))
        .form(&serde_json::json!({
            "csrf_token": "not-the-token",
            "totp_code": current_totp_for(&f.user.mfa_secret),
        }))
        .await;
    assert!(response.status_code().is_client_error());
    assert!(secret_in(&response.text()).is_none());
    assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());
    test_db::cleanup(&mut conn).await;
}

/// Each engine has its own rule: a rule for one grants nothing on an
/// asset of the other, and a rule for `ssh` grants neither.
#[tokio::test]
#[serial]
async fn attack_rule_for_another_protocol_grants_no_sql_mandate() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    for (engine, rule) in [
        ("postgres", "mysql"),
        ("mysql", "postgres"),
        ("postgres", "ssh"),
        ("mysql", "sftp"),
    ] {
        let f = Fixture::new(&mut conn, app, "db_other", engine, &[rule]).await;
        let body = f.ask(app).await.text();
        assert!(secret_in(&body).is_none(), "{engine} with {rule}: {body}");
        assert!(
            body.contains("No access rule grants you SQL access"),
            "{body}"
        );
        assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());
    }
    test_db::cleanup(&mut conn).await;
}

/// An asset that is not a SQL asset, an asset that does not exist and
/// an identifier that is not one all answer the same: not found.
#[tokio::test]
#[serial]
async fn attack_sql_mandate_on_another_kind_of_asset_is_not_found() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let user =
        create_test_user_with_mfa(&mut conn, &app.auth_service, &unique_name("db_notsql")).await;
    let ssh_id = create_simple_ssh_asset(&mut conn, &unique_name("db_notsql"), user.user.id).await;
    grant_user_access_to_asset(
        &mut conn,
        user.user.id,
        ssh_id,
        &unique_name("db_notsql"),
        &["ssh", "postgres", "mysql"],
    )
    .await;
    let ssh_uuid = crate::fixtures::get_asset_uuid(&mut conn, ssh_id).await;
    let code = current_totp_for(&user.mfa_secret);
    for target in [ssh_uuid.to_string(), Uuid::new_v4().to_string(), "x".into()] {
        let csrf = app.generate_csrf_token();
        let response = app
            .server
            .post(&format!("/assets/{target}/db-mandate"))
            .add_header(
                COOKIE,
                format!("access_token={}; __vauban_csrf={}", user.token, csrf),
            )
            .form(&serde_json::json!({ "csrf_token": csrf, "totp_code": code }))
            .await;
        assert_eq!(response.status_code(), StatusCode::NOT_FOUND, "{target}");
    }
    // The code was not consumed by a request that could not succeed.
    assert!(mandates_of(&mut conn, user.user.id).await.is_empty());
    test_db::cleanup(&mut conn).await;
}

/// A new mandate for the same asset replaces the previous secret.
#[tokio::test]
#[serial]
async fn a_new_mandate_replaces_the_previous_one() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_super", "postgres", &["postgres"]).await;
    let first = secret_in(&f.ask(app).await.text()).expect("first");
    next_totp_window(&mut conn, f.user.user.id).await;
    let second = secret_in(&f.ask(app).await.text()).expect("second");
    assert_ne!(first, second);
    let stored = mandates_of(&mut conn, f.user.user.id).await;
    assert_eq!(stored.len(), 2);
    assert!(stored[0].4.is_some());
    assert_eq!(stored[0].5.as_deref(), Some("superseded"));
    assert!(stored[1].4.is_none());
    test_db::cleanup(&mut conn).await;
}

// =============================================================================
// Listener switch and availability of the proxy
// =============================================================================

/// With `[ssh.database]` off: no route, no page, no link, no row in
/// the asset list, and no request can be filed.
#[tokio::test]
#[serial]
async fn listener_off_hides_the_routes_the_link_and_the_assets() {
    let on = TestApp::spawn_database().await;
    let off = TestApp::spawn().await;
    let mut conn = on.get_conn().await;
    let f = Fixture::new(&mut conn, on, "db_off", "postgres", &["postgres"]).await;
    let name: String = {
        use vauban_web::schema::assets;
        assets::table
            .filter(assets::id.eq(f.asset_id))
            .select(assets::name)
            .first(&mut conn)
            .await
            .unwrap()
    };

    // On: the asset is listed with its button, and the link is there.
    let listed = asset_list(on, &f.user).await;
    assert!(listed.contains(&name));
    assert!(listed.contains("data-testid=\"sql-btn\""));
    assert!(listed.contains("href=\"/accounts/db-mandates\""));

    // Off, same database, same user.
    let listed = asset_list(off, &f.user).await;
    assert!(!listed.contains(&name), "a SQL asset is not listed");
    assert!(!listed.contains("data-testid=\"sql-btn\""));
    assert!(!listed.contains("href=\"/accounts/db-mandates\""));
    assert_eq!(
        ask_for(
            off,
            &f.user,
            f.asset_uuid,
            &current_totp_for(&f.user.mfa_secret)
        )
        .await
        .status_code(),
        StatusCode::NOT_FOUND
    );
    for path in ["/accounts/db-mandates", "/accounts/db-mandates/rows"] {
        let response = off
            .server
            .get(path)
            .add_header(COOKIE, format!("access_token={}", f.user.token))
            .await;
        assert_eq!(response.status_code(), StatusCode::NOT_FOUND, "{path}");
    }
    let csrf = off.generate_csrf_token();
    off.server
        .post("/sessions/request")
        .add_header(COOKIE, f.cookie(&csrf))
        .add_header("HX-Request", "true")
        .form(&serde_json::json!({
            "csrf_token": csrf,
            "asset_uuid": f.asset_uuid.to_string(),
            "session_type": "postgres",
            "justification": "Read the quarterly figures from the reporting base.",
        }))
        .await;
    {
        use vauban_web::schema::proxy_sessions;
        let filed: i64 = proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(f.user.user.id))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(filed, 0, "no request is filed while the listener is off");
    }
    assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());

    test_db::cleanup(&mut conn).await;
}

/// The proxy is not ready: nothing is issued, the authenticator code
/// is not spent, and the asset list says the service is unavailable
/// instead of offering a button.
#[tokio::test]
#[serial]
async fn proxy_not_ready_issues_nothing_and_spends_no_code() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_notready", "postgres", &["postgres"]).await;
    let proxy = app.app_state.proxy_db.clone().expect("mock proxy");

    proxy.set_ready(false);
    let code = current_totp_for(&f.user.mfa_secret);
    let body = f.ask_with(app, &code).await.text();
    let listed = asset_list(app, &f.user).await;
    proxy.set_ready(true);

    assert!(secret_in(&body).is_none(), "{body}");
    assert!(
        body.contains("SQL access service is not available"),
        "{body}"
    );
    assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());
    assert!(listed.contains("data-testid=\"sql-unavailable\""));
    assert!(!listed.contains("data-testid=\"sql-btn\""));

    // The same code still works: it was not consumed.
    let body = f.ask_with(app, &code).await.text();
    assert!(secret_in(&body).is_some(), "{body}");
    assert!(
        asset_list(app, &f.user)
            .await
            .contains("data-testid=\"sql-btn\"")
    );

    test_db::cleanup(&mut conn).await;
}

/// The mandate was created and the proxy could not be told its
/// address: the mandate is revoked and its secret is not returned.
#[tokio::test]
#[serial]
async fn e2e_failed_announcement_revokes_the_mandate_and_shows_no_secret() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_annfail", "postgres", &["postgres"]).await;

    // A proxy that said it was ready and whose pipe is now closed.
    let dead = {
        let (web_side, proxy_side) = shared::ipc::IpcChannel::pair().expect("ipc pair");
        let (read_fd, write_fd) = (web_side.read_fd(), web_side.write_fd());
        std::mem::forget(web_side);
        drop(proxy_side);
        let client = vauban_web::ipc::ProxyDbClient::new(read_fd, write_fd).expect("client");
        client.set_ready(true);
        client
    };
    let mut state = app.app_state.clone();
    state.proxy_db = Some(dead);

    let outcome = db_mandate::issue(
        &state,
        IssueRequest {
            user_uuid: &f.user.user.uuid.to_string(),
            asset_uuid: &f.asset_uuid.to_string(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
    )
    .await;
    assert!(
        matches!(outcome, Err(IssueError::ServiceUnavailable)),
        "no secret is returned"
    );
    let stored = mandates_of(&mut conn, f.user.user.id).await;
    assert_eq!(stored.len(), 1, "vauban-access had created it");
    assert!(stored[0].4.is_some(), "and it is revoked");
    assert_eq!(stored[0].5.as_deref(), Some("policy"));
    // Nothing of it is listed.
    assert!(
        !rows(app, &f.user, false)
            .await
            .text()
            .contains(&format!("db-mandate-{}", stored[0].0))
    );

    test_db::cleanup(&mut conn).await;
}

// =============================================================================
// Rule, approval, buttons
// =============================================================================

/// A rule that grants `protocols` and requires an approval.
async fn approval_fixture(
    conn: &mut AsyncPgConnection,
    app: &TestApp,
    hint: &str,
    engine: &str,
    protocols: &[&str],
) -> Fixture {
    let f = Fixture::new(conn, app, hint, engine, &[]).await;
    let ug = create_test_vauban_group(conn, &unique_name(hint)).await;
    let ag = create_test_asset_group(conn, &unique_name(hint)).await;
    add_user_to_vauban_group(conn, f.user.user.id, &ug).await;
    let ag_id = crate::fixtures::asset_group_id_by_uuid(conn, &ag).await;
    crate::fixtures::add_asset_to_asset_group_by_id(conn, f.asset_id, ag_id).await;
    create_test_access_rule_with_constraints(conn, &ug, &ag, protocols, false, true, None).await;
    f
}

/// An approved request of `session_type` for the fixture's pair.
async fn approve(conn: &mut AsyncPgConnection, f: &Fixture, session_type: SessionType) -> Uuid {
    use vauban_web::schema::proxy_sessions;
    let session =
        crate::fixtures::create_approved_session(conn, f.user.user.id, f.asset_id, Some(3600))
            .await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(session)))
        .set(proxy_sessions::session_type.eq(session_type))
        .execute(conn)
        .await
        .expect("retype approval");
    session
}

#[tokio::test]
#[serial]
async fn e2e_approval_required_then_request_then_mandate() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = approval_fixture(&mut conn, app, "db_appr", "postgres", &["postgres"]).await;

    // The row offers a request, not a mandate.
    let listed = asset_list(app, &f.user).await;
    assert!(listed.contains("data-testid=\"request-sql-btn\""));
    assert!(!listed.contains("data-testid=\"sql-btn\""));

    // No approval: no mandate, and the way to ask for one.
    let body = f.ask(app).await.text();
    assert!(secret_in(&body).is_none());
    assert!(body.contains("requires an approval"), "{body}");
    assert!(body.contains("Request SQL access"));
    assert!(
        body.contains(r#"data-protocol="postgres""#),
        "the request names its engine"
    );

    // The request is filed for `postgres`.
    let csrf = app.generate_csrf_token();
    let response = app
        .server
        .post("/sessions/request")
        .add_header(COOKIE, f.cookie(&csrf))
        .add_header("HX-Request", "true")
        .form(&serde_json::json!({
            "csrf_token": csrf,
            "asset_uuid": f.asset_uuid.to_string(),
            "session_type": "postgres",
            "justification": "Read the quarterly figures from the reporting base.",
        }))
        .await;
    assert!(response.status_code().is_success(), "{}", response.text());
    {
        use vauban_web::schema::proxy_sessions;
        let pending: Vec<SessionType> = proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(f.user.user.id))
            .filter(proxy_sessions::status.eq("pending"))
            .select(proxy_sessions::session_type)
            .load(&mut conn)
            .await
            .unwrap();
        assert_eq!(pending, [SessionType::Postgres]);
    }

    // Once approved, for `postgres`, the mandate is issued and the row
    // offers the button.
    approve(&mut conn, &f, SessionType::Postgres).await;
    next_totp_window(&mut conn, f.user.user.id).await;
    let body = f.ask(app).await.text();
    assert!(secret_in(&body).is_some(), "{body}");
    assert!(
        asset_list(app, &f.user)
            .await
            .contains("data-testid=\"sql-btn\"")
    );

    test_db::cleanup(&mut conn).await;
}

/// A request for the other engine cannot be filed on an asset: the
/// protocol must be the one the asset serves.
#[tokio::test]
#[serial]
async fn attack_request_for_the_other_engine_is_refused() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = approval_fixture(
        &mut conn,
        app,
        "db_wrongreq",
        "postgres",
        &["postgres", "mysql", "ssh"],
    )
    .await;
    for wrong in ["mysql", "ssh", "sftp"] {
        let csrf = app.generate_csrf_token();
        app.server
            .post("/sessions/request")
            .add_header(COOKIE, f.cookie(&csrf))
            .add_header("HX-Request", "true")
            .form(&serde_json::json!({
                "csrf_token": csrf,
                "asset_uuid": f.asset_uuid.to_string(),
                "session_type": wrong,
                "justification": "Read the quarterly figures from the reporting base.",
            }))
            .await;
    }
    use vauban_web::schema::proxy_sessions;
    let filed: i64 = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(f.user.user.id))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(filed, 0);
    test_db::cleanup(&mut conn).await;
}

/// An approval is an approval of one protocol. One held for another
/// protocol, the other engine included, opens nothing here.
#[tokio::test]
#[serial]
async fn attack_approval_of_another_protocol_grants_no_sql_mandate() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    for other in [SessionType::Mysql, SessionType::Ssh, SessionType::Sftp] {
        let f = approval_fixture(&mut conn, app, "db_otherappr", "postgres", &["postgres"]).await;
        approve(&mut conn, &f, other).await;
        let body = f.ask(app).await.text();
        assert!(secret_in(&body).is_none(), "{other:?}: {body}");
        assert!(body.contains("requires an approval"), "{other:?}");
        assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());
        // And the row still offers the request.
        assert!(
            asset_list(app, &f.user)
                .await
                .contains("data-testid=\"request-sql-btn\"")
        );
    }
    test_db::cleanup(&mut conn).await;
}

/// A SQL asset never has a Connect button, whatever the rule says, and
/// a row listed through a rule for another protocol offers nothing.
#[tokio::test]
#[serial]
async fn sql_asset_rows_offer_sql_access_and_never_a_web_session() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_rows", "postgres", &["postgres"]).await;
    let listed = asset_list(app, &f.user).await;
    assert!(listed.contains("data-testid=\"sql-btn\""));
    assert!(listed.contains(&format!("/assets/{}/db-mandate", f.asset_uuid)));
    assert!(listed.contains("SQL &middot; PostgreSQL"));
    for connect in ["connect", "connect-rdp", "connect-mcp", "connect-iacs"] {
        assert!(
            !listed.contains(&format!("hx-post=\"/assets/{}/{connect}\"", f.asset_uuid)),
            "{connect}"
        );
    }
    // Nor the modal that leads to one.
    assert!(!listed.contains(&format!("data-connect-uuid=\"{}\"", f.asset_uuid)));

    test_db::cleanup(&mut conn).await;
}

/// Loopback SQL rows show the engine badge and the gateway hostname on
/// both `/assets` and `/assets/manage`. An SSH row shows neither badge.
#[tokio::test]
#[serial]
async fn sql_loopback_rows_share_badges_and_gateway_endpoint_on_both_lists() {
    use vauban_web::schema::assets;

    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let admin =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("db_ident")).await;
    let gw_id = create_simple_ssh_asset(&mut conn, "gw-ident", admin.user.id).await;
    diesel::update(assets::table.filter(assets::id.eq(gw_id)))
        .set(assets::hostname.eq("gw01.contoso.com"))
        .execute(&mut conn)
        .await
        .expect("gateway hostname");

    let asset_uuid = Uuid::new_v4();
    let asset_name = unique_name("pg-loop-ident");
    let asset_id: i32 = diesel::insert_into(assets::table)
        .values((
            assets::uuid.eq(asset_uuid),
            assets::name.eq(&asset_name),
            assets::hostname.eq("127.0.0.1"),
            assets::port.eq(5432),
            assets::asset_type.eq("postgres"),
            assets::status.eq("online"),
            assets::connection_config.eq(serde_json::json!({
                "password": "v1:ciphertext",
                "db_database": "appdb",
            })),
            assets::connection_username.eq("app_reader"),
            assets::db_route_mode.eq("ssh_loopback"),
            assets::ssh_gateway_asset_id.eq(gw_id),
            assets::db_route_revision.eq(1),
        ))
        .returning(assets::id)
        .get_result(&mut conn)
        .await
        .expect("loopback sql asset");
    grant_user_access_to_asset(
        &mut conn,
        admin.user.id,
        asset_id,
        &unique_name("db_ident"),
        &["postgres"],
    )
    .await;
    grant_user_access_to_asset(
        &mut conn,
        admin.user.id,
        gw_id,
        &unique_name("gw_ident"),
        &["ssh"],
    )
    .await;

    let gw_name: String = assets::table
        .filter(assets::id.eq(gw_id))
        .select(assets::name)
        .first(&mut conn)
        .await
        .expect("gateway name");

    let user_list = app
        .server
        .get(&format!("/assets?search={asset_name}"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    let manage_list = app
        .server
        .get(&format!("/assets/manage?search={asset_name}"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();

    for (page, html) in [("/assets", &user_list), ("/assets/manage", &manage_list)] {
        assert!(
            html.contains("SQL &middot; PostgreSQL"),
            "{page} must show the SQL engine badge"
        );
        assert!(
            html.contains("127.0.0.1:5432 running on gw01.contoso.com"),
            "{page} must name the gateway of a loopback SQL asset"
        );
        assert!(
            !html.contains("data-rdp-auth-mode-badge"),
            "{page} SQL rows must not carry an RDP badge"
        );
    }

    for path in [
        format!("/assets?search={gw_name}"),
        format!("/assets/manage?search={gw_name}"),
    ] {
        let html = app
            .server
            .get(&path)
            .add_header(COOKIE, format!("access_token={}", admin.token))
            .await
            .text();
        assert!(
            !html.contains("SQL &middot;"),
            "{path} SSH row must not carry a SQL badge"
        );
        assert!(
            !html.contains("data-rdp-auth-mode-badge"),
            "{path} SSH row must not carry an RDP badge"
        );
    }

    let detail = app
        .server
        .get(&format!("/assets/manage/{asset_uuid}"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(detail.contains("127.0.0.1:5432 running on gw01.contoso.com"));
    assert!(detail.contains("gw01.contoso.com"));

    test_db::cleanup(&mut conn).await;
}

/// The name of the asset reaches the modal through a data attribute,
/// never through a script string.
#[tokio::test]
#[serial]
async fn asset_name_never_reaches_a_script_string() {
    use vauban_web::schema::assets;
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_xss", "postgres", &["postgres"]).await;
    let hostile = format!("pg');alert(1);// {}", &f.asset_uuid.to_string()[..8]);
    diesel::update(assets::table.filter(assets::id.eq(f.asset_id)))
        .set(assets::name.eq(&hostile))
        .execute(&mut conn)
        .await
        .unwrap();
    let listed = asset_list(app, &f.user).await;
    assert!(listed.contains("data-testid=\"sql-btn\""));
    assert!(!listed.contains("pg');alert(1)"), "the quote is escaped");
    assert!(listed.contains("$el.dataset.label"));
    test_db::cleanup(&mut conn).await;
}

// =============================================================================
// Lists and revocation
// =============================================================================

#[tokio::test]
#[serial]
async fn each_user_lists_their_own_mandates_only() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let alice = Fixture::new(&mut conn, app, "db_la", "postgres", &["postgres"]).await;
    let bob = Fixture::new(&mut conn, app, "db_lb", "mysql", &["mysql"]).await;
    let hers = alice.mandate(app).await;
    let his = bob.mandate(app).await;

    let page = app
        .server
        .get("/accounts/db-mandates")
        .add_header(COOKIE, format!("access_token={}", alice.user.token))
        .await;
    assert_eq!(page.status_code(), StatusCode::OK);
    let page = page.text();
    assert!(page.contains("How SQL Access Works"));
    assert!(!page.contains("db-mandates-all-body"));

    let response = rows(app, &alice.user, false).await;
    assert_eq!(response.header(CACHE_CONTROL).to_str().unwrap(), "no-store");
    let html = response.text();
    assert!(html.contains(&format!("db-mandate-{hers}")));
    assert!(!html.contains(&format!("db-mandate-{his}")));
    assert!(html.contains("PostgreSQL"));
    // No hash, anywhere in the rows.
    let hash = &mandates_of(&mut conn, alice.user.user.id).await[0].1;
    assert!(!html.contains(hash.as_str()));

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_supervision_view_without_permission_is_rejected() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_sup", "postgres", &["postgres"]).await;
    let mandate = f.mandate(app).await;
    let admin =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("db_sup_adm")).await;

    assert_eq!(
        rows(app, &f.user, true).await.status_code(),
        StatusCode::NOT_FOUND
    );
    let all = rows(app, &admin, true).await;
    assert_eq!(all.status_code(), StatusCode::OK);
    let all = all.text();
    assert!(all.contains(&format!("db-mandate-{mandate}-all")));
    assert!(all.contains(&f.user.user.username));
    let page = app
        .server
        .get("/accounts/db-mandates")
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(page.contains("All SQL access (supervision)"));

    test_db::cleanup(&mut conn).await;
}

/// The page lists what is still alive, nothing else: an open access,
/// one whose window closed while it still holds a tunnel, and one a
/// newer mandate replaced while its tunnel is still open.
#[tokio::test]
#[serial]
async fn only_live_mandates_are_listed_with_their_tunnels() {
    use vauban_web::schema::db_mandates as m;
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let open = Fixture::new(&mut conn, app, "db_lu_open", "postgres", &["postgres"]).await;
    let closed = Fixture::new(&mut conn, app, "db_lu_closed", "postgres", &["postgres"]).await;
    let holding = Fixture::new(&mut conn, app, "db_lu_hold", "postgres", &["postgres"]).await;
    let revoked = Fixture::new(&mut conn, app, "db_lu_rev", "postgres", &["postgres"]).await;
    let replaced = Fixture::new(&mut conn, app, "db_lu_repl", "postgres", &["postgres"]).await;

    let open_id = open.mandate(app).await;
    let closed_id = closed.mandate(app).await;
    let holding_id = holding.mandate(app).await;
    let revoked_id = revoked.mandate(app).await;
    let old_id = replaced.mandate(app).await;
    open_tunnel(&mut conn, old_id).await;
    let new_id = replaced.mandate(app).await;

    open_tunnel(&mut conn, holding_id).await;
    open_tunnel(&mut conn, holding_id).await;
    let past = chrono::Utc::now() - chrono::Duration::minutes(5);
    diesel::update(m::table.filter(m::uuid.eq_any([closed_id, holding_id])))
        .set((
            m::issued_at.eq(past - chrono::Duration::minutes(10)),
            m::window_ends_at.eq(past),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        post_revoke(app, &revoked.user, revoked_id).await,
        StatusCode::NO_CONTENT
    );

    let shown = |html: &str, id: Uuid| html.contains(&format!("db-mandate-{id}"));
    assert!(shown(&rows(app, &open.user, false).await.text(), open_id));
    assert!(!shown(
        &rows(app, &closed.user, false).await.text(),
        closed_id
    ));
    assert!(!shown(
        &rows(app, &revoked.user, false).await.text(),
        revoked_id
    ));
    let still = rows(app, &holding.user, false).await.text();
    assert!(shown(&still, holding_id), "it still holds tunnels");
    assert!(still.contains("Window closed"));
    assert!(still.contains("2 open tunnels"));
    assert!(still.contains(&format!("/accounts/db-mandates/{holding_id}/revoke")));

    // The replaced mandate and its successor are both listed; the old
    // one says what happened to it and can be revoked for its tunnel.
    let both = rows(app, &replaced.user, false).await.text();
    assert!(shown(&both, old_id) && shown(&both, new_id));
    assert!(both.contains("Replaced"));
    assert!(both.contains(&format!("/accounts/db-mandates/{old_id}/revoke")));

    // Nothing was deleted.
    for f in [&open, &closed, &holding, &revoked] {
        assert_eq!(mandates_of(&mut conn, f.user.user.id).await.len(), 1);
    }

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn owner_revokes_and_the_proxy_is_told() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_revoke", "postgres", &["postgres"]).await;
    let mandate = f.mandate(app).await;

    assert_eq!(
        post_revoke(app, &f.user, mandate).await,
        StatusCode::NO_CONTENT
    );
    let stored = mandates_of(&mut conn, f.user.user.id).await;
    assert!(stored[0].4.is_some());
    assert_eq!(stored[0].5.as_deref(), Some("owner"));
    let wanted = mandate.to_string();
    wait_db_proxy_message(
        |m| matches!(m, Message::DbMandateRevoke { mandate_uuid } if *mandate_uuid == wanted),
    )
    .await;
    // Idempotent: the second time changes nothing.
    assert_eq!(
        post_revoke(app, &f.user, mandate).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        mandates_of(&mut conn, f.user.user.id).await[0].5.as_deref(),
        Some("owner")
    );

    test_db::cleanup(&mut conn).await;
}

/// Revoking a replaced mandate closes its tunnels: the proxy is told,
/// and the reason of the row says who did it.
#[tokio::test]
#[serial]
async fn replaced_mandate_with_a_tunnel_can_still_be_revoked() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_revrepl", "postgres", &["postgres"]).await;
    let old = f.mandate(app).await;
    open_tunnel(&mut conn, old).await;
    let _new = f.mandate(app).await;
    assert_eq!(
        mandates_of(&mut conn, f.user.user.id).await[0].5.as_deref(),
        Some("superseded")
    );

    assert_eq!(post_revoke(app, &f.user, old).await, StatusCode::NO_CONTENT);
    let stored = mandates_of(&mut conn, f.user.user.id).await;
    assert_eq!(stored[0].5.as_deref(), Some("owner"));
    assert!(stored[1].4.is_none(), "the newer mandate is untouched");
    let wanted = old.to_string();
    wait_db_proxy_message(
        |m| matches!(m, Message::DbMandateRevoke { mandate_uuid } if *mandate_uuid == wanted),
    )
    .await;

    test_db::cleanup(&mut conn).await;
}

/// SECURITY: a cut the proxy never received is told again, for a session that
/// ended as for a mandate that was revoked. Not for one that a newer mandate
/// replaced: its connections live on.
#[tokio::test]
#[serial]
async fn attack_a_sql_cut_that_was_lost_is_rejected() {
    use vauban_web::schema::{db_mandates, proxy_sessions as ps};
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_lost", "postgres", &["postgres"]).await;
    let replaced = f.mandate(app).await;
    let revoked = f.mandate(app).await;
    // Written as the cut writes them, with no word to the proxy.
    diesel::update(db_mandates::table.filter(db_mandates::uuid.eq(revoked)))
        .set((
            db_mandates::revoked_at.eq(chrono::Utc::now()),
            db_mandates::revoke_reason.eq("owner"),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let (id, session) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, f.asset_id, "postgres", "active")
            .await;
    diesel::update(ps::table.filter(ps::id.eq(id)))
        .set((
            ps::status.eq("terminated"),
            ps::termination_reason.eq("user_terminated"),
            ps::disconnected_at.eq(chrono::Utc::now()),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    vauban_web::services::session_termination::resend_lost_terminates(&app.app_state).await;
    let wanted = session.to_string();
    wait_db_proxy_message(
        |m| matches!(m, Message::DbSessionClose { session_id } if *session_id == wanted),
    )
    .await;
    let (wanted, other) = (revoked.to_string(), replaced.to_string());
    let told = wait_db_proxy_message(
        |m| matches!(m, Message::DbMandateRevoke { mandate_uuid } if *mandate_uuid == wanted),
    )
    .await;
    assert!(!format!("{told:?}").contains(&other));

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_revoke_of_another_users_mandate_is_rejected() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let victim = Fixture::new(&mut conn, app, "db_rv", "postgres", &["postgres"]).await;
    let attacker = Fixture::new(&mut conn, app, "db_ra", "postgres", &["postgres"]).await;
    let mandate = victim.mandate(app).await;

    // Someone else's mandate answers like one that does not exist.
    assert_eq!(
        post_revoke(app, &attacker.user, mandate).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        post_revoke(app, &attacker.user, Uuid::new_v4()).await,
        StatusCode::NOT_FOUND
    );
    assert!(
        mandates_of(&mut conn, victim.user.user.id).await[0]
            .4
            .is_none()
    );
    // Without the CSRF token, not even the owner.
    let response = app
        .server
        .post(&format!("/accounts/db-mandates/{mandate}/revoke"))
        .add_header(COOKIE, victim.cookie(&app.generate_csrf_token()))
        .form(&serde_json::json!({ "csrf_token": "forged" }))
        .await;
    assert!(response.status_code().is_client_error());
    assert!(
        mandates_of(&mut conn, victim.user.user.id).await[0]
            .4
            .is_none()
    );

    // A supervisor can, and the row says so.
    let admin =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("db_r_adm")).await;
    assert_eq!(
        post_revoke(app, &admin, mandate).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        mandates_of(&mut conn, victim.user.user.id).await[0]
            .5
            .as_deref(),
        Some("supervisor")
    );

    test_db::cleanup(&mut conn).await;
}

// =============================================================================
// Withdrawal of what a mandate rests on, and termination
// =============================================================================

#[tokio::test]
#[serial]
async fn disabling_an_account_revokes_its_mandates_and_their_tunnels() {
    use vauban_web::schema::db_mandates as m;
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_cascade", "postgres", &["postgres"]).await;
    let other = Fixture::new(&mut conn, app, "db_cascade_o", "postgres", &["postgres"]).await;
    // A replaced mandate that holds a tunnel, a closed window without
    // one, and a live mandate.
    let replaced = f.mandate(app).await;
    open_tunnel(&mut conn, replaced).await;
    let live = f.mandate(app).await;
    let untouched = other.mandate(app).await;
    let history = other.mandate(app).await;
    let _ = untouched;
    let newest = other.mandate(app).await;
    let past = chrono::Utc::now() - chrono::Duration::minutes(5);
    diesel::update(m::table.filter(m::uuid.eq(newest)))
        .set((
            m::issued_at.eq(past - chrono::Duration::minutes(10)),
            m::window_ends_at.eq(past),
        ))
        .execute(&mut conn)
        .await
        .unwrap();

    // What account deactivation does: every login session dies.
    vauban_web::services::session_revocation::revoke_auth_sessions(
        &app.app_state,
        f.user.user.id,
        &f.user.user.uuid.to_string(),
        None,
        "deactivated",
    )
    .await;
    let stored = mandates_of(&mut conn, f.user.user.id).await;
    assert_eq!(stored.len(), 2);
    for row in &stored {
        assert!(row.4.is_some());
        assert_eq!(row.5.as_deref(), Some("policy"), "{}", row.0);
    }
    for wanted in [replaced.to_string(), live.to_string()] {
        wait_db_proxy_message(
            |m| matches!(m, Message::DbMandateRevoke { mandate_uuid } if *mandate_uuid == wanted),
        )
        .await;
    }
    // Another user's mandates are left as they were.
    let theirs = mandates_of(&mut conn, other.user.user.id).await;
    assert_eq!(theirs[1].0, history);
    assert_eq!(theirs[1].5.as_deref(), Some("superseded"));
    assert_eq!(theirs[2].0, newest);
    assert!(theirs[2].4.is_none());

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn terminating_a_sql_session_pushes_the_close_to_the_proxy() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_term", "postgres", &["postgres"]).await;
    let (id, uuid) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, f.asset_id, "postgres", "active")
            .await;
    let session: vauban_web::models::session::ProxySession = {
        use vauban_web::schema::proxy_sessions as ps;
        ps::table
            .filter(ps::id.eq(id))
            .first(&mut conn)
            .await
            .unwrap()
    };
    assert_eq!(session.session_type, SessionType::Postgres);
    vauban_web::services::session_termination::terminate_live_session(
        &app.app_state,
        &session,
        "terminated",
        None,
    )
    .await
    .expect("terminate");
    let wanted = uuid.to_string();
    wait_db_proxy_message(
        |m| matches!(m, Message::DbSessionClose { session_id } if *session_id == wanted),
    )
    .await;
    let status: String = {
        use vauban_web::schema::proxy_sessions as ps;
        ps::table
            .filter(ps::id.eq(id))
            .select(ps::status)
            .first(&mut conn)
            .await
            .unwrap()
    };
    assert_eq!(status, "terminated");

    test_db::cleanup(&mut conn).await;
}

/// A SQL connection names its journal when the proxy starts it: a
/// termination keeps that location instead of computing another one.
#[tokio::test]
#[serial]
async fn terminating_a_recorded_sql_session_keeps_its_named_journal() {
    let app = TestApp::spawn_database().await;
    assert!(app.app_state.config.recording.database_recording_enabled());
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_term_named", "postgres", &["postgres"]).await;
    let (id, _uuid) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, f.asset_id, "postgres", "active")
            .await;
    let named = "/var/vauban/recordings/sql/named-journal.jsonl";
    let session: vauban_web::models::session::ProxySession = {
        use vauban_web::schema::proxy_sessions as ps;
        diesel::update(ps::table.filter(ps::id.eq(id)))
            .set(ps::recording_path.eq(Some(named)))
            .get_result(&mut conn)
            .await
            .unwrap()
    };
    vauban_web::services::session_termination::terminate_live_session(
        &app.app_state,
        &session,
        "terminated",
        None,
    )
    .await
    .expect("terminate");
    let (status, is_recorded, path): (String, bool, Option<String>) = {
        use vauban_web::schema::proxy_sessions as ps;
        ps::table
            .filter(ps::id.eq(id))
            .select((ps::status, ps::is_recorded, ps::recording_path))
            .first(&mut conn)
            .await
            .unwrap()
    };
    assert_eq!(status, "terminated");
    assert!(is_recorded);
    assert_eq!(path.as_deref(), Some(named));

    test_db::cleanup(&mut conn).await;
}

/// A SQL connection under a rule without a duration limit reaches the
/// stale sweep while it is still live: the sweep closes it on the
/// proxy. Other sessions are not this proxy's.
#[tokio::test]
#[serial]
async fn sessions_swept_as_stale_are_closed_on_the_proxy_when_sql() {
    let app = TestApp::spawn_database().await;
    let postgres = Uuid::new_v4();
    let mysql = Uuid::new_v4();
    let ssh = Uuid::new_v4();
    let sftp = Uuid::new_v4();
    let rows = vec![
        (1, postgres, "postgres".to_string()),
        (2, mysql, "mysql".to_string()),
        (3, ssh, "ssh".to_string()),
        (4, sftp, "sftp".to_string()),
    ];
    let asked = vauban_web::tasks::cleanup::close_swept_sql_connections(&app.app_state, &rows);
    assert_eq!(asked, 2);
    for wanted in [postgres.to_string(), mysql.to_string()] {
        wait_db_proxy_message(
            |m| matches!(m, Message::DbSessionClose { session_id } if *session_id == wanted),
        )
        .await;
    }
    for other in [ssh.to_string(), sftp.to_string()] {
        assert!(
            !db_proxy_log().iter().any(
                |m| matches!(m, Message::DbSessionClose { session_id } if *session_id == other)
            )
        );
    }
    // And the SFTP sweep does not take a SQL row for one of its own.
    assert_eq!(
        vauban_web::tasks::cleanup::close_swept_sftp_connections(&app.app_state, &rows),
        0,
        "this app has no SSH proxy"
    );
}

/// An approved request for a SQL engine offers the SQL access modal on
/// My Requests, never a Connect form: there is no web session to open.
#[tokio::test]
#[serial]
async fn approved_sql_request_offers_sql_access_on_my_requests() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = approval_fixture(&mut conn, app, "db_myreq", "postgres", &["postgres"]).await;
    approve(&mut conn, &f, SessionType::Postgres).await;

    let page = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", f.user.token))
        .await;
    assert_eq!(page.status_code(), StatusCode::OK);
    let html = page.text();
    assert!(
        html.contains("data-testid=\"sql-btn\""),
        "the SQL access button"
    );
    assert!(html.contains(&format!(
        "data-db-url=\"/assets/{}/db-mandate\"",
        f.asset_uuid
    )));
    assert!(
        html.contains("id=\"db-mandate-result\""),
        "the modal is on the page"
    );
    for connect in ["connect", "connect-rdp", "connect-mcp"] {
        assert!(
            !html.contains(&format!("hx-post=\"/assets/{}/{connect}\"", f.asset_uuid)),
            "{connect}"
        );
    }
    assert!(!html.contains(&format!("data-connect-uuid=\"{}\"", f.asset_uuid)));

    test_db::cleanup(&mut conn).await;
}

/// The lists filter on each engine by its own name.
#[tokio::test]
#[serial]
async fn session_list_filters_on_each_sql_engine() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let admin =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("db_filt_adm")).await;
    let f = Fixture::new(&mut conn, app, "db_filt", "postgres", &["postgres"]).await;
    create_test_session_with_uuid(&mut conn, f.user.user.id, f.asset_id, "postgres", "active")
        .await;
    let name: String = {
        use vauban_web::schema::assets;
        assets::table
            .filter(assets::id.eq(f.asset_id))
            .select(assets::name)
            .first(&mut conn)
            .await
            .unwrap()
    };
    let list = |filter: &'static str| {
        let token = admin.token.clone();
        async move {
            app.server
                .get(&format!("/sessions?type={filter}"))
                .add_header(COOKIE, format!("access_token={token}"))
                .await
                .text()
        }
    };
    let html = list("postgres").await;
    assert!(html.contains(&name), "the PostgreSQL session is listed");
    assert!(html.contains("PGSQL"));
    assert!(html.contains("value=\"postgres\" selected"));
    assert!(html.contains("value=\"mysql\""));
    assert!(!list("mysql").await.contains(&name));
    assert!(!list("sftp").await.contains(&name));

    test_db::cleanup(&mut conn).await;
}

/// A transport the SQL proxy reports makes the lists of its mandate
/// reload: the owner's and the supervision one, and nobody else's.
/// What travels is the reload signal, with no data.
#[tokio::test]
#[serial]
async fn a_transport_reported_by_the_proxy_reloads_the_lists_of_its_mandate() {
    use shared::messages::DbCloseCause;
    use vauban_web::services::broadcast::WsChannel;

    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let owner = Fixture::new(&mut conn, app, "db_evt_o", "postgres", &["postgres"]).await;
    let other = Fixture::new(&mut conn, app, "db_evt_x", "postgres", &["postgres"]).await;
    let mandate = owner.mandate(app).await;

    let subscribe =
        |channel: WsChannel| async move { app.app_state.broadcast.subscribe(&channel).await };
    let mut own = subscribe(WsChannel::UserDbMandates(owner.user.user.uuid.to_string())).await;
    let mut theirs = subscribe(WsChannel::UserDbMandates(other.user.user.uuid.to_string())).await;
    let mut all = subscribe(WsChannel::AdminDbMandates).await;

    for message in [
        Message::DbTransportOpened {
            transport_id: Uuid::new_v4().to_string(),
            mandate_uuid: mandate.to_string(),
        },
        Message::DbTransportClosed {
            transport_id: Uuid::new_v4().to_string(),
            mandate_uuid: mandate.to_string(),
            cause: DbCloseCause::ClientClosed,
        },
    ] {
        db_mandate::on_proxy_event(&app.app_state, message).await;
        let signal = tokio::time::timeout(std::time::Duration::from_secs(2), own.recv())
            .await
            .expect("the owner's list is told")
            .expect("signal");
        assert!(signal.contains("/accounts/db-mandates/rows"));
        assert!(
            !signal.contains(&mandate.to_string()),
            "no data in the signal"
        );
        let signal = tokio::time::timeout(std::time::Duration::from_secs(2), all.recv())
            .await
            .expect("the supervision list is told")
            .expect("signal");
        assert!(signal.contains("scope=all"));
    }
    assert!(
        theirs.try_recv().is_err(),
        "another user's list hears nothing"
    );

    // A report that names no mandate, or another kind of message,
    // reloads nothing.
    db_mandate::on_proxy_event(
        &app.app_state,
        Message::DbTransportOpened {
            transport_id: "t".into(),
            mandate_uuid: "not-a-uuid".into(),
        },
    )
    .await;
    db_mandate::on_proxy_event(&app.app_state, Message::DbProxyReady { ready: true }).await;
    assert!(own.try_recv().is_err());
    assert!(all.try_recv().is_err());

    test_db::cleanup(&mut conn).await;
}

/// The supervision view shows the state of the SQL listener as it is
/// when it is asked, not as it was when the counters were computed: a
/// proxy that stops being ready is shown so at the next read, cache or
/// not. With the listener off it reads "off", whatever a proxy says.
#[tokio::test]
#[serial]
async fn supervision_shows_the_live_state_of_the_sql_listener() {
    use vauban_web::services::system_health::SqlListenerState;

    let app = TestApp::spawn_database().await;
    let cache = &app.app_state.system_health_cache;
    let proxy = app.app_state.proxy_db.clone().expect("mock proxy");

    // Warm the cache, then change the state under it.
    assert_eq!(cache.snapshot().await.sql_listener, SqlListenerState::Ready);
    proxy.set_ready(false);
    let not_ready = cache.snapshot().await.sql_listener;
    proxy.set_ready(true);
    let ready_again = cache.snapshot().await.sql_listener;
    assert_eq!(not_ready, SqlListenerState::NotReady, "read past the cache");
    assert_eq!(ready_again, SqlListenerState::Ready);

    let off = TestApp::spawn().await;
    assert_eq!(
        off.app_state
            .system_health_cache
            .snapshot()
            .await
            .sql_listener,
        SqlListenerState::Disabled
    );
    assert_eq!(SqlListenerState::Disabled.label(), "off");
}

/// The row of a SQL connection on a tunnel, as vauban-access writes it
/// when it authorizes a channel.
async fn sql_connection_row(
    conn: &mut AsyncPgConnection,
    mandate: Uuid,
    transport_id: i32,
    protocol: &str,
) -> Uuid {
    use vauban_web::schema::{db_mandates as m, proxy_sessions as ps};
    let (mandate_id, user_id, asset_id): (i32, i32, i32) = m::table
        .filter(m::uuid.eq(mandate))
        .select((m::id, m::user_id, m::asset_id))
        .first(conn)
        .await
        .expect("mandate");
    let uuid = Uuid::new_v4();
    let ip: ipnetwork::IpNetwork = "127.0.0.1".parse().unwrap();
    diesel::insert_into(ps::table)
        .values((
            ps::uuid.eq(uuid),
            ps::user_id.eq(user_id),
            ps::asset_id.eq(asset_id),
            ps::credential_id.eq("local"),
            ps::credential_username.eq("app_reader"),
            ps::session_type.eq(SessionType::parse(protocol)),
            ps::status.eq("connecting"),
            ps::client_ip.eq(ip),
            ps::is_recorded.eq(true),
            ps::bytes_sent.eq(0i64),
            ps::bytes_received.eq(0i64),
            ps::commands_count.eq(0i32),
            ps::metadata.eq(serde_json::json!({})),
            ps::db_mandate_id.eq(Some(mandate_id)),
            ps::db_transport_id.eq(Some(transport_id)),
        ))
        .execute(conn)
        .await
        .expect("sql connection row");
    uuid
}

type SessionState = (
    String,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<chrono::DateTime<chrono::Utc>>,
    i64,
    i64,
    Option<String>,
);

async fn session_state(conn: &mut AsyncPgConnection, uuid: Uuid) -> SessionState {
    use vauban_web::schema::proxy_sessions as ps;
    ps::table
        .filter(ps::uuid.eq(uuid))
        .select((
            ps::status,
            ps::connected_at,
            ps::disconnected_at,
            ps::bytes_received,
            ps::bytes_sent,
            ps::termination_reason,
        ))
        .first(conn)
        .await
        .expect("session row")
}

fn opened(session: Uuid) -> Message {
    Message::DbSessionOpened {
        session_id: session.to_string(),
        transport_id: "t".into(),
        mandate_uuid: "m".into(),
    }
}

fn closed(session: Uuid, end: shared::messages::DbSessionEnd, up: u64, down: u64) -> Message {
    Message::DbSessionClosed {
        session_id: session.to_string(),
        mandate_uuid: "m".into(),
        end,
        bytes_to_engine: up,
        bytes_to_client: down,
    }
}

/// The proxy reports the beginning and the end of a SQL connection:
/// the row becomes active, then is closed once, with its volume and a
/// constant sentence.
#[tokio::test]
#[serial]
async fn sql_connection_reports_are_written_on_its_row() {
    use shared::messages::DbSessionEnd;
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_sess", "postgres", &["postgres"]).await;
    let mandate = f.mandate(app).await;
    let transport = open_tunnel(&mut conn, mandate).await;
    let session = sql_connection_row(&mut conn, mandate, transport, "postgres").await;

    db_mandate::on_proxy_event(&app.app_state, opened(session)).await;
    let (status, connected_at, disconnected_at, ..) = session_state(&mut conn, session).await;
    assert_eq!(status, "active");
    assert!(connected_at.is_some() && disconnected_at.is_none());

    db_mandate::on_proxy_event(
        &app.app_state,
        closed(session, DbSessionEnd::EngineClosed, 120, 4096),
    )
    .await;
    let (status, _, disconnected_at, received, sent, reason) =
        session_state(&mut conn, session).await;
    assert_eq!(status, "disconnected");
    assert!(disconnected_at.is_some());
    // Seen from the bastion: received from the client, sent to it.
    assert_eq!((received, sent), (120, 4096));
    assert_eq!(
        reason.as_deref(),
        Some("The database closed the connection.")
    );

    // A second end changes nothing: the closure is written once.
    db_mandate::on_proxy_event(
        &app.app_state,
        closed(session, DbSessionEnd::Internal, 1, 1),
    )
    .await;
    let again = session_state(&mut conn, session).await;
    assert_eq!(again.0, "disconnected");
    assert_eq!((again.3, again.4), (120, 4096));
    // And a closed connection is not opened again.
    db_mandate::on_proxy_event(&app.app_state, opened(session)).await;
    assert_eq!(session_state(&mut conn, session).await.0, "disconnected");
}

/// A connection the proxy never established is failed, whatever
/// ended it; one that was served ends by its cause.
#[tokio::test]
#[serial]
async fn sql_connection_end_decides_the_status_of_its_row() {
    use shared::messages::DbSessionEnd;
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_sess_end", "mysql", &["mysql"]).await;
    let mandate = f.mandate(app).await;
    let transport = open_tunnel(&mut conn, mandate).await;

    // Never established.
    for end in [DbSessionEnd::RouteRefused, DbSessionEnd::TransportClosed] {
        let session = sql_connection_row(&mut conn, mandate, transport, "mysql").await;
        db_mandate::on_proxy_event(&app.app_state, closed(session, end, 0, 0)).await;
        let (status, connected_at, disconnected_at, ..) = session_state(&mut conn, session).await;
        assert_eq!(status, "failed", "{end:?}");
        assert!(connected_at.is_none() && disconnected_at.is_some());
    }
    // Served, then ended.
    for (end, expected) in [
        (DbSessionEnd::ClientClosed, "disconnected"),
        (DbSessionEnd::Deadline, "expired"),
        (DbSessionEnd::Terminated, "terminated"),
        (DbSessionEnd::TransportClosed, "terminated"),
        (DbSessionEnd::JournalLost, "failed"),
    ] {
        let session = sql_connection_row(&mut conn, mandate, transport, "mysql").await;
        db_mandate::on_proxy_event(&app.app_state, opened(session)).await;
        db_mandate::on_proxy_event(&app.app_state, closed(session, end, 7, 9)).await;
        assert_eq!(
            session_state(&mut conn, session).await.0,
            expected,
            "{end:?}"
        );
    }
}

/// BUG-21: a connection an operator ended is already closed when its proxy says
/// what it carried. It is counted, and nothing else of its row changes.
#[tokio::test]
#[serial]
async fn sql_connection_ended_by_an_operator_is_counted() {
    use shared::messages::DbSessionEnd;
    use vauban_web::schema::proxy_sessions as ps;
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_sess_cut", "mysql", &["mysql"]).await;
    let mandate = f.mandate(app).await;
    let transport = open_tunnel(&mut conn, mandate).await;
    let session = sql_connection_row(&mut conn, mandate, transport, "mysql").await;
    db_mandate::on_proxy_event(&app.app_state, opened(session)).await;
    diesel::update(ps::table.filter(ps::uuid.eq(session)))
        .set((
            ps::status.eq("terminated"),
            ps::termination_reason.eq("user_terminated"),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let end = closed(session, DbSessionEnd::Terminated, 7, 9);
    db_mandate::on_proxy_event(&app.app_state, end).await;
    let (status, _, _, received, sent, reason) = session_state(&mut conn, session).await;
    assert_eq!((status.as_str(), received, sent), ("terminated", 7, 9));
    assert_eq!(reason.as_deref(), Some("user_terminated"));
}

/// The proxy names a session identifier. It can only touch the open
/// row of a SQL connection: not a session of another protocol, not an
/// identifier that is no row, not text that is no identifier.
#[tokio::test]
#[serial]
async fn attack_sql_proxy_cannot_touch_a_row_that_is_not_a_sql_connection() {
    use shared::messages::DbSessionEnd;
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_sess_atk", "postgres", &["postgres"]).await;
    let ssh_asset =
        create_simple_ssh_asset(&mut conn, &unique_name("db-sess-ssh"), f.user.user.id).await;

    let (_, live_ssh) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, ssh_asset, "ssh", "active").await;
    let (_, connecting_ssh) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, ssh_asset, "ssh", "connecting")
            .await;
    let before_live = session_state(&mut conn, live_ssh).await;
    let before_connecting = session_state(&mut conn, connecting_ssh).await;

    for session in [live_ssh, connecting_ssh] {
        db_mandate::on_proxy_event(&app.app_state, opened(session)).await;
        db_mandate::on_proxy_event(
            &app.app_state,
            closed(session, DbSessionEnd::Terminated, 5, 5),
        )
        .await;
    }
    assert_eq!(session_state(&mut conn, live_ssh).await, before_live);
    assert_eq!(
        session_state(&mut conn, connecting_ssh).await,
        before_connecting
    );

    // No row, and no identifier at all: nothing happens.
    assert!(
        !db_mandate::session_closed(
            &app.app_state,
            &Uuid::new_v4().to_string(),
            DbSessionEnd::Terminated,
            0,
            0
        )
        .await
    );
    assert!(!db_mandate::session_opened(&app.app_state, "' OR 1=1 --").await);
}

// =============================================================================
// The journal of a SQL connection
// =============================================================================

type RecordingState = (bool, Option<String>, Option<String>);

async fn recording_state(conn: &mut AsyncPgConnection, uuid: Uuid) -> RecordingState {
    use vauban_web::schema::proxy_sessions as ps;
    ps::table
        .filter(ps::uuid.eq(uuid))
        .select((ps::is_recorded, ps::recording_path, ps::recording_format))
        .first(conn)
        .await
        .expect("session row")
}

fn recorded(session: Uuid, dir: &str) -> Message {
    Message::DbSessionRecorded {
        session_id: session.to_string(),
        recording_dir: dir.to_string(),
    }
}

/// The proxy names the journal of a connection when it starts it: the
/// row then names the directory under the recordings and the format of
/// its engine, once, whatever its status.
#[tokio::test]
#[serial]
async fn sql_connection_names_its_journal_when_the_proxy_starts_it() {
    use shared::messages::DbSessionEnd;
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let storage = app
        .app_state
        .config
        .recording
        .storage_path
        .trim_end_matches('/')
        .to_string();

    for engine in ["postgres", "mysql"] {
        let f = Fixture::new(
            &mut conn,
            app,
            &format!("db_jrn_{engine}"),
            engine,
            &[engine],
        )
        .await;
        let mandate = f.mandate(app).await;
        let transport = open_tunnel(&mut conn, mandate).await;
        let session = sql_connection_row(&mut conn, mandate, transport, engine).await;
        let dir = format!("2026/12/{session}");

        db_mandate::on_proxy_event(&app.app_state, recorded(session, &dir)).await;
        let (is_recorded, path, format) = recording_state(&mut conn, session).await;
        assert!(is_recorded);
        assert_eq!(path.as_deref(), Some(format!("{storage}/{dir}/").as_str()));
        assert_eq!(
            format.as_deref(),
            Some(format!("{engine}-jsonl-v1").as_str())
        );

        // Named once: a second report does not move the journal.
        let other = format!("2027/01/{session}");
        db_mandate::on_proxy_event(&app.app_state, recorded(session, &other)).await;
        assert_eq!(
            recording_state(&mut conn, session).await.1.as_deref(),
            Some(format!("{storage}/{dir}/").as_str())
        );

        // The row keeps its journal through its life and its end.
        db_mandate::on_proxy_event(&app.app_state, opened(session)).await;
        db_mandate::on_proxy_event(
            &app.app_state,
            closed(session, DbSessionEnd::ClientClosed, 10, 20),
        )
        .await;
        assert_eq!(
            recording_state(&mut conn, session).await.1.as_deref(),
            Some(format!("{storage}/{dir}/").as_str())
        );
    }

    // A connection closed from the web tier before the report arrives
    // still names its journal.
    let f = Fixture::new(&mut conn, app, "db_jrn_late", "postgres", &["postgres"]).await;
    let mandate = f.mandate(app).await;
    let transport = open_tunnel(&mut conn, mandate).await;
    let session = sql_connection_row(&mut conn, mandate, transport, "postgres").await;
    {
        use vauban_web::schema::proxy_sessions as ps;
        diesel::update(ps::table.filter(ps::uuid.eq(session)))
            .set(ps::status.eq("terminated"))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let dir = format!("2026/12/{session}");
    assert!(db_mandate::session_recorded(&app.app_state, &session.to_string(), &dir).await);
    assert!(recording_state(&mut conn, session).await.1.is_some());
}

/// The directory is the proxy's word. It is used only when it is the
/// directory of that very session; and only the row of a SQL
/// connection can be given a journal this way.
#[tokio::test]
#[serial]
async fn attack_forged_journal_location_is_refused() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_jrn_atk", "postgres", &["postgres"]).await;
    let mandate = f.mandate(app).await;
    let transport = open_tunnel(&mut conn, mandate).await;
    let session = sql_connection_row(&mut conn, mandate, transport, "postgres").await;
    let before = recording_state(&mut conn, session).await;

    let other = Uuid::new_v4();
    for dir in [
        format!("2026/12/{other}"),
        format!("../../etc/{session}"),
        format!("2026/12/{session}/../{other}"),
        format!("/2026/12/{session}"),
        format!("2026/12/{session}/"),
        format!("20x6/12/{session}"),
        format!("2026/1/{session}"),
        session.to_string(),
        String::new(),
    ] {
        assert!(
            !db_mandate::session_recorded(&app.app_state, &session.to_string(), &dir).await,
            "{dir:?}"
        );
    }
    assert_eq!(recording_state(&mut conn, session).await, before);

    // A session of another protocol is not given a journal by the SQL
    // proxy.
    let ssh_asset =
        create_simple_ssh_asset(&mut conn, &unique_name("db-jrn-ssh"), f.user.user.id).await;
    let (_, ssh) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, ssh_asset, "ssh", "active").await;
    let ssh_before = recording_state(&mut conn, ssh).await;
    assert!(
        !db_mandate::session_recorded(&app.app_state, &ssh.to_string(), &format!("2026/12/{ssh}"))
            .await
    );
    assert_eq!(recording_state(&mut conn, ssh).await, ssh_before);
    // Nor an identifier that is no row.
    assert!(
        !db_mandate::session_recorded(
            &app.app_state,
            &other.to_string(),
            &format!("2026/12/{other}")
        )
        .await
    );
}

/// The journal page is reserved to `admin_view`, whatever the right to
/// connect, and serves recorded SQL connections only. The play link of
/// a SQL connection leads to it.
#[tokio::test]
#[serial]
async fn attack_sql_journal_page_is_for_auditors_and_sql_connections_only() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_jrn_page", "postgres", &["postgres"]).await;
    let admin =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("db_jrn_adm")).await;
    let mandate = f.mandate(app).await;
    let transport = open_tunnel(&mut conn, mandate).await;
    let session = sql_connection_row(&mut conn, mandate, transport, "postgres").await;
    db_mandate::on_proxy_event(
        &app.app_state,
        recorded(session, &format!("2026/12/{session}")),
    )
    .await;

    let get = |user: &TestUserWithMfa, path: String| {
        let token = user.token.clone();
        async move {
            app.server
                .get(&path)
                .add_header(COOKIE, format!("access_token={token}"))
                .await
        }
    };
    let page = format!("/sessions/recordings/{session}/sql-journal");

    // The owner of the session, who may connect, may not read it.
    assert_eq!(
        get(&f.user, page.clone()).await.status_code(),
        StatusCode::NOT_FOUND
    );
    // Without a session at all.
    let anonymous = app.server.get(&page).await;
    assert_ne!(anonymous.status_code(), StatusCode::OK);

    // An auditor: the page is reached (there is no supervisor in this
    // test to hand the file over, so it stops there, past the gate).
    let reached = get(&admin, page.clone()).await.status_code();
    assert_ne!(reached, StatusCode::NOT_FOUND);
    assert_ne!(reached, StatusCode::OK);

    // A session that is not a SQL connection, one that does not exist,
    // and the SFTP page for a SQL connection: not found.
    let ssh_asset =
        create_simple_ssh_asset(&mut conn, &unique_name("db-jrn-p-ssh"), f.user.user.id).await;
    let (_, ssh) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, ssh_asset, "ssh", "disconnected")
            .await;
    for path in [
        format!("/sessions/recordings/{ssh}/sql-journal"),
        format!("/sessions/recordings/{}/sql-journal", Uuid::new_v4()),
        format!("/sessions/recordings/{session}/journal"),
    ] {
        assert_eq!(
            get(&admin, path.clone()).await.status_code(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

/// The recording of a SQL connection leads to its journal: the detail
/// page links to it, and so does the play link of the lists.
#[tokio::test]
#[serial]
async fn sql_recording_pages_lead_to_the_journal() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_jrn_link", "postgres", &["postgres"]).await;
    let admin =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("db_jrn_ladm")).await;
    let mandate = f.mandate(app).await;
    let transport = open_tunnel(&mut conn, mandate).await;
    let session = sql_connection_row(&mut conn, mandate, transport, "postgres").await;
    db_mandate::on_proxy_event(
        &app.app_state,
        recorded(session, &format!("2026/12/{session}")),
    )
    .await;
    db_mandate::on_proxy_event(&app.app_state, opened(session)).await;
    db_mandate::on_proxy_event(
        &app.app_state,
        closed(session, shared::messages::DbSessionEnd::ClientClosed, 1, 2),
    )
    .await;
    let row_id: i32 = {
        use vauban_web::schema::proxy_sessions as ps;
        ps::table
            .filter(ps::uuid.eq(session))
            .select(ps::id)
            .first(&mut conn)
            .await
            .unwrap()
    };
    let journal = format!("/sessions/recordings/{session}/sql-journal");

    let detail = app
        .server
        .get(&format!("/sessions/recordings/{session}"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await;
    assert_eq!(detail.status_code(), StatusCode::OK);
    assert!(
        detail.text().contains(&format!("href=\"{journal}\"")),
        "the detail page of a SQL recording links to its journal"
    );

    let play = app
        .server
        .get(&format!("/sessions/recordings/{row_id}/play"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await;
    assert!(play.status_code().is_redirection());
    assert_eq!(play.header("location").to_str().unwrap(), journal);
}

/// A journal the proxy could not write to its end marks the recording
/// of its session incomplete; the SQL proxy cannot mark a session of
/// another protocol.
#[tokio::test]
#[serial]
async fn sql_journal_loss_marks_the_recording_of_its_session_only() {
    use vauban_web::schema::proxy_sessions as ps;
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_jrn_loss", "postgres", &["postgres"]).await;
    let mandate = f.mandate(app).await;
    let transport = open_tunnel(&mut conn, mandate).await;
    let session = sql_connection_row(&mut conn, mandate, transport, "postgres").await;
    let ssh_asset =
        create_simple_ssh_asset(&mut conn, &unique_name("db-jrn-loss-ssh"), f.user.user.id).await;
    let (_, ssh) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, ssh_asset, "ssh", "active").await;

    for target in [session, ssh] {
        db_mandate::on_proxy_event(
            &app.app_state,
            Message::RecordingLossObserved {
                session_id: target.to_string(),
            },
        )
        .await;
    }
    let lossy: Vec<(Uuid, bool)> = ps::table
        .filter(ps::uuid.eq_any([session, ssh]))
        .select((ps::uuid, ps::recording_lossy))
        .load(&mut conn)
        .await
        .unwrap();
    assert!(lossy.contains(&(session, true)), "{lossy:?}");
    assert!(lossy.contains(&(ssh, false)), "{lossy:?}");
    assert!(!db_mandate::session_recording_lost(&app.app_state, "not-an-identifier").await);
}

/// Retention treats the journal of a SQL connection as any other
/// recording: once the connection is closed it is a candidate by its
/// age, and when it is reaped the row gives up its journal. After
/// that the journal page answers "not found".
#[tokio::test]
#[serial]
async fn sql_journal_follows_the_retention_of_recordings() {
    use shared::messages::DbSessionEnd;
    use vauban_web::schema::proxy_sessions as ps;
    use vauban_web::services::recording_reaper::{clear_recording_metadata, select_age_candidates};
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_jrn_reap", "postgres", &["postgres"]).await;
    let admin =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("db_jrn_radm")).await;
    let mandate = f.mandate(app).await;
    let transport = open_tunnel(&mut conn, mandate).await;
    let session = sql_connection_row(&mut conn, mandate, transport, "postgres").await;
    db_mandate::on_proxy_event(
        &app.app_state,
        recorded(session, &format!("2026/12/{session}")),
    )
    .await;
    db_mandate::on_proxy_event(&app.app_state, opened(session)).await;

    let cutoff = chrono::Utc::now() + chrono::Duration::hours(1);
    // Live: never a candidate, whatever its age.
    let live = select_age_candidates(&mut conn, cutoff, 100_000)
        .await
        .unwrap();
    assert!(
        !live.iter().any(|row| row.1 == session),
        "a live connection is not reaped"
    );

    db_mandate::on_proxy_event(
        &app.app_state,
        closed(session, DbSessionEnd::ClientClosed, 1, 2),
    )
    .await;
    let ended = select_age_candidates(&mut conn, cutoff, 100_000)
        .await
        .unwrap();
    let row_id = ended
        .iter()
        .find(|row| row.1 == session)
        .map(|row| row.0)
        .expect("a closed SQL connection is a candidate by its age");

    // Reaped: the row gives up its journal, and the database accepts
    // a SQL row without a recording format.
    assert_eq!(
        clear_recording_metadata(&mut conn, row_id).await.unwrap(),
        1
    );
    let (is_recorded, path, format): (bool, Option<String>, Option<String>) = ps::table
        .filter(ps::uuid.eq(session))
        .select((ps::is_recorded, ps::recording_path, ps::recording_format))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!((is_recorded, path, format), (false, None, None));

    let page = app
        .server
        .get(&format!("/sessions/recordings/{session}/sql-journal"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await;
    assert_eq!(page.status_code(), StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------
// The test of a route, from the page of an asset
// ---------------------------------------------------------------------

async fn post_route_test(
    app: &TestApp,
    user: &TestUserWithMfa,
    asset: &str,
    with_csrf: bool,
) -> axum_test::TestResponse {
    let csrf = app.generate_csrf_token();
    let sent = if with_csrf {
        csrf.clone()
    } else {
        "forged".to_string()
    };
    app.server
        .post(&format!("/assets/manage/{asset}/test-db-route"))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", user.token, csrf),
        )
        .form(&serde_json::json!({ "csrf_token": sent }))
        .await
}

fn probes_for(asset: Uuid) -> Vec<shared::messages::DbChannelResolution> {
    db_proxy_log()
        .into_iter()
        .filter_map(|m| match m {
            Message::DbProbe { resolution, .. } if resolution.asset_uuid == asset.to_string() => {
                Some(*resolution)
            }
            _ => None,
        })
        .collect()
}

/// An administrator tests the route of a SQL asset from its page:
/// vauban-access authorizes it without a mandate or a rule, the proxy
/// is asked once, and the page says the role signed in. Nothing is
/// created: no mandate, no session.
#[tokio::test]
#[serial]
async fn e2e_admin_tests_the_route_of_a_sql_asset() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let admin =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("db_probe")).await;
    for engine in ["postgres", "mysql"] {
        let (_, asset) = sql_asset(&mut conn, "db_probe", engine).await;

        // The page the administrator lands on after creating the asset.
        let detail = app
            .server
            .get(&format!("/assets/manage/{asset}"))
            .add_header(COOKIE, format!("access_token={}", admin.token))
            .await
            .text();
        assert!(
            detail.contains("data-testid=\"db-test-button\""),
            "{engine}"
        );
        assert!(detail.contains(&format!("/assets/manage/{asset}/test-db-route")));

        let response = post_route_test(app, &admin, &asset.to_string(), true).await;
        assert_eq!(response.status_code(), StatusCode::OK, "{engine}");
        assert_eq!(
            response.header(CACHE_CONTROL).to_str().unwrap(),
            "no-store",
            "{engine}"
        );
        let body = response.text();
        assert!(
            body.contains("data-testid=\"db-test-ok\""),
            "{engine}: {body}"
        );
        assert!(body.contains("app_reader"), "{body}");

        let probes = probes_for(asset);
        assert_eq!(probes.len(), 1, "{engine}");
        let r = &probes[0];
        assert!(r.is_consistent());
        assert_eq!(r.protocol, engine);
        assert_eq!(r.user_uuid, admin.user.uuid.to_string());
        assert!(r.mandate_uuid.is_empty() && r.transport_id.is_empty());
        assert!(!r.session_token.is_empty());
        assert!(r.session_deadline.is_some(), "a test is bounded");
    }
    assert!(mandates_of(&mut conn, admin.user.id).await.is_empty());
    test_db::cleanup(&mut conn).await;
}

/// What the proxy reports is shown as its code and a sentence, never
/// as free text.
#[tokio::test]
#[serial]
async fn a_failed_route_test_shows_its_code() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let admin =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("db_probe_ko")).await;
    let (asset_id, asset) = sql_asset(&mut conn, "db_probe_ko", "mysql").await;
    {
        use vauban_web::schema::assets;
        diesel::update(assets::table.filter(assets::id.eq(asset_id)))
            .set(assets::connection_username.eq(crate::common::DB_PROBE_REFUSED_ROLE))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let body = post_route_test(app, &admin, &asset.to_string(), true)
        .await
        .text();
    assert!(body.contains("data-testid=\"db-test-failed\""), "{body}");
    assert!(body.contains(">my_engine_refused<"), "{body}");
    assert!(body.contains("refused the sign-in of the role"), "{body}");

    // The proxy is not ready: said so, and nothing is asked of it.
    let proxy = app.app_state.proxy_db.clone().expect("mock proxy");
    let before = probes_for(asset).len();
    proxy.set_ready(false);
    let body = post_route_test(app, &admin, &asset.to_string(), true)
        .await
        .text();
    proxy.set_ready(true);
    assert!(body.contains(">probe_proxy_unavailable<"), "{body}");
    assert_eq!(probes_for(asset).len(), before);
    test_db::cleanup(&mut conn).await;
}

/// A user who does not manage assets gets no test, even with a rule
/// that grants the asset: the route does not exist for them and the
/// proxy is never asked.
#[tokio::test]
#[serial]
async fn attack_route_test_by_a_user_who_does_not_manage_assets_is_not_found() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "db_probe_user", "postgres", &["postgres"]).await;
    let response = post_route_test(app, &f.user, &f.asset_uuid.to_string(), true).await;
    assert_ne!(response.status_code(), StatusCode::OK);
    assert!(!response.text().contains("db-test-ok"));
    assert!(probes_for(f.asset_uuid).is_empty());

    // vauban-access decides the same when asked directly: the web
    // check is not the only one.
    let direct = app
        .app_state
        .access_client
        .issue_db_probe(&f.user.user.uuid.to_string(), &f.asset_uuid.to_string())
        .await
        .expect("vauban-access reachable");
    assert!(direct.is_none());
    test_db::cleanup(&mut conn).await;
}

/// Without the CSRF token, on an asset that is not a SQL asset, and
/// on an identifier that is no asset: nothing is tested.
#[tokio::test]
#[serial]
async fn attack_route_test_without_csrf_or_on_another_asset_tests_nothing() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    let admin =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("db_probe_x")).await;
    let (_, asset) = sql_asset(&mut conn, "db_probe_x", "postgres").await;
    let response = post_route_test(app, &admin, &asset.to_string(), false).await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    assert!(probes_for(asset).is_empty());

    let ssh_id =
        create_simple_ssh_asset(&mut conn, &unique_name("db_probe_x"), admin.user.id).await;
    let ssh = crate::fixtures::get_asset_uuid(&mut conn, ssh_id).await;
    for target in [ssh.to_string(), Uuid::new_v4().to_string(), "x".into()] {
        let response = post_route_test(app, &admin, &target, true).await;
        assert_eq!(response.status_code(), StatusCode::NOT_FOUND, "{target}");
    }
    // The page of an asset that is not a SQL asset offers no test.
    let detail = app
        .server
        .get(&format!("/assets/manage/{ssh}"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(!detail.contains("db-test-button"));
    test_db::cleanup(&mut conn).await;
}
