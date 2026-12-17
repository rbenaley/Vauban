/// VAUBAN Web - SFTP mandates.
///
/// A mandate is the one-time secret a user gives to an SFTP client. The
/// web tier authenticates the request (CSRF, `assets:connect_sftp`,
/// fresh TOTP code), vauban-access decides, vauban-proxy-ssh is told
/// which address may connect.
///
/// These tests run against the SFTP variant of the test app
/// (`[ssh.sftp] enabled = true`), with the real in-process vauban-access
/// and a recording mock in place of vauban-proxy-ssh.
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, COOKIE};
use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serial_test::serial;
use shared::messages::{Message, SftpCloseCause, SftpIssuedFrom};
use uuid::Uuid;
use vauban_web::ipc::access::SftpMandateIssue;
use vauban_web::models::session::SessionType;
use vauban_web::services::sftp_mandate::{self, ClosedReport};

use crate::common::{TestApp, sftp_proxy_log, test_db, wait_sftp_proxy_message};
use crate::fixtures::{
    TestUserWithMfa, add_user_to_vauban_group, create_admin_user_with_mfa, create_simple_rdp_asset,
    create_simple_ssh_asset, create_test_access_rule, create_test_access_rule_with_constraints,
    create_test_asset_group, create_test_session_with_uuid, create_test_user_with_mfa,
    create_test_vauban_group, current_totp_for, get_asset_uuid, grant_user_access_to_asset,
    unique_name,
};

const HOST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureKeyOfTheTargetAssetForTests";

/// Pin a host key on an asset: an SFTP mandate needs one.
async fn pin_host_key(conn: &mut AsyncPgConnection, asset_id: i32) {
    use vauban_web::schema::assets;
    diesel::update(assets::table.filter(assets::id.eq(asset_id)))
        .set(assets::connection_config.eq(serde_json::json!({
            "auth_type": "password",
            "password": "v1:ciphertext",
            "ssh_host_key": HOST_KEY,
        })))
        .execute(conn)
        .await
        .expect("pin host key");
}

/// A user with MFA, an SSH asset with a pinned key, and a rule that
/// grants `protocols` to the user on the asset.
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
        protocols: &[&str],
    ) -> Self {
        let user = create_test_user_with_mfa(conn, &app.auth_service, &unique_name(hint)).await;
        let asset_id = create_simple_ssh_asset(conn, &unique_name(hint), user.user.id).await;
        pin_host_key(conn, asset_id).await;
        let asset_uuid = get_asset_uuid(conn, asset_id).await;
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
        let csrf = app.generate_csrf_token();
        app.server
            .post(&format!("/assets/{}/sftp-mandate", self.asset_uuid))
            .add_header(COOKIE, self.cookie(&csrf))
            .form(&serde_json::json!({ "csrf_token": csrf, "totp_code": totp }))
            .await
    }

    /// Create a mandate through vauban-access directly (no TOTP), for
    /// tests that need one as a starting point.
    async fn mandate(&self, app: &TestApp) -> Uuid {
        mandate_for(app, &self.user.user.uuid, self.asset_uuid).await
    }
}

async fn mandate_for(app: &TestApp, user_uuid: &Uuid, asset_uuid: Uuid) -> Uuid {
    let secret = sftp_mandate::draw_secret();
    let hash = shared::sftp_mandate::hash_secret(&secret)
        .unwrap()
        .to_bytes();
    let issued = app
        .app_state
        .access_client
        .issue_sftp_mandate(SftpMandateIssue {
            user_uuid: &user_uuid.to_string(),
            asset_uuid: &asset_uuid.to_string(),
            secret_hash: hash,
            secret_prefix: shared::sftp_mandate::display_prefix(&secret),
            client_ip: "127.0.0.1",
            issued_from: SftpIssuedFrom::AssetList,
            parent_session_id: None,
        })
        .await
        .expect("vauban-access reachable")
        .expect("mandate issued");
    Uuid::parse_str(&issued.mandate_uuid).unwrap()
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
    let at = body.find("vbs_")?;
    let candidate: String = body[at..]
        .chars()
        .take(shared::sftp_mandate::SECRET_LEN)
        .collect();
    shared::sftp_mandate::is_well_formed_secret(&candidate).then_some(candidate)
}

type MandateDbRow = (
    Uuid,
    String,
    String,
    String,
    Option<Uuid>,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<String>,
);

async fn mandates_of(conn: &mut AsyncPgConnection, user_id: i32) -> Vec<MandateDbRow> {
    use vauban_web::schema::sftp_mandates as m;
    m::table
        .filter(m::user_id.eq(user_id))
        .order(m::issued_at.asc())
        .select((
            m::uuid,
            m::secret_hash,
            m::secret_prefix,
            m::issued_from,
            m::parent_session_id,
            m::revoked_at,
            m::revoke_reason,
        ))
        .load(conn)
        .await
        .expect("mandates")
}

// =============================================================================
// Issuance
// =============================================================================

#[tokio::test]
#[serial]
async fn e2e_issuance_from_the_asset_list_shows_the_secret_once_and_announces_the_address() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_issue", &["sftp"]).await;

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
    assert!(body.contains("bastion.contoso.com"));
    assert!(body.contains("2222"));
    assert!(body.contains("vauban@bastion.contoso.com"));

    // The database holds the hash of the secret, never the secret.
    let rows = mandates_of(&mut conn, f.user.user.id).await;
    assert_eq!(rows.len(), 1);
    let (mandate_uuid, stored_hash, prefix, issued_from, parent, revoked_at, _) = &rows[0];
    assert_eq!(
        *stored_hash,
        shared::sftp_mandate::hash_secret(&secret).unwrap().to_hex()
    );
    assert_ne!(*stored_hash, secret);
    assert_eq!(prefix, &secret[..8]);
    assert_eq!(issued_from, "asset_list");
    assert_eq!(*parent, None);
    assert!(revoked_at.is_none());

    // The proxy was told which address may reach the listener.
    let wanted = mandate_uuid.to_string();
    let announce = wait_sftp_proxy_message(
        |m| matches!(m, Message::SftpMandateAnnounce { mandate_uuid, .. } if *mandate_uuid == wanted),
    )
    .await;
    let Message::SftpMandateAnnounce {
        ip, window_ends_at, ..
    } = announce
    else {
        unreachable!()
    };
    assert_eq!(ip, "127.0.0.1");
    let in_15_minutes = chrono::Utc::now().timestamp() + 15 * 60;
    assert!(
        (window_ends_at - in_15_minutes).abs() < 30,
        "{window_ends_at}"
    );
    // The announcement carries an address, nothing of the secret.
    assert!(!format!("{:?}", sftp_proxy_log()).contains(&secret));
    assert!(!format!("{:?}", sftp_proxy_log()).contains(stored_hash.as_str()));

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_mandate_without_totp_is_rejected() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_nototp", &["sftp"]).await;

    for code in ["", "000000", "12345", "abcdef"] {
        let response = f.ask_with(app, code).await;
        let body = response.text();
        assert!(secret_in(&body).is_none(), "no secret for code {code:?}");
        assert!(body.contains("role=\"alert\""), "{code:?}: {body}");
    }
    assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_replayed_totp_creates_no_mandate() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_replay", &["sftp"]).await;

    let code = current_totp_for(&f.user.mfa_secret);
    let first = f.ask_with(app, &code).await.text();
    assert!(secret_in(&first).is_some());
    // The same code again, within its 30 seconds.
    let second = f.ask_with(app, &code).await.text();
    assert!(
        secret_in(&second).is_none(),
        "a code is good for one mandate"
    );
    let rows = mandates_of(&mut conn, f.user.user.id).await;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].5.is_none(), "the first mandate was not superseded");

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_mandate_without_csrf_is_rejected() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_csrf", &["sftp"]).await;

    let csrf = app.generate_csrf_token();
    let totp = current_totp_for(&f.user.mfa_secret);
    for (cookie, form_token) in [
        (format!("access_token={}", f.user.token), csrf.clone()),
        (f.cookie(&csrf), "forged".to_string()),
        (f.cookie(&csrf), String::new()),
    ] {
        let response = app
            .server
            .post(&format!("/assets/{}/sftp-mandate", f.asset_uuid))
            .add_header(COOKIE, cookie)
            .form(&serde_json::json!({ "csrf_token": form_token, "totp_code": totp }))
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    }
    assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_ssh_rule_does_not_grant_sftp() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    // The rule grants the terminal, not file transfer.
    let f = Fixture::new(&mut conn, app, "sftp_sshonly", &["ssh"]).await;

    let body = f.ask(app).await.text();
    assert!(secret_in(&body).is_none());
    assert!(
        body.contains("No access rule grants you SFTP access"),
        "{body}"
    );
    assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_sftp_request_on_non_ssh_asset_is_rejected() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let user =
        create_test_user_with_mfa(&mut conn, &app.auth_service, &unique_name("sftp_rdp")).await;
    let asset_id = create_simple_rdp_asset(&mut conn, &unique_name("sftp_rdp"), user.user.id).await;
    pin_host_key(&mut conn, asset_id).await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;
    // Even a rule that names `sftp` for an RDP asset.
    grant_user_access_to_asset(
        &mut conn,
        user.user.id,
        asset_id,
        &unique_name("sftp_rdp"),
        &["sftp"],
    )
    .await;
    let f = Fixture {
        user,
        asset_id,
        asset_uuid,
    };

    let body = f.ask(app).await.text();
    assert!(secret_in(&body).is_none());
    assert!(body.contains("SSH assets only"), "{body}");

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn asset_without_a_pinned_host_key_gets_no_mandate() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_nokey", &["sftp"]).await;
    {
        use vauban_web::schema::assets;
        diesel::update(assets::table.filter(assets::id.eq(f.asset_id)))
            .set(assets::connection_config.eq(serde_json::json!({})))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let body = f.ask(app).await.text();
    assert!(secret_in(&body).is_none());
    assert!(body.contains("No SSH host key is pinned"), "{body}");

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn listener_off_hides_the_routes_and_the_link() {
    // The default app: `[ssh.sftp] enabled = false`, as shipped.
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_off", &["sftp"]).await;

    assert_eq!(f.ask(app).await.status_code(), StatusCode::NOT_FOUND);
    let page = app
        .server
        .get("/accounts/sftp-mandates")
        .add_header(COOKIE, format!("access_token={}", f.user.token))
        .await;
    assert_eq!(page.status_code(), StatusCode::NOT_FOUND);
    let rows = app
        .server
        .get("/accounts/sftp-mandates/rows")
        .add_header(COOKIE, format!("access_token={}", f.user.token))
        .await;
    assert_eq!(rows.status_code(), StatusCode::NOT_FOUND);
    // No button on the asset list, no link in the menu.
    let assets = app
        .server
        .get("/assets")
        .add_header(COOKIE, format!("access_token={}", f.user.token))
        .await
        .text();
    assert!(!assets.contains("data-testid=\"sftp-btn\""));
    assert!(!assets.contains("/accounts/sftp-mandates"));
    assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());

    test_db::cleanup(&mut conn).await;
}

// =============================================================================
// Issuance from a terminal
// =============================================================================

async fn ask_from_terminal(
    app: &TestApp,
    user: &TestUserWithMfa,
    session_uuid: Uuid,
) -> axum_test::TestResponse {
    let csrf = app.generate_csrf_token();
    app.server
        .post(&format!("/sessions/terminal/{session_uuid}/sftp-mandate"))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", user.token, csrf),
        )
        .form(&serde_json::json!({
            "csrf_token": csrf,
            "totp_code": current_totp_for(&user.mfa_secret),
        }))
        .await
}

async fn terminal_page(app: &TestApp, user: &TestUserWithMfa, session_uuid: Uuid) -> String {
    let response = app
        .server
        .get(&format!("/sessions/terminal/{session_uuid}"))
        .add_header(COOKIE, format!("access_token={}", user.token))
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    response.text()
}

/// A terminal opened under a rule for `ssh` alone shows no SFTP button
/// and carries no SFTP dialog: the rule gives a shell, not file
/// transfer. The route behind it refuses as well.
#[tokio::test]
#[serial]
async fn attack_ssh_rule_does_not_show_sftp_button_in_the_terminal() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_term_ssh", &["ssh"]).await;
    let (_, session_uuid) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, f.asset_id, "ssh", "active").await;

    let page = terminal_page(app, &f.user, session_uuid).await;
    assert!(!page.contains("data-testid=\"terminal-sftp-btn\""));
    assert!(!page.contains("id=\"sftp-mandate-result\""), "no dialog");
    assert!(
        !page.contains(&format!("/sessions/terminal/{session_uuid}/sftp-mandate")),
        "no issuance URL in the page"
    );

    let body = ask_from_terminal(app, &f.user, session_uuid).await.text();
    assert!(secret_in(&body).is_none(), "{body}");
    assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());

    test_db::cleanup(&mut conn).await;
}

/// With a rule that grants `sftp`, the same terminal shows the button.
#[tokio::test]
#[serial]
async fn terminal_shows_the_sftp_button_when_a_rule_grants_sftp() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_term_both", &["ssh", "sftp"]).await;
    let (_, session_uuid) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, f.asset_id, "ssh", "active").await;

    let page = terminal_page(app, &f.user, session_uuid).await;
    assert!(page.contains("data-testid=\"terminal-sftp-btn\""));
    assert!(page.contains(&format!("/sessions/terminal/{session_uuid}/sftp-mandate")));
    assert!(page.contains("id=\"sftp-mandate-result\""));

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn issuance_from_a_terminal_records_the_parent_session() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_term", &["ssh", "sftp"]).await;
    let (_, session_uuid) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, f.asset_id, "ssh", "active").await;

    let body = ask_from_terminal(app, &f.user, session_uuid).await.text();
    assert!(secret_in(&body).is_some(), "{body}");
    let rows = mandates_of(&mut conn, f.user.user.id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].3, "terminal");
    assert_eq!(rows[0].4, Some(session_uuid));

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_mandate_from_foreign_terminal_session_is_rejected() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let owner = Fixture::new(&mut conn, app, "sftp_foreign_owner", &["ssh", "sftp"]).await;
    let (_, session_uuid) = create_test_session_with_uuid(
        &mut conn,
        owner.user.user.id,
        owner.asset_id,
        "ssh",
        "active",
    )
    .await;

    // A supervisor can watch the terminal. It is still not theirs.
    let supervisor = create_admin_user_with_mfa(
        &mut conn,
        &app.auth_service,
        &unique_name("sftp_supervisor"),
    )
    .await;
    let response = ask_from_terminal(app, &supervisor, session_uuid).await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);

    // Another plain user: same answer, nothing to tell them apart.
    let stranger =
        create_test_user_with_mfa(&mut conn, &app.auth_service, &unique_name("sftp_stranger"))
            .await;
    let response = ask_from_terminal(app, &stranger, session_uuid).await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    // A session that does not exist reads the same.
    let response = ask_from_terminal(app, &stranger, Uuid::new_v4()).await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);

    for user in [&supervisor, &stranger] {
        assert!(mandates_of(&mut conn, user.user.id).await.is_empty());
    }
    assert!(mandates_of(&mut conn, owner.user.user.id).await.is_empty());

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn terminal_of_another_protocol_or_closed_gives_no_mandate() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_term_closed", &["ssh", "sftp"]).await;
    let (_, closed) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, f.asset_id, "ssh", "disconnected")
            .await;
    let response = ask_from_terminal(app, &f.user, closed).await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());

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
    protocols: &[&str],
) -> Fixture {
    let f = Fixture::new(conn, app, hint, &[]).await;
    let ug = create_test_vauban_group(conn, &unique_name(hint)).await;
    let ag = create_test_asset_group(conn, &unique_name(hint)).await;
    add_user_to_vauban_group(conn, f.user.user.id, &ug).await;
    let ag_id = crate::fixtures::asset_group_id_by_uuid(conn, &ag).await;
    crate::fixtures::add_asset_to_asset_group_by_id(conn, f.asset_id, ag_id).await;
    create_test_access_rule_with_constraints(conn, &ug, &ag, protocols, false, true, None).await;
    f
}

/// An approved request of `session_type` for the fixture's pair.
async fn approve(conn: &mut AsyncPgConnection, f: &Fixture, session_type: SessionType) {
    use vauban_web::schema::proxy_sessions;
    let session =
        crate::fixtures::create_approved_session(conn, f.user.user.id, f.asset_id, Some(3600))
            .await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(session)))
        .set(proxy_sessions::session_type.eq(session_type))
        .execute(conn)
        .await
        .expect("retype approval");
}

#[tokio::test]
#[serial]
async fn approval_required_offers_a_request_for_the_sftp_protocol() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = approval_fixture(&mut conn, app, "sftp_appr", &["sftp"]).await;

    // No approval: no mandate, and the way to ask for one.
    let body = f.ask(app).await.text();
    assert!(secret_in(&body).is_none());
    assert!(body.contains("requires an approval"), "{body}");
    assert!(body.contains("Request SFTP access"));
    assert!(body.contains("'sftp'"), "the request names its protocol");

    // The request is filed for `sftp`, on an SSH asset.
    let csrf = app.generate_csrf_token();
    let response = app
        .server
        .post("/sessions/request")
        .add_header(COOKIE, f.cookie(&csrf))
        .add_header("HX-Request", "true")
        .form(&serde_json::json!({
            "csrf_token": csrf,
            "asset_uuid": f.asset_uuid.to_string(),
            "session_type": "sftp",
            "justification": "Upload the quarterly export to the server.",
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
        assert_eq!(pending, [SessionType::Sftp]);
    }

    // Once approved, for `sftp`, the mandate is issued. The first ask
    // consumed this 30-second code: stand in for the next window.
    approve(&mut conn, &f, SessionType::Sftp).await;
    next_totp_window(&mut conn, f.user.user.id).await;
    let body = f.ask(app).await.text();
    assert!(secret_in(&body).is_some(), "{body}");

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_ssh_approval_does_not_grant_an_sftp_mandate() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = approval_fixture(&mut conn, app, "sftp_sshappr", &["ssh", "sftp"]).await;
    // A live approval, for the terminal.
    approve(&mut conn, &f, SessionType::Ssh).await;

    let body = f.ask(app).await.text();
    assert!(secret_in(&body).is_none(), "{body}");
    assert!(body.contains("requires an approval"));
    assert!(mandates_of(&mut conn, f.user.user.id).await.is_empty());

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_sftp_approval_does_not_open_ssh_shell() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = approval_fixture(&mut conn, app, "sftp_noshell", &["ssh", "sftp"]).await;
    // A live approval, for file transfer.
    approve(&mut conn, &f, SessionType::Sftp).await;

    let csrf = app.generate_csrf_token();
    let response = app
        .server
        .post(&format!("/assets/{}/connect", f.asset_uuid))
        .add_header(COOKIE, f.cookie(&csrf))
        .add_header("HX-Request", "true")
        .form(&serde_json::json!({ "csrf_token": csrf }))
        .await;
    // The terminal is not opened: the handler asks for an access
    // request, as it does when there is no approval at all.
    let trigger = response
        .maybe_header("hx-trigger")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    assert!(
        trigger.contains("show-access-request-modal"),
        "expected the access request modal, got trigger {trigger:?} body {}",
        response.text()
    );
    {
        use vauban_web::schema::proxy_sessions;
        let opened: i64 = proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(f.user.user.id))
            .filter(proxy_sessions::session_type.eq(SessionType::Ssh))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(opened, 0, "no SSH session row was created");
    }

    test_db::cleanup(&mut conn).await;
}

async fn asset_list(app: &TestApp, user: &TestUserWithMfa) -> String {
    app.server
        .get("/assets")
        .add_header(COOKIE, format!("access_token={}", user.token))
        .await
        .text()
}

#[tokio::test]
#[serial]
async fn attack_ssh_rule_does_not_show_sftp_button() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;

    // SSH only: the asset is listed, without an SFTP button.
    let ssh_only = Fixture::new(&mut conn, app, "sftp_btn_ssh", &["ssh"]).await;
    let html = asset_list(app, &ssh_only.user).await;
    assert!(
        html.contains(&ssh_only.asset_uuid.to_string()),
        "asset listed"
    );
    assert!(!html.contains("data-testid=\"sftp-btn\""));
    assert!(!html.contains("data-testid=\"request-sftp-btn\""));

    // SFTP granted: the button, pointing at the issuance route.
    let granted = Fixture::new(&mut conn, app, "sftp_btn_ok", &["ssh", "sftp"]).await;
    let html = asset_list(app, &granted.user).await;
    assert!(html.contains("data-testid=\"sftp-btn\""));
    assert!(html.contains(&format!("/assets/{}/sftp-mandate", granted.asset_uuid)));
    assert!(
        html.contains("id=\"sftp-mandate-result\""),
        "the modal is on the page"
    );

    // SFTP under approval, none held: the request button, for `sftp`.
    let needs = approval_fixture(&mut conn, app, "sftp_btn_req", &["sftp"]).await;
    let html = asset_list(app, &needs.user).await;
    assert!(html.contains("data-testid=\"request-sftp-btn\""));
    assert!(!html.contains("data-testid=\"sftp-btn\""));
    // With the approval, the button to get the mandate.
    approve(&mut conn, &needs, SessionType::Sftp).await;
    let html = asset_list(app, &needs.user).await;
    assert!(html.contains("data-testid=\"sftp-btn\""));
    assert!(!html.contains("data-testid=\"request-sftp-btn\""));

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn asset_name_never_reaches_a_script_string() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_name", &["sftp"]).await;
    {
        use vauban_web::schema::assets;
        diesel::update(assets::table.filter(assets::id.eq(f.asset_id)))
            .set(assets::name.eq(format!(
                "x'); alert(1); ('{}",
                &f.asset_uuid.to_string()[..8]
            )))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let html = asset_list(app, &f.user).await;
    let button = html
        .split("data-testid=\"sftp-btn\"")
        .nth(1)
        .and_then(|rest| rest.split("</button>").next())
        .expect("sftp button");
    // The name is in a data attribute; the handler reads it from there.
    assert!(button.contains("$el.dataset.label"));
    let click = button
        .split("@click=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("click handler");
    assert!(
        !click.contains("alert"),
        "the name is not in the script: {click}"
    );

    test_db::cleanup(&mut conn).await;
}

// =============================================================================
// Lists and revocation
// =============================================================================

async fn rows(app: &TestApp, user: &TestUserWithMfa, scope_all: bool) -> axum_test::TestResponse {
    let path = if scope_all {
        "/accounts/sftp-mandates/rows?scope=all"
    } else {
        "/accounts/sftp-mandates/rows"
    };
    app.server
        .get(path)
        .add_header(COOKIE, format!("access_token={}", user.token))
        .await
}

async fn post_revoke(app: &TestApp, user: &TestUserWithMfa, mandate: Uuid) -> StatusCode {
    let csrf = app.generate_csrf_token();
    app.server
        .post(&format!("/accounts/sftp-mandates/{mandate}/revoke"))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", user.token, csrf),
        )
        .form(&serde_json::json!({ "csrf_token": csrf }))
        .await
        .status_code()
}

#[tokio::test]
#[serial]
async fn each_user_lists_their_own_mandates_only() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let alice = Fixture::new(&mut conn, app, "sftp_list_a", &["sftp"]).await;
    let bob = Fixture::new(&mut conn, app, "sftp_list_b", &["sftp"]).await;
    let alice_mandate = alice.mandate(app).await;
    let bob_mandate = bob.mandate(app).await;

    let page = app
        .server
        .get("/accounts/sftp-mandates")
        .add_header(COOKIE, format!("access_token={}", alice.user.token))
        .await;
    assert_eq!(page.status_code(), StatusCode::OK);
    let page = page.text();
    assert!(page.contains("ws-connect=\"/ws/notifications\""));
    assert!(
        !page.contains("sftp-mandates-all-body"),
        "no supervision table"
    );

    let own = rows(app, &alice.user, false).await.text();
    assert!(own.contains(&format!("sftp-mandate-{alice_mandate}")));
    assert!(!own.contains(&bob_mandate.to_string()));
    assert!(own.contains("vbs_"), "the display prefix");
    assert!(own.contains(&format!("/accounts/sftp-mandates/{alice_mandate}/revoke")));
    // Not a secret, not a hash: eight characters of prefix at most.
    let stored = mandates_of(&mut conn, alice.user.user.id).await;
    assert!(!own.contains(&stored[0].1), "no hash in a list");

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_supervision_view_without_permission_is_rejected() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let alice = Fixture::new(&mut conn, app, "sftp_sup_a", &["sftp"]).await;
    let bob = Fixture::new(&mut conn, app, "sftp_sup_b", &["sftp"]).await;
    let bob_mandate = bob.mandate(app).await;

    // A plain user asking for everyone's mandates: as if the view did
    // not exist.
    let response = rows(app, &alice.user, true).await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    assert!(!response.text().contains(&bob_mandate.to_string()));

    // A supervisor sees them, with their owner.
    let supervisor =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("sftp_sup_adm"))
            .await;
    let all = rows(app, &supervisor, true).await;
    assert_eq!(all.status_code(), StatusCode::OK);
    let all = all.text();
    assert!(all.contains(&bob_mandate.to_string()));
    assert!(all.contains(&bob.user.user.username));
    let page = app
        .server
        .get("/accounts/sftp-mandates")
        .add_header(COOKIE, format!("access_token={}", supervisor.token))
        .await
        .text();
    assert!(page.contains("sftp-mandates-all-body"));

    test_db::cleanup(&mut conn).await;
}

/// The page lists what can still be used or revoked, nothing else: an
/// open access, and one whose window closed while it still holds a
/// connection. A closed or a revoked one is history; it stays in the
/// database and is not shown, in the user's list or in supervision.
#[tokio::test]
#[serial]
async fn only_usable_mandates_are_listed() {
    use vauban_web::schema::{proxy_sessions as ps, sftp_mandates as m};
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let open = Fixture::new(&mut conn, app, "sftp_lu_open", &["sftp"]).await;
    let closed = Fixture::new(&mut conn, app, "sftp_lu_closed", &["sftp"]).await;
    let holding = Fixture::new(&mut conn, app, "sftp_lu_hold", &["sftp"]).await;
    let revoked = Fixture::new(&mut conn, app, "sftp_lu_rev", &["sftp"]).await;

    let open_id = open.mandate(app).await;
    let closed_id = closed.mandate(app).await;
    let holding_id = holding.mandate(app).await;
    let revoked_id = revoked.mandate(app).await;

    let (row_id, _) = connecting_session(&mut conn, &holding, holding_id).await;
    diesel::update(ps::table.filter(ps::id.eq(row_id)))
        .set(ps::status.eq("active"))
        .execute(&mut conn)
        .await
        .unwrap();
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

    let shown = |html: &str, id: Uuid| html.contains(&format!("sftp-mandate-{id}"));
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
    assert!(shown(&still, holding_id), "it still holds a connection");
    assert!(still.contains("1 open connection"));
    assert!(still.contains(&format!("/accounts/sftp-mandates/{holding_id}/revoke")));

    // Nothing was deleted: the four rows are in the database.
    for f in [&open, &closed, &holding, &revoked] {
        assert_eq!(mandates_of(&mut conn, f.user.user.id).await.len(), 1);
    }

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn owner_revokes_and_the_proxy_is_told() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_revoke", &["sftp"]).await;
    let mandate = f.mandate(app).await;

    assert_eq!(
        post_revoke(app, &f.user, mandate).await,
        StatusCode::NO_CONTENT
    );
    let stored = mandates_of(&mut conn, f.user.user.id).await;
    assert!(stored[0].5.is_some());
    assert_eq!(stored[0].6.as_deref(), Some("owner"));
    let wanted = mandate.to_string();
    wait_sftp_proxy_message(
        |m| matches!(m, Message::SftpMandateRevoke { mandate_uuid } if *mandate_uuid == wanted),
    )
    .await;

    // Idempotent: a second revocation changes nothing.
    let revoked_at = stored[0].5;
    for _ in 0..3 {
        assert_eq!(
            post_revoke(app, &f.user, mandate).await,
            StatusCode::NO_CONTENT
        );
    }
    let again = mandates_of(&mut conn, f.user.user.id).await;
    assert_eq!(again[0].5, revoked_at);
    assert_eq!(again[0].6.as_deref(), Some("owner"));
    // A revoked access leaves the page: only its database row remains.
    let own = rows(app, &f.user, false).await.text();
    assert!(!own.contains(&format!("sftp-mandate-{mandate}")));
    assert!(own.contains("No open SFTP access"));

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_revoke_of_another_users_mandate_is_rejected() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let alice = Fixture::new(&mut conn, app, "sftp_rv_a", &["sftp"]).await;
    let mallory = Fixture::new(&mut conn, app, "sftp_rv_m", &["sftp"]).await;
    let mandate = alice.mandate(app).await;

    // Someone else's mandate answers like one that does not exist.
    assert_eq!(
        post_revoke(app, &mallory.user, mandate).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        post_revoke(app, &mallory.user, Uuid::new_v4()).await,
        StatusCode::NOT_FOUND
    );
    assert!(
        mandates_of(&mut conn, alice.user.user.id).await[0]
            .5
            .is_none()
    );

    // Without the CSRF token, nothing either.
    let response = app
        .server
        .post(&format!("/accounts/sftp-mandates/{mandate}/revoke"))
        .add_header(COOKIE, format!("access_token={}", alice.user.token))
        .form(&serde_json::json!({ "csrf_token": "forged" }))
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    assert!(
        mandates_of(&mut conn, alice.user.user.id).await[0]
            .5
            .is_none()
    );

    // A supervisor may.
    let supervisor =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("sftp_rv_adm")).await;
    assert_eq!(
        post_revoke(app, &supervisor, mandate).await,
        StatusCode::NO_CONTENT
    );
    let stored = mandates_of(&mut conn, alice.user.user.id).await;
    assert_eq!(stored[0].6.as_deref(), Some("supervisor"));

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_mandate_channel_of_another_user_receives_nothing() {
    use vauban_web::services::broadcast::WsChannel;
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let alice = Fixture::new(&mut conn, app, "sftp_ws_a", &["sftp"]).await;
    let bob = Fixture::new(&mut conn, app, "sftp_ws_b", &["sftp"]).await;

    let mut alice_rx = app
        .broadcast
        .subscribe(&WsChannel::UserSftpMandates(
            alice.user.user.uuid.to_string(),
        ))
        .await;
    let mut bob_rx = app
        .broadcast
        .subscribe(&WsChannel::UserSftpMandates(bob.user.user.uuid.to_string()))
        .await;
    let mut admin_rx = app.broadcast.subscribe(&WsChannel::AdminSftpMandates).await;

    // Alice gets a mandate, then revokes it.
    let body = alice.ask(app).await.text();
    let secret = secret_in(&body).expect("issued");
    let mandate = mandates_of(&mut conn, alice.user.user.id).await[0].0;
    assert_eq!(
        post_revoke(app, &alice.user, mandate).await,
        StatusCode::NO_CONTENT
    );

    let mut alice_signals = Vec::new();
    while let Ok(Ok(signal)) =
        tokio::time::timeout(std::time::Duration::from_millis(200), alice_rx.recv()).await
    {
        alice_signals.push(signal);
    }
    assert!(
        alice_signals.len() >= 2,
        "issuance and revocation: {alice_signals:?}"
    );
    // Bob's channel stayed silent.
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), bob_rx.recv())
            .await
            .is_err(),
        "nothing about Alice's mandates on Bob's channel"
    );
    let mut admin_signals = Vec::new();
    while let Ok(Ok(signal)) =
        tokio::time::timeout(std::time::Duration::from_millis(200), admin_rx.recv()).await
    {
        admin_signals.push(signal);
    }
    assert!(!admin_signals.is_empty());

    // What travels is a reload signal: no secret, no hash, no mandate
    // identifier, no user.
    let hash = shared::sftp_mandate::hash_secret(&secret).unwrap().to_hex();
    for signal in alice_signals.iter().chain(admin_signals.iter()) {
        assert!(signal.contains("hx-trigger=\"load\""));
        for forbidden in [
            secret.as_str(),
            &secret[..8],
            hash.as_str(),
            &mandate.to_string(),
            &alice.user.user.username,
        ] {
            assert!(!signal.contains(forbidden), "`{forbidden}` in a signal");
        }
    }

    test_db::cleanup(&mut conn).await;
}

#[test]
fn notification_socket_derives_the_channels_from_the_authenticated_user() {
    // The channel is not chosen by the client: it is built from the
    // user the socket authenticated, and the supervision channel is
    // subscribed only after a Casbin check.
    let src = include_str!("../../src/handlers/websocket.rs");
    assert!(src.contains("WsChannel::UserSftpMandates(user.uuid.clone())"));
    let supervise = src
        .find("check_rbac(&state, &user, \"sessions\", \"supervise\")")
        .expect("supervise check");
    let subscribe = src
        .find(".subscribe(&WsChannel::AdminSftpMandates)")
        .expect("supervision subscription");
    assert!(supervise < subscribe);
}

// =============================================================================
// Life of a connection, as the proxy reports it
// =============================================================================

/// The row vauban-access inserts when the proxy resolves a mandate.
async fn connecting_session(
    conn: &mut AsyncPgConnection,
    f: &Fixture,
    mandate: Uuid,
) -> (i32, Uuid) {
    use vauban_web::schema::{proxy_sessions as ps, sftp_mandates as m};
    let mandate_id: i32 = m::table
        .filter(m::uuid.eq(mandate))
        .select(m::id)
        .first(conn)
        .await
        .unwrap();
    let uuid = Uuid::new_v4();
    let ip: ipnetwork::IpNetwork = "192.0.2.10".parse().unwrap();
    let id: i32 = diesel::insert_into(ps::table)
        .values((
            ps::uuid.eq(uuid),
            ps::user_id.eq(f.user.user.id),
            ps::asset_id.eq(f.asset_id),
            ps::credential_id.eq("local"),
            ps::credential_username.eq("root"),
            ps::session_type.eq(SessionType::Sftp),
            ps::status.eq("connecting"),
            ps::client_ip.eq(ip),
            ps::is_recorded.eq(true),
            ps::metadata.eq(serde_json::json!({})),
            ps::sftp_mandate_id.eq(Some(mandate_id)),
        ))
        .returning(ps::id)
        .get_result(conn)
        .await
        .unwrap();
    (id, uuid)
}

type SessionState = (
    String,
    i64,
    i64,
    i32,
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
);

async fn session_state(conn: &mut AsyncPgConnection, id: i32) -> SessionState {
    use vauban_web::schema::proxy_sessions as ps;
    ps::table
        .filter(ps::id.eq(id))
        .select((
            ps::status,
            ps::bytes_sent,
            ps::bytes_received,
            ps::commands_count,
            ps::is_recorded,
            ps::recording_path,
            ps::recording_format,
            ps::termination_reason,
        ))
        .first(conn)
        .await
        .unwrap()
}

#[tokio::test]
#[serial]
async fn connection_reports_become_the_session_row() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_life", &["sftp"]).await;
    let mandate = f.mandate(app).await;
    let (id, uuid) = connecting_session(&mut conn, &f, mandate).await;

    sftp_mandate::on_opened(&app.app_state, &uuid.to_string()).await;
    assert_eq!(session_state(&mut conn, id).await.0, "active");
    // The list counts the open connection.
    let own = rows(app, &f.user, false).await.text();
    assert!(own.contains("1 open connection"), "{own}");

    let dir = format!("2026/11/{uuid}");
    sftp_mandate::on_closed(
        &app.app_state,
        ClosedReport {
            session_id: &uuid.to_string(),
            cause: SftpCloseCause::ClientClosed,
            bytes_read: 1024,
            bytes_written: 4096,
            requests: 17,
            recording_dir: &dir,
        },
    )
    .await;
    let (status, sent, received, requests, recorded, path, format, reason) =
        session_state(&mut conn, id).await;
    assert_eq!(status, "disconnected");
    assert_eq!((sent, received, requests), (1024, 4096, 17));
    assert!(recorded);
    let path = path.expect("recording path");
    assert!(path.ends_with(&format!("/{dir}/")), "{path}");
    assert_eq!(format.as_deref(), Some("sftp-jsonl-v1"));
    assert_eq!(
        reason.as_deref(),
        Some("The SFTP client closed the connection.")
    );
    let own = rows(app, &f.user, false).await.text();
    assert!(!own.contains("open connection"));

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn a_resolution_the_proxy_never_accepted_is_marked_failed() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_failed", &["sftp"]).await;
    let mandate = f.mandate(app).await;
    let (id, uuid) = connecting_session(&mut conn, &f, mandate).await;

    sftp_mandate::on_closed(
        &app.app_state,
        ClosedReport {
            session_id: &uuid.to_string(),
            cause: SftpCloseCause::TargetFailed,
            bytes_read: 0,
            bytes_written: 0,
            requests: 0,
            recording_dir: "",
        },
    )
    .await;
    let (status, _, _, _, recorded, path, _, _) = session_state(&mut conn, id).await;
    assert_eq!(status, "failed");
    assert!(!recorded);
    assert_eq!(path, None);

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_proxy_report_cannot_touch_another_kind_of_session_or_path() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_forged", &["ssh", "sftp"]).await;

    // A terminal session: a report that names it changes nothing.
    let (ssh_id, ssh_uuid) =
        create_test_session_with_uuid(&mut conn, f.user.user.id, f.asset_id, "ssh", "active").await;
    sftp_mandate::on_closed(
        &app.app_state,
        ClosedReport {
            session_id: &ssh_uuid.to_string(),
            cause: SftpCloseCause::Terminated,
            bytes_read: 9,
            bytes_written: 9,
            requests: 9,
            recording_dir: &format!("2026/11/{ssh_uuid}"),
        },
    )
    .await;
    let (status, sent, _, _, _, path, _, _) = session_state(&mut conn, ssh_id).await;
    assert_eq!(
        status, "active",
        "a terminal is not closed by an SFTP report"
    );
    assert_eq!(sent, 0);
    assert_eq!(path, None);

    // An SFTP session with a directory that is not its own: the status
    // changes, the path is not taken.
    let mandate = f.mandate(app).await;
    let (id, uuid) = connecting_session(&mut conn, &f, mandate).await;
    sftp_mandate::on_opened(&app.app_state, &uuid.to_string()).await;
    for forged in [
        format!("2026/11/{}", Uuid::new_v4()),
        "../../etc".to_string(),
        format!("2026/11/{uuid}/../../x"),
    ] {
        sftp_mandate::on_closed(
            &app.app_state,
            ClosedReport {
                session_id: &uuid.to_string(),
                cause: SftpCloseCause::ClientClosed,
                bytes_read: 1,
                bytes_written: 1,
                requests: 1,
                recording_dir: &forged,
            },
        )
        .await;
        let (_, _, _, _, recorded, path, _, _) = session_state(&mut conn, id).await;
        assert!(!recorded, "{forged}");
        assert_eq!(path, None, "{forged}");
    }
    // Unknown identifiers are ignored without a panic.
    sftp_mandate::on_opened(&app.app_state, "not-a-uuid").await;
    sftp_mandate::on_opened(&app.app_state, &Uuid::new_v4().to_string()).await;

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn terminating_an_sftp_session_pushes_the_close_to_the_proxy() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_term_push", &["sftp"]).await;
    let mandate = f.mandate(app).await;
    let (id, uuid) = connecting_session(&mut conn, &f, mandate).await;
    sftp_mandate::on_opened(&app.app_state, &uuid.to_string()).await;

    let session: vauban_web::models::session::ProxySession = {
        use vauban_web::schema::proxy_sessions as ps;
        ps::table
            .filter(ps::id.eq(id))
            .first(&mut conn)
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
    let wanted = uuid.to_string();
    wait_sftp_proxy_message(
        |m| matches!(m, Message::SftpSessionClose { session_id } if *session_id == wanted),
    )
    .await;
    assert_eq!(session_state(&mut conn, id).await.0, "terminated");

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn disabling_an_account_revokes_its_mandates() {
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_cascade", &["sftp"]).await;
    let other = Fixture::new(&mut conn, app, "sftp_cascade_o", &["sftp"]).await;
    let mandate = f.mandate(app).await;
    let untouched = other.mandate(app).await;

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
    assert!(stored[0].5.is_some());
    assert_eq!(stored[0].6.as_deref(), Some("policy"));
    let wanted = mandate.to_string();
    wait_sftp_proxy_message(
        |m| matches!(m, Message::SftpMandateRevoke { mandate_uuid } if *mandate_uuid == wanted),
    )
    .await;
    // Another user's mandate is left alone.
    let theirs = mandates_of(&mut conn, other.user.user.id).await;
    assert_eq!(theirs[0].0, untouched);
    assert!(theirs[0].5.is_none());

    test_db::cleanup(&mut conn).await;
}

/// A mandate whose opening window closed can still hold a transfer.
/// Deactivating its holder revokes it too, so that the transfer ends
/// now; a mandate with a closed window and no connection is history
/// and is left as it is.
#[tokio::test]
#[serial]
async fn disabling_an_account_revokes_a_closed_window_mandate_that_holds_a_connection() {
    use vauban_web::schema::{proxy_sessions as ps, sftp_mandates as m};
    let app = TestApp::spawn_sftp().await;
    let mut conn = app.get_conn().await;
    let f = Fixture::new(&mut conn, app, "sftp_cascade_w", &["sftp"]).await;
    let idle = Fixture::new(&mut conn, app, "sftp_cascade_i", &["sftp"]).await;
    let holding = f.mandate(app).await;
    let (row_id, _) = connecting_session(&mut conn, &f, holding).await;
    diesel::update(ps::table.filter(ps::id.eq(row_id)))
        .set(ps::status.eq("active"))
        .execute(&mut conn)
        .await
        .unwrap();
    let history = idle.mandate(app).await;
    let past = chrono::Utc::now() - chrono::Duration::minutes(5);
    diesel::update(m::table.filter(m::uuid.eq_any([holding, history])))
        .set((
            m::issued_at.eq(past - chrono::Duration::minutes(10)),
            m::window_ends_at.eq(past),
        ))
        .execute(&mut conn)
        .await
        .unwrap();

    for fixture in [&f, &idle] {
        vauban_web::services::session_revocation::revoke_auth_sessions(
            &app.app_state,
            fixture.user.user.id,
            &fixture.user.user.uuid.to_string(),
            None,
            "deactivated",
        )
        .await;
    }
    let stored = mandates_of(&mut conn, f.user.user.id).await;
    assert!(stored[0].5.is_some(), "the mandate that holds a transfer");
    assert_eq!(stored[0].6.as_deref(), Some("policy"));
    let wanted = holding.to_string();
    wait_sftp_proxy_message(
        |msg| matches!(msg, Message::SftpMandateRevoke { mandate_uuid } if *mandate_uuid == wanted),
    )
    .await;
    let theirs = mandates_of(&mut conn, idle.user.user.id).await;
    assert_eq!(theirs[0].0, history);
    assert!(theirs[0].5.is_none(), "a closed mandate with no connection");

    test_db::cleanup(&mut conn).await;
}

/// The stale sweep marks a long SFTP connection disconnected: the proxy
/// is told to close it, and no other kind of session is pushed to it.
#[tokio::test]
#[serial]
async fn sessions_swept_as_stale_are_closed_on_the_proxy_when_sftp() {
    let app = TestApp::spawn_sftp().await;
    let sftp = Uuid::new_v4();
    let ssh = Uuid::new_v4();
    let rows = vec![(1, sftp, "sftp".to_string()), (2, ssh, "ssh".to_string())];
    let asked = vauban_web::tasks::cleanup::close_swept_sftp_connections(&app.app_state, &rows);
    assert_eq!(asked, 1);
    let wanted = sftp.to_string();
    wait_sftp_proxy_message(
        |msg| matches!(msg, Message::SftpSessionClose { session_id } if *session_id == wanted),
    )
    .await;
    let other = ssh.to_string();
    assert!(!sftp_proxy_log().iter().any(
        |msg| matches!(msg, Message::SftpSessionClose { session_id } if *session_id == other)
    ));
}

#[tokio::test]
#[serial]
async fn access_rule_form_offers_sftp_only_when_the_listener_is_on() {
    let on = TestApp::spawn_sftp().await;
    let mut conn = on.get_conn().await;
    let admin =
        create_admin_user_with_mfa(&mut conn, &on.auth_service, &unique_name("sftp_form_adm"))
            .await;
    let html = on
        .server
        .get("/assets/access/new")
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(html.contains("name=\"allowed_sftp\""));

    let off = TestApp::spawn().await;
    let html = off
        .server
        .get("/assets/access/new")
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(!html.contains("name=\"allowed_sftp\""));

    // A rule created through vauban-access with `sftp` is a rule for
    // `sftp`: the list filter finds it.
    let ug = create_test_vauban_group(&mut conn, &unique_name("sftp_form_ug")).await;
    let ag = create_test_asset_group(&mut conn, &unique_name("sftp_form_ag")).await;
    create_test_access_rule(&mut conn, &ug, &ag, &["sftp"]).await;
    let list = on
        .server
        .get("/assets/access?protocol=sftp")
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await;
    assert_eq!(list.status_code(), StatusCode::OK);

    test_db::cleanup(&mut conn).await;
}
