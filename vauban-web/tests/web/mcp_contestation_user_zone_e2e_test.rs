//! User Zone contestation: subject follows status; reviewers stay in the MCP nest.
use axum::http::header::{AUTHORIZATION, COOKIE, LOCATION};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serial_test::serial;
use uuid::Uuid;
use vauban_web::models::asset::{Asset, AssetType, NewAsset};
use vauban_web::schema::{assets, proxy_sessions};

use crate::common::{TestApp, test_db};
use crate::fixtures::{
    create_admin_user, create_test_session_with_access, create_test_user, unique_name,
};

fn auth_csrf_cookie(token: &str, csrf: &str) -> String {
    format!("access_token={}; __vauban_csrf={}", token, csrf)
}

pub(crate) async fn seed_terminated_mcp(
    conn: &mut diesel_async::AsyncPgConnection,
    user_id: i32,
    created_by: i32,
) -> (Uuid, String) {
    let asset: Asset = diesel::insert_into(assets::table)
        .values(&NewAsset {
            uuid: Uuid::new_v4(),
            name: unique_name("mcp-uz-asset"),
            hostname: format!("{}.mcp.test", unique_name("uz")),
            port: 19001,
            asset_type: AssetType::Mcp,
            status: "online".into(),
            description: Some("user-zone contestation fixture".into()),
            connection_config: serde_json::json!({}),
            created_by_id: Some(created_by),
            updated_by_id: Some(created_by),
            connection_username: String::new(),
        })
        .get_result(conn)
        .await
        .unwrap();

    let (_session_id, session_uuid, _rule) =
        create_test_session_with_access(conn, user_id, asset.id, "mcp", "terminated").await;
    let decision_id = format!("D-UZ-{}", &session_uuid.to_string()[..8]);
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(session_uuid)))
        .set((
            proxy_sessions::justification.eq("Visit plant historian for quarterly close"),
            proxy_sessions::decision_id.eq(decision_id.clone()),
            proxy_sessions::termination_reason.eq("mandate_drift"),
        ))
        .execute(conn)
        .await
        .unwrap();
    (session_uuid, decision_id)
}

#[tokio::test]
#[serial]
async fn subject_follows_contestation_in_user_zone_reviewer_stays_in_nest() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("uz_subject")).await;
    let reviewer =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("uz_reviewer")).await;
    let intruder =
        create_test_user(&mut conn, &app.auth_service, &unique_name("uz_intruder")).await;

    let (session_uuid, decision_id) =
        seed_terminated_mcp(&mut conn, subject.user.id, reviewer.user.id).await;

    let subject_csrf = app.generate_csrf_token();
    let subject_cookie = auth_csrf_cookie(&subject.token, &subject_csrf);
    let reviewer_csrf = app.generate_csrf_token();
    let reviewer_cookie = auth_csrf_cookie(&reviewer.token, &reviewer_csrf);
    let intruder_csrf = app.generate_csrf_token();
    let intruder_cookie = auth_csrf_cookie(&intruder.token, &intruder_csrf);

    let my_requests = app
        .server
        .get("/sessions/my-requests")
        .add_header(AUTHORIZATION, app.auth_header(&subject.token))
        .add_header(COOKIE, subject_cookie.as_str())
        .await;
    assert_eq!(
        my_requests.status_code().as_u16(),
        200,
        "My Requests must render for role:user"
    );
    let my_html = my_requests.text();
    assert!(
        my_html.contains(&decision_id)
            && my_html.contains("Terminated")
            && my_html.contains("Contest"),
        "My Requests must show the terminated MCP row + Contest"
    );
    assert!(
        my_html.contains(&format!("/sessions/{session_uuid}")),
        "View/Contest must link to the session page"
    );

    let detail = app
        .server
        .get(&format!("/sessions/{session_uuid}"))
        .add_header(AUTHORIZATION, app.auth_header(&subject.token))
        .add_header(COOKIE, subject_cookie.as_str())
        .await;
    assert_eq!(
        detail.status_code().as_u16(),
        200,
        "owner must load terminated MCP session, got {} body={}",
        detail.status_code(),
        detail.text().chars().take(200).collect::<String>()
    );

    let opened = app
        .server
        .post(&format!("/sessions/{session_uuid}/contest"))
        .add_header(AUTHORIZATION, app.auth_header(&subject.token))
        .add_header(COOKIE, subject_cookie.as_str())
        .form(&[
            ("csrf_token", subject_csrf.as_str()),
            (
                "open_reason",
                "The drift was a false positive on a documented tool",
            ),
        ])
        .await;
    let open_status = opened.status_code().as_u16();
    assert!(
        open_status == 302 || open_status == 303,
        "POST contest must redirect, got {open_status}"
    );
    let loc = opened
        .headers()
        .get(LOCATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        loc.starts_with("/sessions/contestations/"),
        "open must land on User Zone, got {loc}"
    );
    assert!(
        !loc.contains("/sessions/mcp/contestations/"),
        "open must not bounce into the MCP nest"
    );

    let user_zone = app
        .server
        .get(&loc)
        .add_header(AUTHORIZATION, app.auth_header(&subject.token))
        .add_header(COOKIE, subject_cookie.as_str())
        .await;
    assert_eq!(user_zone.status_code().as_u16(), 200);
    let uz_html = user_zone.text();
    assert!(
        uz_html.contains("Open") || uz_html.contains("open"),
        "subject must see Open status"
    );
    assert!(
        !uz_html.contains("/sessions/mcp/contestations/")
            && !uz_html.contains("action=\"/sessions/mcp/contestations/"),
        "User Zone must not expose claim/uphold/overturn"
    );
    assert!(
        !uz_html.contains("href=\"/sessions/mcp\"") && !uz_html.contains(">HITL<"),
        "User Zone must not leak MCP HITL nav"
    );

    for path in [
        "/sessions/mcp/contestations".to_string(),
        loc.replacen(
            "/sessions/contestations/",
            "/sessions/mcp/contestations/",
            1,
        ),
    ] {
        let denied = app
            .server
            .get(&path)
            .add_header(AUTHORIZATION, app.auth_header(&subject.token))
            .add_header(COOKIE, subject_cookie.as_str())
            .await;
        assert_eq!(
            denied.status_code().as_u16(),
            403,
            "subject must not enter the MCP nest ({path})"
        );
    }

    let nest_list = app
        .server
        .get("/sessions/mcp/contestations")
        .add_header(AUTHORIZATION, app.auth_header(&reviewer.token))
        .add_header(COOKIE, reviewer_cookie.as_str())
        .await;
    assert_eq!(nest_list.status_code().as_u16(), 200);

    let nest_detail_path = loc.replacen(
        "/sessions/contestations/",
        "/sessions/mcp/contestations/",
        1,
    );
    let nest_detail = app
        .server
        .get(&nest_detail_path)
        .add_header(AUTHORIZATION, app.auth_header(&reviewer.token))
        .add_header(COOKIE, reviewer_cookie.as_str())
        .await;
    assert_eq!(nest_detail.status_code().as_u16(), 200);
    let nest_html = nest_detail.text();
    assert!(
        nest_html.contains("/claim") && nest_html.contains("HITL"),
        "reviewer nest page must offer claim and MCP nav"
    );

    let claimed = app
        .server
        .post(&format!("{nest_detail_path}/claim"))
        .add_header(AUTHORIZATION, app.auth_header(&reviewer.token))
        .add_header(COOKIE, reviewer_cookie.as_str())
        .form(&[("csrf_token", reviewer_csrf.as_str())])
        .await;
    let claim_status = claimed.status_code().as_u16();
    assert!(
        claim_status == 302 || claim_status == 303,
        "claim must redirect, got {claim_status} body={}",
        claimed.text().chars().take(200).collect::<String>()
    );

    let after_claim = app
        .server
        .get(&nest_detail_path)
        .add_header(AUTHORIZATION, app.auth_header(&reviewer.token))
        .add_header(COOKIE, reviewer_cookie.as_str())
        .await;
    let after_html = after_claim.text();
    assert!(
        after_html.contains("/uphold") || after_html.contains("Uphold"),
        "reviewer must be able to uphold after claim"
    );

    let stranger = app
        .server
        .get(&loc)
        .add_header(AUTHORIZATION, app.auth_header(&intruder.token))
        .add_header(COOKIE, intruder_cookie.as_str())
        .await;
    let missing = app
        .server
        .get(&format!("/sessions/contestations/{}", Uuid::new_v4()))
        .add_header(AUTHORIZATION, app.auth_header(&intruder.token))
        .add_header(COOKIE, intruder_cookie.as_str())
        .await;
    let stranger_status = stranger.status_code().as_u16();
    let missing_status = missing.status_code().as_u16();
    assert!(
        (stranger_status == 302 || stranger_status == 303) && stranger_status == missing_status,
        "intruder vs unknown uuid must share one redirect, got {stranger_status} vs {missing_status}"
    );
    let stranger_loc = stranger
        .headers()
        .get(LOCATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let missing_loc = missing
        .headers()
        .get(LOCATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        stranger_loc, missing_loc,
        "User Zone must not be an existence oracle"
    );
    assert!(
        stranger_loc.contains("/sessions/my-requests"),
        "intruder redirect must land on My Requests, got {stranger_loc}"
    );

    test_db::cleanup(&mut conn).await;
}

async fn contestations_of(conn: &mut diesel_async::AsyncPgConnection, decision_id: &str) -> i64 {
    use vauban_web::schema::access_contestations;
    access_contestations::table
        .filter(access_contestations::decision_id.eq(decision_id))
        .count()
        .get_result(conn)
        .await
        .unwrap()
}

#[tokio::test]
#[serial]
async fn a_decision_is_contested_once_uphold_is_final() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let subject =
        create_test_user(&mut conn, &app.auth_service, &unique_name("uz_once_subj")).await;
    let reviewer =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("uz_once_rev")).await;
    let (session_uuid, decision_id) =
        seed_terminated_mcp(&mut conn, subject.user.id, reviewer.user.id).await;

    let post = |token: &str, path: String, extra: Option<(&'static str, &'static str)>| {
        let csrf = app.generate_csrf_token();
        let mut form = vec![("csrf_token", csrf.clone())];
        if let Some((k, v)) = extra {
            form.push((k, v.to_string()));
        }
        app.server
            .post(&path)
            .add_header(AUTHORIZATION, app.auth_header(token))
            .add_header(COOKIE, auth_csrf_cookie(token, &csrf))
            .form(&form)
    };
    let contest = || {
        post(
            &subject.token,
            format!("/sessions/{session_uuid}/contest"),
            Some((
                "open_reason",
                "The drift was a false positive on a documented tool",
            )),
        )
    };
    let location = |r: &axum_test::TestResponse| {
        r.headers()
            .get(LOCATION)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_string()
    };

    let loc = location(&contest().await);
    assert!(loc.starts_with("/sessions/contestations/"), "{loc}");
    let again = location(&contest().await);
    assert!(
        !again.starts_with("/sessions/contestations/"),
        "a second contestation opened while the first is open: {again}"
    );
    assert_eq!(contestations_of(&mut conn, &decision_id).await, 1);

    let nest = loc.replacen(
        "/sessions/contestations/",
        "/sessions/mcp/contestations/",
        1,
    );
    post(&reviewer.token, format!("{nest}/claim"), None).await;
    post(
        &reviewer.token,
        format!("{nest}/uphold"),
        Some(("resolution_note", "Drift confirmed by the recording")),
    )
    .await;

    let csrf = app.generate_csrf_token();
    let my_html = app
        .server
        .get("/sessions/my-requests")
        .add_header(AUTHORIZATION, app.auth_header(&subject.token))
        .add_header(COOKIE, auth_csrf_cookie(&subject.token, &csrf))
        .await
        .text();
    assert!(
        my_html.contains("Contestation: Upheld") && my_html.contains(&format!("href=\"{loc}\"")),
        "My Requests must show the upheld contestation and link to it"
    );
    assert!(
        !my_html.contains(&format!("action=\"/sessions/{session_uuid}/contest\"")),
        "My Requests still offers Contest on a reviewed decision"
    );

    let after = location(&contest().await);
    assert!(
        !after.starts_with("/sessions/contestations/"),
        "an upheld decision was contested again: {after}"
    );
    assert_eq!(
        contestations_of(&mut conn, &decision_id).await,
        1,
        "uphold must be final"
    );

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn an_overturned_decision_cannot_be_contested_again() {
    use vauban_web::models::access_contestation::{NewAccessContestation, STATUS_OVERTURNED};
    use vauban_web::models::session::ProxySession;
    use vauban_web::schema::{access_contestations, vauban_groups};

    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("uz_ovr_subj")).await;
    let reviewer =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("uz_ovr_rev")).await;
    let (session_uuid, decision_id) =
        seed_terminated_mcp(&mut conn, subject.user.id, reviewer.user.id).await;
    let group = crate::fixtures::create_test_vauban_group(&mut conn, "uz-ovr").await;
    let group_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group))
        .select(vauban_groups::id)
        .first(&mut conn)
        .await
        .unwrap();
    let row = NewAccessContestation {
        uuid: Uuid::new_v4(),
        decision_id: decision_id.clone(),
        session_uuid,
        subject_user_id: subject.user.id,
        status: "open".into(),
        opened_by_id: subject.user.id,
        open_reason: "The drift was a false positive on a documented tool".into(),
    };
    diesel::insert_into(access_contestations::table)
        .values(&row)
        .execute(&mut conn)
        .await
        .unwrap();
    diesel::update(access_contestations::table.filter(access_contestations::uuid.eq(row.uuid)))
        .set((
            access_contestations::status.eq(STATUS_OVERTURNED),
            access_contestations::resolved_by_id.eq(reviewer.user.id),
            access_contestations::restore_group_id.eq(group_id),
        ))
        .execute(&mut conn)
        .await
        .unwrap();

    let session: ProxySession = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(session_uuid))
        .first(&mut conn)
        .await
        .unwrap();
    let err = vauban_web::services::access_contestation::open_contestation(
        &app.app_state,
        &session,
        subject.user.id,
        "Contesting the same decision a second time",
    )
    .await
    .expect_err("an overturned decision was contested again");
    assert!(
        err.to_string().contains("already reviewed"),
        "unexpected refusal: {err}"
    );

    // The database holds the rule even past the service check.
    let dup = diesel::insert_into(access_contestations::table)
        .values(&NewAccessContestation {
            uuid: Uuid::new_v4(),
            ..row
        })
        .execute(&mut conn)
        .await;
    assert!(
        matches!(
            dup,
            Err(diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::UniqueViolation,
                _
            ))
        ),
        "a second contestation row was stored: {dup:?}"
    );

    test_db::cleanup(&mut conn).await;
}

async fn mails_to(conn: &mut diesel_async::AsyncPgConnection, kind: &str, to: &str) -> i64 {
    use vauban_web::schema::email_outbox;
    email_outbox::table
        .filter(email_outbox::event_kind.eq(kind))
        .filter(email_outbox::recipient.eq(to))
        .count()
        .get_result(conn)
        .await
        .unwrap()
}

#[tokio::test]
#[serial]
async fn contestation_mails_reviewers_on_open_and_the_subject_on_resolve() {
    let app = TestApp::spawn().await;
    let mut state = app.app_state.clone();
    state.mailer = vauban_web::services::mailer::Mailer::new(
        std::sync::Arc::new(tokio::sync::Notify::new()),
        true,
        5,
    );
    let server = axum_test::TestServer::new(crate::common::build_test_router(state)).unwrap();
    let mut conn = app.get_conn().await;
    let subject =
        create_test_user(&mut conn, &app.auth_service, &unique_name("uz_mail_subj")).await;
    let reviewer =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("uz_mail_rev")).await;
    let (session_uuid, _) = seed_terminated_mcp(&mut conn, subject.user.id, reviewer.user.id).await;

    let post = |token: &str, path: String, extra: Option<(&'static str, &'static str)>| {
        let csrf = app.generate_csrf_token();
        let mut form = vec![("csrf_token", csrf.clone())];
        if let Some((k, v)) = extra {
            form.push((k, v.to_string()));
        }
        server
            .post(&path)
            .add_header(AUTHORIZATION, app.auth_header(token))
            .add_header(COOKIE, auth_csrf_cookie(token, &csrf))
            .form(&form)
    };

    let opened = post(
        &subject.token,
        format!("/sessions/{session_uuid}/contest"),
        Some((
            "open_reason",
            "The drift was a false positive on a documented tool",
        )),
    )
    .await;
    let loc = opened
        .headers()
        .get(LOCATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_string();
    let nest = loc.replacen(
        "/sessions/contestations/",
        "/sessions/mcp/contestations/",
        1,
    );
    assert!(nest.starts_with("/sessions/mcp/contestations/"), "{loc}");
    assert_eq!(
        mails_to(&mut conn, "mcp.contestation_opened", &reviewer.user.email).await,
        1
    );
    assert_eq!(
        mails_to(&mut conn, "mcp.contestation_opened", &subject.user.email).await,
        0,
        "the opener is not asked to review their own contestation"
    );

    post(&reviewer.token, format!("{nest}/claim"), None).await;
    post(
        &reviewer.token,
        format!("{nest}/uphold"),
        Some(("resolution_note", "Drift confirmed by the recording")),
    )
    .await;
    assert_eq!(
        mails_to(&mut conn, "mcp.contestation_resolved", &subject.user.email).await,
        1,
        "the subject hears the outcome once"
    );
    assert_eq!(
        mails_to(&mut conn, "mcp.contestation_resolved", &reviewer.user.email).await,
        0
    );

    test_db::cleanup(&mut conn).await;
}

/// A contestation whose reviewers' mail cannot be queued (a reviewer's
/// name would inject a mail header) is still opened: the failure is
/// logged as an error, never shown to the subject as a refusal.
#[tokio::test]
#[serial]
async fn a_contestation_whose_reviewer_mail_fails_is_still_opened() {
    use vauban_web::schema::{access_contestations, email_outbox, users};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("uz_mailf")).await;
    let reviewer =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("uz_mailf_rev")).await;
    let (session_uuid, _) = seed_terminated_mcp(&mut conn, subject.user.id, reviewer.user.id).await;
    diesel::update(users::table.filter(users::id.eq(reviewer.user.id)))
        .set(users::username.eq("test_bad\r\nBcc: x"))
        .execute(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    state.mailer = vauban_web::services::mailer::Mailer::new(
        std::sync::Arc::new(tokio::sync::Notify::new()),
        true,
        5,
    );
    let server = axum_test::TestServer::new(crate::common::build_test_router(state)).unwrap();

    let csrf = app.generate_csrf_token();
    let opened = server
        .post(&format!("/sessions/{session_uuid}/contest"))
        .add_header(COOKIE, auth_csrf_cookie(&subject.token, &csrf))
        .form(&[
            ("csrf_token", csrf.as_str()),
            (
                "open_reason",
                "The drift was a false positive on a documented tool",
            ),
        ])
        .await;
    assert!(matches!(opened.status_code().as_u16(), 302 | 303));
    let flash = crate::common::flash_of(&opened);
    assert!(flash.contains("Contestation opened"), "{flash}");
    let rows: i64 = access_contestations::table
        .filter(access_contestations::session_uuid.eq(session_uuid))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(rows, 1, "opened");
    let mailed: i64 = email_outbox::table
        .filter(email_outbox::event_kind.eq("mcp.contestation_opened"))
        .filter(email_outbox::recipient.eq(&reviewer.user.email))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(mailed, 0, "the bad recipient is not queued");
    test_db::cleanup(&mut conn).await;
}

/// SECURITY: contesting the session of somebody else and contesting none get
/// the same answer: this page does not tell which identifiers exist.
#[tokio::test]
#[serial]
async fn attack_a_contestation_does_not_tell_whose_session_exists() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("uz_or_s")).await;
    let prober = create_test_user(&mut conn, &app.auth_service, &unique_name("uz_or_p")).await;
    let reviewer = create_admin_user(&mut conn, &app.auth_service, &unique_name("uz_or_r")).await;
    let (theirs, _) = seed_terminated_mcp(&mut conn, subject.user.id, reviewer.user.id).await;
    let mut answers = Vec::new();
    for session in [theirs, Uuid::new_v4()] {
        let csrf = app.generate_csrf_token();
        let resp = app
            .server
            .post(&format!("/sessions/{session}/contest"))
            .add_header(AUTHORIZATION, app.auth_header(&prober.token))
            .add_header(COOKIE, auth_csrf_cookie(&prober.token, &csrf))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("open_reason", "I would like to know whether it exists"),
            ])
            .await;
        let to = resp.headers().get(LOCATION).cloned();
        let said = crate::common::flash_of(&resp);
        answers.push((resp.status_code(), to, said, resp.text()));
    }
    assert!(answers[0].2.contains("Session not found"), "{answers:?}");
    assert_eq!(answers[0], answers[1]);
    crate::common::test_db::cleanup(&mut conn).await;
}
