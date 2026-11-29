//! Journal page of an SFTP session: who may read it, and what the
//! other recording pages do with an SFTP session.
//!
//! The rendering itself (rows, escaping, integrity banner, pages) is
//! tested next to the template, on journal bytes: the test app has no
//! supervisor to hand a recording file over.

use crate::common::TestApp;
use crate::fixtures::{
    create_recorded_session_with_type, create_simple_admin_user, create_simple_ssh_asset,
    create_simple_user, unique_name,
};
use axum::http::header::{COOKIE, LOCATION};
use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use uuid::Uuid;

async fn user_uuid(conn: &mut AsyncPgConnection, user_id: i32) -> Uuid {
    use vauban_web::schema::users;
    users::table
        .filter(users::id.eq(user_id))
        .select(users::uuid)
        .first(conn)
        .await
        .expect("user uuid")
}

async fn session_uuid(conn: &mut AsyncPgConnection, session_id: i32) -> Uuid {
    use vauban_web::schema::proxy_sessions;
    proxy_sessions::table
        .filter(proxy_sessions::id.eq(session_id))
        .select(proxy_sessions::uuid)
        .first(conn)
        .await
        .expect("session uuid")
}

/// An admin and one recorded session of the given type. Returns the
/// admin token, the session id and its UUID.
async fn admin_and_session(app: &TestApp, prefix: &str, kind: &str) -> (String, i32, Uuid) {
    let mut conn = app.get_conn().await;
    let admin_name = unique_name(&format!("{prefix}_admin"));
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = user_uuid(&mut conn, admin_id).await;
    let asset_id = create_simple_ssh_asset(
        &mut conn,
        &unique_name(&format!("{prefix}-asset")),
        admin_id,
    )
    .await;
    let session_id = create_recorded_session_with_type(&mut conn, admin_id, asset_id, kind).await;
    let uuid = session_uuid(&mut conn, session_id).await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    (token, session_id, uuid)
}

#[tokio::test]
async fn attack_journal_read_by_non_admin_is_rejected() {
    let app = TestApp::spawn().await;
    let (_, _, uuid) = admin_and_session(app, "sj_owner", "sftp").await;

    let mut conn = app.get_conn().await;
    let user_name = unique_name("sj_user");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let uuid_of_user = user_uuid(&mut conn, user_id).await;
    let token = app
        .generate_test_token(&uuid_of_user.to_string(), &user_name, false, false)
        .await;

    let response = app
        .server
        .get(&format!("/sessions/recordings/{uuid}/journal"))
        .add_header(COOKIE, format!("access_token={token}"))
        .await;
    assert_eq!(
        response.status_code().as_u16(),
        404,
        "a user without admin_view gets the same answer as for an unknown session"
    );
    assert!(!response.text().contains("SFTP Journal"));
}

#[tokio::test]
async fn attack_journal_read_without_login_is_rejected() {
    let app = TestApp::spawn().await;
    let (_, _, uuid) = admin_and_session(app, "sj_anon", "sftp").await;
    let response = app
        .server
        .get(&format!("/sessions/recordings/{uuid}/journal"))
        .await;
    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302 || status == 401,
        "an anonymous request never reaches the journal, got {status}"
    );
}

#[tokio::test]
async fn journal_of_a_session_that_is_not_sftp_is_not_found() {
    let app = TestApp::spawn().await;
    for kind in ["ssh", "rdp"] {
        let (token, _, uuid) = admin_and_session(app, "sj_kind", kind).await;
        let response = app
            .server
            .get(&format!("/sessions/recordings/{uuid}/journal"))
            .add_header(COOKIE, format!("access_token={token}"))
            .await;
        assert_eq!(response.status_code().as_u16(), 404, "{kind}");
    }
}

#[tokio::test]
async fn journal_of_an_unknown_or_malformed_session_is_refused() {
    let app = TestApp::spawn().await;
    let (token, _, _) = admin_and_session(app, "sj_unknown", "sftp").await;
    let response = app
        .server
        .get(&format!("/sessions/recordings/{}/journal", Uuid::new_v4()))
        .add_header(COOKIE, format!("access_token={token}"))
        .await;
    assert_eq!(response.status_code().as_u16(), 404);
    let response = app
        .server
        .get("/sessions/recordings/not-a-uuid/journal")
        .add_header(COOKIE, format!("access_token={token}"))
        .await;
    assert_eq!(response.status_code().as_u16(), 400);
}

#[tokio::test]
async fn journal_is_never_served_without_the_supervisor() {
    // The file is only reachable through the supervisor. The test app
    // has none: the page fails closed instead of reading a path itself.
    let app = TestApp::spawn().await;
    let (token, _, uuid) = admin_and_session(app, "sj_nosup", "sftp").await;
    let response = app
        .server
        .get(&format!("/sessions/recordings/{uuid}/journal?page=2"))
        .add_header(COOKIE, format!("access_token={token}"))
        .await;
    assert_eq!(response.status_code().as_u16(), 500);
}

#[tokio::test]
async fn play_of_an_sftp_session_goes_to_its_journal() {
    let app = TestApp::spawn().await;
    let (token, session_id, uuid) = admin_and_session(app, "sj_play", "sftp").await;
    let response = app
        .server
        .get(&format!("/sessions/recordings/{session_id}/play"))
        .add_header(COOKIE, format!("access_token={token}"))
        .await;
    assert_eq!(response.status_code().as_u16(), 303);
    assert_eq!(
        response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("/sessions/recordings/{uuid}/journal").as_str())
    );
}

#[tokio::test]
async fn detail_page_of_an_sftp_session_links_to_its_journal() {
    let app = TestApp::spawn().await;
    let (token, _, uuid) = admin_and_session(app, "sj_detail", "sftp").await;
    let response = app
        .server
        .get(&format!("/sessions/recordings/{uuid}"))
        .add_header(COOKIE, format!("access_token={token}"))
        .await;
    assert_eq!(response.status_code().as_u16(), 200);
    let body = response.text();
    assert!(body.contains(&format!("/sessions/recordings/{uuid}/journal")));
    assert!(body.contains(&format!("/sessions/recordings/{uuid}/download")));
}

/// The template escapes: no `safe` filter may ever reach the journal.
#[test]
fn journal_template_never_marks_a_value_safe() {
    let template = include_str!("../../templates/sessions/sftp_journal.html");
    assert!(!template.contains("|safe"));
    assert!(!template.contains("| safe"));
    assert!(!template.contains("<script"));
}
